import os
import io
import json
import struct
import mimetypes
from datetime import datetime, timezone

from flask import Flask, render_template, request, send_file, jsonify
from PIL import Image
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from werkzeug.utils import secure_filename
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env'))

try:
    import pymysql
except ImportError:
    pymysql = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["MAX_CONTENT_LENGTH"] = int(os.getenv("MAX_UPLOAD_MB", "100")) * 1024 * 1024

MAGIC = b"STEGv1\x00\x00"  # 8-byte format identifier
SALT_LEN = 16
NONCE_LEN = 12
LENGTH_LEN = 4
ALLOWED_COVER = {"png", "bmp"}
MAX_SECRET_BYTES = int(os.getenv("MAX_SECRET_MB", "80")) * 1024 * 1024

def derive_key(password: str, salt: bytes) -> bytes:
    if not password or len(password) < 8:
        raise ValueError("Password must contain at least 8 characters.")
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))

def database_connection():
    if pymysql is None or not os.getenv("DB_HOST"):
        return None
    return pymysql.connect(
        host=os.getenv("DB_HOST", "localhost"),
        user=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD", ""),
        database=os.getenv("DB_NAME", "steganography_db"),
        port=int(os.getenv("DB_PORT", "3306")),
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
    )

def record_activity(action, filename, file_type, status):
    # MySQL is optional for local encode/decode. A logging outage must not
    # prevent the core steganography operation from completing.
    conn = None
    try:
        conn = database_connection()
        if conn is None:
            return
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO activity_logs
                   (action, filename, file_type, status, created_at)
                   VALUES (%s, %s, %s, %s, %s)""",
                (action, filename[:255], file_type[:100], status,
                 datetime.now(timezone.utc).replace(tzinfo=None))
            )
    except Exception:
        app.logger.exception("Could not write optional activity log")
    finally:
        if conn is not None:
            conn.close()

def image_to_rgb(image_file):
    image = Image.open(image_file)
    if image.format not in ("PNG", "BMP"):
        raise ValueError("Cover image must be PNG or BMP. Convert JPEG images to PNG first.")
    return image.convert("RGB")

def bytes_to_bits(data: bytes):
    for byte in data:
        for shift in range(7, -1, -1):
            yield (byte >> shift) & 1

def bits_to_bytes(bits):
    out = bytearray()
    value = 0
    count = 0
    for bit in bits:
        value = (value << 1) | bit
        count += 1
        if count == 8:
            out.append(value)
            value = 0
            count = 0
    return bytes(out)

def encode_payload(cover_file, secret_bytes, original_name, password):
    if len(secret_bytes) > MAX_SECRET_BYTES:
        raise ValueError(f"Secret file exceeds the {MAX_SECRET_BYTES // (1024*1024)} MB limit.")

    image = image_to_rgb(cover_file)
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(password, salt)

    metadata = json.dumps({
        "name": secure_filename(original_name) or "hidden_file.bin",
        "size": len(secret_bytes),
        "mime": mimetypes.guess_type(original_name)[0] or "application/octet-stream"
    }, separators=(",", ":")).encode("utf-8")

    # Authenticate metadata as AES-GCM associated data.
    encrypted = AESGCM(key).encrypt(nonce, metadata + b"\x00" + secret_bytes, MAGIC)
    payload = MAGIC + salt + nonce + encrypted
    framed = struct.pack(">I", len(payload)) + payload

    capacity_bits = image.width * image.height * 3
    required_bits = len(framed) * 8
    if required_bits > capacity_bits:
        capacity_mb = max(0, (capacity_bits // 8 - 64) / (1024 * 1024))
        raise ValueError(
            f"Cover image is too small. Approximate maximum payload capacity is {capacity_mb:.2f} MB. "
            "Use a larger PNG image or a smaller secret file."
        )

    pixels = bytearray(image.tobytes())
    bit_iter = bytes_to_bits(framed)
    for index, bit in enumerate(bit_iter):
        pixels[index] = (pixels[index] & 0xFE) | bit

    encoded = Image.frombytes("RGB", image.size, bytes(pixels))
    output = io.BytesIO()
    encoded.save(output, format="PNG", optimize=False)
    output.seek(0)
    return output

def decode_payload(encoded_file, password):
    image = Image.open(encoded_file).convert("RGB")
    pixels = image.tobytes()

    def read_bits(start, count):
        for i in range(start, start + count):
            yield pixels[i] & 1

    header = bits_to_bytes(read_bits(0, 32))
    if len(header) != 4:
        raise ValueError("No valid hidden payload was found.")
    payload_len = struct.unpack(">I", header)[0]

    max_bytes = (len(pixels) - 32) // 8
    if payload_len < len(MAGIC) + SALT_LEN + NONCE_LEN + 16 or payload_len > max_bytes:
        raise ValueError("No valid hidden payload was found, or the image is damaged.")

    payload = bits_to_bytes(read_bits(32, payload_len * 8))
    if payload[:len(MAGIC)] != MAGIC:
        raise ValueError("This image was not encoded by this application.")

    offset = len(MAGIC)
    salt = payload[offset:offset + SALT_LEN]
    offset += SALT_LEN
    nonce = payload[offset:offset + NONCE_LEN]
    offset += NONCE_LEN
    encrypted = payload[offset:]

    key = derive_key(password, salt)
    try:
        plain = AESGCM(key).decrypt(nonce, encrypted, MAGIC)
    except Exception:
        raise ValueError("Incorrect password or the encoded image has been modified.")

    try:
        metadata_raw, secret = plain.split(b"\x00", 1)
        metadata = json.loads(metadata_raw.decode("utf-8"))
    except Exception:
        raise ValueError("The hidden file metadata is invalid.")

    return secret, metadata

@app.route("/")
def home():
    return render_template("index.html")

@app.post("/api/encode")
def encode():
    try:
        cover = request.files.get("cover")
        secret = request.files.get("secret")
        password = request.form.get("password", "")
        if not cover or not secret:
            return jsonify(error="Choose both a cover image and a secret file."), 400
        cover_name = secure_filename(cover.filename or "")
        secret_name = secure_filename(secret.filename or "hidden_file.bin")
        if not cover_name.lower().endswith((".png", ".bmp")):
            return jsonify(error="Cover image must be PNG or BMP."), 400

        secret_bytes = secret.read(MAX_SECRET_BYTES + 1)
        result = encode_payload(cover.stream, secret_bytes, secret_name, password)
        record_activity("ENCODE", secret_name, mimetypes.guess_type(secret_name)[0] or "unknown", "SUCCESS")
        return send_file(
            result, mimetype="image/png", as_attachment=True,
            download_name="steganography_encoded.png"
        )
    except ValueError as exc:
        record_activity("ENCODE", "unknown", "unknown", "FAILED")
        return jsonify(error=str(exc)), 400
    except Exception:
        app.logger.exception("Encoding failed")
        return jsonify(error="Encoding failed. Check the selected files and try again."), 500

@app.post("/api/decode")
def decode():
    try:
        encoded = request.files.get("encoded")
        password = request.form.get("password", "")
        if not encoded:
            return jsonify(error="Choose an encoded PNG image."), 400
        secret, metadata = decode_payload(encoded.stream, password)
        filename = secure_filename(metadata.get("name", "extracted_file.bin")) or "extracted_file.bin"
        record_activity("DECODE", filename, metadata.get("mime", "unknown"), "SUCCESS")
        return send_file(
            io.BytesIO(secret),
            mimetype=metadata.get("mime") or "application/octet-stream",
            as_attachment=True,
            download_name=filename
        )
    except ValueError as exc:
        record_activity("DECODE", "unknown", "unknown", "FAILED")
        return jsonify(error=str(exc)), 400
    except Exception:
        app.logger.exception("Decoding failed")
        return jsonify(error="Decoding failed. The image may be invalid or unsupported."), 500

@app.get("/api/health")
def health():
    return jsonify(status="ok", application="Image Steganography", database="configured" if os.getenv("DB_HOST") else "not configured")

@app.errorhandler(413)
def too_large(_error):
    return jsonify(error="Upload is too large. Increase MAX_UPLOAD_MB or choose smaller files."), 413

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=os.getenv("FLASK_DEBUG") == "1")
