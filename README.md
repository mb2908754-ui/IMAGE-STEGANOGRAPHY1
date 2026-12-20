# CRYPTPIX – Image Steganography Web Application

A Flask + HTML/CSS/JavaScript application that embeds an encrypted file inside a PNG/BMP cover image using least-significant-bit (LSB) steganography.

## Features
- Hide arbitrary file types (subject to cover-image capacity) inside PNG/BMP cover images.
- Extract the original file from an encoded image.
- AES-256-GCM authenticated encryption.
- Password-based key derivation using scrypt.
- Responsive cyberpunk/neon interface.
- Optional MySQL activity logging.
- REST endpoints: `POST /api/encode`, `POST /api/decode`, `GET /api/health`.

## Requirements
- Python 3.10+
- pip
- Optional: MySQL Server 8+

## Setup – Windows

Open Command Prompt or PowerShell in this project folder:

```powershell
py -m venv venv
venv\\Scripts\\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
copy .env.example .env
```

Edit `.env`. For MySQL logging, create the database:

```powershell
mysql -u root -p < database/schema.sql
```

Set `DB_PASSWORD` in `.env` to your MySQL password. If MySQL is not configured, encoding and decoding still work, but activity history is not stored.

Run the application:

```powershell
python app.py
```

Open this address in your browser:

```text
http://127.0.0.1:5000
```

## Setup – macOS / Linux

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python app.py
```

## How to use
1. In Encode, choose a PNG or BMP cover image.
2. Choose the secret file (TXT, PDF, DOCX, image, audio, video, or other binary file).
3. Enter a password of at least 8 characters. Use a long unique password.
4. Click **Encrypt & Embed File**. Save the downloaded `steganography_encoded.png`.
5. To extract, open Decode, select that encoded PNG and enter the same password.
6. The original file downloads to your computer.

## Capacity
RGB LSB encoding stores 3 bits per pixel. Approximate raw capacity is:

`(width × height × 3) / 8 bytes`

The actual usable capacity is slightly lower because the encrypted payload has metadata, salt, nonce, authentication tag and a length prefix. A 1920×1080 image has a theoretical raw capacity of about 0.74 MiB, not enough for large videos. Use a much larger cover image or a smaller payload.

## Important technical limitations
- Use PNG or BMP as the cover. JPEG compression/resaving usually destroys LSB data.
- The encoded output is always PNG.
- Resizing, cropping, recompressing, or editing the encoded image may destroy the hidden payload.
- This is an educational project implementation. LSB steganography is not resistant to steganalysis and is not a substitute for a secure file-transfer system.
- The password is not stored. If it is lost, the payload cannot be decrypted.
- For very large video files, use a high-resolution cover or design a chunked/multi-image scheme. Do not promise that every video fits inside every image.

## API examples

### Encode
Multipart form fields:
- `cover`: PNG/BMP cover image
- `secret`: file to hide
- `password`: password (minimum 8 characters)

Endpoint: `POST /api/encode`

### Decode
Multipart form fields:
- `encoded`: encoded PNG image
- `password`: same password

Endpoint: `POST /api/decode`

### Health
`GET /api/health`

## Production checklist
- Turn off Flask debug mode.
- Use HTTPS.
- Set upload limits and rate limiting at the reverse proxy.
- Store secrets in environment variables, not source code.
- Add authentication and per-user authorization before exposing this service publicly.
- Use a background job queue for large files.
- Configure database backups and log retention.
- Scan uploaded files if accepting uploads from untrusted users.
