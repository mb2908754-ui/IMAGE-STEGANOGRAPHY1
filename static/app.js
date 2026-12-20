const $ = (id) => document.getElementById(id);

function showSelected(inputId, labelId) {
  $(inputId).addEventListener("change", () => {
    const file = $(inputId).files[0];
    $(labelId).textContent = file ? `${file.name} • ${(file.size / 1024 / 1024).toFixed(2)} MB` : "No file selected";
  });
}
showSelected("coverInput", "coverName");
showSelected("secretInput", "secretName");
showSelected("encodedInput", "encodedName");

async function submitFile(formId, endpoint, progressId, messageId, defaultName) {
  const form = $(formId);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const message = $(messageId);
    const progress = $(progressId);
    message.className = "message";
    message.textContent = "Processing securely…";
    progress.classList.add("active");
    const button = form.querySelector("button[type=submit]");
    button.disabled = true;

    try {
      const response = await fetch(endpoint, { method: "POST", body: new FormData(form) });
      if (!response.ok) {
        const data = await response.json().catch(() => ({ error: "Request failed." }));
        throw new Error(data.error || "Request failed.");
      }
      const blob = await response.blob();
      const disposition = response.headers.get("Content-Disposition") || "";
      const match = disposition.match(/filename="?([^";]+)"?/i);
      const filename = match ? match[1] : defaultName;
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      message.className = "message success";
      message.textContent = `Success. Your download "${filename}" is ready.`;
      form.reset();
      if (formId === "encodeForm") {
        $("coverName").textContent = "No image selected";
        $("secretName").textContent = "No file selected";
      } else {
        $("encodedName").textContent = "No image selected";
      }
    } catch (error) {
      message.className = "message error";
      message.textContent = error.message;
    } finally {
      progress.classList.remove("active");
      button.disabled = false;
    }
  });
}

submitFile("encodeForm", "/api/encode", "encodeProgress", "encodeMessage", "steganography_encoded.png");
submitFile("decodeForm", "/api/decode", "decodeProgress", "decodeMessage", "extracted_file");
