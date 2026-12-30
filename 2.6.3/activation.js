const form = document.querySelector("#activation-form");
const error = document.querySelector("#activation-error");
const submit = document.querySelector("#activation-submit");
let securityStep = false;
document.querySelector("#activation-username").value = new URLSearchParams(window.location.search).get("username") || "";

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  error.hidden = true;
  submit.disabled = true;
  submit.textContent = securityStep ? "Verifying…" : "Saving…";
  try {
    const response = await fetch(securityStep ? "/auth/activation/complete" : "/auth/activation/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(securityStep ? {
        code: document.querySelector("#activation-code").value,
        recoveryConfirmation: document.querySelector("#activation-recovery-confirmation").value,
      } : {
        username: document.querySelector("#activation-username").value,
        password: document.querySelector("#activation-password").value,
        confirmation: document.querySelector("#activation-confirmation").value,
      }),
    });
    const raw = await response.text();
    let result = {};
    try { result = raw ? JSON.parse(raw) : {}; }
    catch { throw new Error(`Server response was not JSON (${response.status}). Restart the GUI and try again.`); }
    if (!response.ok) throw new Error(result.error || "Account setup could not be completed.");
    if (!securityStep) {
      securityStep = true;
      document.querySelector("#activation-account-step").hidden = true;
      document.querySelector("#activation-security-step").hidden = false;
      document.querySelector("#activation-recovery-confirmation").required = true;
      document.querySelector("#activation-recovery-saved").required = true;
      document.querySelector("#activation-code").required = true;
      document.querySelector("#activation-recovery-phrase").textContent = result.recoveryPhrase;
      document.querySelector("#activation-totp-secret").textContent = result.totpSecret;
      try {
        const qrResponse = await fetch("/auth/activation/qr.svg", { method: "POST" });
        if (!qrResponse.ok) throw new Error();
        const svg = await qrResponse.text();
        if (!svg.includes("<svg")) throw new Error();
        document.querySelector("#activation-qr-image").src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
        document.querySelector("#activation-qr").hidden = false;
      } catch {
        document.querySelector("#activation-qr-fallback").hidden = false;
      }
      document.querySelector("#activation-title").textContent = "Secure your account";
      document.querySelector("#activation-description").textContent = "Confirm your recovery phrase and authenticator code to finish setup.";
      return;
    }
    window.location.replace("index.html");
  } catch (err) {
    error.textContent = err.message;
    error.hidden = false;
    if (securityStep) {
      document.querySelector("#activation-code").value = "";
      document.querySelector("#activation-code").focus();
    }
  } finally {
    submit.disabled = false;
    submit.textContent = securityStep ? "Verify and finish setup" : "Continue";
  }
});

document.querySelector("#activation-copy-recovery").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(document.querySelector("#activation-recovery-phrase").textContent);
  } catch {
    error.textContent = "Copy was blocked. Select and write down the phrase above.";
    error.hidden = false;
  }
});
document.querySelector("#activation-copy-secret").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(document.querySelector("#activation-totp-secret").textContent);
  } catch {
    error.textContent = "Copy was blocked. Select and copy the key above.";
    error.hidden = false;
  }
});
