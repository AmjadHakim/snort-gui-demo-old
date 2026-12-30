const form = document.querySelector("#setup-form");
const error = document.querySelector("#setup-error");
const submit = form.querySelector("button[type='submit']");
let totpStep = false;

function generateStarterCredentials() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%";
  const random = new Uint32Array(24);
  crypto.getRandomValues(random);
  const password = Array.from(random, (value) => alphabet[value % alphabet.length]).join("") + "A1!";
  const username = `admin${100000 + (random[0] % 900000)}`;
  document.querySelector("#username").value = username;
  document.querySelector("#password").value = password;
  document.querySelector("#confirmation").value = password;
  const notice = document.querySelector("#starter-credentials");
  notice.textContent = `Generated starter username: ${username} · temporary password: ${password}. Save these privately, then replace either value below if you want.`;
  notice.hidden = false;
}

document.querySelector("#generate-starter").addEventListener("click", generateStarterCredentials);

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  error.hidden = true;
  submit.disabled = true;
  submit.textContent = "Saving…";
  try {
    const endpoint = totpStep ? "/auth/setup/complete" : "/auth/setup/start";
    const payload = totpStep
      ? {
          code: document.querySelector("#code").value,
          recoveryConfirmation: document.querySelector("#recovery-confirmation").value,
        }
      : {
          username: document.querySelector("#username").value,
          password: document.querySelector("#password").value,
          confirmation: document.querySelector("#confirmation").value,
        };
    const response = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Setup could not be completed.");
    if (!totpStep) {
      totpStep = true;
      document.querySelector("#account-step").hidden = true;
      document.querySelector("#username").disabled = true;
      document.querySelector("#password").disabled = true;
      document.querySelector("#confirmation").disabled = true;
      document.querySelector("#totp-step").hidden = false;
      document.querySelector("#code").required = true;
      document.querySelector("#recovery-confirmation").required = true;
      document.querySelector("#recovery-saved").required = true;
      document.querySelector("#recovery-phrase-display").textContent = result.recoveryPhrase;
      document.querySelector("#totp-secret").textContent = result.totpSecret;
      try {
        const qrResponse = await fetch("/auth/setup/qr.svg", { method: "POST" });
        if (!qrResponse.ok) throw new Error("QR is unavailable");
        const svg = await qrResponse.text();
        if (!svg.includes("<svg")) throw new Error("QR response is invalid");
        document.querySelector("#qr-image").src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
        document.querySelector("#setup-qr").hidden = false;
        document.querySelector("#qr-fallback").hidden = true;
      } catch {
        document.querySelector("#setup-qr").hidden = true;
        document.querySelector("#qr-fallback").hidden = false;
      }
      document.querySelector("#setup-title").textContent = "Connect authenticator";
      document.querySelector("#setup-description").textContent = "Save your recovery phrase, set up your authenticator, then confirm both below.";
      submit.textContent = "Verify and finish setup";
      document.querySelector("#code").focus();
      return;
    }
    window.location.replace("index.html");
  } catch (err) {
    error.textContent = err.message;
    error.hidden = false;
    if (totpStep) {
      document.querySelector("#code").value = "";
      document.querySelector("#code").focus();
    }
  } finally {
    submit.disabled = false;
    if (totpStep) submit.textContent = "Verify and finish setup";
    else submit.textContent = "Continue";
  }
});

document.querySelector("#copy-secret").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(document.querySelector("#totp-secret").textContent);
    document.querySelector("#copy-secret").textContent = "Copied";
  } catch {
    error.textContent = "Copy was blocked. Select and copy the key above.";
    error.hidden = false;
  }
});

document.querySelector("#copy-recovery-phrase").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(document.querySelector("#recovery-phrase-display").textContent);
    document.querySelector("#copy-recovery-phrase").textContent = "Copied";
  } catch {
    error.textContent = "Copy was blocked. Select and write down the phrase above.";
    error.hidden = false;
  }
});

document.querySelector("#back-button").addEventListener("click", () => {
  totpStep = false;
  document.querySelector("#totp-step").hidden = true;
  document.querySelector("#account-step").hidden = false;
  for (const id of ["username", "password", "confirmation"]) document.querySelector(`#${id}`).disabled = false;
  document.querySelector("#code").required = false;
  document.querySelector("#code").value = "";
  document.querySelector("#recovery-confirmation").required = false;
  document.querySelector("#recovery-saved").required = false;
  document.querySelector("#recovery-saved").checked = false;
  document.querySelector("#recovery-confirmation").value = "";
  document.querySelector("#recovery-phrase-display").textContent = "";
  document.querySelector("#setup-title").textContent = "Create admin account";
  document.querySelector("#setup-description").textContent = "Set your admin password. The app will generate a separate 12-word recovery phrase for you.";
  error.hidden = true;
  submit.textContent = "Continue";
});
