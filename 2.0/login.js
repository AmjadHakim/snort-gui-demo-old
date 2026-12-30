const form = document.querySelector("#login-form");
const error = document.querySelector("#login-error");
const passwordStep = document.querySelector("#password-step");
const totpStep = document.querySelector("#totp-step");
const description = document.querySelector("#login-description");
const footnote = document.querySelector("#login-footnote");
const submit = form.querySelector("button[type='submit']");
const password = document.querySelector("#password");
const capsLockStatus = document.querySelector("#caps-lock-status");
let secondFactor = false;

// A link opened from another app or website arrives without the strict sign-in
// cookie and lands here. Requests from this page do send it, so check again.
apiFetch("/auth/status")
  .then((response) => response.json())
  .then((status) => { if (status.authenticated) window.location.replace("index.html"); })
  .catch(() => {}); // Signing in still reports a connection problem.

function updateCapsLock(event) {
  if (typeof event.getModifierState !== "function") return;
  const isOn = event.getModifierState("CapsLock");
  capsLockStatus.textContent = isOn ? "Caps Lock is ON" : "Caps Lock is off";
  capsLockStatus.classList.toggle("is-on", isOn);
  capsLockStatus.hidden = false;
}

password.addEventListener("keydown", updateCapsLock);
password.addEventListener("keyup", updateCapsLock);
password.addEventListener("blur", () => { capsLockStatus.hidden = true; });

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  error.hidden = true;
  submit.disabled = true;
  submit.textContent = "Checking…";
  try {
    const endpoint = secondFactor ? "/auth/login" : "/auth/password";
    const payload = secondFactor
      ? { code: document.querySelector("#code").value }
      : {
          username: document.querySelector("#username").value,
          password: document.querySelector("#password").value,
        };
    const response = await apiFetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Unable to sign in.");
    if (!secondFactor) {
      if (result.next === "activation") {
        const temporaryUsername = document.querySelector("#username").value;
        window.location.replace(`/activation.html?username=${encodeURIComponent(temporaryUsername)}`);
        return;
      }
      secondFactor = true;
      passwordStep.hidden = true;
      document.querySelector("#username").disabled = true;
      document.querySelector("#password").disabled = true;
      totpStep.hidden = false;
      document.querySelector("#code").required = true;
      description.textContent = "Password verified. Enter your authenticator code to finish signing in.";
      footnote.textContent = "Enter the current six-digit code from your authenticator app.";
      submit.textContent = "Verify code";
      document.querySelector("#code").focus();
      return;
    }
    window.location.replace("index.html");
  } catch (err) {
    error.textContent = err.message;
    error.hidden = false;
    if (secondFactor) {
      document.querySelector("#code").value = "";
      document.querySelector("#code").focus();
    }
  } finally {
    submit.disabled = false;
    if (secondFactor) submit.textContent = "Verify code";
    else submit.textContent = "Sign in";
  }
});

document.querySelector("#back-button").addEventListener("click", () => {
  secondFactor = false;
  totpStep.hidden = true;
  passwordStep.hidden = false;
  document.querySelector("#username").disabled = false;
  document.querySelector("#password").disabled = false;
  document.querySelector("#code").required = false;
  document.querySelector("#code").value = "";
  description.textContent = "Enter your username and password to continue.";
  footnote.textContent = "Your authenticator code will be requested after your password is verified.";
  error.hidden = true;
  submit.textContent = "Sign in";
});
