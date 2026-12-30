const form = document.querySelector("#recovery-form");
const error = document.querySelector("#recovery-error");
const success = document.querySelector("#recovery-success");
const submit = form.querySelector("button[type='submit']");
const resetStep = document.querySelector("#reset-step");
const rotateStep = document.querySelector("#rotate-step");
const description = document.querySelector("#recovery-description");
const newWords = document.querySelector("#new-words");
let rotating = false;

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  error.hidden = true;
  success.hidden = true;
  submit.disabled = true;
  submit.textContent = rotating ? "Saving new phrase…" : "Checking phrase…";
  try {
    const response = await fetch(rotating ? "/auth/recover/complete" : "/auth/recover/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(rotating
        ? { recoveryConfirmation: document.querySelector("#recovery-confirmation").value }
        : {
            username: document.querySelector("#username").value,
            recoveryPhrase: document.querySelector("#recovery-phrase").value,
            newPassword: document.querySelector("#new-password").value,
            confirmation: document.querySelector("#confirmation").value,
            newWords: newWords.checked,
          }),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Password reset failed.");
    // The server sends words only when they are being replaced.
    if (!rotating && result.recoveryPhrase) {
      rotating = true;
      resetStep.hidden = true;
      rotateStep.hidden = false;
      document.querySelector("#username").disabled = true;
      document.querySelector("#recovery-phrase").disabled = true;
      document.querySelector("#new-password").disabled = true;
      document.querySelector("#confirmation").disabled = true;
      newWords.disabled = true;
      document.querySelector("#recovery-confirmation").required = true;
      document.querySelector("#recovery-saved").required = true;
      document.querySelector("#new-recovery-phrase").textContent = result.recoveryPhrase;
      description.textContent = "Write down and confirm your new recovery phrase to finish the reset.";
      submit.textContent = "Confirm new phrase";
      submit.disabled = false;
      document.querySelector("#recovery-confirmation").focus();
      return;
    }
    success.textContent = rotating
      ? "Password changed. Your old 12 words no longer work, so keep the new ones. Sign in with your new password and authenticator code."
      : "Password changed. Your 12 words stay the same, so keep the paper. Sign in with your new password and authenticator code.";
    success.hidden = false;
    form.querySelectorAll("input").forEach((input) => { input.disabled = true; });
    submit.textContent = "Recovery complete";
    submit.disabled = true;
  } catch (err) {
    error.textContent = err.message;
    error.hidden = false;
    submit.disabled = false;
    submit.textContent = rotating ? "Confirm new phrase" : "Continue";
  }
});

document.querySelector("#copy-recovery").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(document.querySelector("#new-recovery-phrase").textContent);
    document.querySelector("#copy-recovery").textContent = "Copied";
  } catch {
    error.textContent = "Copy was blocked. Write down the phrase shown above.";
    error.hidden = false;
  }
});
