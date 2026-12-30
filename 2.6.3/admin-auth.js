(() => {
  const dialog = document.createElement("dialog");
  dialog.className = "admin-auth-dialog";
  dialog.innerHTML = `
    <form id="admin-auth-form">
      <p class="eyebrow">Extra verification</p>
      <h2 id="admin-auth-title">Authorize action</h2>
      <p class="muted" id="admin-auth-description">Enter the Ubuntu administrator password for this computer.</p>
      <div id="admin-password-step">
        <label for="admin-auth-password">Ubuntu administrator password</label>
        <input id="admin-auth-password" type="password" autocomplete="current-password" required />
        <button class="login-submit" type="submit">Continue</button>
      </div>
      <div id="admin-totp-step" hidden>
        <label for="admin-auth-code">Current authenticator code</label>
        <input id="admin-auth-code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" placeholder="6-digit code" />
        <div class="service-auth-actions">
          <button class="ghost" id="admin-auth-back" type="button">Back</button>
          <button class="primary" id="admin-auth-confirm" type="submit">Verify and continue</button>
        </div>
      </div>
      <p class="login-error" id="admin-auth-error" role="alert" hidden></p>
      <button class="login-back" id="admin-auth-cancel" type="button">Cancel</button>
    </form>`;
  document.body.append(dialog);

  const form = dialog.querySelector("#admin-auth-form");
  const passwordStep = dialog.querySelector("#admin-password-step");
  const totpStep = dialog.querySelector("#admin-totp-step");
  const passwordInput = dialog.querySelector("#admin-auth-password");
  const codeInput = dialog.querySelector("#admin-auth-code");
  const error = dialog.querySelector("#admin-auth-error");
  let adminPassword = "";
  let resolveRequest = null;

  function reset() {
    adminPassword = "";
    passwordInput.value = "";
    passwordInput.disabled = false;
    codeInput.value = "";
    codeInput.required = false;
    passwordStep.hidden = false;
    totpStep.hidden = true;
    error.hidden = true;
  }

  function finish(result) {
    const resolve = resolveRequest;
    resolveRequest = null;
    adminPassword = "";
    dialog.close();
    reset();
    if (resolve) resolve(result);
  }

  dialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    finish(null);
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    error.hidden = true;
    if (!passwordStep.hidden) {
      adminPassword = passwordInput.value;
      passwordInput.value = "";
      passwordInput.disabled = true;
      passwordStep.hidden = true;
      totpStep.hidden = false;
      codeInput.required = true;
      dialog.querySelector("#admin-auth-description").textContent = "Now enter the current six-digit code from your authenticator app.";
      codeInput.focus();
      return;
    }
    const credentials = { adminPassword, code: codeInput.value };
    finish(credentials);
  });

  dialog.querySelector("#admin-auth-back").addEventListener("click", () => {
    adminPassword = "";
    passwordInput.disabled = false;
    passwordStep.hidden = false;
    totpStep.hidden = true;
    codeInput.required = false;
    codeInput.value = "";
    error.hidden = true;
    dialog.querySelector("#admin-auth-description").textContent = "Enter the Ubuntu administrator password for this computer.";
    passwordInput.focus();
  });

  dialog.querySelector("#admin-auth-cancel").addEventListener("click", () => finish(null));

  window.requestAdminVerification = (action) => new Promise((resolve) => {
    reset();
    resolveRequest = resolve;
    dialog.querySelector("#admin-auth-title").textContent = action;
    dialog.querySelector("#admin-auth-description").textContent = "Enter the Ubuntu administrator password for this computer.";
    dialog.showModal();
    passwordInput.focus();
  });
})();
