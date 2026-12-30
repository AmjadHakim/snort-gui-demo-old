const list = document.querySelector("#admin-list");
const form = document.querySelector("#admin-create-form");
const error = document.querySelector("#admin-error");
const button = document.querySelector("#admin-create-button");

async function readResponse(response) {
  const body = await response.text();
  try {
    return body ? JSON.parse(body) : {};
  } catch {
    throw new Error(`The GUI server returned a non-JSON response (${response.status}). Restart it with ./start_stop_server.sh and try again.`);
  }
}

async function loadAdmins() {
  try {
    const response = await apiFetch("/api/admins", { cache: "no-store" });
    const data = await readResponse(response);
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    list.replaceChildren();
    for (const admin of data.admins || []) {
      const row = document.createElement("li");
      const label = document.createElement("span");
      label.textContent = `${admin.username}${admin.mustSetup ? " — setup required" : " — active"}`;
      row.appendChild(label);
      if (admin.mustSetup) {
        const setup = document.createElement("button");
        setup.type = "button";
        setup.className = "ghost small";
        setup.textContent = "Set up";
        setup.addEventListener("click", () => prepareAdminSetup(admin.username));
        row.appendChild(setup);
      }
      if (admin.username !== data.currentUsername && (data.admins || []).length > 1) {
        const remove = document.createElement("button");
        remove.type = "button";
        remove.className = "ghost small";
        remove.textContent = "Remove";
        remove.addEventListener("click", () => removeAdmin(admin.username));
        row.appendChild(remove);
      }
      list.appendChild(row);
    }
  } catch (err) {
    list.replaceChildren();
    const row = document.createElement("li");
    row.textContent = `Could not load admin accounts: ${err.message}`;
    list.appendChild(row);
  }
}

async function prepareAdminSetup(username) {
  if (!window.confirm(`Generate fresh temporary credentials for ${username}?`)) return;
  const code = window.prompt("Enter your current six-digit authenticator code:");
  if (!code) return;
  error.hidden = true;
  try {
    const response = await apiFetch("/api/admins/setup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, code: code.trim() }),
    });
    const data = await readResponse(response);
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    document.querySelector("#generated-username").textContent = data.username;
    document.querySelector("#generated-password").textContent = data.temporaryPassword;
    document.querySelector("#generated-credentials").hidden = false;
  } catch (err) {
    error.textContent = err.message;
    error.hidden = false;
  }
}

async function removeAdmin(username) {
  if (!window.confirm(`Remove admin account ${username}? They will lose access immediately.`)) return;
  const code = window.prompt("Enter your current six-digit authenticator code to confirm:");
  if (!code) return;
  error.hidden = true;
  try {
    const response = await apiFetch("/api/admins/remove", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, code: code.trim() }),
    });
    const data = await readResponse(response);
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    await loadAdmins();
  } catch (err) {
    error.textContent = err.message;
    error.hidden = false;
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const code = window.prompt("Enter your current six-digit authenticator code to create this account:");
  if (!code) return;
  error.hidden = true;
  button.disabled = true;
  try {
    const response = await apiFetch("/api/admins", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: document.querySelector("#admin-name-start").value.trim(), code: code.trim() }),
    });
    const data = await readResponse(response);
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    document.querySelector("#generated-username").textContent = data.username;
    document.querySelector("#generated-password").textContent = data.temporaryPassword;
    document.querySelector("#generated-credentials").hidden = false;
    await loadAdmins();
  } catch (err) {
    error.textContent = err.message;
    error.hidden = false;
  } finally {
    button.disabled = false;
  }
});

loadAdmins();
