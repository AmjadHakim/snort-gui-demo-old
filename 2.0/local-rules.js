const editor = document.querySelector("#local-rules-editor");
const status = document.querySelector("#manager-status");
const saveButton = document.querySelector("#save-rules");
const reloadButton = document.querySelector("#reload-rules");
const rulesDirectory = document.querySelector("#rules-directory");

async function loadRules() {
  status.textContent = "Loading local.rules...";
  try {
    const [rulesResponse, configResponse] = await Promise.all([
      apiFetch("/api.php?endpoint=rule&name=local.rules", { cache: "no-store" }),
      apiFetch("/api/config", { cache: "no-store" }),
    ]);
    const rulesData = await rulesResponse.json();
    const configData = configResponse.ok ? await configResponse.json() : {};
    rulesDirectory.textContent = configData.rulesDir || "/etc/snort/rules";
    if (!rulesResponse.ok && rulesResponse.status !== 404) {
      throw new Error(rulesData.error || `Server error (${rulesResponse.status})`);
    }
    editor.value = rulesResponse.status === 404 ? "" : (rulesData.content || "");
    editor.readOnly = false;
    status.textContent = rulesResponse.status === 404
      ? "local.rules does not exist yet. Enter rules and save to create it."
      : "Loaded local.rules. Edit the text below and save when ready.";
  } catch (error) {
    status.textContent = `Could not open local.rules: ${error.message}`;
  }
}

async function saveRules() {
  saveButton.disabled = true;
  const credentials = await window.requestAdminVerification("Save local.rules");
  if (!credentials) {
    saveButton.disabled = false;
    return;
  }
  status.textContent = "Verifying administrator password and authenticator code...";
  try {
    const response = await apiFetch("/api.php?endpoint=rule&name=local.rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: editor.value, ...credentials }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    status.textContent = data.message || "Saved local.rules.";
  } catch (error) {
    status.textContent = `Could not save local.rules: ${error.message}`;
  } finally {
    credentials.adminPassword = "";
    credentials.code = "";
    saveButton.disabled = false;
  }
}

saveButton.addEventListener("click", saveRules);
reloadButton.addEventListener("click", loadRules);
editor.addEventListener("keydown", (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "s") {
    event.preventDefault();
    saveRules();
    return;
  }
  if (event.key === "Tab" && !editor.readOnly) {
    event.preventDefault();
    const start = editor.selectionStart;
    const end = editor.selectionEnd;
    editor.setRangeText("\t", start, end, "end");
  }
});
loadRules();
