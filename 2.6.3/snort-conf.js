const editor = document.querySelector("#config-editor");
const editorArea = document.querySelector("#config-editor-area");
const status = document.querySelector("#config-status");
const openButton = document.querySelector("#open-config");
const saveButton = document.querySelector("#save-config");
const findButtons = document.querySelectorAll("[data-find]");
// The text last opened or saved; null until the file is open.
let savedContent = null;
// Lets the server refuse a save when someone else changed the file meanwhile.
let version = "";
let busy = false;

const hasUnsavedEdits = () => savedContent !== null && editor.value !== savedContent;

function update() {
  const open = savedContent !== null;
  editorArea.hidden = !open;
  editor.readOnly = busy;
  openButton.disabled = busy;
  openButton.textContent = open ? "Reload" : "Open snort.lua";
  saveButton.disabled = busy || !hasUnsavedEdits();
  findButtons.forEach((button) => { button.disabled = !open; });
}

async function request(action, path, waiting, payload = {}) {
  const credentials = await window.requestAdminVerification(action);
  if (!credentials) return null;
  status.textContent = waiting;
  try {
    const response = await apiFetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...payload, ...credentials }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    return data;
  } finally {
    credentials.adminPassword = "";
    credentials.code = "";
  }
}

async function run(task) {
  if (busy) return;
  busy = true;
  update();
  try {
    await task();
  } catch (error) {
    status.textContent = error.message;
  } finally {
    busy = false;
    update();
  }
}

async function openConfig() {
  if (hasUnsavedEdits() && !window.confirm("Reload snort.lua and lose your unsaved edits?")) return;
  const data = await request("Open snort.lua", "/api/config/open", "Opening snort.lua...");
  if (!data) return;
  if (!data.ok) throw new Error(data.message);
  editor.value = data.content;
  savedContent = editor.value;
  version = data.version;
  status.textContent = "snort.lua is open. Change it below, then save.";
}

async function saveConfig() {
  if (!hasUnsavedEdits()) return;
  if (!editor.value.trim()) throw new Error("The configuration is empty, so nothing was saved.");
  const content = editor.value;
  const data = await request("Save snort.lua", "/api/config/save", "Testing the configuration with Snort. This can take a minute...",
    { content, version });
  if (!data) return;
  // Snort can fail to restart after the file was already replaced.
  if (data.saved) {
    savedContent = content;
    version = data.version;
  }
  status.textContent = data.message;
}

function findLine(pattern) {
  const lines = editor.value.split("\n");
  const active = lines.findIndex((line) => new RegExp(`^\\s*${pattern}`).test(line));
  const index = active !== -1 ? active : lines.findIndex((line) => new RegExp(`^[\\s#-]*${pattern}`).test(line));
  if (index === -1) {
    status.textContent = "Your file does not have this line yet. You can add it.";
    status.scrollIntoView({ block: "center" });
    return;
  }
  const start = lines.slice(0, index).reduce((total, line) => total + line.length + 1, 0);
  editor.focus({ preventScroll: true });
  editor.setSelectionRange(start, start + lines[index].length);
  // The browser does not reliably scroll a text box to its selection.
  editor.scrollTop = Math.max(0, (index - 4) * parseFloat(getComputedStyle(editor).lineHeight));
  editor.scrollLeft = 0;
  editor.scrollIntoView({ block: "center" });
  status.textContent = `Line ${index + 1} is selected.${active === -1 ? " It is switched off." : ""}`;
}

openButton.addEventListener("click", () => run(openConfig));
saveButton.addEventListener("click", () => run(saveConfig));
editor.addEventListener("input", update);
editor.addEventListener("keydown", (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "s") {
    event.preventDefault();
    run(saveConfig);
  }
});
findButtons.forEach((button) => button.addEventListener("click", () => findLine(button.dataset.find)));
document.querySelector("#copy-example").addEventListener("click", async (event) => {
  const example = document.querySelector("#example-config");
  try {
    await navigator.clipboard.writeText(example.textContent);
    event.target.textContent = "Copied";
  } catch {
    window.getSelection().selectAllChildren(example);
    event.target.textContent = "Selected, now copy it";
  }
});
window.addEventListener("beforeunload", (event) => {
  if (!hasUnsavedEdits()) return;
  event.preventDefault();
  // This runs only if the user stays. An ended session also leads here, and its
  // request never finishes, so allow saving again after signing in elsewhere.
  setTimeout(() => {
    busy = false;
    update();
    status.textContent = "Your edits are not saved. If your session ended, sign in from another tab, then save here.";
  }, 0);
});
update();
