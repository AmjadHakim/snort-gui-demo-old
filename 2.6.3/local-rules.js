const editor = document.querySelector("#local-rules-editor");
const status = document.querySelector("#manager-status");
const saveButton = document.querySelector("#save-rules");
const reloadButton = document.querySelector("#reload-rules");
const rulesDirectory = document.querySelector("#rules-directory");
// The text last loaded or saved; null until a load succeeds. Nothing can be saved
// before that, so a failed load cannot replace the rules with an empty file.
let savedContent = null;
// Lets the server refuse a save when someone else changed the file meanwhile.
let version = "";
let saving = false;

const blockForm = document.querySelector("#block-form");
const blockInput = document.querySelector("#block-input");
const blockEntries = document.querySelector("#block-entries");
const blockState = document.querySelector("#block-state");
const blockMessage = document.querySelector("#block-message");
const saveBlocks = document.querySelector("#save-blocks");
const undoBlocks = document.querySelector("#undo-blocks");
const blockAdult = document.querySelector("#block-adult");
// The list as Snort uses it now, or null until it is loaded, and the list with the changes made here.
let savedBlocks = null;
let blocks = [];
let blocksVersion = "";
let adultSites = [];

const ruleList = document.querySelector("#rule-list");
const ruleSearch = document.querySelector("#rule-search");
const ruleCount = document.querySelector("#rule-count");
const switchMessage = document.querySelector("#switch-message");
const saveSwitches = document.querySelector("#save-switches");
const undoSwitches = document.querySelector("#undo-switches");
// A complete rule on one line, with "#" in front when it is off. Rules over several lines are only in the text.
const RULE_LINE = /^(\s*)(#[#\s]*)?((?:alert|log|pass|drop|reject|sdrop|block)\s[^(]*\(.*\bsid\s*:\s*(\d+)\s*;.*\)\s*)$/;
const LIST_START = "# --- Block list.";
const LIST_END = "# --- End of the block list ---";

const hasUnsavedEdits = () => savedContent !== null && editor.value !== savedContent;

// Return the rules in this text by number. The restricted websites are left out, because they have their own list.
function readRules(text) {
  const rules = new Map();
  let position = 0;
  let restricted = false;
  let continued = false;
  text.split("\n").forEach((line) => {
    if (line.startsWith(LIST_START)) restricted = true;
    const match = !restricted && !continued && line.match(RULE_LINE);
    if (match) {
      const [, space, mark = "", rule, sid] = match;
      const message = (rule.match(/\bmsg\s*:\s*"((?:[^"\\]|\\.)*)"/) || [])[1] || "Rule without a name";
      const gid = (rule.match(/\bgid\s*:\s*(\d+)/) || [])[1] || "1";
      const [, group, name] = message.match(/^(.+?) - (.+)$/) || [null, "Other", message];
      const key = `${gid}:${sid}`;
      // An old copy is often kept as a comment beside the rule in use.
      if (!rules.has(key) || !rules.get(key).on) {
        rules.set(key, { key, sid, group, name, on: !mark, start: position + space.length, markLength: mark.length });
      }
    }
    if (line.startsWith(LIST_END)) restricted = false;
    continued = line.trimEnd().endsWith("\\");
    position += line.length + 1;
  });
  return rules;
}

function switchRule(key, on) {
  const rule = readRules(editor.value).get(key);
  if (!rule || rule.on === on) return;
  editor.setRangeText(on ? "" : "# ", rule.start, rule.start + (on ? rule.markLength : 0), "preserve");
}

// The rules whose switch differs from the saved file.
function switchedRules() {
  const saved = readRules(savedContent || "");
  return [...readRules(editor.value).values()].filter((rule) => saved.has(rule.key) && saved.get(rule.key).on !== rule.on);
}

function updateSwitchButtons() {
  const count = switchedRules().length;
  undoSwitches.disabled = saving || !count;
  saveSwitches.disabled = saving || !hasUnsavedEdits();
  if (count) switchMessage.textContent = `${count} ${count === 1 ? "rule changes" : "rules change"} after saving.`;
  else if (/after saving\.$/.test(switchMessage.textContent)) switchMessage.textContent = "";
}

function showRules() {
  const rules = [...readRules(editor.value).values()];
  const search = ruleSearch.value.trim().toLowerCase();
  const shown = rules.filter((rule) => `${rule.group} - ${rule.name} ${rule.sid}`.toLowerCase().includes(search));
  const groups = new Map();
  shown.forEach((rule) => groups.set(rule.group, [...(groups.get(rule.group) || []), rule]));
  const showCount = () => {
    const present = [...readRules(editor.value).values()];
    ruleCount.textContent = savedContent === null ? "The rules are not loaded."
      : `${present.filter((rule) => rule.on).length} of ${present.length} rules are on.${search ? ` ${shown.length} found.` : ""}`;
  };
  ruleList.replaceChildren(...[...groups].map(([group, members]) => {
    const section = document.createElement("section");
    const heading = document.createElement("h3");
    heading.textContent = group;
    const list = document.createElement("ul");
    list.className = "custom-ip-list";
    list.append(...members.map((rule) => {
      const item = document.createElement("li");
      const label = document.createElement("label");
      const input = document.createElement("input");
      input.type = "checkbox";
      input.setAttribute("role", "switch");
      input.checked = rule.on;
      input.disabled = saving || savedContent === null;
      const name = document.createElement("span");
      name.textContent = rule.name;
      const sid = document.createElement("span");
      sid.className = "muted";
      sid.textContent = `SID ${rule.sid}`;
      input.addEventListener("change", () => {
        switchRule(rule.key, input.checked);
        showCount();
        updateSwitchButtons();
      });
      label.append(input, name, sid);
      item.append(label);
      return item;
    }));
    section.append(heading, list);
    return section;
  }));
  showCount();
  updateSwitchButtons();
}

function updateEditor() {
  editor.readOnly = savedContent === null;
  saveButton.disabled = saving || savedContent === null;
  // The old file must not appear in the editor while the new one is being saved.
  reloadButton.disabled = saving;
  showRules();
  updateBlocks();
}

const blocksChanged = () => savedBlocks !== null && [...blocks].sort().join() !== [...savedBlocks].sort().join();

// The server checks the entry again. This finds a typing mistake before the password and code are asked.
function isAddress(entry) {
  const [address, prefix, more] = entry.split("/");
  const isIpv6 = address.includes(":");
  if (more !== undefined || (prefix !== undefined
    && !(/^\d{1,3}$/.test(prefix) && prefix >= (isIpv6 ? 16 : 8) && prefix <= (isIpv6 ? 128 : 32)))) return false;
  if (!isIpv6) return /^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(address) && address.split(".").every((part) => part <= 255);
  try {
    return /^[0-9a-f:.]+$/.test(address) && Boolean(new URL(`http://[${address}]`));
  } catch {
    return false;
  }
}

function isWebsite(entry) {
  let name = entry;
  try {
    // Names with other letters, such as münchen.de, are looked up in an ASCII form.
    if (/[^\x00-\x7f]/.test(entry)) name = new URL(`http://${entry}`).hostname;
  } catch {
    return false;
  }
  return name.length <= 100 && /^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?!\d+$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/.test(name);
}

function cleanEntry(text) {
  const entry = text.trim().toLowerCase();
  // A wrong range must not turn into the single address in front of the "/".
  if (isAddress(entry) || /^([\d.]+|[0-9a-f:.]*:[0-9a-f:.]*)\/\d+$/.test(entry)) return entry;
  return entry.replace(/^[a-z]+:\/\//, "").split(/[/?#:]/)[0].replace(/^(\*\.|www\.)+/, "").replace(/^\.+|\.+$/g, "");
}

function updateBlocks() {
  const locked = saving || savedBlocks === null;
  saveBlocks.disabled = undoBlocks.disabled = locked || !blocksChanged();
  blockAdult.disabled = locked || adultSites.every((site) => blocks.includes(site));
  blockInput.disabled = blockForm.querySelector("button").disabled = locked;
  const removed = (savedBlocks || []).filter((entry) => !blocks.includes(entry));
  blockEntries.replaceChildren(...[...blocks, ...removed].sort().map((entry) => {
    const item = document.createElement("li");
    const name = document.createElement("span");
    name.textContent = entry;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "ghost small";
    button.disabled = locked;
    const isRemoved = removed.includes(entry);
    if (isRemoved || !savedBlocks.includes(entry)) {
      const note = document.createElement("span");
      note.className = "muted";
      note.textContent = isRemoved ? " will be removed after saving" : " will be added after saving";
      name.append(note);
    }
    button.textContent = isRemoved ? "Keep" : "Remove";
    button.setAttribute("aria-label", `${button.textContent} ${entry}`);
    button.addEventListener("click", () => {
      blocks = isRemoved ? [...blocks, entry] : blocks.filter((other) => other !== entry);
      updateBlocks();
    });
    item.append(name, button);
    return item;
  }));
}

async function loadBlocks() {
  try {
    const response = await apiFetch("/api/blocks", { cache: "no-store" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    savedBlocks = data.entries;
    blocks = [...savedBlocks];
    blocksVersion = data.version;
    adultSites = data.adultSites;
    blockState.textContent = savedBlocks.length
      ? `Snort alerts for ${savedBlocks.length} ${savedBlocks.length === 1 ? "entry" : "entries"}.`
      : "The list is empty.";
  } catch (error) {
    blockState.textContent = `Could not open the list: ${error.message}`;
  }
  updateBlocks();
}

async function saveBlockList() {
  if (saving || !blocksChanged()) return;
  if (hasUnsavedEdits()) {
    blockMessage.textContent = "Save or reload your edits in local.rules below first.";
    return;
  }
  saving = true;
  updateEditor();
  const credentials = await window.requestAdminVerification("Save restricted websites");
  let saved = false;
  if (credentials) {
    blockMessage.textContent = "Checking the password and code, then testing the rules…";
    try {
      const response = await apiFetch("/api/blocks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ entries: blocks, version: blocksVersion, ...credentials }),
      });
      const data = await response.json();
      saved = response.ok || Boolean(data.version);
      if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
      blockMessage.textContent = "Saved. Snort was restarted with the new list.";
    } catch (error) {
      blockMessage.textContent = `Could not save the list: ${error.message}`;
    }
    credentials.adminPassword = "";
    credentials.code = "";
  }
  saving = false;
  // The list is a part of local.rules, so the text below changed too.
  if (saved) {
    savedBlocks = [...blocks];
    await loadRules();
  } else updateEditor();
}

async function loadRules() {
  if ((hasUnsavedEdits() || blocksChanged()) && !window.confirm("Reload local.rules and lose your unsaved edits?")) return;
  status.textContent = "Loading local.rules...";
  try {
    const [rulesResponse, configResponse] = await Promise.all([
      apiFetch("/api.php?endpoint=rule&name=local.rules", { cache: "no-store" }),
      apiFetch("/api/config", { cache: "no-store" }),
    ]);
    const rulesData = await rulesResponse.json();
    const configData = configResponse.ok ? await configResponse.json() : {};
    rulesDirectory.textContent = configData.rulesDir || "/etc/snort3/rules";
    if (!rulesResponse.ok && rulesResponse.status !== 404) {
      throw new Error(rulesData.error || `Server error (${rulesResponse.status})`);
    }
    editor.value = rulesResponse.status === 404 ? "" : (rulesData.content || "");
    savedContent = editor.value;
    version = rulesData.version || "";
    status.textContent = rulesResponse.status === 404
      ? "local.rules does not exist yet. Enter rules and save to create it."
      : "Loaded local.rules. Edit the text below and save when ready.";
  } catch (error) {
    status.textContent = `Could not open local.rules: ${error.message}${savedContent === null ? " Choose Reload to try again." : ""}`;
  }
  await loadBlocks();
  updateEditor();
}

// Rules can be saved in two places on this page, so both show what happened.
function showSaveState(text) {
  status.textContent = text;
  switchMessage.textContent = text;
}

async function saveRules() {
  if (saving || savedContent === null) return;
  if (blocksChanged()) {
    showSaveState("Save or undo your changes to the restricted websites above first.");
    return;
  }
  if (!editor.value.trim()) {
    showSaveState("The rules are empty, so nothing was saved.");
    return;
  }
  saving = true;
  updateEditor();
  const credentials = await window.requestAdminVerification("Save local.rules");
  if (!credentials) {
    saving = false;
    updateEditor();
    return;
  }
  const content = editor.value;
  showSaveState("Verifying administrator password and authenticator code...");
  try {
    const response = await apiFetch("/api.php?endpoint=rule&name=local.rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content, version, ...credentials }),
    });
    const data = await response.json();
    // Also sent with an error, when the file was saved but Snort did not restart.
    if (response.ok || data.version) {
      savedContent = content;
      version = data.version || "";
    }
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    showSaveState(data.message || "Saved local.rules.");
    await loadBlocks();
  } catch (error) {
    showSaveState(`Could not save local.rules: ${error.message}`);
  } finally {
    credentials.adminPassword = "";
    credentials.code = "";
    saving = false;
    updateEditor();
  }
}

blockForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const entry = cleanEntry(blockInput.value);
  if (!isAddress(entry) && !isWebsite(entry)) {
    blockMessage.textContent = "This is not a website or an IP address. Examples: example.com, 203.0.113.9 or 203.0.113.0/24.";
    return;
  }
  blockMessage.textContent = blocks.includes(entry) ? `${entry} is already on the list.` : "";
  if (!blocks.includes(entry)) blocks = [...blocks, entry];
  blockInput.value = "";
  updateBlocks();
});
blockAdult.addEventListener("click", () => {
  blocks = [...new Set([...blocks, ...adultSites])];
  updateBlocks();
});
undoBlocks.addEventListener("click", () => {
  blocks = [...savedBlocks];
  blockMessage.textContent = "";
  updateBlocks();
});
saveBlocks.addEventListener("click", saveBlockList);
saveButton.addEventListener("click", saveRules);
saveSwitches.addEventListener("click", saveRules);
undoSwitches.addEventListener("click", () => {
  switchedRules().forEach((rule) => switchRule(rule.key, !rule.on));
  showRules();
});
ruleSearch.addEventListener("input", showRules);
let typing;
editor.addEventListener("input", () => {
  clearTimeout(typing);
  typing = setTimeout(showRules, 300);
});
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
window.addEventListener("beforeunload", (event) => {
  if (!hasUnsavedEdits() && !blocksChanged()) return;
  event.preventDefault();
  // This runs only if the user stays. An ended session also leads here, and its
  // request never finishes, so allow saving again after signing in elsewhere.
  setTimeout(() => {
    saving = false;
    updateEditor();
    status.textContent = "Your edits are not saved. If your session ended, sign in from another tab, then save here.";
  }, 0);
});
loadRules();
