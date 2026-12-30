const find = (selector) => document.querySelector(selector);
const pcList = find("#watched-list");
const pcError = find("#watched-error");
const activityPanel = find("#watched-activity");
const activityRows = find("#activity-rows");
const form = find("#watched-form");
const formError = find("#form-error");
const nameField = find("#pc-name");
const macField = find("#pc-mac");
const ipField = find("#pc-ip");

let pcs = [];
let shownPcs = "";
let shownDevices = "";
let shownActivity = "";
let openPc = null; // The PC whose activity is on screen.
let editedPc = null; // The PC in the form, or null when a new one is added.

function element(tag, text = "", className = "") {
  const item = document.createElement(tag);
  item.textContent = text;
  if (className) item.className = className;
  return item;
}

function actionButton(label, action) {
  const button = element("button", label, "ghost small");
  button.type = "button";
  button.addEventListener("click", action);
  return button;
}

const timeText = (seconds) => new Date(seconds * 1000).toLocaleString();

async function readJson(url, options) {
  const response = await apiFetch(url, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
  return data;
}

function sendChange(action, payload) {
  return readJson(`/api/watched/${action}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
  });
}

// For the buttons on a card. The form shows its own errors.
async function changePc(action, payload) {
  pcError.hidden = true;
  try {
    await sendChange(action, payload);
  } catch (error) {
    pcError.textContent = error.message;
    pcError.hidden = false;
  }
  await loadPcs();
}

function conflictText(pc, conflict) {
  return conflict.kind === "taken"
    ? `${conflict.ip} is bound to this PC, but ${conflict.mac} used it.`
    : `This PC used ${conflict.ip} instead of ${pc.bound}.`;
}

function pcCard(pc) {
  const card = element("li", "", `watched-pc${pc.conflicts.length ? " conflict" : ""}`);
  const heading = element("div", "", "panel-header");
  heading.append(element("h3", pc.name));
  if (pc.high) heading.append(element("span", `${pc.high.toLocaleString()} high`, "status-pill bad"));

  const current = pc.addresses.filter((item) => item.current).map((item) => item.ip);
  const earlier = pc.addresses.filter((item) => !item.current).map((item) => item.ip);
  const facts = element("div", "", "alert-facts");
  [
    ["MAC address", pc.mac || "Not known"],
    ["IP address now", current.join(", ") || "Not seen in the last hour"],
    ["Bound IP address", pc.mac ? pc.bound || "None" : "Needs a MAC address"],
    ["Last seen", pc.lastSeen ? timeText(pc.lastSeen) : "Not yet"],
    ["Warnings, 24 hours", pc.warnings.toLocaleString()],
    ["Website lookups, 24 hours", pc.lookups.toLocaleString()],
    ...(earlier.length ? [["Earlier IP addresses", earlier.join(", ")]] : []),
  ].forEach(([label, value]) => {
    const fact = document.createElement("span");
    fact.append(element("small", label), element("strong", value));
    facts.append(fact);
  });
  card.append(heading, facts);

  if (pc.conflicts.length) {
    const warnings = element("ul", "", "watched-conflicts");
    warnings.append(...pc.conflicts.map((conflict) => element("li", `${conflictText(pc, conflict)} Last seen ${timeText(conflict.last)}.`)));
    card.append(warnings);
  }

  const actions = element("div", "", "panel-actions");
  actions.append(actionButton("Show activity", () => showActivity(pc)));
  const adminActions = [actionButton("Change", () => editPc(pc)), actionButton("Remove", () => {
    if (!window.confirm(`Stop watching ${pc.name}? Its stored website lookups are deleted. The Snort alerts stay.`)) return;
    if (openPc?.id === pc.id) closeActivity();
    if (editedPc?.id === pc.id) resetForm();
    changePc("remove", { id: pc.id });
  })];
  if (pc.conflicts.length) adminActions.unshift(actionButton("Clear warnings", () => changePc("clear", { id: pc.id })));
  adminActions.forEach((button) => button.classList.add("admin-only"));
  actions.append(...adminActions);
  card.append(actions);
  return card;
}

function deviceRow(device) {
  const row = document.createElement("li");
  const vendor = device.vendor === "Unknown" ? "" : ` (${device.vendor})`;
  row.append(element("span", `${device.mac}${vendor}: ${device.ips.join(", ")}`), actionButton("Choose", () => {
    resetForm();
    macField.value = device.mac;
    // Filled in as a suggestion. Clearing the field leaves the PC without a binding.
    ipField.value = device.ips.find((ip) => !ip.includes(":")) || "";
    nameField.focus();
  }));
  return row;
}

async function loadPcs() {
  try {
    const data = await readJson("/api/watched");
    pcs = data.pcs;
    find("#watched-status").textContent = pcs.length
      ? `Watching ${pcs.length} PC${pcs.length === 1 ? "" : "s"}. Their website lookups are kept for ${data.lookupDays} days.`
      : "No PC is watched yet.";
    // Redraw only on a change, so a refresh does not take the focus off a button.
    const current = JSON.stringify(pcs);
    if (current !== shownPcs) {
      shownPcs = current;
      pcList.replaceChildren(...pcs.map(pcCard));
    }
    if (openPc) {
      // The PC can be renamed or removed while its activity is on screen, also by somebody else.
      openPc = pcs.find((pc) => pc.id === openPc.id) || null;
      if (openPc) find("#activity-title").textContent = `Activity of ${openPc.name}`;
      else closeActivity();
    }
    find("#device-status").textContent = data.devices.length
      ? "Newest first. Choose one to fill in the form."
      : "No other device was seen yet. They appear here when they send something on this network.";
    const devices = JSON.stringify(data.devices.map(({ last, ...rest }) => rest));
    if (devices !== shownDevices) {
      shownDevices = devices;
      find("#device-list").replaceChildren(...data.devices.map(deviceRow));
    }
  } catch (error) {
    find("#watched-status").textContent = `Could not load the list: ${error.message} Trying again automatically.`;
  }
}

// Activity of one PC -------------------------------------------------------

function showActivity(pc) {
  openPc = pc;
  shownActivity = "";
  activityRows.replaceChildren();
  find("#activity-title").textContent = `Activity of ${pc.name}`;
  activityPanel.hidden = false;
  activityPanel.scrollIntoView({ block: "start" });
  loadActivity();
}

function closeActivity() {
  openPc = null;
  activityPanel.hidden = true;
}

const severityNames = { 0: "Low", 1: "High", 2: "Medium", 3: "Low", 4: "Informational" };

function activityItems(data) {
  return [
    ...data.alerts.map((alert) => ({
      kind: alert.normal ? "normal" : "warning",
      last: alert.last, what: alert.message || `Rule ${alert.sid}`,
      type: alert.normal ? "Normal activity" : `${severityNames[alert.priority] || "Unassigned"} warning`,
      route: `${alert.src} → ${alert.dst} (${alert.protocol})`, count: alert.count, high: alert.priority === 1,
    })),
    ...data.websites.map((website) => ({
      kind: "website", last: website.last, what: website.domain,
      type: website.reason ? `Suspicious lookup: ${website.reason}` : "Website lookup", route: "—", count: website.count,
      high: Boolean(website.reason),
    })),
  ].sort((a, b) => b.last - a.last);
}

function activityRow(item) {
  const row = element("tr", "", item.high ? "activity-failed" : "");
  [["Last time", timeText(item.last)], ["What", item.what], ["Type", item.type], ["From and to", item.route],
    ["Count", item.count.toLocaleString()]].forEach(([label, value]) => {
    const cell = element("td", value);
    cell.dataset.label = label;
    row.append(cell);
  });
  return row;
}

async function loadActivity() {
  if (!openPc) return;
  const kind = find("#activity-kind").value;
  const request = `/api/watched/pc?id=${openPc.id}&hours=${find("#activity-hours").value}`;
  const wanted = `${request}&${kind}`;
  activityPanel.dataset.wanted = wanted;
  try {
    const data = await readJson(request);
    if (activityPanel.dataset.wanted !== wanted) return; // Another PC or filter was chosen while waiting.
    const items = activityItems(data).filter((item) => kind === "all" || item.kind === kind);
    const cut = data.alerts.length >= data.limit || data.websites.length >= data.limit;
    find("#activity-status").textContent = items.length
      ? `${items.length.toLocaleString()} rows, newest first.${cut ? " There is more than fits here. Choose a shorter time." : ""}`
      : "Nothing was seen in this time.";
    const current = wanted + JSON.stringify(items);
    if (current === shownActivity) return;
    shownActivity = current;
    activityRows.replaceChildren(...items.map(activityRow));
  } catch (error) {
    if (activityPanel.dataset.wanted === wanted) find("#activity-status").textContent = `Could not load the activity: ${error.message}`;
  }
}

find("#activity-close").addEventListener("click", closeActivity);
find("#activity-hours").addEventListener("change", loadActivity);
find("#activity-kind").addEventListener("change", loadActivity);

// Adding and changing ------------------------------------------------------

function resetForm() {
  editedPc = null;
  form.reset();
  formError.hidden = true;
  macField.disabled = false;
  ipField.disabled = false;
  find("#form-title").textContent = "Add a PC";
  find("#form-save").textContent = "Watch this PC";
  find("#form-cancel").hidden = true;
  find("#device-choice").hidden = false;
}

function editPc(pc) {
  resetForm();
  editedPc = pc;
  nameField.value = pc.name;
  macField.value = pc.mac;
  ipField.value = pc.bound;
  // The stored activity belongs to this MAC address, or to this IP address when there is no MAC address.
  macField.disabled = true;
  ipField.disabled = !pc.mac;
  find("#form-title").textContent = `Change ${pc.name}`;
  find("#form-save").textContent = "Save";
  find("#form-cancel").hidden = false;
  find("#device-choice").hidden = true;
  find("#watched-edit").scrollIntoView({ block: "start" });
  nameField.focus();
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const save = find("#form-save");
  formError.hidden = true;
  save.disabled = true;
  try {
    const values = { name: nameField.value, ip: ipField.value };
    if (editedPc) await sendChange("change", { id: editedPc.id, ...values });
    else await sendChange("add", { mac: macField.value, ...values });
    resetForm();
    await loadPcs();
  } catch (error) {
    formError.textContent = error.message;
    formError.hidden = false;
  } finally {
    save.disabled = false;
  }
});
find("#form-cancel").addEventListener("click", resetForm);

startPolling(() => Promise.all([loadPcs(), loadActivity()]), 10_000);
