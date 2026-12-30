const statusLabel = document.querySelector("#service-status");
const uptimeLabel = document.querySelector("#service-uptime");
const versionLabel = document.querySelector("#snort-version");
const statusMessage = document.querySelector("#service-message");
const refreshButton = document.querySelector("#refresh-status");
const startButton = document.querySelector("#start-service");
const stopButton = document.querySelector("#stop-service");
const restartButton = document.querySelector("#restart-service");
const guiMessage = document.querySelector("#gui-message");
const publicIpForm = document.querySelector("#public-ip-form");
const publicIpInput = document.querySelector("#public-ip-input");
const publicIpMessage = document.querySelector("#public-ip-message");
const customIpList = document.querySelector("#custom-ip-list");
const serviceHostIps = document.querySelector("#service-host-ips");
let serviceUptimeSeconds = null;
let serviceUptimeLoadedAt = 0;

async function loadPublicIp() {
  try {
    const response = await apiFetch("/api/host");
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    renderServiceHostLinks(data.links);
    renderRemoteAccess(data.remote);
    renderCustomIps(data.customIps || (data.customIp ? [data.customIp] : []));
  } catch (error) {
    publicIpMessage.textContent = `Unable to load saved address: ${error.message}`;
    renderRemoteAccess({ problem: `Unable to check the connection: ${error.message}` });
    serviceHostIps.replaceChildren();
    const item = document.createElement("li");
    item.textContent = `Unable to load device IP addresses: ${error.message}`;
    serviceHostIps.appendChild(item);
  }
}

function renderRemoteAccess(remote) {
  const url = remote?.url || "";
  const link = document.querySelector("#remote-link");
  const problem = document.querySelector("#remote-problem");
  document.querySelector("#remote-ready").hidden = !url;
  problem.hidden = Boolean(url);
  problem.textContent = url ? "" : remote?.problem || "Restart the GUI to see the address for other devices.";
  if (!url) return;
  link.href = url;
  link.textContent = url;
  document.querySelector("#remote-qr").src = "remote-qr.svg";
}

document.querySelector("#copy-remote-link").addEventListener("click", async (event) => {
  const button = event.target;
  try {
    await navigator.clipboard.writeText(document.querySelector("#remote-link").href);
    button.textContent = "Copied";
  } catch {
    button.textContent = "Copy did not work. Select the address instead.";
  }
  setTimeout(() => { button.textContent = "Copy address"; }, 2000);
});

function renderServiceHostLinks(links) {
  serviceHostIps.replaceChildren();
  if (!links.length) {
    const item = document.createElement("li");
    item.textContent = NO_HOST_LINKS;
    serviceHostIps.appendChild(item);
    return;
  }
  links.forEach((url) => {
    const item = document.createElement("li");
    const kind = document.createElement("strong");
    kind.textContent = addressKind(url);
    const address = hostLink(url);
    address.className = "service-host-address";
    item.append(kind, address);
    serviceHostIps.appendChild(item);
  });
}

function renderCustomIps(addresses) {
  customIpList.replaceChildren();
  if (!addresses.length) {
    const empty = document.createElement("li");
    empty.className = "muted";
    empty.textContent = "No connection addresses saved.";
    customIpList.appendChild(empty);
    return;
  }
  addresses.forEach((address) => {
    const item = document.createElement("li");
    const value = document.createElement("span");
    value.textContent = address;
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "ghost small";
    remove.textContent = "Remove";
    remove.dataset.address = address;
    item.append(value, remove);
    customIpList.appendChild(item);
  });
}

async function changeCustomIp(address, action) {
  publicIpMessage.textContent = action === "add" ? "Saving address..." : `Removing ${address}...`;
  try {
    const response = await apiFetch("/api/host/public-address", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address, action }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const message = data.error || (response.status === 404
        ? "The GUI backend needs to be restarted before it can manage custom IPs."
        : `Server error (${response.status}).`);
      throw new Error(message);
    }
    publicIpMessage.textContent = data.message;
    renderCustomIps(data.customIps || []);
    return true;
  } catch (error) {
    publicIpMessage.textContent = `Address error: ${error.message}`;
    return false;
  }
}

publicIpForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const address = publicIpInput.value.trim();
  if (!address) {
    publicIpMessage.textContent = "Enter a Tailscale IP, MagicDNS hostname, or its HTTPS link.";
    return;
  }
  if (await changeCustomIp(address, "add")) publicIpInput.value = "";
});

customIpList.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-address]");
  if (button) changeCustomIp(button.dataset.address, "remove");
});

function setStatus(text) {
  const normalized = (text || "unknown").toLowerCase();
  statusLabel.textContent = normalized;
  statusLabel.classList.remove("good", "bad", "unknown");
  if (normalized === "active") {
    statusLabel.classList.add("good");
    return;
  }
  if (normalized === "inactive" || normalized === "failed") {
    statusLabel.classList.add("bad");
    return;
  }
  statusLabel.classList.add("unknown");
}

function renderUptime() {
  if (serviceUptimeSeconds === null) {
    uptimeLabel.textContent = "—";
    return;
  }
  const elapsed = Math.max(0, Math.floor((Date.now() - serviceUptimeLoadedAt) / 1000));
  const totalMinutes = Math.floor((serviceUptimeSeconds + elapsed) / 60);
  const days = Math.floor(totalMinutes / 1440);
  const hours = Math.floor((totalMinutes % 1440) / 60);
  const minutes = totalMinutes % 60;
  uptimeLabel.textContent = `${days} ${days === 1 ? "day" : "days"} ${String(hours).padStart(2, "0")} hours ${String(minutes).padStart(2, "0")} minutes`;
}

async function loadStatus() {
  statusMessage.textContent = "Loading status...";
  try {
    const response = await apiFetch("/api/service/status");
    if (!response.ok) {
      throw new Error(`Server error (${response.status})`);
    }
    const data = await response.json();
    setStatus(data.status || "unknown");
    serviceUptimeSeconds = data.status === "active" && Number.isFinite(data.uptimeSeconds)
      ? data.uptimeSeconds
      : null;
    serviceUptimeLoadedAt = Date.now();
    renderUptime();
    versionLabel.textContent = data.snortVersion ? `Snort ${data.snortVersion}` : "Unknown";
    statusMessage.textContent = data.message || "Status loaded.";
  } catch (error) {
    setStatus("unknown");
    serviceUptimeSeconds = null;
    renderUptime();
    versionLabel.textContent = "—";
    statusMessage.textContent = `Status error: ${error.message}`;
  }
}

async function turnOffGui() {
  if (!window.confirm("Turn off the Snort GUI backend? You will need to use the desktop launcher to open it again.")) return;
  const credentials = await window.requestAdminVerification("Turn off Snort GUI");
  if (!credentials) return;
  guiMessage.textContent = "Verifying Ubuntu password and authenticator code...";
  try {
    const response = await apiFetch("/api/gui/stop", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(credentials),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || data.ok === false) throw new Error(data.message || `Server error (${response.status}).`);
    guiMessage.textContent = data.message || "The GUI is shutting down.";
  } catch (error) {
    guiMessage.textContent = `Request error: ${error.message}`;
  } finally {
    credentials.adminPassword = "";
    credentials.code = "";
  }
}

async function waitForGui() {
  for (let attempt = 0; attempt < 30; attempt += 1) {
    await new Promise((resolve) => { setTimeout(resolve, 2000); });
    try {
      // A restart ends every session, so an old session means the old backend.
      const status = await (await apiFetch("/auth/status")).json();
      if (status.authenticated === false) {
        window.location.replace("login.html");
        return;
      }
    } catch {
      // The backend is still starting.
    }
  }
  guiMessage.textContent = "The GUI has not come back yet. Reload this page, or start it on the Snort computer.";
}

async function restartGui() {
  const credentials = await window.requestAdminVerification("Restart Snort GUI");
  if (!credentials) return;
  guiMessage.textContent = "Verifying Ubuntu password and authenticator code...";
  try {
    const response = await apiFetch("/api/gui/restart", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(credentials),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || data.ok === false) throw new Error(data.message || `Server error (${response.status}).`);
    guiMessage.textContent = `${data.message || "Restarting the GUI backend."} You will need to sign in again.`;
    waitForGui();
  } catch (error) {
    guiMessage.textContent = `Restart error: ${error.message}`;
  } finally {
    credentials.adminPassword = "";
    credentials.code = "";
  }
}

async function sendAction(action) {
  const title = action.charAt(0).toUpperCase() + action.slice(1);
  const credentials = await window.requestAdminVerification(`${title} Snort service`);
  if (!credentials) return;
  statusMessage.textContent = "Verifying Ubuntu password and authenticator code...";
  try {
    const response = await apiFetch(`/api/service/${action}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(credentials),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || data.ok === false) throw new Error(data.message || `Server error (${response.status}).`);
    const commandMessage = data.message || "Command completed.";
    await loadStatus();
    statusMessage.textContent = `${commandMessage} Current Snort state: ${statusLabel.textContent}.`;
  } catch (error) {
    statusMessage.textContent = `Command error: ${error.message}`;
  } finally {
    credentials.adminPassword = "";
    credentials.code = "";
  }
}

refreshButton.addEventListener("click", loadStatus);
startButton.addEventListener("click", () => sendAction("start"));
stopButton.addEventListener("click", () => sendAction("stop"));
restartButton.addEventListener("click", () => sendAction("restart"));
document.querySelector("#stop-gui").addEventListener("click", turnOffGui);
document.querySelector("#restart-gui").addEventListener("click", restartGui);

loadStatus();
loadPublicIp();
setInterval(renderUptime, 60_000);
