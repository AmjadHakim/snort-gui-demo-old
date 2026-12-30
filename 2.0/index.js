const hostIps = document.querySelector("#host-ips");
const refreshHostButton = document.querySelector("#refresh-host");

function renderList(target, items, emptyText) {
  target.innerHTML = "";
  if (!items.length) {
    const item = document.createElement("li");
    item.textContent = emptyText;
    target.appendChild(item);
    return;
  }
  items.forEach((text) => {
    const item = document.createElement("li");
    item.textContent = text;
    target.appendChild(item);
  });
}

function renderHostAddresses(target, ips, port) {
  target.innerHTML = "";
  if (!ips.length) {
    renderList(target, [], "No IP addresses detected.");
    return;
  }

  const item = document.createElement("li");
  item.className = "host-address-entry";
  const title = document.createElement("strong");
  title.textContent = "This device";
  item.appendChild(title);

  const addresses = document.createElement("div");
  addresses.className = "host-addresses";
  ips.forEach((ip) => {
    const isIpv6 = ip.includes(":");
    const family = document.createElement("span");
    family.className = "host-address-family";
    family.textContent = isIpv6 ? "IPv6" : "IPv4";

    const note = document.createElement("span");
    note.textContent = `${ip} (local service only; remote access requires Tailscale HTTPS)`;

    const row = document.createElement("div");
    row.className = "host-address-row";
    row.append(family, note);
    addresses.appendChild(row);
  });

  item.appendChild(addresses);
  target.appendChild(item);
}

async function loadHost() {
  try {
    const response = await apiFetch("/api/host");
    if (!response.ok) {
      throw new Error(`Server error (${response.status})`);
    }
    const data = await response.json();
    renderHostAddresses(hostIps, data.ips || [], data.port || 8000);
  } catch (error) {
    renderList(hostIps, [], `Unable to load IPs: ${error.message}`);
  }
}

refreshHostButton.addEventListener("click", loadHost);
loadHost();
