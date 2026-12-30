const alertList = document.querySelector("#alert-list");
const incidentReportList = document.querySelector("#incident-report-list");
const alertStatus = document.querySelector("#alert-status");
const sourceAlertChart = document.querySelector("#source-alert-chart");
const sourceChartStatus = document.querySelector("#source-chart-status");
const refreshHostButton = document.querySelector("#refresh-host");
const hostIps = document.querySelector("#host-ips");
const activityChart = document.querySelector("#activity-chart");
const protocolChart = document.querySelector("#protocol-chart");
const floodRuleSids = new Set([1000002, 1000003, 1000004]);
const ipTableBodies = {
  ipv4: document.querySelector("#ipv4-table-body"),
  ipv6: document.querySelector("#ipv6-table-body"),
  mixed: document.querySelector("#mixed-table-body"),
};
let alertVersion = "";
let serverClock = { ahead: 0, utcOffsetMinutes: -new Date().getTimezoneOffset() };
let latestParsedAlerts = [];
let latestSourceCounts = [];
const alertFilters = { search: "", severity: "all", protocol: "all", from: "", to: "" };

function severityFor(alert) {
  if (alert.priority === 1) return { key: "high", label: "High" };
  if (alert.priority === 2) return { key: "medium", label: "Medium" };
  if (alert.priority === 3 || alert.priority === 0) return { key: "low", label: "Low" };
  if (alert.priority === 4) return { key: "informational", label: "Informational" };
  return { key: "unassigned", label: "Unassigned" };
}

function endpointParts(endpoint, protocol) {
  // Only TCP and UDP have ports. Without this check ff02::16 looks like port 16.
  if (protocol !== "TCP" && protocol !== "UDP") return { ip: endpoint, port: "Not present" };
  const bracket = endpoint.match(/^\[(.+)\]:(\d+)$/); if (bracket) return { ip: bracket[1], port: bracket[2] };
  const ipv4 = endpoint.match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$/); if (ipv4) return { ip: ipv4[1], port: ipv4[2] };
  const ipv6 = endpoint.match(/^(.+):(\d+)$/); if (ipv6 && ipv6[1].includes(":")) return { ip: ipv6[1], port: ipv6[2] };
  return { ip: endpoint, port: "Not present" };
}

function renderAlerts(alerts) {
  const protocolSelect = document.querySelector("#alert-protocol");
  const protocols = [...new Set(alerts.map((alert) => alert.protocol))].sort();
  const selectedProtocol = alertFilters.protocol;
  // Rebuild only on a change, so a refresh does not close the open menu.
  if (protocolSelect.dataset.protocols !== protocols.join()) {
    protocolSelect.dataset.protocols = protocols.join();
    protocolSelect.replaceChildren(new Option("All protocols", "all"));
    protocols.forEach((protocol) => protocolSelect.add(new Option(protocol, protocol.toLowerCase())));
  }
  if ([...protocolSelect.options].some((option) => option.value === selectedProtocol)) protocolSelect.value = selectedProtocol;
  else alertFilters.protocol = "all";

  const needle = alertFilters.search.trim().toLowerCase();
  const filtered = alerts.filter((alert) => {
    const severity = severityFor(alert);
    const haystack = `${alert.source} ${alert.destination} ${alert.incident.title} ${alert.incident.sid ?? ""} ${alert.signature}`.toLowerCase();
    const date = new Date(alert.timestamp);
    const day = `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")}`;
    return (!needle || haystack.includes(needle))
      && (alertFilters.severity === "all" || severity.key === alertFilters.severity)
      && (alertFilters.protocol === "all" || alert.protocol.toLowerCase() === alertFilters.protocol)
      && (!alertFilters.from || day >= alertFilters.from)
      && (!alertFilters.to || day <= alertFilters.to);
  });
  const groups = new Map();
  filtered.forEach((alert) => {
    const key = `${alert.line.replace(/^\d{1,2}\/\d{1,2}-\d{2}:\d{2}:\d{2}(?:\.\d+)?\s*/, "")}|${alert.source}|${alert.destination}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(alert);
  });
  // Keep the cards that are being read open across a refresh.
  const openCards = new Set([...alertList.querySelectorAll("details[open]")].map((card) => card.dataset.key));
  alertList.replaceChildren();
  if (!filtered.length) {
    const empty = document.createElement("li"); empty.className = "alert-empty";
    empty.textContent = alerts.length ? "No alerts match these filters." : "No alerts yet."; alertList.appendChild(empty);
  }
  [...groups.entries()].reverse().forEach(([key, events]) => {
    const alert = events[0]; const severity = severityFor(alert);
    const card = document.createElement("li"); card.className = `alert-card severity-${severity.key}`;
    const details = document.createElement("details");
    details.dataset.key = key;
    details.open = openCards.has(key);
    const summary = document.createElement("summary");
    const top = document.createElement("div"); top.className = "alert-card-heading";
    const title = document.createElement("h3"); title.textContent = alert.incident.title;
    const badge = document.createElement("span"); badge.className = `severity-badge ${severity.key}`; badge.textContent = severity.label;
    top.append(title, badge);
    if (events.length > 1) { const count = document.createElement("span"); count.className = "occurrence-count"; count.textContent = `${events.length} occurrences`; top.appendChild(count); }
    const explain = document.createElement("p"); explain.className = "alert-explanation"; explain.textContent = alert.incident.explanation;
    const facts = document.createElement("div"); facts.className = "alert-facts";
    [["Time", new Date(alert.timestamp).toLocaleString()], ["Source IP", alert.sourceIp], ["Destination IP", alert.destinationIp], ["Protocol", alert.protocol]].forEach(([label, value]) => {
      const fact = document.createElement("span"); const name = document.createElement("small"); name.textContent = label;
      const val = document.createElement("strong"); val.textContent = value; fact.append(name, val); facts.appendChild(fact);
    });
    summary.append(top, explain, facts);
    const technical = document.createElement("div"); technical.className = "alert-technical";
    const addDetail = (label, value) => { const row = document.createElement("p"); const strong = document.createElement("strong"); strong.textContent = `${label}: `; row.append(strong, document.createTextNode(value)); technical.appendChild(row); };
    addDetail("Original Snort message", alert.line);
    addDetail("SID / revision", `${alert.incident.sid ?? "Not present"} / ${alert.revision ?? "Not present"}`);
    const source = endpointParts(alert.source, alert.protocol); const destination = endpointParts(alert.destination, alert.protocol);
    addDetail("Source IP / port", `${source.ip} / ${source.port}`);
    addDetail("Destination IP / port", `${destination.ip} / ${destination.port}`);
    addDetail("Protocol", alert.protocol); addDetail("Classification", alert.classification || "Not present");
    addDetail("Priority", alert.priority === null ? "Not present" : String(alert.priority));
    addDetail("Original timestamp", new Date(alert.timestamp).toLocaleString());
    if (events.length > 1) {
      const times = document.createElement("div"); times.className = "alert-event-times";
      const heading = document.createElement("strong"); heading.textContent = "Every occurrence"; times.appendChild(heading);
      events.slice().sort((a,b) => b.timestamp-a.timestamp).forEach((event) => { const time = document.createElement("p"); time.textContent = new Date(event.timestamp).toLocaleString(); times.appendChild(time); });
      technical.appendChild(times);
    }
    details.append(summary, technical); card.appendChild(details); alertList.appendChild(card);
  });
  document.querySelector("#alert-results").textContent = `Showing ${filtered.length} of ${alerts.length} alert events${filtered.length ? ` in ${groups.size} display group${groups.size === 1 ? "" : "s"}` : ""}.`;
}

[ ["#alert-search", "search"], ["#alert-severity", "severity"], ["#alert-protocol", "protocol"], ["#alert-date-from", "from"], ["#alert-date-to", "to"] ].forEach(([selector, key]) => {
  document.querySelector(selector).addEventListener("input", (event) => { alertFilters[key] = event.target.value; renderAlerts(latestParsedAlerts); });
});

function escapeHtml(value) {
  const entities = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  };

  return String(value).replace(/[&<>"']/g, (character) => entities[character]);
}

function printLog(title, alerts, sources = []) {
  const printWindow = window.open("", "_blank");
  if (!printWindow) {
    alert("Allow pop-ups to open the print view, then choose Save as PDF.");
    return;
  }
  const safeTitle = escapeHtml(title);
  const incidents = summarizeIncidents(alerts);
  const incidentRows = incidents.length
    ? incidents.map((incident) => {
        const heading = `<div class="card-heading"><h3>${escapeHtml(incident.title)}</h3>`
          + `<strong>${incident.count} alert${incident.count === 1 ? "" : "s"}</strong></div>`;
        const rule = incident.sid ? `SID ${incident.sid}` : "Signature-based classification";
        const observed = `${escapeHtml(new Date(incident.firstSeen).toLocaleString())} to `
          + escapeHtml(new Date(incident.lastSeen).toLocaleString());
        const sources = escapeHtml(incident.sources.join(", ") || "Unknown");
        const destinations = escapeHtml(incident.destinations.join(", ") || "Unknown");
        const examples = escapeHtml(incident.examples.join("; ") || "Not present in alert line");

        return `<article>${heading}`
          + `<p><strong>Rule:</strong> ${rule}</p>`
          + `<p>${escapeHtml(incident.explanation)}</p>`
          + `<p><strong>Observed:</strong> ${observed}</p>`
          + `<p><strong>Source IPs:</strong> ${sources}<br>`
          + `<strong>Destination IPs:</strong> ${destinations}</p>`
          + `<p><strong>Snort signature:</strong> ${examples}</p></article>`;
      }).join("")
    : "<p>No Snort alert entries are currently loaded.</p>";
  const eventRows = alerts.length
    ? alerts.slice(-50).reverse().map((alert) => {
        const time = escapeHtml(new Date(alert.timestamp).toLocaleString());
        const rule = alert.incident.sid ? `SID ${alert.incident.sid}` : "Other";
        const priority = alert.priority === null ? "-" : alert.priority;

        return `<tr><td>${time}</td><td>${escapeHtml(rule)}: `
          + `${escapeHtml(alert.incident.title)}</td>`
          + `<td>${escapeHtml(alert.source)}</td>`
          + `<td>${escapeHtml(alert.destination)}</td>`
          + `<td>${escapeHtml(priority)}</td>`
          + `<td>${escapeHtml(alert.signature || alert.line)}</td></tr>`;
      }).join("")
    : '<tr><td colspan="6">No alert entries.</td></tr>';
  const sourceRows = sources.length
    ? sources.map(([ip, count]) => `<tr><td>${escapeHtml(ip)}</td><td>${count}</td></tr>`).join("")
    : '<tr><td colspan="2">No source IP counts available.</td></tr>';
  const reportHtml = `<!doctype html>
    <html>
      <head>
        <meta charset="utf-8">
        <title>${safeTitle}</title>
        <style>
          @page { size: A4 landscape; margin: 12mm; }
          body { font: 12px/1.5 Arial, sans-serif; margin: 28px; color: #17212b; }
          h1 { font-size: 24px; margin: 0 0 6px; }
          h2 { font-size: 17px; margin: 25px 0 10px; border-bottom: 2px solid #dbe3ea; padding-bottom: 5px; }
          h3 { font-size: 14px; margin: 0; }
          p { margin: 6px 0; }
          article { border: 1px solid #ccd5dd; border-left: 4px solid #24569a; border-radius: 5px; padding: 11px; margin: 10px 0; break-inside: avoid; }
          .card-heading { display: flex; justify-content: space-between; gap: 16px; align-items: baseline; }
          .card-heading strong { white-space: nowrap; color: #24569a; }
          table { width: 100%; border-collapse: collapse; margin: 8px 0 18px; table-layout: fixed; }
          th, td { border: 1px solid #d7dde3; padding: 6px; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
          th { background: #eef3f7; }
          td:first-child { white-space: nowrap; }
          .note { padding: 10px; background: #f2f5f7; border-radius: 5px; color: #394957; }
          .quiet { color: #51616e; font-size: 11px; }
          @media print { body { margin: 0; } h2 { break-after: avoid; } article { break-inside: avoid; } table { font-size: 9px; } }
        </style>
      </head>
      <body>
        <h1>${safeTitle}</h1>
        <p>Generated ${escapeHtml(new Date().toLocaleString())} · ${alerts.length} alert entries loaded.</p>
        <p class="note">This report explains what each matching rule observed. A rule alert is evidence of matching traffic, not proof that an attack succeeded. Counts cover entries loaded by the dashboard (up to 200). Lower numbered Snort priorities indicate higher urgency when a priority is assigned.</p>
        <h2>Summary by Snort rule</h2>
        ${incidentRows}
        <h2>Most frequent source IPs</h2>
        <table><thead><tr><th>Source IP</th><th>Alerts</th></tr></thead><tbody>${sourceRows}</tbody></table>
        <h2>Recent alert details (latest 50)</h2>
        <table><thead><tr><th>Time</th><th>Rule / event</th><th>Source</th><th>Destination</th><th>Priority</th><th>Snort signature</th></tr></thead><tbody>${eventRows}</tbody></table>
        <p class="quiet">For the rule text and thresholds, consult the configured local.rules file. DNS traffic alerts do not expose requested domain names; those appear only in the DNS Queries panel when capture can observe them.</p>
      </body>
    </html>`;
  printWindow.document.write(reportHtml);
  printWindow.document.close();
  printWindow.focus();
  printWindow.print();
}

document.querySelector("#export-alerts-pdf").addEventListener("click", () => {
  printLog("Snort Incident Report", latestParsedAlerts, latestSourceCounts);
});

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

const localRuleDescriptions = {
  1000001: {
    title: "ICMP traffic observed",
    explanation: "Snort saw a ping request, used to test whether a device is reachable. At most one alert per source is logged every 60 seconds; this alert alone does not mean the traffic is harmful.",
  },
  1000002: {
    title: "Possible ICMP flood",
    explanation: "The rule alerts on ICMP echo requests after 50 or more reach one destination within 10 seconds. This can indicate a flood, but may also be a test or burst of legitimate traffic.",
  },
  1000003: {
    title: "Possible TCP SYN flood",
    explanation: "The rule alerts after 100 or more TCP SYN packets reach one destination within 10 seconds. SYN packets start TCP connections; this threshold alone does not prove a successful or distributed denial-of-service attack.",
  },
  1000004: {
    title: "Possible UDP flood",
    explanation: "The rule alerts after more than 500 UDP packets reach one HOME_NET address within 10 seconds. DNS replies, web video and Tailscale traffic are left out. Other normal services can also trigger it, so check rate and destination impact.",
  },
  1000005: {
    title: "TCP connection attempt",
    explanation: "Snort saw a TCP SYN directed to the protected HOME_NET. A SYN starts a connection; it does not show whether the connection completed.",
  },
  1000006: {
    title: "Possible TCP port scan",
    explanation: "The rule alerts after 20 TCP SYN packets from one source reach HOME_NET within 10 seconds. This can be service discovery, but busy clients can also trigger it.",
  },
  1000007: {
    title: "HTTP web traffic",
    explanation: "Snort saw established HTTP traffic to HOME_NET on port 80. This broad rule logs web requests; it is not by itself an attack detection.",
  },
  1000008: {
    title: "HTTPS connection attempt",
    explanation: "Snort saw a TCP SYN to HOME_NET port 443. The rule detects the connection attempt; encrypted HTTPS content and the exact page are not visible here.",
  },
  1000009: {
    title: "Possible SQL injection",
    explanation: "The HTTP URI contained 'union' followed by 'select', a pattern used to read data from a website's database. Inspect the full request and server logs to see how the website answered.",
  },
  1000010: {
    title: "Possible directory traversal",
    explanation: "The HTTP URI contained '../', a pattern that can be used to request files outside a web folder. Confirm whether the server accepted the request.",
  },
  1000011: {
    title: "Possible command injection",
    explanation: "The HTTP URI contained '/bin/'. This simple match needs review of the full request; it does not prove a command ran.",
  },
  1000012: {
    title: "PHP file requested",
    explanation: "The HTTP URI contained '.php'. This often describes ordinary website traffic and is not inherently suspicious.",
  },
  1000013: {
    title: "SSH connection attempt",
    explanation: "Snort saw a TCP SYN to HOME_NET port 22, commonly used by SSH. This shows an attempt to connect, not a successful login.",
  },
  1000014: {
    title: "FTP connection attempt",
    explanation: "Snort saw a TCP SYN to HOME_NET port 21, commonly used by FTP. This shows an attempt to connect, not a successful session.",
  },
  1000015: {
    title: "DNS traffic",
    explanation: "Snort saw UDP traffic to HOME_NET port 53. This rule does not include the requested domain name; check the DNS Queries panel for names captured from visible DNS questions.",
  },
  1000016: {
    title: "Telnet connection attempt",
    explanation: "Snort saw a TCP SYN to HOME_NET port 23, commonly used by Telnet. This shows an attempt to connect, not a successful session.",
  },
  1000020: {
    title: "DNS query",
    explanation: "Snort saw a DNS query. This happens whenever a device looks up a name and is normal; check the DNS Queries panel for the name.",
  },
  1000021: {
    title: "ChatGPT website lookup",
    explanation: "A device looked up chatgpt.com or a name under it. Apps and web pages also do this in the background, so it does not prove that a person opened the website.",
  },
  1000022: {
    title: "Facebook website lookup",
    explanation: "A device looked up facebook.com or a name under it. Apps and web pages also do this in the background, so it does not prove that a person opened the website.",
  },
  1000023: {
    title: "YouTube website lookup",
    explanation: "A device looked up youtube.com or a name under it. Apps and web pages also do this in the background, so it does not prove that a person opened the website.",
  },
  1000024: {
    title: "Google website lookup",
    explanation: "A device looked up google.com or a name under it. Apps and web pages also do this in the background, so it does not prove that a person opened the website.",
  },
  1000025: {
    title: "Instagram website lookup",
    explanation: "A device looked up instagram.com or a name under it. Apps and web pages also do this in the background, so it does not prove that a person opened the website.",
  },
  1000026: {
    title: "Microsoft website lookup",
    explanation: "A device looked up microsoft.com or a name under it. Apps and web pages also do this in the background, so it does not prove that a person opened the website.",
  },
  1000027: {
    title: "Google Malaysia website lookup",
    explanation: "A device looked up google.com.my or a name under it. Apps and web pages also do this in the background, so it does not prove that a person opened the website.",
  },
  1000030: {
    title: "After-hours SSH connection",
    explanation: "One internal device tried to connect to another on port 22. The dashboard shows it only outside working hours (Monday to Friday, 08:00-17:00). Check whether someone was expected to be working.",
  },
  1000031: {
    title: "After-hours RDP remote desktop connection",
    explanation: "One internal device tried to connect to another on port 3389. The dashboard shows it only outside working hours (Monday to Friday, 08:00-17:00). Check whether someone was expected to be working.",
  },
  1000032: {
    title: "After-hours SMB file sharing connection",
    explanation: "One internal device tried to connect to another on port 445. The dashboard shows it only outside working hours (Monday to Friday, 08:00-17:00). Check whether someone was expected to be working.",
  },
  1000033: {
    title: "After-hours FTP connection",
    explanation: "One internal device tried to connect to another on port 21. The dashboard shows it only outside working hours (Monday to Friday, 08:00-17:00). Check whether someone was expected to be working.",
  },
  1000034: {
    title: "After-hours Telnet connection",
    explanation: "One internal device tried to connect to another on port 23. The dashboard shows it only outside working hours (Monday to Friday, 08:00-17:00). Check whether someone was expected to be working.",
  },
  1000035: {
    title: "Possible after-hours internal port scan",
    explanation: "One internal device started 20 or more connections to internal addresses within 10 seconds. The dashboard shows it only outside working hours (Monday to Friday, 08:00-17:00). Check that device for scanning tools or malware.",
  },
  1000036: {
    title: "After-hours ping from an internal device",
    explanation: "An internal device sent a ping. The dashboard shows it only outside working hours (Monday to Friday, 08:00-17:00). Monitoring tools also do this, so it is not harmful by itself.",
  },
  1000040: {
    title: "Possible SQL injection (OR 1=1)",
    explanation: "The web address contained a pattern such as ' or 1=1, used to bypass a login or read extra data. Check the server logs to see how the website answered.",
  },
  1000041: {
    title: "Possible directory traversal in a parameter",
    explanation: "The web address contained an encoded '../', which can be used to request files outside a web folder. Confirm whether the server returned a file.",
  },
  1000042: {
    title: "Possible command injection (shell command)",
    explanation: "The web address contained a shell command after a character such as ; or |. This does not prove a command ran; check the server logs.",
  },
  1000043: {
    title: "Possible SSH password guessing",
    explanation: "One host opened 5 or more SSH connections within 60 seconds. Scripts and backups can do the same; check the SSH login log for failed passwords.",
  },
  1000044: {
    title: "DNS query over TCP",
    explanation: "Snort saw a DNS query sent over TCP. This is normal for large answers and is not suspicious by itself.",
  },
  1000045: {
    title: "Possible directory traversal (encoded path)",
    explanation: "The page path contained %2e%2e, a hidden form of '..' that normal browsers do not send. Confirm whether the server returned a file.",
  },
  1000050: {
    title: "Lookup of a .top domain",
    explanation: "A device looked up a name ending in .top. Many malicious domains use this ending, but honest websites use it too. Check the name in the DNS Queries panel.",
  },
  1000051: {
    title: "Lookup of a .cfd domain",
    explanation: "A device looked up a name ending in .cfd. Many malicious domains use this ending, but honest websites use it too. Check the name in the DNS Queries panel.",
  },
  1000052: {
    title: "Lookup of a .bond domain",
    explanation: "A device looked up a name ending in .bond. Many malicious domains use this ending, but honest websites use it too. Check the name in the DNS Queries panel.",
  },
  1000053: {
    title: "Lookup of a .shop domain",
    explanation: "A device looked up a name ending in .shop. Many malicious domains use this ending, but honest websites use it too. Check the name in the DNS Queries panel.",
  },
  1000054: {
    title: "Lookup of a .vip domain",
    explanation: "A device looked up a name ending in .vip. Many malicious domains use this ending, but honest websites use it too. Check the name in the DNS Queries panel.",
  },
  1000055: {
    title: "Lookup of a .xyz domain",
    explanation: "A device looked up a name ending in .xyz. Many malicious domains use this ending, but honest websites use it too. Check the name in the DNS Queries panel.",
  },
  1000056: {
    title: "Lookup of a .icu domain",
    explanation: "A device looked up a name ending in .icu. Many malicious domains use this ending, but honest websites use it too. Check the name in the DNS Queries panel.",
  },
  1000057: {
    title: "Lookup of a .sbs domain",
    explanation: "A device looked up a name ending in .sbs. Many malicious domains use this ending, but honest websites use it too. Check the name in the DNS Queries panel.",
  },
  1000058: {
    title: "Lookup of a .click domain",
    explanation: "A device looked up a name ending in .click. Many malicious domains use this ending, but honest websites use it too. Check the name in the DNS Queries panel.",
  },
  1000059: {
    title: "Lookup of a .cyou domain",
    explanation: "A device looked up a name ending in .cyou. Many malicious domains use this ending, but honest websites use it too. Check the name in the DNS Queries panel.",
  },
  1000060: {
    title: "Possible fake Facebook domain",
    explanation: "A device looked up a name that contains 'facebook' but is not one of the official domains the rule knows. It may be a phishing site; check the exact name in the DNS Queries panel.",
  },
  1000061: {
    title: "Possible fake Instagram domain",
    explanation: "A device looked up a name that contains 'instagram' but is not one of the official domains the rule knows. It may be a phishing site; check the exact name in the DNS Queries panel.",
  },
  1000062: {
    title: "Possible fake ChatGPT domain",
    explanation: "A device looked up a name that contains 'chatgpt' but is not one of the official domains the rule knows. It may be a phishing site; check the exact name in the DNS Queries panel.",
  },
  1000063: {
    title: "Internationalised (punycode) domain",
    explanation: "A device looked up a name with non-English letters. These can imitate a known website, but many are genuine.",
  },
  1000064: {
    title: "Tor .onion lookup",
    explanation: "A device looked up a Tor hidden service name through normal DNS. It can mean Tor software or a Tor link was used on that device.",
  },
  1000065: {
    title: "DuckDNS dynamic domain",
    explanation: "A device looked up a duckdns.org name. This free service is used by home servers and also by malware; check whether you know the name.",
  },
  1000066: {
    title: "Cloudflare quick tunnel domain",
    explanation: "A device looked up a trycloudflare.com name. Developers use these temporary tunnels, and attackers do as well; check whether it was expected.",
  },
  1000067: {
    title: "Very long DNS name",
    explanation: "The first part of the name was longer than 45 characters. This can mean data is being hidden in DNS (tunnelling), but some cloud services also use long names.",
  },
  1000068: {
    title: "Many TXT queries",
    explanation: "One device sent more than 20 DNS TXT queries within 60 seconds. This can mean DNS tunnelling; mail servers also send many TXT queries.",
  },
  1000069: {
    title: "Many failed DNS lookups",
    explanation: "One device received more than 20 'name does not exist' replies within 60 seconds. Malware searching for its server does this, but a wrong DNS setting can too.",
  },
  1000070: {
    title: "DNS zone transfer attempt",
    explanation: "A host asked an internal DNS server for a copy of all its names. Only backup DNS servers should do this; check whether the server refused.",
  },
  1000080: {
    title: "DNS over TLS connection",
    explanation: "A device tried to use encrypted DNS on port 853. The names it looks up will not appear in the DNS alerts.",
  },
  1000081: {
    title: "Google encrypted DNS lookup",
    explanation: "A device looked up dns.google, often before using DNS over HTTPS. Later lookups may be hidden from the DNS alerts.",
  },
  1000082: {
    title: "Cloudflare encrypted DNS lookup",
    explanation: "A device looked up cloudflare-dns.com, often before using DNS over HTTPS. Later lookups may be hidden from the DNS alerts.",
  },
  1000090: {
    title: "ChatGPT HTTPS connection",
    explanation: "A device started an HTTPS session with chatgpt.com or a name under it. The page and its content are encrypted and not visible.",
  },
  1000091: {
    title: "Facebook HTTPS connection",
    explanation: "A device started an HTTPS session with facebook.com or a name under it. The page and its content are encrypted and not visible.",
  },
  1000092: {
    title: "YouTube HTTPS connection",
    explanation: "A device started an HTTPS session with youtube.com or a name under it. The page and its content are encrypted and not visible.",
  },
  1000093: {
    title: "Google HTTPS connection",
    explanation: "A device started an HTTPS session with google.com or a name under it. The page and its content are encrypted and not visible.",
  },
  1000094: {
    title: "Instagram HTTPS connection",
    explanation: "A device started an HTTPS session with instagram.com or a name under it. The page and its content are encrypted and not visible.",
  },
  1000095: {
    title: "Microsoft HTTPS connection",
    explanation: "A device started an HTTPS session with microsoft.com or a name under it. The page and its content are encrypted and not visible.",
  },
};

function classifyIncident(line) {
  const sidMatch = line.match(/\[\d+:(\d+):\d+\]/);
  const sid = sidMatch ? Number(sidMatch[1]) : null;
  if (sid && localRuleDescriptions[sid]) return { sid, ...localRuleDescriptions[sid] };
  const signature = (line.match(/\[\*\*\]\s*(.*?)\s*\[\*\*\]/)?.[1] || line).trim();
  const text = signature.toLowerCase();
  if (/ddos|dos attack|syn flood|udp flood|icmp flood|flood detected|potential flood/.test(text)) {
    return { sid, title: "Possible denial-of-service or flood", explanation: "The signature names a denial-of-service or flood pattern. Check alert rate, target service availability, and whether many sources are involved before calling this a DDoS event." };
  }
  if (/port.?scan|scan detected|network sweep|reconnaissance|nmap/.test(text)) {
    return { sid, title: "Network scan or reconnaissance", explanation: "The signature suggests probing of hosts or ports, which can be used to discover exposed services. Review the source and the destination ports involved." };
  }
  if (/brute.?force|failed login|authentication.*fail|login attempt/.test(text)) {
    return { sid, title: "Possible brute-force or login abuse", explanation: "The signature indicates repeated or suspicious authentication attempts. Verify the account, source, and authentication logs." };
  }
  if (/malware|trojan|command.?and.?control|\bc2\b|botnet/.test(text)) {
    return { sid, title: "Possible malware or command-and-control", explanation: "The signature matches a known malware-related or command-and-control pattern. Confirm against endpoint telemetry and the rule details." };
  }
  if (/exploit|sql injection|cross.?site|shellcode|vulnerability/.test(text)) {
    return { sid, title: "Possible exploit attempt", explanation: "The signature suggests traffic associated with an exploit or application attack. Check the affected service and whether the attempt succeeded." };
  }
  if (/policy|blocked|forbidden|blacklist|reputation/.test(text)) {
    return { sid, title: "Policy or reputation alert", explanation: "The rule indicates traffic that may violate a local policy or match a reputation list. Check the rule and whether the traffic is expected." };
  }
  return { sid, title: "Other Snort alert", explanation: "This alert did not match a built-in event category. Review the Snort signature and packet context to determine what happened." };
}

function summarizeIncidents(alerts) {
  const grouped = new Map();
  alerts.forEach((alert) => {
    const key = alert.incident.sid || alert.incident.title;
    const entry = grouped.get(key) || { ...alert.incident, count: 0, examples: [], sources: [], destinations: [], firstSeen: alert.timestamp, lastSeen: alert.timestamp };
    entry.count += 1;
    entry.firstSeen = Math.min(entry.firstSeen, alert.timestamp);
    entry.lastSeen = Math.max(entry.lastSeen, alert.timestamp);
    if (entry.sources.length < 3 && !entry.sources.includes(alert.sourceIp)) entry.sources.push(alert.sourceIp);
    if (entry.destinations.length < 3 && !entry.destinations.includes(alert.destinationIp)) entry.destinations.push(alert.destinationIp);
    if (entry.examples.length < 3 && alert.signature && !entry.examples.includes(alert.signature)) entry.examples.push(alert.signature);
    grouped.set(key, entry);
  });
  return [...grouped.values()].sort((a, b) => b.count - a.count);
}

function renderIncidentReport(alerts) {
  const incidents = summarizeIncidents(alerts);
  incidentReportList.innerHTML = "";
  if (!incidents.length) {
    renderList(incidentReportList, [], "No alerts to interpret yet.");
    return;
  }
  incidents.forEach((incident) => {
    const item = document.createElement("li");
    item.className = "incident-report-item";
    const heading = document.createElement("strong");
    heading.textContent = `${incident.title}${incident.sid ? ` · SID ${incident.sid}` : ""} · ${incident.count} alert${incident.count === 1 ? "" : "s"}`;
    const explanation = document.createElement("p");
    explanation.textContent = incident.explanation;
    const evidence = document.createElement("p");
    evidence.className = "muted incident-evidence";
    evidence.textContent = incident.examples.length ? `Signature example: ${incident.examples.join("; ")}` : "No signature text was found in the loaded entries.";
    item.append(heading, explanation, evidence);
    incidentReportList.appendChild(item);
  });
}

function renderHostAddresses(target, ips, port, customIps) {
  target.innerHTML = "";
  if (!ips.length && !customIps.length) {
    renderList(target, [], "No IP addresses detected.");
    return;
  }

  const addAddressGroup = (titleText, entries) => {
    if (!entries.length) return;
    const item = document.createElement("li");
    item.className = "host-address-entry";
    const title = document.createElement("strong");
    title.textContent = titleText;
    item.appendChild(title);
    const addresses = document.createElement("div");
    addresses.className = "host-addresses";
    entries.forEach((ip) => {
      const isIpv6 = ip.includes(":");
      const isTailscaleName = !isIpv6 && ip.toLowerCase().endsWith(".ts.net");
      const family = document.createElement("span");
      family.className = "host-address-family";
      family.textContent = isTailscaleName ? "Tailscale HTTPS" : isIpv6 ? "IPv6" : "IPv4";

      const link = document.createElement("a");
      const host = isIpv6 ? `[${ip.replace("%", "%25")}]` : ip;
      if (isTailscaleName) {
        link.href = `https://${host}`;
        link.textContent = `https://${ip}`;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        const httpsRow = document.createElement("div");
        httpsRow.className = "host-address-row";
        httpsRow.append(family, link);
        addresses.appendChild(httpsRow);

        return;
      }
      const note = document.createElement("span");
      note.textContent = ip;

      const row = document.createElement("div");
      row.className = "host-address-row";
      row.append(family, note);
      addresses.appendChild(row);
    });
    item.appendChild(addresses);
    target.appendChild(item);
  };
  addAddressGroup("This device", ips);
  const extraAddresses = customIps.filter((address) => !ips.includes(address));
  if (extraAddresses.length) addAddressGroup("Custom addresses", extraAddresses);
}

function renderSourceAlertChart(alerts) {
  sourceAlertChart.replaceChildren();
  const counts = new Map();
  alerts.forEach((alert) => {
    if (alert.sourceIp !== "Unknown") counts.set(alert.sourceIp, (counts.get(alert.sourceIp) || 0) + 1);
  });
  const sources = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
  latestSourceCounts = sources;
  if (!sources.length) {
    sourceChartStatus.textContent = "No source IP counts are available in the loaded alert log.";
    return;
  }
  sourceChartStatus.textContent = `Showing the ${sources.length} busiest source IP${sources.length === 1 ? "" : "s"}.`;
  const maxCount = sources[0][1];
  sources.forEach(([ip, count]) => {
    const row = document.createElement("div");
    row.className = "source-alert-row";
    const label = document.createElement("span");
    label.className = "source-alert-ip";
    label.textContent = ip;
    label.title = ip;
    const track = document.createElement("div");
    track.className = "source-alert-track";
    const bar = document.createElement("span");
    bar.className = "source-alert-bar";
    bar.style.setProperty("--bar-width", `${Math.max(3, (count / maxCount) * 100)}%`);
    track.appendChild(bar);
    const value = document.createElement("span");
    value.className = "source-alert-count";
    value.textContent = String(count);
    row.append(label, track, value);
    sourceAlertChart.appendChild(row);
  });
}

function parseAlert(line) {
  const timestampMatch = line.match(/^(\d{1,2})\/(\d{1,2})-(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?/);
  let timestamp = Date.now();
  if (timestampMatch) {
    const [, month, day, hour, minute, second, fraction = "0"] = timestampMatch;
    // The log holds the server's local time, which may not be this device's zone.
    const offset = serverClock.utcOffsetMinutes * 60_000;
    const now = Date.now() + serverClock.ahead;
    const timeIn = (year) => Date.UTC(year, Number(month) - 1, Number(day), Number(hour), Number(minute), Number(second), Number(`0.${fraction}`) * 1000) - offset;
    const year = new Date(now + offset).getUTCFullYear();
    // Snort leaves out the year. A date in the future is from last year.
    timestamp = timeIn(year) > now + 86_400_000 ? timeIn(year - 1) : timeIn(year);
  }
  const priorityMatch = line.match(/\[Priority:\s*(\d+)\]/i);
  const signature = line.match(/\[\*\*\]\s*(.*?)\s*\[\*\*\]/)?.[1]?.trim() || "";
  const protocolMatch = line.match(/\{([^}]+)\}/);
  const classificationMatch = line.match(/\[Classification:\s*([^\]]+)\]/i);
  const revisionMatch = line.match(/\[\*\*\]\s*\[\d+:\d+:(\d+)\]/);
  const endpoints = line.match(/(?:\}\s*)?(\S+)\s+->\s+(\S+)/);
  const priority = priorityMatch ? Number(priorityMatch[1]) : null;
  let protocol = (protocolMatch?.[1] || "OTHER").toUpperCase();
  if (protocol.includes("TCP")) protocol = "TCP";
  else if (protocol.includes("UDP")) protocol = "UDP";
  else if (protocol.includes("ICMP")) protocol = "ICMP";
  else protocol = "OTHER";
  const source = endpoints?.[1] || "Unknown";
  const destination = endpoints?.[2] || "Unknown";
  return {
    line,
    signature,
    incident: classifyIncident(line),
    timestamp,
    priority,
    classification: classificationMatch?.[1]?.trim() || "",
    revision: revisionMatch ? Number(revisionMatch[1]) : null,
    protocol,
    source,
    destination,
    sourceIp: endpointParts(source, protocol).ip,
    destinationIp: endpointParts(destination, protocol).ip,
  };
}

function priorityGroup(priority) {
  if (priority === 1) return "high";
  if (priority === 2) return "medium";
  return "low";
}

function drawActivityChart(alerts) {
  const svgNS = "http://www.w3.org/2000/svg";
  const width = 900;
  const height = 250;
  const left = 42;
  const right = 12;
  const top = 18;
  const bottom = 36;
  const plotWidth = width - left - right;
  const plotHeight = height - top - bottom;
  const now = Date.now() + serverClock.ahead;
  const bins = { high: Array(60).fill(0), medium: Array(60).fill(0), low: Array(60).fill(0) };
  alerts.forEach((alert) => {
    const age = Math.floor((now - alert.timestamp) / 1000);
    if (age >= 0 && age < 60) bins[priorityGroup(alert.priority)][59 - age] += 1;
  });
  const peak = Math.max(1, ...Object.values(bins).flat());
  const maxY = Math.max(4, Math.ceil(peak / 2) * 2);
  const x = (index) => left + (index / 59) * plotWidth;
  const y = (value) => top + plotHeight - (value / maxY) * plotHeight;
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("class", "activity-svg");

  for (let tick = 0; tick <= 2; tick += 1) {
    const value = Math.round((maxY * tick) / 2);
    const line = document.createElementNS(svgNS, "line");
    line.setAttribute("x1", left);
    line.setAttribute("x2", width - right);
    line.setAttribute("y1", y(value));
    line.setAttribute("y2", y(value));
    line.setAttribute("class", "chart-gridline");
    svg.appendChild(line);
    const label = document.createElementNS(svgNS, "text");
    label.setAttribute("x", left - 10);
    label.setAttribute("y", y(value) + 4);
    label.setAttribute("text-anchor", "end");
    label.setAttribute("class", "chart-axis-label");
    label.textContent = String(value);
    svg.appendChild(label);
  }

  const colors = { high: "#ef4444", medium: "#f59e0b", low: "#0ea5e9" };
  ["low", "medium", "high"].forEach((key) => {
    const values = bins[key];
    const points = values.map((value, index) => `${x(index)},${y(value)}`);
    const area = document.createElementNS(svgNS, "polygon");
    area.setAttribute("points", `${x(0)},${y(0)} ${points.join(" ")} ${x(59)},${y(0)}`);
    area.setAttribute("fill", colors[key]);
    area.setAttribute("fill-opacity", key === "low" ? "0.18" : "0.24");
    area.setAttribute("stroke", colors[key]);
    area.setAttribute("stroke-width", "2");
    svg.appendChild(area);
  });

  [[0, "60s ago"], [15, "45s"], [30, "30s"], [45, "15s"], [59, "Now"]].forEach(([index, labelText]) => {
    const label = document.createElementNS(svgNS, "text");
    label.setAttribute("x", x(index));
    label.setAttribute("y", height - 8);
    label.setAttribute("text-anchor", index === 0 ? "start" : index === 59 ? "end" : "middle");
    label.setAttribute("class", "chart-axis-label");
    label.textContent = labelText;
    svg.appendChild(label);
  });
  activityChart.replaceChildren(svg);
}

function renderProtocolChart(alerts) {
  const counts = { TCP: 0, UDP: 0, ICMP: 0, Other: 0 };
  alerts.forEach((alert) => { counts[alert.protocol === "OTHER" ? "Other" : alert.protocol] += 1; });
  const maxCount = Math.max(1, ...Object.values(counts));
  protocolChart.replaceChildren();
  Object.entries(counts).forEach(([protocol, count]) => {
    const row = document.createElement("div");
    row.className = "protocol-row";
    const label = document.createElement("span");
    label.textContent = protocol;
    const track = document.createElement("div");
    track.className = "protocol-track";
    const fill = document.createElement("div");
    fill.className = `protocol-fill protocol-${protocol.toLowerCase()}`;
    fill.style.width = `${(count / maxCount) * 100}%`;
    track.appendChild(fill);
    const value = document.createElement("strong");
    value.textContent = String(count);
    row.append(label, track, value);
    protocolChart.appendChild(row);
  });
}

function renderIpTable(alerts) {
  const pairs = new Map();
  alerts.forEach((alert) => {
    const key = `${alert.sourceIp}\u0000${alert.destinationIp}`;
    const item = pairs.get(key) || { source: alert.sourceIp, destination: alert.destinationIp, count: 0, priority: alert.priority, timestamp: alert.timestamp };
    item.count += 1;
    if (alert.priority !== null && (item.priority === null || alert.priority < item.priority)) item.priority = alert.priority;
    item.timestamp = Math.max(item.timestamp, alert.timestamp);
    pairs.set(key, item);
  });
  const groups = { ipv4: [], ipv6: [], mixed: [] };
  [...pairs.values()].forEach((entry) => {
    const sourceFamily = getIpFamily(entry.source);
    const destinationFamily = getIpFamily(entry.destination);
    const group = sourceFamily === destinationFamily && sourceFamily !== "other" ? sourceFamily : "mixed";
    groups[group].push(entry);
  });
  Object.entries(ipTableBodies).forEach(([family, body]) => {
    const entries = groups[family].sort((a, b) => b.timestamp - a.timestamp);
    body.replaceChildren();
    if (!entries.length && family !== "mixed") {
      const row = body.insertRow();
      const cell = row.insertCell();
      cell.colSpan = 5;
      cell.textContent = `No ${family === "ipv4" ? "IPv4" : "IPv6"} alert pairs found.`;
      return;
    }
    entries.forEach((entry) => {
      const row = body.insertRow();
      const values = [entry.source, entry.destination, String(entry.count), entry.priority === null ? "Unknown" : String(entry.priority), new Date(entry.timestamp).toLocaleTimeString()];
      const labels = ["Source IP", "Destination IP", "Alerts", "Priority", "Last seen"];
      values.forEach((value, index) => {
        const cell = row.insertCell();
        cell.textContent = value;
        cell.dataset.label = labels[index];
      });
    });
  });
  document.querySelector("#ipv4-count").textContent = `${groups.ipv4.length} ${groups.ipv4.length === 1 ? "pair" : "pairs"}`;
  document.querySelector("#ipv6-count").textContent = `${groups.ipv6.length} ${groups.ipv6.length === 1 ? "pair" : "pairs"}`;
  document.querySelector("#mixed-count").textContent = `${groups.mixed.length} ${groups.mixed.length === 1 ? "pair" : "pairs"}`;
  document.querySelector("#mixed-family-section").hidden = groups.mixed.length === 0;
  document.querySelector("#ip-table-updated").textContent = `Updated ${new Date().toLocaleTimeString()}`;
}

function getIpFamily(address) {
  let value = String(address || "").trim();
  if (value.startsWith("[")) {
    const closingBracket = value.indexOf("]");
    if (closingBracket !== -1) value = value.slice(1, closingBracket);
  }
  const ipv4Match = value.match(/^((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?$/);
  if (ipv4Match && ipv4Match[1].split(".").every((octet) => Number(octet) <= 255)) return "ipv4";
  const ipv6 = value.split("%")[0];
  if (ipv6.includes(":") && /^[\da-f:.]+$/i.test(ipv6)) return "ipv6";
  return "other";
}

async function loadAlerts() {
  const live = document.querySelector("#dashboard-live");
  try {
    const response = await apiFetch(`/api/alerts?version=${encodeURIComponent(alertVersion)}`);
    if (!response.ok) {
      throw new Error(`Server error (${response.status})`);
    }
    const data = await response.json();
    serverClock = { ahead: data.serverTime - Date.now(), utcOffsetMinutes: data.utcOffsetMinutes };
    if (!data.unchanged) {
      const alerts = data.alerts || [];
      latestParsedAlerts = alerts.map(parseAlert);
      renderIncidentReport(latestParsedAlerts);
      renderSourceAlertChart(latestParsedAlerts);
      renderAlerts(latestParsedAlerts);
      renderProtocolChart(latestParsedAlerts);
      renderIpTable(latestParsedAlerts);
      document.querySelector("#stat-total").textContent = data.totalAlerts ?? alerts.length;
      document.querySelector("#stat-sources").textContent = new Set(latestParsedAlerts.map((alert) => alert.sourceIp).filter((ip) => ip !== "Unknown")).size;
      document.querySelector("#stat-high").textContent = latestParsedAlerts.filter((alert) => alert.priority === 1).length;
      document.querySelector("#stat-flood").textContent = latestParsedAlerts.filter((alert) => floodRuleSids.has(alert.incident.sid)).length;
      alertVersion = data.version || "";
    }
    // This chart moves with the clock, so it is redrawn even without new alerts.
    drawActivityChart(latestParsedAlerts);
    alertStatus.textContent = `Showing the latest ${latestParsedAlerts.length} alert${latestParsedAlerts.length === 1 ? "" : "s"}. ${data.message || ""}`.trim();
    live.textContent = "Live · 10s";
    live.className = "status-pill good";
  } catch (error) {
    // Keep the last alerts on screen; a short connection loss should not erase them.
    alertStatus.textContent = `${error.message}${latestParsedAlerts.length ? " Showing the last alerts received." : ""} Trying again automatically.`;
    live.textContent = "Offline";
    live.className = "status-pill bad";
  }
}

async function loadServiceStatus() {
  const target = document.querySelector("#stat-service");
  try {
    const response = await apiFetch("/api/service/status", { cache: "no-store" });
    if (!response.ok) throw new Error(`Server error (${response.status})`);
    const data = await response.json();
    target.textContent = data.status || "unknown";
    target.className = data.status === "active" ? "service-active" : "service-inactive";
  } catch (error) {
    target.textContent = "unknown";
    target.className = "service-inactive";
  }
}

async function loadHost() {
  try {
    const response = await apiFetch("/api/host");
    if (!response.ok) {
      throw new Error(`Server error (${response.status})`);
    }
    const data = await response.json();
    const customIps = data.customIps || (data.customIp ? [data.customIp] : []);
    renderHostAddresses(hostIps, data.ips || [], data.port || 8000, customIps);
  } catch (error) {
    renderList(hostIps, [], `Unable to load IPs: ${error.message}`);
  }
}

refreshHostButton.addEventListener("click", loadHost);

startPolling(() => Promise.all([loadAlerts(), loadServiceStatus()]), 10_000);
loadHost();
