const alertList = document.querySelector("#alert-list");
const alertStatus = document.querySelector("#alert-status");
const sourceAlertChart = document.querySelector("#source-alert-chart");
const sourceChartStatus = document.querySelector("#source-chart-status");
const refreshHostButton = document.querySelector("#refresh-host");
const hostIps = document.querySelector("#host-ips");
const activityChart = document.querySelector("#activity-chart");
const protocolChart = document.querySelector("#protocol-chart");
const floodRuleSids = new Set([1000002, 1000003, 1000004, 1000073, 1000074]);
const ipTableBodies = {
  ipv4: document.querySelector("#ipv4-table-body"),
  ipv6: document.querySelector("#ipv6-table-body"),
  mixed: document.querySelector("#mixed-table-body"),
};
const moreButton = document.querySelector("#alert-more");
// A long list is slow to draw and to scroll on a phone.
const ALERT_PAGE = window.matchMedia("(max-width: 600px)").matches ? 20 : 50;
const MAX_ALERT_LIMIT = 500;
let alertLimit = ALERT_PAGE;
let latestRequest = "";
let shownContent = "";
const alertFilters = { search: "", sourceIp: "", destinationIp: "", severity: "all", protocol: "all", from: "", to: "", normal: false };

function severityFor(alert) {
  if (alert.priority === 1) return { key: "high", label: "High" };
  if (alert.priority === 2) return { key: "medium", label: "Medium" };
  if (alert.priority === 3 || alert.priority === 0) return { key: "low", label: "Low" };
  if (alert.priority === 4) return { key: "informational", label: "Informational" };
  return { key: "unassigned", label: "Unassigned" };
}

const portNames = {
  20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP",
  110: "POP3", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP",
  443: "HTTPS", 445: "SMB", 465: "SMTPS", 546: "DHCPv6", 547: "DHCPv6", 587: "SMTP", 853: "DNS over TLS",
  993: "IMAPS", 995: "POP3S", 1900: "SSDP", 3306: "MySQL", 3389: "RDP", 3478: "STUN", 5353: "mDNS", 5355: "LLMNR",
  5432: "PostgreSQL", 5900: "VNC", 8080: "HTTP",
};

// A long list is cut on the card. The technical details show all of it.
function portText(ports, protocol, maximum = ports.length) {
  if (protocol === "ICMP") return "None (ICMP has no ports)";
  if (!ports.length) return "Not present";
  const shown = ports.slice(0, maximum).map((port) => (portNames[port] ? `${port} (${portNames[port]})` : String(port)));
  return shown.join(", ") + (ports.length > maximum ? ` +${ports.length - maximum} more` : "");
}

// Devices send from "::" while they are still choosing their IPv6 address.
function addressText(ip) {
  return ip === "::" ? ":: (no address yet)" : ip;
}

// Fill the suggestions of an IP filter. Rebuild only on a change, so a refresh
// does not close the open list.
function fillSuggestions(selector, addresses) {
  const list = document.querySelector(selector);
  const sorted = [...addresses].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  if (list.dataset.addresses === sorted.join()) return;
  list.dataset.addresses = sorted.join();
  list.replaceChildren(...sorted.map((ip) => new Option(ip, ip)));
}

function filterQuery() {
  const query = new URLSearchParams();
  const add = (name, value) => { if (value && value !== "all") query.set(name, value); };
  const search = alertFilters.search.trim();
  add("search", search);
  if (search) {
    // The server knows the Snort messages, but not the titles used on this page.
    add("sids", Object.keys(localRuleDescriptions)
      .filter((sid) => localRuleDescriptions[sid].title.toLowerCase().includes(search.toLowerCase())).join());
  }
  add("source", alertFilters.sourceIp.trim());
  add("destination", alertFilters.destinationIp.trim());
  add("severity", alertFilters.severity);
  add("protocol", alertFilters.protocol);
  const midnight = (day, extraDays) => {
    const date = new Date(`${day}T00:00`);
    date.setDate(date.getDate() + extraDays);
    return Number.isNaN(date.getTime()) ? "" : String(Math.max(0, Math.floor(date.getTime() / 1000)));
  };
  if (alertFilters.normal) add("normal", "1");
  if (alertFilters.from) add("from", midnight(alertFilters.from, 0));
  if (alertFilters.to) add("to", midnight(alertFilters.to, 1));
  return query;
}

async function loadOccurrences(group, target) {
  const query = filterQuery();
  Object.entries({ gid: group.gid, sid: group.sid, src: group.src, dst: group.dst, groupProtocol: group.protocol })
    .forEach(([name, value]) => query.set(name, value));
  try {
    const response = await apiFetch(`/api/history/times?${query}`);
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    const heading = document.createElement("strong");
    heading.textContent = data.times.length < 50 ? "When it was seen" : "When it was seen (latest 50 entries)";
    target.replaceChildren(heading, ...data.times.map((item) => {
      const row = document.createElement("p");
      const last = new Date(item.last * 1000).toLocaleString();
      row.textContent = item.count === 1 ? last : `${last} · ${item.count.toLocaleString()} alerts in this minute`;
      return row;
    }));
  } catch (error) {
    target.textContent = `Could not load the times: ${error.message}`;
  }
}

function detailRow(label, ...content) {
  const row = document.createElement("p");
  const name = document.createElement("strong");
  name.textContent = `${label}: `;
  row.append(name, ...content);
  return row;
}

const ruleRequests = new Map();

// Each rule is asked for once. An open card is drawn again after every new alert.
function fetchRule(gid, sid) {
  const key = `${gid}:${sid}`;
  if (!ruleRequests.has(key)) {
    const request = apiFetch(`/api/rule?gid=${gid}&sid=${sid}`).then(async (response) => {
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
      return data.rule;
    });
    request.catch(() => ruleRequests.delete(key));
    ruleRequests.set(key, request);
  }
  return ruleRequests.get(key);
}

// Pages about the security hole or the program that a rule looks for.
function ruleLinks(text) {
  const pages = new Map();
  // The quoted parts are left out, because a name or a content can hold any text.
  const options = text.replace(/"(?:[^"\\]|\\.)*"/g, "");
  for (const [, kind, value] of options.matchAll(/\breference\s*:\s*(\w+)\s*,\s*([^;]+?)\s*;/g)) {
    const number = value.replace(/^(cve|can)-/i, "");
    if (/^cve$/i.test(kind)) pages.set(`CVE-${number}`, `https://www.cve.org/CVERecord?id=CVE-${number}`);
    if (/^nessus$/i.test(kind)) pages.set(`Nessus ${value}`, `https://www.tenable.com/plugins/nessus/${value}`);
    if (/^url$/i.test(kind)) pages.set(value, /^https?:\/\//i.test(value) ? value : `http://${value}`);
  }
  return [...pages].map(([name, url]) => {
    const link = hostLink(url);
    link.textContent = name;
    return link;
  });
}

async function loadRule(group, target) {
  // The server does not send the rules to auditors.
  if (document.body.classList.contains("view-only")) return;
  try {
    const rule = await fetchRule(group.gid, group.sid);
    if (!rule) {
      target.replaceChildren(detailRow("Rule", group.gid === 1
        ? "Not in the rule files now" : "None, because this check is built into Snort"));
      return;
    }
    const links = ruleLinks(rule.text).flatMap((link, index) => (index ? [", ", link] : [link]));
    const text = document.createElement("code");
    text.textContent = rule.text;
    target.replaceChildren(
      ...(links.length ? [detailRow("Read more", ...links)] : []),
      detailRow("Rule file", rule.on ? rule.file : `${rule.file} (this rule is off now)`),
      detailRow("Rule", text));
  } catch (error) {
    target.textContent = `Could not load the rule: ${error.message}`;
  }
}

function renderAlerts(data) {
  const filtered = [...filterQuery().keys()].some((name) => name !== "normal");
  // Keep the cards that are being read open, and the keyboard position, across a refresh.
  const openCards = new Set([...alertList.querySelectorAll("details[open]")].map((card) => card.dataset.key));
  const focusedKey = alertList.contains(document.activeElement) ? document.activeElement.parentElement.dataset.key : null;
  alertList.replaceChildren();
  if (!data.alerts.length) {
    const empty = document.createElement("li"); empty.className = "alert-empty";
    empty.textContent = (filtered ? "No alerts match these filters." : "No warnings.")
      + (alertFilters.normal ? "" : " Normal activity is hidden."); alertList.appendChild(empty);
  }
  data.alerts.forEach((group) => {
    const alert = parseAlert(group.line); const severity = severityFor(alert);
    const key = [group.gid, group.sid, group.src, group.dst, group.protocol].join("|");
    const firstSeen = new Date(group.first * 1000).toLocaleString();
    const lastSeen = new Date(group.last * 1000).toLocaleString();
    const card = document.createElement("li"); card.className = `alert-card severity-${severity.key}`;
    const details = document.createElement("details");
    details.dataset.key = key;
    const summary = document.createElement("summary");
    const top = document.createElement("div"); top.className = "alert-card-heading";
    const title = document.createElement("h3"); title.textContent = alert.incident.title;
    const badge = document.createElement("span"); badge.className = `severity-badge ${severity.key}`; badge.textContent = severity.label;
    top.append(title, badge);
    if (group.count > 1) { const count = document.createElement("span"); count.className = "occurrence-count"; count.textContent = `${group.count.toLocaleString()} occurrences`; top.appendChild(count); }
    const explain = document.createElement("p"); explain.className = "alert-explanation";
    // The texts for our own rules already say what to check.
    const advice = alert.incident.other ? nextStep(severity.key, group.count) : "";
    explain.textContent = `${alert.incident.explanation} ${advice}`.trim();
    const facts = document.createElement("div"); facts.className = "alert-facts";
    const portLabel = (side, ports) => `${side} port${ports.length > 1 ? "s" : ""}`;
    [
      ["Source IP", addressText(group.src)],
      [portLabel("Source", group.srcPorts), portText(group.srcPorts, group.protocol, 3)],
      ["Protocol", alert.protocol],
      ["Destination IP", addressText(group.dst)],
      [portLabel("Destination", group.dstPorts), portText(group.dstPorts, group.protocol, 3)],
      [group.count > 1 ? "Last seen" : "Time", lastSeen],
    ].forEach(([label, value]) => {
      const fact = document.createElement("span"); const name = document.createElement("small"); name.textContent = label;
      const val = document.createElement("strong"); val.textContent = value; fact.append(name, val); facts.appendChild(fact);
    });
    summary.append(top, explain, facts);
    const technical = document.createElement("div"); technical.className = "alert-technical";
    const addDetail = (label, value) => technical.appendChild(detailRow(label, value));
    addDetail(group.count > 1 ? "Latest Snort message" : "Original Snort message", alert.line);
    addDetail("SID / revision", `${alert.incident.sid ?? "Not present"} / ${alert.revision ?? "Not present"}`);
    addDetail("Source IP", addressText(group.src));
    addDetail(portLabel("Source", group.srcPorts), portText(group.srcPorts, group.protocol));
    addDetail("Destination IP", addressText(group.dst));
    addDetail(portLabel("Destination", group.dstPorts), portText(group.dstPorts, group.protocol));
    if (group.count > 1 && (group.srcPorts.length || group.dstPorts.length)) {
      addDetail("About these ports", "Newest first. The history keeps one Snort message for each minute, so a busy alert can have used more ports than listed here.");
    }
    addDetail("Protocol", alert.protocol); addDetail("Classification", alert.classification || "Not present");
    addDetail("Priority", alert.priority === null ? "Not present" : String(alert.priority));
    const rule = document.createElement("div");
    technical.appendChild(rule);
    details.addEventListener("toggle", () => { if (details.open) loadRule(group, rule); });
    if (group.count > 1) {
      addDetail("First seen", firstSeen);
      addDetail("Last seen", lastSeen);
      const times = document.createElement("div"); times.className = "alert-event-times";
      times.textContent = "Loading times...";
      technical.appendChild(times);
      details.addEventListener("toggle", () => { if (details.open) loadOccurrences(group, times); });
    } else {
      addDetail("Original timestamp", lastSeen);
    }
    details.open = openCards.has(key);
    details.append(summary, technical); card.appendChild(details); alertList.appendChild(card);
    if (key === focusedKey) summary.focus({ preventScroll: true });
  });
  const shown = data.alerts.length;
  document.querySelector("#alert-results").textContent = data.events
    ? `${data.events.toLocaleString()} ${filtered ? "matching alerts" : "stored alerts"} in ${data.groups.toLocaleString()} group${data.groups === 1 ? "" : "s"}. Showing the ${shown === data.groups ? "" : "newest "}${shown.toLocaleString()} group${shown === 1 ? "" : "s"}.`
    : "";
  moreButton.hidden = shown >= data.groups || alertLimit >= MAX_ALERT_LIMIT;
}

// "refresh" is the page timer. It does not count as somebody using the GUI.
async function loadHistory(action = "alerts") {
  const query = filterQuery();
  query.set("limit", alertLimit);
  const request = query.toString();
  latestRequest = request;
  try {
    const response = await apiFetch(`/api/history/${action}?${request}`);
    const data = await response.json();
    if (latestRequest !== request) return; // The filters changed while waiting.
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    alertStatus.textContent = data.message;
    // Draw only on a change, so a refresh does not disturb reading.
    const content = request + JSON.stringify(data.alerts);
    if (content === shownContent) return;
    shownContent = content;
    renderAlerts(data);
  } catch (error) {
    if (latestRequest !== request) return;
    alertStatus.textContent = `${error.message}${shownContent ? " Showing the last alerts received." : ""} Trying again automatically.`;
  }
}

let filterTimer = null;
[ ["#alert-search", "search"], ["#alert-source-ip", "sourceIp"], ["#alert-destination-ip", "destinationIp"], ["#alert-severity", "severity"], ["#alert-protocol", "protocol"], ["#alert-date-from", "from"], ["#alert-date-to", "to"] ].forEach(([selector, key]) => {
  document.querySelector(selector).addEventListener("input", (event) => {
    alertFilters[key] = event.target.value;
    alertLimit = ALERT_PAGE;
    clearTimeout(filterTimer);
    filterTimer = setTimeout(loadHistory, 300);
  });
});
document.querySelector("#alert-normal").addEventListener("change", (event) => {
  alertFilters.normal = event.target.checked;
  alertLimit = ALERT_PAGE;
  loadHistory();
});
moreButton.addEventListener("click", () => {
  alertLimit = Math.min(alertLimit + ALERT_PAGE, MAX_ALERT_LIMIT);
  loadHistory();
});

// Every stored alert, one section for each day. The rows arrive sorted, most urgent first.
function incidentReport(data, period) {
  const rules = data.rules.map((rule) => {
    const alert = parseAlert(rule.line);
    const severity = severityFor({ priority: rule.priority });
    const color = { high: "red", medium: "amber" }[severity.key];
    return { ...rule, ...alert.incident, signature: alert.signature, total: 0,
      severity: color ? { text: severity.label, color } : severity.label };
  });
  const number = (value) => value.toLocaleString("en-GB");
  const alerts = (count) => `${number(count)} alert${count === 1 ? "" : "s"}`;
  const sum = (rows) => rows.reduce((count, row) => count + row[4], 0);

  const found = new Map(data.days.map((day) => [day.day, day.rows]));
  const days = [];
  if (data.days.length) {
    // Noon UTC, so that daylight saving time cannot skip or repeat a day.
    const last = new Date(`${data.days[data.days.length - 1].day}T12:00Z`);
    for (let date = new Date(`${data.days[0].day}T12:00Z`); date <= last; date.setUTCDate(date.getUTCDate() + 1)) {
      const rows = found.get(date.toISOString().slice(0, 10)) || [];
      rows.forEach((row) => { rules[row[0]].total += row[4]; });
      days.push({
        name: localText((language) => date.toLocaleDateString(language, { weekday: "long", year: "numeric", month: "long", day: "numeric", timeZone: "UTC" })),
        rows,
        warnings: rows.filter(([rule]) => !rules[rule].normal),
        normal: rows.filter(([rule]) => rules[rule].normal),
      });
    }
  }

  const report = new PdfReport("Snort Incident Report");
  report.paragraph(`Generated ${localText((language) => new Date().toLocaleString(language))} · ${period} · ${alerts(days.reduce((count, day) => count + sum(day.rows), 0))}`);
  report.paragraph("Every stored alert is counted in this report. Alerts of one rule between the same two addresses on the same day share one row, with their number and the first and last time. Times are those of the Snort computer. An alert shows matching traffic; it does not prove that an attack succeeded.");
  if (!days.length) {
    report.paragraph("No alerts are stored for this period.");
    return report;
  }
  report.heading("Alerts by day");
  report.table([["Day", 40], ["Warnings", 20], ["Normal activity", 20], ["Total", 20]],
    days.map((day) => [day.name, number(sum(day.warnings)), number(sum(day.normal)), number(sum(day.rows))]));
  const detail = (title, rows) => {
    if (!rows.length) return;
    report.heading(`${title}: ${alerts(sum(rows))}`, 2);
    report.table([["Rule", 27], ["Severity", 8], ["Source", 19], ["Destination", 19], ["Protocol", 7], ["Alerts", 6], ["First", 7], ["Last", 7]],
      rows.map(([rule, source, destination, protocol, count, first, last]) => [
        `${rules[rule].title} (SID ${rules[rule].sid})`, rules[rule].severity, source, destination, protocol, number(count), first, last]));
  };
  days.forEach((day) => {
    report.heading(day.name);
    if (!day.rows.length) report.paragraph("No alerts were stored on this day. Snort may have been off.");
    detail("Warnings", day.warnings);
    detail("Normal activity", day.normal);
  });
  report.heading("What the rules mean");
  report.table([["Rule", 22], ["Severity", 8], ["Alerts", 7], ["Explanation", 42], ["Snort signature", 21]],
    [...rules].sort((a, b) => b.total - a.total).map((rule) => [
      `${rule.title} (SID ${rule.sid})`, rule.severity, number(rule.total), rule.explanation, rule.signature]));
  return report;
}

document.querySelector("#export-alerts-pdf").addEventListener("click", (event) => savePdf(event.currentTarget, async () => {
  const query = filterQuery();
  const { from, to } = alertFilters;
  const dates = new URLSearchParams([...query].filter(([name]) => name === "from" || name === "to"));
  const response = await apiFetch(`/api/history/report?${dates}`);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
  const period = from || to ? `${from || "first alert"} to ${to || "today"}` : "All stored days";
  return { report: incidentReport(data, period), name: "snort-incident-report", from, to };
}));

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
    explanation: "The rule alerts after more than 50 ICMP echo requests reach one HOME_NET address within 10 seconds. This can indicate a flood, but may also be a test or burst of legitimate traffic.",
  },
  1000003: {
    title: "Possible TCP SYN flood",
    explanation: "The rule alerts after more than 100 TCP SYN packets reach one destination within 10 seconds. SYN packets start TCP connections; this threshold alone does not prove a successful or distributed denial-of-service attack.",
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
  1000047: {
    title: "File sharing connection attempt",
    explanation: "A device tried to open a file sharing (SMB) connection to HOME_NET on port 139 or 445. This is normal for shared folders inside your own network. Check the source if you do not know it.",
  },
  1000048: {
    title: "Remote desktop connection attempt",
    explanation: "A device tried to open a remote desktop connection to HOME_NET, using RDP (port 3389) or VNC (port 5900). This shows an attempt to connect, not a successful login.",
  },
  1000049: {
    title: "Database connection attempt",
    explanation: "A device tried to connect to a database port in HOME_NET. Databases should normally accept connections only from the computers that need them. This shows an attempt, not a successful login.",
  },
  1000071: {
    title: "Connection to another port",
    explanation: "A device tried to connect to a HOME_NET port that has no rule of its own. Look at the destination port to see which service it tried to reach. This does not show whether the port was open.",
  },
  1000072: {
    title: "DNS query on an unusual port",
    explanation: "A packet looks like a DNS query but does not use port 53. Some apps do this on purpose, but it can also be a way around DNS monitoring. Check the source and the destination port.",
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
  1000046: {
    title: "Possible LAND attack",
    explanation: "A packet claimed to come from the same address it was sent to. Normal devices do not do this; it is an old attack that can hang a computer.",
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
    explanation: "One device received more than 20 'name does not exist' replies within 60 seconds. Malware searching for its server does this, but a wrong DNS setting can too. Reverse lookups and retries with a search domain are not counted.",
  },
  1000070: {
    title: "DNS zone transfer attempt",
    explanation: "A host asked an internal DNS server for a copy of all its names. Only backup DNS servers should do this; check whether the server refused.",
  },
  1000073: {
    title: "Possible amplification DDoS",
    explanation: "One HOME_NET address got more than 200 big answers from DNS, NTP, SSDP or similar servers within 10 seconds. In this attack, public servers are tricked into sending answers that nobody asked for. A very busy DNS server can also cause it.",
  },
  1000074: {
    title: "Possible TCP flood without a connection",
    explanation: "One HOME_NET address got more than 500 TCP packets within 10 seconds that belong to no open connection. This fits an ACK, SYN-ACK or RST flood. It can also appear just after Snort restarts during a big download.",
  },
  1000075: {
    title: "ICMP redirect (possible MITM)",
    explanation: "A device was told to send its traffic another way. An attacker can use this to read the traffic of other devices. Check that the source is your own router.",
  },
  1000076: {
    title: "Unknown DHCP server (possible MITM)",
    explanation: "A device that is not on your list of DHCP servers gave out a network address. It can name itself as the router and read all traffic. If it is your own server, add its address to rule 1000076.",
  },
  1000077: {
    title: "Unknown IPv6 router (possible MITM)",
    explanation: "A device announced itself as the IPv6 router. Computers accept this by themselves and may send their traffic through it. If it is your own router, leave it out in rule 1000077.",
  },
  1000078: {
    title: "IPv6 redirect (possible MITM)",
    explanation: "A device was told to send its IPv6 traffic another way. An attacker can use this to read the traffic of other devices. Check that the source is your own router.",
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

// The texts above are for the rules that come with the GUI. Other rules can have the same numbers,
// because most examples start at 1000001, so the group in front of the name must fit too.
const ownRuleName = /^(AFTER HOURS|DNS|ENCRYPTED DNS|HTTPS|LOCAL|MITM|PORT|SERVICE|SUSPICIOUS DNS|WEB) - /;

// All other rules are explained by the class that their author gave them. Snort writes it in the alert.
const classTexts = {
  "attempted information leak": "Somebody may be trying to find out more about a computer or your network, for example which services it runs. This is often the first step of an attack.",
  "information leak": "A computer may have given away information about itself.",
  "large scale information leak": "A computer may have given away a lot of information.",
  "attempted denial of service": "This looks like an attempt to overload or crash a device, so that nobody can use it.",
  "denial of service": "A device may have been overloaded or crashed. Check that it still works.",
  "detection of a denial of service attack": "A device may have been overloaded or crashed. Check that it still works.",
  "attempted user privilege gain": "This looks like an attempt to break into a computer through one of its programs.",
  "unsuccessful user privilege gain": "Somebody tried to get access to a computer and seems to have failed.",
  "successful user privilege gain": "Somebody may have got access to a computer. Check that computer now.",
  "attempted administrator privilege gain": "This looks like an attempt to take full control of a computer.",
  "successful administrator privilege gain": "Somebody may have taken full control of a computer. Check that computer now.",
  "decode of an rpc query": "A device asked a computer which remote services (RPC) it offers. Some company networks do this all day, but attackers also use it to look for weak spots.",
  "executable code was detected": "The traffic contains bytes that are used to take over programs (shellcode). Downloads and other files can contain the same bytes by chance.",
  "a suspicious filename was detected": "The traffic names a file that attackers often use or ask for.",
  "an attempted login using a suspicious username was detected": "Somebody tried to sign in with a username that attackers often try.",
  "a system call was detected": "The traffic contains a command for the operating system, which is rare in normal traffic.",
  "a tcp connection was detected": "A device opened a connection. That alone is normal.",
  "a network trojan was detected": "This looks like harmful software (malware) that uses the network. Check the device in your network for viruses.",
  "a client was using an unusual port": "A program used a port that is not usual for it.",
  "detection of a network scan": "Somebody is searching the network for devices or open ports. This is often the first step of an attack.",
  "detection of a non-standard protocol or event": "The traffic uses something that is rare on a normal network.",
  "access to a potentially vulnerable web application": "Somebody opened a web page that has a security hole in some versions. This is normal if the website uses that page and is up to date.",
  "web application attack": "The request looks like an attack on a website.",
  "generic icmp event": "A device sent a ping or another control message. This is mostly normal.",
  "inappropriate content was detected": "The traffic contains words that do not belong on most school or office networks.",
  "potential corporate privacy violation": "The traffic may be against the rules of your network. It is not an attack by itself.",
  "attempt to login by a default username and password": "Somebody tried to sign in with a password that a device has when it is new. Change such passwords on your devices.",
  "sensitive data": "The traffic seems to contain private data, such as a card number.",
  "known malicious file or file based exploit": "Somebody sent a file that is known to be harmful. Do not open it, and check the device that received it.",
  "known malware command and control traffic": "This looks like harmful software (malware) that gets its orders over the network. Check the device in your network for viruses now.",
  "known client side exploit attempt": "This looks like an attempt to break into a computer through a page or a file that it opened.",
  "not suspicious traffic": "The author of the rule counts this traffic as harmless.",
};
classTexts["senstive data"] = classTexts["sensitive data"]; // Snort 2.9 spells it like this.

// These classes say little, so known words in the name of the rule come first.
const vagueClassTexts = {
  "potentially bad traffic": "This traffic is unusual. It can be part of an attack, but faulty devices and normal programs cause it too.",
  "misc attack": "This looks like an attack of a kind that has no class of its own.",
  "misc activity": "The rule only records that something happened. That is often normal.",
  "generic protocol command decode": "Snort saw a command of a network protocol. This is mostly for information and often normal.",
  "a suspicious string was detected": "The traffic contains a text that attackers use too. It can also match by chance.",
  "unknown traffic": "The author of the rule does not say what kind of traffic this is.",
};

const nameTexts = [
  [/ddos|dos attack|syn flood|udp flood|icmp flood|flood detected|potential flood/i, "The name says that this is about a flood: so many packets that a device cannot keep up. Check that the device still works, and how many sources take part."],
  [/port.?scan|scan detected|network sweep|reconnaissance|nmap/i, "The name says that somebody is searching for devices or open ports. This is often the first step of an attack. Check whether you know the source."],
  [/brute.?force|failed login|authentication.*fail|login attempt/i, "The name says that somebody tried to sign in, maybe by guessing passwords. Check the source and the sign-in log of the destination."],
  [/malware|trojan|command.?and.?control|\bc2\b|botnet/i, "The name says that this looks like harmful software (malware). Check the device in your network for viruses."],
  [/exploit|sql injection|cross.?site|shellcode|vulnerability/i, "The name says that somebody tried to use a security hole. Check that the software on the destination is up to date."],
  [/policy|blocked|forbidden|blacklist|reputation/i, "The rule looks for traffic that may not be allowed on your network. Check whether you expect it."],
];

// What a rule is about, by the first two words of its name. The first match counts.
const ruleSubjects = [
  [/web[-_]client|browser|activex|exploit[-_]kit/i, "web browsers and the pages they open"],
  [/\bweb\b|\bweb_|webapp|http|\biis\b|apache/i, "websites and web servers"],
  [/sql|oracle/i, "databases"],
  [/netbios|smb|samba|\bdce/i, "Windows file sharing"],
  [/smtp|imap|\bpop\d?\b|mail/i, "e-mail"],
  [/ftp/i, "file transfers"],
  [/dns/i, "DNS, which finds the addresses of websites"],
  [/icmp/i, "ICMP, the messages for pings and routes"],
  [/telnet|ssh|rservices|finger|\bx11\b|rpc/i, "remote access to computers"],
  [/snmp/i, "SNMP, which manages routers, switches and printers"],
  [/\bsip\b|voip/i, "phone calls over the internet"],
  [/\bchat\b|p2p|multimedia|\bgames?\b|social/i, "chat, media, games and file sharing"],
  [/scada|modbus|dnp3|s7comm|iec104/i, "the control of machines in industry"],
];

function explainOtherRule(gid, name, classification) {
  const kind = classification.toLowerCase();
  const beginning = name.split(" ", 2).join(" ");
  const find = (list, text) => list.find(([words]) => words.test(text))?.[1];
  let meaning = classTexts[kind] || find(nameTexts, name) || vagueClassTexts[kind];
  if (!meaning && classification) meaning = `The author of the rule calls this “${classification}”.`;
  else if (!meaning && gid !== 1) meaning = "This check is built into Snort. It reports traffic that is damaged or unusual for its kind, which faulty programs cause as well as attacks.";
  else if (!meaning) meaning = "The author of this rule gave it no class, so only its name says what it looks for.";
  const subject = find(ruleSubjects, beginning);
  return subject ? `${meaning} The rule is about ${subject}.` : meaning;
}

// Advice for the reader of an alert from another rule, added to its explanation. An empty text adds nothing.
// severity is "high", "medium", "low", "informational" or "unassigned". count is how often the alert came.
function nextStep(severity, count) {
  // TODO(human)
  return "";
}

function classifyIncident(gid, sid, name, classification) {
  // Snort 3 finds a LAND attack itself, under this number.
  if (gid === 116 && sid === 151) return { sid, ...localRuleDescriptions[1000046] };
  if (gid === 1 && localRuleDescriptions[sid] && ownRuleName.test(name)) return { sid, ...localRuleDescriptions[sid] };
  if (gid === 112) {
    return { sid, title: "Possible ARP spoofing (MITM)", explanation: "A device sent an ARP message with a MAC address that does not match. An attacker does this to place itself between two devices. It also happens after a router or network card was replaced and snort.lua still has the old MAC address." };
  }
  // Older versions wrote BLOCK LIST in front of the restricted websites.
  const [, address, website] = name.match(/^(?:RESTRICTED|BLOCK LIST) - (?:Address (\S+)|(\S+) Website (?:Lookup|Connection))$/) || [];
  if (address) return { sid, title: name, explanation: `A device exchanged traffic with ${address}, which is on your list of restricted websites.` };
  if (website) {
    return { sid, title: name, explanation: `A device looked up or opened ${website}, which is on your list of restricted websites. Apps and web pages also do this in the background, so it does not prove that a person opened the website.` };
  }
  return { sid, title: name || `Rule ${sid}`, explanation: explainOtherRule(gid, name, classification), other: true };
}

function renderSourceAlertChart(topSources) {
  sourceAlertChart.replaceChildren();
  const sources = topSources.slice(0, 8);
  if (!sources.length) {
    sourceChartStatus.textContent = "No alerts in the last 24 hours.";
    return;
  }
  sourceChartStatus.textContent = `Showing the ${sources.length} busiest source IP${sources.length === 1 ? "" : "s"} of the last 24 hours.`;
  const maxCount = sources[0].count;
  sources.forEach(({ ip, count }) => {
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
    value.textContent = count.toLocaleString();
    row.append(label, track, value);
    sourceAlertChart.appendChild(row);
  });
}

function parseAlert(line) {
  const priorityMatch = line.match(/\[Priority:\s*(\d+)\]/i);
  const [gid, sid, revision] = (line.match(/\[(\d+):(\d+):(\d+)\]/) || []).slice(1).map(Number);
  // The name of the rule. Snort 3 puts it in quotation marks.
  const signature = (line.match(/\[\*\*\]\s*(?:\[[\d:]+\]\s*)?(.*?)\s*\[\*\*\]/)?.[1] || "").replace(/^"(.*)"$/, "$1");
  const protocolMatch = line.match(/\{([^}]+)\}/);
  const classification = line.match(/\[Classification:\s*([^\]]+)\]/i)?.[1]?.trim() || "";
  const endpoints = line.match(/(?:\}\s*)?(\S+)\s+->\s+(\S+)/);
  // Snort writes no priority for ARP spoofing. alert_history.py stores it as high too.
  const priority = priorityMatch ? Number(priorityMatch[1]) : gid === 112 ? 1 : null;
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
    incident: classifyIncident(gid, sid, signature, classification),
    priority,
    classification,
    revision,
    protocol,
    source,
    destination,
  };
}

// activity holds [high, medium, low] counts for each of the last 60 seconds.
function drawActivityChart(activity) {
  const svgNS = "http://www.w3.org/2000/svg";
  const width = 900;
  const height = 250;
  const left = 42;
  const right = 12;
  const top = 18;
  const bottom = 36;
  const plotWidth = width - left - right;
  const plotHeight = height - top - bottom;
  const bins = Object.fromEntries(["high", "medium", "low"].map((key, index) => [key, activity.map((second) => second[index])]));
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

function renderProtocolChart(protocols) {
  const counts = { TCP: protocols.TCP || 0, UDP: protocols.UDP || 0, ICMP: protocols.ICMP || 0, Other: protocols.OTHER || 0 };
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
    value.textContent = count.toLocaleString();
    row.append(label, track, value);
    protocolChart.appendChild(row);
  });
}

function renderIpTable(pairs) {
  const groups = { ipv4: [], ipv6: [], mixed: [] };
  pairs.forEach((entry) => {
    const sourceFamily = getIpFamily(entry.src);
    const destinationFamily = getIpFamily(entry.dst);
    const group = sourceFamily === destinationFamily && sourceFamily !== "other" ? sourceFamily : "mixed";
    groups[group].push(entry);
  });
  Object.entries(ipTableBodies).forEach(([family, body]) => {
    const entries = groups[family].sort((a, b) => b.last - a.last);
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
      const values = [entry.src, entry.dst, entry.count.toLocaleString(), entry.priority === null ? "Unknown" : String(entry.priority), new Date(entry.last * 1000).toLocaleString()];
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
  const total = pairs.length ? pairs[0].total : 0;
  document.querySelector("#ip-table-updated").textContent = `${total > pairs.length ? `Latest ${pairs.length} of ${total} pairs · ` : ""}Updated ${new Date().toLocaleTimeString()}`;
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

async function loadSummary() {
  const live = document.querySelector("#dashboard-live");
  try {
    const response = await apiFetch("/api/history/summary");
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    renderSourceAlertChart(data.topSources);
    renderProtocolChart(data.protocols);
    renderIpTable(data.pairs);
    drawActivityChart(data.activity);
    fillSuggestions("#alert-source-ips", data.addresses.src);
    fillSuggestions("#alert-destination-ips", data.addresses.dst);
    document.querySelector("#normal-count").textContent = ` (${data.normal.toLocaleString()} in the last 24 hours)`;
    document.querySelector("#stat-total").textContent = data.total.toLocaleString();
    document.querySelector("#stat-sources").textContent = data.sources.toLocaleString();
    document.querySelector("#stat-high").textContent = data.high.toLocaleString();
    document.querySelector("#stat-flood").textContent = data.rules
      .filter((rule) => rule.gid === 1 && floodRuleSids.has(rule.sid))
      .reduce((sum, rule) => sum + rule.count, 0).toLocaleString();
    live.textContent = "Live · 10s";
    live.className = "status-pill good";
  } catch (error) {
    // Keep the last numbers on screen; a short connection loss should not erase them.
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
    renderHostLinks(hostIps, data.links);
  } catch (error) {
    renderList(hostIps, [], `Unable to load IPs: ${error.message}`);
  }
}

const macList = document.querySelector("#mac-warnings");
const macError = document.querySelector("#mac-error");
let shownMacWarnings = "";

function macWarningText(warning) {
  const ips = warning.ips.join(", ");
  if (warning.kind === "changed") {
    return {
      title: warning.gateway ? "The gateway’s MAC address changed" : `The MAC address of ${ips} changed`,
      text: `${ips} was ${warning.known.join(" or ")} and is now ${warning.mac}. `
        + (warning.gateway
          ? "All internet traffic goes through the gateway, so this can be a man-in-the-middle attack. It is normal only if the router was replaced or you joined another network."
          : "Another device may be using this address. It is normal if the router gave the address to a different device, or a phone uses a private MAC address."),
    };
  }
  if (warning.kind === "own") {
    return {
      title: "Another device uses this computer’s MAC address",
      text: `${ips} answers with ${warning.mac}, which belongs to this computer. The address was probably copied, for example with a cloned virtual machine.`,
    };
  }
  return {
    title: warning.gateway ? "Another address uses the gateway’s MAC address" : "One MAC address is used by several IP addresses",
    text: `${warning.mac} is used by ${ips}. This can be ARP spoofing or a copied MAC address. It is normal for a router or server that has several addresses.`,
  };
}

async function resolveMacWarning(warning, trust) {
  macError.hidden = true;
  try {
    const response = await apiFetch("/api/mac-warnings/resolve", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: warning.id, mac: warning.mac, ips: warning.ips, trust }),
    });
    if (!response.ok) throw new Error((await response.json()).error || `Server error (${response.status})`);
  } catch (error) {
    macError.textContent = error.message;
    macError.hidden = false;
  }
  await loadMacWarnings();
}

function macWarningItem(warning) {
  const { title, text } = macWarningText(warning);
  const item = document.createElement("li");
  item.className = `mac-warning${warning.gateway || warning.kind === "own" ? " severe" : ""}`;
  const heading = document.createElement("strong"); heading.textContent = title;
  const explanation = document.createElement("p"); explanation.textContent = text;
  const when = document.createElement("p"); when.className = "muted";
  when.textContent = `First seen ${new Date(warning.first * 1000).toLocaleString()}. `
    + (warning.active ? "Still happening." : "Not seen in the latest check.");
  const actions = document.createElement("div"); actions.className = "panel-actions";
  [["This is expected", true, "Accept these addresses and stop warning about them"],
    ["Clear", false, "Remove the warning. It returns if this happens again"]].forEach(([label, trust, hint]) => {
    const button = document.createElement("button");
    button.type = "button"; button.className = "ghost small"; button.textContent = label; button.title = hint;
    button.addEventListener("click", () => resolveMacWarning(warning, trust));
    actions.appendChild(button);
  });
  item.append(heading, explanation, when, actions);
  return item;
}

async function loadMacWarnings() {
  const status = document.querySelector("#mac-status");
  const pill = document.querySelector("#mac-pill");
  try {
    const response = await apiFetch("/api/mac-warnings");
    if (!response.ok) throw new Error(`Server error (${response.status})`);
    const data = await response.json();
    const count = data.warnings.length;
    status.textContent = `Watching ${data.watched} IPv4 address${data.watched === 1 ? "" : "es"}. `
      + (data.gatewayMacs.length ? `Gateway ${data.gateway} is ${data.gatewayMacs.join(" or ")}.` : "The gateway has not been seen yet.");
    pill.textContent = count ? `${count} warning${count === 1 ? "" : "s"}` : "No warnings";
    pill.className = `status-pill ${count ? "bad" : "good"}`;
    // Redraw only on a change, so a refresh does not take the focus off a button.
    const content = JSON.stringify(data.warnings.map(({ last, ...rest }) => rest));
    if (content !== shownMacWarnings) {
      shownMacWarnings = content;
      macList.replaceChildren(...data.warnings.map(macWarningItem));
    }
  } catch (error) {
    status.textContent = `Unable to check MAC addresses: ${error.message}`;
    pill.textContent = "Unknown";
    pill.className = "status-pill unknown";
  }
}

refreshHostButton.addEventListener("click", loadHost);

startPolling(() => Promise.all([loadSummary(), loadHistory("refresh"), loadServiceStatus(), loadMacWarnings()]), 10_000);
loadHost();
