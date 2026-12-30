const dnsStatus = document.querySelector("#dns-page-status");
const dnsQueryList = document.querySelector("#dns-query-list");
const dnsSearch = document.querySelector("#dns-search");
const dnsTimeFilter = document.querySelector("#dns-time-filter");
const dnsDomainFilter = document.querySelector("#dns-domain-filter");
const dnsStatusFilter = document.querySelector("#dns-status-filter");
const dnsDestinationFilter = document.querySelector("#dns-destination-filter");
let dnsQueries = [];
let selectedKey = null;
let expandedKey = null;

const valueOrDash = (value) => value || "—";
const requestKey = (query) => [query.timestamp, query.source, query.destinationDnsServer, query.domain].join("|");
const queryStatus = (query) => query.status || "Unknown";
const resolvedText = (query) => (query.publicIps || []).join(", ")
  || (query.responseCode ? "No address returned" : "Awaiting DNS response");

function updateFlow(query) {
  document.querySelector("#flow-client").textContent = query ? valueOrDash(query.source) : "Select a request";
  document.querySelector("#flow-server").textContent = query ? valueOrDash(query.destinationDnsServer) : "—";
  document.querySelector("#flow-domain").textContent = query ? valueOrDash(query.domain) : "—";
  document.querySelector("#flow-ip").textContent = query ? resolvedText(query) : "—";
}

function makeDetailCell(label, value) {
  const item = document.createElement("div");
  item.className = "dns-detail-item";
  const heading = document.createElement("strong");
  heading.textContent = label;
  const content = document.createElement("span");
  content.textContent = valueOrDash(value);
  item.append(heading, content);
  return item;
}

function appendDetails(query) {
  const detailsRow = dnsQueryList.insertRow();
  detailsRow.className = "dns-details-row";
  const cell = detailsRow.insertCell();
  cell.colSpan = 7;
  const details = document.createElement("section");
  details.className = "dns-request-details";
  details.setAttribute("aria-label", "DNS request details");
  details.append(
    makeDetailCell("Client IP", query.source),
    makeDetailCell("Destination DNS Server", query.destinationDnsServer),
    makeDetailCell("Requested Domain", query.domain),
    makeDetailCell("DNS Record Type", query.recordType),
    makeDetailCell("Resolved IP", resolvedText(query)),
    makeDetailCell("DNS Response Code", query.responseCode || "No DNS response captured"),
    makeDetailCell("Detection Reason", query.detectionReason || "No detection information available"),
    makeDetailCell("Related Snort Alert", query.relatedSnortAlert || "No related Snort alert available")
  );
  cell.append(details);
}

function filteredQueries() {
  const search = dnsSearch.value.trim().toLowerCase();
  const status = dnsStatusFilter.value;
  const domain = dnsDomainFilter.value;
  const rangeMinutes = Number(dnsTimeFilter.value);
  const cutoff = rangeMinutes ? Date.now() - rangeMinutes * 60 * 1000 : 0;
  return dnsQueries.filter((query) => {
    const searchable = [query.source, query.destinationDnsServer, query.domain, ...(query.publicIps || [])]
      .join(" ").toLowerCase();
    const timestamp = Number(query.timestamp);
    return (!search || searchable.includes(search))
      && (status === "all" || queryStatus(query) === status)
      && (!dnsDestinationFilter.value.trim() || (query.publicIps || []).some((ip) => ip.includes(dnsDestinationFilter.value.trim())))
      && (domain === "all" || query.domain === domain)
      && (!cutoff || (Number.isFinite(timestamp) && timestamp >= cutoff));
  });
}

function renderDnsQueries() {
  const queries = filteredQueries();
  dnsQueryList.replaceChildren();
  if (!queries.length) {
    const row = dnsQueryList.insertRow();
    const cell = row.insertCell();
    cell.colSpan = 7;
    cell.textContent = dnsQueries.length
      ? "No DNS requests match these filters."
      : "No DNS lookups captured yet. Cached and encrypted DNS may not be visible.";
    updateFlow(null);
    return;
  }

  const selected = queries.find((query) => requestKey(query) === selectedKey) || queries[0];
  selectedKey = requestKey(selected);
  updateFlow(selected);

  queries.slice(0, 200).forEach((query) => {
    const key = requestKey(query);
    const row = dnsQueryList.insertRow();
    row.className = `dns-request-row${key === selectedKey ? " is-selected" : ""}`;
    row.tabIndex = 0;
    row.dataset.requestKey = key;

    const expandCell = row.insertCell();
    const expand = document.createElement("button");
    expand.type = "button";
    expand.className = "dns-expand-button";
    expand.textContent = expandedKey === key ? "⌄" : "›";
    expand.setAttribute("aria-label", expandedKey === key ? "Hide request details" : "Show request details");
    expand.setAttribute("aria-expanded", String(expandedKey === key));
    expand.dataset.expandKey = key;
    expandCell.append(expand);

    const timestamp = Number(query.timestamp);
    const status = queryStatus(query);
    const values = [
      Number.isFinite(timestamp) ? new Date(timestamp).toLocaleString() : "—",
      query.source,
      query.destinationDnsServer,
      query.domain,
      resolvedText(query),
    ];
    const labels = ["Time", "Source PC (Client IP)", "Destination DNS Server", "Requested Domain", "Resolved IP (Destination)"];
    values.forEach((value, index) => {
      const cell = row.insertCell();
      cell.textContent = valueOrDash(value);
      cell.dataset.label = labels[index];
    });
    const statusCell = row.insertCell();
    const badge = document.createElement("span");
    badge.className = `dns-status-badge ${status.toLowerCase()}`;
    badge.textContent = status;
    statusCell.append(badge);

    if (expandedKey === key) appendDetails(query);
  });
}

function updateSummary(summary = {}) {
  document.querySelector("#dns-total-count").textContent = summary.totalRequests ?? dnsQueries.length;
  document.querySelector("#dns-domain-count").textContent = summary.uniqueDomains
    ?? new Set(dnsQueries.map((query) => (query.domain || "").toLowerCase()).filter(Boolean)).size;
  const suspicious = summary.suspiciousQueries;
  document.querySelector("#dns-suspicious-count").textContent = suspicious == null ? "—" : suspicious;
  document.querySelector("#dns-suspicious-note").textContent = suspicious == null
    ? "Detection data unavailable"
    : "Flagged by available detection data";
}

async function loadDnsQueries() {
  try {
    const response = await apiFetch("/api/dns", { cache: "no-store" });
    if (!response.ok) throw new Error(`Server error (${response.status})`);
    const data = await response.json();
    dnsQueries = data.queries || [];
    const currentDomain = dnsDomainFilter.value;
    const domains = [...new Set(dnsQueries.map((query) => query.domain).filter(Boolean))].sort((a, b) => a.localeCompare(b));
    // Rebuild only on a change, so a refresh does not close the open menu.
    if (dnsDomainFilter.dataset.domains !== domains.join()) {
      dnsDomainFilter.dataset.domains = domains.join();
      dnsDomainFilter.replaceChildren(new Option("All domains", "all"));
      domains.forEach((domain) => dnsDomainFilter.add(new Option(domain, domain)));
      dnsDomainFilter.value = domains.includes(currentDomain) ? currentDomain : "all";
    }
    updateSummary(data.summary || {});
    renderDnsQueries();
    dnsStatus.textContent = `${data.message || "Listening for DNS queries."} · Refreshes every 10 seconds.`;
  } catch (error) {
    if (dnsQueries.length) {
      // Keep the last requests on screen; a short connection loss should not erase them.
      dnsStatus.textContent = `${error.message} Showing the last requests received. Trying again automatically.`;
      return;
    }
    updateSummary({ totalRequests: 0, uniqueDomains: 0, suspiciousQueries: null });
    dnsQueryList.replaceChildren();
    const row = dnsQueryList.insertRow();
    const cell = row.insertCell();
    cell.colSpan = 7;
    cell.textContent = `DNS capture unavailable: ${error.message}. Check that the GUI backend is running.`;
    dnsStatus.textContent = "DNS capture unavailable.";
    updateFlow(null);
  }
}

document.querySelector("#refresh-dns").addEventListener("click", loadDnsQueries);
function escapeReportText(value) {
  return String(value ?? "Unavailable").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[character]);
}

function exportDnsReport() {
  const printWindow = window.open("", "_blank");
  if (!printWindow) {
    alert("Allow pop-ups to open the DNS report, then choose Save as PDF.");
    return;
  }
  const start = document.querySelector("#dns-report-start").value;
  const end = document.querySelector("#dns-report-end").value;
  const destinationFilter = dnsDestinationFilter.value.trim().toLowerCase();
  const statusFilter = dnsStatusFilter.value;
  const startTime = start ? new Date(`${start}T00:00:00`).getTime() : null;
  const endTime = end ? new Date(`${end}T00:00:00`).getTime() + 86400000 : null;
  if (startTime != null && endTime != null && startTime >= endTime) {
    printWindow.close();
    alert("The report start date must be before the end date.");
    return;
  }
  const queries = dnsQueries.filter((query) => {
    const timestamp = Number(query.timestamp);
    const ips = query.publicIps || [];
    return (startTime == null || (Number.isFinite(timestamp) && timestamp >= startTime))
      && (endTime == null || (Number.isFinite(timestamp) && timestamp < endTime))
      && (!destinationFilter || ips.some((ip) => ip.toLowerCase().includes(destinationFilter)))
      && (statusFilter === "all" || queryStatus(query) === statusFilter);
  });
  const grouped = new Map();
  queries.forEach((query) => (query.publicIps || []).forEach((ip) => {
    if (!grouped.has(ip)) grouped.set(ip, []);
    grouped.get(ip).push(query);
  }));
  const uniqueDomains = new Set(queries.map((query) => (query.domain || "").toLowerCase()).filter(Boolean));
  const uniqueSources = new Set(queries.map((query) => query.source).filter(Boolean));
  const suspicious = [...grouped.entries()].filter(([, records]) => records.some((query) => queryStatus(query) === "Suspicious"));
  const dateText = (value) => {
    const time = Number(value);
    return Number.isFinite(time) ? new Date(time).toLocaleString() : "Unavailable";
  };
  const listValue = (values) => [...new Set(values.filter(Boolean))].join(", ") || "Unavailable";
  const table = (headers, rows) => `<table><thead><tr>${headers.map((value) => `<th>${escapeReportText(value)}</th>`).join("")}</tr></thead><tbody>${rows.length
    ? rows.map((row) => `<tr>${row.map((value) => {
      const statusClass = value === "Suspicious" ? "suspicious" : value === "Normal" ? "normal" : value === "Attention" || value === "Unknown" ? "attention" : "";
      return `<td${statusClass ? ` class="${statusClass}"` : ""}>${escapeReportText(value)}</td>`;
    }).join("")}</tr>`).join("")
    : `<tr><td class="empty" colspan="${headers.length}">No DNS records match the selected filters.</td></tr>`}</tbody></table>`;
  const destinationRows = [...grouped.entries()].sort(([left], [right]) => left.localeCompare(right)).map(([ip, records]) => {
    const timestamps = records.map((query) => Number(query.timestamp)).filter(Number.isFinite);
    const states = records.map(queryStatus);
    const state = states.includes("Suspicious") ? "Suspicious" : states.includes("Unknown") ? "Attention" : "Normal";
    return [ip, listValue(records.map((query) => query.domain)), listValue(records.map((query) => query.source)), records.length,
      timestamps.length ? dateText(Math.min(...timestamps)) : "Unavailable", timestamps.length ? dateText(Math.max(...timestamps)) : "Unavailable",
      listValue(records.map((query) => query.recordType)), state];
  });
  const requestRows = queries.map((query) => [dateText(query.timestamp), query.source || "Unavailable",
    query.destinationDnsServer || "Unavailable", query.domain || "Unavailable", query.recordType || "Unavailable",
    (query.publicIps || []).join(", ") || "No resolved address captured", query.responseCode || "Unavailable", queryStatus(query)]);
  const suspiciousRows = suspicious.map(([ip, records]) => [ip,
    listValue(records.map((query) => query.detectionReason)), listValue(records.map((query) => query.relatedSnortAlert)),
    listValue(records.map((query) => query.domain)), records.length]);
  const times = queries.map((query) => Number(query.timestamp)).filter(Number.isFinite);
  const observedStart = times.length ? dateText(Math.min(...times)) : "No records";
  const observedEnd = times.length ? dateText(Math.max(...times)) : "No records";
  const periodStart = start || observedStart;
  const periodEnd = end || observedEnd;
  const generated = new Date().toLocaleString();
  const report = `<!doctype html><html><head><meta charset="utf-8"><title>DNS Destination IP Analysis Report</title><style>
    @page { size: A4 landscape; margin: 15mm 13mm 18mm; @bottom-right { content: "Page " counter(page) " of " counter(pages); color: #52657a; font: 9px Arial, sans-serif; } }
    * { box-sizing: border-box; } body { margin: 0; color: #182b3e; font: 10px/1.45 Arial, sans-serif; }
    h1,h2,h3 { color: #102b49; } h1 { font-size: 29px; margin: 28mm 0 18px; } h2 { font-size: 18px; margin: 0 0 10px; }
    h3 { font-size: 13px; margin: 14px 0 5px; } .cover { min-height: 175mm; page-break-after: always; border-top: 8px solid #173b60; padding: 20mm 10mm; }
    .eyebrow { color: #39749e; font-weight: 700; letter-spacing: 1.5px; text-transform: uppercase; } .meta { color: #52657a; line-height: 1.8; }
    .summary { page-break-after: always; } .cards { display: flex; gap: 8px; margin: 16px 0 22px; }
    .card { flex: 1; padding: 12px; border: 1px solid #c8d4df; background: #f2f6fa; } .card strong { display: block; color: #102b49; font-size: 21px; }
    table { width: 100%; border-collapse: collapse; margin: 8px 0 18px; } thead { display: table-header-group; } tr { page-break-inside: avoid; }
    th,td { padding: 6px; border: 1px solid #ccd6df; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
    th { color: #fff; background: #183b5b; } tbody tr:nth-child(even) { background: #f1f5f8; } .empty { text-align: center; color: #52657a; }
    .normal { color: #17623d; font-weight: bold; } .attention { color: #95600e; font-weight: bold; } .suspicious { color: #a52c37; font-weight: bold; }
    .section { page-break-before: always; } .note { color: #52657a; font-size: 9px; }
    @media print { h2,h3 { break-after: avoid; } }
    </style></head><body>
    <section class="cover"><p class="eyebrow">Snort GUI · DNS Monitoring</p><h1>DNS Destination IP Analysis Report</h1>
      <p class="meta"><b>Generated:</b> ${escapeReportText(generated)}<br><b>Reporting period:</b> ${escapeReportText(periodStart)} to ${escapeReportText(periodEnd)}<br>
      <b>Destination filter:</b> ${escapeReportText(destinationFilter || "All destinations")}<br><b>Security status:</b> ${escapeReportText(statusFilter === "all" ? "All statuses" : statusFilter)}</p></section>
    <section class="summary"><h2>Executive Summary</h2><p class="meta">DNS activity grouped by resolved destination IPs present in captured DNS responses.</p>
      <div class="cards"><div class="card"><strong>${queries.length}</strong>Total DNS requests</div><div class="card"><strong>${grouped.size}</strong>Unique destination IPs</div>
      <div class="card"><strong>${uniqueDomains.size}</strong>Unique domains</div><div class="card"><strong>${uniqueSources.size}</strong>Unique source PCs</div>
      <div class="card"><strong>${suspicious.length}</strong>Suspicious destinations</div></div>
      <h3>Destination IP overview</h3>${table(["Destination IP", "Requested domains", "Source PC IPs", "Requests", "First observed", "Last observed", "Record types", "Security status"], destinationRows)}</section>
    <section class="section"><h2>Detailed DNS Requests</h2>${table(["Timestamp", "Source PC IP", "DNS server", "Requested domain", "Record type", "Resolved destination IP", "Response code", "Security status"], requestRows)}</section>
    <section class="section"><h2>Suspicious Destination Analysis</h2><p class="note">Only destinations explicitly marked Suspicious in captured DNS records appear here.</p>
      ${table(["Destination IP", "Detection reasons", "Related Snort alerts", "Requested domains", "DNS requests"], suspiciousRows)}</section>
    </body></html>`;
  printWindow.document.open();
  printWindow.document.write(report);
  printWindow.document.close();
  printWindow.focus();
  printWindow.print();
}

document.querySelector("#export-dns-pdf").addEventListener("click", exportDnsReport);
dnsSearch.addEventListener("input", renderDnsQueries);
dnsTimeFilter.addEventListener("change", renderDnsQueries);
dnsDomainFilter.addEventListener("change", renderDnsQueries);
dnsStatusFilter.addEventListener("change", renderDnsQueries);
dnsDestinationFilter.addEventListener("input", renderDnsQueries);
dnsQueryList.addEventListener("click", (event) => {
  const expandButton = event.target.closest("[data-expand-key]");
  if (expandButton) {
    const key = expandButton.dataset.expandKey;
    expandedKey = expandedKey === key ? null : key;
    selectedKey = key;
    renderDnsQueries();
    return;
  }
  const row = event.target.closest("tr[data-request-key]");
  if (row) {
    selectedKey = row.dataset.requestKey;
    renderDnsQueries();
  }
});
dnsQueryList.addEventListener("keydown", (event) => {
  if ((event.key === "Enter" || event.key === " ") && event.target.matches("tr[data-request-key]")) {
    event.preventDefault();
    selectedKey = event.target.dataset.requestKey;
    renderDnsQueries();
  }
});

startPolling(loadDnsQueries, 10_000);
