const dnsStatus = document.querySelector("#dns-page-status");
const dnsQueryList = document.querySelector("#dns-query-list");
const dnsSearch = document.querySelector("#dns-search");
const dnsTimeFilter = document.querySelector("#dns-time-filter");
const dnsDomainFilter = document.querySelector("#dns-domain-filter");
const dnsStatusFilter = document.querySelector("#dns-status-filter");
const dnsDestinationFilter = document.querySelector("#dns-destination-filter");
const dnsMore = document.querySelector("#dns-more");
// A long list is slow to draw and to scroll on a phone.
const DNS_PAGE = window.matchMedia("(max-width: 600px)").matches ? 20 : 50;
let dnsLimit = DNS_PAGE;
let shownRequests = "";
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
    makeDetailCell("Detection Reason", query.detectionReason || "No suspicious-name rule matched"),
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
  const shown = queries.slice(0, dnsLimit);
  dnsMore.hidden = shown.length === queries.length;
  const selected = queries.find((query) => requestKey(query) === selectedKey) || queries[0];
  // With no match the choice is kept, so it comes back when the filter is cleared.
  if (selected) selectedKey = requestKey(selected);
  updateFlow(selected);
  // Draw only on a change, so a refresh does not disturb reading.
  const content = JSON.stringify([shown, selectedKey, expandedKey, dnsQueries.length > 0]);
  if (content === shownRequests) return;
  shownRequests = content;
  dnsQueryList.replaceChildren();
  if (!queries.length) {
    const row = dnsQueryList.insertRow();
    const cell = row.insertCell();
    cell.colSpan = 7;
    cell.textContent = dnsQueries.length
      ? "No DNS requests match these filters."
      : "No DNS lookups captured yet. Cached and encrypted DNS may not be visible.";
    return;
  }

  shown.forEach((query) => {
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
    statusCell.dataset.label = "Status";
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
    : "Names on your restricted list or matching a suspicious DNS rule";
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
    shownRequests = "";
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
async function dnsReport() {
  const start = document.querySelector("#dns-report-start").value;
  const end = document.querySelector("#dns-report-end").value;
  const destinationFilter = dnsDestinationFilter.value.trim().toLowerCase();
  const statusFilter = dnsStatusFilter.value;
  const startTime = start ? new Date(`${start}T00:00:00`).getTime() : null;
  // The date is moved and not the hours, because a day can have 23 or 25 hours.
  const dayAfter = new Date(`${end}T00:00:00`);
  dayAfter.setDate(dayAfter.getDate() + 1);
  const endTime = end ? dayAfter.getTime() : null;
  if (startTime != null && endTime != null && startTime >= endTime) {
    throw new Error("The start date must be before the end date.");
  }
  // Asked from the server again, because it records there who made a report and when.
  const period = new URLSearchParams();
  if (startTime != null) period.set("from", Math.floor(startTime / 1000));
  if (endTime != null) period.set("to", Math.floor(endTime / 1000));
  const response = await apiFetch(`/api/dns/report?${period}`);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
  const queries = data.queries.filter((query) => {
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
  // Normal websites can share an address with a suspicious one, so only the suspicious requests count.
  const suspiciousQueries = queries.filter((query) => queryStatus(query) === "Suspicious");
  const suspicious = new Map();
  suspiciousQueries.forEach((query) => {
    const ips = query.publicIps || [];
    (ips.length ? ips : ["No address returned"]).forEach((ip) => suspicious.set(ip, [...(suspicious.get(ip) || []), query]));
  });
  const dateText = (value) => {
    const time = Number(value);
    return Number.isFinite(time) ? localText((language) => new Date(time).toLocaleString(language)) : "Unavailable";
  };
  const listValue = (values) => [...new Set(values.filter(Boolean))].join(", ") || "Unavailable";
  const statusCell = (status) => ({ text: status, color: { Suspicious: "red", Normal: "green" }[status] || "amber" });
  const destinationRows = [...grouped.entries()].sort(([left], [right]) => left.localeCompare(right)).map(([ip, records]) => {
    const timestamps = records.map((query) => Number(query.timestamp)).filter(Number.isFinite);
    const states = records.map(queryStatus);
    const state = states.includes("Suspicious") ? "Suspicious" : states.includes("Unknown") ? "Attention" : "Normal";
    return [ip, listValue(records.map((query) => query.domain)), listValue(records.map((query) => query.source)), records.length,
      timestamps.length ? dateText(Math.min(...timestamps)) : "Unavailable", timestamps.length ? dateText(Math.max(...timestamps)) : "Unavailable",
      listValue(records.map((query) => query.recordType)), statusCell(state)];
  });
  const requestRows = queries.map((query) => [dateText(query.timestamp), query.source || "Unavailable",
    query.destinationDnsServer || "Unavailable", query.domain || "Unavailable", query.recordType || "Unavailable",
    (query.publicIps || []).join(", ") || "No resolved address captured", query.responseCode || "Unavailable", statusCell(queryStatus(query))]);
  const suspiciousRows = [...suspicious.entries()].map(([ip, records]) => [ip,
    listValue(records.map((query) => query.detectionReason)), listValue(records.map((query) => query.relatedSnortAlert)),
    listValue(records.map((query) => query.domain)), records.length]);
  const times = queries.map((query) => Number(query.timestamp)).filter(Number.isFinite);
  const reportPeriod = times.length || start || end
    ? `${start || (times.length ? dateText(Math.min(...times)) : "the first record")} to ${end || (times.length ? dateText(Math.max(...times)) : "now")}`
    : "No records";
  const report = new PdfReport("DNS Destination IP Analysis Report");
  report.paragraph(`Generated: ${dateText(Date.now())}\nReporting period: ${reportPeriod}\n`
    + `Destination filter: ${destinationFilter || "All destinations"}\nSecurity status: ${statusFilter === "all" ? "All statuses" : statusFilter}`);
  const table = (columns, rows) => (rows.length ? report.table(columns, rows)
    : report.paragraph("No DNS records match the selected filters."));
  report.heading("Summary");
  table([["Total DNS requests", 1], ["Unique destination IPs", 1], ["Unique domains", 1], ["Unique source PCs", 1], ["Suspicious requests", 1]],
    [[queries.length, grouped.size, uniqueDomains.size, uniqueSources.size, suspiciousQueries.length]]);
  report.heading("Destination IP overview");
  report.paragraph("DNS activity grouped by resolved destination IPs present in captured DNS responses.");
  table([["Destination IP", 17], ["Requested domains", 25], ["Source PC IPs", 15], ["Requests", 7], ["First observed", 11],
    ["Last observed", 11], ["Record types", 6], ["Security status", 8]], destinationRows);
  report.heading("Detailed DNS requests");
  table([["Timestamp", 11], ["Source PC IP", 15], ["DNS server", 14], ["Requested domain", 22], ["Record type", 6],
    ["Resolved destination IP", 17], ["Response code", 7], ["Security status", 8]], requestRows);
  report.heading("Suspicious destinations");
  report.paragraph("Only requests marked Suspicious appear here. Other websites can use the same address.");
  table([["Destination IP", 18], ["Detection reasons", 26], ["Related Snort alerts", 24], ["Requested domains", 24], ["DNS requests", 8]], suspiciousRows);
  return { report, name: "snort-dns-report", from: start, to: end };
}

document.querySelector("#export-dns-pdf").addEventListener("click", (event) => savePdf(event.currentTarget, dnsReport));
// A new filter starts at the top of the list again.
const filterChanged = () => {
  dnsLimit = DNS_PAGE;
  renderDnsQueries();
};
dnsSearch.addEventListener("input", filterChanged);
dnsTimeFilter.addEventListener("change", filterChanged);
dnsDomainFilter.addEventListener("change", filterChanged);
dnsStatusFilter.addEventListener("change", filterChanged);
dnsDestinationFilter.addEventListener("input", filterChanged);
dnsMore.addEventListener("click", () => {
  dnsLimit += DNS_PAGE;
  renderDnsQueries();
});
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
