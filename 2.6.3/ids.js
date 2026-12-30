const idsList = document.querySelector("#ids-list");
const idsStatus = document.querySelector("#ids-status");
const idsLog = document.querySelector("#ids-log");
const idsIp = document.querySelector("#ids-ip");
const idsHost = document.querySelector("#ids-host");
const idsTotal = document.querySelector("#ids-total");
const idsCount = document.querySelector("#ids-count");
const idsLast = document.querySelector("#ids-last");
const refreshButton = document.querySelector("#refresh-ids");
const idsChart = document.querySelector("#ids-chart");
const idsChartTotal = document.querySelector("#ids-chart-total");
const idsChartStatus = document.querySelector("#ids-chart-status");
const idsChartLegend = document.querySelector("#ids-chart-legend");
const phone = window.matchMedia("(max-width: 600px)").matches;
let latestSources = [];
let selectedIp = null;

function renderChart(sources) {
  idsChart.replaceChildren();
  idsChartLegend.replaceChildren();
  const visibleSources = sources.slice(0, 8);
  const maxCount = Math.max(1, ...visibleSources.map((source) => Number(source.count) || 0));
  const total = sources.reduce((sum, source) => sum + (Number(source.count) || 0), 0);
  idsChartTotal.textContent = `${total} alerts`;

  if (!visibleSources.length) {
    idsChartStatus.textContent = "No live source activity to graph.";
    return;
  }

  idsChartStatus.textContent = `Showing the ${visibleSources.length} busiest live source${visibleSources.length === 1 ? "" : "s"}.`;
  visibleSources.forEach((source, index) => {
    const name = source.host && source.host !== "-" ? source.host : source.ip || `Source ${index + 1}`;
    const count = Number(source.count) || 0;
    const bar = document.createElement("div");
    bar.className = "ids-chart-bar";
    bar.style.setProperty("--bar-height", `${Math.max(6, (count / maxCount) * 100)}%`);
    bar.title = `${name}: ${count} alerts`;
    const value = document.createElement("span");
    value.className = "ids-chart-value";
    // A phone has room for about four digits above a bar. The list below has the exact count.
    value.textContent = phone && count >= 10000 ? `${Math.round(count / 1000)}k` : String(count);
    bar.appendChild(value);
    idsChart.appendChild(bar);

    const label = document.createElement("div");
    label.className = "ids-chart-label";
    const labelName = document.createElement("strong");
    labelName.textContent = name;
    const labelIp = document.createElement("span");
    labelIp.textContent = source.ip || "IP unavailable";
    const labelCount = document.createElement("small");
    labelCount.textContent = `${count} alerts`;
    label.append(labelName, labelIp, labelCount);
    idsChartLegend.appendChild(label);
  });
}

function renderSources(sources) {
  idsList.innerHTML = "";
  if (!sources.length) {
    const item = document.createElement("li");
    item.textContent = "No source IPs found.";
    idsList.appendChild(item);
    return;
  }
  sources.forEach((source, index) => {
    const item = document.createElement("li");
    const label = source.host && source.host !== "-" ? source.host : source.ip;
    item.textContent = `${label} (${source.count} alerts)`;
    item.dataset.index = index;
    idsList.appendChild(item);
  });
}

function updateDetails(source) {
  idsIp.textContent = source.ip || "-";
  idsHost.textContent = source.host || "-";
  idsTotal.textContent = String(source.count || 0);
  idsLast.textContent = source.last || "-";
}

async function loadIds() {
  try {
    const response = await apiFetch("/api/ids");
    if (!response.ok) {
      throw new Error(`Server error (${response.status})`);
    }
    const data = await response.json();
    const sources = data.sources || [];
    latestSources = sources;
    renderSources(sources);
    renderChart(sources);
    idsLog.textContent = `Log: ${data.logPath || "-"}`;
    idsStatus.textContent = `${data.message || "IDS data loaded."} Refreshes every 10 seconds.`;
    idsCount.textContent = `${sources.length} sources`;
    if (sources.length) {
      // Keep the chosen source across a refresh.
      updateDetails(sources.find((source) => source.ip === selectedIp) || sources[0]);
    } else {
      updateDetails({ ip: "-", count: 0, last: "No recent alert line." });
    }
  } catch (error) {
    if (latestSources.length) {
      // Keep the last sources on screen; a short connection loss should not erase them.
      idsStatus.textContent = `${error.message} Showing the last sources received. Trying again automatically.`;
      return;
    }
    idsStatus.textContent = `IDS error: ${error.message}`;
    renderSources([]);
    idsLog.textContent = "Log: -";
    idsCount.textContent = "0 sources";
    renderChart([]);
    idsChartTotal.textContent = "0 alerts";
    idsChartStatus.textContent = "Unable to load live source activity.";
  }
}

idsList.addEventListener("click", (event) => {
  const source = latestSources[Number(event.target.closest("li")?.dataset.index)];
  if (!source) return;
  selectedIp = source.ip;
  updateDetails(source);
});
refreshButton.addEventListener("click", loadIds);
startPolling(loadIds, 10_000);
