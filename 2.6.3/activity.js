const activityRows = document.querySelector("#activity-rows");
const activityError = document.querySelector("#activity-error");
let shownActivity = "";

function activityRow(item) {
  const row = document.createElement("tr");
  const values = {
    Time: new Date(item.time * 1000).toLocaleString(),
    Event: item.event,
    Result: item.ok ? "OK" : "Failed",
    User: item.user || "—",
    Device: item.device || "—",
    Details: item.detail || "—",
  };
  for (const [label, value] of Object.entries(values)) {
    const cell = document.createElement("td");
    cell.dataset.label = label;
    cell.textContent = value;
    row.appendChild(cell);
  }
  if (item.changes) {
    const changes = document.createElement("details");
    changes.dataset.time = item.time;
    const summary = document.createElement("summary");
    summary.textContent = "Show changes";
    const text = document.createElement("pre");
    text.textContent = item.changes;
    changes.append(summary, text);
    // One wrapper, because each cell is a two-column grid on a phone.
    const wrapper = document.createElement("div");
    wrapper.append(item.detail, changes);
    row.lastElementChild.replaceChildren(wrapper);
  }
  row.classList.toggle("activity-failed", !item.ok);
  return row;
}

async function loadActivity() {
  try {
    const response = await apiFetch("/api/activity");
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    activityError.hidden = true;
    // Redraw only when something changed, so selected text stays selected.
    const current = JSON.stringify(data.events);
    if (current === shownActivity) return;
    shownActivity = current;
    const open = new Set([...activityRows.querySelectorAll("details[open]")].map((item) => item.dataset.time));
    activityRows.replaceChildren(...data.events.map(activityRow));
    for (const item of activityRows.querySelectorAll("details")) item.open = open.has(item.dataset.time);
  } catch (err) {
    activityError.textContent = `Could not load the activity log: ${err.message}`;
    activityError.hidden = false;
    if (!shownActivity) activityRows.replaceChildren();
  }
}

// Every stored event, newest first.
function activityReport(events) {
  const time = (event) => localText((language) => new Date(event.time * 1000).toLocaleString(language));
  const failed = events.filter((event) => !event.ok).length;
  const period = events.length ? `${time(events[events.length - 1])} to ${time(events[0])}` : "No events";
  const report = new PdfReport("Snort GUI Activity Report");
  report.paragraph(`Generated ${localText((language) => new Date().toLocaleString(language))} · ${period} · ${events.length.toLocaleString("en-GB")} events, ${failed.toLocaleString("en-GB")} failed`);
  report.table([["Time", 15], ["Event", 15], ["Result", 6], ["User", 12], ["Device", 12], ["Details", 40]],
    events.map((event) => [time(event), event.event, event.ok ? "OK" : { text: "Failed", color: "red" }, event.user || "—",
      event.device || "—", [event.detail || "—", event.changes].filter(Boolean).join("\n")]));
  return report;
}

document.querySelector("#activity-report").addEventListener("click", async (event) => {
  await savePdf(event.currentTarget, async () => {
    const response = await apiFetch("/api/activity/report");
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    return { report: activityReport(data.events), name: "snort-activity-report" };
  });
  loadActivity();
});

startPolling(loadActivity, 10_000);
