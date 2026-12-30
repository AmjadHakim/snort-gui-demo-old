// The switch that lets Snort block the restricted websites, and the list of what it blocked.
(() => {
  const panel = document.querySelector("#ips");
  const toggle = document.querySelector("#ips-switch");
  const stateText = document.querySelector("#ips-state");
  const message = document.querySelector("#ips-message");
  const list = document.querySelector("#ips-blocked");
  const empty = document.querySelector("#ips-empty");
  const STATES = { on: "On", off: "Off", missing: "Not installed", problem: "Not working" };
  let busy = false;
  let shownAdvice = "";

  function show(data) {
    // Snort 2.9 has no IPS here.
    panel.hidden = !data.available;
    toggle.checked = data.state === "on" || data.state === "problem";
    toggle.disabled = data.state === "missing";
    stateText.textContent = STATES[data.state];
    const advice = {
      missing: `To install it, run ${data.setup} in the project folder once.`,
      problem: `Snort cannot block now. If this stays, run ${data.setup} in the project folder to repair it.`,
    }[data.state] || "";
    // Saving the list restarts Snort, which looks like a problem for a moment. Take the advice away after it.
    if (advice || message.textContent === shownAdvice) message.textContent = advice;
    shownAdvice = advice;
    list.replaceChildren(...data.blocked.map((block) => {
      const item = document.createElement("li");
      const name = document.createElement("span");
      name.textContent = `${block.entry} for ${block.pc}`;
      const time = document.createElement("span");
      time.className = "muted";
      time.textContent = block.time;
      item.append(name, time);
      return item;
    }));
    empty.hidden = data.blocked.length > 0;
  }

  async function load() {
    if (busy || document.hidden) return;
    try {
      const response = await apiFetch("/api/ips", { cache: "no-store" });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
      // An answer from before a click must not move the switch back.
      if (!busy) show(data);
    } catch (error) {
      stateText.textContent = "Unknown";
      message.textContent = `Could not read the state of blocking: ${error.message}`;
    }
  }

  toggle.addEventListener("change", async () => {
    const on = toggle.checked;
    busy = true;
    toggle.disabled = true;
    const credentials = await window.requestAdminVerification(on ? "Turn on blocking" : "Turn off blocking");
    if (credentials) {
      message.textContent = on ? "Turning on blocking…" : "Turning off blocking…";
      try {
        const response = await apiFetch(`/api/ips/${on ? "on" : "off"}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(credentials),
        });
        const data = await response.json();
        message.textContent = data.message || data.error || `Server error (${response.status})`;
      } catch (error) {
        message.textContent = `Could not change blocking: ${error.message}`;
      }
      credentials.adminPassword = "";
      credentials.code = "";
    }
    busy = false;
    // Shows the real state again, also after a cancel or an error.
    toggle.checked = !on;
    toggle.disabled = false;
    await load();
  });

  load();
  setInterval(load, 10_000);
})();
