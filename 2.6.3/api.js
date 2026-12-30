// Shared request helpers. A remote device can lose its connection at any moment
// (Wi-Fi to mobile data, sleep, a GUI restart), so every request has a time limit.
(() => {
  const RETRY_DELAYS = [500, 1500];
  const GATEWAY_ERRORS = new Set([502, 503, 504]);
  const wait = (milliseconds) => new Promise((resolve) => { setTimeout(resolve, milliseconds); });

  async function request(url, options, timeout) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
      const response = await fetch(url, { cache: "no-store", ...options, signal: controller.signal });
      // Read the body here so that the time limit covers it too.
      const body = await response.text();
      return {
        ok: response.ok,
        status: response.status,
        text: async () => body,
        json: async () => JSON.parse(body),
      };
    } catch (error) {
      throw new Error(error.name === "AbortError"
        ? "The Snort GUI took too long to answer. Check your connection."
        : "Cannot reach the Snort GUI. Check your network and that Tailscale is connected.");
    } finally {
      clearTimeout(timer);
    }
  }

  function signInRequired(response, body) {
    if (response.status !== 401) return false;
    try {
      // A wrong authenticator code is also a 401, but must not end the page.
      return JSON.parse(body).error === "Authentication required.";
    } catch {
      return false;
    }
  }

  // Reads are retried. Changes are sent once only, and get longer because saving
  // rules makes Snort test them before it restarts.
  window.apiFetch = async (url, options = {}) => {
    const isRead = !options.method || options.method === "GET";
    const timeout = isRead ? 15_000 : 320_000;
    for (let attempt = 0; ; attempt += 1) {
      const canRetry = isRead && attempt < RETRY_DELAYS.length;
      try {
        const response = await request(url, options, timeout);
        if (signInRequired(response, await response.text())) {
          window.location.replace("login.html");
          return await new Promise(() => {}); // The page is being replaced.
        }
        if (!canRetry || !GATEWAY_ERRORS.has(response.status)) return response;
      } catch (error) {
        if (!canRetry) throw error;
      }
      await wait(RETRY_DELAYS[attempt]);
    }
  };

  // Run task now and then repeatedly, but only while the page can be seen.
  window.startPolling = (task, interval) => {
    let timer = null;
    let running = false;
    const run = async () => {
      if (running || document.hidden) return;
      running = true;
      clearTimeout(timer);
      try {
        await task();
      } finally {
        running = false;
        timer = setTimeout(run, interval);
      }
    };
    document.addEventListener("visibilitychange", run);
    window.addEventListener("online", run);
    window.addEventListener("pageshow", (event) => { if (event.persisted) run(); });
    run();
  };

  window.addressKind = (url) => {
    const host = new URL(url).hostname;
    if (host.endsWith(".ts.net")) return "Tailscale";
    if (host.startsWith("[")) return "IPv6";
    return /^[\d.]+$/.test(host) ? "IPv4" : "Name";
  };

  window.hostLink = (url) => {
    const link = document.createElement("a");
    link.href = url;
    link.textContent = url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    return link;
  };

  window.NO_HOST_LINKS = "No address opens this GUI from other devices yet. See the Service page to set one up.";

  // The server leaves out addresses that do not open the GUI, so everything here is shown.
  window.renderHostLinks = (target, links) => {
    const item = document.createElement("li");
    target.replaceChildren(item);
    if (!links.length) {
      item.textContent = window.NO_HOST_LINKS;
      return;
    }
    item.className = "host-address-entry";
    const title = document.createElement("strong");
    title.textContent = "Open this GUI from another device";
    const addresses = document.createElement("div");
    addresses.className = "host-addresses";
    links.forEach((url) => {
      const family = document.createElement("span");
      family.className = "host-address-family";
      family.textContent = window.addressKind(url);
      const row = document.createElement("div");
      row.className = "host-address-row";
      row.append(family, window.hostLink(url));
      addresses.appendChild(row);
    });
    item.append(title, addresses);
  };
})();
