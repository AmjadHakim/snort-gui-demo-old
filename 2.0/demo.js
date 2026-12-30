// Demo only: replaces the Python backend with made-up data.
// Nothing here comes from a real network, no Snort service is controlled,
// and nothing typed in the demo is sent anywhere.
(() => {
  const DEMO = { username: "demo", password: "demo", code: "123456" };
  // Samples for first-time setup. They protect nothing. setup-qr.svg holds the same key.
  const SAMPLE_KEY = "DEMOONLYSNORTGUISAMPLEDEMOONLYAA";
  const SAMPLE_PHRASE = "sample words only never use this phrase for any real account please";
  const LOG_PATH = "/var/log/snort/snort.alert.fast";
  const SLOT = 7_000; // One made-up alert can happen every 7 seconds.
  const SHOWN = 160;
  const MINUTE = 60_000;

  // ---- State, kept until the browser tab is closed ----
  const fresh = () => ({
    setupDone: false,
    username: DEMO.username,
    account: null, // Made during setup, with a salted hash instead of the password.
    signedIn: false,
    service: "active",
    since: Date.now() - 3 * 86_400_000 - 5 * 3_600_000 - 12 * MINUTE,
    pauses: [], // Times when Snort was stopped, as [start, end].
    addresses: [],
    rules: null,
    admins: [
      { username: DEMO.username, mustSetup: false },
      { username: "second-admin", mustSetup: false },
      { username: "new-admin", mustSetup: true },
    ],
  });
  let state = fresh();
  try {
    state = { ...state, ...JSON.parse(sessionStorage.getItem("snort-demo-2.0")) };
  } catch {
    // Storage is blocked or damaged; start again.
  }
  const save = () => {
    try {
      sessionStorage.setItem("snort-demo-2.0", JSON.stringify(state));
    } catch {
      // The demo still works, but forgets changes on the next page.
    }
  };
  save();

  let storageWorks = true;
  try {
    storageWorks = sessionStorage.getItem("snort-demo-2.0") !== null;
  } catch {
    storageWorks = false;
  }
  function skipSetup() {
    Object.assign(state, { setupDone: true, signedIn: true });
    save();
  }
  // Without storage, setup would start again on every page.
  if (!storageWorks) skipSetup();

  // Like the real GUI, every page leads to setup until an administrator exists.
  const page = window.location.pathname.split("/").pop() || "index.html";
  const leaving = state.setupDone ? page === "setup.html" : page !== "setup.html";
  if (leaving) window.location.replace(state.setupDone ? "index.html" : "setup.html");

  // ---- Passwords and codes ----
  const bytes = (text) => new TextEncoder().encode(text);
  const hex = (buffer) => Array.from(new Uint8Array(buffer), (value) => value.toString(16).padStart(2, "0")).join("");

  async function passwordHash(password, salt) {
    const key = await crypto.subtle.importKey("raw", bytes(password), "PBKDF2", false, ["deriveBits"]);
    return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: bytes(salt), iterations: 310_000 }, key, 256));
  }

  // Accept the fixed demo code, or a current code from an app that scanned the sample QR code.
  async function codeMatches(code) {
    if (code === DEMO.code) return true;
    if (!/^[0-9]{6}$/.test(code || "")) return false;
    const bits = Array.from(SAMPLE_KEY, (letter) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(letter).toString(2).padStart(5, "0")).join("");
    const secret = Uint8Array.from(bits.match(/.{8}/g), (byte) => parseInt(byte, 2));
    const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
    const now = Math.floor(Date.now() / 30_000);
    for (const step of [now - 1, now, now + 1]) {
      const counter = new DataView(new ArrayBuffer(8));
      counter.setUint32(4, step);
      const digest = new DataView(await crypto.subtle.sign("HMAC", key, counter.buffer));
      const number = (digest.getUint32(digest.getUint8(19) & 15) & 0x7fffffff) % 1_000_000;
      if (String(number).padStart(6, "0") === code) return true;
    }
    return false;
  }

  // ---- Alerts ----
  // Addresses are from ranges reserved for documentation and private networks.
  const SERVER = "192.168.1.10";
  const TEXT = {
    misc: ["Misc activity", 3],
    dos: ["Attempted Denial of Service", 2],
    recon: ["Attempted Information Leak", 2],
    admin: ["Attempted Administrator Privilege Gain", 1],
    web: ["Web Application Attack", 1],
    unknown: ["Potentially Bad Traffic", 2],
  };
  // [weight, SID, revision, message, class, protocol, source, destination]. "*" is a changing port.
  const ALERTS = [
    [9, 1000020, 2, "DNS - DNS Query Detected", "misc", "UDP", "192.168.1.25:*", "192.168.1.1:53"],
    [6, 1000020, 2, "DNS - DNS Query Detected", "misc", "UDP", "192.168.1.30:*", "192.168.1.1:53"],
    [5, 1000001, 2, "LOCAL - ICMP Detected", "misc", "ICMP", "203.0.113.45", SERVER],
    [3, 1000001, 2, "LOCAL - ICMP Detected", "misc", "ICMP", "192.168.1.25", SERVER],
    [4, 1000013, 2, "SERVICE - SSH Connection Detected", "misc", "TCP", "198.51.100.23:*", `${SERVER}:22`],
    [3, 1000043, 1, "SERVICE - Possible SSH Brute Force", "admin", "TCP", "198.51.100.23:*", `${SERVER}:22`],
    [3, 1000006, 2, "LOCAL - Possible TCP Port Scan", "recon", "TCP", "203.0.113.45:*", `${SERVER}:443`],
    [2, 1000006, 2, "LOCAL - Possible TCP Port Scan", "recon", "TCP", "2001:db8:1::25:*", "2001:db8:1::10:22"],
    [3, 1000007, 2, "WEB - HTTP Traffic Detected", "misc", "TCP", "192.0.2.80:*", `${SERVER}:80`],
    [2, 1000009, 2, "WEB - Possible SQL Injection", "web", "TCP", "192.0.2.80:*", `${SERVER}:80`],
    [1, 1000010, 2, "WEB - Possible Directory Traversal", "web", "TCP", "192.0.2.80:*", `${SERVER}:80`],
    [2, 1000014, 2, "SERVICE - FTP Connection Detected", "misc", "TCP", "198.51.100.77:*", `${SERVER}:21`],
    [1, 1000002, 2, "LOCAL - Possible ICMP Flood", "dos", "ICMP", "203.0.113.45", SERVER],
    [1, 1000003, 2, "LOCAL - Possible TCP SYN Flood", "dos", "TCP", "198.51.100.77:*", `${SERVER}:80`],
    [2, 1000060, 1, "SUSPICIOUS DNS - Possible Fake Facebook Domain", "unknown", "UDP", "192.168.1.30:*", "192.168.1.1:53"],
  ];
  const TOTAL_WEIGHT = ALERTS.reduce((sum, [weight]) => sum + weight, 0);
  const pad = (value, length = 2) => String(value).padStart(length, "0");

  // The same time slot always gives the same number, so every page shows the same alerts.
  function random(slot, salt) {
    let value = Math.imul(slot ^ Math.imul(salt + 1, 0x9e3779b1), 0x85ebca6b);
    value = Math.imul(value ^ (value >>> 13), 0xc2b2ae35);
    return ((value ^ (value >>> 16)) >>> 0) / 4_294_967_296;
  }

  function alertAt(slot) {
    if (random(slot, 0) > 0.8) return null;
    const time = slot * SLOT + Math.floor(random(slot, 1) * SLOT);
    if (time > Date.now() || state.pauses.some(([start, end]) => time >= start && time < (end ?? Infinity))) return null;
    let pick = random(slot, 2) * TOTAL_WEIGHT;
    const chosen = ALERTS.find(([weight]) => (pick -= weight) < 0) || ALERTS[0];
    const [, sid, revision, message, type, protocol, source, destination] = chosen;
    const [classification, priority] = TEXT[type];
    const port = 49_152 + Math.floor(random(slot, 3) * 16_000);
    const at = new Date(time);
    const stamp = `${pad(at.getMonth() + 1)}/${pad(at.getDate())}-${pad(at.getHours())}:${pad(at.getMinutes())}:`
      + `${pad(at.getSeconds())}.${pad(at.getMilliseconds(), 3)}000`;
    return `${stamp}  [**] [1:${sid}:${revision}] ${message} [**] [Classification: ${classification}] `
      + `[Priority: ${priority}] {${protocol}} ${source.replace("*", port)} -> ${destination}`;
  }

  function recentAlerts() {
    const alerts = [];
    const newest = Math.floor(Date.now() / SLOT);
    for (let slot = newest; alerts.length < SHOWN && slot > newest - 20_000; slot -= 1) {
      const line = alertAt(slot);
      if (line) alerts.unshift(line);
    }
    return alerts;
  }

  function alertSources(alerts) {
    const sources = new Map();
    alerts.forEach((line) => {
      const [, protocol, endpoint] = line.match(/\{(\w+)\} (\S+) ->/);
      const ip = protocol === "ICMP" ? endpoint : endpoint.replace(/:\d+$/, "");
      const entry = sources.get(ip) || { ip, host: "-", count: 0, last: "" };
      entry.count += 1;
      entry.last = line;
      sources.set(ip, entry);
    });
    return [...sources.values()].sort((a, b) => b.count - a.count);
  }

  // ---- DNS ----
  // Names under example.* and .example can never belong to a real website.
  const LOOKUPS = [
    ["www.example.com", "A", ["192.0.2.10"], "NOERROR"],
    ["mail.example.org", "A", ["192.0.2.25"], "NOERROR"],
    ["www.example.com", "AAAA", ["2001:db8:2::10"], "NOERROR"],
    ["cdn.example.net", "A", ["198.51.100.40", "198.51.100.41"], "NOERROR"],
    ["facebook-login.example", "A", ["203.0.113.66"], "NOERROR"],
    ["updates.example.com", "A", ["192.0.2.33"], "NOERROR"],
    ["printer.example.org", "A", [], "NXDOMAIN"],
    ["example.org", "MX", [], "NOERROR"],
    ["video.example.net", "A", ["198.51.100.90"], "NOERROR"],
    ["old-server.example.com", "A", [], "NXDOMAIN"],
  ];
  const CLIENTS = ["192.168.1.25", "192.168.1.30", "192.168.1.42"];

  function dnsQueries() {
    const step = 23_000;
    const newest = Math.floor(Date.now() / step) - 1;
    return Array.from({ length: 90 }, (_, index) => {
      const slot = newest - index;
      const [domain, recordType, publicIps, responseCode] = LOOKUPS[Math.floor(random(slot, 5) * LOOKUPS.length)];
      return {
        timestamp: slot * step + Math.floor(random(slot, 6) * step),
        source: CLIENTS[Math.floor(random(slot, 7) * CLIENTS.length)],
        destinationDnsServer: "192.168.1.1",
        domain, recordType, publicIps, responseCode,
        status: "Unknown", detectionReason: null, relatedSnortAlert: null,
      };
    });
  }

  // ---- Rules ----
  const SAMPLE_RULES = `# Sample rules for the demo
alert icmp any any -> any any (msg:"LOCAL - ICMP Detected"; itype:8; classtype:misc-activity; sid:1000001; rev:2;)
alert tcp any any -> $HOME_NET 22 (msg:"SERVICE - SSH Connection Detected"; flags:S,12; classtype:misc-activity; sid:1000013; rev:2;)
alert tcp any any -> $HOME_NET 21 (msg:"SERVICE - FTP Connection Detected"; flags:S,12; classtype:misc-activity; sid:1000014; rev:2;)

# This rule is turned off. Remove the "# " in front of "alert" to turn it on.
# alert tcp any any -> $HOME_NET any (msg:"LOCAL - TCP Connection Detected"; flags:S,12; classtype:misc-activity; sid:1000005; rev:2;)
`;

  // ---- Replies ----
  const WRONG_CODE = `The authenticator code is incorrect. In this demo it is ${DEMO.code}.`;
  const WRONG_PASSWORD = `The Ubuntu administrator password is incorrect. In this demo it is "${DEMO.password}".`;
  const ok = (body) => [200, body];
  const fail = (status, error) => [status, { error }];

  async function checkAdmin(body) {
    if (body.adminPassword !== DEMO.password) return WRONG_PASSWORD;
    return await codeMatches(body.code) ? "" : WRONG_CODE;
  }

  function setService(action) {
    const now = Date.now();
    const last = state.pauses.at(-1);
    if (action === "stop") {
      if (state.service === "active") state.pauses.push([now, null]);
      state.service = "inactive";
    } else {
      if (last && last[1] === null) last[1] = now;
      if (action === "restart" || state.service !== "active") state.since = now;
      state.service = "active";
    }
  }

  const READ = {
    "/api/alerts": () => {
      const alerts = recentAlerts();
      return ok({
        alerts,
        message: `Loaded ${alerts.length} recent alerts from ${LOG_PATH}.`,
        totalAlerts: alerts.length,
        version: "",
        serverTime: Date.now(),
        utcOffsetMinutes: -new Date().getTimezoneOffset(),
      });
    },
    "/api/ids": () => {
      const alerts = recentAlerts();
      return ok({ sources: alertSources(alerts), message: `Loaded ${alerts.length} recent alerts from ${LOG_PATH}.`, logPath: LOG_PATH });
    },
    "/api/dns": () => {
      const queries = dnsQueries();
      return ok({
        queries,
        message: "Listening for DNS on any.",
        summary: { totalRequests: queries.length, uniqueDomains: new Set(queries.map((query) => query.domain)).size, suspiciousQueries: null },
      });
    },
    "/api/config": () => ok({
      configPath: "/etc/snort/snort.conf", homeNet: "192.168.1.0/24", homeNetMessage: "Loaded HOME_NET.",
      interface: "eth0", interfaceType: "Ethernet", interfaceMessage: "Interface detected.",
      logPath: LOG_PATH, rulesDir: "/etc/snort/rules",
    }),
    "/api/host": () => ok({
      bind: "127.0.0.1", port: 8000, ips: [SERVER, "2001:db8:1::10"], customIps: state.addresses, gateway: "192.168.1.1",
    }),
    "/api/service/status": () => ok({
      status: state.service, message: "Service status loaded.",
      uptimeSeconds: state.service === "active" ? Math.floor((Date.now() - state.since) / 1000) : null,
    }),
    "/api/admins": () => ok({ currentUsername: state.username, admins: state.admins }),
    "/api.php": () => ok({ name: "local.rules", content: state.rules ?? SAMPLE_RULES }),
  };

  const temporaryLogin = (username) => ok({ ok: true, username, temporaryPassword: "sample-only-not-real" });

  const CHANGE = {
    "/api.php": async (body) => {
      const problem = await checkAdmin(body);
      if (problem) return fail(403, problem);
      if (!String(body.content || "").trim()) return fail(403, "The rules are empty, so nothing was saved.");
      state.rules = body.content;
      setService("restart");
      return ok({ saved: true, restarted: true, message: "Rule file saved and Snort restarted. (Demo: only in this tab.)" });
    },
    "/api/gui/stop": async (body) => {
      const problem = await checkAdmin(body);
      return ok(problem ? { ok: false, message: problem }
        : { ok: true, message: "The real GUI would shut down now. The demo keeps running." });
    },
    "/api/gui/restart": async (body) => {
      const problem = await checkAdmin(body);
      if (problem) return ok({ ok: false, message: problem });
      state.signedIn = false;
      return ok({ ok: true, message: "Restarting the Snort GUI. Snort will keep running." });
    },
    "/api/host/public-address": ({ address = "", action }) => {
      const name = String(address).trim().toLowerCase().replace(/^https:\/\//, "").replace(/\/$/, "");
      if (!/^[a-z0-9.:-]{3,253}$/.test(name)) return fail(400, "Enter an IP address or a host name.");
      state.addresses = state.addresses.filter((item) => item !== name);
      if (action === "add") state.addresses.push(name);
      return ok({
        saved: true, customIps: state.addresses,
        message: action === "add" ? "Custom connection address added." : "Custom connection address removed.",
      });
    },
    "/api/admins": async ({ username = "", code }) => {
      if (!await codeMatches(code)) return fail(401, WRONG_CODE);
      if (!/^[A-Za-z0-9_.@-]{3,64}$/.test(username)) {
        return fail(400, "Choose a starting username with 3–64 letters, numbers, or . _ @ - characters.");
      }
      let name = username;
      for (let suffix = 2; state.admins.some((admin) => admin.username === name); suffix += 1) name = `${username}${suffix}`;
      state.admins.push({ username: name, mustSetup: true });
      return temporaryLogin(name);
    },
    "/api/admins/setup": async ({ username, code }) => (await codeMatches(code) ? temporaryLogin(username) : fail(401, WRONG_CODE)),
    "/api/admins/remove": async ({ username, code }) => {
      if (!await codeMatches(code)) return fail(401, WRONG_CODE);
      state.admins = state.admins.filter((admin) => admin.username !== username);
      return ok({ ok: true, message: `Admin account ${username} removed.` });
    },
  };

  let pendingAccount = null;
  const strong = (password) => password.length >= 12
    && [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].every((pattern) => pattern.test(password));

  const SIGN_IN = {
    // The same checks as the real server.
    "/auth/setup/start": async ({ username = "", password = "", confirmation }) => {
      const name = username.trim();
      if (!/^[A-Za-z0-9_.@-]{3,64}$/.test(name)) return fail(400, "Choose a username with 3–64 letters, numbers, or . _ @ - characters.");
      if (!strong(password)) return fail(400, "Use at least 12 characters with uppercase and lowercase letters, a number, and a symbol.");
      if (password !== confirmation) return fail(400, "The password entries do not match.");
      const salt = crypto.randomUUID();
      pendingAccount = { username: name, salt, hash: await passwordHash(password, salt) };
      return ok({ ok: true, totpSecret: SAMPLE_KEY, recoveryPhrase: SAMPLE_PHRASE });
    },
    "/auth/setup/complete": async ({ code, recoveryConfirmation = "" }) => {
      const phrase = recoveryConfirmation.trim().toLowerCase().split(/\s+/).join(" ");
      if (!pendingAccount || phrase !== SAMPLE_PHRASE || !await codeMatches(code)) {
        return fail(401, `The code or the 12 words are incorrect. In this demo the code is ${DEMO.code}.`);
      }
      Object.assign(state, {
        setupDone: true, signedIn: true, username: pendingAccount.username, account: pendingAccount,
        admins: [{ username: pendingAccount.username, mustSetup: false }],
      });
      return ok({ ok: true });
    },
    "/auth/status": () => ok({ authenticated: state.signedIn, username: state.signedIn ? state.username : "" }),
    "/auth/password": async ({ username, password = "" }) => {
      const { account } = state;
      const valid = account
        ? username === account.username && await passwordHash(password, account.salt) === account.hash
        : username === DEMO.username && password === DEMO.password;
      return valid ? ok({ ok: true, next: "totp" })
        : fail(401, `Username or password is incorrect. ${account ? "Use the account you made during setup, or choose Start again below."
          : `In this demo both are "${DEMO.username}".`}`);
    },
    "/auth/login": async ({ code }) => {
      if (!await codeMatches(code)) return fail(401, WRONG_CODE);
      state.signedIn = true;
      return ok({ ok: true });
    },
    "/auth/logout": () => {
      state.signedIn = false;
      return ok({ ok: true });
    },
    "/auth/recover/start": () => fail(400, `Password recovery is turned off in this demo. Choose Start again below to make a new account.`),
  };

  async function reply(path, method, body) {
    if (SIGN_IN[path]) return SIGN_IN[path](body);
    if (!state.signedIn) return fail(401, "Authentication required.");
    const service = method === "POST" && path.match(/^\/api\/service\/(start|stop|restart)$/);
    if (service) {
      const problem = await checkAdmin(body);
      if (problem) return ok({ ok: false, message: problem });
      setService(service[1]);
      return ok({ ok: true, message: `Service ${service[1]} requested.` });
    }
    const handler = (method === "POST" ? CHANGE : READ)[path];
    return handler ? handler(body) : fail(404, "Not found");
  }

  const realFetch = window.fetch.bind(window);
  window.fetch = async (url, options = {}) => {
    if (leaving) return new Promise(() => {}); // The page is being replaced.
    await new Promise((resolve) => { setTimeout(resolve, 120); });
    const path = String(url).split("?")[0];
    if (path === "/auth/setup/qr.svg") return realFetch("setup-qr.svg");
    const [status, body] = await reply(path, options.method || "GET", options.body ? JSON.parse(options.body) : {});
    save();
    return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  };

  // ---- Banner ----
  const banner = document.createElement("div");
  banner.setAttribute("role", "note");
  banner.style.cssText = "position:fixed;left:0;right:0;bottom:0;z-index:10;padding:9px 16px;"
    + "background:#0d1b2a;color:#fff;text-align:center;font-size:13px;line-height:1.5;border-top:1px solid #39495a";
  const text = document.createElement("strong");
  text.textContent = "Demo of Snort GUI 2.0 – sample data only, not connected to Snort. ";
  const hint = document.createElement("span");
  const button = document.createElement("button");
  button.type = "button";
  button.style.cssText = "margin-left:10px;padding:3px 10px;border:1px solid #c2d9f2;border-radius:8px;"
    + "background:transparent;color:#fff;font-size:13px;font-weight:600;box-shadow:none;cursor:pointer";
  if (state.setupDone) {
    hint.textContent = `${state.account ? `Sign in as ${state.account.username} · Ubuntu password: ${DEMO.password}` : `Username and passwords: ${DEMO.username}`}`
      + ` · Code: ${DEMO.code} · Don't type real passwords.`;
    button.textContent = "Start again";
    button.addEventListener("click", () => {
      state = fresh();
      save();
      window.location.replace("setup.html");
    });
  } else {
    hint.textContent = `First-time setup: make up an account, not a real password · Code: ${DEMO.code}`;
    button.textContent = "Skip setup";
    button.addEventListener("click", () => {
      skipSetup();
      window.location.replace("index.html");
    });
  }
  banner.append(text, hint, button);
  document.body.appendChild(banner);
  document.body.style.paddingBottom = "96px";
})();
