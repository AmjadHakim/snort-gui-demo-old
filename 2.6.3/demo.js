// Demo only: replaces the Python server. No Snort service is controlled, and nothing
// typed in the demo is sent anywhere. The made-up alerts are in demo-data.js.
(() => {
  const DATA = window.DemoData;
  const DEMO = { username: "demo", password: "demo", code: "123456" };
  const TEMPORARY_PASSWORD = "sample-only-not-real";
  // Samples for first-time setup. They protect nothing. setup-qr.svg holds the same key.
  const SAMPLE_KEY = "DEMOONLYSNORTGUISAMPLEDEMOONLYAA";
  const SAMPLE_PHRASE = "sample words only never use this phrase for any real account please";
  const ADDRESS = "https://snort-pc.example.ts.net";
  const LOG_PATH = "/var/log/snort3/alert_fast.txt";
  const STORE = "snort-demo-2.6.3";
  const SAMPLE_BOT = "sample_snort_demo_bot";
  const MINUTE = 60_000;
  const HOUR = 60 * MINUTE;
  const ADULT_SITES = ["adult-site-one.example", "adult-site-two.example", "adult-site-three.example"];

  const page = window.location.pathname.split("/").pop() || "index.html";
  const now = () => Date.now() / 1000;

  // ---- State, kept until the browser tab is closed ----
  const sampleAccounts = () => [
    { username: DEMO.username, plain: DEMO.password, viewOnly: false, mustSetup: false },
    { username: "auditor", plain: DEMO.password, viewOnly: true, mustSetup: false },
    { username: "new-auditor", plain: TEMPORARY_PASSWORD, viewOnly: true, mustSetup: true },
  ];

  function sampleEvents() {
    const event = (hours, name, user, device, detail = "", ok = true, changes = "") => (
      { time: now() - hours * 3600, event: name, ok, user, device, detail, changes });
    const pc = "192.168.1.25";
    return [
      event(1.2, "Save incident report", "auditor", pc, "PDF of all stored days"),
      event(1.3, "Sign-in", "auditor", pc),
      event(5, "Save local.rules", DEMO.username, "This computer", "1 rule turned off.", true, "Turned off: LOCAL - TCP Connection Detected (SID 1000005)"),
      event(5.1, "Restart Snort", DEMO.username, "This computer", "The Ubuntu password is incorrect.", false),
      event(5.4, "Watched PC address warning", "", "", `Reception PC (${DATA.mac("42")}) uses 192.168.1.42 instead of its bound address 192.168.1.40.`, false),
      event(26, "Watch PC", DEMO.username, "This computer", `Reception PC, ${DATA.mac("42")}, bound to 192.168.1.40.`),
      event(26.5, "Create auditor account", DEMO.username, "This computer", "Account: auditor"),
      event(27, "Sign-in", "admin", "192.168.1.61", "Wrong username or password.", false),
      event(77, "Start Snort", DEMO.username, "This computer"),
      event(77.1, "Server started", "", "This computer", "Listening on 127.0.0.1:8000."),
    ];
  }

  const fresh = () => ({
    setupDone: false,
    user: "", // Who is signed in.
    pending: "", // Whose password was right, before the code.
    accounts: sampleAccounts(),
    service: "active",
    since: Date.now() - 77 * HOUR,
    pauses: [], // Times when Snort was stopped, as [start, end].
    addresses: [],
    rules: null, // null means the file sample.rules.
    config: null, // null means the example on the snort.lua page.
    pcs: [
      { id: 1, name: "Office PC", mac: DATA.mac("25"), bound: "192.168.1.25", conflicts: [] },
      { id: 2, name: "Lab laptop", mac: DATA.mac("30"), bound: "", conflicts: [], earlier: ["192.168.1.33"] },
      { id: 3, name: "Reception PC", mac: DATA.mac("42"), bound: "192.168.1.40",
        conflicts: [{ kind: "moved", mac: DATA.mac("42"), ip: "192.168.1.42", first: now() - 19_000, last: now() - 60 }] },
    ],
    macWarnings: [
      { id: "eth0|192.168.1.50", kind: "changed", interface: "eth0", ips: ["192.168.1.50"], mac: DATA.mac("50"), known: [DATA.mac("5a")],
        gateway: false, first: now() - 8200, last: now() - 10, active: true },
    ],
    events: sampleEvents(),
    blocking: true,
    telegram: {
      bot: SAMPLE_BOT, on: true, pending: false,
      accounts: [
        { chat: 1, name: "Admin phone", medium: true, problem: "" },
        { chat: 2, name: "Office phone", medium: false, problem: "" },
      ],
    },
  });
  let state = fresh();
  let storageWorks = true;
  try {
    state = { ...state, ...JSON.parse(sessionStorage.getItem(STORE)) };
  } catch {
    // Storage is blocked or damaged; start again.
  }
  const save = () => {
    try {
      sessionStorage.setItem(STORE, JSON.stringify(state));
    } catch {
      storageWorks = false; // The demo still works, but forgets changes on the next page.
    }
  };
  save();

  function skipSetup() {
    Object.assign(state, { setupDone: true, user: DEMO.username });
    save();
  }
  // Without storage, setup would start again on every page.
  if (!storageWorks) skipSetup();

  const accountOf = (username) => state.accounts.find((account) => account.username === username);
  const viewOnly = () => Boolean(accountOf(state.user)?.viewOnly);

  // The same page rules as the real server.
  const PUBLIC_PAGES = ["guide.html", "login.html", "recover.html", "activation.html"];
  const VIEWER_PAGES = ["index.html", "network.html", "ids.html", "dns.html", "activity.html", "watched.html"];
  function rightPage() {
    if (!state.setupDone) return ["setup.html", "guide.html"].includes(page) ? page : "setup.html";
    if (page === "setup.html") return "index.html";
    if (PUBLIC_PAGES.includes(page)) return page;
    if (!state.user) return "login.html";
    return viewOnly() && !VIEWER_PAGES.includes(page) ? "index.html" : page;
  }
  const target = rightPage();
  const leaving = target !== page;
  if (leaving) window.location.replace(target);

  function record(event, detail = "", isOk = true, changes = "", user = state.user) {
    state.events.unshift({ time: now(), event, ok: isOk, user, device: "This computer", detail, changes });
  }

  // ---- Passwords and codes ----
  const hex = (buffer) => Array.from(new Uint8Array(buffer), (value) => value.toString(16).padStart(2, "0")).join("");
  const bytes = (text) => new TextEncoder().encode(text);
  const versionOf = async (text) => hex(await crypto.subtle.digest("SHA-256", bytes(text)));

  async function passwordHash(password, salt) {
    const key = await crypto.subtle.importKey("raw", bytes(password), "PBKDF2", false, ["deriveBits"]);
    return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: bytes(salt), iterations: 310_000 }, key, 256));
  }

  // What a visitor types is kept only as a salted hash.
  async function newPassword(password) {
    const salt = crypto.randomUUID();
    return { plain: undefined, salt, hash: await passwordHash(password, salt) };
  }

  async function passwordMatches(account, password) {
    if (!account) return false;
    return account.hash ? await passwordHash(password, account.salt) === account.hash : password === account.plain;
  }

  // Accept the fixed demo code, or a current code from an app that scanned the sample QR code.
  async function codeMatches(code) {
    if (code === DEMO.code) return true;
    if (!/^[0-9]{6}$/.test(code || "")) return false;
    const bits = Array.from(SAMPLE_KEY, (letter) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(letter).toString(2).padStart(5, "0")).join("");
    const secret = Uint8Array.from(bits.match(/.{8}/g), (byte) => parseInt(byte, 2));
    const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
    const step = Math.floor(Date.now() / 30_000);
    for (const count of [step - 1, step, step + 1]) {
      const counter = new DataView(new ArrayBuffer(8));
      counter.setUint32(4, count);
      const digest = new DataView(await crypto.subtle.sign("HMAC", key, counter.buffer));
      const number = (digest.getUint32(digest.getUint8(19) & 15) & 0x7fffffff) % 1_000_000;
      if (String(number).padStart(6, "0") === code) return true;
    }
    return false;
  }

  // ---- Replies ----
  const WRONG_CODE = `The authenticator code is incorrect. In this demo it is ${DEMO.code}.`;
  const WRONG_PASSWORD = `The Ubuntu administrator password is incorrect. In this demo it is "${DEMO.password}".`;
  const NAME_HELP = "with 3–64 letters, numbers, or . _ @ - characters.";
  const NAME = /^[A-Za-z0-9_.@-]{3,64}$/;
  const ok = (body) => [200, body];
  const fail = (status, error) => [status, { error }];
  const strong = (password) => password.length >= 12
    && [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].every((pattern) => pattern.test(password));
  const samePhrase = (text) => String(text || "").trim().toLowerCase().split(/\s+/).join(" ") === SAMPLE_PHRASE;

  // Return what is wrong with an Ubuntu password and code, or "".
  async function adminProblem(body, event) {
    const problem = body.adminPassword !== DEMO.password ? WRONG_PASSWORD : await codeMatches(body.code) ? "" : WRONG_CODE;
    if (problem) record(event, problem, false);
    return problem;
  }

  let sampleRules = "";
  async function currentRules() {
    if (state.rules !== null) return state.rules;
    if (!sampleRules) sampleRules = await (await realFetch("sample.rules")).text();
    return sampleRules;
  }
  const restricted = async () => DATA.readList(await currentRules());

  function setService(action) {
    const time = Date.now();
    const last = state.pauses.at(-1);
    if (action === "stop") {
      if (state.service === "active") state.pauses.push([time, null]);
      state.service = "inactive";
    } else {
      if (last && last[1] === null) last[1] = time;
      if (action === "restart" || state.service !== "active") state.since = time;
      state.service = "active";
    }
  }

  // Say which rules were switched, like the activity log of the real GUI.
  function describeRules(before, after) {
    const read = (text) => new Map([...text.matchAll(/^(#?)[#\s]*(alert\s.*\bmsg\s*:\s*"([^"]*)".*\bsid\s*:\s*(\d+)\s*;.*)$/gm)]
      .map(([, mark, rule, name, sid]) => [sid, { on: !mark, rule, name }]));
    const [old, rules] = [read(before), read(after)];
    const lines = [];
    const add = (word, sid, { name }) => lines.push(`${word}: ${name} (SID ${sid})`);
    rules.forEach((rule, sid) => {
      const earlier = old.get(sid);
      if (!earlier) add("Added", sid, rule);
      else if (earlier.rule !== rule.rule) add("Changed", sid, rule);
      else if (earlier.on !== rule.on) add(rule.on ? "Turned on" : "Turned off", sid, rule);
    });
    old.forEach((rule, sid) => { if (!rules.has(sid)) add("Removed", sid, rule); });
    return [lines.length ? `${lines.length} ${lines.length === 1 ? "rule" : "rules"} changed.` : "No rule changed.", lines.join("\n")];
  }

  async function saveRules(body, makeText) {
    const problem = await adminProblem(body, "Save local.rules");
    if (problem) return fail(403, problem);
    const before = await currentRules();
    const text = makeText(before);
    if (!text.trim()) return fail(400, "The rules are empty, so nothing was saved.");
    state.rules = text;
    setService("restart");
    const [detail, changes] = describeRules(before, text);
    record("Save local.rules", detail, true, changes);
    return ok({ saved: true, restarted: true, message: "Rule file saved and Snort restarted. (Demo: only in this tab.)", version: await versionOf(text) });
  }

  const exampleConfig = () => document.querySelector("#example-config")?.textContent.trimEnd().concat("\n") || "";
  const period = (query, all) => {
    const day = (name) => new Date(Number(query.get(name)) * 1000).toLocaleDateString();
    return query.get("from") || query.get("to")
      ? `PDF from ${query.get("from") ? day("from") : "the first day"} to ${query.get("to") ? new Date(Number(query.get("to")) * 1000 - 1).toLocaleDateString() : "today"}`
      : `PDF of ${all}`;
  };
  const historyMessage = "Alert history is up to date. Alerts are never deleted.";

  async function dnsReply() {
    const queries = DATA.lookups(0, await restricted(), 200);
    return ok({
      queries, message: "Listening for DNS on any.",
      summary: {
        totalRequests: queries.length, uniqueDomains: new Set(queries.map((query) => query.domain)).size,
        suspiciousQueries: queries.filter((query) => query.status === "Suspicious").length,
      },
    });
  }

  // The rule behind an alert, like rule_lookup.py.
  async function ruleReply(query) {
    const sid = Number(query.get("sid"));
    const line = (await currentRules()).split("\n").find((text) => /^#?\s*alert\s/.test(text) && text.includes(`sid:${sid};`));
    return ok({ rule: line ? { file: "local.rules", on: !line.startsWith("#"), text: line.replace(/^#\s*/, "") } : null });
  }

  // The same website on the same PC is shown once, newest first.
  async function ipsReply() {
    const found = new Map();
    DATA.lookups(Date.now() - 24 * HOUR, await restricted()).forEach(({ source, timestamp, detectionReason }) => {
      const entry = detectionReason?.match(/^On your restricted list \((.+?)\)/)?.[1];
      const at = new Date(timestamp);
      if (!entry || found.has(`${entry}|${source}`)) return;
      const time = `${at.getDate()} ${at.toLocaleDateString("en", { month: "short" })}, ${at.toLocaleTimeString("en-GB")}`;
      found.set(`${entry}|${source}`, { entry, pc: source, time });
    });
    return ok({ available: true, state: state.blocking ? "on" : "off", setup: "./ips/setup.sh", blocked: [...found.values()].slice(0, 20) });
  }

  const telegramReply = () => {
    const { bot, on, pending, accounts } = state.telegram;
    return ok({
      connected: accounts.length > 0, on: accounts.length > 0 && on, bot, maxAccounts: 10, accounts,
      pendingBot: pending ? SAMPLE_BOT : "", link: pending ? "https://telegram.example/" : "",
      lastSent: accounts.length && on ? now() - 2400 : 0, problem: "", commandProblem: "",
    });
  };

  const alertsReply = (query) => ok({ ...DATA.search(state.pauses, query), message: historyMessage });
  const READ = {
    "/api/history/alerts": alertsReply,
    "/api/history/refresh": alertsReply,
    "/api/history/times": (query) => ok({ ...DATA.times(state.pauses, query), message: historyMessage }),
    "/api/history/summary": () => ok({ ...DATA.summary(state.pauses), message: historyMessage }),
    "/api/history/report": (query) => {
      record("Save incident report", period(query, "all stored days"));
      return ok({ ...DATA.report(state.pauses, query), message: historyMessage });
    },
    "/api/ids": () => ok({
      sources: DATA.summary(state.pauses).topSources.map(({ ip, count, line }) => ({ ip, host: "-", count, last: line })),
      message: "Alert counts for the last 24 hours.", logPath: LOG_PATH,
    }),
    "/api/dns": dnsReply,
    "/api/dns/report": (query) => {
      record("Save DNS report", period(query, "all captured requests"));
      return dnsReply();
    },
    "/api/config": () => {
      const found = (message) => ({ ok: true, message });
      return ok({
        configPath: "/etc/snort3/snort.lua", homeNet: "192.168.1.0/24", homeNetMessage: "Loaded HOME_NET.",
        interface: "eth0", interfaceType: "Ethernet", interfaceMessage: "Interface detected.",
        logPath: LOG_PATH, rulesDir: "/etc/snort3/rules",
        files: { config: found("Found"), log: found("Found"), rules: found("Found, with 1 rule files"), helper: found("Ready") },
      });
    },
    "/api/host": () => ok({
      bind: "127.0.0.1", port: 8000, ips: [DATA.SERVER, "2001:db8:1::10"], links: [ADDRESS, ...state.addresses.map((name) => `https://${name}`)],
      customIps: state.addresses, gateway: DATA.GATEWAY, remote: { url: ADDRESS, problem: "" },
    }),
    "/api/service/status": () => ok({
      status: state.service, message: "Service status loaded.", snortVersion: "3.13.3.0",
      uptimeSeconds: state.service === "active" ? Math.floor((Date.now() - state.since) / 1000) : null,
    }),
    "/api/mac-warnings": () => ok({ warnings: state.macWarnings, watched: 6, gateway: DATA.GATEWAY, gatewayMacs: [DATA.mac("01")] }),
    "/api/watched": async () => ok({
      pcs: DATA.watchedPcs(state.pauses, state.pcs, await restricted()), lookupDays: 30,
      devices: viewOnly() ? [] : DATA.DEVICES.filter((device) => !state.pcs.some((pc) => pc.mac === device.mac)),
    }),
    "/api/watched/pc": async (query) => {
      const pc = state.pcs.find((item) => item.id === Number(query.get("id")));
      return pc ? ok(DATA.watchedActivity(state.pauses, pc, Number(query.get("hours")), await restricted())) : fail(400, "Unknown PC or time.");
    },
    "/api/rule": ruleReply,
    "/api/ips": ipsReply,
    "/api/telegram": telegramReply,
    "/api/activity": () => ok({ events: state.events.slice(0, 200) }),
    "/api/activity/report": () => {
      record("Save activity report", "PDF of all stored events");
      return ok({ events: state.events });
    },
    "/api/admins": () => ok({
      currentUsername: state.user, maxAdmins: 3, maxAuditors: 3,
      admins: state.accounts.map(({ username, mustSetup, viewOnly: viewer }) => ({ username, mustSetup, viewOnly: viewer })),
    }),
    "/api.php": async () => {
      const content = await currentRules();
      return ok({ name: "local.rules", content, version: await versionOf(content) });
    },
    "/api/blocks": async () => ok({ entries: await restricted(), adultSites: ADULT_SITES, version: await versionOf(await currentRules()) }),
  };

  // Check a watched PC like watched_pcs.py. Return its values, or throw the message for the page.
  function checkPc(body, old = null) {
    const name = String(body.name || "").trim().replace(/\s+/g, " ");
    const mac = old ? old.mac : String(body.mac || "").trim().toLowerCase().replaceAll("-", ":");
    const bound = String(body.ip || "").trim().toLowerCase();
    if (!name || name.length > 40) throw new Error("Enter a name of 1 to 40 characters.");
    if (mac && !/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(mac)) throw new Error("Enter the MAC address like 02:00:00:aa:bb:cc.");
    const isIpv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(bound) && bound.split(".").every((part) => Number(part) <= 255);
    if (bound && !isIpv4 && !/^[0-9a-f:]*:[0-9a-f:]*$/.test(bound)) throw new Error("Enter a full IP address, such as 192.0.2.20.");
    if (mac && bound && !isIpv4) throw new Error("Only an IPv4 address can be bound to a MAC address.");
    if (!mac && !bound) throw new Error("Enter a MAC address, or an IP address if the MAC address is not known.");
    if (old && !mac && bound !== old.bound) throw new Error("This PC is followed by its IP address. To follow another address, add it as a new PC.");
    state.pcs.filter((pc) => pc !== old).forEach((pc) => {
      const same = mac && pc.mac === mac ? mac : bound && pc.bound === bound ? bound : "";
      if (same) throw new Error(`${same} already belongs to ${pc.name}.`);
    });
    return { name, mac, bound };
  }
  const describePc = ({ name, mac, bound }) => (mac ? `${name}, ${mac}, ${bound ? `bound to ${bound}` : "no bound IP address"}.` : `${name}, followed by IP address ${bound}.`);

  const findPc = (id) => {
    const pc = state.pcs.find((item) => item.id === id);
    if (!pc) throw new Error("This PC is no longer on the list.");
    return pc;
  };

  const changePc = (event, change) => (body) => {
    try {
      record(event, describePc(change(body)));
      return ok({ ok: true });
    } catch (error) {
      return fail(400, error.message);
    }
  };

  const guiAction = (event, message, end) => async (body) => {
    const problem = await adminProblem(body, event);
    if (problem) return ok({ ok: false, message: problem });
    record(event);
    if (end) state.user = "";
    return ok({ ok: true, message });
  };

  const serviceAction = (action) => async (body) => {
    const event = `${action[0].toUpperCase()}${action.slice(1)} Snort`;
    const problem = await adminProblem(body, event);
    if (problem) return ok({ ok: false, message: problem });
    setService(action);
    record(event);
    return ok({ ok: true, message: `Service ${action} requested.` });
  };

  // For the changes on the Admin Accounts page, which ask for a code only.
  const accountAction = (event, change) => async (body) => {
    if (!await codeMatches(body.code)) {
      record(event, WRONG_CODE, false);
      return fail(401, WRONG_CODE);
    }
    return change(body);
  };
  const temporaryLogin = (username) => ok({ ok: true, username, temporaryPassword: TEMPORARY_PASSWORD });

  const switchBlocking = (on) => async (body) => {
    const event = `Turn ${on ? "on" : "off"} website blocking`;
    const problem = await adminProblem(body, event);
    if (problem) return ok({ ok: false, message: problem });
    state.blocking = on;
    record(event);
    return ok({ ok: true, message: on ? "Blocking is on. Restart the browser on the other PC, because open connections stay open."
      : "Blocking is off. Snort still alerts for the websites on the list." });
  };

  // change(telegram, body) returns the detail for the activity log, or throws the message for the page.
  const telegramAction = (event, change) => (body) => {
    try {
      record(event, change(state.telegram, body));
      return telegramReply();
    } catch (error) {
      return fail(400, error.message);
    }
  };
  const findChat = (telegram, chat) => telegram.accounts.find((account) => account.chat === chat);

  const CHANGE = {
    "/api/ips/on": switchBlocking(true),
    "/api/ips/off": switchBlocking(false),
    // The token is only checked for its form. It is not kept and not sent.
    "/api/telegram/connect": telegramAction("Check Telegram bot", (telegram, { token = "" }) => {
      if (!/\d{5,}:[\w-]{3,}/.test(token)) throw new Error("This is not a bot token. In this demo, type 123456789:ABC. Don't use a real one.");
      telegram.pending = true;
      return `@${SAMPLE_BOT}`;
    }),
    "/api/telegram/invite": telegramAction("Add Telegram account", (telegram) => { telegram.pending = true; return `@${SAMPLE_BOT}`; }),
    "/api/telegram/cancel": telegramAction("Cancel Telegram connection", (telegram) => { telegram.pending = false; return `@${SAMPLE_BOT}`; }),
    "/api/telegram/finish": telegramAction("Connect Telegram", (telegram) => {
      const chat = Math.max(0, ...telegram.accounts.map((account) => account.chat)) + 1;
      const name = `Sample phone ${chat}`;
      if (!telegram.accounts.length) telegram.on = true;
      telegram.accounts.push({ chat, name, medium: false, problem: "" });
      telegram.pending = false;
      return `${name} through @${SAMPLE_BOT}`;
    }),
    "/api/telegram/test": telegramAction("Test Telegram notification", () => `@${SAMPLE_BOT}`),
    "/api/telegram/switch": telegramAction("Switch Telegram notifications", (telegram, { on }) => {
      telegram.on = on === true;
      return `@${SAMPLE_BOT} ${telegram.on ? "on" : "off"}`;
    }),
    "/api/telegram/choose": telegramAction("Choose Telegram alerts", (telegram, { chat, medium }) => {
      const account = findChat(telegram, chat);
      account.medium = medium === true;
      return `${account.name}: ${account.medium ? "high and medium" : "only high"} alerts`;
    }),
    "/api/telegram/forget": telegramAction("Remove Telegram account", (telegram, { chat }) => {
      const account = findChat(telegram, chat);
      telegram.accounts = telegram.accounts.filter((other) => other !== account);
      return `${account.name} from @${SAMPLE_BOT}`;
    }),
    "/api/telegram/remove": telegramAction("Disconnect Telegram", (telegram) => {
      Object.assign(telegram, { accounts: [], pending: false });
      return `@${SAMPLE_BOT}`;
    }),
    "/api.php": (body) => saveRules(body, () => String(body.content || "")),
    "/api/blocks": (body) => saveRules(body, (rules) => DATA.writeList(rules, body.entries || [])),
    "/api/config/open": async (body) => {
      const problem = await adminProblem(body, "Open snort.lua");
      if (problem) return ok({ ok: false, message: problem });
      const content = state.config ?? exampleConfig();
      record("Open snort.lua");
      return ok({ ok: true, content, version: await versionOf(content) });
    },
    "/api/config/save": async (body) => {
      const problem = await adminProblem(body, "Save snort.lua");
      if (problem) return ok({ ok: false, saved: false, message: problem });
      state.config = body.content;
      setService("restart");
      const message = "Saved snort.lua and restarted Snort. (Demo: not tested by Snort, and only in this tab.)";
      record("Save snort.lua", "Saved snort.lua and restarted Snort.");
      return ok({ ok: true, saved: true, message, version: await versionOf(body.content) });
    },
    "/api/service/start": serviceAction("start"),
    "/api/service/stop": serviceAction("stop"),
    "/api/service/restart": serviceAction("restart"),
    "/api/gui/stop": guiAction("Turn off GUI", "The real GUI would shut down now. The demo keeps running.", false),
    "/api/gui/restart": guiAction("Restart GUI", "Restarting the Snort GUI. Snort will keep running.", true),
    "/api/host/public-address": ({ address = "", action }) => {
      const name = String(address).trim().toLowerCase().replace(/^https:\/\//, "").replace(/\/$/, "");
      if (!/^[a-z0-9.:-]{3,253}$/.test(name)) return fail(400, "Enter an IP address or a host name.");
      state.addresses = state.addresses.filter((item) => item !== name);
      if (action === "add") state.addresses.push(name);
      record(action === "add" ? "Add connection address" : "Remove connection address", name);
      return ok({
        saved: true, customIps: state.addresses,
        message: action === "add" ? "Custom connection address added." : "Custom connection address removed.",
      });
    },
    "/api/mac-warnings/resolve": ({ id, trust }) => {
      const warning = state.macWarnings.find((item) => item.id === id);
      if (!warning) return fail(400, "This warning is no longer there.");
      state.macWarnings = state.macWarnings.filter((item) => item !== warning);
      record(trust ? "Accept MAC address" : "Clear MAC address warning", `${warning.ips.join(", ")} is now ${warning.mac}.`);
      return ok({ ok: true });
    },
    "/api/watched/add": changePc("Watch PC", (body) => {
      const pc = { id: Math.max(0, ...state.pcs.map((item) => item.id)) + 1, ...checkPc(body), conflicts: [] };
      state.pcs.push(pc);
      return pc;
    }),
    "/api/watched/change": changePc("Change watched PC", (body) => {
      const pc = findPc(body.id);
      const values = checkPc(body, pc);
      // The old warnings are about the old binding.
      if (values.bound !== pc.bound) pc.conflicts = [];
      return Object.assign(pc, values);
    }),
    "/api/watched/clear": changePc("Clear watched PC warnings", ({ id }) => Object.assign(findPc(id), { conflicts: [] })),
    "/api/watched/remove": changePc("Stop watching PC", ({ id }) => {
      const pc = findPc(id);
      state.pcs = state.pcs.filter((item) => item !== pc);
      return pc;
    }),
    "/api/admins": accountAction("Create account", ({ username = "", role }) => {
      if (!NAME.test(username)) return fail(400, `Choose a starting username ${NAME_HELP}`);
      const viewer = role !== "admin";
      if (state.accounts.filter((account) => account.viewOnly === viewer).length >= 3) {
        return fail(409, `There can be at most 3 ${viewer ? "auditors" : "administrators"}. Remove one first.`);
      }
      let name = username;
      for (let suffix = 2; accountOf(name); suffix += 1) name = `${username}${suffix}`;
      state.accounts.push({ username: name, plain: TEMPORARY_PASSWORD, viewOnly: viewer, mustSetup: true });
      record(viewer ? "Create auditor account" : "Create admin account", `Account: ${name}`);
      return temporaryLogin(name);
    }),
    "/api/admins/setup": accountAction("Renew temporary password", ({ username }) => {
      record("Renew temporary password", `Account: ${username}`);
      return temporaryLogin(username);
    }),
    "/api/admins/remove": accountAction("Remove admin account", ({ username }) => {
      if (username === state.user) return fail(400, "You cannot remove the account currently signed in.");
      state.accounts = state.accounts.filter((account) => account.username !== username);
      record("Remove admin account", `Account: ${username}`);
      return ok({ ok: true, message: `Admin account ${username} removed.` });
    }),
  };

  // Setup and activation ask the same two things. Neither is saved before the last step.
  let newAccount = null;
  const startAccount = async ({ username = "", password = "", confirmation }) => {
    const name = username.trim();
    if (!NAME.test(name)) return fail(400, `Choose a username ${NAME_HELP}`);
    if (!strong(password)) return fail(400, "Use at least 12 characters with uppercase and lowercase letters, a number, and a symbol.");
    if (password !== confirmation) return fail(400, "The password entries do not match.");
    newAccount = { username: name, ...await newPassword(password) };
    return ok({ ok: true, totpSecret: SAMPLE_KEY, recoveryPhrase: SAMPLE_PHRASE });
  };
  const finishAccount = (event, store) => async ({ code, recoveryConfirmation }) => {
    if (!newAccount || !samePhrase(recoveryConfirmation) || !await codeMatches(code)) {
      return fail(401, `The code or the 12 words are incorrect. In this demo the code is ${DEMO.code}.`);
    }
    store();
    state.user = newAccount.username;
    record(event);
    return ok({ ok: true });
  };

  let recovery = null;
  const SIGN_IN = {
    "/auth/setup/start": startAccount,
    "/auth/setup/complete": finishAccount("First admin account created", () => {
      Object.assign(state, { setupDone: true, accounts: [{ ...newAccount, viewOnly: false, mustSetup: false }] });
    }),
    "/auth/activation/start": async (body) => {
      const old = accountOf(state.pending);
      if (!old?.mustSetup) return fail(401, "Sign in with the temporary username and password first.");
      const other = accountOf(String(body.username || "").trim());
      return other && other !== old ? fail(409, "That username is already taken.") : startAccount(body);
    },
    "/auth/activation/complete": finishAccount("Admin account activated", () => {
      Object.assign(accountOf(state.pending), newAccount, { mustSetup: false });
      state.pending = "";
    }),
    "/auth/status": () => ok({
      authenticated: Boolean(state.user), username: state.user, viewOnly: viewOnly(), needsSetup: !state.setupDone, qrAvailable: true,
      adminCount: state.accounts.filter((account) => !account.viewOnly).length,
    }),
    "/auth/password": async ({ username = "", password = "" }) => {
      const account = accountOf(username.trim());
      if (!await passwordMatches(account, password)) {
        record("Sign-in", "Wrong username or password.", false, "", account?.username || "Unknown account");
        return fail(401, `Username or password is incorrect. ${accountOf(DEMO.username)?.plain ? `In this demo both are "${DEMO.username}".`
          : "Use the account you made during setup, or choose Start again below."}`);
      }
      state.pending = account.username;
      return ok({ ok: true, next: account.mustSetup ? "activation" : "totp" });
    },
    "/auth/login": async ({ code }) => {
      if (!accountOf(state.pending) || !await codeMatches(code)) return fail(401, WRONG_CODE);
      Object.assign(state, { user: state.pending, pending: "" });
      record("Sign-in");
      return ok({ ok: true });
    },
    "/auth/logout": () => {
      if (state.user) record("Sign-out");
      state.user = "";
      return ok({ ok: true });
    },
    "/auth/recover/start": async ({ username = "", recoveryPhrase, newPassword: password = "", confirmation, newWords }) => {
      const account = accountOf(username.trim());
      if (!account || account.mustSetup || !samePhrase(recoveryPhrase) || !strong(password) || password !== confirmation) {
        return fail(400, `The username or recovery phrase is incorrect, or the new password does not meet the requirements. In this demo the phrase is: ${SAMPLE_PHRASE}`);
      }
      recovery = { account, changes: await newPassword(password) };
      if (newWords) return ok({ ok: true, recoveryPhrase: SAMPLE_PHRASE });
      Object.assign(account, recovery.changes);
      record("Password recovery", "The password was replaced. The recovery phrase stayed the same.", true, "", account.username);
      return ok({ ok: true });
    },
    "/auth/recover/complete": ({ recoveryConfirmation }) => {
      if (!recovery || !samePhrase(recoveryConfirmation)) return fail(400, "The new recovery phrase did not match or this recovery step expired.");
      Object.assign(recovery.account, recovery.changes);
      record("Password recovery", "The password and recovery phrase were replaced.", true, "", recovery.account.username);
      return ok({ ok: true });
    },
  };

  const VIEWER_REFUSED = "Auditor accounts are view-only. Ask an administrator to do this.";
  const VIEWER_READS = ["/api/activity", "/api/activity/report", "/api/dns", "/api/dns/report", "/api/ids", "/api/host",
    "/api/mac-warnings", "/api/service/status", "/api/watched", "/api/watched/pc"];

  async function reply(path, query, method, body) {
    if (SIGN_IN[path]) return SIGN_IN[path](body);
    if (!state.user) return fail(401, "Authentication required.");
    if (viewOnly() && (method === "POST" || !(VIEWER_READS.includes(path) || path.startsWith("/api/history/")))) {
      if (method === "POST") record("Refused action", `Auditor account tried ${path}`, false);
      return [403, { error: VIEWER_REFUSED, message: VIEWER_REFUSED, ok: false }];
    }
    const handler = (method === "POST" ? CHANGE : READ)[path];
    return handler ? handler(method === "POST" ? body : query) : fail(404, "Not found");
  }

  const realFetch = window.fetch.bind(window);
  window.fetch = async (url, options = {}) => {
    if (leaving) return new Promise(() => {}); // The page is being replaced.
    await new Promise((resolve) => { setTimeout(resolve, 120); });
    const { pathname, searchParams } = new URL(url, "https://demo.example");
    if (["/auth/setup/qr.svg", "/auth/activation/qr.svg"].includes(pathname)) return realFetch("setup-qr.svg");
    const [status, body] = await reply(pathname, searchParams, options.method || "GET", options.body ? JSON.parse(options.body) : {});
    save();
    return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  };

  document.addEventListener("click", (event) => {
    if (!event.target.closest?.("#telegram-link")) return;
    event.preventDefault();
    window.alert("The demo has no Telegram bot. Choose \u201cI pressed Start\u201d to go on.");
  });

  // The addresses of the sample Snort PC lead nowhere.
  document.addEventListener("click", (event) => {
    const link = event.target.closest?.(".host-addresses a, .service-host-address, #remote-link");
    if (!link) return;
    event.preventDefault();
    window.alert("This is a sample address. In the real GUI it opens the GUI on another device.");
  });

  // ---- Banner ----
  const banner = document.createElement("div");
  banner.id = "demo-banner";
  banner.setAttribute("role", "note");
  banner.style.cssText = "position:fixed;left:0;right:0;bottom:0;z-index:10;padding:9px 16px;"
    + "background:#0d1b2a;color:#fff;text-align:center;font-size:13px;line-height:1.5;border-top:1px solid #39495a";
  // A phone has little room, so the bar is shorter there.
  const phone = window.matchMedia("(max-width: 600px)").matches;
  if (phone) banner.style.padding = "5px 10px";
  const text = document.createElement("strong");
  text.textContent = phone ? "Demo with sample data. " : "Demo of Snort GUI 2.6.3 – sample data only, not connected to Snort. ";
  const hint = document.createElement("span");
  const button = document.createElement("button");
  button.type = "button";
  button.style.cssText = "margin-left:10px;min-height:32px;padding:3px 10px;border:1px solid #c2d9f2;border-radius:8px;"
    + "background:transparent;color:#fff;font-size:13px;font-weight:600;box-shadow:none;cursor:pointer";
  if (state.setupDone) {
    const sample = Boolean(accountOf(DEMO.username)?.plain);
    hint.textContent = `${sample ? `Username and passwords: ${DEMO.username} · View-only username: auditor` : `Ubuntu password: ${DEMO.password}`}`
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
