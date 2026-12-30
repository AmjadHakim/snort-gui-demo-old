// Demo only: the made-up alerts, DNS lookups and devices, and the searches that the real
// GUI does in its database. Nothing here comes from a real network.
(() => {
  const MINUTE = 60_000;
  const HOUR = 60 * MINUTE;
  const DAY = 24 * HOUR;
  const HISTORY_DAYS = 7;
  const ALERT_SLOT = 10_000; // At most one alert every 10 seconds.
  const DNS_SLOT = 40_000;

  // Addresses are from ranges reserved for documentation and private networks.
  const SERVER = "192.168.1.10";
  const GATEWAY = "192.168.1.1";

  const CLASSES = {
    misc: ["Misc activity", 3],
    dos: ["Attempted Denial of Service", 1], // The flood rules set priority 1 themselves.
    recon: ["Attempted Information Leak", 2],
    admin: ["Attempted Administrator Privilege Gain", 1],
    web: ["Web Application Attack", 1],
    unknown: ["Potentially Bad Traffic", 2],
    policy: ["Potential Corporate Privacy Violation", 1],
    restricted: ["Potential Corporate Privacy Violation", 2],
  };
  // The real GUI counts these as normal activity and hides them at first.
  const NORMAL = new Set([1000001, 1000005, 1000020, 1000022, 1000023, 1000024]);
  const AFTER_HOURS = new Set([1000030]);
  // [weight, SID, revision, message, class, protocol, source, destination]. "*" is a changing port.
  const ALERTS = [
    [260, 1000020, 2, "DNS - DNS Query Detected", "misc", "UDP", "192.168.1.25:*", `${GATEWAY}:53`],
    [200, 1000020, 2, "DNS - DNS Query Detected", "misc", "UDP", "192.168.1.30:*", `${GATEWAY}:53`],
    [60, 1000022, 2, "DNS - Facebook Website Lookup", "misc", "UDP", "192.168.1.30:*", `${GATEWAY}:53`],
    [60, 1000023, 2, "DNS - YouTube Website Lookup", "misc", "UDP", "192.168.1.25:*", `${GATEWAY}:53`],
    [80, 1000024, 2, "DNS - Google Website Lookup", "misc", "UDP", "192.168.1.42:*", `${GATEWAY}:53`],
    [110, 1000001, 2, "LOCAL - ICMP Detected", "misc", "ICMP", "192.168.1.25", SERVER],
    [50, 1000013, 2, "SERVICE - SSH Connection Detected", "misc", "TCP", "198.51.100.23:*", `${SERVER}:22`],
    [24, 1000013, 2, "SERVICE - SSH Connection Detected", "misc", "TCP", "2001:db8:1::25:*", "2001:db8:1::10:22"],
    [16, 1000043, 1, "SERVICE - Possible SSH Brute Force", "admin", "TCP", "198.51.100.23:*", `${SERVER}:22`],
    [34, 1000006, 2, "LOCAL - Possible TCP Port Scan", "recon", "TCP", "203.0.113.45:*", `${SERVER}:443`],
    [10, 1000006, 2, "LOCAL - Possible TCP Port Scan", "recon", "TCP", "198.51.100.77:*", `${SERVER}:8080`],
    [12, 1000009, 2, "WEB - Possible SQL Injection", "web", "TCP", "192.0.2.80:*", `${SERVER}:80`],
    [8, 1000010, 2, "WEB - Possible Directory Traversal", "web", "TCP", "192.0.2.80:*", `${SERVER}:80`],
    [4, 1000011, 2, "WEB - Possible Command Injection", "web", "TCP", "192.0.2.80:*", `${SERVER}:80`],
    [18, 1000014, 2, "SERVICE - FTP Connection Detected", "misc", "TCP", "198.51.100.77:*", `${SERVER}:21`],
    [8, 1000016, 2, "SERVICE - Telnet Connection Detected", "misc", "TCP", "203.0.113.45:*", `${SERVER}:23`],
    [20, 1000048, 1, "PORT - Remote Desktop Connection (RDP or VNC)", "misc", "TCP", "192.168.1.42:*", `${SERVER}:3389`],
    [5, 1000002, 4, "LOCAL - Possible ICMP Flood", "dos", "ICMP", "203.0.113.45", SERVER],
    [4, 1000003, 3, "LOCAL - Possible TCP SYN Flood", "dos", "TCP", "198.51.100.77:*", `${SERVER}:80`],
    [12, 1000060, 3, "SUSPICIOUS DNS - Possible Fake Facebook Domain", "unknown", "UDP", "192.168.1.30:*", `${GATEWAY}:53`],
    [10, 0, 2, "RESTRICTED - games.example Website Lookup", "restricted", "UDP", "192.168.1.42:*", `${GATEWAY}:53`],
    [10, 1000030, 2, "AFTER HOURS - Internal SSH Connection", "policy", "TCP", "192.168.1.30:*", `${SERVER}:22`],
  ];
  const TOTAL_WEIGHT = ALERTS.reduce((sum, [weight]) => sum + weight, 0);

  const pad = (value, length = 2) => String(value).padStart(length, "0");
  const seconds = (milliseconds) => Math.floor(milliseconds / 1000);

  // The same time slot always gives the same number, so every page shows the same alerts.
  function random(slot, salt) {
    let value = Math.imul(slot ^ Math.imul(salt + 1, 0x9e3779b1), 0x85ebca6b);
    value = Math.imul(value ^ (value >>> 13), 0xc2b2ae35);
    return ((value ^ (value >>> 16)) >>> 0) / 4_294_967_296;
  }

  // The history starts at midnight, so that the first day of a report is a whole one.
  function historyStart() {
    const start = new Date();
    start.setHours(0, 0, 0, 0);
    start.setDate(start.getDate() - HISTORY_DAYS + 1);
    return start.getTime();
  }

  // ---- The restricted list, kept as a part of local.rules like block_list.py does ----
  const LIST_START = "# --- Block list. Change it on the Local Rules page, not here. ---";
  const LIST_END = "# --- End of the block list ---";
  const isAddress = (entry) => /^[\d.]+(\/\d+)?$/.test(entry) || entry.includes(":");

  function crc32(text) {
    let crc = -1;
    for (const byte of new TextEncoder().encode(text)) {
      crc ^= byte;
      for (let bit = 0; bit < 8; bit += 1) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
    return (crc ^ -1) >>> 0;
  }
  const listSid = (entry) => 2_000_000_000 + 2 * (crc32(entry) % 40_000_000);

  function readList(rules) {
    const part = rules.split(LIST_START)[1]?.split(LIST_END)[0] || "";
    return [...part.matchAll(/^# block (\S+)$/gm)].map((match) => match[1]);
  }

  const snort3 = (rule) => rule.replace(/; (nocase|offset|depth|distance|within)\b:?/g, (found, name) => `,${name}${found.endsWith(":") ? " " : ""}`);
  function listRules(entry, sid) {
    const end = (number) => `classtype:policy-violation; priority:2; sid:${number}; rev:2;`;
    if (isAddress(entry)) {
      const target = entry.includes(":") ? `[${entry}]` : entry;
      return [`alert ip any any <> ${target} any (msg:"RESTRICTED - Address ${entry}"; flowbits:isnotset,gui.blocked; flowbits:set,gui.blocked; ${end(sid)})`];
    }
    const wire = `${entry.split(".").map((label) => `|${pad(label.length.toString(16))}|${label}`).join("")}|00|`;
    const pattern = entry.replace(/[.-]/g, "\\$&");
    return [
      `alert udp any any -> any 53 (msg:"RESTRICTED - ${entry} Website Lookup"; content:"${wire}"; nocase; offset:12; ${end(sid)})`,
      `alert tcp any any -> any 443 (msg:"RESTRICTED - ${entry} Website Connection"; flow:to_server,established; content:"|16 03|"; depth:2; `
        + `content:"|01|"; distance:3; within:1; content:"${entry}"; nocase; pcre:"/\\x00\\x00.{4}\\x00\\x00.([a-z0-9_-]+\\.)*${pattern}(?![.-])/si"; ${end(sid + 1)})`,
    ].map(snort3);
  }

  function writeList(rules, entries) {
    const [before, rest = ""] = rules.split(LIST_START);
    const after = rest.split(LIST_END)[1] || "";
    const names = [...new Set(entries)].sort((a, b) => isAddress(a) - isAddress(b) || (a < b ? -1 : 1));
    if (!names.length) return `${before.trimEnd()}\n${after.trimStart()}`;
    const lines = [LIST_START, ...names.flatMap((name) => [`# block ${name}`, ...listRules(name, listSid(name))]), LIST_END];
    return `${before.trimEnd()}\n\n${lines.join("\n")}\n${after.trimStart()}`;
  }

  // ---- Alerts, one row for each minute like in the real database ----
  const RESTRICTED_SID = listSid("games.example");
  ALERTS.forEach((alert) => { alert[1] ||= RESTRICTED_SID; });

  let rows = new Map();
  let recent = []; // [time, priority] of the last two minutes, for the live chart.
  let nextSlot = null;
  let usedPauses = "";

  function addAlert(slot, pauses) {
    if (random(slot, 0) > 0.42) return;
    const time = slot * ALERT_SLOT + Math.floor(random(slot, 1) * ALERT_SLOT);
    if (pauses.some(([start, end]) => time >= start && time < (end ?? Infinity))) return;
    let pick = random(slot, 2) * TOTAL_WEIGHT;
    const alert = ALERTS.find(([weight]) => (pick -= weight) < 0) || ALERTS[0];
    const [, sid, , message, type, protocol, source, destination] = alert;
    const when = new Date(time);
    const working = when.getDay() % 6 !== 0 && when.getHours() >= 8 && when.getHours() < 17;
    if (AFTER_HOURS.has(sid) && working) return;
    const host = (endpoint) => (protocol === "ICMP" ? endpoint : endpoint.slice(0, endpoint.lastIndexOf(":")));
    const src = host(source);
    const dst = host(destination);
    const minute = Math.floor(time / MINUTE) * 60;
    const key = [minute, sid, src, dst, protocol].join("|");
    const port = 49_152 + Math.floor(random(slot, 3) * 16_000);
    const row = rows.get(key);
    if (row) {
      Object.assign(row, { count: row.count + 1, last: time / 1000, port });
    } else {
      rows.set(key, {
        minute, gid: 1, sid, src, dst, protocol, message, priority: CLASSES[type][1], normal: NORMAL.has(sid),
        count: 1, first: time / 1000, last: time / 1000, port, alert,
      });
    }
    if (time > Date.now() - 2 * MINUTE && !NORMAL.has(sid)) recent.push([seconds(time), CLASSES[type][1]]);
  }

  // Return all rows, oldest first. Only the new time slots are added on each call.
  function stored(pauses) {
    // A pause that ends or starts changes which alerts exist.
    const current = JSON.stringify(pauses);
    if (nextSlot === null || current !== usedPauses) {
      rows = new Map();
      recent = [];
      nextSlot = Math.ceil(historyStart() / ALERT_SLOT);
      usedPauses = current;
    }
    // A slot is used when it is over, so that no alert is in the future.
    for (; (nextSlot + 1) * ALERT_SLOT <= Date.now(); nextSlot += 1) addAlert(nextSlot, pauses);
    return [...rows.values()];
  }

  // The line that Snort would write for the newest alert of a row.
  function logLine({ alert, last, port }) {
    const [, sid, revision, message, type, protocol, source, destination] = alert;
    const [classification, priority] = CLASSES[type];
    const at = new Date(last * 1000);
    const stamp = `${pad(at.getMonth() + 1)}/${pad(at.getDate())}-${pad(at.getHours())}:${pad(at.getMinutes())}:`
      + `${pad(at.getSeconds())}.${pad(at.getMilliseconds(), 3)}000`;
    return `${stamp}  [**] [1:${sid}:${revision}] "${message}" [**] [Classification: ${classification}] `
      + `[Priority: ${priority}] {${protocol}} ${source.replace("*", port)} -> ${destination}`;
  }

  // ---- The searches of alert_history.py ----
  const SEVERITY = {
    high: (priority) => priority === 1, medium: (priority) => priority === 2, low: (priority) => priority === 3 || priority === 0,
    informational: (priority) => priority === 4, unassigned: (priority) => priority === null || priority > 4,
  };

  function filtered(all, query) {
    const value = (name) => (query.get(name) || "").trim().toLowerCase();
    const [search, severity, protocol, from, to] = ["search", "severity", "protocol", "from", "to"].map(value);
    const sids = new Set(value("sids").split(",").filter(Boolean).map(Number));
    // A whole address matches only itself, so 10.0.0.1 does not also show 10.0.0.15.
    const addressTest = (column, typed) => {
      if (!typed) return () => true;
      return all.some((row) => row[column] === typed) ? (row) => row[column] === typed : (row) => row[column].startsWith(typed);
    };
    const source = addressTest("src", value("source"));
    const destination = addressTest("dst", value("destination"));
    return all.filter((row) => (query.get("normal") === "1" || !row.normal)
      && (!from || row.minute >= Number(from)) && (!to || row.minute < Number(to))
      && (!severity || SEVERITY[severity]?.(row.priority))
      && (!protocol || row.protocol.toLowerCase() === protocol)
      && source(row) && destination(row)
      && (!search || sids.has(row.sid) || [row.src, row.dst, row.message, String(row.sid)].some((text) => text.toLowerCase().includes(search))));
  }

  // Put rows together that have the same key, and call join(group, row) for each further row.
  function grouped(list, keyOf, start, join) {
    const groups = new Map();
    list.forEach((row) => {
      const key = keyOf(row);
      const group = groups.get(key);
      if (group) join(group, row);
      else groups.set(key, start(row));
    });
    return [...groups.values()];
  }
  const total = (list) => list.reduce((sum, row) => sum + row.count, 0);
  const groupKey = (row) => [row.gid, row.sid, row.src, row.dst, row.protocol].join("|");

  function search(pauses, query) {
    const limit = Math.max(1, Math.min(Number(query.get("limit")) || 50, 500));
    const found = grouped(filtered(stored(pauses), query), groupKey, (row) => [row], (group, row) => group.push(row));
    const alerts = found.map((group) => {
      const newest = group.at(-1);
      const { gid, sid, src, dst, protocol } = newest;
      const hasPorts = protocol !== "ICMP";
      return {
        gid, sid, src, dst, protocol, count: total(group), first: group[0].first, last: newest.last, line: logLine(newest),
        srcPorts: hasPorts ? [...new Set(group.slice(-50).reverse().map((row) => row.port))] : [],
        dstPorts: hasPorts ? [Number(newest.alert[7].split(":").at(-1))] : [],
      };
    }).sort((a, b) => b.last - a.last);
    return { alerts: alerts.slice(0, limit), groups: alerts.length, events: total(alerts) };
  }

  function times(pauses, query) {
    const wanted = ["gid", "sid", "src", "dst", "groupProtocol"].map((name) => query.get(name)).join("|");
    return { times: filtered(stored(pauses), query).filter((row) => groupKey(row) === wanted).reverse().slice(0, 50)
      .map(({ first, last, count }) => ({ first, last, count })) };
  }

  function summary(pauses) {
    const now = seconds(Date.now());
    const day = stored(pauses).filter((row) => row.minute >= now - 86_400);
    const list = day.filter((row) => !row.normal);
    const newest = (group, row) => { group.count += row.count; group.last = Math.max(group.last, row.last); };
    const byCount = (a, b) => b.count - a.count;
    const between = (group, from, to) => total(list.filter((row) => row.sid === group.sid && row.minute >= from && row.minute < to));
    const pairs = grouped(list, (row) => `${row.src}|${row.dst}`,
      ({ src, dst, count, priority, last }) => ({ src, dst, count, priority, last }),
      (group, row) => { newest(group, row); group.priority = Math.min(group.priority, row.priority); });
    const sources = grouped(list, (row) => row.src, (row) => ({ ip: row.src, count: row.count, last: row.last, line: logLine(row) }),
      (group, row) => { newest(group, row); group.line = logLine(row); }).sort(byCount);
    const addresses = (column) => grouped(list, (row) => row[column], (row) => ({ ip: row[column], count: row.count, last: row.last }), newest)
      .sort(byCount).map((group) => group.ip);
    recent = recent.filter(([second]) => second > now - 120);
    return {
      total: total(list), sources: sources.length, high: total(list.filter((row) => row.priority === 1)),
      normal: total(day.filter((row) => row.normal)),
      rules: grouped(list, (row) => row.sid, (row) => ({ gid: 1, sid: row.sid, count: row.count, last: row.last, line: logLine(row) }),
        (group, row) => { newest(group, row); group.line = logLine(row); })
        .map((group) => ({ ...group, hour: between(group, now - 3600, Infinity), before: between(group, now - 7200, now - 3600) })).sort(byCount),
      protocols: Object.fromEntries(["TCP", "UDP", "ICMP"].map((name) => [name, total(list.filter((row) => row.protocol === name))])),
      topSources: sources.slice(0, 20),
      pairs: pairs.sort((a, b) => b.last - a.last).map((pair) => ({ ...pair, total: pairs.length })),
      addresses: { src: addresses("src"), dst: addresses("dst") },
      activity: Array.from({ length: 60 }, (_, index) => {
        const counts = [0, 0, 0];
        // Alerts arrive when their time slot is over, so the chart runs one slot behind.
        recent.filter(([second]) => second === now - 59 - ALERT_SLOT / 1000 + index).forEach(([, priority]) => { counts[Math.min(priority, 3) - 1] += 1; });
        return counts;
      }),
      serverTime: Date.now(),
    };
  }

  function report(pauses, query) {
    const dates = new URLSearchParams({ normal: "1", from: query.get("from") || "", to: query.get("to") || "" });
    const dayOf = (row) => { const at = new Date(row.minute * 1000); return `${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())}`; };
    const clock = (value) => { const at = new Date(value * 1000); return [at.getHours(), at.getMinutes(), at.getSeconds()].map((part) => pad(part)).join(":"); };
    const list = grouped(filtered(stored(pauses), dates), (row) => `${dayOf(row)}|${groupKey(row)}`, (row) => ({ ...row, day: dayOf(row) }),
      (group, row) => { group.count += row.count; group.last = row.last; });
    list.sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : a.priority - b.priority || a.sid - b.sid || b.count - a.count));
    const rules = [];
    const days = new Map();
    list.forEach((row) => {
      let index = rules.findIndex((rule) => rule.sid === row.sid);
      if (index === -1) index = rules.push({ gid: 1, sid: row.sid, priority: row.priority, line: logLine(row), normal: row.normal }) - 1;
      if (!days.has(row.day)) days.set(row.day, []);
      days.get(row.day).push([index, row.src, row.dst, row.protocol, row.count, clock(row.first), clock(row.last)]);
    });
    return { rules, days: [...days].map(([day, dayRows]) => ({ day, rows: dayRows })) };
  }

  // ---- DNS ----
  // Names under example.* and .example can never belong to a real website.
  const LOOKUPS = [
    [9, "www.example.com", "A", ["192.0.2.10"], "NOERROR"],
    [6, "mail.example.org", "A", ["192.0.2.25"], "NOERROR"],
    [5, "www.example.com", "AAAA", ["2001:db8:2::10"], "NOERROR"],
    [6, "cdn.example.net", "A", ["198.51.100.40", "198.51.100.41"], "NOERROR"],
    [5, "updates.example.com", "A", ["192.0.2.33"], "NOERROR"],
    [4, "video.example.net", "A", ["198.51.100.90"], "NOERROR"],
    [2, "printer.example.org", "A", [], "NXDOMAIN"],
    [2, "example.org", "MX", [], "NOERROR"],
    [2, "facebook-login.example", "A", ["203.0.113.66"], "NOERROR", "192.168.1.30"],
    [2, "games.example", "A", ["203.0.113.80"], "NOERROR", "192.168.1.42"],
  ];
  const LOOKUP_WEIGHT = LOOKUPS.reduce((sum, [weight]) => sum + weight, 0);
  const CLIENTS = ["192.168.1.25", "192.168.1.25", "192.168.1.30", "192.168.1.42"];

  // The entry of the restricted list that covers a name, or undefined.
  function restrictedBy(domain, entries) {
    const labels = domain.split(".");
    return labels.map((_, index) => labels.slice(index).join(".")).find((name) => entries.includes(name));
  }

  // Lookups since a time, newest first.
  function lookups(since, entries, maximum = Infinity) {
    const found = [];
    const first = Math.ceil(Math.max(since, historyStart()) / DNS_SLOT);
    for (let slot = Math.floor(Date.now() / DNS_SLOT) - 1; slot >= first && found.length < maximum; slot -= 1) {
      let pick = random(slot, 5) * LOOKUP_WEIGHT;
      const [, domain, recordType, publicIps, responseCode, client] = LOOKUPS.find(([weight]) => (pick -= weight) < 0) || LOOKUPS[0];
      const entry = restrictedBy(domain, entries);
      const reason = [entry && `On your restricted list (${entry})`, domain.includes("facebook") && "Possible fake Facebook domain (rule 1000060)"]
        .filter(Boolean).join("; ") || null;
      found.push({
        timestamp: slot * DNS_SLOT + Math.floor(random(slot, 6) * DNS_SLOT),
        source: client || CLIENTS[Math.floor(random(slot, 7) * CLIENTS.length)],
        destinationDnsServer: GATEWAY, domain, recordType, publicIps, responseCode,
        status: reason ? "Suspicious" : "Normal", detectionReason: reason, relatedSnortAlert: null,
      });
    }
    return found;
  }

  // ---- Watched PCs ----
  // MAC addresses from 00:00:5e:00:53 are reserved for documentation.
  const mac = (last) => `00:00:5e:00:53:${last}`;
  const DEVICES = [
    { mac: mac("25"), ips: ["192.168.1.25", "2001:db8:1::25"] },
    { mac: mac("30"), ips: ["192.168.1.30"] },
    { mac: mac("42"), ips: ["192.168.1.42"] },
    { mac: mac("50"), ips: ["192.168.1.50"] },
    { mac: mac("61"), ips: ["192.168.1.61"] },
    { mac: mac("01"), ips: [GATEWAY] },
  ].map((device) => ({ ...device, vendor: "Unknown" }));

  const addressesOf = (pc) => (pc.mac ? DEVICES.find((device) => device.mac === pc.mac)?.ips || [] : [pc.bound]);

  function watchedPcs(pauses, pcs, entries) {
    const since = Date.now() - DAY;
    const alerts = stored(pauses).filter((row) => row.minute >= seconds(since) && !row.normal);
    const names = lookups(since, entries);
    return pcs.map((pc) => {
      const ips = addressesOf(pc);
      const own = alerts.filter((row) => ips.includes(row.src) || ips.includes(row.dst));
      const looked = names.filter((query) => ips.includes(query.source));
      const seen = ips.length ? seconds(Date.now()) - 20 : null;
      return {
        ...pc, addresses: [...ips.map((ip) => ({ ip, last: seen, current: true })), ...(pc.earlier || []).map((ip) => ({ ip, last: seen - 90_000, current: false }))],
        lookups: looked.length, lastSeen: seen, warnings: total(own), high: total(own.filter((row) => row.priority === 1)),
      };
    }).sort((a, b) => a.name.localeCompare(b.name));
  }

  function watchedActivity(pauses, pc, hours, entries) {
    const limit = 300;
    const since = Date.now() - hours * HOUR;
    const ips = addressesOf(pc);
    const hourOf = (time) => Math.floor(time / 3600);
    const newest = (group, item) => { group.count += item.count; group.last = Math.max(group.last, item.last); };
    const own = stored(pauses).filter((row) => row.minute >= seconds(since) && (ips.includes(row.src) || ips.includes(row.dst)) && !row.message.startsWith("DNS - "));
    const alerts = grouped(own, (row) => `${groupKey(row)}|${hourOf(row.minute)}`,
      ({ gid, sid, src, dst, protocol, priority, message, count, last, normal }) => ({ gid, sid, src, dst, protocol, priority, message, count, last, normal }), newest);
    const names = lookups(since, entries).filter((query) => ips.includes(query.source))
      .map((query) => ({ domain: query.domain, count: 1, last: query.timestamp / 1000, reason: query.detectionReason }));
    const websites = grouped(names, (item) => `${item.domain}|${hourOf(item.last)}`, (item) => item, newest);
    const byTime = (a, b) => b.last - a.last;
    return { alerts: alerts.sort(byTime).slice(0, limit), websites: websites.sort(byTime).slice(0, limit), limit };
  }

  window.DemoData = {
    SERVER, GATEWAY, DEVICES, mac, search, times, summary, report, lookups, watchedPcs, watchedActivity, readList, writeList,
  };
})();
