const hostIps = document.querySelector("#host-ips");
const refreshHostButton = document.querySelector("#refresh-host");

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

refreshHostButton.addEventListener("click", loadHost);
loadHost();

const ticker = document.querySelector("#alert-ticker");
const tickerLink = document.querySelector(".ticker-window");
const tickerBoard = document.querySelector("#ticker-board");

// severity is "high", "medium", "low" or "informational". All but the last are worth a look.
function isImportant(rule, severity) {
  return severity !== "informational";
}

// High alerts come first, then medium, then low. The newest come first in each group.
function pickTickerRules(rules) {
  const order = ["high", "medium", "low", "informational"];
  const rank = (rule) => order.indexOf(tickerSeverity(rule));
  return rules
    .filter((rule) => isImportant(rule, tickerSeverity(rule)))
    .sort((a, b) => rank(a) - rank(b) || b.last - a.last)
    .slice(0, 20);
}

function tickerSeverity(rule) {
  // ARP spoofing (112) has no priority in the log, but counts as high everywhere in the GUI.
  const priority = rule.gid === 112 ? 1 : Number(rule.line.match(/\[Priority:\s*(\d+)\]/i)?.[1] ?? 4);
  return { 0: "low", 1: "high", 2: "medium", 3: "low" }[priority] || "informational";
}

function tickerName(rule) {
  const message = rule.line.match(/\[\*\*\]\s*(?:\[[\d:]+\]\s*)?(.*?)\s*\[\*\*\]/)?.[1] || "";
  // Snort 3 puts the message in quotation marks.
  return message.replace(/^"(.*)"$/, "$1") || `SID ${rule.sid}`;
}

// The ticker is drawn light by light, like an LED board. One light is LED_SIZE pixels wide, gap included.
const LED_SIZE = 3;
const LED_ROWS = 11;
const LED_STEP = 50; // Milliseconds for each column that the tape moves.
const LED_COLORS = { off: "#1f1f1f", text: "#ffffff", count: "#ffffff", high: "#ff5c5c", medium: "#ff9500", low: "#ffee33", informational: "#7cb8f5", up: "#ff4a4a", down: "#1fe04b", same: "#a0a0a0" };

// The usual 5x7 display font for the characters from space to ~. Each character has five columns
// of two hex digits, and the lowest bit is the top light.
const LED_FONT = "000000000000005F00000007000700147F147F14242A7F2A12231308646236495522500005030000001C2241000041221C00"
  + "082A1C2A0808083E08080050300000080808080800606000002010080402"
  + "3E5149453E00427F400042615149462141454B311814127F1027454545393C4A49493001710905033649494936064949291E"
  + "00363600000056360000000814224114141414144122140800" + "0201510906324979413E"
  + "7E1111117E7F494949363E414141227F4141221C7F494949417F090909013E414151327F0808087F00417F41002040413F01"
  + "7F081422417F404040407F0204027F7F0408107F3E4141413E7F090909063E4151215E7F09192946464949493101017F0101"
  + "3F4040403F1F2040201F7F2018207F63140814630304780403" + "6151494543"
  + "00007F41410204081020" + "41417F000004020102044040404040" + "0001020400"
  + "20545454787F484444383844444420384444487F3854545418087E090102081454543C7F0804047800447D40002040443D00"
  + "007F10284400417F40007C041804787C0804047838444444387C14141408081414187C7C080404084854545420043F444020"
  + "3C4040207C1C2040201C3C4030403C44281028440C5050503C4464544C44" + "000836410000007F0000004136080008040810" + "08";

const LED_TAGS = { high: "H", medium: "MED", low: "LOW", informational: "INFO" };

const LED_ICONS = {
  up: ["....#....", "...###...", "..#####..", ".#######.", "#########"],
  down: ["#########", ".#######.", "..#####..", "...###...", "....#...."],
};

// A column of the tape is {lights, color}, with one bit in lights for each row.
function ledText(text, color) {
  return [...text].flatMap((character) => {
    const known = character >= " " && character <= "~" ? character : "?";
    const start = (known.charCodeAt(0) - 32) * 10;
    const columns = [0, 2, 4, 6, 8].map((place) => ({
      lights: parseInt(LED_FONT.slice(start + place, start + place + 2), 16) << 2, color }));
    return [...columns, { lights: 0, color }];
  });
}

function ledIcon(name) {
  const rows = LED_ICONS[name];
  const top = (LED_ROWS - rows.length) / 2;
  return [...rows[0]].map((_, column) => ({
    lights: rows.reduce((lights, row, index) => (row[column] === "#" ? lights | (1 << (top + index)) : lights), 0), color: name }));
}

// A tag is a lit block with dark letters. The letters use rows 2 to 8, so the block has one more row on each side.
// It has no gaps between the lights, because they make such small dark letters hard to read.
function ledTag(severity) {
  return [{ lights: 0, color: severity }, ...ledText(LED_TAGS[severity], severity)]
    .map(({ lights, color }) => ({ lights: ~lights & 0b01111111110, color, solid: true }));
}

const ledSpace = (width) => Array.from({ length: width }, () => ({ lights: 0, color: "text" }));

function ledAlert(rule) {
  const change = rule.hour - rule.before;
  const direction = change > 0 ? "up" : "down";
  const severity = tickerSeverity(rule);
  return [
    ...ledTag(severity), ...ledSpace(4),
    ...ledText(tickerName(rule), severity), ...ledSpace(5),
    ...ledText(rule.count.toLocaleString("en-US"), "count"), ...ledSpace(5),
    ...(change ? [...ledIcon(direction), ...ledSpace(3), ...ledText(Math.abs(change).toLocaleString("en-US"), direction)]
      : ledText("-", "same")),
    ...ledSpace(22),
  ];
}

let tape = [];
let tapeItems = []; // {id, start} of each alert on the tape.
let tapePosition = 0;
let hasAlerts = false;

// items are {id, columns}. The alert at the left edge stays there, so new numbers do not make the tape jump.
function setTape(items) {
  // Browsers from before 2022 have no findLast.
  const current = [...tapeItems].reverse().find((item) => item.start <= tapePosition);
  const inside = current ? tapePosition - current.start : 0;
  tape = [];
  tapeItems = items.map(({ id, columns }) => {
    const start = tape.length;
    tape = tape.concat(columns);
    return { id, start };
  });
  const same = tapeItems.find((item) => item.id === current?.id);
  tapePosition = same ? same.start + inside : 0;
  drawTape();
}

function showTickerMessage(text) {
  hasAlerts = false;
  tickerLink.setAttribute("aria-label", `${text} Open the Alerts page.`);
  setTape([{ id: text, columns: [...ledSpace(6), ...ledText(text, "text"), ...ledSpace(22)] }]);
}

function drawTape() {
  const visible = Math.ceil(tickerLink.clientWidth / LED_SIZE);
  const scale = window.devicePixelRatio || 1;
  const width = Math.round(visible * LED_SIZE * scale);
  const height = Math.round(LED_ROWS * LED_SIZE * scale);
  if (tickerBoard.width !== width || tickerBoard.height !== height) {
    tickerBoard.width = width;
    tickerBoard.height = height;
    tickerBoard.style.width = `${visible * LED_SIZE}px`;
    tickerBoard.style.height = `${LED_ROWS * LED_SIZE}px`;
  }
  const context = tickerBoard.getContext("2d");
  context.setTransform(scale, 0, 0, scale, 0, 0);
  context.clearRect(0, 0, visible * LED_SIZE, LED_ROWS * LED_SIZE);
  // A tape shorter than the board gets a dark end instead of being shown twice.
  const length = Math.max(tape.length, visible);
  for (let x = 0; x < visible; x += 1) {
    const column = tape[(tapePosition + x) % length];
    for (let row = 0; row < LED_ROWS; row += 1) {
      const lit = column && column.lights & (1 << row);
      if (column?.solid && !lit) continue;
      context.fillStyle = lit ? LED_COLORS[column.color] : LED_COLORS.off;
      if (lit) {
        // A weak glow in the gap makes the thin letters brighter.
        context.globalAlpha = column.solid ? 1 : 0.4;
        context.fillRect(x * LED_SIZE, row * LED_SIZE, LED_SIZE, LED_SIZE);
        context.globalAlpha = 1;
      }
      context.fillRect(x * LED_SIZE, row * LED_SIZE, LED_SIZE - 1, LED_SIZE - 1);
    }
  }
}

const lessMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
let lastStep = 0;
function moveTape(now) {
  requestAnimationFrame(moveTape);
  const stopped = !hasAlerts || tickerLink.matches(":hover, :focus-visible");
  // With reduced motion the tape does not slide. It shows the next alert every five seconds.
  if (stopped || now - lastStep < (lessMotion.matches ? 5000 : LED_STEP)) return;
  lastStep = now;
  const length = Math.max(tape.length, Math.ceil(tickerLink.clientWidth / LED_SIZE));
  tapePosition = lessMotion.matches
    ? tapeItems.find((item) => item.start > tapePosition)?.start ?? 0
    : (tapePosition + 1) % length;
  drawTape();
}

// A high alert must not wait until the tape comes round to it. It counts as new when it is seen
// for the first time or after a quiet time. During a flood the tape then still reaches the others.
const QUIET_SECONDS = 600;
let lastHigh = null; // Alert id -> time of its last alert, or null before the first load.

function showNewHigh(rules) {
  const high = rules.filter((rule) => tickerSeverity(rule) === "high");
  const isNew = (rule) => rule.last - (lastHigh.get(`${rule.gid}:${rule.sid}`) ?? 0) > QUIET_SECONDS;
  // The first load starts with the high alerts anyway.
  const fresh = lastHigh && high.find(isNew);
  lastHigh = new Map(high.map((rule) => [`${rule.gid}:${rule.sid}`, rule.last]));
  // A tape that fits on the board shows everything already.
  if (!fresh || tape.length <= tickerLink.clientWidth / LED_SIZE) return;
  tapePosition = tapeItems.find((item) => item.id === `${fresh.gid}:${fresh.sid}`).start;
  drawTape();
}

async function loadTicker() {
  try {
    const response = await apiFetch("/api/history/summary");
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    const rules = pickTickerRules(data.rules);
    ticker.classList.remove("offline");
    if (!rules.length) {
      lastHigh = new Map();
      showTickerMessage("Nothing important to check in the last 24 hours.");
      return;
    }
    setTape(rules.map((rule) => ({ id: `${rule.gid}:${rule.sid}`, columns: ledAlert(rule) })));
    showNewHigh(rules);
    hasAlerts = true;
    // A screen reader cannot read the drawing.
    tickerLink.setAttribute("aria-label", `Important alerts in the last 24 hours: ${
      rules.map((rule) => `${tickerSeverity(rule)}, ${tickerName(rule)}, ${rule.count}`).join("; ")}. Open the Alerts page.`);
  } catch (error) {
    // Keep the last alerts on screen, but say that they are old.
    ticker.classList.add("offline");
    if (!hasAlerts) showTickerMessage("Unable to load alerts.");
  }
}

showTickerMessage("Loading alerts...");
new ResizeObserver(drawTape).observe(tickerLink);
requestAnimationFrame(moveTape);
startPolling(loadTicker, 10_000);
