// The demos are on the same address as this page, so it can read which page is open in the frame.
const VERSIONS = [
  { name: "1.0", folder: "../snort-gui-demo/", note: "The first version, without sign-in." },
  {
    name: "2.0", folder: "../snort-gui-2.0-demo/", note: "Added sign-in, website lookups and rule editing.",
    store: "snort-demo-2.0", signedIn: { setupDone: true, signedIn: true },
  },
  {
    name: "2.5.1", folder: "../snort-gui-2.5-demo/", note: "Added alert history, watched PCs, auditors and an activity log.",
    store: "snort-demo-2.5.1", signedIn: { setupDone: true, user: "demo" },
  },
  {
    name: "2.6.3", folder: "2.6.3/", note: "Moved to Snort 3. Added phone notifications and website blocking.",
    store: "snort-demo-2.6.3", signedIn: { setupDone: true, user: "demo" },
  },
];
// [file, label, first version that has it]
const PAGES = [
  ["index.html", "Home", "1.0"],
  ["network.html", "Alerts", "1.0"],
  ["ids.html", "Live IDS", "1.0"],
  ["dns.html", "Website lookups", "2.0"],
  ["watched.html", "Watched PCs", "2.5.1"],
  ["local-rules.html", "Rules", "2.0"],
  ["service.html", "Service", "1.0"],
  ["local.html", "Local Setup", "1.0"],
  ["snort-conf.html", "Snort config", "2.5.1"],
  ["notifications.html", "Phone notifications", "2.6.3"],
  ["admins.html", "Accounts", "2.0"],
  ["activity.html", "Activity log", "2.5.1"],
  ["guide.html", "Getting started", "2.5.1"],
];

const frame = document.querySelector("#demo");
const versionMenu = document.querySelector("#versions");
const pageMenu = document.querySelector("#pages");
const fullLink = document.querySelector("#full");
const order = (name) => VERSIONS.findIndex((version) => version.name === name);
const pagesOf = (version) => PAGES.filter(([, , since]) => order(since) <= order(version.name));

// Sign in with the demo account, so nobody has to go through setup first.
// A demo that was already used keeps its state, also after "Start again" or "Log out".
VERSIONS.forEach(({ store, signedIn }) => {
  try {
    if (store && !sessionStorage.getItem(store)) sessionStorage.setItem(store, JSON.stringify(signedIn));
  } catch {
    // Without storage, the demos skip setup by themselves.
  }
});

function menuLink(label, href, current) {
  const link = document.createElement("a");
  link.textContent = label;
  link.href = href;
  link.target = "demo";
  if (current) link.setAttribute("aria-current", "true");
  return link;
}

function show(version, page) {
  const pages = pagesOf(version);
  document.querySelector("#note").textContent = version.note;
  versionMenu.replaceChildren(...VERSIONS.map((other) => {
    // Stay on the same page in another version, to make comparing easy.
    const same = pagesOf(other).some(([file]) => file === page) ? page : "index.html";
    return menuLink(other.name, other.folder + same, other === version);
  }));
  pageMenu.replaceChildren(...pages.map(([file, label]) => menuLink(label, version.folder + file, file === page)));
  const current = pageMenu.querySelector("[aria-current]");
  // Scrolls only the menu. scrollIntoView could also move the page.
  if (current) pageMenu.scrollLeft = current.offsetLeft - (pageMenu.clientWidth - current.offsetWidth) / 2;
  fullLink.href = version.folder + page;
  // Keeps the place in the address, so a reload or a shared link opens the same page.
  history.replaceState(null, "", `#${version.name}/${page}`);
}

// Runs for the menus, for links inside the demo and for the Back button.
frame.addEventListener("load", () => {
  const { href, pathname } = frame.contentWindow.location;
  const version = VERSIONS.find(({ folder }) => href.startsWith(new URL(folder, window.location.href).href));
  if (!version) return;
  const focused = document.activeElement?.closest("nav")?.id;
  show(version, pathname.split("/").pop() || "index.html");
  // The menu was drawn again, so give the focus back to people who use the keyboard.
  if (focused) document.querySelector(`#${focused} [aria-current]`)?.focus();
});

const [name, page] = window.location.hash.slice(1).split("/");
const start = VERSIONS.find((version) => version.name === name) || VERSIONS.at(-1);
const startPage = pagesOf(start).some(([file]) => file === page) ? page : "index.html";
show(start, startPage);
// replace() keeps the empty frame out of the history, so Back leaves this page at once.
frame.contentWindow.location.replace(new URL(start.folder + startPage, window.location.href));
