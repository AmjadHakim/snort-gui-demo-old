const links = [...document.querySelectorAll("nav a[data-version]")];

function select(link) {
  links.forEach((other) => other.removeAttribute("aria-current"));
  link.setAttribute("aria-current", "true");
  document.getElementById("note").textContent = link.dataset.note;
  document.getElementById("full").href = link.href;
  // Keeps the version in the address, so a reload or a shared link opens the same one.
  history.replaceState(null, "", `#${link.dataset.version}`);
}

links.forEach((link) => link.addEventListener("click", () => select(link)));

// click() also loads the demo into the frame, because the links target it.
const wanted = location.hash.slice(1);
(links.find((link) => link.dataset.version === wanted) || links[0]).click();
