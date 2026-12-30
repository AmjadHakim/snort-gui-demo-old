const logoutButton = document.createElement("button");
logoutButton.className = "logout-button";
logoutButton.type = "button";
logoutButton.textContent = "Log out";
logoutButton.setAttribute("aria-label", "Log out of Snort GUI");
document.body.append(logoutButton);
document.body.classList.add("has-logout");

if (!/\/(index\.html)?$/.test(window.location.pathname)) {
  const back = document.createElement("a");
  back.className = "top-back";
  back.href = "index.html";
  // Small phones show only the first word.
  const rest = document.createElement("span");
  rest.textContent = " to control panel";
  back.append("Back", rest);
  document.body.prepend(back);
}

// The server refuses these accounts every change. This only hides what they cannot use.
fetch("/auth/status").then((response) => response.json()).then((status) => {
  if (!status.viewOnly) return;
  document.body.classList.add("view-only");
  document.querySelector(".hero .eyebrow")?.append(" · Auditor (view-only)");
  // Close the gaps that the hidden links leave in the numbering.
  [...document.querySelectorAll(".quick-actions a")]
    .filter((link) => getComputedStyle(link).display !== "none")
    .forEach((link, index) => { link.textContent = link.textContent.replace(/^\s*\d+\)/, `${index + 1})`); });
}).catch(() => {});

logoutButton.addEventListener("click", async () => {
  logoutButton.disabled = true;
  logoutButton.textContent = "Logging out…";
  try {
    await fetch("/auth/logout", { method: "POST" });
  } catch {
    // Redirect even when the request fails; the server session will expire.
  } finally {
    window.location.replace("login.html");
  }
});
