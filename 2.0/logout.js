const logoutButton = document.createElement("button");
logoutButton.className = "logout-button";
logoutButton.type = "button";
logoutButton.textContent = "Log out";
logoutButton.setAttribute("aria-label", "Log out of Snort GUI");
document.body.append(logoutButton);
document.body.classList.add("has-logout");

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
