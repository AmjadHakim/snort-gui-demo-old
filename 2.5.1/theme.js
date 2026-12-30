const savedTheme = localStorage.getItem("snort-theme");
if (savedTheme === "dark") document.body.classList.add("dark-theme");

const themeToggle = document.createElement("button");
themeToggle.className = "theme-toggle";
themeToggle.type = "button";
themeToggle.setAttribute("aria-pressed", String(document.body.classList.contains("dark-theme")));
const updateThemeToggle = () => {
  const dark = document.body.classList.contains("dark-theme");
  themeToggle.textContent = dark ? "Light mode" : "Dark mode";
  themeToggle.setAttribute("aria-label", dark ? "Switch to light mode" : "Switch to dark mode");
  themeToggle.setAttribute("aria-pressed", String(dark));
};
updateThemeToggle();
document.body.appendChild(themeToggle);
themeToggle.addEventListener("click", () => {
  const dark = document.body.classList.toggle("dark-theme");
  localStorage.setItem("snort-theme", dark ? "dark" : "light");
  updateThemeToggle();
});
