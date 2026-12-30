const refreshButton = document.querySelector("#refresh-local");
const configStatus = document.querySelector("#config-status");
const configPath = document.querySelector("#config-path");
const iface = document.querySelector("#interface-name");
const logPath = document.querySelector("#log-path");
const rulesDir = document.querySelector("#rules-dir");

function showFileChecks(files) {
  const names = ["config", "log", "rules", "helper"];
  names.forEach((name) => {
    const result = files[name];
    const target = document.querySelector(`#check-${name}`);
    target.textContent = result ? `${result.ok ? "✓" : "✗"} ${result.message}` : "";
    target.classList.toggle("file-check-problem", Boolean(result) && !result.ok);
  });
  const problems = names.filter((name) => files[name] && !files[name].ok).length;
  if (!problems) return "All files were found.";
  return problems === 1 ? "1 item below needs attention." : `${problems} items below need attention.`;
}

async function loadConfig() {
  configStatus.textContent = "Loading config...";
  try {
    const response = await apiFetch("/api/config");
    if (!response.ok) {
      throw new Error(`Server error (${response.status})`);
    }
    const data = await response.json();
    configPath.textContent = data.configPath || "-";
    const type = data.interfaceType ? ` (${data.interfaceType})` : "";
    iface.textContent = data.interface ? `${data.interface}${type}` : "Not detected";
    logPath.textContent = data.logPath || "-";
    rulesDir.textContent = data.rulesDir || "-";
    const files = data.files ? showFileChecks(data.files) : "";
    configStatus.textContent = `${data.interfaceMessage || "Interface information loaded."} ${files}`.trim();
  } catch (error) {
    configStatus.textContent = `Config error: ${error.message}`;
  }
}

refreshButton.addEventListener("click", loadConfig);
loadConfig();
