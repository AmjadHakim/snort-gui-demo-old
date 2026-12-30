// This page also works when it is opened as a file, before the GUI is running.
if (window.location.protocol === "file:") {
  document.querySelectorAll('a[href="index.html"]').forEach((link) => { link.href = "http://localhost:8000/"; });
}

document.querySelectorAll(".guide pre").forEach((block) => {
  const command = block.querySelector("code");
  const button = document.createElement("button");
  button.type = "button";
  button.className = "ghost small";
  button.textContent = "Copy";
  button.setAttribute("aria-label", `Copy the command ${command.textContent}`);
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(command.textContent);
      button.textContent = "Copied";
    } catch {
      window.getSelection().selectAllChildren(command);
      button.textContent = "Selected, now copy it";
    }
    setTimeout(() => { button.textContent = "Copy"; }, 2000);
  });
  block.append(button);
});
