const statusText = document.querySelector("#telegram-status");
const errorText = document.querySelector("#telegram-error");
const connectedPart = document.querySelector("#telegram-connected");
const setupPart = document.querySelector("#telegram-setup");
const pendingPart = document.querySelector("#telegram-pending");
const switchButton = document.querySelector("#telegram-switch");
const tokenInput = document.querySelector("#telegram-token");
const link = document.querySelector("#telegram-link");
const inviteButton = document.querySelector("#telegram-invite");
const pendingTitle = document.querySelector("#telegram-pending-title");
const backButton = document.querySelector("#telegram-back");
const accountList = document.querySelector("#telegram-accounts");
let turnedOn = false;

function showError(message) {
  errorText.textContent = message;
  errorText.hidden = !message;
}

function describe(data) {
  if (!data.connected) {
    return data.link ? `Almost done. The bot is @${data.pendingBot}.` : "Not connected yet. It takes two steps.";
  }
  const sent = data.lastSent ? ` Last alert message: ${new Date(data.lastSent * 1000).toLocaleString()}.` : "";
  return `Connected through @${data.bot}. Notifications are ${data.on ? "on" : "off"}.${sent}`;
}

function showAccounts(accounts) {
  accountList.replaceChildren(...accounts.map((account) => {
    const item = document.createElement("li");
    const name = document.createElement("strong");
    name.textContent = account.name;
    const label = document.createElement("label");
    const medium = document.createElement("input");
    medium.type = "checkbox";
    medium.checked = account.medium;
    medium.setAttribute("aria-label", `Also send medium alerts to ${account.name}`);
    medium.addEventListener("change", async () => {
      if (!await change("choose", { chat: account.chat, medium: medium.checked })) medium.checked = !medium.checked;
    });
    label.append(medium, " Also medium alerts");
    item.append(name, label);
    // The last account goes with Disconnect, which also deletes the token.
    if (accounts.length > 1) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "ghost small";
      button.textContent = "Remove";
      button.setAttribute("aria-label", `Remove ${account.name}`);
      button.addEventListener("click", () => {
        if (window.confirm(`Stop sending messages to ${account.name}?`)) change("forget", { chat: account.chat });
      });
      item.append(button);
    }
    if (account.problem) {
      const problem = document.createElement("p");
      problem.className = "login-error";
      problem.textContent = `The last message could not be sent. ${account.problem}`;
      item.append(problem);
    }
    return item;
  }));
}

function show(data) {
  turnedOn = data.on;
  statusText.textContent = describe(data);
  connectedPart.hidden = !data.connected;
  setupPart.hidden = data.connected || Boolean(data.link);
  pendingPart.hidden = !data.link;
  showAccounts(data.accounts);
  inviteButton.hidden = Boolean(data.link) || data.accounts.length >= data.maxAccounts;
  pendingTitle.textContent = data.connected ? "Add another account" : "Step 2: Press Start in your bot";
  backButton.textContent = data.connected ? "Cancel" : "Use another token";
  switchButton.textContent = data.on ? "Turn off" : "Turn on";
  showError(data.problem || (data.commandProblem && `The bot cannot answer questions now. ${data.commandProblem}`));
  if (!pendingPart.hidden && link.href !== data.link) {
    link.href = data.link;
    link.textContent = `@${data.pendingBot}`;
    document.querySelector("#telegram-picture").style.display = "";
    // The address stays the same for a new code, so the time keeps an old code from being shown.
    document.querySelector("#telegram-qr").src = "no-code-in-the-demo.svg";
  }
}

// Without a picture, the link above it still works.
document.querySelector("#telegram-qr").addEventListener("error", () => {
  document.querySelector("#telegram-picture").style.display = "none";
});

async function change(action, payload = {}) {
  showError("");
  // Looked up each time, because the list of accounts changes.
  const buttons = document.querySelectorAll(".telegram-panel button, .telegram-accounts input");
  buttons.forEach((button) => { button.disabled = true; });
  try {
    const response = await apiFetch(`/api/telegram/${action}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
    show(data);
    return true;
  } catch (error) {
    showError(error.message);
    return false;
  } finally {
    buttons.forEach((button) => { button.disabled = false; });
  }
}

document.querySelector("#telegram-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (await change("connect", { token: tokenInput.value })) tokenInput.value = "";
});

document.querySelector("#telegram-finish").addEventListener("click", () => change("finish"));
inviteButton.addEventListener("click", () => change("invite"));
backButton.addEventListener("click", () => change("cancel"));
switchButton.addEventListener("click", () => change("switch", { on: !turnedOn }));

document.querySelector("#telegram-test").addEventListener("click", async () => {
  if (await change("test")) statusText.textContent = "The test message was sent to every account.";
});

document.querySelector("#telegram-remove").addEventListener("click", () => {
  if (window.confirm("Disconnect Telegram for all accounts? The token is deleted from this computer. To delete the bot too, send /deletebot to @BotFather.")) {
    change("remove");
  }
});

apiFetch("/api/telegram").then(async (response) => {
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);
  show(data);
}).catch((error) => {
  statusText.textContent = "";
  showError(error.message);
});
