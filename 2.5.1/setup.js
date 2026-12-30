const form = document.querySelector("#setup-form");
const error = document.querySelector("#setup-error");
const submit = form.querySelector("button[type='submit']");
const backButton = document.querySelector("#back-button");
const title = document.querySelector("#setup-title");
const steps = [
  {
    id: "account-step",
    title: "Create admin account",
    description: "Choose the username and password you will use to open the Snort GUI.",
    submit: "Continue",
    fields: ["username", "password", "confirmation"],
  },
  {
    id: "words-step",
    title: "Write down 12 words",
    description: "Copy these recovery words onto paper, in this order.",
    submit: "Continue",
    fields: ["recovery-confirmation", "recovery-saved"],
  },
  {
    id: "app-step",
    title: "Connect your phone",
    description: "An authenticator app gives you a short code, so a stolen password is not enough to get in.",
    submit: "Finish setup",
    fields: ["code"],
  },
];
let current = 0;
let recoveryPhrase = "";

function showError(message) {
  error.textContent = message;
  error.hidden = false;
}

function showStep(index) {
  current = index;
  steps.forEach((step, position) => {
    const active = position === index;
    document.querySelector(`#${step.id}`).hidden = !active;
    // A required field in a hidden step would block the form without a message.
    step.fields.forEach((id) => {
      const field = document.querySelector(`#${id}`);
      field.required = active;
      field.disabled = !active;
    });
  });
  document.querySelector("#setup-progress").textContent = `Step ${index + 1} of ${steps.length}`;
  title.textContent = steps[index].title;
  document.querySelector("#setup-description").textContent = steps[index].description;
  submit.textContent = steps[index].submit;
  backButton.hidden = index === 0;
  error.hidden = true;
  // Start at the top of the new step, also for screen readers.
  title.focus();
  window.scrollTo(0, 0);
}

async function post(endpoint, payload) {
  const response = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "Setup could not be completed.");
  return result;
}

async function loadQrCode() {
  let loaded = false;
  try {
    const response = await fetch("/auth/setup/qr.svg", { method: "POST" });
    const svg = response.ok ? await response.text() : "";
    if (svg.includes("<svg")) {
      document.querySelector("#qr-image").src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
      loaded = true;
    }
  } catch {
    // The setup key below works without the picture.
  }
  document.querySelector("#setup-qr").hidden = !loaded;
  document.querySelector("#qr-fallback").hidden = loaded;
  document.querySelector("#setup-key").open = !loaded;
}

async function createAccount() {
  const result = await post("/auth/setup/start", {
    username: document.querySelector("#username").value,
    password: document.querySelector("#password").value,
    confirmation: document.querySelector("#confirmation").value,
  });
  recoveryPhrase = result.recoveryPhrase;
  document.querySelector("#recovery-words").replaceChildren(...recoveryPhrase.split(" ").map((word) => {
    const item = document.createElement("li");
    item.textContent = word;
    return item;
  }));
  document.querySelector("#totp-secret").textContent = result.totpSecret;
  // These belong to an earlier phrase if the user went back to step 1.
  document.querySelector("#recovery-confirmation").value = "";
  document.querySelector("#recovery-saved").checked = false;
  document.querySelector("#code").value = "";
  await loadQrCode();
  showStep(1);
}

function checkWords() {
  const typed = document.querySelector("#recovery-confirmation").value.trim().toLowerCase().split(/\s+/);
  const expected = recoveryPhrase.split(" ");
  const wrong = expected.findIndex((word, index) => word !== typed[index]);
  if (wrong !== -1) throw new Error(`Word ${wrong + 1} does not match the list. Check it and try again.`);
  if (typed.length > expected.length) throw new Error("There are more than 12 words. Remove the extra ones.");
  showStep(2);
}

async function finishSetup() {
  try {
    // The server checks the words again.
    await post("/auth/setup/complete", {
      code: document.querySelector("#code").value,
      recoveryConfirmation: document.querySelector("#recovery-confirmation").value,
    });
  } catch (err) {
    document.querySelector("#code").value = "";
    document.querySelector("#code").focus();
    throw err;
  }
  window.location.replace("index.html");
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  error.hidden = true;
  submit.disabled = true;
  submit.textContent = "Please wait…";
  try {
    await [createAccount, checkWords, finishSetup][current]();
  } catch (err) {
    showError(err.message);
  } finally {
    submit.disabled = false;
    submit.textContent = steps[current].submit;
  }
});

backButton.addEventListener("click", () => showStep(current - 1));

document.querySelector("#generate-starter").addEventListener("click", () => {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%";
  const random = new Uint32Array(24);
  crypto.getRandomValues(random);
  const password = Array.from(random, (value) => alphabet[value % alphabet.length]).join("") + "aA1!";
  const username = `admin${100000 + (random[0] % 900000)}`;
  document.querySelector("#username").value = username;
  document.querySelector("#password").value = password;
  document.querySelector("#confirmation").value = password;
  const notice = document.querySelector("#starter-credentials");
  notice.textContent = `Username: ${username} · Password: ${password} · Save both in a safe place before you continue.`;
  notice.hidden = false;
});

function copyOnClick(selector, text) {
  const button = document.querySelector(selector);
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text());
      button.textContent = "Copied";
    } catch {
      showError("The browser blocked copying. Select the text and copy it yourself.");
    }
  });
}

copyOnClick("#copy-secret", () => document.querySelector("#totp-secret").textContent);
copyOnClick("#copy-recovery-phrase", () => recoveryPhrase);
