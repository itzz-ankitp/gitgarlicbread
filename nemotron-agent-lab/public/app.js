const thread = document.querySelector("#thread");
const welcome = document.querySelector("#welcome");
const composer = document.querySelector("#composer");
const input = document.querySelector("#message-input");
const sendButton = document.querySelector("#send-button");
const connection = document.querySelector("#connection");
const connectionLabel = document.querySelector("#connection-label");
const modelName = document.querySelector("#model-name");
const history = [];
let busy = false;

function setAgentState(state) {
  document.querySelectorAll(".agent-row").forEach((row) => {
    row.classList.toggle("running", state === "running");
    row.classList.toggle("complete", state === "complete");
    row.querySelector(".agent-state").setAttribute("aria-label", state === "complete" ? "Complete" : state === "running" ? "In progress" : "Waiting");
  });
}

function addMessage(role, content) {
  const article = document.createElement("article");
  article.className = `message ${role}`;
  const bubble = document.createElement("div");
  bubble.className = "message-bubble";
  if (role === "assistant") {
    const label = document.createElement("span");
    label.className = "message-label";
    label.textContent = "Reviewed response";
    bubble.append(label);
  }
  const text = document.createElement("div");
  text.textContent = content;
  bubble.append(text);
  article.append(bubble);
  thread.append(article);
  article.scrollIntoView({ behavior: "smooth", block: "nearest" });
  return article;
}

function addTrace(article, stages) {
  const details = document.createElement("details");
  details.className = "trace";
  const summary = document.createElement("summary");
  summary.textContent = `Agent trace · ${stages.length} stages`;
  details.append(summary);
  for (const stage of stages) {
    const section = document.createElement("section");
    section.className = "trace-stage";
    const heading = document.createElement("strong");
    heading.textContent = stage.agent;
    const content = document.createElement("p");
    content.textContent = stage.content;
    section.append(heading, content);
    details.append(section);
  }
  article.querySelector(".message-bubble").append(details);
}

function addError(message) {
  const note = document.createElement("div");
  note.className = "error-note";
  note.textContent = message;
  thread.append(note);
  note.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function setBusy(value) {
  busy = value;
  sendButton.disabled = value;
  input.disabled = value;
  sendButton.setAttribute("aria-label", value ? "Working" : "Send message");
  document.querySelector("#composer-hint").textContent = value ? "Planner · Worker · Reviewer are working" : "Enter to send · Shift + Enter for a new line";
  setAgentState(value ? "running" : "waiting");
}

async function loadConfig() {
  try {
    const response = await fetch("/api/config");
    const config = await response.json();
    modelName.textContent = config.model;
    connectionLabel.textContent = config.ready ? "Model connected" : "Configuration needed";
    connection.classList.toggle("ready", config.ready);
    connection.classList.toggle("offline", !config.ready);
  } catch {
    modelName.textContent = "Server unavailable";
    connectionLabel.textContent = "Server unavailable";
    connection.classList.add("offline");
  }
}

composer.addEventListener("submit", async (event) => {
  event.preventDefault();
  const message = input.value.trim();
  if (!message || busy) return;

  welcome.hidden = true;
  addMessage("user", message);
  input.value = "";
  input.style.height = "auto";
  const loading = document.createElement("div");
  loading.className = "loading-note";
  loading.innerHTML = '<span class="loading-mark" aria-hidden="true"></span><span>Running the agent workflow</span>';
  thread.append(loading);
  setBusy(true);

  try {
    const response = await fetch("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message, history })
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "The request could not be completed.");

    const article = addMessage("assistant", result.answer);
    addTrace(article, result.stages);
    history.push({ role: "user", content: message }, { role: "assistant", content: result.answer });
    setAgentState("complete");
  } catch (error) {
    addError(error.message || "The request could not be completed.");
  } finally {
    loading.remove();
    setBusy(false);
    input.disabled = false;
    input.focus();
  }
});

input.addEventListener("input", () => {
  input.style.height = "auto";
  input.style.height = `${Math.min(input.scrollHeight, 170)}px`;
});

input.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.shiftKey) {
    event.preventDefault();
    composer.requestSubmit();
  }
});

document.querySelectorAll(".suggestion").forEach((button) => {
  button.addEventListener("click", () => {
    input.value = button.dataset.prompt;
    input.focus();
    input.setSelectionRange(input.value.length, input.value.length);
    input.dispatchEvent(new Event("input"));
  });
});

document.querySelector("#clear-button").addEventListener("click", () => {
  if (busy) return;
  history.length = 0;
  thread.replaceChildren(welcome);
  welcome.hidden = false;
  setAgentState("waiting");
  input.focus();
});

loadConfig();
