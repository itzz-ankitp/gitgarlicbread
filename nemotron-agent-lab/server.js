import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runAgentWorkflow } from "./src/agent-orchestrator.js";

const app = express();
const currentDirectory = path.dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.PORT || 3000);
const baseUrl = (process.env.NVIDIA_BASE_URL || "https://integrate.api.nvidia.com/v1").replace(/\/$/, "");
const model = process.env.NVIDIA_MODEL_ID || "";
const apiKey = process.env.NVIDIA_API_KEY || "";

app.use(express.json({ limit: "32kb" }));
app.use(express.static(path.join(currentDirectory, "public")));

app.get("/api/config", (_request, response) => {
  response.json({ ready: Boolean(apiKey && model), model: model || "Model not configured" });
});

app.post("/api/chat", async (request, response) => {
  const userMessage = typeof request.body?.message === "string" ? request.body.message.trim() : "";
  const rawHistory = Array.isArray(request.body?.history) ? request.body.history : [];
  const history = rawHistory
    .filter((entry) => ["user", "assistant"].includes(entry?.role) && typeof entry.content === "string")
    .slice(-12)
    .map(({ role, content }) => ({ role, content: content.slice(0, 6000) }));

  if (!userMessage || userMessage.length > 6000) {
    return response.status(400).json({ error: "Enter a message between 1 and 6000 characters." });
  }
  if (!apiKey || !model) {
    return response.status(503).json({ error: "Set NVIDIA_API_KEY and NVIDIA_MODEL_ID in the server environment." });
  }

  const complete = async (messages) => {
    const result = await fetch(`${baseUrl}/chat/completions`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ model, messages, temperature: 0.2, max_tokens: 1200 }),
      signal: AbortSignal.timeout(120000)
    });
    const payload = await result.json().catch(() => ({}));
    if (!result.ok) {
      throw new Error(payload?.error?.message || `Provider returned HTTP ${result.status}`);
    }
    const content = payload?.choices?.[0]?.message?.content;
    if (typeof content !== "string" || !content.trim()) {
      throw new Error("Provider returned an empty response.");
    }
    return content.trim();
  };

  try {
    const workflow = await runAgentWorkflow({ history, userMessage, complete });
    return response.json(workflow);
  } catch (error) {
    console.error("Model request failed:", error.message);
    return response.status(502).json({ error: "The model request failed. Check the server logs and provider configuration." });
  }
});

app.listen(port, "127.0.0.1", () => {
  console.log(`Nemotron Agent Lab listening at http://127.0.0.1:${port}`);
});
