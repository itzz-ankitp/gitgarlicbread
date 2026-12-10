import test from "node:test";
import assert from "node:assert/strict";
import { runAgentWorkflow } from "../src/agent-orchestrator.js";

test("runs planner, worker, and reviewer in order with shared context", async () => {
  const calls = [];
  const responses = ["Plan", "Draft", "Final"];
  const result = await runAgentWorkflow({
    history: [{ role: "user", content: "Earlier question" }, { role: "assistant", content: "Earlier answer" }],
    userMessage: "Current question",
    complete: async (messages) => {
      calls.push(messages);
      return responses[calls.length - 1];
    }
  });

  assert.equal(calls.length, 3);
  assert.match(calls[0][1].content, /Current question/);
  assert.match(calls[1][1].content, /Plan/);
  assert.match(calls[2][1].content, /Draft answer:\nDraft/);
  assert.equal(result.answer, "Final");
  assert.deepEqual(result.stages.map(({ agent }) => agent), ["Planner", "Worker", "Reviewer"]);
});
