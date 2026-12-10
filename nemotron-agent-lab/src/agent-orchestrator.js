const AGENT_PROMPTS = {
  planner: "You are the planning agent. Break the user's request into a concise, practical plan. Identify ambiguity and constraints. Do not answer the user yet.",
  worker: "You are the execution agent. Produce the strongest direct answer to the user's request, following the plan. Be accurate, state uncertainty, and do not invent facts.",
  reviewer: "You are the review and synthesis agent. Check the draft against the request, correct errors or omissions, and return only the polished final answer. Do not mention internal agent steps."
};

function formatHistory(history) {
  return history
    .map(({ role, content }) => `${role === "assistant" ? "Assistant" : "User"}: ${content}`)
    .join("\n\n");
}

export async function runAgentWorkflow({ history, userMessage, complete }) {
  const context = formatHistory([...history, { role: "user", content: userMessage }]);
  const planner = await complete([
    { role: "system", content: AGENT_PROMPTS.planner },
    { role: "user", content: context }
  ]);
  const worker = await complete([
    { role: "system", content: AGENT_PROMPTS.worker },
    { role: "user", content: `Conversation:\n${context}\n\nPlan:\n${planner}` }
  ]);
  const final = await complete([
    { role: "system", content: AGENT_PROMPTS.reviewer },
    { role: "user", content: `Conversation:\n${context}\n\nPlan:\n${planner}\n\nDraft answer:\n${worker}` }
  ]);

  return {
    answer: final,
    stages: [
      { agent: "Planner", content: planner },
      { agent: "Worker", content: worker },
      { agent: "Reviewer", content: final }
    ]
  };
}
