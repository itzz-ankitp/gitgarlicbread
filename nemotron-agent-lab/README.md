# Nemotron Agent Lab

A small, runnable agent harness for a Nemotron model served behind an OpenAI-compatible chat-completions endpoint. The app separates a request into Planner, Worker, and Reviewer calls, then returns the reviewed answer and each stage trace.

This project does **not** reproduce or train NVIDIA Nemotron model weights, internal model layers, or proprietary post-training. It calls a deployed pretrained model. The agent roles here are an independent orchestration pattern, not a claim to duplicate NVIDIA's internal agent system.

## Run

Requirements: Node.js 20.6 or newer.

1. Run `npm install` in this directory.
2. Copy `.env.example` to `.env`.
3. Set `NVIDIA_API_KEY` and `NVIDIA_MODEL_ID` for your NVIDIA API or compatible deployment. Keep the key server-side.
4. Run `npm start` and open `http://127.0.0.1:3000`.

`NVIDIA_BASE_URL` defaults to NVIDIA's hosted API base. For a self-hosted OpenAI-compatible server, replace it with that server's `/v1` base URL. The exact model ID depends on the selected deployment.

## Agent flow

1. **Planner** creates a compact plan from recent conversation history and the current request.
2. **Worker** drafts a direct answer using the request and plan.
3. **Reviewer** checks and synthesizes the draft into the final answer.

The API response includes all three outputs so the UI can display the trace. The browser never receives the API key. Conversation history is held in browser memory and sent to the local server with each request.

## API

- `GET /api/config` returns whether the server is configured and the selected model ID.
- `POST /api/chat` accepts `{ "message": "...", "history": [{ "role": "user|assistant", "content": "..." }] }` and returns `{ "answer": "...", "stages": [...] }`.

## Tests

Run `npm test` for the orchestration unit tests. Tests use a stub model completion function and do not require credentials or network access.
