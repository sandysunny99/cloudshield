# Self-hosted Ollama for the agent planner

The investigation supervisor can ask a model which piece of missing evidence to gather next (see
`vulnpipe/graph.py`). Besides OpenAI and NVIDIA, it can use an Ollama server you run yourself, for example on an
InstaBox VM. The model only picks among the steps the rules already allow; a choice outside that list is refused.

## Settings (Render environment)

| Variable | Value |
|---|---|
| `CLOUDSHIELD_LLM_PROVIDER` | `ollama` (needed when `NVIDIA_API_KEY` or `OPENAI_API_KEY` is also set; otherwise those win) |
| `OLLAMA_BASE_URL` | The server's base URL, no path, e.g. the InstaBox port URL for 11434 |
| `OLLAMA_MODEL` | Default `qwen2.5:3b` |
| `OLLAMA_API_KEY` | Optional. Sent as `Authorization: Bearer`. Use it when a proxy in front of Ollama checks a token |
| `OLLAMA_TIMEOUT` | Seconds per reply, default 45, at most 110 (Render's request timeout is 120) |
| `CLOUDSHIELD_LLM_MAX_CALLS` | Model calls per case, default 8 for Ollama and 40 for hosted providers |

After the first failed call (timeout, HTTP error, bad reply) the rest of that case uses the rules. The case records
`llm_calls`, `llm_error` and, per decision, which planner chose.

## InstaBox notes (checked 2026-12-19)

* Installed with the official script (it needed `zstd` first) as a systemd service; `qwen2.5:3b` (1.9 GB, Q4_K_M)
  answers on the 4 vCPU / 8 GiB free box.
* Ollama refuses requests whose Host header is not localhost while it listens on 127.0.0.1. To reach it through an
  InstaBox port URL it has to listen on `0.0.0.0:11434` (systemd override with `OLLAMA_HOST`).
* On the free plan the dashboard offered no private-port option, and the port URL answered without any token.
  **Anyone who has that URL can use the model and can pull or delete models** (Ollama has no authentication).
  The owner chose to keep it public for now. A token-checking reverse proxy in front of Ollama, or a private port
  on a paid plan, would close that.
* A paused box wakes on the first request to its port URL. The request waits for the resume or gets
  `503` with `Retry-After`; the planner then falls back to the rules for that case.
* Free-plan runs are capped (120 minutes, growing to 480), followed by a cooldown, so the box is not an always-on
  server. A keep-alive loop does not avoid the cap.
