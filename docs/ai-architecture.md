# AI architecture checkpoint

The existing analyst retrieves curated links by finding category. The optional local Ollama transport streams structured chunks and never has tool access. The rule-based fallback remains visible and persisted with its source label. The backend accepts a finding and an intent rather than free-form shell commands or target selection. Offline artifact intake stores normalized evidence only.

A full model registry, hybrid retrieval, model resource profiling and independent grounding evaluation remain pending. Add them incrementally using pinned local models and embeddings, versioned source metadata, independently judged retrieval queries and adversarial prompt fixtures. Record supplied evidence IDs and uncertainty separately from provider prose.

## Structured guided review

The guided endpoint starts from a saved finding and one of six review roles. Deterministic checklists and reference links come from the application and curated corpus. When an installed model is explicitly selected, the server sends approved steps, a fixed role identifier and an allowlisted category. The response may order the three steps and cannot add free-form advice, report new findings, verify evidence or execute actions. Strict schema, permutation checks, time and response-size limits reject invalid output. An absent or invalid provider yields labeled rule-based guidance.

This interface follows the local [Ollama structured-output contract](https://docs.ollama.com/capabilities/structured-outputs) and keeps evidence and tool execution outside the model boundary. See the [OWASP prompt-injection guidance](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html).
