# 1. AI proposes, code decides

**Problem.** The AI must read attacker-controlled text. Prompt injection cannot be filtered reliably.

**Decision.** Treat the model as already compromised. It may only return a typed proposal. A deterministic gateway decides, using the action catalog, registered targets, policy and a task scope computed from evidence *before* the model runs.

**Rejected.** Relying on a classifier (false alarms and evasion). Asking a second model to review the first (it reads the same hostile text). Giving the model tools directly.

**Cost.** Every new action needs a scope rule, so the system is less flexible than a general agent.
