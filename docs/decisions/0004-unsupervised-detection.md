# 4. Unsupervised detection by default

**Problem.** Supervised models score far higher here (F1 0.96 against 0.70).

**Decision.** Ship the Isolation Forest with rules, because a small company has no labeled attacks. Keep the supervised models in the benchmark so the cost is visible.

**Cost.** More false alarms. Revisit when enough labeled feedback exists.
