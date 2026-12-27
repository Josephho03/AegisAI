"""Print the detection comparison without a database: cd backend && uv run python ../ml/evaluate.py"""

import _path  # noqa: F401
from app.evaluation.detection import run

result = run()
print(f"{'Method':<26}{'Precision':>10}{'Recall':>9}{'F1':>8}{'PR-AUC':>9}{'FPR':>8}")
for m in result["methods"].values():
    auc = "-" if m["pr_auc"] is None else f"{m['pr_auc']:.3f}"
    print(f"{m['label']:<26}{m['precision']:>10.3f}{m['recall']:>9.3f}{m['f1']:>8.3f}{auc:>9}{m['fpr']:>8.3f}")
print(result["limitations"])
