"""Write the synthetic feature windows to CSV, with the split each one belongs to.

cd backend && uv run python ../ml/generate_dataset.py ../ml/artifacts/windows.csv
"""

import csv
import sys

import _path  # noqa: F401
from app.detection.anomaly import CONFIG, split
from app.detection.dataset import generate
from app.detection.features import FEATURES

target = sys.argv[1] if len(sys.argv) > 1 else str(_path.ROOT / "ml" / "artifacts" / "windows.csv")
parts = split(generate(CONFIG["seed"], CONFIG["days"]), CONFIG)
with open(target, "w", newline="") as handle:
    writer = csv.writer(handle)
    writer.writerow(["split", "simulated_day", "identity", "kind", "abnormal", *FEATURES])
    for name, windows in parts.items():
        for w in windows:
            writer.writerow([name, w.group, w.identity, w.kind, w.label, *(round(v, 5) for v in w.features())])
print({name: len(windows) for name, windows in parts.items()}, "->", target)
