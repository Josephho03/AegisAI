"""Train the anomaly model and record its manifest: cd backend && uv run python ../ml/train.py"""

import json

import _path
from app.detection.anomaly import train

manifest = train()
out = _path.ROOT / "ml" / "manifests" / f"{manifest['version']}.json"
out.parent.mkdir(exist_ok=True)
out.write_text(json.dumps(manifest, indent=2) + "\n")
print(f"{manifest['version']}: threshold {manifest['threshold']:.4f}, {manifest['data']['fitted_on']}")
