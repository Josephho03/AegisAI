"""Rebuild backend/app/detection/attack.json from MITRE's own ATT&CK release.

    python scripts/attack_data.py [path to a downloaded enterprise-attack-XX.json]

Technique names and tactics change between releases, so they are copied from the source, never typed by hand.
"""

import json
import sys
import urllib.request
from collections import Counter
from pathlib import Path

VERSION = "20.2"
URL = f"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-{VERSION}.json"
OUT = Path(__file__).resolve().parents[1] / "backend" / "app" / "detection" / "attack.json"
# What AegisAI's detectors can see evidence of, plus common choices for a person's own rules.
WANTED = """T1021 T1021.004 T1053 T1053.003 T1056.003 T1059.007 T1078 T1078.003 T1098 T1098.004 T1105 T1110 T1110.001 T1110.003 T1110.004 T1133
T1136 T1136.001 T1213 T1222 T1485 T1486 T1539 T1543 T1543.002 T1547 T1547.001 T1550.004 T1556 T1556.006 T1565 T1565.001 T1566 T1567 T1567.002
T1621 T1685 T1685.002""".split()


def main() -> None:
    raw = Path(sys.argv[1]).read_bytes() if len(sys.argv) > 1 else urllib.request.urlopen(URL, timeout=120).read()  # noqa: S310 - fixed https address
    objects = [o for o in json.loads(raw)["objects"] if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    tactics = {o["id"]: o for o in objects if o["type"] == "x-mitre-tactic"}
    patterns = {o["external_references"][0]["external_id"]: o for o in objects if o["type"] == "attack-pattern"}
    size = Counter(p["phase_name"] for o in patterns.values() if not o.get("x_mitre_is_subtechnique") for p in o["kill_chain_phases"])
    order = next(o for o in objects if o["type"] == "x-mitre-matrix")["tactic_refs"]
    missing = [t for t in WANTED if t not in patterns]
    if missing:
        sys.exit(f"Not in ATT&CK {VERSION} any more: {', '.join(missing)}")
    data = {
        "version": VERSION, "source": URL,
        "notice": "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.",
        "tactics": [{"id": tactics[t]["external_references"][0]["external_id"], "key": tactics[t]["x_mitre_shortname"], "name": tactics[t]["name"],
                     "techniques": size[tactics[t]["x_mitre_shortname"]]} for t in order],
        "techniques": {t: {"name": patterns[t]["name"], "tactics": [p["phase_name"] for p in patterns[t]["kill_chain_phases"]],
                           "url": patterns[t]["external_references"][0]["url"]} for t in WANTED}}
    OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n")
    print(f"ATT&CK {VERSION}: {len(WANTED)} techniques, {len(order)} tactics -> {OUT}")


if __name__ == "__main__":
    main()
