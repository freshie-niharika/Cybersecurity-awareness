"""Export the text rules to frontend/data/rules.json so the app can still give a basic check offline.
The Python rules stay the single source of truth. Re-run after editing text_rules.py / pipeline.py:
    cd backend && python ../scripts/export_rules.py
A test (tests/test_rules.py::test_exported_rules_in_sync) fails if the JSON is out of date."""
import json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app.analyzers import text_rules, pipeline  # noqa: E402
from app.analyzers.types import C_NONE  # noqa: E402


def build() -> dict:
    return {
        "rules": [{"id": i, "pattern": p, "weight": w, "category": c, "tactic": t, "reason": r}
                  for i, p, w, c, t, r in text_rules.RULES],
        "advisory": text_rules.ADVISORY.pattern,
        "txn_alert": text_rules.TXN_ALERT.pattern,
        "verify": {k: v for k, v in pipeline.VERIFY.items()},
        "none_category": C_NONE,
    }


if __name__ == "__main__":
    out = ROOT / "frontend" / "data" / "rules.json"
    out.write_text(json.dumps(build(), ensure_ascii=False, indent=0) + "\n", encoding="utf-8")
    print("wrote", out)
