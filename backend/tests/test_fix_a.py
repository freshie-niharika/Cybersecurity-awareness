"""Fix A tests: normalization, signal combinations, holdout set, genuine alerts, empty error."""
import pathlib
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.analyzers import pipeline, text_rules

c = TestClient(app)


def test_normalization_obfuscation_and_spaced_words():
    norm = text_rules.normalize("Aapka K.Y.C pending hai, 0tp share karo, a/c b1ock")
    assert "kyc" in norm
    assert "otp" in norm
    assert "block" in norm
    # Pure numbers must not be corrupted
    assert "5000" in text_rules.normalize("Transfer 5000 immediately")


def test_signal_combinations_and_matched_highlight():
    r1 = pipeline.analyze_text(
        "This is CBI officer, arrest warrant issued, stay on call and transfer to RBI safe account",
        use_external=False,
    )
    assert r1.risk.value in ("High", "Critical")
    assert "Digital arrest" in r1.category
    assert any("Matched:" in reason for reason in r1.reasons)

    r2 = pipeline.analyze_text("Aapka k.y.c pending hai, 0tp share karo, a/c b1ock ho jayega", use_external=False)
    assert r2.risk.value in ("Medium", "High")


def test_genuine_alerts_not_flagged_high():
    r1 = pipeline.analyze_text(
        "Rs. 1,250.00 debited from A/c XX4321 on 09-12-26. Avl Bal Rs. 18,400.00. Ref No 6342198. Never share OTP with anyone.",
        use_external=False,
    )
    assert r1.risk.value == "Low"
    assert r1.verify_step  # never flat "safe"

    r2 = pipeline.analyze_text(
        "Your OTP is 482910 for transaction of Rs 500. Valid for 5 minutes. Do not share OTP with anyone.",
        use_external=False,
    )
    assert r2.risk.value == "Low"


def test_empty_input_fails_visibly():
    with pytest.raises(ValueError):
        text_rules.analyze_text("   ")
    assert c.post("/analyze/text", json={"text": ""}).status_code == 422


def test_holdout_set():
    holdout = pathlib.Path(__file__).resolve().parents[2] / "eval" / "holdout.tsv"
    for line in holdout.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        truth, _, msg = line.split("\t", 2)
        res = pipeline.analyze_text(msg, use_external=False)
        if truth == "scam":
            assert res.risk.value in ("Medium", "High", "Critical"), f"Missed holdout scam: {msg}"
        else:
            assert res.risk.value == "Low", f"False alarm on holdout genuine: {msg}"
