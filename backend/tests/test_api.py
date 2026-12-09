"""API tests that need no database."""
from fastapi.testclient import TestClient
from app.main import app
from app.security import normalize_phone, normalize_url, hash_target
import pytest

c = TestClient(app)


def test_health():
    j = c.get("/health").json()
    assert j["status"] == "ok" and set(j) >= {"db", "stt", "llm", "safe_browsing"}


def test_security_headers():
    r = c.get("/health")
    assert r.headers["x-content-type-options"] == "nosniff" and "default-src 'self'" in r.headers["content-security-policy"]


def test_text_and_link_endpoints():
    r = c.post("/analyze/text", json={"text": "You are under digital arrest, stay on call"}).json()
    assert r["risk"] == "High" and r["reasons"] and r["verify_step"]
    assert c.post("/analyze/link", json={"url": "https://www.sbi.co.in"}).json()["risk"] == "Low"


def test_input_limits():
    assert c.post("/analyze/text", json={"text": "x" * 6000}).status_code == 422
    assert c.post("/analyze/link", json={"url": "a b"}).status_code == 422
    assert c.post("/analyze/link", json={"url": "x" * 3000}).status_code == 422


def test_call_chunk_text_and_end():
    sid = "test-session-1234"
    r = c.post("/analyze/call-chunk", data={"session_id": sid, "transcript_piece": "this is cbi you are under digital arrest"}).json()
    assert r["risk"] in ("High", "Critical") and r["score"] >= 60
    assert c.post("/analyze/call-chunk", data={"session_id": sid, "end": "true"}).json()["status"] == "ended"


def test_call_chunk_rejects_bad_audio():
    r = c.post("/analyze/call-chunk", data={"session_id": "test-session-1234"}, files={"audio": ("a.webm", b"not audio at all", "audio/webm")})
    assert r.status_code == 415
    big = b"\x1aE\xdf\xa3" + b"0" * 1_100_000
    assert c.post("/analyze/call-chunk", data={"session_id": "test-session-1234"}, files={"audio": ("a.webm", big, "audio/webm")}).status_code in (413,)


def test_call_chunk_audio_without_stt_is_honest_503():
    ok = b"\x1aE\xdf\xa3" + b"0" * 100
    assert c.post("/analyze/call-chunk", data={"session_id": "test-session-1234"}, files={"audio": ("a.webm", ok, "audio/webm")}).status_code == 503


def test_report_requires_auth():
    assert c.post("/report", json={"target_type": "phone", "target": "9000000000"}).status_code == 401
    assert c.delete("/me").status_code == 401


def test_rate_limit_kicks_in():
    codes = [c.post("/auth/anon").status_code for _ in range(8)]
    assert 429 in codes


def test_normalization_and_hashing():
    assert normalize_phone("+91 90000-00000") == "9000000000" and normalize_phone("09000000000") == "9000000000"
    with pytest.raises(ValueError): normalize_phone("12345")
    assert normalize_url("HTTPS://www.Evil.com/Path/?q=1#f") == "evil.com/Path"
    h1 = hash_target("phone", "9000000000")
    assert h1 == hash_target("phone", "9000000000") and h1 != hash_target("link", "9000000000") and "9000000000" not in h1


def test_helplines_config_marked_unverified():
    d = c.get("/config/helplines").json()
    assert all("TODO-VERIFY" in x["status"] for x in d["helplines"] + d["portals"])


def test_frontend_served():
    assert c.get("/").status_code == 200 and c.get("/manifest.webmanifest").status_code == 200
