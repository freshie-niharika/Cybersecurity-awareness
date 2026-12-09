"""Unit & API tests for ScamShield v2 additions (no live DB required)."""
from fastapi.testclient import TestClient
import pytest

from app.main import app
from app.security import (
    hash_otp,
    hash_password,
    mask_phone,
    normalize_email,
    validate_password_strength,
    verify_password,
)

c = TestClient(app)


def test_password_hashing_and_strength():
    validate_password_strength("StrongPass1!")
    h = hash_password("StrongPass1!")
    assert verify_password(h, "StrongPass1!")
    assert not verify_password(h, "WrongPass1!")
    assert not verify_password(None, "StrongPass1!")
    with pytest.raises(ValueError):
        validate_password_strength("short1")
    with pytest.raises(ValueError):
        validate_password_strength("onlyletters")


def test_email_phone_otp_helpers():
    assert normalize_email(" User@Example.COM ") == "user@example.com"
    with pytest.raises(ValueError):
        normalize_email("not-an-email")
    assert mask_phone("9876543210") == "+91 ******3210"
    o1 = hash_otp("ph1", "123456")
    assert o1 == hash_otp("ph1", "123456")
    assert o1 != hash_otp("ph2", "123456")


def test_v2_auth_routes_require_valid_input():
    assert c.post("/auth/register", json={"email": "bad", "password": "StrongPass1!"}).status_code == 422
    assert c.post("/auth/register", json={"email": "a@b.com", "password": "weak"}).status_code == 422
    assert c.post("/auth/otp/request", json={"phone": "12345"}).status_code == 422
    assert c.post("/auth/otp/verify", json={"phone": "9876543210", "otp": "abc"}).status_code == 422


def test_v2_protected_routes_require_auth():
    assert c.get("/consents").status_code == 401
    assert c.post("/consents", json={"purpose": "screen_capture", "notice_version": "0.2-draft", "granted": True}).status_code == 401
    assert c.get("/account/export").status_code == 401
    assert c.delete("/account/delete").status_code == 401
    assert c.post("/reports/sync", json={"items": [{"target_type": "phone", "target": "9876543210"}]}).status_code == 401
    assert c.post("/auth/logout").status_code == 401


def test_reputation_check_validation():
    assert c.get("/reputation/check", params={"target_type": "invalid", "target": "123"}).status_code == 422
    r = c.get("/reputation/check", params={"target_type": "phone", "target": "9876543210"})
    assert r.status_code == 200 and "independent_reports" in r.json()


def test_email_register_login_me_logout_flow():
    import uuid
    email = f"test_{uuid.uuid4().hex[:8]}@example.com"
    r1 = c.post("/auth/register", json={"email": email, "password": "StrongPass1!"})
    assert r1.status_code == 200 and r1.json()["token"]
    tok = r1.json()["token"]
    assert c.get("/auth/me", headers={"Authorization": f"Bearer {tok}"}).json()["email"] == email
    # Login with wrong password fails generically
    assert c.post("/auth/login", json={"email": email, "password": "WrongPass1!"}).status_code == 401
    # Login with right password succeeds
    r2 = c.post("/auth/login", json={"email": email, "password": "StrongPass1!"})
    assert r2.status_code == 200 and r2.json()["token"]
    tok2 = r2.json()["token"]
    # Logout revokes session
    assert c.post("/auth/logout", headers={"Authorization": f"Bearer {tok2}"}).status_code == 200
    assert c.get("/auth/me", headers={"Authorization": f"Bearer {tok2}"}).status_code == 401
