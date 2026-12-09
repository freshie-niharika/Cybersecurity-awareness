"""Authentication routes: email+password, phone+OTP, session logout, profile.
Guests are local-only (never stored on the server).
Error messages are intentionally generic to prevent user enumeration."""
from datetime import datetime, timedelta, timezone
import logging
import secrets
import uuid
from fastapi import APIRouter, Depends, HTTPException

from ..config import settings
from ..db import get_pool, user_conn
from .. import local_db
from ..schemas import LoginRequest, OtpRequest, OtpVerifyRequest, RegisterRequest
from ..security import (
    current_session, current_user, hash_otp, hash_password, hash_target,
    hash_token, make_token, mask_phone, normalize_email, normalize_phone,
    rate_limit, validate_password_strength, verify_password,
)

log = logging.getLogger("scamshield.auth")
router = APIRouter(prefix="/auth", tags=["auth"])

OTP_TTL_SECONDS = 300        # 5-minute expiry
OTP_RESEND_COOLDOWN = 30     # seconds between requests per phone
SESSION_TTL_DAYS = 30


def _create_session(conn, user_id: str) -> str:
    sid = str(uuid.uuid4())
    token = make_token(user_id, sid)
    expires_at = datetime.now(timezone.utc) + timedelta(days=SESSION_TTL_DAYS)
    conn.execute(
        "INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (%s, %s, %s, %s)",
        (sid, user_id, hash_token(token), expires_at),
    )
    return token


def _send_otp_sms(masked: str, otp: str) -> None:
    """Dev mock SMS provider. TODO-VERIFY: replace with real SMS gateway (e.g. MSG91/Twilio/DLT) before release."""
    if settings.env == "production" and settings.sms_provider == "mock":
        raise HTTPException(503, "SMS provider not configured")
    if settings.sms_provider == "mock":
        log.warning("[DEV SMS MOCK] OTP for %s is %s (valid 5 min; TODO-VERIFY real SMS provider)", masked, otp)
        print(f"[DEV SMS MOCK] OTP for {masked}: {otp}", flush=True)
        return
    raise HTTPException(503, "SMS provider not configured")


@router.post("/register", dependencies=[Depends(rate_limit("auth_register", 5))])
def register(req: RegisterRequest):
    try:
        email = normalize_email(req.email)
        validate_password_strength(req.password)
    except ValueError as e:
        raise HTTPException(422, str(e))

    uid = str(uuid.uuid4())
    pw_hash = hash_password(req.password)
    if get_pool() is None:
        if not local_db.create_email_user(uid, email, pw_hash):
            raise HTTPException(400, "Could not create account with these details")
        sid = str(uuid.uuid4())
        token = make_token(uid, sid)
        local_db.create_session(sid, uid, hash_token(token), datetime.now(timezone.utc) + timedelta(days=SESSION_TTL_DAYS))
        return {"user_id": uid, "token": token, "auth_method": "email", "email": email}

    try:
        with user_conn(uid) as conn:
            conn.execute(
                "INSERT INTO app_users (id, auth_method, email, password_hash) VALUES (%s, 'email', %s, %s)",
                (uid, email, pw_hash),
            )
            token = _create_session(conn, uid)
    except Exception as e:
        if getattr(e, "sqlstate", None) == "23505":
            # Generic error to avoid confirming whether an email is already registered
            raise HTTPException(400, "Could not create account with these details")
        raise
    return {"user_id": uid, "token": token, "auth_method": "email", "email": email}


@router.post("/login", dependencies=[Depends(rate_limit("auth_login", 10))])
def login(req: LoginRequest):
    try:
        email = normalize_email(req.email)
    except ValueError:
        raise HTTPException(401, "Invalid email or password")

    if get_pool() is None:
        row = local_db.lookup_email_user(email)
        uid_found, pw_hash = row if row else (None, None)
        if not verify_password(pw_hash, req.password) or not uid_found:
            raise HTTPException(401, "Invalid email or password")
        sid = str(uuid.uuid4())
        token = make_token(uid_found, sid)
        local_db.create_session(sid, uid_found, hash_token(token), datetime.now(timezone.utc) + timedelta(days=SESSION_TTL_DAYS))
        return {"user_id": uid_found, "token": token, "auth_method": "email", "email": email}

    with user_conn(None) as conn:
        row = conn.execute("SELECT user_id, pw_hash FROM auth_lookup_email(%s)", (email,)).fetchone()
    uid_found = str(row[0]) if row else None
    pw_hash = row[1] if row else None

    if not verify_password(pw_hash, req.password) or not uid_found:
        raise HTTPException(401, "Invalid email or password")

    with user_conn(uid_found) as conn:
        token = _create_session(conn, uid_found)
    return {"user_id": uid_found, "token": token, "auth_method": "email", "email": email}


@router.post("/otp/request", dependencies=[Depends(rate_limit("auth_otp_req", 5))])
def request_otp(req: OtpRequest):
    try:
        phone = normalize_phone(req.phone)
    except ValueError as e:
        raise HTTPException(422, str(e))

    p_hash = hash_target("phone", phone)
    masked = mask_phone(phone)
    otp = f"{secrets.randbelow(1_000_000):06d}"
    o_hash = hash_otp(p_hash, otp)
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=OTP_TTL_SECONDS)

    if get_pool() is None:
        created = local_db.create_otp(p_hash, o_hash, expires_at, OTP_RESEND_COOLDOWN)
    else:
        with user_conn(None) as conn:
            created = conn.execute(
                "SELECT auth_create_otp(%s, %s, %s, %s)",
                (p_hash, o_hash, expires_at, OTP_RESEND_COOLDOWN),
            ).fetchone()[0]
    if not created:
        raise HTTPException(429, "Please wait before requesting another OTP")

    _send_otp_sms(masked, otp)
    return {
        "status": "sent",
        "phone_masked": masked,
        "expires_in_seconds": OTP_TTL_SECONDS,
        "message": "If this number is eligible, a 6-digit OTP has been sent. Valid for 5 minutes.",
    }


@router.post("/otp/verify", dependencies=[Depends(rate_limit("auth_otp_verify", 10))])
def verify_otp(req: OtpVerifyRequest):
    try:
        phone = normalize_phone(req.phone)
    except ValueError as e:
        raise HTTPException(422, str(e))

    p_hash = hash_target("phone", phone)
    o_hash = hash_otp(p_hash, req.otp)
    masked = mask_phone(phone)

    if get_pool() is None:
        uid = local_db.verify_otp(p_hash, o_hash, masked)
        if not uid:
            raise HTTPException(401, "Invalid or expired OTP")
        sid = str(uuid.uuid4())
        token = make_token(uid, sid)
        local_db.create_session(sid, uid, hash_token(token), datetime.now(timezone.utc) + timedelta(days=SESSION_TTL_DAYS))
        return {"user_id": uid, "token": token, "auth_method": "phone", "phone_masked": masked}

    with user_conn(None) as conn:
        uid = conn.execute("SELECT auth_verify_otp(%s, %s, %s)", (p_hash, o_hash, masked)).fetchone()[0]
    if not uid:
        raise HTTPException(401, "Invalid or expired OTP")

    uid_str = str(uid)
    with user_conn(uid_str) as conn:
        token = _create_session(conn, uid_str)
    return {"user_id": uid_str, "token": token, "auth_method": "phone", "phone_masked": masked}


@router.post("/logout", dependencies=[Depends(rate_limit("auth_logout", 20))])
def logout(sess=Depends(current_session)):
    uid, sid = sess
    if sid:
        if get_pool() is None:
            local_db.revoke_session(sid, uid)
        else:
            with user_conn(uid) as conn:
                conn.execute("UPDATE sessions SET revoked_at = now() WHERE id = %s AND user_id = %s", (sid, uid))
    return {"status": "logged_out"}


@router.get("/me")
def me(uid: str = Depends(current_user)):
    if get_pool() is None:
        u = local_db.get_user(uid)
        if not u:
            raise HTTPException(404, "Account not found")
        return {"user_id": uid, **u}
    with user_conn(uid) as conn:
        row = conn.execute(
            "SELECT auth_method, email, phone_masked, created_at FROM app_users WHERE id = %s",
            (uid,),
        ).fetchone()
    if not row:
        raise HTTPException(404, "Account not found")
    return {
        "user_id": uid,
        "auth_method": row[0],
        "email": row[1],
        "phone_masked": row[2],
        "created_at": row[3].isoformat() if row[3] else None,
    }
