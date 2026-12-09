"""Hashing, normalization, tokens, rate limiting. Kept in one small, reviewable file."""
import hashlib, hmac, re, threading, time
from collections import defaultdict, deque
from typing import Optional, Tuple
from urllib.parse import urlsplit

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from argon2.low_level import Type, hash_secret_raw
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import settings
from .db import get_pool

_ph = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
_DUMMY_PW_HASH = _ph.hash("scamshield-dummy-password-for-timing")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ---------- normalization + salted hashing (phones / links) ----------
def normalize_phone(raw: str) -> str:
    """Return a 10-digit Indian mobile number or raise ValueError."""
    d = re.sub(r"[\s\-().]", "", raw)
    if d.startswith("+91"):
        d = d[3:]
    elif d.startswith("91") and len(d) == 12:
        d = d[2:]
    elif d.startswith("0") and len(d) == 11:
        d = d[1:]
    if not re.fullmatch(r"[6-9]\d{9}", d):
        raise ValueError("Enter a valid 10-digit Indian mobile number")
    return d


def normalize_url(raw: str) -> str:
    """host + path, lowercase, no scheme/www/query/fragment. Raises ValueError if unusable."""
    s = raw.strip()
    if "://" not in s:
        s = "http://" + s
    parts = urlsplit(s)
    host = (parts.hostname or "").lower().removeprefix("www.")
    if not host or "." not in host:
        raise ValueError("Enter a valid link")
    try:
        host = host.encode("idna").decode()
    except UnicodeError:
        pass
    return host + parts.path.rstrip("/")


def hash_target(kind: str, normalized: str) -> str:
    """Argon2id with a server-side salt (HASH_SALT).
    Deterministic ON PURPOSE so independent reports of the same number/link match.
    A per-record random salt would make matching impossible; the secret salt + slow
    hash is what protects against dictionary attacks on the tiny phone-number space."""
    salt = hashlib.sha256(("scamshield-v1:" + settings.salt).encode()).digest()[:16]
    raw = hash_secret_raw(
        secret=f"{kind}:{normalized}".encode(), salt=salt,
        time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, type=Type.ID,
    )
    return raw.hex()


# ---------- passwords, emails, OTPs & sessions ----------
def normalize_email(raw: str) -> str:
    e = raw.strip().lower()
    if len(e) > 254 or not _EMAIL_RE.match(e):
        raise ValueError("Enter a valid email address")
    return e


def validate_password_strength(pw: str) -> None:
    if len(pw) < 8 or len(pw) > 128:
        raise ValueError("Password must be 8 to 128 characters")
    if not re.search(r"[A-Za-z]", pw) or not re.search(r"[\d\W_]", pw):
        raise ValueError("Password must include at least one letter and one number or symbol")


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(pw_hash: Optional[str], pw: str) -> bool:
    target = pw_hash or _DUMMY_PW_HASH
    try:
        return _ph.verify(target, pw) and pw_hash is not None
    except (VerifyMismatchError, Exception):
        return False


def mask_phone(normalized_10: str) -> str:
    return "+91 ******" + normalized_10[-4:]


def hash_otp(phone_hash: str, otp: str) -> str:
    return hmac.new(settings.salt.encode(), f"{phone_hash}:{otp}".encode(), hashlib.sha256).hexdigest()


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# ---------- account & session tokens ----------
def make_token(user_id: str, session_id: Optional[str] = None) -> str:
    now = int(time.time())
    payload = {"sub": user_id, "iat": now, "exp": now + 30 * 86400}
    if session_id:
        payload["sid"] = session_id
    return jwt.encode(payload, settings.jwt_key, algorithm="HS256")


_bearer = HTTPBearer(auto_error=False)


def decode_token(cred: Optional[HTTPAuthorizationCredentials]) -> Tuple[str, Optional[str]]:
    if cred is None:
        raise HTTPException(401, "Sign-in required")
    try:
        payload = jwt.decode(cred.credentials, settings.jwt_key, algorithms=["HS256"])
        uid = payload["sub"]
        sid = payload.get("sid")
    except Exception:
        raise HTTPException(401, "Invalid or expired token")
    if sid:
        pool = get_pool()
        if pool is not None:
            try:
                with pool.connection(timeout=2) as conn:
                    ok = conn.execute("SELECT auth_session_valid(%s, %s)", (sid, uid)).fetchone()[0]
                if not ok:
                    raise HTTPException(401, "Session expired or signed out")
            except HTTPException:
                raise
            except Exception:
                raise HTTPException(503, "Database unavailable")
        else:
            from . import local_db
            if not local_db.session_valid(sid, uid):
                raise HTTPException(401, "Session expired or signed out")
    return uid, sid


def current_user(cred: Optional[HTTPAuthorizationCredentials] = Depends(_bearer)) -> str:
    uid, _ = decode_token(cred)
    return uid


def current_session(cred: Optional[HTTPAuthorizationCredentials] = Depends(_bearer)) -> Tuple[str, Optional[str]]:
    return decode_token(cred)


# ---------- in-memory rate limiting (per client IP) ----------
# LIMITATION: per-process memory. Behind several instances use Redis or the host's limiter.
_hits: dict = defaultdict(deque)
_lock = threading.Lock()


def rate_limit(name: str, limit: int, window: int = 60):
    def dep(request: Request):
        ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        with _lock:
            if len(_hits) > 20000:  # crude memory guard
                _hits.clear()
            q = _hits[(name, ip)]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= limit:
                raise HTTPException(429, "Too many requests. Please wait a moment.", headers={"Retry-After": str(window)})
            q.append(now)
    return dep
