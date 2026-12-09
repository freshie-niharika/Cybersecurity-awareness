"""SQLite fallback store used ONLY when DATABASE_URL is not configured.
Allows Email+Password, Phone+OTP, consents, reports, and account export/delete
to work out of the box locally or in single-container demos without Postgres.
All queries are parameterized."""
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_DB_PATH = Path(__file__).resolve().parents[1] / "data" / "scamshield_local.db"
_LOCK = threading.Lock()
_INIT = False


def _conn() -> sqlite3.Connection:
    global _INIT
    _DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(_DB_PATH), check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    if not _INIT:
        con.executescript("""
            CREATE TABLE IF NOT EXISTS app_users (
                id TEXT PRIMARY KEY,
                auth_method TEXT NOT NULL DEFAULT 'anon',
                email TEXT UNIQUE,
                phone_hash TEXT UNIQUE,
                phone_masked TEXT,
                password_hash TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS otp_challenges (
                id TEXT PRIMARY KEY,
                phone_hash TEXT NOT NULL,
                otp_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                consumed_at TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
                token_hash TEXT NOT NULL UNIQUE,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS consents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
                purpose TEXT NOT NULL,
                notice_version TEXT NOT NULL,
                granted INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reporter_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
                target_type TEXT NOT NULL,
                target_hash TEXT NOT NULL,
                category TEXT,
                created_at TEXT NOT NULL,
                UNIQUE(reporter_id, target_type, target_hash)
            );
            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                modality TEXT NOT NULL,
                risk TEXT NOT NULL,
                category TEXT NOT NULL,
                helpful INTEGER NOT NULL,
                note TEXT,
                created_at TEXT NOT NULL
            );
        """)
        con.commit()
        _INIT = True
        # Seed a real hashed demo account for testing (goes through full Argon2id + session auth, never bypassed)
        if not con.execute("SELECT 1 FROM app_users WHERE lower(email)='demo@scamshield.local'").fetchone():
            from .security import hash_password
            con.execute(
                "INSERT INTO app_users (id, auth_method, email, password_hash, created_at) VALUES (?, 'email', ?, ?, ?)",
                (str(uuid.uuid4()), "demo@scamshield.local", hash_password("DemoUser123!"), datetime.now(timezone.utc).isoformat()),
            )
            con.commit()
    return con


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_anon_user(uid: str) -> None:
    with _LOCK:
        con = _conn()
        con.execute("INSERT INTO app_users (id, auth_method, created_at) VALUES (?, 'anon', ?)", (uid, _now_iso()))
        con.commit()


def create_email_user(uid: str, email: str, pw_hash: str) -> bool:
    with _LOCK:
        con = _conn()
        try:
            con.execute(
                "INSERT INTO app_users (id, auth_method, email, password_hash, created_at) VALUES (?, 'email', ?, ?, ?)",
                (uid, email.lower(), pw_hash, _now_iso()),
            )
            con.commit()
            return True
        except sqlite3.IntegrityError:
            return False


def lookup_email_user(email: str) -> Optional[Tuple[str, str]]:
    with _LOCK:
        con = _conn()
        row = con.execute(
            "SELECT id, password_hash FROM app_users WHERE auth_method='email' AND lower(email)=lower(?)",
            (email,),
        ).fetchone()
        return (row["id"], row["password_hash"]) if row else None


def create_otp(phone_hash: str, otp_hash: str, expires_at: datetime, cooldown_sec: int = 30) -> bool:
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=cooldown_sec)).isoformat()
    with _LOCK:
        con = _conn()
        cnt = con.execute(
            "SELECT count(*) AS c FROM otp_challenges WHERE phone_hash=? AND created_at > ?",
            (phone_hash, cutoff),
        ).fetchone()["c"]
        if cnt > 0:
            return False
        con.execute(
            "INSERT INTO otp_challenges (id, phone_hash, otp_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), phone_hash, otp_hash, expires_at.isoformat(), _now_iso()),
        )
        con.commit()
        return True


def verify_otp(phone_hash: str, otp_hash: str, phone_masked: str) -> Optional[str]:
    now = _now_iso()
    with _LOCK:
        con = _conn()
        ch = con.execute(
            "SELECT * FROM otp_challenges WHERE phone_hash=? AND consumed_at IS NULL AND expires_at > ? ORDER BY created_at DESC LIMIT 1",
            (phone_hash, now),
        ).fetchone()
        if not ch or ch["attempts"] >= 3:
            return None
        con.execute("UPDATE otp_challenges SET attempts = attempts + 1 WHERE id=?", (ch["id"],))
        if ch["otp_hash"] != otp_hash:
            con.commit()
            return None
        con.execute("UPDATE otp_challenges SET consumed_at=? WHERE id=?", (now, ch["id"]))
        u = con.execute("SELECT id FROM app_users WHERE phone_hash=?", (phone_hash,)).fetchone()
        if u:
            uid = u["id"]
        else:
            uid = str(uuid.uuid4())
            con.execute(
                "INSERT INTO app_users (id, auth_method, phone_hash, phone_masked, created_at) VALUES (?, 'phone', ?, ?, ?)",
                (uid, phone_hash, phone_masked, now),
            )
        con.commit()
        return uid


def create_session(sid: str, user_id: str, token_hash: str, expires_at: datetime) -> None:
    with _LOCK:
        con = _conn()
        con.execute(
            "INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
            (sid, user_id, token_hash, expires_at.isoformat(), _now_iso()),
        )
        con.commit()


def session_valid(sid: str, user_id: str) -> bool:
    with _LOCK:
        con = _conn()
        row = con.execute(
            "SELECT 1 FROM sessions WHERE id=? AND user_id=? AND revoked_at IS NULL AND expires_at > ?",
            (sid, user_id, _now_iso()),
        ).fetchone()
        return row is not None


def revoke_session(sid: str, user_id: str) -> None:
    with _LOCK:
        con = _conn()
        con.execute("UPDATE sessions SET revoked_at=? WHERE id=? AND user_id=?", (_now_iso(), sid, user_id))
        con.commit()


def get_user(uid: str) -> Optional[Dict[str, Any]]:
    with _LOCK:
        con = _conn()
        r = con.execute("SELECT auth_method, email, phone_masked, created_at FROM app_users WHERE id=?", (uid,)).fetchone()
        return dict(r) if r else None


def record_consent(uid: str, purpose: str, notice_version: str, granted: bool) -> None:
    with _LOCK:
        con = _conn()
        con.execute(
            "INSERT INTO consents (user_id, purpose, notice_version, granted, created_at) VALUES (?, ?, ?, ?, ?)",
            (uid, purpose, notice_version, 1 if granted else 0, _now_iso()),
        )
        con.commit()


def list_consents(uid: str) -> List[Dict[str, Any]]:
    with _LOCK:
        con = _conn()
        rows = con.execute(
            "SELECT purpose, notice_version, granted, created_at FROM consents WHERE user_id=? ORDER BY id DESC LIMIT 100",
            (uid,),
        ).fetchall()
        return [{"type": r["purpose"], "policy_version": r["notice_version"], "granted": bool(r["granted"]), "created_at": r["created_at"]} for r in rows]


def has_reporting_consent(uid: str) -> bool:
    with _LOCK:
        con = _conn()
        r = con.execute(
            "SELECT granted FROM consents WHERE user_id=? AND purpose IN ('reporting','report_sharing') ORDER BY id DESC LIMIT 1",
            (uid,),
        ).fetchone()
        return bool(r and r["granted"])


def insert_report(uid: str, target_type: str, target_hash: str, category: Optional[str] = None) -> None:
    with _LOCK:
        con = _conn()
        con.execute(
            "INSERT OR IGNORE INTO reports (reporter_id, target_type, target_hash, category, created_at) VALUES (?, ?, ?, ?, ?)",
            (uid, target_type, target_hash, category, _now_iso()),
        )
        con.commit()


def report_count(target_type: str, target_hash: str) -> int:
    with _LOCK:
        con = _conn()
        r = con.execute(
            "SELECT count(DISTINCT reporter_id) AS c FROM reports WHERE target_type=? AND target_hash=?",
            (target_type, target_hash),
        ).fetchone()
        return int(r["c"]) if r else 0


def export_account(uid: str) -> Dict[str, Any]:
    u = get_user(uid)
    consents = list_consents(uid)
    with _LOCK:
        con = _conn()
        reps = con.execute(
            "SELECT target_type, target_hash, category, created_at FROM reports WHERE reporter_id=? ORDER BY created_at DESC",
            (uid,),
        ).fetchall()
    return {
        "user": {"id": uid, **(u or {})},
        "consents": consents,
        "scans": [],
        "reports": [{"indicator_type": r["target_type"], "indicator_hash": r["target_hash"], "category": r["category"], "created_at": r["created_at"]} for r in reps],
    }


def delete_user(uid: str) -> None:
    with _LOCK:
        con = _conn()
        con.execute("DELETE FROM app_users WHERE id=?", (uid,))
        con.commit()


def record_feedback(modality: str, risk: str, category: str, helpful: bool, note: Optional[str] = None) -> None:
    with _LOCK:
        con = _conn()
        con.execute(
            "INSERT INTO feedback (modality, risk, category, helpful, note, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (modality, risk, category, 1 if helpful else 0, note, _now_iso()),
        )
        con.commit()
