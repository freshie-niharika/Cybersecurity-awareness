"""Database access. Parameterized queries ONLY (never string-format SQL).
The app connects as a NON-superuser so row-level security is really enforced."""
from contextlib import contextmanager
from typing import Any, Optional
from fastapi import HTTPException
from .config import settings

_pool: Optional[Any] = None


def get_pool() -> Optional[Any]:
    global _pool
    if _pool is None and settings.database_url:
        from psycopg_pool import ConnectionPool
        _pool = ConnectionPool(settings.database_url, min_size=1, max_size=5, open=True)
    return _pool


def db_ok() -> bool:
    pool = get_pool()
    if pool is None:
        return False
    try:
        with pool.connection(timeout=2) as conn:
            conn.execute("SELECT 1")
        return True
    except Exception:
        return False


@contextmanager
def user_conn(user_id: Optional[str]):
    """Transaction scoped to one user: RLS policies read app.user_id via auth.uid().
    (On Supabase the equivalent is the JWT claim; TODO-VERIFY when switching.)"""
    pool = get_pool()
    if pool is None:
        raise HTTPException(503, "Database not configured")
    with pool.connection() as conn:
        with conn.transaction():
            if user_id:
                conn.execute("SELECT set_config('app.user_id', %s, true)", (user_id,))
            yield conn


def report_count(kind: str, target_hash: str) -> Optional[int]:
    """Independent-reporter count via SECURITY DEFINER fn (or local SQLite fallback)."""
    pool = get_pool()
    if pool is None:
        from . import local_db
        return local_db.report_count(kind, target_hash)
    try:
        with pool.connection(timeout=2) as conn:
            return conn.execute("SELECT report_count(%s, %s)", (kind, target_hash)).fetchone()[0]
    except Exception:
        return None
