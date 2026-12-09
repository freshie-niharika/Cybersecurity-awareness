"""Anonymous accounts, consent log, 'delete my data', helplines config."""
import json, uuid
from fastapi import APIRouter, Depends
from ..config import ROOT
from ..db import get_pool, user_conn
from .. import local_db
from ..schemas import ConsentRequest
from ..security import current_user, make_token, rate_limit

router = APIRouter(tags=["account"])


@router.post("/auth/anon", dependencies=[Depends(rate_limit("signup", 5))])
def create_anonymous_account():
    """No email/phone/password collected. The account is a random id so RLS can scope data per user."""
    uid = str(uuid.uuid4())
    if get_pool() is None:
        local_db.create_anon_user(uid)
        return {"user_id": uid, "token": make_token(uid)}
    with user_conn(uid) as conn:
        conn.execute("INSERT INTO app_users (id) VALUES (%s)", (uid,))
    return {"user_id": uid, "token": make_token(uid)}


@router.post("/consent", dependencies=[Depends(rate_limit("consent", 20))])
def record_consent(req: ConsentRequest, uid: str = Depends(current_user)):
    if get_pool() is None:
        local_db.record_consent(uid, req.purpose, req.notice_version, req.granted)
        return {"status": "recorded"}
    with user_conn(uid) as conn:
        conn.execute("INSERT INTO consents (user_id, purpose, notice_version, granted) VALUES (%s,%s,%s,%s)",
                     (uid, req.purpose, req.notice_version, req.granted))
    return {"status": "recorded"}


@router.get("/consents", dependencies=[Depends(rate_limit("consents_get", 30))])
def list_consents(uid: str = Depends(current_user)):
    if get_pool() is None:
        return {"consents": local_db.list_consents(uid)}
    with user_conn(uid) as conn:
        rows = conn.execute(
            "SELECT purpose, notice_version, granted, created_at FROM consents WHERE user_id = %s ORDER BY id DESC LIMIT 100",
            (uid,),
        ).fetchall()
    return {
        "consents": [
            {"type": r[0], "policy_version": r[1], "granted": r[2], "created_at": r[3].isoformat()}
            for r in rows
        ]
    }


@router.post("/consents", dependencies=[Depends(rate_limit("consents_post", 20))])
def post_consent(req: ConsentRequest, uid: str = Depends(current_user)):
    return record_consent(req, uid)


@router.get("/account/export", dependencies=[Depends(rate_limit("acct_export", 5))])
def export_account(uid: str = Depends(current_user)):
    if get_pool() is None:
        return local_db.export_account(uid)
    with user_conn(uid) as conn:
        u = conn.execute("SELECT auth_method, email, phone_masked, created_at FROM app_users WHERE id = %s", (uid,)).fetchone()
        consents = conn.execute(
            "SELECT purpose, notice_version, granted, created_at FROM consents WHERE user_id = %s ORDER BY id DESC",
            (uid,),
        ).fetchall()
        scans = conn.execute(
            "SELECT type, risk, category, reasons, created_at FROM scans WHERE user_id = %s ORDER BY created_at DESC",
            (uid,),
        ).fetchall()
        reports = conn.execute(
            "SELECT target_type, target_hash, category, created_at FROM reports WHERE reporter_id = %s ORDER BY created_at DESC",
            (uid,),
        ).fetchall()
    return {
        "user": {
            "id": uid,
            "auth_method": u[0] if u else None,
            "email": u[1] if u else None,
            "phone_masked": u[2] if u else None,
            "created_at": u[3].isoformat() if u and u[3] else None,
        },
        "consents": [{"type": r[0], "policy_version": r[1], "granted": r[2], "created_at": r[3].isoformat()} for r in consents],
        "scans": [{"type": r[0], "risk": r[1], "category": r[2], "reasons": r[3], "created_at": r[4].isoformat()} for r in scans],
        "reports": [{"indicator_type": r[0], "indicator_hash": r[1], "category": r[2], "created_at": r[3].isoformat()} for r in reports],
    }


@router.delete("/account/delete", dependencies=[Depends(rate_limit("delete", 5))])
def delete_account(uid: str = Depends(current_user)):
    """Deletes the account plus its sessions, consents, scans, and reports (ON DELETE CASCADE)."""
    if get_pool() is None:
        local_db.delete_user(uid)
        return {"status": "deleted"}
    with user_conn(uid) as conn:
        conn.execute("SELECT delete_my_data()")
    return {"status": "deleted"}


@router.delete("/me", dependencies=[Depends(rate_limit("delete", 5))])
def delete_my_data(uid: str = Depends(current_user)):
    """Deletes the account plus its consents and reports (ON DELETE CASCADE)."""
    if get_pool() is None:
        local_db.delete_user(uid)
        return {"status": "deleted"}
    with user_conn(uid) as conn:
        conn.execute("SELECT delete_my_data()")
    return {"status": "deleted"}


@router.get("/config/helplines")
def helplines():
    return json.loads((ROOT / "backend" / "config" / "helplines.json").read_text(encoding="utf-8"))
