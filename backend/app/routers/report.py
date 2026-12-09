"""Report a number or link. Only a salted Argon2 hash is stored, never the raw value."""
from fastapi import APIRouter, Depends, HTTPException
from ..db import get_pool, user_conn
from .. import local_db
from ..schemas import ReportRequest, ReportSyncRequest
from ..security import current_user, hash_target, normalize_phone, normalize_url, rate_limit

router = APIRouter(tags=["report"])


def _has_reporting_consent(conn) -> bool:
    row = conn.execute(
        "SELECT granted FROM consents WHERE purpose IN ('reporting','report_sharing') ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return bool(row and row[0])


@router.post("/report", dependencies=[Depends(rate_limit("report", 10))])
def report(req: ReportRequest, uid: str = Depends(current_user)):
    try:
        norm = normalize_phone(req.target) if req.target_type == "phone" else normalize_url(req.target)
    except ValueError as e:
        raise HTTPException(422, str(e))
    h = hash_target(req.target_type, norm)
    if get_pool() is None:
        if not local_db.has_reporting_consent(uid):
            raise HTTPException(403, "Reporting consent required")
        local_db.insert_report(uid, req.target_type, h, req.category)
        n = local_db.report_count(req.target_type, h)
        return {"status": "recorded", "independent_reports": n,
                "note": "Thank you. Your report stores only an irreversible hash, not the number or link itself."}
    with user_conn(uid) as conn:
        if not _has_reporting_consent(conn):
            raise HTTPException(403, "Reporting consent required")
        # One report per user per target (UNIQUE), so the count reflects INDEPENDENT reporters.
        conn.execute(
            "INSERT INTO reports (reporter_id, target_type, target_hash, category) VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING",
            (uid, req.target_type, h, req.category),
        )
        n = conn.execute("SELECT report_count(%s,%s)", (req.target_type, h)).fetchone()[0]
    return {"status": "recorded", "independent_reports": n,
            "note": "Thank you. Your report stores only an irreversible hash, not the number or link itself."}


@router.post("/reports/sync", dependencies=[Depends(rate_limit("report_sync", 10))])
def sync_reports(req: ReportSyncRequest, uid: str = Depends(current_user)):
    synced = 0
    skipped = 0
    if get_pool() is None:
        if not local_db.has_reporting_consent(uid):
            raise HTTPException(403, "Reporting consent required")
        for item in req.items:
            try:
                norm = normalize_phone(item.target) if item.target_type == "phone" else normalize_url(item.target)
            except ValueError:
                skipped += 1
                continue
            local_db.insert_report(uid, item.target_type, hash_target(item.target_type, norm), item.category)
            synced += 1
        return {"status": "synced", "synced": synced, "skipped": skipped}
    with user_conn(uid) as conn:
        if not _has_reporting_consent(conn):
            raise HTTPException(403, "Reporting consent required")
        for item in req.items:
            try:
                norm = normalize_phone(item.target) if item.target_type == "phone" else normalize_url(item.target)
            except ValueError:
                skipped += 1
                continue
            h = hash_target(item.target_type, norm)
            conn.execute(
                "INSERT INTO reports (reporter_id, target_type, target_hash, category) VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                (uid, item.target_type, h, item.category),
            )
            synced += 1
    return {"status": "synced", "synced": synced, "skipped": skipped}


@router.get("/reputation/check", dependencies=[Depends(rate_limit("rep_check", 30))])
def check_reputation(target_type: str, target: str):
    """Check independent-reporter count for a phone or link (hashed on server, never stored)."""
    if target_type not in ("phone", "link") or len(target) < 3 or len(target) > 2048:
        raise HTTPException(422, "Invalid target")
    try:
        norm = normalize_phone(target) if target_type == "phone" else normalize_url(target)
    except ValueError as e:
        raise HTTPException(422, str(e))
    h = hash_target(target_type, norm)
    from ..db import report_count
    n = report_count(target_type, h)
    return {"independent_reports": n or 0, "note": "Community report count only; not a verification of identity."}
