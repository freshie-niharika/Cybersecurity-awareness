"""Retention job: delete reports older than RETENTION_DAYS. Run daily (cron / host scheduler).
Uses ADMIN_DATABASE_URL (superuser) because purge_old_reports() is not callable by the app role."""
import os, sys
import psycopg

url = os.environ.get("ADMIN_DATABASE_URL")
days = int(os.environ.get("RETENTION_DAYS", "180"))
if not url:
    sys.exit("ADMIN_DATABASE_URL not set")
with psycopg.connect(url) as conn:
    n = conn.execute("SELECT purge_old_reports(%s)", (days,)).fetchone()[0]
print(f"Purged {n} reports older than {days} days")
