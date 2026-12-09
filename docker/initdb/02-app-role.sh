#!/bin/sh
# Creates the NON-superuser role the API uses, so row-level security is actually enforced.
set -e
psql -v ON_ERROR_STOP=1 -v pw="$APP_DB_PASSWORD" --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
CREATE ROLE scam_app LOGIN PASSWORD :'pw' NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO scam_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO scam_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO scam_app;
GRANT USAGE ON SCHEMA auth TO scam_app;
SQL
