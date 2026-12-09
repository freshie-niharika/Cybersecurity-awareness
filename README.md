# ScamShield (working name)

Awareness-first PWA + API for scams common in India. Every verdict explains **why**, teaches the manipulation tactic,
and gives a "verify via official channel" step. It never says "safe": the lowest level is **Low = no red flags found, not a guarantee**.
It does not claim to match Chrome Safe Browsing or Truecaller on data scale.

## Status: all 7 phases built
| Phase | What | State |
|---|---|---|
| 1 | Skeleton, DB schema + RLS, Docker/Render config | done, schema syntax-checked only |
| 2 | Text + link analyzer (rules + optional LLM + optional Safe Browsing) | done, unit-tested |
| 3 | Frontend tabs: Check / Learn / Respond / Report, PWA shell | done, JS syntax-checked, **not run in a browser** |
| 4 | Live-call meter (consent, listening light, stop, typed fallback) | done, server side tested; **browser flow untested** |
| 5 | Security hardening | done, see below |
| 6 | Evaluation script + 217-item labeled set | done, see "Evaluation" |
| 7 | Report/reputation, OCR, QR, Hindi/Kannada toggle | done; **DB-backed parts untested against live Postgres** |

## v2 Architecture & Offline-First Update
- **Installable Offline-First PWA**: UI, 6-category Learn guides, grouped FAQs, Apex retrieval chatbot, Respond playbooks, Guest mode, Settings, and on-device JS analyzers (`frontend/analyzers.js`) for Link, QR (including `upi://pay` payment-intent warning), Text, OTP-language, Number format, Screenshot OCR, and best-effort static APK inspection work with **no internet**.
- **IndexedDB Local Storage (`frontend/db.js`)**: Stores scan metadata (never raw text/audio/images), offline queued reports (synced only when online + consented via `POST /reports/sync`), Apex local chat history, and preferences.
- **Auth & Guest Mode**:
  - `POST /auth/register`, `POST /auth/login` (Argon2id + strength rules), `POST /auth/otp/request`, `POST /auth/otp/verify` (6-digit HMAC-hashed OTP, 5-min TTL, max 3 attempts, 30s cooldown, single-use), `POST /auth/logout`, `GET /auth/me`.
  - **Guest Mode**: Local-only, no server account, no personal data sent; upgradeable to an account in the `Account` tab.
  - **Dev OTP SMS**: Set `SMS_PROVIDER=mock` in dev (prints OTP to server console). **TODO-VERIFY**: configure a real DLT/SMS gateway before production release.
- **Privacy & Consent Ledger**:
  - All optional permissions (`screen_capture`, `microphone`, `report_sharing`, `online_llm`) default to **OFF** and are logged via `/consents`.
  - Single-frame screen capture (`getDisplayMedia` → 1 frame → local OCR → stream stopped immediately).
  - Privacy Dashboard in `Settings` supports JSON export (`/account/export` + local IndexedDB), local wipe, and full account deletion (`/account/delete`).
  - Policies are marked `DRAFT: legal review required` (**TODO-VERIFY** DPDP Act wording).
- **Industrial Swiss Grid UI**: 4 WCAG AA themes (`dark-1`, `dark-2`, `light-1`, `light-2`) selectable in `Settings`, collapsible sidebar, and one-tap `"I'm being scammed now"` panic button.
- **Database Migration**: Apply `backend/db/migrations/001_v2_schema.sql` after `backend/db/schema.sql`.

## Setup
```bash
cp .env.example .env                       # set DB passwords, HASH_SALT, JWT_SECRET (openssl rand -hex 32)
docker compose up --build                  # API+PWA on :8000, Postgres on :5432
curl localhost:8000/health
```
Without Docker: create a Postgres DB, run `backend/db/schema.sql` as admin, create a **non-superuser** role
(see `docker/initdb/02-app-role.sh`), set `DATABASE_URL`, then `cd backend && pip install -r requirements.txt && uvicorn app.main:app`.
Tests: `cd backend && pytest` (set `TEST_DATABASE_URL` to also run the DB integration tests).
Evaluation: `cd backend && python ../eval/run_eval.py --show-errors`.
Retention job: `python scripts/purge_old_reports.py` daily (uses `ADMIN_DATABASE_URL`, `RETENTION_DAYS`).

## Environment variables
See `.env.example`. Secrets only come from env vars. In `ENV=production` the app refuses to start if `HASH_SALT`/`JWT_SECRET` are < 32 chars.
Optional integrations (each off when its key is empty): `SAFE_BROWSING_API_KEY`, `LLM_API_KEY`/`LLM_MODEL`, `STT_URL`/`STT_API_KEY`.

## How detection works
Rules run first (`analyzers/link_rules.py`, `text_rules.py`): shorteners, IP hosts, homoglyph/punycode, look-alike brand domains,
odd TLDs, no-HTTPS, `@` tricks, urgency, OTP/PIN requests, threats/"digital arrest", prizes, KYC/refund hooks, parcel, job, family-emergency, remote-access apps.
Their reasons are always shown. The optional LLM can only **raise** risk by one level, never lower it, and the message is passed as quoted data
with a strict JSON output (prompt-injection safe). Genuine "never share your OTP" warnings are recognised so they don't trigger the OTP rule.

## Security (Phase 5)
HTTPS redirect + HSTS in production; CSP and other headers; CORS allow-list; size limits (text, audio, body); audio magic-byte check;
per-IP rate limits; parameterized SQL only; non-root container; non-superuser DB role + RLS per user; Argon2id salted hashes for phone/link reports;
no raw messages stored; consent log; "Delete my data"; retention job; secrets only in env; screenshot images never leave the device.

## Privacy / DPDP notes
`frontend/privacy.html` is a **draft** (TODO-VERIFY legal review, age rule, grievance contact). Consent is requested per purpose
(analysis, live call, reporting) and logged server-side for the anonymous account.

## Evaluation (read before quoting any number)
`eval/dataset.tsv` has 217 labeled items (text + links, scam + genuine incl. bank alerts, OTP warnings, Hinglish/Hindi/Kannada). It is **synthetic
and written by the same author as the rules**, so scores are optimistic. Use it to catch regressions, **not** as real-world accuracy. Build a held-out set of
real, consented, anonymised messages before making any public claim. The script evaluates rules only (no network/LLM).

## Changes in this version
- Removed the "I'm being scammed right now" button. It floated over the Learn quiz and caught taps meant for the answers, which made Learn feel frozen. Help is now the **Respond** tab, with a one-tap **Call 1930** button.
- Learn tab: scams and quiz are on separate sub-tabs; the quiz shows progress and marks right/wrong answers.
- Service worker is now network-first (cache `ss-v2`), so new releases are never hidden by an old cached `app.js`.
- Message check: new rules for police/court impersonation + video calls, investment, utility cut-offs, loan fees, tax refunds, app downloads and sextortion. Text is Unicode-normalised so fancy-letter tricks (e.g. bold "KYC") no longer evade rules, and "congratulations" alone no longer flags.
- Result card: big verdict (Low/Medium/High), scam type, top 3 reasons, one clear "verify safely" step; extra detail is folded away.
- If the server cannot be reached, messages are still checked on the phone using `frontend/data/rules.json` (exported from the Python rules with `cd backend && python ../scripts/export_rules.py`; a test fails if it goes stale).
- Calmer, less crowded UI: bottom-tab icons, folded secondary sections, light and dark themes.

## Known limitations
- **Not browser-tested**: UI, OCR (Tesseract.js from jsDelivr; add SRI or self-host), QR (`BarcodeDetector` is not in all browsers), service worker, CSP vs. OCR workers.
- **Live call**: audio transcription needs a provider (`STT_URL`) or the browser's speech API (Chrome sends audio to its vendor's service, disclosed in the consent text). Noisy audio lowers accuracy. Voice-clone detection is text-pattern based, not audio forensics.
- **Shortened links are not expanded** (avoids SSRF risk); they are flagged as hidden-destination instead.
- **Encrypted columns**: by design nothing sensitive is stored (no message text, no raw numbers/links), so there are no columns to encrypt. If you later add some, add column encryption then.
- **Anonymous accounts are cheap to create**, so reputation can be gamed (brigading). Rate limits help; stronger identity (e.g. phone OTP) is a team decision.
- Rate limiter is in-process memory (use Redis / host limiter with multiple instances). Body-size check relies on `Content-Length`.
- Brand/official-domain lists, TLD list and regex rules are heuristics; **TODO-VERIFY** every list. A few genuine alerts (re-KYC reminders, short links) will be flagged Medium by design.
- Hindi/Kannada: UI nav, risk labels and card titles only; quiz and card bodies are English; **TODO-VERIFY** translations with native speakers.
- Helplines in `backend/config/helplines.json` are all **TODO-VERIFY before release** (Sanchar Saathi URL left blank).
- Hosting/auth provider choice (Render + own anonymous auth vs Supabase) is open; with Supabase, RLS should read JWT claims (`auth.uid()` already does there).
