# Changelog

All notable changes to ScamShield will be documented in this file.

## [Unreleased] - Critical Correction Pass
### Fixed
- **Authentication & Demo Account**: Dedicated [login.html](frontend/login.html) + [login.js](frontend/login.js) with real Argon2id + session auth, Guest preservation, and a clearly labelled Demo Account (`demo@scamshield.local` / `DemoUser123!`) seeded in `local_db.py` (never bypassing auth). Cleaned up `#account` in `index.html` to link to `login.html` when signed out.
- **Non-Money & Multilingual Scam Detection**: Expanded `backend/config/signals.json` & `frontend/data/signals.json` and `_combo_category` in `text_rules.py` / `analyzers.js` to catch non-money impersonation, digital arrest video-call coercion, tech support + AnyDesk, "new number" family-emergency setup, Hinglish utility disconnection, and Kannada Aadhaar/KYC link scams while keeping genuine alerts `Low`.
- **Complete Centralized Localization (`en` / `hi` / `kn`)**: Added `frontend/i18n.js` + `frontend/data/translations.json` translating navigation, `login.html`, Check/Learn/Respond/Report/FAQ/Settings/Account, error messages, detection verdict categories/verify steps, and Apex chatbot responses, cleanly separated from analyzed content language.
- **Functional Settings Page**: Wired Interface Language (`#settingsLang`), Appearance (`#themeSelect`), Notifications/Alerts (`#notifCallVibrate`, `#notifOfflineBanner`), Account Preferences, Consent Ledger, Privacy Dashboard, and Terms/Privacy Policy.

## [Unreleased] - Master Enhancement Pass
### Added & Refined
- **Cross-Channel Evidence Analysis (`POST /analyze/case` & `SSAnalyzers.analyzeCaseLocal`)**: Correlates message text, link/QR, caller phone number, and call transcript together with compounded risk scoring and `Cross-Check` sub-tab (`#p-case`).
- **Incident Timeline & Evidence Management**: Local IndexedDB `cases` store (`scamshield-local` v2) logging chronological cross-channel checks with clear/export support.
- **Identity & Impersonation Verification + Verdict Feedback**: Tailored caller/brand/safe-word verification guidance on impersonation results, plus `POST /analyze/feedback` (`Helpful` / `Report false alarm or miss`) stored in SQLite `feedback` table (no raw content).
- **Industrial Swiss Grid Palette Polish**: Default `dark-1` theme updated to graphite/charcoal (`#111317`, `#181B20`), off-white text (`#ECEFF4`), steel blue (`#4B83B8`), slate (`#9AA4B2`), and muted amber (`#D49A35`) accents with zero neon/gradients/glassmorphism.

## [Unreleased] - Bug-Fix Pass (Fixes A, B, C, D)
### Fixed
- **Fix A (Check Engine)**: Externalized signal-group keywords (English, Hinglish, Hindi, Kannada) to `backend/config/signals.json` & `frontend/data/signals.json`; added full input normalization (NFKC, zero-width strip, lowercase, space collapse, obfuscation map, spaced-letter collapse), signal-combination category rules, matched-text highlighting, genuine alert/OTP-delivery guard, visible empty-input errors, and `eval/holdout.tsv` + `backend/tests/test_fix_a.py`.
- **Fix B (Screenshot Pipeline)**: Bundled local Tesseract.js (`vendor/tesseract/*`), `eng`/`hin`/`kan` traineddata (`vendor/tessdata/*`), and `jsQR.min.js` for 100% offline OCR & QR decoding; added image preprocessing (EXIF auto-orientation, scaling, grayscale/contrast, optional threshold), OCR confidence display, automatic Fix A analysis on extracted text, and `"Could not read text from this image"` guard.
- **Fix C (Apex Floating Widget)**: Moved Apex from the sidebar tab to a floating bottom-right corner button (`#apexFab`) and collapsible corner drawer (`#apexWidget`) accessible from any screen.
- **Fix D (Separate Sign-in Page & SQLite Fallback)**: Added standalone `frontend/login.html` + `frontend/login.js` and `backend/app/local_db.py` SQLite fallback when `DATABASE_URL` is unset so Email+Password and Phone+OTP work out of the box without Postgres.

## [Unreleased] - Phases 4–9 (Learn/FAQ/Apex, Detection Matrix, Privacy Dashboard, Swiss Grid Themes, APK/Call, Eval/Hardening)
### Added
- **Phase 4**:
  - `frontend/data/scams.json`: 6 numbered categories preserving exact user-provided scam wording, with `what_it_is`, `how_it_works`, `red_flags`, `what_to_do`, and `detection_status` (`Detectable` / `Partial` / `Awareness-only`).
  - `frontend/data/faq.json`: Grouped searchable FAQs (`Using the app`, `Privacy & Data`, `Understanding Scams`, `After a Scam`).
  - `frontend/apex.js`: Offline retrieval-based Apex chatbot grounded strictly in bundled JSONs, with panic-phrase routing to `Respond`, tab-navigation actions, and deletable local history.
- **Phase 5**:
  - `frontend/analyzers.js`: On-device JS analyzers for Links, QR (`upi://pay` payment-intent warning), Phone Numbers (`Partial`, format + community count, `TODO-VERIFY`), and Screenshot "verify in your bank app" checklist.
  - `backend/app/analyzers/text_rules.py` & `frontend/data/rules.json`: Added `loan_harassment` and `cyber_kidnapping` rules.
  - `backend/app/routers/report.py`: Added `GET /reputation/check`.
- **Phase 6**:
  - `backend/app/routers/account.py`: Added `GET/POST /consents`, `GET /account/export`, `DELETE /account/delete`.
  - `frontend/app.js` & `frontend/index.html`: Single-frame `getDisplayMedia` screen capture -> local OCR -> immediate stream stop; Privacy Dashboard, consent toggles (all default OFF), and draft Terms & Privacy Policy (`DRAFT: legal review required`, `TODO-VERIFY` DPDP Act wording).
- **Phase 7**:
  - `frontend/style.css`: Industrial Swiss Grid layout with square corners, 1px hairline rules, grotesque sans + monospace labels, and 4 WCAG AA themes (`dark-1`, `dark-2`, `light-1`, `light-2`).
- **Phase 8**:
  - `frontend/analyzers.js`, `frontend/index.html`, `frontend/app.js`: Best-effort static `.apk` inspector (never executed; lure filenames + ZIP/AndroidManifest permission strings) and offline live-call fallback + explicit no-voice-clone-detection safe-word guidance.
- **Phase 9**:
  - `eval/dataset.tsv` & `eval/run_eval.py`: Expanded dataset (244 labeled items) with QR/UPI, code-mixed Hindi/Kannada/English, loan harassment, and call scenarios; per-modality reporting (`ALL`, `TEXT`, `LINK`, `QR`, `CALL`).
  - `backend/tests/test_v2.py`, `frontend/sw.js` (`ss-v4`), `README.md`, and `CHANGELOG.md`.

## [Unreleased] - Phase 3 (Offline PWA & IndexedDB Local Storage)
### Added
- `frontend/db.js`: IndexedDB wrapper (`scamshield-local`) with stores for `scans` (metadata only, no raw content), `report_queue`, `apex_history`, and `prefs`, plus `exportAll()` and `clearAll()`.
- `backend/app/routers/report.py`, `backend/app/schemas.py`: Added `POST /reports/sync` for batch-syncing consented offline reports (up to 50 per request), and updated consent check to accept `report_sharing` or `reporting`.
- `frontend/sw.js`: Updated cache to `ss-v3`, added `db.js` to precached shell, and added offline navigation fallback to `index.html`.
- `frontend/app.js`: Wired scan metadata logging, offline report queueing + automatic online sync when consented, and full IndexedDB wipe on data deletion.

## [Unreleased] - Phase 2 (Auth, Guest Mode & Sidebar Shell)
### Added
- `backend/app/routers/auth.py`: Added `/auth/register`, `/auth/login`, `/auth/otp/request`, `/auth/otp/verify`, `/auth/logout`, `/auth/me` with Argon2id password hashing + strength validation, 6-digit HMAC-hashed OTPs (5-min expiry, max 3 attempts, 30s cooldown, single use, dev console mock SMS with `TODO-VERIFY`), generic error messages, rate limiting, and session revocation.
- `backend/db/migrations/001_v2_schema.sql`: Added `SECURITY DEFINER` auth helper functions (`auth_lookup_email`, `auth_create_otp`, `auth_verify_otp`, `auth_session_valid`).
- `frontend/index.html`, `frontend/style.css`, `frontend/app.js`: Replaced bottom nav with responsive collapsible sidebar (`Check`, `Learn`, `Respond`, `Report`, `Apex`, `FAQ`, `Settings`, `Account`), one-tap panic button (`I'm being scammed now`), `ONLINE`/`OFFLINE` badge, first-launch Auth Gate modal, and Account tab with Email+Password, Phone+OTP, and Guest mode (with upgrade path).

## [Unreleased] - Phase 1 (Inspection, Plan & Migrations)
### Added
- `backend/db/migrations/001_v2_schema.sql`: Non-destructive schema migration adding email/password and phone/OTP auth columns to `app_users`, `otp_challenges`, `sessions`, `policy_versions`, `scans` (metadata only, no raw content), `reputation` aggregate table + trigger, expanded `consents` types, RLS policies, and `purge_expired_auth_and_scans` retention function.
- `CHANGELOG.md`: Initialized project changelog.
