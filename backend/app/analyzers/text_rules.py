"""Signal-based SMS / message / call-transcript scoring.
Keyword lists live in backend/config/signals.json (never hardcoded).
Patterns cover English, transliterated Hinglish, Hindi, and Kannada.
TODO-VERIFY: have native Hindi and Kannada speakers review the non-English patterns."""
import json
import re
import unicodedata
from pathlib import Path
from typing import Dict, List, Set

from .types import *
from . import link_rules

I = re.IGNORECASE
_SIGNALS_PATH = Path(__file__).resolve().parents[2] / "config" / "signals.json"
_CFG = json.loads(_SIGNALS_PATH.read_text(encoding="utf-8"))

_OBF_MAP: Dict[str, str] = _CFG.get("obfuscation_map", {})
_SPACED_WORDS: List[str] = _CFG.get("spaced_words", [])
_SPACED_RES = [
    (w, re.compile(r"(?<![a-z0-9])" + r"[\s.\-_]*".join(list(w)) + r"(?![a-z0-9])", I))
    for w in _SPACED_WORDS
]

# Compile signal groups from JSON
SIGNAL_GROUPS: Dict[str, dict] = {}
for gname, gdata in _CFG.get("signals", {}).items():
    SIGNAL_GROUPS[gname] = {
        "weight": int(gdata["weight"]),
        "tactic": gdata["tactic"],
        "label": gdata["label"],
        "patterns": [re.compile(p, I) for p in gdata["patterns"]],
    }

ADVISORY = re.compile(_CFG["advisory_pattern"], I)
TXN_ALERT = re.compile(_CFG["txn_alert_pattern"], I)
OTP_DELIVERY = re.compile(_CFG["otp_delivery_pattern"], I)

URL_RE = re.compile(
    r"(?<![@\w.-])((?:https?://|www\.)[^\s<>\"']+|(?:[a-z0-9-]+\.)+(?:com|in|xyz|top|click|link|info|site|online|vip|icu|cc|me|ly|net|org|shop|cfd|sbs)(?:/[^\s<>\"']*)?)(?![\w@-])",
    I,
)
PHONE_RE = re.compile(r"(?<!\d)(?:\+?91[\s-]?)?([6-9]\d{9})(?!\d)")

_ZW = re.compile("[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_WS = re.compile(r"\s+")
_WORD_WITH_OBF = re.compile(r"[a-z0-9$@]+")

# Legacy compatibility exports (used by scripts/export_rules.py & tests)
RULES = [
    (g.lower(), gdata["patterns"][0].pattern, gdata["weight"], C_NONE, gdata["tactic"], gdata["label"])
    for g, gdata in SIGNAL_GROUPS.items() if gdata["patterns"]
]
COMPILED = [(i, re.compile(p, I), w, c, t, r) for i, p, w, c, t, r in RULES]


def extract_urls(text: str, limit: int = 3) -> List[str]:
    seen = []
    for m in URL_RE.finditer(text):
        u = m.group(1).rstrip(".,);]")
        if u not in seen:
            seen.append(u)
    return seen[:limit]


def _deobfuscate_token(tok: str) -> str:
    # Only de-obfuscate tokens that contain at least one letter (keeps pure numbers like 5000 intact)
    if not any("a" <= ch <= "z" for ch in tok):
        return tok
    return "".join(_OBF_MAP.get(ch, ch) for ch in tok)


def normalize(text: str) -> str:
    """Normalize text: NFKC, strip zero-width, lowercase, collapse spaces, deobfuscate leetspeak & spaced words."""
    t = unicodedata.normalize("NFKC", text)
    t = _ZW.sub("", t)
    t = t.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    t = t.lower()
    t = _WS.sub(" ", t).strip()
    # Collapse spaced/dotted words like 'k.y.c' or 'o t p'
    for word, rx in _SPACED_RES:
        t = rx.sub(word, t)
    # Deobfuscate mixed alphanumeric/symbol tokens (e.g. '0tp' -> 'otp', 'b1ock' -> 'block')
    t = _WORD_WITH_OBF.sub(lambda m: _deobfuscate_token(m.group(0)), t)
    return t


def _combo_category(groups: Set[str], norm_text: str) -> str:
    """Derive primary scam category from signal-group combinations."""
    if "AUTHORITY" in groups and "THREAT" in groups and ("SECRECY" in groups or "MONEY_ASK" in groups):
        return C_ARREST
    if "PARCEL" in groups and ("AUTHORITY" in groups or "MONEY_ASK" in groups or "URGENCY" in groups or "THREAT" in groups):
        return C_PARCEL
    if "FAMILY_EMERGENCY" in groups:
        return C_VOICE
    if "MONEY_ASK" in groups and "TASK_JOB" in groups:
        return C_JOB
    if "LOAN_HARASSMENT" in groups:
        return C_LOAN
    if "INVESTMENT" in groups:
        return C_INVEST
    if "REMOTE_ACCESS" in groups and re.search(r"\b(anydesk|teamviewer|quick ?support|rustdesk|screen ?shar|\.apk)\b", norm_text):
        return C_REMOTE
    if "PRIZE" in groups:
        return C_LOTTERY
    if ("THREAT" in groups or "AUTHORITY" in groups) and ("URGENCY" in groups or "LINK" in groups or "CONTACT_ASK" in groups or "CREDENTIAL" in groups or "REMOTE_ACCESS" in groups):
        if re.search(r"\b(electricity|power|gas|water|broadband|fastag|dth|bijli|bescom|msedcl)\b", norm_text):
            return C_UTIL
        if re.search(r"\b(kyc|pan|aadhaar|aadhar|account|a/c|khata|sim|card|upi|refund|tax|itr|gst)\b|ಕೆವೈಸಿ|ಆಧಾರ್|केवाईसी|आधार", norm_text):
            return C_KYC
        return C_ARREST if "AUTHORITY" in groups else C_KYC
    if "REMOTE_ACCESS" in groups:
        return C_REMOTE
    if "CREDENTIAL" in groups:
        return C_OTP
    if "TASK_JOB" in groups:
        return C_JOB
    if "PARCEL" in groups:
        return C_PARCEL
    if "LINK" in groups:
        return C_PHISH
    if "THREAT" in groups:
        return C_SEXT if re.search(r"\b(nude|private|intimate|morphed)\b", norm_text) else C_ARREST
    return C_NONE


def analyze_text(text: str) -> List[Finding]:
    """Signal-based weighted scoring + combination classification. `text` is treated purely as data."""
    if not text or not text.strip():
        raise ValueError("Enter a message to check")

    # Extract URLs before leetspeak/spaced-word normalization so URLs stay intact
    raw_clean = unicodedata.normalize("NFKC", _ZW.sub("", text)).strip()
    urls = extract_urls(raw_clean)

    norm = normalize(text)
    advisory = ADVISORY.search(norm) is not None
    scan_cred = ADVISORY.sub(" ", norm)  # genuine 'never share OTP' warnings must not count as credential requests

    matched_groups: Set[str] = set()
    F: List[Finding] = []

    for gname, gdata in SIGNAL_GROUPS.items():
        target = scan_cred if gname == "CREDENTIAL" else norm
        hits: List[str] = []
        for rx in gdata["patterns"]:
            for m in rx.finditer(target):
                s = m.group(0).strip()
                if s and s not in hits:
                    hits.append(s)
                if len(hits) >= 2:
                    break
            if len(hits) >= 2:
                break
        if hits:
            matched_groups.add(gname)
            hl = ", ".join(f'"{h}"' for h in hits[:2])
            F.append(Finding(gdata["weight"], f"[{gname}] {gdata['label']} (Matched: {hl})", None, gdata["tactic"]))

    # Links inside the message go through link_rules (capped so one URL doesn't dominate)
    link_total = 0
    if urls:
        matched_groups.add("LINK")
        F.append(Finding(1, f'[LINK] Contains a link (Matched: "{urls[0][:60]}"). Verify via the official app instead.', C_PHISH, "Redirect to scammer"))
    for u in urls:
        try:
            lf, _ = link_rules.analyze_link(u)
        except ValueError:
            continue
        for f in lf:
            if f.weight > 0 and link_total < 6:
                add = min(f.weight, 6 - link_total)
                link_total += add
                F.append(Finding(add, f.reason, f.category, f.tactic))

    # Signal-combination category & bonus
    combo_cat = _combo_category(matched_groups, norm)
    if len(matched_groups) >= 2:
        F.append(Finding(2, f"Multiple scam signals combined ({', '.join(sorted(matched_groups))}).", combo_cat, "Multi-signal coercion"))

    # Assign combo category to scored findings that had category=None
    for f in F:
        if f.weight > 0 and f.category is None:
            f.category = combo_cat

    # Genuine transactional / OTP-delivery advisory guard
    is_genuine_info = (
        (TXN_ALERT.search(norm) or OTP_DELIVERY.search(norm) or
         re.search(r"\b(otp|pin|cvv|password|mpin)\b", norm))
        and advisory
        and "CREDENTIAL" not in matched_groups
    )
    scam_core = matched_groups - {"URGENCY", "CONTACT_ASK"}
    if is_genuine_info:
        # Keep informational notes, zero out accidental urgency/contact weights
        F = [Finding(0, f.reason, None, f.tactic) for f in F]
    if advisory and "CREDENTIAL" not in matched_groups:
        F.append(Finding(0, "Note: the message warns you NOT to share OTP/PIN, which genuine alerts do. Still verify in your official app.", None))
    if TXN_ALERT.search(norm):
        F.append(Finding(0, "Note: reads like a transaction alert. Confirm the amount in your own banking app, not via links here.", None))

    return F
