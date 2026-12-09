"""Hybrid detector: rules (fast, explainable) + optional model (context).
Rules' reasons are ALWAYS shown. The model can only raise risk, by at most one level."""
from collections import defaultdict
from typing import List, Optional
from ..schemas import AnalysisResult, Risk
from ..config import settings
from .types import *
from . import link_rules, text_rules, reputation, llm
from .. import db, security

LEVEL = {Risk.low: 0, Risk.medium: 1, Risk.high: 2, Risk.critical: 3}
BY_LEVEL = {0: Risk.low, 1: Risk.medium, 2: Risk.high, 3: Risk.critical}
OFFICIAL_BANK = ("Don't use any link or number in the message. Open your bank's official app, or call the number printed on your card "
                 "or on the bank's official website, and ask whether this is real.")
VERIFY = {
    C_ARREST: "Hang up. No police, CBI or court action happens over a call or video call, and no one needs money moved to a 'safe account'. "
              "Call your local police station or the national cyber-crime helpline (see Respond tab) yourself, and talk to a family member.",
    C_KYC: OFFICIAL_BANK, C_OTP: OFFICIAL_BANK, C_BRAND: OFFICIAL_BANK + " Type the official website address yourself.",
    C_JOB: "Check the company on its official website and contact it through details you find yourself. Never pay to get a job or 'unlock' task earnings.",
    C_PARCEL: "Check the parcel only on the courier's official app/site using your own tracking number. Don't pay fees via a link.",
    C_VOICE: "Call the person back on the number you already have, or ask a question only they could answer, before sending any money.",
    C_LOTTERY: "If you never entered a draw, you haven't won. Don't pay fees or share details. Verify only through the organisation's official website.",
    C_REMOTE: "Do not install the app or share your screen. Real support never needs control of your phone. Uninstall it if already done and see the Respond tab.",
    C_PHISH: "Don't open the link. Go to the organisation's official app or type its website address yourself.",
    C_INVEST: "Don't join the group or send money. No real investment guarantees returns. Check any firm on the SEBI website (sebi.gov.in) and use only SEBI-registered apps and brokers.",
    C_UTIL: "Don't call the number in the message. Check your bill in the utility's official app or website, or call the number printed on your last bill.",
    C_LOAN: "A real lender never asks for a fee before paying out a loan. Check the lender is RBI-registered and use only its official app or branch.",
    C_SEXT: "Do not pay and do not reply. Take screenshots, block the account, and report it on the national cyber-crime portal or helpline 1930 (see Respond tab). You are the victim, not at fault.",
    C_NONE: "No red flags were found, but that is not a guarantee. If it asks for money, OTPs or urgent action, confirm through the organisation's official app or website, not through this message.",
}


def risk_from_total(total: int) -> Risk:
    return Risk.critical if total >= 12 else Risk.high if total >= 5 else Risk.medium if total >= 3 else Risk.low


def build(findings: List[Finding], *, final: Optional[Risk] = None, model_note: Optional[str] = None,
          extra_conf: str = "", llm_cat: str = "", detection_status: str = "Detectable") -> AnalysisResult:
    scored = [f for f in findings if f.weight > 0]
    total = sum(f.weight for f in scored)
    risk = final or risk_from_total(total)
    cats = defaultdict(int)
    for f in scored:
        if f.category:
            cats[f.category] += f.weight
    category = max(cats, key=cats.get) if cats else (llm_cat if risk != Risk.low and llm_cat else C_NONE)
    tactic = max(scored, key=lambda f: f.weight).tactic if scored else "None detected"
    if not scored and risk != Risk.low:
        tactic = "Context-based (see notes)"
    reasons = [f.reason for f in sorted(findings, key=lambda f: -f.weight)] or ["No known scam patterns matched."]
    conf = {Risk.low: "Low means our rules found no known red flags. It is NOT a guarantee: new scams and short or unusual messages can slip through.",
            Risk.medium: "Some warning signs, but genuine alerts can look like this too. Verify before you act.",
            Risk.high: "Several strong scam signs. This is an automated estimate, not proof. Still verify through the official channel.",
            Risk.critical: "Critical coercion pattern detected. Stop communicating, do not pay or share credentials, and preserve evidence."}[risk]
    score = min(100, total * 10)
    score = {Risk.low: min(score, 29), Risk.medium: max(30, min(score, 69)),
             Risk.high: max(70, min(score, 89)), Risk.critical: max(90, score)}[risk]
    return AnalysisResult(risk=risk, score=score,
                          category=category, manipulation_tactic=tactic, reasons=reasons, model_notes=model_note,
                          confidence_note=(conf + " " + extra_conf).strip(), verify_step=VERIFY.get(category, VERIFY[C_NONE]),
                          detection_status=detection_status)


def _rep_findings(kind: str, normalized_values: List[str]) -> List[Finding]:
    """Independent-reporter reputation from the DB (hashed lookup)."""
    out = []
    for v in normalized_values:
        try:
            n = db.report_count(kind, security.hash_target(kind, v))
        except Exception:
            n = None
        if n and n >= settings.reputation_high_at:
            out.append(Finding(6, f"{n} independent users have reported this {kind} as a scam.", C_PHISH, "Community reports"))
        elif n and n >= settings.reputation_medium_at:
            out.append(Finding(3, f"{n} independent users have reported this {kind} as a scam.", C_PHISH, "Community reports"))
        elif n:
            out.append(Finding(0, f"Note: {n} user(s) have reported this {kind}. Too few to be conclusive.", None))
    return out


def analyze_link(url: str, *, use_external: bool = True) -> AnalysisResult:
    findings, info = link_rules.analyze_link(url)
    conf = ""
    if use_external:
        match = reputation.safe_browsing_match(url)
        if match:
            findings.append(Finding(8, "Listed by Google Safe Browsing as dangerous (phishing/malware).", C_PHISH, "Known bad link"))
        elif match is False:
            conf = "Google Safe Browsing had no listing for this link. That does NOT make it safe: new scam links appear faster than lists update."
        try:
            findings += _rep_findings("link", [security.normalize_url(url)])
        except ValueError:
            pass
    return build(findings, extra_conf=conf)


def analyze_text(text: str, lang: Optional[str] = None, *, use_external: bool = True) -> AnalysisResult:
    findings = text_rules.analyze_text(text)
    if use_external:
        phones = list(dict.fromkeys(text_rules.PHONE_RE.findall(text)))[:2]
        findings += _rep_findings("phone", phones)
    base = risk_from_total(sum(f.weight for f in findings if f.weight > 0))
    verdict = llm.classify(text) if use_external else None
    if not verdict:
        return build(findings, extra_conf="Context model: not used (rules only)." if use_external else "")
    final = BY_LEVEL[max(LEVEL[base], min(LEVEL[Risk(verdict["risk"])], LEVEL[base] + 1))]  # can raise, never lower
    return build(findings, final=final, model_note=verdict["note"] or None, llm_cat=verdict["category"],
                 extra_conf="A context model also reviewed this message; it can only raise the risk level, never lower it.")


def analyze_call(transcript: str) -> AnalysisResult:
    """Rules-only on the rolling transcript (fast enough to run every few seconds)."""
    return build(text_rules.analyze_text(transcript))


def analyze_case(
    *,
    text: Optional[str] = None,
    url: Optional[str] = None,
    phone: Optional[str] = None,
    call_transcript: Optional[str] = None,
    lang: Optional[str] = None,
) -> dict:
    """Cross-channel evidence correlation across message, link/QR, phone number, and call transcript."""
    findings: List[Finding] = []
    channels: List[str] = []
    flagged_channels = 0

    if text and text.strip():
        channels.append("message")
        tf = text_rules.analyze_text(text)
        if any(f.weight > 0 for f in tf):
            flagged_channels += 1
        findings.extend(tf)

    if url and url.strip():
        channels.append("link")
        if url.strip().lower().startswith("upi://pay"):
            flagged_channels += 1
            findings.append(Finding(6, "[QR/UPI] Payment-intent QR/link: scanning means you PAY, not receive.", C_KYC, "Deception"))
        else:
            lf, _ = link_rules.analyze_link(url.strip())
            if any(f.weight > 0 for f in lf):
                flagged_channels += 1
            findings.extend(lf)

    if call_transcript and call_transcript.strip():
        channels.append("call")
        cf = text_rules.analyze_text(call_transcript)
        if any(f.weight > 0 for f in cf):
            flagged_channels += 1
        findings.extend(cf)

    if phone and phone.strip():
        channels.append("phone")
        cleaned = phone.strip().replace(" ", "").replace("-", "")
        if cleaned.startswith("+") and not cleaned.startswith("+91"):
            flagged_channels += 1
            findings.append(Finding(3, "[NUMBER] International prefix outside +91 claiming local authority/support is a common spoofing cue.", C_ARREST, "Impersonation"))
        try:
            norm_p = security.normalize_phone(cleaned)
            rep = _rep_findings("phone", [norm_p])
            if any(f.weight > 0 for f in rep):
                flagged_channels += 1
            findings.extend(rep)
        except ValueError:
            pass

    if not channels:
        raise ValueError("Provide at least one piece of evidence (message, link, phone, or call transcript).")

    if flagged_channels >= 2:
        findings.append(Finding(3, f"Cross-channel correlation: {flagged_channels} independent channels show risk signals together.", None, "Multi-channel attack"))

    res = build(findings, extra_conf=f"Cross-channel check across: {', '.join(channels)}.")
    return {
        **res.model_dump(),
        "channels_checked": channels,
        "flagged_channels": flagged_channels,
        "detection_status": "Detectable",
    }
