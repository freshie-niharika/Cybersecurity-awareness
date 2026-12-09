"""Rule-based SMS / message / call-transcript scoring.
Each rule carries a plain-language reason. Patterns are heuristics (English, Hinglish, Hindi, Kannada).
TODO-VERIFY: have native Hindi and Kannada speakers review the non-English patterns."""
import re
import unicodedata
from .types import *
from . import link_rules

I = re.IGNORECASE
# (id, regex, weight, category, tactic, reason)
RULES = [
    ("digital_arrest", r"digital[\s-]*arrest|डिजिटल\s*अरेस्ट|ಡಿಜಿಟಲ್\s*ಅರೆಸ್ಟ್", 6, C_ARREST, "Fear + authority",
     "Mentions a 'digital arrest'. No Indian agency arrests or investigates anyone over a phone or video call."),
    ("arrest_threat", r"\b(arrest(ed)?|warrant|cbi|narcotics|ncb|money[\s-]*laundering|enforcement directorate|customs (officer|department)|cyber ?crime (branch|police)|supreme court|fir (has been |is )?(registered|filed))\b|गिरफ्तार|गिरफ़्तार|ಬಂಧ", 4, C_ARREST, "Fear + authority",
     "Invokes police, CBI, customs or courts and threatens arrest to frighten you into obeying."),
    ("legal_action", r"\b(legal action|court case|police complaint|case (will be|has been|is|was|been) (filed|registered|lodged))\b", 2, C_ARREST, "Fear + authority",
     "Threatens legal action. Pressure like this is a classic scare tactic."),
    ("safe_account", r"\b(safe|secure|rbi|supervision|verification)\s+account\b|transfer\b[^.\n]{0,60}\b(for verification|to (the )?(rbi|court|supreme court))", 6, C_ARREST, "Fear + authority",
     "Asks you to move money to a 'safe' or 'verification' account. No genuine authority ever asks for this."),
    ("otp_request", r"\b(share|send|tell|give|provide|read(?: out)?|forward|reply with|enter|submit)\b[^.\n]{0,35}\b(otp|pin|cvv|password|passcode|mpin|upi pin)\b|\botp\b[^.\n]{0,20}\b(bhej|bata|batao|bhejo|dijiye|batayein|share kar)|ओटीपी[^.\n]{0,20}(बता|भेज|शेयर)|ಒಟಿಪಿ[^.\n]{0,20}(ಹೇಳಿ|ಕಳುಹಿಸ|ಹಂಚಿಕೊಳ್ಳ)", 4, C_OTP, "Credential harvesting",
     "Asks you to share an OTP/PIN/password. Banks and agencies never ask for these."),
    ("upi_pin_receive", r"(enter|put|type)[^.\n]{0,20}upi pin[^.\n]{0,40}(receive|credit|refund|get)|collect request|approve[^.\n]{0,20}request[^.\n]{0,30}(refund|receive)", 5, C_KYC, "Credential harvesting",
     "You never need your UPI PIN to RECEIVE money. Entering it or approving a 'collect request' sends money OUT."),
    ("kyc_update", r"\b(kyc|pan|aadhaar|aadhar)\b[^.\n]{0,50}\b(update|updat\w+|expire[sd]?|verify|verification|pending|mandatory|suspend\w*)\b|केवाईसी|ಕೆವೈಸಿ", 3, C_KYC, "Fear + urgency",
     "Says your KYC/PAN/Aadhaar needs urgent updating, a common hook for phishing links and fake apps."),
    ("account_block", r"\b(account|card|sim|upi|wallet|number|a/c)\b[^.\n]{0,50}\b(block(ed)?|suspend(ed)?|deactivat\w+|clos(ed|ure)|freez\w+|frozen|disconnect\w*)\b|(खाता|अकाउंट|सिम)[^.\n]{0,20}(बंद|ब्लॉक)|(khata|account|sim)\s+(band|block|suspend)\s+ho|ಬ್ಲಾಕ್", 3, C_KYC, "Fear + urgency",
     "Threatens that your account/SIM/card will be blocked, pushing you to act without thinking."),
    ("refund_hook", r"\b(refund|cashback|reversal)\b[^.\n]{0,60}\b(click|link|apk|app|claim|approve)\b", 3, C_KYC, "Greed + urgency",
     "Offers a refund/cashback that you must click or approve, a typical bait."),
    ("prize", r"\b(you (have )?won|congrat\w*[^.\n]{0,40}\b(won|selected|winner|prize|reward|lucky|cashback|gift|iphone)\b|you (have been|are|were) (selected|chosen)|free (iphone|recharge|laptop|gift|data)|claim (your|the) (prize|gift|reward|cashback)|lucky (draw|winner|customer)|lottery|kbc|prize|gift card|reward points?[^.\n]{0,30}(expire|worth|redeem))\b|लॉटरी|इनाम|ಲಾಟರಿ|ಬಹುಮಾನ", 4, C_LOTTERY, "Greed",
     "Claims you won a prize/lottery you never entered. Genuine prizes never require you to pay or share details first."),
    ("advance_fee", r"\b(processing|registration|clearance|customs|release|delivery|insurance|gst|tax) (fee|charge|deposit)s?\b|\bsecurity deposit\b|\bpay\b[^.\n]{0,25}\bto (claim|receive|release|unlock)\b", 3, None, "Advance-fee",
     "Asks for a fee before you can receive money/goods/a job. Paying up front is the core of advance-fee fraud."),
    ("job", r"\b(work from home|part[- ]time job|task[- ]based|like (and )?(subscribe )?(videos?|youtube)|earn [₹rs.\s]*\d[\d,]*\s*(per day|daily|/day)|daily (income|payout)|telegram (group|channel)|hiring (urgent|now))\b", 3, C_JOB, "Greed",
     "Offers easy money for simple tasks or from home. Unsolicited job offers like this are a known scam model."),
    ("parcel", r"\b(parcel|package|courier|consignment|shipment|fedex|dhl|blue ?dart|india post)\b[^.\n]{0,80}\b(held|stuck|seized|returned|customs|incomplete address|redeliver|reschedule|illegal|contraband|drugs|passport|unclaimed)\b", 3, C_PARCEL, "Fear + urgency",
     "Mentions a parcel that is held/seized/needs action. Scammers use fake courier problems to extract money or data."),
    ("family_emergency", r"\b(i am|i'm|im) in (trouble|an accident|police custody|jail|hospital)\b|\bthis is my new number\b|\bnew number\b[^.\n]{0,20}(save|whatsapp)|\bdon'?t tell (anyone|mom|dad|papa|mummy|mama)\b|\b(send|transfer)\b[^.\n]{0,15}(money|₹|rs\.?|inr)[^.\n]{0,25}(urgent|now|immediately|asap)", 4, C_VOICE, "Trust (fake relative)",
     "Sounds like a relative/friend in sudden trouble needing money fast. Voices can be cloned, so call them back on their known number."),
    ("remote_access", r"\b(anydesk|teamviewer|quick ?support|rustdesk|screen ?shar\w+|install[^.\n]{0,25}(apk|app)|\.apk)\b", 4, C_REMOTE, "Control of your device",
     "Asks you to install an app or share your screen, which can hand over control of your phone/bank apps."),
    ("secrecy", r"\b(don'?t|do not) (tell|inform|disconnect|hang up)\b|\bstay on (the )?(video )?call\b|\bkeep (this )?(confidential|secret)\b|\bdo not (contact|speak to) (anyone|family)\b", 3, None, "Isolation / secrecy",
     "Tells you to stay on the line or keep it secret. Scammers isolate victims so nobody can talk them out of it."),
    ("urgency", r"\b(urgent(ly)?|immediately|right now|within \d+\s*(hours?|hrs?|minutes?|mins?)|last chance|expires? (today|tonight)|act now|today only|asap|turant|jaldi|24 ghante)\b|तुरंत|अभी|जल्दी|24 घंटे|ತಕ್ಷಣ|ಈಗಲೇ", 2, None, "Urgency",
     "Creates time pressure. Scammers rush you so you skip verifying."),
    ("callback_number", r"\b(call|whatsapp|contact|dial)\b[^.\n]{0,25}(\+?91[\s-]?)?[6-9]\d{9}\b", 2, None, "Redirect to scammer",
     "Asks you to call/WhatsApp a personal mobile number instead of an official helpline."),
    ("authority_claim", r"\b(we are from|this is|calling from|speaking from|i am (an? )?(officer|inspector|sub[- ]?inspector)|officer from)\b[^.\n]{0,30}\b(police|cbi|ncb|customs|trai|rbi|income tax|enforcement|cyber ?cell|cyber ?crime|court|narcotics)\b", 4, C_ARREST, "Fear + authority",
     "Claims to be from the police, a court or a government agency. Real agencies do not contact you like this to demand action or money."),
    ("case_against_you", r"\b(case|fir|complaint|warrant|notice)\b[^.\n]{0,40}\b(against|in) (you|your)\b|\byour (aadhaar|aadhar|sim|pan|mobile number|number|parcel|account)\b[^.\n]{0,40}\b(misused|used in|linked to|involved in|illegal|money[\s-]*laundering|fraud)\b", 4, C_ARREST, "Fear + authority",
     "Says a case or illegal activity is linked to you or your Aadhaar/SIM/account. This is the usual opening of an impersonation scam."),
    ("video_call_pressure", r"\b(skype|zoom|google meet|video call)\b[^.\n]{0,30}\b(join|now|immediately|verification)\b|\bjoin\b[^.\n]{0,25}\b(skype|zoom|video) call\b", 3, C_ARREST, "Isolation / secrecy",
     "Pushes you onto a video call. Genuine agencies never 'verify' or question you over Skype, Zoom or WhatsApp video."),
    ("investment", r"\bguaranteed (returns?|profits?|income)\b|\b\d{2,3}\s?% (returns?|profits?)\b|\bdouble your (money|investment)\b|\b(crypto|forex|stock|trading|ipo|bitcoin)\b[^.\n]{0,60}\b(guaranteed|assured|sure[- ]shot|risk[- ]free)\b|\b(vip|premium) (group|tips|signals)\b|\b(whatsapp|telegram) group\b[^.\n]{0,50}\b(invest\w*|profits?|returns?|trading|stocks?)\b|\binvest(ing)?\b[^.\n]{0,40}\b(guaranteed|assured)\b", 6, C_INVEST, "Greed",
     "Promises guaranteed or very high returns. No real investment can guarantee profit, and this is how most investment scams start."),
    ("utility_cut", r"\b(electricity|power|gas|water|broadband|fastag|dth|postpaid|mobile|jio|airtel|bsnl)\b[^.\n]{0,60}\b(disconnect\w*|cut|deactivat\w+|barred|terminat\w+|suspend\w*)\b|\b(bill|payment)\b[^.\n]{0,30}\b(unpaid|overdue|pending)\b[^.\n]{0,60}\b(tonight|today|disconnect\w*|cut)\b", 4, C_UTIL, "Fear + urgency",
     "Threatens to cut your electricity, gas, phone or FASTag today unless you act. Utilities send written notices; they do not threaten same-night cuts by SMS."),
    ("loan_offer", r"\b(loan|credit limit)\b[^.\n]{0,40}\b(approved|sanctioned|pre-?approved|disbursed)\b|\binstant loan\b|\bloan without (documents|cibil|kyc)\b", 3, C_LOAN, "Greed",
     "Says a loan is already approved that you did not apply for. Scammers then ask for a 'processing fee' before sending anything."),
    ("tax_refund", r"\b(income tax|it dept|itr|tds|gst)\b[^.\n]{0,40}\brefund\b|\brefund\b[^.\n]{0,40}\b(income tax|itr)\b", 4, C_KYC, "Greed + urgency",
     "Claims an income-tax or GST refund is waiting. Refunds are only credited to your registered account; you never need to enter bank details via a message."),
    ("download_link", r"\b(download|install)\b[^.\n]{0,40}\b(from (this |the |below )?link|via (this )?link|using (this |the )?link)\b|\bclick\b[^.\n]{0,25}\b(to )?(download|install)\b|\bapp\b[^.\n]{0,25}\bfrom (the |this )?link\b", 3, C_REMOTE, "Control of your device",
     "Asks you to download an app from a link. Apps sent in messages can read your SMS and OTPs and empty your bank account."),
    ("sextortion", r"\b(nude|private|intimate|obscene)\b[^.\n]{0,30}\b(video|videos|photos?|pics?|recording)\b[^.\n]{0,50}\b(viral|leak\w*|share|post|send to (your )?(family|friends|contacts))\b|\bpay\b[^.\n]{0,30}\bor (i|we) (will|shall) (leak|share|post|send)\b|\b(i|we) (have|recorded) your (video|screen ?recording)\b", 6, C_SEXT, "Fear + shame",
     "Threatens to leak private photos or videos unless you pay. Do not pay: payments never end it. Save the evidence and report it."),
    ("loan_harassment", r"\b(morphed|nude) (photo|pic|image)s?\b[^.\n]{0,40}\b(contact list|contacts|family|friends)\b|\brepay\b[^.\n]{0,30}\b(or|else)\b[^.\n]{0,30}\b(send to (your )?contacts|shame|viral)\b", 5, C_LOAN, "Fear + shame",
     "Uses loan-app harassment or contact-list blackmail language. Do not pay extortion demands; preserve screenshots and report to 1930."),
    ("cyber_kidnapping", r"\b(don'?t|do not) (leave|go out|tell)[^.\n]{0,30}\b(kidnap|abduct|ransom|hostage)\b|\b(pay|transfer) ransom\b|\bisolate yourself\b", 5, C_ARREST, "Fear + isolation",
     "Contains isolation or ransom/kidnapping extortion cues. Contact family directly using a pre-agreed safe word or call 112."),
]
COMPILED = [(i, re.compile(p, I), w, c, t, r) for i, p, w, c, t, r in RULES]

# Genuine alerts typically WARN users. Strip such phrases before looking for OTP requests.
ADVISORY = re.compile(r"\b(do not|don'?t|never|dont|kisi ko na)\b[^.\n]{0,25}\b(share|disclose|give|tell|batayein|batayen)\b[^.\n]{0,40}", I)
TXN_ALERT = re.compile(r"\b(debited|credited|a/c|txn|transaction)\b[^.\n]{0,80}\b(avl\.? ?bal|balance|ref(erence)? no)\b", I)
URL_RE = re.compile(
    r"(?<![@\w.-])((?:https?://|www\.)[^\s<>\"']+|(?:[a-z0-9-]+\.)+(?:com|in|xyz|top|click|link|info|site|online|vip|icu|cc|me|ly|net|org|shop|cfd|sbs)(?:/[^\s<>\"']*)?)(?![\w@-])", I)
PHONE_RE = re.compile(r"(?<!\d)(?:\+?91[\s-]?)?([6-9]\d{9})(?!\d)")


def extract_urls(text: str, limit: int = 3):
    seen = []
    for m in URL_RE.finditer(text):
        u = m.group(1).rstrip(".,);]")
        if u not in seen:
            seen.append(u)
    return seen[:limit]


_ZW = re.compile("[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")


def normalize(text: str) -> str:
    """Defeat cheap evasion: fancy Unicode letters (bold/italic 'KYC'), zero-width characters, curly quotes."""
    t = unicodedata.normalize("NFKC", text)
    t = _ZW.sub("", t)
    return t.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')


def analyze_text(text: str):
    """Returns list[Finding]. `text` is treated purely as data."""
    F = []
    text = normalize(text)
    advisory = ADVISORY.search(text) is not None
    scan_otp = ADVISORY.sub(" ", text)  # warnings like 'never share your OTP' must not count as a request
    for rid, rx, w, cat, tac, reason in COMPILED:
        if rx.search(scan_otp if rid == "otp_request" else text):
            F.append(Finding(w, reason, cat, tac))
    if advisory and not any(f.category == C_OTP for f in F):
        F.append(Finding(0, "Note: the message warns you NOT to share OTP/PIN, which genuine alerts do. Scammers can copy this wording, so still verify.", None))
    if TXN_ALERT.search(text):
        F.append(Finding(0, "Note: reads like a normal transaction alert. Check the amount in your own banking app, not via any link here.", None))

    # Links inside the message go through the link rules (capped so one URL can't dominate)
    link_total = 0
    urls = extract_urls(text)
    if urls:
        F.append(Finding(1, "Contains a link. Scam messages push you to tap links instead of using the official app/site.", C_PHISH, "Redirect to scammer"))
    for u in urls:
        try:
            lf, info = link_rules.analyze_link(u)
        except ValueError:
            continue
        for f in lf:
            if f.weight > 0 and link_total < 6:
                take = min(f.weight, 6 - link_total)
                link_total += take
                F.append(Finding(take, f"Link '{info.get('host','')}': {f.reason}", f.category, f.tactic))
    return F
