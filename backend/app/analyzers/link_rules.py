"""Rule-based link scoring. Every rule returns a human-readable reason.
Lists below are HEURISTICS, not authoritative. TODO-VERIFY all official domains before release."""
import ipaddress, re
from urllib.parse import urlsplit
from .types import *

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rebrand.ly", "shorturl.at",
              "tiny.cc", "ow.ly", "rb.gy", "t.ly", "s.id", "v.gd", "bitly.com"}
BENIGN_SHORTENERS = {"youtu.be", "amzn.to", "g.co"}  # company-run shorteners. TODO-VERIFY
ODD_TLDS = {"xyz", "top", "click", "icu", "vip", "buzz", "cfd", "sbs", "rest", "monster", "tk", "ml", "ga",
            "cf", "gq", "cc", "support", "work", "loan", "bid", "cyou", "quest", "zip", "mov"}
MULTI_SUFFIX = {"co.in", "gov.in", "nic.in", "org.in", "net.in", "ac.in", "res.in", "firm.in"}
PATH_WORDS = re.compile(r"login|verify|update|kyc|secure|refund|claim|reward|otp|banking", re.I)

# brand -> (host tokens, official registered domains)  TODO-VERIFY every entry
BRANDS = {
    "SBI": (("sbi",), {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"}),
    "HDFC Bank": (("hdfc",), {"hdfcbank.com"}),
    "ICICI Bank": (("icici",), {"icicibank.com"}),
    "Axis Bank": (("axisbank",), {"axisbank.com"}),
    "Kotak": (("kotak",), {"kotak.com"}),
    "Paytm": (("paytm",), {"paytm.com"}),
    "PhonePe": (("phonepe",), {"phonepe.com"}),
    "Google Pay": (("gpay", "googlepay"), {"google.com", "pay.google.com"}),
    "Amazon": (("amazon",), {"amazon.in", "amazon.com", "amazonaws.com"}),
    "Flipkart": (("flipkart",), {"flipkart.com"}),
    "IRCTC": (("irctc",), {"irctc.co.in"}),
    "India Post": (("indiapost",), {"indiapost.gov.in"}),
    "NPCI": (("npci",), {"npci.org.in"}),
    "UIDAI / Aadhaar": (("uidai", "aadhaar", "aadhar"), {"uidai.gov.in"}),
    "Income Tax": (("incometax",), {"incometax.gov.in", "incometaxindia.gov.in"}),
    "EPFO": (("epfo", "epfindia"), {"epfindia.gov.in", "epfo.gov.in"}),
}
_HG = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "$": "s"})


def deglyph(s: str) -> str:
    """Undo common look-alike swaps (0->o, 1->l, rn->m ...) so 'amaz0n' matches 'amazon'."""
    return s.translate(_HG).replace("rn", "m").replace("vv", "w")


def registered_domain(host: str) -> str:
    labels = host.split(".")
    n = 3 if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_SUFFIX else 2
    return ".".join(labels[-n:])


def _lev(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def analyze_link(url: str):
    """Returns (findings, info). Raises ValueError on unusable input."""
    raw = url.strip()
    if not raw or any(c in raw for c in ("\n", "\r", " ")):
        raise ValueError("Enter one link without spaces")
    had_scheme = "://" in raw or raw.lower().startswith(("javascript:", "data:", "intent:"))
    parts = urlsplit(raw if had_scheme else "http://" + raw)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https"):
        return [Finding(3, f"Uses an unusual link type ('{scheme}:') that is not a normal web page.", C_PHISH, "Deception")], {"host": host}
    if not host or ("." not in host and not host.isdigit()):
        raise ValueError("Enter a valid link")

    F, reg = [], registered_domain(host)
    if scheme == "http" and had_scheme:
        F.append(Finding(2, "Not using HTTPS, so the connection is not encrypted. Genuine banks and shops always use HTTPS.", C_PHISH, "Deception"))
    # IP-address host (incl. decimal-style 3232235777)
    try:
        ipaddress.ip_address(host); is_ip = True
    except ValueError:
        is_ip = host.isdigit()
    if is_ip:
        F.append(Finding(4, "The address is a raw number (IP), not a named website. Real services use their own domain name.", C_PHISH, "Deception"))
    if "@" in parts.netloc or "%40" in parts.netloc.lower():
        F.append(Finding(4, "Contains '@' before the real address. Everything before '@' is ignored by the browser, a trick to make a fake link look official.", C_PHISH, "Deception"))
    if host in SHORTENERS:
        F.append(Finding(3, "A shortened link hides where it really goes, so you can't judge it before opening.", C_PHISH, "Concealment"))
    if any(ord(c) > 127 for c in host) or "xn--" in host:
        F.append(Finding(4, "The domain uses special/international characters that can imitate letters of a real brand (homoglyph trick).", C_BRAND, "Impersonation"))
    tld = host.rsplit(".", 1)[-1]
    if tld in ODD_TLDS and not is_ip:
        F.append(Finding(3, f"The '.{tld}' ending is cheap and very common on scam sites (not proof by itself).", C_PHISH, "Deception"))

    host_words = re.split(r"[-.]+", host)
    lure_words = {"prize", "winner", "lucky", "reward", "gift", "cashback", "claim", "refund", "kyc", "login", "verify", "facebook", "bank"}
    matched_lures = sorted(lure_words.intersection(host_words))
    if matched_lures:
        F.append(Finding(3, "The domain name contains scam-lure words: " + ", ".join(matched_lures) + ".", C_PHISH, "Deception"))

    # Brand impersonation
    norm = deglyph(host)
    brand_hit = None
    for name, (tokens, official) in BRANDS.items():
        if reg in official or host.endswith(tuple("." + o for o in official)):
            continue
        for tok in tokens:
            if re.search(r"(^|[-.])" + re.escape(tok), norm):
                swapped = tok not in host
                msg = (f"Looks like {name} but the real domain is '{reg}', not an official {name} domain."
                       + (" It also uses look-alike characters (like 0 for o)." if swapped else ""))
                brand_hit = Finding(5, msg, C_BRAND, "Impersonation")
                break
        if brand_hit:
            break
        label = reg.split(".")[0]
        for off in official:
            ol = off.split(".")[0]
            if len(ol) >= 5 and label != ol and _lev(label, ol) <= 1:
                brand_hit = Finding(5, f"'{reg}' is one character away from {name}'s real domain '{off}' (typosquatting).", C_BRAND, "Impersonation")
                break
        if brand_hit:
            break
    if brand_hit:
        F.append(brand_hit)

    if host.count("-") >= 3:
        F.append(Finding(1, "Many hyphens in the domain, typical of made-up look-alike names.", C_PHISH, "Deception"))
    if len(host.split(".")) >= 5:
        F.append(Finding(1, "Very long chain of sub-domains, often used to hide the real site name.", C_PHISH, "Deception"))
    if len(raw) > 100:
        F.append(Finding(1, "Unusually long link.", C_PHISH, "Concealment"))
    if F and PATH_WORDS.search(parts.path + parts.query):
        F.append(Finding(1, "Asks you to log in / verify / claim something, a common phishing pattern.", C_PHISH, "Credential harvesting"))

    info = {"host": host, "registered": reg}
    if not F:
        for name, (_, official) in BRANDS.items():
            if reg in official:
                F.append(Finding(0, f"Note: the domain '{reg}' is on our list of {name}'s official domains. Still, make sure YOU opened it, not a message.", None))
                break
        if host in BENIGN_SHORTENERS:
            F.append(Finding(0, "Note: this is a company-run short-link service, but the destination is still hidden.", None))
    return F, info
