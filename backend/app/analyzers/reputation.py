"""Optional external reputation: Google Safe Browsing v4. Key from env.
PRIVACY: the checked URL is sent to Google. 'No match' NEVER means safe."""
from typing import Optional
import httpx
from ..config import settings


def safe_browsing_match(url: str) -> Optional[bool]:
    """True = listed, False = not listed, None = lookup not configured / failed."""
    if not settings.safe_browsing_api_key:
        return None
    body = {"client": {"clientId": "scamshield", "clientVersion": "0.1"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}}
    try:
        r = httpx.post("https://safebrowsing.googleapis.com/v4/threatMatches:find",
                       params={"key": settings.safe_browsing_api_key}, json=body, timeout=4)
        r.raise_for_status()
        return bool(r.json().get("matches"))
    except Exception:
        return None  # never log: the exception text can contain the key
