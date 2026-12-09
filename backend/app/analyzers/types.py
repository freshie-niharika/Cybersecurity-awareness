from dataclasses import dataclass
from typing import Optional

# Category names (shown to users)
C_ARREST = "Digital arrest / authority impersonation"
C_KYC = "KYC / UPI refund / account-block fraud"
C_OTP = "OTP / PIN fraud"
C_JOB = "Fake job / task scam"
C_PARCEL = "Parcel / courier scam"
C_VOICE = "Family emergency / voice-clone scam"
C_LOTTERY = "Lottery / prize scam"
C_REMOTE = "Remote-access app scam"
C_PHISH = "Suspicious link (possible phishing)"
C_BRAND = "Brand impersonation (possible phishing)"
C_INVEST = "Investment / trading scam"
C_UTIL = "Utility bill / disconnection scam"
C_LOAN = "Loan / advance-fee scam"
C_SEXT = "Blackmail / sextortion"
C_NONE = "No known scam pattern found"


@dataclass
class Finding:
    weight: int                 # 0 = informational note only
    reason: str                 # plain-language WHY, shown to the user
    category: Optional[str] = None
    tactic: str = ""
