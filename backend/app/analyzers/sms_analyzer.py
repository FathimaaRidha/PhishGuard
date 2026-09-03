import re

from .url_analyzer import analyze_url


# ============================================================
# SMS PHISHING ANALYZER
# ============================================================

URGENCY_KEYWORDS = [
    "urgent",
    "urgently",
    "immediately",
    "asap",
    "act now",
    "action required",
    "last chance",
    "final warning",
    "expires today",
    "within 24 hours",
    "respond now",
    "verify now",
    "confirm now",
]

CREDENTIAL_KEYWORDS = [
    "password",
    "passcode",
    "otp",
    "one time password",
    "verification code",
    "pin",
    "cvv",
    "card number",
    "bank account",
    "account number",
    "login",
    "log in",
    "username",
    "credentials",
    "verify your account",
    "confirm your account",
    "update your account",
]

SCAM_KEYWORDS = [
    "you have won",
    "winner",
    "prize",
    "lottery",
    "reward",
    "claim now",
    "free gift",
    "cash prize",
    "refund",
    "tax refund",
    "government grant",
    "investment opportunity",
    "double your money",
]

MONEY_KEYWORDS = [
    "payment",
    "pay",
    "transfer",
    "money",
    "refund",
    "fee",
    "invoice",
    "bank",
    "credit card",
    "debit card",
]

ACCOUNT_THREAT_KEYWORDS = [
    "account suspended",
    "account blocked",
    "account locked",
    "account disabled",
    "account will be closed",
    "account compromised",
    "unauthorized access",
    "suspicious activity",
    "security alert",
    "security warning",
]

URL_PATTERN = re.compile(
    r"https?://[^\s<>\"]+",
    re.IGNORECASE
)


# ============================================================
# HELPERS
# ============================================================

def _find_matches(text, keywords):
    """
    Return keywords found in the text.

    Matching is case-insensitive and avoids returning
    duplicate keywords.
    """
    text_lower = text.lower()

    matches = []

    for keyword in keywords:
        if keyword.lower() in text_lower:
            matches.append(keyword)

    return matches


def _extract_urls(text):
    """
    Extract HTTP/HTTPS URLs from the SMS.
    """
    urls = URL_PATTERN.findall(text)

    cleaned_urls = []

    for url in urls:
        # Remove common punctuation attached to a URL
        url = url.rstrip(".,!?;:)]}\"'")

        if url not in cleaned_urls:
            cleaned_urls.append(url)

    return cleaned_urls


def _classify(score):
    """
    Convert numerical score into a risk classification.
    """
    if score >= 81:
        return "CRITICAL"

    if score >= 61:
        return "HIGH RISK"

    if score >= 41:
        return "SUSPICIOUS"

    if score >= 21:
        return "LOW RISK"

    return "LIKELY SAFE"


def _recommendation(classification):
    """
    Return a user-friendly recommendation.
    """
    if classification == "CRITICAL":
        return (
            "Do not respond, click links, or provide sensitive information. "
            "This message contains multiple strong phishing indicators."
        )

    if classification == "HIGH RISK":
        return (
            "Do not click links or provide passwords, OTPs, banking details, "
            "or other sensitive information. Verify the sender independently."
        )

    if classification == "SUSPICIOUS":
        return (
            "Treat this message with caution. Do not click links or provide "
            "sensitive information until the sender and request are verified."
        )

    if classification == "LOW RISK":
        return (
            "Some unusual characteristics were detected. Verify the message "
            "before taking action."
        )

    return (
        "No major phishing indicators were detected, but remain cautious "
        "with unexpected messages and links."
    )


# ============================================================
# MAIN ANALYZER
# ============================================================

def analyze_sms(message):
    """
    Analyze an SMS/text message for phishing and social-engineering
    indicators.

    The analyzer checks:

    - Urgency / pressure
    - Credential requests
    - Scam language
    - Money-related language
    - Account threats
    - URLs
    - Suspicious URL characteristics
    - Combinations of social-engineering signals
    """

    if not isinstance(message, str):
        raise ValueError("SMS message must be a string")

    message = message.strip()

    if not message:
        raise ValueError("SMS message cannot be empty")

    # --------------------------------------------------------
    # Extract URLs
    # --------------------------------------------------------

    urls = _extract_urls(message)

    # --------------------------------------------------------
    # Detect message-level indicators
    # --------------------------------------------------------

    urgency_matches = _find_matches(
        message,
        URGENCY_KEYWORDS
    )

    credential_matches = _find_matches(
        message,
        CREDENTIAL_KEYWORDS
    )

    scam_matches = _find_matches(
        message,
        SCAM_KEYWORDS
    )

    money_matches = _find_matches(
        message,
        MONEY_KEYWORDS
    )

    account_threat_matches = _find_matches(
        message,
        ACCOUNT_THREAT_KEYWORDS
    )

    # --------------------------------------------------------
    # Analyze extracted URLs
    # --------------------------------------------------------

    analyzed_urls = []

    for url in urls:
        try:
            result = analyze_url(url)

            analyzed_urls.append({
                "url": url,
                "features": result.get("features", {}),
                "risk": result.get("risk", {})
            })

        except Exception as error:
            analyzed_urls.append({
                "url": url,
                "error": str(error)
            })

    # --------------------------------------------------------
    # Calculate score
    # --------------------------------------------------------

    score = 0
    indicators = []

    # ========================================================
    # 1. URGENCY / PRESSURE
    # ========================================================

    if urgency_matches:
        urgency_score = min(
            15,
            5 + (len(urgency_matches) * 2)
        )

        score += urgency_score

        indicators.append({
            "name": "Urgency or pressure language",
            "description": (
                "The message uses language designed to pressure "
                "the recipient into acting quickly."
            ),
            "matches": urgency_matches,
            "score": urgency_score
        })

    # ========================================================
    # 2. CREDENTIAL / SENSITIVE INFORMATION
    # ========================================================

    if credential_matches:
        credential_score = min(
            18,
            6 + (len(credential_matches) * 2)
        )

        score += credential_score

        indicators.append({
            "name": "Credential or sensitive-information request",
            "description": (
                "The message references passwords, OTPs, PINs, "
                "verification codes, login details, banking information, "
                "or other sensitive information."
            ),
            "matches": credential_matches,
            "score": credential_score
        })

    # ========================================================
    # 3. ACCOUNT THREAT
    # ========================================================

    if account_threat_matches:
        account_score = min(
            15,
            7 + (len(account_threat_matches) * 2)
        )

        score += account_score

        indicators.append({
            "name": "Account threat or security alert",
            "description": (
                "The message claims that an account is suspended, "
                "blocked, compromised, or under suspicious activity."
            ),
            "matches": account_threat_matches,
            "score": account_score
        })

    # ========================================================
    # 4. SCAM / REWARD LANGUAGE
    # ========================================================

    if scam_matches:
        scam_score = min(
            20,
            8 + (len(scam_matches) * 3)
        )

        score += scam_score

        indicators.append({
            "name": "Scam or reward language",
            "description": (
                "The message contains language commonly associated "
                "with prize, reward, refund, lottery, or financial scams."
            ),
            "matches": scam_matches,
            "score": scam_score
        })

    # ========================================================
    # 5. MONEY / PAYMENT LANGUAGE
    # ========================================================

    if money_matches:
        money_score = min(
            10,
            3 + (len(money_matches) * 2)
        )

        score += money_score

        indicators.append({
            "name": "Financial language",
            "description": (
                "The message references money, payments, banking, "
                "cards, transfers, refunds, or financial transactions."
            ),
            "matches": money_matches,
            "score": money_score
        })

    # ========================================================
    # 6. URL PRESENT
    # ========================================================

    if urls:
        indicators.append({
            "name": "Link present in message",
            "description": (
                "The message contains a clickable web link. "
                "Unexpected links in SMS messages can be used "
                "for phishing or malware delivery."
            ),
            "score": 5
        })

        score += 5

    # ========================================================
    # 7. SOCIAL ENGINEERING + URL
    # ========================================================

    if urls and (
        urgency_matches
        or credential_matches
        or account_threat_matches
        or scam_matches
        or money_matches
    ):
        score += 15

        indicators.append({
            "name": "Link combined with social engineering",
            "description": (
                "The message combines a web link with urgency, "
                "account threats, financial language, sensitive "
                "information requests, or scam language."
            ),
            "score": 15
        })

    # ========================================================
    # 8. URL RISK CONTRIBUTION
    # ========================================================

    suspicious_url_count = 0
    high_risk_url_count = 0

    for analyzed in analyzed_urls:

        risk = analyzed.get("risk", {})

        url_score = risk.get("score", 0)

        if isinstance(url_score, (int, float)):
            # Do not add the complete URL score.
            # Cap its contribution so that message-level signals
            # and URL signals remain balanced.
            url_contribution = min(20, int(url_score))

            if url_contribution > 0:
                score += url_contribution

            if url_score >= 41:
                suspicious_url_count += 1

            if url_score >= 61:
                high_risk_url_count += 1

    # ========================================================
    # 9. STRONG COMBINATION BONUSES
    # ========================================================

    # Urgency + credentials
    if urgency_matches and credential_matches:
        score += 8

        indicators.append({
            "name": "Urgency combined with sensitive-information request",
            "description": (
                "The message pressures the recipient while also "
                "requesting or referencing sensitive information."
            ),
            "score": 8
        })

    # Account threat + credentials
    if account_threat_matches and credential_matches:
        score += 8

        indicators.append({
            "name": "Account threat combined with credential request",
            "description": (
                "The message uses an account/security threat while "
                "also requesting or referencing sensitive information."
            ),
            "score": 8
        })

    # URL + credentials
    if urls and credential_matches:
        score += 8

        indicators.append({
            "name": "Link combined with credential-related language",
            "description": (
                "The message contains a link alongside login, "
                "verification, banking, or other sensitive-information language."
            ),
            "score": 8
        })

    # URL + account threat
    if urls and account_threat_matches:
        score += 8

        indicators.append({
            "name": "Link combined with account threat",
            "description": (
                "The message uses an account/security threat together "
                "with a web link."
            ),
            "score": 8
        })

    # ========================================================
    # 10. SUSPICIOUS URL BONUS
    # ========================================================

    if suspicious_url_count:
        score += min(
            10,
            suspicious_url_count * 5
        )

        indicators.append({
            "name": "Suspicious URL detected",
            "description": (
                "One or more links in the message contain "
                "characteristics associated with risky websites."
            ),
            "score": min(
                10,
                suspicious_url_count * 5
            )
        })

    if high_risk_url_count:
        score += min(
            15,
            high_risk_url_count * 8
        )

        indicators.append({
            "name": "High-risk URL detected",
            "description": (
                "One or more links in the message have strong "
                "phishing-related characteristics."
            ),
            "score": min(
                15,
                high_risk_url_count * 8
            )
        })

    # ========================================================
    # LIMIT SCORE
    # ========================================================

    score = max(
        0,
        min(100, int(score))
    )

    classification = _classify(score)

    # ========================================================
    # FINAL RESULT
    # ========================================================

    return {
        "message": message,

        "urls": urls,

        "analyzed_urls": analyzed_urls,

        "features": {
            "message_length": len(message),
            "url_count": len(urls),

            "urgency_keywords": urgency_matches,

            "credential_keywords": credential_matches,

            "scam_keywords": scam_matches,

            "money_keywords": money_matches,

            "account_threat_keywords": account_threat_matches
        },

        "risk": {
            "score": score,
            "classification": classification,
            "indicators": indicators,
            "recommendation": _recommendation(classification)
        }
    }