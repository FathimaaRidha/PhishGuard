import re

# Reuse the existing URL analyzer
from .url_analyzer import analyze_url


# ============================================================
# PHISHING KEYWORDS
# ============================================================

PHISHING_KEYWORDS = [
    "verify",
    "verification",
    "account",
    "password",
    "login",
    "credential",
    "credentials",
    "suspended",
    "suspend",
    "urgent",
    "immediately",
    "security",
    "confirm",
    "confirmation",
    "click here",
    "update your account",
    "validate",
    "authentication",
]


# ============================================================
# URGENCY KEYWORDS
# ============================================================

URGENCY_KEYWORDS = [
    "urgent",
    "immediately",
    "right now",
    "as soon as possible",
    "within 24 hours",
    "within 48 hours",
    "act now",
    "final warning",
    "last warning",
    "limited time",
    "failure to act",
]


# ============================================================
# CREDENTIAL / SENSITIVE INFORMATION KEYWORDS
# ============================================================

CREDENTIAL_KEYWORDS = [
    "password",
    "username",
    "login",
    "pin",
    "otp",
    "one-time password",
    "security code",
    "credit card",
    "card number",
    "cvv",
    "bank account",
    "account number",
    "social security",
]


# ============================================================
# URL EXTRACTION
# ============================================================

def extract_urls(text):
    """
    Extract HTTP/HTTPS URLs from email text.
    """

    if not isinstance(text, str):
        return []

    url_pattern = r'https?://[^\s<>"\'\]\)]+'

    urls = re.findall(url_pattern, text)

    unique_urls = []

    for url in urls:

        # Remove punctuation accidentally captured after URL
        url = url.rstrip(".,!?;:")

        if url not in unique_urls:
            unique_urls.append(url)

    return unique_urls


# ============================================================
# KEYWORD DETECTION
# ============================================================

def find_keywords(text, keywords):

    text_lower = text.lower()

    found = []

    for keyword in keywords:

        if keyword.lower() in text_lower:
            found.append(keyword)

    return found


# ============================================================
# RISK CLASSIFICATION
# ============================================================

def classify_risk(score):

    if score >= 70:
        return "HIGH RISK"

    if score >= 30:
        return "SUSPICIOUS"

    return "SAFE"


# ============================================================
# EMAIL ANALYZER
# ============================================================

def analyze_email(sender="", subject="", body=""):

    sender = sender if isinstance(sender, str) else ""
    subject = subject if isinstance(subject, str) else ""
    body = body if isinstance(body, str) else ""

    # Combine email content
    full_text = f"{sender} {subject} {body}"

    score = 0

    indicators = []


    # ========================================================
    # 1. PHISHING LANGUAGE
    # ========================================================

    phishing_found = find_keywords(
        full_text,
        PHISHING_KEYWORDS
    )

    if phishing_found:

        score += 20

        indicators.append({
            "name": "Phishing-related language",
            "description": (
                "The email contains potentially suspicious "
                f"terms: {', '.join(phishing_found)}."
            ),
            "score": 20
        })


    # ========================================================
    # 2. URGENCY
    # ========================================================

    urgency_found = find_keywords(
        full_text,
        URGENCY_KEYWORDS
    )

    if urgency_found:

        score += 20

        indicators.append({
            "name": "Urgency language",
            "description": (
                "The email uses pressure or urgency "
                "to encourage the recipient to act quickly."
            ),
            "score": 20
        })


    # ========================================================
    # 3. CREDENTIAL REQUEST
    # ========================================================

    credential_found = find_keywords(
        full_text,
        CREDENTIAL_KEYWORDS
    )

    if credential_found:

        score += 10

        indicators.append({
            "name": "Credential or sensitive information request",
            "description": (
                "The email appears to request credentials "
                "or sensitive financial/security information."
            ),
            "score": 10
        })


    # ========================================================
    # 4. EXTRACT URLs
    # ========================================================

    extracted_urls = extract_urls(body)


    # ========================================================
    # 5. ANALYZE EVERY URL
    # ========================================================

    analyzed_urls = []

    for email_url in extracted_urls:

        try:

            url_result = analyze_url(email_url)

            analyzed_urls.append({
                "url": email_url,
                "analysis": url_result
            })

        except Exception as error:

            analyzed_urls.append({
                "url": email_url,
                "analysis": {
                    "error": str(error)
                }
            })


    # ========================================================
    # 6. CALCULATE URL RISK
    # ========================================================

    suspicious_url_count = 0
    high_risk_url_count = 0

    for item in analyzed_urls:

        analysis = item.get("analysis", {})

        risk = analysis.get("risk", {})

        url_score = risk.get("score", 0)

        if isinstance(url_score, (int, float)):

            if url_score >= 70:

                high_risk_url_count += 1

            elif url_score >= 30:

                suspicious_url_count += 1


    # ========================================================
    # 7. ADD URL RISK TO EMAIL SCORE
    # ========================================================

    if suspicious_url_count > 0:

        score += 15

        indicators.append({
            "name": "Suspicious link detected",
            "description": (
                "The email contains a URL that "
                "was identified as suspicious."
            ),
            "score": 15
        })


    if high_risk_url_count > 0:

        score += 30

        indicators.append({
            "name": "High-risk link detected",
            "description": (
                "The email contains a URL with "
                "high-risk characteristics."
            ),
            "score": 30
        })


    # Never exceed 100
    score = min(score, 100)


    # ========================================================
    # 8. CLASSIFICATION
    # ========================================================

    classification = classify_risk(score)


    # ========================================================
    # 9. RECOMMENDATION
    # ========================================================

    if classification == "HIGH RISK":

        recommendation = (
            "Do not click links or provide sensitive information. "
            "Verify the sender through an official channel."
        )

    elif classification == "SUSPICIOUS":

        recommendation = (
            "Proceed cautiously. Verify the sender and "
            "destination before interacting with this email."
        )

    else:

        recommendation = (
            "No major phishing indicators were detected. "
            "Continue to use normal security precautions."
        )


    # ========================================================
    # 10. FINAL RESPONSE
    # ========================================================

    return {

        "type": "email",

        "email": {
            "sender": sender,
            "subject": subject,
            "body_length": len(body)
        },

        "features": {

            "sender": sender,

            "subject": subject,

            "body_length": len(body),

            "phishing_keywords": phishing_found,

            "urgency_keywords": urgency_found,

            "credential_keywords": credential_found,

            "extracted_urls": extracted_urls,

            "url_count": len(extracted_urls)
        },

        # IMPORTANT:
        # Frontend should use result.links
        "links": analyzed_urls,

        "risk": {

            "classification": classification,

            "score": score,

            "indicators": indicators,

            "recommendation": recommendation
        }
    }
