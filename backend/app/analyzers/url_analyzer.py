from urllib.parse import urlparse
import re


# ============================================================
# CONFIGURATION
# ============================================================

SUSPICIOUS_KEYWORDS = [
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "account",
    "update",
    "secure",
    "security",
    "password",
    "credential",
    "confirm",
    "bank",
    "wallet",
    "payment",
    "invoice",
    "refund",
    "unlock",
    "suspend",
    "suspended",
    "recover",
    "reset",
]

# Higher-risk words when they appear in a URL.
HIGH_RISK_KEYWORDS = [
    "verify-account",
    "verify-account-now",
    "account-verification",
    "secure-login",
    "confirm-account",
    "password-reset",
    "account-suspended",
    "payment-verification",
    "wallet-verification",
]

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
}


KNOWN_BRANDS = [
    "paypal",
    "microsoft",
    "google",
    "facebook",
    "instagram",
    "apple",
    "amazon",
    "netflix",
    "linkedin",
    "whatsapp",
    "youtube",
    "github",
    "steam",
    "discord",
]


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def is_ip_address(host):
    """
    Check whether hostname is an IPv4 address.
    """

    if not host:
        return False

    ipv4_pattern = (
        r"^(25[0-5]|2[0-4][0-9]|"
        r"1[0-9]{2}|[1-9]?[0-9])(\."
        r"(25[0-5]|2[0-4][0-9]|"
        r"1[0-9]{2}|[1-9]?[0-9])){3}$"
    )

    return bool(re.match(ipv4_pattern, host))


def count_subdomains(host):
    """
    Count estimated subdomains.

    example.com
        -> 0

    login.example.com
        -> 1

    secure.login.example.com
        -> 2
    """

    if not host:
        return 0

    parts = host.split(".")

    if len(parts) <= 2:
        return 0

    return len(parts) - 2


def find_suspicious_keywords(url):
    """
    Find suspicious phishing-related keywords.
    """

    url_lower = url.lower()

    found = []

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in url_lower:
            found.append(keyword)

    return found


def find_high_risk_keywords(url):
    """
    Find combinations that are more strongly associated
    with phishing-style URLs.
    """

    url_lower = url.lower()

    found = []

    for keyword in HIGH_RISK_KEYWORDS:
        if keyword in url_lower:
            found.append(keyword)

    return found


def is_shortener(domain):
    """
    Check whether domain belongs to a known URL shortener.
    """

    if not domain:
        return False

    return domain.lower().strip() in URL_SHORTENERS


def has_encoded_characters(url):
    """
    Detect percent-encoded characters.
    """

    return bool(
        re.search(r"%[0-9a-fA-F]{2}", url)
    )


def get_brand_mentions(url):
    """
    Find known brand names appearing in the URL.
    """

    url_lower = url.lower()

    found = []

    for brand in KNOWN_BRANDS:
        if brand in url_lower:
            found.append(brand)

    return found


def has_suspicious_brand_domain(hostname, brand_mentions):
    """
    Detect a possible brand impersonation pattern.

    Example:

    paypal-secure-example.com

    This is NOT proof of phishing.
    It is only a risk signal.
    """

    if not hostname or not brand_mentions:
        return False

    for brand in brand_mentions:

        # Brand appears with hyphens or extra words.
        if (
            f"{brand}-" in hostname
            or f"-{brand}" in hostname
        ):
            return True

    return False


# ============================================================
# MAIN URL ANALYZER
# ============================================================

def analyze_url(url):

    if not isinstance(url, str):
        raise ValueError("URL must be a string")

    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty")

    # --------------------------------------------------------
    # Parse URL
    # --------------------------------------------------------

    parsed = urlparse(url)

    scheme = parsed.scheme.lower()

    hostname = parsed.hostname or ""
    hostname = hostname.lower()

    path = parsed.path or ""
    query = parsed.query or ""

    full_url = url.lower()

    # --------------------------------------------------------
    # Basic features
    # --------------------------------------------------------

    uses_https = scheme == "https"

    domain_length = len(hostname)

    dot_count = hostname.count(".")

    hyphen_count = hostname.count("-")

    has_at_symbol = "@" in url

    has_ip = is_ip_address(hostname)

    has_punycode = "xn--" in hostname

    encoded = has_encoded_characters(url)

    suspicious_keywords = find_suspicious_keywords(url)

    high_risk_keywords = find_high_risk_keywords(url)

    shortener = is_shortener(hostname)

    subdomain_count = count_subdomains(hostname)

    brand_mentions = get_brand_mentions(url)

    suspicious_brand_domain = has_suspicious_brand_domain(
        hostname,
        brand_mentions
    )

    url_length = len(url)

    # Safely read port.
    try:
        port = parsed.port
    except ValueError:
        port = None

    # ========================================================
    # RISK ENGINE
    # ========================================================

    score = 0

    indicators = []

    # --------------------------------------------------------
    # 1. IP ADDRESS
    # --------------------------------------------------------

    if has_ip:

        score += 25

        indicators.append({
            "name": "IP address host",
            "description": (
                "The URL uses an IP address instead of "
                "a normal domain name."
            ),
            "score": 25
        })

    # --------------------------------------------------------
    # 2. NO HTTPS
    # --------------------------------------------------------

    if not uses_https:

        score += 10

        indicators.append({
            "name": "No HTTPS",
            "description": (
                "The URL does not use HTTPS."
            ),
            "score": 10
        })

    # --------------------------------------------------------
    # 3. SUSPICIOUS KEYWORDS
    # --------------------------------------------------------

    if suspicious_keywords:

        # Normal suspicious keyword.
        keyword_score = min(
            15,
            len(suspicious_keywords) * 5
        )

        score += keyword_score

        indicators.append({
            "name": "Credential/security keywords",
            "description": (
                "The URL contains potentially suspicious "
                "terms: "
                + ", ".join(suspicious_keywords)
                + "."
            ),
            "score": keyword_score
        })

    # --------------------------------------------------------
    # 4. HIGH-RISK KEYWORD COMBINATIONS
    # --------------------------------------------------------

    if high_risk_keywords:

        score += 15

        indicators.append({
            "name": "High-risk URL pattern",
            "description": (
                "The URL contains a combination of terms "
                "commonly associated with account verification, "
                "login, or security-related phishing attempts: "
                + ", ".join(high_risk_keywords)
                + "."
            ),
            "score": 15
        })

    # --------------------------------------------------------
    # 5. LOGIN / VERIFICATION PATH
    # --------------------------------------------------------

    sensitive_path_keywords = [
        "login",
        "signin",
        "sign-in",
        "verify",
        "verification",
        "password",
        "credential",
        "account",
        "reset",
    ]

    sensitive_path_found = []

    path_lower = path.lower()

    for keyword in sensitive_path_keywords:

        if keyword in path_lower:
            sensitive_path_found.append(keyword)

    if sensitive_path_found:

        score += 5

        indicators.append({
            "name": "Sensitive action URL",
            "description": (
                "The URL leads to a path involving "
                "login, verification, account access, "
                "or credential-related activity."
            ),
            "score": 5
        })

    # --------------------------------------------------------
    # 6. @ SYMBOL
    # --------------------------------------------------------

    if has_at_symbol:

        score += 20

        indicators.append({
            "name": "@ symbol",
            "description": (
                "The URL contains an @ symbol, which can "
                "be abused to disguise the actual destination."
            ),
            "score": 20
        })

    # --------------------------------------------------------
    # 7. PUNYCODE
    # --------------------------------------------------------

    if has_punycode:

        score += 20

        indicators.append({
            "name": "Punycode domain",
            "description": (
                "The domain uses Punycode, which can sometimes "
                "be used for look-alike or homograph attacks."
            ),
            "score": 20
        })

    # --------------------------------------------------------
    # 8. ENCODED CHARACTERS
    # --------------------------------------------------------

    if encoded:

        score += 10

        indicators.append({
            "name": "Encoded URL characters",
            "description": (
                "The URL contains percent-encoded characters."
            ),
            "score": 10
        })

    # --------------------------------------------------------
    # 9. URL SHORTENER
    # --------------------------------------------------------

    if shortener:

        score += 15

        indicators.append({
            "name": "URL shortener",
            "description": (
                "The URL uses a known URL-shortening service, "
                "which can hide the final destination."
            ),
            "score": 15
        })

    # --------------------------------------------------------
    # 10. MANY SUBDOMAINS
    # --------------------------------------------------------

    if subdomain_count >= 3:

        score += 10

        indicators.append({
            "name": "Many subdomains",
            "description": (
                "The URL contains an unusually high number "
                "of subdomains."
            ),
            "score": 10
        })

    # --------------------------------------------------------
    # 11. VERY LONG URL
    # --------------------------------------------------------

    if url_length > 200:

        score += 10

        indicators.append({
            "name": "Very long URL",
            "description": (
                "The URL is unusually long and may contain "
                "obfuscation or excessive parameters."
            ),
            "score": 10
        })

    # --------------------------------------------------------
    # 12. MULTIPLE HYPHENS
    # --------------------------------------------------------

    if hyphen_count >= 3:

        score += 5

        indicators.append({
            "name": "Multiple hyphens",
            "description": (
                "The domain contains several hyphens, "
                "which can sometimes be associated with "
                "deceptive domains."
            ),
            "score": 5
        })

    # --------------------------------------------------------
    # 13. UNUSUAL PORT
    # --------------------------------------------------------

    if port is not None and port not in [80, 443]:

        score += 10

        indicators.append({
            "name": "Unusual port",
            "description": (
                f"The URL uses port {port}, which is unusual "
                "for a normal web connection."
            ),
            "score": 10
        })

    # --------------------------------------------------------
    # 14. POSSIBLE BRAND IMPERSONATION
    # --------------------------------------------------------

    if suspicious_brand_domain:

        score += 15

        indicators.append({
            "name": "Possible brand impersonation",
            "description": (
                "A known brand name appears in a potentially "
                "deceptive domain structure. This requires "
                "further verification."
            ),
            "score": 15
        })

    # ========================================================
    # LIMIT SCORE
    # ========================================================

    score = min(score, 100)

    # ========================================================
    # CLASSIFICATION
    # ========================================================

    if score >= 70:

        classification = "HIGH RISK"

        recommendation = (
            "Do not proceed. This URL contains multiple "
            "strong phishing indicators."
        )

    elif score >= 40:

        classification = "SUSPICIOUS"

        recommendation = (
            "Proceed cautiously. Verify the domain before "
            "interacting or entering sensitive information."
        )

    elif score >= 20:

        classification = "LOW RISK"

        recommendation = (
            "Some unusual characteristics were detected. "
            "Verify the website before entering sensitive "
            "information."
        )

    else:

        classification = "LIKELY SAFE"

        recommendation = (
            "No strong phishing indicators were detected "
            "by the current local rules."
        )

    # ========================================================
    # FINAL RESULT
    # ========================================================

    return {

        "url": url,

        "features": {

            "domain": hostname,

            "domain_length": domain_length,

            "dot_count": dot_count,

            "has_at_symbol": has_at_symbol,

            "has_encoded_characters": encoded,

            "has_ip_address": has_ip,

            "has_punycode": has_punycode,

            "hyphen_count": hyphen_count,

            "port": port,

            "shortener": shortener,

            "subdomain_count": subdomain_count,

            "suspicious_keywords": suspicious_keywords,

            "high_risk_keywords": high_risk_keywords,

            "brand_mentions": brand_mentions,

            "suspicious_brand_domain": suspicious_brand_domain,

            "url_length": url_length,

            "uses_https": uses_https
        },

        "risk": {

            "classification": classification,

            "score": score,

            "indicators": indicators,

            "recommendation": recommendation
        }
    }