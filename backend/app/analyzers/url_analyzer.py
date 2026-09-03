from urllib.parse import urlparse
import ipaddress
import re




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

KNOWN_BRANDS = {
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
}


# ============================================================
# HELPERS
# ============================================================

def is_ip_address(host):
    """Return True when the hostname is a valid IP address."""

    if not host:
        return False

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def count_subdomains(host):
    """Estimate the number of subdomains."""

    if not host:
        return 0

    parts = host.split(".")

    if len(parts) <= 2:
        return 0

    return len(parts) - 2


def find_suspicious_keywords(url):
    """Find phishing/security-related keywords in the URL."""

    url_lower = url.lower()

    return [
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in url_lower
    ]


def find_high_risk_keywords(url):
    """Find stronger phishing-style keyword combinations."""

    url_lower = url.lower()

    return [
        keyword
        for keyword in HIGH_RISK_KEYWORDS
        if keyword in url_lower
    ]


def is_shortener(domain):
    """Check whether the hostname is a known URL shortener."""

    if not domain:
        return False

    return domain.lower().strip() in URL_SHORTENERS


def has_encoded_characters(url):
    """Detect percent-encoded characters."""

    return bool(re.search(r"%[0-9a-fA-F]{2}", url))


def get_registered_domain(host):
    """
    Return a simple approximation of the registered domain.

    Examples:
        example.com -> example.com
        login.example.com -> example.com
    """

    if not host:
        return ""

    parts = host.split(".")

    if len(parts) >= 2:
        return ".".join(parts[-2:])

    return host


def get_brand_mentions(url):
    """Find known brand names anywhere in the URL."""

    url_lower = url.lower()

    return [
        brand
        for brand in KNOWN_BRANDS
        if brand in url_lower
    ]


def detect_brand_impersonation(host):
    """
    Detect a known brand appearing in a hostname while the
    registered domain is different from the brand's expected domain.

    This is a risk signal, not proof of phishing.
    """

    if not host:
        return []

    host_lower = host.lower()
    registered_domain = get_registered_domain(host_lower)

    detected = []

    for brand in KNOWN_BRANDS:

        if brand not in host_lower:
            continue

        legitimate_domains = {
            f"{brand}.com",
        }

        if registered_domain not in legitimate_domains:

            detected.append({
                "brand": brand,
                "domain": registered_domain
            })

    return detected


# ============================================================
# MAIN URL ANALYZER
# ============================================================

def analyze_url(url):

    # --------------------------------------------------------
    # INPUT VALIDATION
    # --------------------------------------------------------

    if not isinstance(url, str):
        raise ValueError("URL must be a string")

    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty")

    # --------------------------------------------------------
    # NORMALIZE URL
    # --------------------------------------------------------

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        url
    ):
        url = "https://" + url

    # --------------------------------------------------------
    # PARSE URL
    # --------------------------------------------------------

    try:
        parsed = urlparse(url)
    except Exception as exc:
        raise ValueError("Invalid URL") from exc

    scheme = parsed.scheme.lower()

    hostname = (parsed.hostname or "").lower()

    path = parsed.path or ""
    query = parsed.query or ""

    if not hostname:
        raise ValueError("Invalid URL: hostname not found")

    full_url = url.lower()

    # Safely read port because malformed ports can raise ValueError.
    try:
        port = parsed.port
    except ValueError:
        port = None

    # --------------------------------------------------------
    # FEATURES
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

    url_length = len(url)

    registered_domain = get_registered_domain(hostname)

    brand_mentions = get_brand_mentions(url)

    brand_impersonation = detect_brand_impersonation(hostname)

    # --------------------------------------------------------
    # RISK ENGINE
    # --------------------------------------------------------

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
    # 2. HTTP
    # --------------------------------------------------------

    if scheme == "http":

        score += 10

        indicators.append({
            "name": "No HTTPS",
            "description": (
                "The URL uses HTTP instead of HTTPS. "
                "Data sent to the website may not be encrypted."
            ),
            "score": 10
        })

    # --------------------------------------------------------
    # 3. SUSPICIOUS KEYWORDS
    # --------------------------------------------------------

    if suspicious_keywords:

        keyword_score = min(
            15,
            len(suspicious_keywords) * 5
        )

        score += keyword_score

        indicators.append({
            "name": "Suspicious security keywords",
            "description": (
                "The URL contains terms commonly associated "
                "with login, verification, account or security "
                "pages: "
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
                "The URL contains combinations of terms "
                "commonly associated with account verification, "
                "login, payment or security-related phishing: "
                + ", ".join(high_risk_keywords)
                + "."
            ),
            "score": 15
        })

    # --------------------------------------------------------
    # 5. SENSITIVE ACTION PATH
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

    path_lower = path.lower()

    sensitive_path_found = [
        keyword
        for keyword in sensitive_path_keywords
        if keyword in path_lower
    ]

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
                "The URL contains an @ symbol, which can be "
                "used to disguise the actual destination."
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
                "The domain uses Punycode. This can sometimes "
                "be associated with look-alike or homograph attacks."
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
                "The URL contains percent-encoded characters, "
                "which can sometimes be used for obfuscation."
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
                "The URL uses a shortening service that hides "
                "the final destination."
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
                "The domain contains several subdomains, "
                "which can sometimes be used to make a "
                "malicious URL appear trustworthy."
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
                "The hostname contains several hyphens, "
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
                "for a standard web connection."
            ),
            "score": 10
        })

    # --------------------------------------------------------
    # 14. BRAND IMPERSONATION
    # --------------------------------------------------------

    for item in brand_impersonation:

        score += 30

        indicators.append({
            "name": "Possible brand impersonation",
            "description": (
                f"The URL contains the brand name "
                f"'{item['brand']}', but the actual registered "
                f"domain is '{item['domain']}'. This may indicate "
                "an attempt to imitate a trusted service."
            ),
            "score": 30
        })

    # --------------------------------------------------------
    # LIMIT SCORE
    # --------------------------------------------------------

    score = min(score, 100)

    # --------------------------------------------------------
    # CLASSIFICATION
    # --------------------------------------------------------

    if score >= 80:

        classification = "CRITICAL"

        recommendation = (
            "Do not visit or interact with this URL. "
            "Multiple strong phishing indicators were detected."
        )

    elif score >= 60:

        classification = "HIGH RISK"

        recommendation = (
            "Do not enter passwords, financial information "
            "or other sensitive data on this website."
        )

    elif score >= 40:

        classification = "SUSPICIOUS"

        recommendation = (
            "Proceed cautiously. Verify the domain before "
            "interacting with the website."
        )

    elif score >= 20:

        classification = "LOW RISK"

        recommendation = (
            "Some unusual characteristics were detected. "
            "Verify the website before entering sensitive information."
        )

    else:

        classification = "LIKELY SAFE"

        recommendation = (
            "No strong phishing indicators were detected "
            "by the current local analysis."
        )

    # --------------------------------------------------------
    # FINAL RESULT
    # --------------------------------------------------------

    return {

        "url": url,

        "features": {

            "domain": hostname,

            "registered_domain": registered_domain,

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

            "brand_impersonation": brand_impersonation,

            "url_length": url_length,

            "uses_https": uses_https,

            "path": path,

            "query": query
        },

        "risk": {

            "classification": classification,

            "score": score,

            "indicators": indicators,

            "recommendation": recommendation
        }
    }