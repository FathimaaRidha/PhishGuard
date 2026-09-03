from flask import Blueprint, jsonify, request

# ============================================================
# ANALYZERS
# ============================================================

from .analyzers.url_analyzer import analyze_url
from .analyzers.email_analyzer import analyze_email
from .analyzers.sms_analyzer import analyze_sms

# ============================================================
# THREAT INTELLIGENCE
# ============================================================

from .threat_intelligence import check_virustotal

# ============================================================
# AI SECURITY ASSISTANT
# ============================================================

from .assistant_route import register_assistant_route


# ============================================================
# API BLUEPRINT
# ============================================================

api = Blueprint("api", __name__)


# ============================================================
# AI ASSISTANT ROUTE
# ============================================================

register_assistant_route(api)


# ============================================================
# ROOT ROUTE
# ============================================================

@api.get("/")
def root():
    return jsonify({
        "name": "PhishGuard API",
        "status": "running",
        "message": "Phishing Detection API is working"
    })


# ============================================================
# HEALTH CHECK
# ============================================================

@api.get("/health")
def health():
    return jsonify({
        "status": "ok",
        "service": "PhishGuard API"
    })


# ============================================================
# URL ANALYSIS
# ============================================================

@api.post("/analyze/url")
def analyze_url_route():

    data = request.get_json(silent=True) or {}

    url = data.get("url", "")

    # --------------------------------------------------------
    # Validate URL
    # --------------------------------------------------------

    if not isinstance(url, str) or not url.strip():
        return jsonify({
            "error": "URL is required"
        }), 400

    url = url.strip()

    # --------------------------------------------------------
    # URL length protection
    # --------------------------------------------------------

    if len(url) > 4096:
        return jsonify({
            "error": "URL is too long"
        }), 400

    # --------------------------------------------------------
    # Local URL analysis
    # --------------------------------------------------------

    try:

        result = analyze_url(url)

    except Exception as error:

        print("URL analyzer error:", error)

        return jsonify({
            "error": "Local URL analysis failed",
            "details": str(error)
        }), 500

    # --------------------------------------------------------
    # Validate analyzer response
    # --------------------------------------------------------

    if not isinstance(result, dict):

        return jsonify({
            "error": "URL analyzer returned an invalid response"
        }), 500

    # --------------------------------------------------------
    # VirusTotal threat intelligence
    # --------------------------------------------------------

    try:

        virustotal_result = check_virustotal(url)

    except Exception as error:

        print("VirusTotal error:", error)

        virustotal_result = {
            "available": False,
            "error": str(error)
        }

    # --------------------------------------------------------
    # Add threat intelligence
    # --------------------------------------------------------

    result["threat_intelligence"] = {
        "virustotal": virustotal_result
    }

    # --------------------------------------------------------
    # Add VirusTotal information to risk
    # --------------------------------------------------------

    if virustotal_result.get("available"):

        malicious = virustotal_result.get("malicious", 0)
        suspicious = virustotal_result.get("suspicious", 0)

        if "risk" not in result:
            result["risk"] = {}

        result["risk"]["threat_intelligence"] = {
            "virustotal_malicious": malicious,
            "virustotal_suspicious": suspicious
        }

    # --------------------------------------------------------
    # Return result
    # --------------------------------------------------------

    return jsonify(result)


# ============================================================
# EMAIL ANALYSIS
# ============================================================

@api.post("/analyze/email")
def analyze_email_route():

    data = request.get_json(silent=True) or {}

    sender = data.get("sender", "")
    subject = data.get("subject", "")
    body = data.get("body", "")

    # --------------------------------------------------------
    # Validate sender
    # --------------------------------------------------------

    if not isinstance(sender, str):

        return jsonify({
            "error": "Sender must be a string"
        }), 400

    # --------------------------------------------------------
    # Validate subject
    # --------------------------------------------------------

    if not isinstance(subject, str):

        return jsonify({
            "error": "Subject must be a string"
        }), 400

    # --------------------------------------------------------
    # Validate body
    # --------------------------------------------------------

    if not isinstance(body, str):

        return jsonify({
            "error": "Email body must be a string"
        }), 400

    # --------------------------------------------------------
    # Make sure something was provided
    # --------------------------------------------------------

    if (
        not sender.strip()
        and not subject.strip()
        and not body.strip()
    ):

        return jsonify({
            "error": "Email content is required"
        }), 400

    # --------------------------------------------------------
    # Length limits
    # --------------------------------------------------------

    if len(sender) > 500:

        return jsonify({
            "error": "Sender is too long"
        }), 400

    if len(subject) > 2000:

        return jsonify({
            "error": "Subject is too long"
        }), 400

    if len(body) > 50000:

        return jsonify({
            "error": "Email body is too long"
        }), 400

    # --------------------------------------------------------
    # Analyze email
    # --------------------------------------------------------

    try:

        result = analyze_email(
            sender=sender.strip(),
            subject=subject.strip(),
            body=body.strip()
        )

    except Exception as error:

        print("Email analyzer error:", error)

        return jsonify({
            "error": "Email analysis failed",
            "details": str(error)
        }), 500

    # --------------------------------------------------------
    # Validate analyzer response
    # --------------------------------------------------------

    if not isinstance(result, dict):

        return jsonify({
            "error": "Email analyzer returned an invalid response"
        }), 500

    # --------------------------------------------------------
    # Return result
    # --------------------------------------------------------

    return jsonify(result)


# ============================================================
# SMS ANALYSIS
# ============================================================

@api.post("/analyze/sms")
def analyze_sms_route():

    data = request.get_json(silent=True) or {}

    message = data.get("message", "")

    # --------------------------------------------------------
    # Validate SMS
    # --------------------------------------------------------

    if not isinstance(message, str):

        return jsonify({
            "error": "Message must be a string"
        }), 400

    if not message.strip():

        return jsonify({
            "error": "SMS message is required"
        }), 400

    message = message.strip()

    # --------------------------------------------------------
    # SMS length protection
    # --------------------------------------------------------

    if len(message) > 10000:

        return jsonify({
            "error": "SMS message is too long"
        }), 400

    # --------------------------------------------------------
    # Analyze SMS
    # --------------------------------------------------------

    try:

        result = analyze_sms(message)

    except Exception as error:

        print("SMS analyzer error:", error)

        return jsonify({
            "error": "SMS analysis failed",
            "details": str(error)
        }), 500

    # --------------------------------------------------------
    # Validate analyzer response
    # --------------------------------------------------------

    if not isinstance(result, dict):

        return jsonify({
            "error": "SMS analyzer returned an invalid response"
        }), 500

    # --------------------------------------------------------
    # Return result
    # --------------------------------------------------------

    return jsonify(result)