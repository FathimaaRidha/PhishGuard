import os
import requests
from dotenv import load_dotenv

load_dotenv()

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

VT_BASE_URL = "https://www.virustotal.com/api/v3"


def check_virustotal(url):
    """
    Submit a URL to VirusTotal and return the analysis result.
    """

    if not VIRUSTOTAL_API_KEY:
        return {
            "available": False,
            "error": "VirusTotal API key is not configured."
        }

    headers = {
        "x-apikey": VIRUSTOTAL_API_KEY
    }

    try:
        # Submit URL to VirusTotal
        response = requests.post(
            f"{VT_BASE_URL}/urls",
            headers=headers,
            data={
                "url": url
            },
            timeout=15
        )

        if response.status_code != 200:
            return {
                "available": False,
                "error": f"VirusTotal returned HTTP {response.status_code}"
            }

        data = response.json()

        analysis_id = data["data"]["id"]

        # Retrieve the analysis
        analysis_response = requests.get(
            f"{VT_BASE_URL}/analyses/{analysis_id}",
            headers=headers,
            timeout=15
        )

        if analysis_response.status_code != 200:
            return {
                "available": False,
                "error": (
                    "Could not retrieve VirusTotal analysis. "
                    f"HTTP {analysis_response.status_code}"
                )
            }

        analysis_data = analysis_response.json()

        attributes = (
            analysis_data
            .get("data", {})
            .get("attributes", {})
        )

        stats = attributes.get("stats", {})

        return {
            "available": True,
            "status": attributes.get("status"),

            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),

            "total_engines": sum(stats.values())
        }

    except requests.Timeout:

        return {
            "available": False,
            "error": "VirusTotal request timed out."
        }

    except requests.RequestException as error:

        return {
            "available": False,
            "error": f"VirusTotal network error: {error}"
        }

    except Exception as error:

        return {
            "available": False,
            "error": f"VirusTotal error: {error}"
        }