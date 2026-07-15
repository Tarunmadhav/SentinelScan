"""
NVD (National Vulnerability Database) CVE lookup for SentinelScan.

Queries the public NVD REST API (https://nvd.nist.gov/developers/vulnerabilities)
by product/version keyword and returns matching CVEs with CVSS scores.

No API key is required, but the public rate limit is low (5 requests / 30s).
An optional API key raises that to 50 requests / 30s -- see README for setup.
"""

import time
import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_DELAY_NO_KEY = 6   # seconds between requests, stays under 5/30s public limit
REQUEST_DELAY_WITH_KEY = 0.6
MAX_RESULTS_PER_LOOKUP = 5


def _extract_cvss_score(cve):
    metrics = cve.get("metrics", {})
    for version_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if version_key in metrics and metrics[version_key]:
            data = metrics[version_key][0]
            cvss_data = data.get("cvssData", {})
            return cvss_data.get("baseScore"), cvss_data.get("baseSeverity", data.get("baseSeverity", "UNKNOWN"))
    return None, "UNKNOWN"


def _extract_description(cve):
    for desc in cve.get("descriptions", []):
        if desc.get("lang") == "en":
            return desc.get("value", "")
    return ""


def lookup_cves(product, version, api_key=None):
    """
    Searches NVD for CVEs matching a product + version keyword.

    Returns a list of dicts: { id, score, severity, description }
    """
    if not product or product == "unknown":
        return []

    keyword = f"{product} {version}".strip()
    headers = {"apiKey": api_key} if api_key else {}
    params = {
        "keywordSearch": keyword,
        "resultsPerPage": MAX_RESULTS_PER_LOOKUP,
    }

    try:
        resp = requests.get(NVD_API_URL, headers=headers, params=params, timeout=15)
        resp.raise_for_status()
        data = resp.json()
    except requests.RequestException as e:
        return [{"id": "LOOKUP_ERROR", "score": None, "severity": "UNKNOWN",
                  "description": f"NVD lookup failed: {e}"}]
    finally:
        time.sleep(REQUEST_DELAY_WITH_KEY if api_key else REQUEST_DELAY_NO_KEY)

    results = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        score, severity = _extract_cvss_score(cve)
        results.append({
            "id": cve.get("id", "UNKNOWN"),
            "score": score,
            "severity": severity,
            "description": _extract_description(cve),
        })

    return results
