import json
import requests

from attack_detection.xss import detect_xss
from attack_detection.hosting import detect_hosting
from attack_detection.tls import detect_tls
from attack_detection.homograph import detect_homograph


def fetch_page_html(url: str) -> str:
    """Fetch webpage HTML once for reuse among detectors."""
    try:
        resp = requests.get(url, timeout=5)
        return resp.text
    except:
        return ""


def analyze_attacks(url, html_content=None):
    """Run all attack analyzers and combine the results."""
    
    results = {}

    # Fetch HTML only once
    if html_content is None:
        html_content = fetch_page_html(url)

    # ---- XSS DETECTOR ----
    try:
        results["xss"] = detect_xss(url, page_html=html_content)
    except Exception as e:
        results["xss"] = {"error": str(e)}

    # ---- HOSTING DETECTOR ----
    try:
        results["hosting"] = detect_hosting(url)
    except Exception as e:
        results["hosting"] = {"error": str(e)}

    # ---- TLS DETECTOR ----
    try:
        results["tls"] = detect_tls(url)
    except Exception as e:
        results["tls"] = {"error": str(e)}

    # ---- HOMOGRAPH DETECTOR ----
    try:
        results["homograph"] = detect_homograph(url)
    except Exception as e:
        results["homograph"] = {"error": str(e)}

    # -------- SUMMARY LOGIC --------
    attack_detected = False
    highlights = []

    for key, res in results.items():
        if not isinstance(res, dict):
            continue

        if res.get("is_xss"):
            attack_detected = True
            highlights.append(key)

        if res.get("is_tls_issue"):
            attack_detected = True
            highlights.append(key)

        if res.get("is_suspicious"):
            attack_detected = True
            highlights.append(key)

        if res.get("is_homograph"):
            attack_detected = True
            highlights.append(key)

    results["summary"] = {
        "url": url,
        "attack_detected": attack_detected,
        "highlights": list(set(highlights))  # remove duplicates
    }

    return results


if __name__ == "__main__":
    test_url = "https://www.facebook.com/login"
    result = analyze_attacks(test_url)
    print(json.dumps(result, indent=4))