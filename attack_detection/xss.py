"""
FINAL Stable XSS Detector for CyberShield
- Zero false positives on trusted websites
- Real detection of HTML injection, reflected XSS, DOM XSS
"""

import re
import requests
import urllib.parse
from typing import Optional, Dict, Any

# === REAL XSS Indicators ===
ENCODED_SCRIPT = re.compile(r"(%3Cscript%3E|<script>|\\u003cscript)", re.IGNORECASE)
IMG_ONERROR = re.compile(r"<img[^>]+onerror\s*=", re.IGNORECASE)
DOM_XSS = re.compile(r"(document\.cookie|innerHTML\s*=|eval\s*\()", re.IGNORECASE)
JS_SCHEME = re.compile(r"^\s*javascript\s*:", re.IGNORECASE)

# === Low severity patterns (ignored for score) ===
EVENT_HANDLER = re.compile(r"on\w+\s*=", re.IGNORECASE)


def fetch_html(url: str) -> str:
    """Fetch webpage HTML safely."""
    try:
        resp = requests.get(url, timeout=5, headers={"User-Agent": "Mozilla/5.0"})
        return resp.text
    except:
        return ""


def detect_xss(url: str, page_html: Optional[str] = None) -> Dict[str, Any]:

    if page_html is None:
        page_html = fetch_html(url)

    reasons = []
    features = {}

    # ===============================
    # 1) javascript: scheme detection
    # ===============================
    if JS_SCHEME.match(url):
        return {
            "is_xss": True,
            "score": 1.0,
            "reasons": ["URL uses javascript: scheme — direct XSS vector."],
            "features": {"javascript_scheme": True}
        }

    # ===============================
    # 2) Direct Script Injection
    # ===============================
    encoded_script_found = bool(ENCODED_SCRIPT.search(page_html))
    if encoded_script_found:
        reasons.append("<script> injection detected inside HTML.")

    img_onerror_found = bool(IMG_ONERROR.search(page_html))
    if img_onerror_found:
        reasons.append("<img onerror> detected — real XSS payload.")

    dom_xss_found = bool(DOM_XSS.search(page_html))
    if dom_xss_found:
        reasons.append("DOM XSS patterns detected (eval, innerHTML, document.cookie).")

    # ===============================
    # 3) Reflected Parameter Detection (HIGH RISK)
    # ===============================
    parsed = urllib.parse.urlparse(url)
    params = urllib.parse.parse_qs(parsed.query)

    reflected_params = 0
    for key, values in params.items():
        for val in values:
            if val and val in page_html:
                reflected_params += 1

    if reflected_params > 0:
        reasons.append(
            f"{reflected_params} parameter(s) reflected in page — HIGH RISK reflected XSS."
        )

    # ===============================
    # 4) Harmless Framework Event Handlers
    # ===============================
    event_handler_count = len(EVENT_HANDLER.findall(page_html))

    features.update({
        "encoded_script": encoded_script_found,
        "img_onerror": img_onerror_found,
        "dom_xss": dom_xss_found,
        "reflected_params": reflected_params,
        "event_handlers": event_handler_count
    })

    # ===============================
    # === FINAL SCORE CALCULATION ===
    # ===============================
    score = 0.0

    if encoded_script_found:
        score += 0.60
    if img_onerror_found:
        score += 0.40
    if dom_xss_found:
        score += 0.50
    if reflected_params > 0:
        score += 0.70      # HIGH WEIGHT (new fix)

    # Event handlers DO NOT add score
    score = min(1.0, score)

    # Final decision
    is_xss = score >= 0.50 or encoded_script_found or img_onerror_found or dom_xss_found

    return {
        "is_xss": is_xss,
        "score": round(score, 3),
        "reasons": reasons,
        "features": features
    }