# PART 1 of 3
# app.py (start -> helpers + urlscan functions)
from dotenv import load_dotenv
load_dotenv()
import os
import io
import json
import pickle
import hashlib
import requests
import xml.etree.ElementTree as ET
from datetime import datetime
from flask import Flask, request, render_template, jsonify, send_file, url_for
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import time  # used for polling
from flask_cors import CORS
from flask_cors import CORS

app = Flask(__name__, static_folder="static", template_folder="templates")
CORS(app)
@app.context_processor
def inject_feature_explanations():
    return dict(FEATURE_EXPLANATIONS=FEATURE_EXPLANATIONS)



from pymongo import MongoClient
from bson.objectid import ObjectId


MONGO_URI = os.getenv("MONGO_URI")
client = MongoClient(MONGO_URI)

db = client["cybershield"]              # Database name
phishing_urls = db["phishing_urls"]     # Collection name

# --- MongoDB Connection Test ---
try:
    test = db.command("ping")
    print("\n✅ MongoDB Connected Successfully!")
    print("Database:", db.name)
    print("Collection:", phishing_urls.name, "\n")

except Exception as e:
    print("\n❌ MongoDB CONNECTION FAILED!")
    print("Error:", e, "\n")


# optional shap
try:
    import shap
    SHAP_AVAILABLE = True
except Exception:
    SHAP_AVAILABLE = False

# whois and tldextract (install with pip if missing)
try:
    import whois as pywhois
except Exception:
    pywhois = None

try:
    import tldextract
except Exception:
    tldextract = None

# HTML parsing for AI summary (optional)
try:
    from bs4 import BeautifulSoup
except Exception:
    BeautifulSoup = None

# local feature extractor - ensure this module exists
from feature import FeatureExtraction
from attack_detection.aggregator import analyze_attacks


# reportlab pdf helpers
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, Image
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import A4


# ---------------------------
# CONFIG: PhishTank
# ---------------------------
# PhishTank staging endpoint (no key required)
PHISHTANK_API_URL = "http://checkurl.staging.phishtank.com/checkurl/"

# ---------------------------
# CONFIG: URLScan
# ---------------------------
# Your URLScan API key (provided)
URLSCAN_API_KEY = os.getenv("URLSCAN_API_KEY")
URLSCAN_API_BASE = "https://urlscan.io"

# ---------------------------
# MODEL LOAD - update this path if model is elsewhere
# ---------------------------
MODEL_PATH = os.getenv("MODEL_PATH")
if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError(f"Model not found at {MODEL_PATH}. Please place your model there.")

with open(MODEL_PATH, "rb") as f:
    forest = pickle.load(f)

# ---------------------------
# Feature names and tooltips
# ---------------------------
FEATURE_NAMES = [
    "having_IP_Address", "URL_Length", "Shortening_Service", "having_At_Symbol",
    "double_slash_redirecting", "Prefix_Suffix", "having_Sub_Domain",
    "SSLfinal_State", "Domain_registeration_length", "Favicon",
    "port", "HTTPS_token", "Request_URL", "URL_of_Anchor", "Links_in_tags",
    "SFH", "Submitting_to_email", "Abnormal_URL", "Redirect", "on_mouseover",
    "RightClick", "popUpWidnow", "Iframe", "age_of_domain", "DNSRecord",
    "web_traffic", "Page_Rank", "Google_Index", "Links_pointing_to_page", "Statistical_report"
]

FEATURE_EXPLANATIONS = {

    "having_IP_Address": {
        -1: "⚠ The website uses a numeric IP address instead of a readable domain name. Legitimate businesses use names like amazon.com because they are easier to recognize and verify. Cybercriminals use IP addresses to hide their real identity and location, making it difficult to trace them. Visiting such sites increases the risk of fraud and data theft.",
        0: "The link contains an IP reference that may redirect users to another location, making verification difficult.",
        1: "The website uses a proper domain name, allowing users to identify the organization behind it and verify authenticity."
    },

    "URL_Length": {
        -1: "⚠ The URL is excessively long and may contain hidden folders, misleading words, or tracking codes designed to trick users into believing the site is legitimate. Attackers often hide harmful sections deep inside long links.",
        0: "The URL length is slightly unusual and may include unnecessary or confusing elements.",
        1: "The URL is concise and readable, making it easier to confirm legitimacy."
    },

    "Shortening_Service": {
        -1: "⚠ The link uses a URL shortening service that hides the true destination. Attackers use shortened links to disguise malicious websites and trick users into clicking without knowing where they will land.",
        0: "An unfamiliar shortening service is used, which makes it difficult to verify the final destination.",
        1: "The full web address is visible, enabling users to verify where the link leads before clicking."
    },

    "having_At_Symbol": {
        -1: "⚠ The '@' symbol in a URL can mislead users. Browsers ignore everything before '@', meaning the visible part of the link may look trustworthy while the actual destination is malicious.",
        0: "Symbol usage appears unusual and could confuse users.",
        1: "No misleading symbols are present that could disguise the destination."
    },

    "double_slash_redirecting": {
        -1: "⚠ Double slashes placed in unusual positions can redirect users to a different website without their knowledge. Attackers use this trick to hide the final destination.",
        0: "Possible redirect behavior detected that may lead users elsewhere.",
        1: "No suspicious redirection patterns detected."
    },

    "Prefix_Suffix": {
        -1: "⚠ The domain includes hyphens used to mimic trusted brands (example: pay-pal.com). Attackers create lookalike domains to trick users into believing they are visiting a genuine site.",
        0: "The domain naming pattern appears unusual and should be verified.",
        1: "The domain name follows normal conventions and does not imitate other brands."
    },

    "having_Sub_Domain": {
        -1: "⚠ Multiple subdomains are used to make the URL appear complex and legitimate. Attackers use long subdomain chains to hide the actual domain name.",
        0: "The domain structure is complex and may require careful verification.",
        1: "The domain structure is simple and clearly identifies the main website."
    },

    "SSLfinal_State": {
        -1: "⚠ The website does not use HTTPS encryption. This means any information entered (passwords, card details) can be intercepted by attackers.",
        0: "HTTPS is present but the certificate may not be fully trusted, so caution is advised.",
        1: "The website uses secure HTTPS encryption, protecting data during transmission."
    },

    "Domain_registeration_length": {
        -1: "⚠ The domain is registered for a short duration. Fraudulent websites are often created temporarily and abandoned after scams.",
        0: "The domain appears relatively new and lacks long-term history.",
        1: "The domain is registered for many years, suggesting long-term and legitimate use."
    },

    "Favicon": {
        -1: "⚠ The website loads its icon from a different domain. Fake websites often copy icons from legitimate brands to appear authentic.",
        0: "The icon is loaded externally and may require verification.",
        1: "The icon is hosted within the same domain, indicating authenticity."
    },

    "port": {
        -1: "⚠ The website uses unusual network ports that may run hidden or malicious services behind the scenes.",
        0: "Non-standard port configuration detected.",
        1: "The website uses standard ports commonly used for safe web browsing."
    },

    "HTTPS_token": {
        -1: "⚠ The word 'https' appears in the domain name to falsely suggest security and gain user trust.",
        0: "The domain name may cause confusion regarding security.",
        1: "No misleading security-related words appear in the domain."
    },

    "Request_URL": {
        -1: "⚠ The webpage loads images or scripts from suspicious external sources. These external resources may inject malicious code or track user activity.",
        0: "Some external resources are used and should be verified.",
        1: "Resources are loaded from trusted and consistent sources."
    },

    "URL_of_Anchor": {
        -1: "⚠ Many links redirect users to unsafe or unrelated websites, increasing the risk of phishing or malware exposure.",
        0: "Some links may lead to unverified destinations.",
        1: "Links direct users to trusted and relevant pages."
    },

    "Links_in_tags": {
        -1: "⚠ External scripts or styles may load harmful code capable of stealing data or damaging the device.",
        0: "External resources are present and require verification.",
        1: "Resources appear safe and come from trusted sources."
    },

    "SFH": {
        -1: "⚠ Forms send information to suspicious or unrelated destinations, which may result in stolen personal data.",
        0: "Form submission destination is unclear.",
        1: "Forms securely submit data to trusted locations."
    },

    "Submitting_to_email": {
        -1: "⚠ The website sends sensitive information through email, which is insecure and commonly used by phishing sites to collect data.",
        0: "Email handling method is unclear.",
        1: "Secure submission methods are used instead of email."
    },

    "Abnormal_URL": {
        -1: "⚠ The website identity does not match official domain records, suggesting impersonation or fraud.",
        0: "Ownership details are unclear.",
        1: "Website identity matches verified domain records."
    },

    "Redirect": {
        -1: "⚠ Multiple redirects hide the final destination and may lead users to harmful websites.",
        0: "Some redirects detected that may require caution.",
        1: "Navigation is direct and transparent."
    },

    "on_mouseover": {
        -1: "⚠ Links change destination when hovered over, hiding the real target and misleading users.",
        0: "Hover behavior appears unusual.",
        1: "Links behave normally and show the true destination."
    },

    "RightClick": {
        -1: "⚠ Right-click functionality is disabled to prevent users from inspecting the page or identifying suspicious behavior.",
        0: "Some browser restrictions are present.",
        1: "Normal browser functionality is allowed."
    },

    "popUpWidnow": {
        -1: "⚠ Popups may attempt to collect sensitive information or trick users into clicking malicious content.",
        0: "Frequent popups detected that may disrupt browsing.",
        1: "No suspicious popup activity detected."
    },

    "Iframe": {
        -1: "⚠ Hidden iframes may load malicious content without user awareness.",
        0: "Embedded content present and should be verified.",
        1: "No hidden or suspicious embedded content."
    },

    "age_of_domain": {
        -1: "⚠ Newly created domains are frequently used in scams because they can be discarded quickly.",
        0: "The domain is relatively new and lacks history.",
        1: "The domain has existed for a long time and has an established presence."
    },

    "DNSRecord": {
        -1: "⚠ DNS ownership details are hidden or missing, making it difficult to verify who owns the website.",
        0: "Partial ownership details available.",
        1: "DNS records confirm verified ownership."
    },

    "web_traffic": {
        -1: "⚠ Very low visitor traffic suggests the site is unpopular, new, or potentially unsafe.",
        0: "Moderate popularity observed.",
        1: "High traffic indicates widespread trust and usage."
    },

    "Page_Rank": {
        -1: "⚠ Low reputation indicates limited credibility and trust.",
        0: "Moderate reputation level.",
        1: "Strong reputation suggests trustworthiness."
    },

    "Google_Index": {
        -1: "⚠ The site is not indexed by search engines, which may indicate it is unsafe or newly created.",
        0: "The site is difficult to locate in search results.",
        1: "The site is indexed and easily discoverable."
    },

    "Links_pointing_to_page": {
        -1: "⚠ Very few external websites link to this page, suggesting low trust or legitimacy.",
        0: "Limited references available.",
        1: "Many reputable sites reference this page."
    },

    "Statistical_report": {
        -1: "⚠ Security systems have flagged this website as phishing or malicious.",
        0: "Some suspicious reports exist.",
        1: "No phishing or security warnings detected."
        
    }
}


# ensure folders
os.makedirs("static/explain", exist_ok=True)
os.makedirs("static/reports", exist_ok=True)
os.makedirs("static/urlscan", exist_ok=True)

def safe_name_for_file(url: str) -> str:
    return hashlib.md5(url.encode("utf-8")).hexdigest()

def create_explain_image(names_values, url):
    if not names_values:
        return None
    names, vals = zip(*names_values)
    plt.figure(figsize=(5, 3))
    # default color; do not hard-code too fancy styles
    plt.barh(range(len(names)), vals)
    plt.yticks(range(len(names)), [n for n in names])
    plt.xlabel("Importance")
    plt.title("Top Factors")
    plt.gca().invert_yaxis()
    plt.tight_layout()
    fname = safe_name_for_file(url) + ".png"
    path = os.path.join("static", "explain", fname)
    plt.savefig(path)
    plt.close()
    return path

# ---------------------------
# URLScan integration helpers
# ---------------------------
def urlscan_submit_and_fetch(url: str, api_key: str = URLSCAN_API_KEY, poll_seconds: int = 20):
    out = {
        "scan_id": None,
        "result_json": None,
        "screenshot_url": None,
        "screenshot_path": None,
        "dom": None,
        "result_url": None,
        "error": None
    }

    submit_endpoint = f"{URLSCAN_API_BASE}/api/v1/scan/"
    headers = {
        "API-Key": api_key,
        "Content-Type": "application/json"
    }

    # IMPORTANT: USE PUBLIC
    payload = {"url": url, "visibility": "public"}

    try:
        resp = requests.post(submit_endpoint, headers=headers, json=payload, timeout=12)
        if resp.status_code not in (200, 201):
            out["error"] = f"URLScan submit HTTP {resp.status_code}: {resp.text}"
            return out

        data = resp.json()
        scan_id = data.get("uuid") or data.get("result", {}).get("uuid")
        out["scan_id"] = scan_id
        out["result_url"] = f"{URLSCAN_API_BASE}/result/{scan_id}/"
        screenshot_remote = f"{URLSCAN_API_BASE}/screenshots/{scan_id}.png"
        out["screenshot_url"] = screenshot_remote

        result_endpoint = f"{URLSCAN_API_BASE}/api/v1/result/{scan_id}/"

        for i in range(max(1, poll_seconds)):
            r = requests.get(result_endpoint, timeout=10)
            if r.status_code == 200:
                result = r.json()
                out["result_json"] = result

                # DOM allowed now
                dom_resp = requests.get(f"{URLSCAN_API_BASE}/dom/{scan_id}/", timeout=8)
                if dom_resp.status_code == 200:
                    out["dom"] = dom_resp.text

                # Screenshot
                ss = requests.get(screenshot_remote, timeout=10)
                if ss.status_code == 200 and ss.content:
                    fname = f"urlscan_shot_{safe_name_for_file(url)}_{scan_id}.png"
                    path = os.path.join("static", "urlscan", fname)
                    with open(path, "wb") as fh:
                        fh.write(ss.content)
                    out["screenshot_path"] = path

                return out
            else:
                time.sleep(1)

        out["error"] = "Timeout waiting for URLScan result"
        return out

    except Exception as e:
        out["error"] = str(e)
        return out


# PART 2 of 3
# app.py (routes and urlscan route)

# ---------------------------
# WHOIS helper
# ---------------------------
def extract_domain_from_url(url: str):
    # Uses tldextract if available; fallback naive parsing
    if tldextract:
        ext = tldextract.extract(url)
        if ext.domain:
            return ".".join(part for part in (ext.domain, ext.suffix) if part)
    # fallback: naive
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url if url.startswith("http") else "http://" + url)
        hostname = parsed.hostname or parsed.path.split("/")[0]
        return hostname
    except Exception:
        return url

def get_whois_info(url: str):
    data = {
        "domain": "N/A",
        "registrar": "N/A",
        "creation_date": "N/A",
        "expiration_date": "N/A",
        "domain_age_days": "N/A",
        "country": "N/A",
        "org": "N/A",
        "name_servers": []
    }

    domain = extract_domain_from_url(url)
    data["domain"] = domain

    if not pywhois:
        # whois package not installed — return basic info only
        return data

    try:
        w = pywhois.whois(domain)
        # whois returns various types: str, list, datetime
        registrar = w.registrar if hasattr(w, "registrar") else (w.get("registrar") if isinstance(w, dict) else None)
        creation = w.creation_date if hasattr(w, "creation_date") else (w.get("creation_date") if isinstance(w, dict) else None)
        expiration = w.expiration_date if hasattr(w, "expiration_date") else (w.get("expiration_date") if isinstance(w, dict) else None)
        country = w.country if hasattr(w, "country") else (w.get("country") if isinstance(w, dict) else None)
        org = w.org if hasattr(w, "org") else (w.get("org") if isinstance(w, dict) else None)
        ns = w.name_servers if hasattr(w, "name_servers") else (w.get("name_servers") if isinstance(w, dict) else None)

        # normalize
        data["registrar"] = registrar or data["registrar"]
        # creation & expiration can be list/datetime
        def pick_date(d):
            if not d:
                return None
            if isinstance(d, list):
                return d[0]
            return d
        cdate = pick_date(creation)
        edate = pick_date(expiration)
        if isinstance(cdate, datetime):
            data["creation_date"] = cdate.isoformat()
        elif cdate:
            data["creation_date"] = str(cdate)
        if isinstance(edate, datetime):
            data["expiration_date"] = edate.isoformat()
        elif edate:
            data["expiration_date"] = str(edate)

        if data["creation_date"] != "N/A" and data["expiration_date"] != "N/A":
            try:
                # try to parse date string forms; use only date part if isoformat present
                cd_str = data["creation_date"].split("T")[0]
                ed_str = data["expiration_date"].split("T")[0]
                cd = datetime.fromisoformat(cd_str)
                ed = datetime.fromisoformat(ed_str)
                data["domain_age_days"] = (ed - cd).days
            except Exception:
                # ignore if can't compute
                pass

        data["country"] = country or data["country"]
        data["org"] = org or data["org"]
        if ns:
            data["name_servers"] = list(ns) if isinstance(ns, (list, tuple)) else [ns]

    except Exception:
        # swallow and return what we have
        pass

    return data

# ---------------------------
# Screenshot helper (legacy ScreenshotMachine)
# ---------------------------
def get_screenshot_url(url: str):
    # You can replace API_KEY with your own ScreenshotMachine / other service key
    API_KEY = os.getenv("SCREENSHOT_API_KEY")
    safe_url = url if url.startswith("http") else "http://" + url

    return (
        f"https://api.screenshotmachine.com/?key={API_KEY}"
        f"&url={safe_url}"
        f"&dimension=1024xfull"
        f"&device=desktop"
    )

def download_screenshot(url):
    try:
        ss_url = get_screenshot_url(url)
        resp = requests.get(ss_url, timeout=12)
        if resp.status_code != 200 or not resp.content:
            return None
        temp_path = os.path.join("static", "reports", f"shot_{safe_name_for_file(url)}.png")
        with open(temp_path, "wb") as f:
            f.write(resp.content)
        return temp_path
    except Exception:
        return None

# ---------------------------
# PhishTank Integration (AUTO on every scan)
# ---------------------------
def check_phishtank_api(url: str):
    """
    Working PhishTank API using the ONLY active endpoint:
    http://checkurl.staging.phishtank.com/checkurl/

    No API key required.
    """
    api_url = "http://checkurl.staging.phishtank.com/checkurl/"

    # Ensure URL starts with http/https
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    payload = {
        "url": url,
        "format": "xml"
    }

    # REQUIRED by PhishTank
    headers = {
        "User-Agent": "CyberShield-PhishCheck/1.0"
    }

    try:
        resp = requests.post(api_url, data=payload, headers=headers, timeout=10)

        if resp.status_code != 200:
            return {"error": f"HTTP {resp.status_code}", "status": "unknown"}

        xml_data = resp.text
        root = ET.fromstring(xml_data)

        result = root.find(".//url0")
        if result is None:
            return {
                "in_database": False,
                "verified": False,
                "phish_id": "",
                "status": "unknown",
                "raw_xml": xml_data
            }

        in_db = result.findtext("in_database") == "true"
        verified = result.findtext("verified") in ("true", "y")
        phish_id = result.findtext("phish_id") or ""

        if in_db and verified:
            status = "phishing"
        elif not in_db:
            status = "clean"
        else:
            status = "unknown"

        return {
            "in_database": in_db,
            "verified": verified,
            "phish_id": phish_id,
            "status": status,
            "raw_xml": xml_data
        }

    except Exception as e:
        return {"error": str(e), "status": "unknown"}

# ---------------------------
# AI Summary generator (new)  (unchanged)
# ---------------------------
def generate_ai_summary(url: str, feature_map: dict, whois_info: dict, top_features=None, max_sentences=3):
    """
    Build a short human-readable summary (2-3 sentences) describing why a site is suspicious or safe.
    Uses simple heuristics + page scan (if BeautifulSoup available).
    """
    bullets = []

    # WHOIS hints
    domain_age = whois_info.get("domain_age_days")
    if isinstance(domain_age, int):
        if domain_age < 30:
            bullets.append("The domain is very new.")
        elif domain_age < 365:
            bullets.append("The domain is relatively recently created.")

    # SSL / HTTPS issues
    try:
        ssl_val = int(feature_map.get("SSLfinal_State", 1))
        if ssl_val == -1:
            bullets.append("SSL/TLS certificate appears missing or invalid.")
        elif ssl_val == 0:
            bullets.append("SSL/TLS present but may have issues.")
    except Exception:
        pass

    # Shortening / https token / IP in URL
    try:
        if int(feature_map.get("Shortening_Service", 0)) == 1:
            bullets.append("URL uses a shortening service which hides destination.")
        if int(feature_map.get("HTTPS_token", 0)) == -1:
            bullets.append("Suspicious 'https' token in the domain (attempt to trick users).")
        if int(feature_map.get("having_IP_Address", 0)) == -1:
            bullets.append("The URL uses a raw IP address instead of a domain.")
    except Exception:
        pass

    # JS / UI tricks
    try:
        if int(feature_map.get("Iframe", 0)) == -1:
            bullets.append("IFrames embedding external content were detected.")
        if int(feature_map.get("popUpWidnow", 0)) == -1:
            bullets.append("Popup windows were detected.")
        if int(feature_map.get("on_mouseover", 0)) == -1:
            bullets.append("Mouseover JavaScript that may hijack UI was found.")
    except Exception:
        pass

    # Top features summary
    if top_features:
        top_names = ", ".join([n for n, _ in top_features[:3]])
        bullets.append(f"Top features influencing the model: {top_names}.")

    # Try to fetch page and scan for suspicious markers (password fields, common phishing keywords, external script hosts)
    page_notes = []
    try:
        resp = requests.get(url if url.startswith("http") else "http://" + url, timeout=6, allow_redirects=True)
        text = resp.text or ""
        if BeautifulSoup:
            soup = BeautifulSoup(text, "html.parser")
            # password input form detection
            if soup.find("input", {"type": "password"}) is not None:
                page_notes.append("Page contains password input fields (possible login form).")
            # forms submitting to mailto or external domain
            forms = soup.find_all("form")
            for f in forms:
                action = f.get("action") or ""
                if action.startswith("mailto:"):
                    page_notes.append("Form submits directly to email (mailto) — typical phishing pattern.")
                # form action external domain
                if action and "http" in action:
                    try:
                        from urllib.parse import urlparse
                        action_host = urlparse(action).hostname or ""
                        req_host = urlparse(resp.url).hostname or ""
                        if action_host and req_host and action_host != req_host:
                            page_notes.append("Form action posts to an external domain.")
                    except:
                        pass
            # script domains
            scripts = soup.find_all("script", src=True)
            external_scripts = 0
            for s in scripts:
                src = s.get("src")
                if src and src.startswith("http") and url not in src:
                    external_scripts += 1
            if external_scripts > 0:
                page_notes.append(f"Loads {external_scripts} external script(s).")

            # keyword search
            keywords = ["verify", "update", "account", "login", "password", "secure", "confirm", "bank"]
            found_k = []
            doc_text = soup.get_text(" ").lower()
            for k in keywords:
                if k in doc_text:
                    found_k.append(k)
            if found_k:
                page_notes.append(f"Contains suspicious keywords: {', '.join(sorted(set(found_k)))}.")
        else:
            low = (text or "").lower()
            if "password" in low:
                page_notes.append("Page text contains 'password' (possible login form).")
            for k in ["verify", "update", "login", "confirm"]:
                if k in low:
                    page_notes.append(f"Contains keyword '{k}'.")
    except Exception:
        # ignore network errors; no page notes
        pass

    # merge notes and bullets to a short natural language summary
    summary_parts = []
    # prefer the most explanatory bullets first
    if bullets:
        summary_parts.extend(bullets[:max_sentences])
    # add page_notes if still space
    for pn in page_notes:
        if len(summary_parts) >= max_sentences:
            break
        summary_parts.append(pn)

    # If nothing, return neutral statement
    if not summary_parts:
        return "No clear phishing indicators detected by automatic heuristics. Manual inspection recommended."

    # assemble into sentences
    full = " ".join([s.rstrip(".") + "." for s in summary_parts])
    return full

# ---------------------------
# Routes (index, auth, small endpoints)
# ---------------------------
@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        url = request.form.get("url", "").strip()

        if not url:
            return render_template(
                "index.html",
                error="Please provide a URL."
            )

        # --------------------
        # FEATURE EXTRACTION
        # --------------------
        extractor = FeatureExtraction(url)
        feature_list = extractor.getFeaturesList()
        all_features = list(zip(FEATURE_NAMES, feature_list))

        # build GUI feature details
        feature_details = []
        for name, value in all_features:

            if value == -1:
                color = "red"
                status = "Danger"
            elif value == 0:
                color = "orange"
                status = "Suspicious"
            else:
                color = "green"
                status = "Safe"

            explanation = FEATURE_EXPLANATIONS.get(name, {}).get(value, "")

            feature_details.append({
                "name": name,
                "status": status,
                "color": color,
                "explanation": explanation
            })

        # --------------------
        # ML PREDICTION
        # --------------------
        features_np = np.array(feature_list).reshape(1, -1)
        pred = forest.predict(features_np)[0]
        proba = float(forest.predict_proba(features_np)[0, 1])
        label = "Phishing" if int(pred) == 1 else "Legitimate"

        # --------------------
        # FEATURE IMPORTANCE
        # --------------------
        try:
            if SHAP_AVAILABLE:
                explainer = shap.TreeExplainer(forest)
                shap_vals = explainer.shap_values(features_np)
                shap_arr = shap_vals[1][0] if isinstance(shap_vals, list) else shap_vals[0]
                abs_vals = np.abs(shap_arr)
                importances = sorted(
                    zip(FEATURE_NAMES, abs_vals),
                    key=lambda x: x[1],
                    reverse=True
                )[:3]
            else:
                raise Exception()
        except:
            importances = sorted(
                zip(FEATURE_NAMES, forest.feature_importances_),
                key=lambda x: x[1],
                reverse=True
            )[:3]

        explain_path = create_explain_image(importances, url)
        explain_rel = None
        if explain_path:
            explain_rel = os.path.join("static", "explain", os.path.basename(explain_path))

        # --------------------
        # WHOIS
        # --------------------
        whois_info = get_whois_info(url)

        # --------------------
        # SCREENSHOT
        # --------------------
        screenshot_link = get_screenshot_url(url)

        # --------------------
        # PHISHTANK
        # --------------------
        phishtank_info = check_phishtank_api(url)

        # --------------------
        # AI SUMMARY
        # --------------------
        ai_summary = generate_ai_summary(
            url,
            dict(all_features),
            whois_info,
            top_features=importances
        )

        # --------------------
        # URLSCAN
        # --------------------
        try:
            urlscan_data = urlscan_submit_and_fetch(url, URLSCAN_API_KEY, 18)
        except:
            urlscan_data = None

        # --------------------
        # FINAL RENDER
        # --------------------
        return render_template(
            "index.html",
            url=url,
            prediction_text=label,
            xx=round(proba, 2),
            proba_full=proba,
            feature_details=feature_details,
            top_features=importances,
            explain_image=explain_rel,
            all_features=all_features,
            whois_info=whois_info,
            screenshot_link=screenshot_link,
            ai_summary=ai_summary,
            phishtank_info=phishtank_info,
            urlscan=urlscan_data
        )

    # ✅ GET REQUEST
    return render_template("index.html")



@app.route("/auth")
def auth():
    return render_template("auth.html")

@app.route("/detect_attacks", methods=["POST"])
def detect_attacks_route():
    data = request.get_json() or {}
    url = data.get("url")
    if not url:
        return jsonify({"error": "URL required"}), 400
    try:
        res = analyze_attacks(url)
        return jsonify(res)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/phishtank_lookup", methods=["POST"])
def phishtank_lookup():
    data = request.get_json() or {}
    url = data.get("url", "")
    if not url:
        return jsonify({"error": "URL required"}), 400
    try:
        info = check_phishtank_api(url)
        return jsonify(info)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ---------------------------
# URLScan route (AJAX)
# ---------------------------
@app.route("/urlscan", methods=["POST"])
def urlscan_route():
    data = request.get_json() or {}
    url = data.get("url", "")
    if not url:
        return jsonify({"error": "URL required"}), 400

    try:
        result = urlscan_submit_and_fetch(url, api_key=URLSCAN_API_KEY, poll_seconds=18)
        result_json = result.get("result_json") or {}

        # --- PAGE INFO ---
        page = result_json.get("page", {})
        ip_addr    = page.get("ip") or "N/A"
        asn        = page.get("asnname") or page.get("asn") or "N/A"
        country    = page.get("country") or "N/A"

        # --- VERDICTS (most accurate) ---
        verdicts = result_json.get("verdicts", {})
        overall  = verdicts.get("overall", {})
        is_malicious = overall.get("malicious", False)
        score       = overall.get("score", 0)

        # --- LISTS ---
        lists = result_json.get("lists", {})
        scripts = lists.get("scripts", [])
        domains = lists.get("domains", [])
        urls    = lists.get("urls", [])

        # --- BETTER malicious detection ---
        malicious_scripts = []
        for s in scripts:
            s_lower = s.lower()
            if any(word in s_lower for word in [
                "mal", "steal", "spy", "track", "keylog", "inject", "crypto", "evil", "attack"
            ]):
                malicious_scripts.append(s)

        # if still empty, show none (not all scripts)
        if not malicious_scripts:
            malicious_scripts = []

        # --- external hosts ---
        

        # --- redirects ---
        task = result_json.get("task", {})
        redirect_chain = task.get("redirects", [])  # REAL field

        safe = {
            "scan_id":     result.get("scan_id"),
            "result_url":  result.get("result_url"),
            "screenshot_url": result.get("screenshot_url"),
            "screenshot_path": result.get("screenshot_path"),

            "ip": ip_addr,
            "asn": asn,
            "country": country,

            "malicious_scripts": malicious_scripts,
          
            "redirect_chain": redirect_chain,

            "verdict_malicious": is_malicious,
            "verdict_score": score,

            "dom_available": True if result.get("dom") else False,
            "dom_snippet": (result.get("dom") or "")[:200],
            "full_scan_link": result.get("result_url"),
            "dom_link": f"https://urlscan.io/dom/{result.get('scan_id')}/",

            "error": result.get("error")
        }

        return jsonify(safe)

    except Exception as e:
        return jsonify({"error": str(e)}), 500

# --------------------------------------------------------
# Add BELOW function above download_report() route
# --------------------------------------------------------

def generate_risk_summary(url, feature_map, whois_info, prediction_label, proba_score, top_features=None):
    """
    Returns a short list of bullet points explaining the risk factors.
    Used in PDF report under 'Risk Explanation Summary'.
    """
    bullets = []

    # MODEL PREDICTION
    if prediction_label == "Phishing":
        bullets.append(f"The model classified this URL as **Phishing** with a confidence of {round(proba_score, 3)}.")
    else:
        bullets.append(f"The model classified this URL as **Legitimate** with a confidence of {round(proba_score, 3)}.")

    # WHOIS
    age = whois_info.get("domain_age_days")
    if isinstance(age, int):
        if age < 30:
            bullets.append("Domain is newly created (high phishing risk).")
        elif age < 180:
            bullets.append("Domain is relatively new (may be suspicious).")

    # SSL / URL Indicators
    try:
        if int(feature_map.get("SSLfinal_State", 1)) == -1:
            bullets.append("The site has an invalid or missing SSL certificate.")
    except:
        pass

    try:
        if int(feature_map.get("having_IP_Address", 0)) == -1:
            bullets.append("URL uses an IP address instead of a domain name.")
    except:
        pass

    try:
        if int(feature_map.get("HTTPS_token", 0)) == -1:
            bullets.append("URL contains misleading 'https' token.")
    except:
        pass

    try:
        if int(feature_map.get("Shortening_Service", 0)) == 1:
            bullets.append("URL uses a shortening service, hiding the destination.")
    except:
        pass

    # PAGE BEHAVIOR
    try:
        if int(feature_map.get("Iframe", 0)) == -1:
            bullets.append("Suspicious IFrames detected.")
        if int(feature_map.get("on_mouseover", 0)) == -1:
            bullets.append("Mouseover script detected (possible UI hijacking).")
        if int(feature_map.get("popUpWidnow", 0)) == -1:
            bullets.append("Popup windows detected (phishing tactic).")
    except:
        pass

    # TOP FEATURES
    if top_features:
        tf = ", ".join([name for name, _ in top_features[:3]])
        bullets.append(f"Top influencing features: {tf}")

    if not bullets:
        bullets.append("No major risk indicators detected. Manual review recommended.")

    return bullets

# --------------------------------------------------------
# Your download_report route starts here
# --------------------------------------------------------


    ...


# PART 3 of 3
# app.py (PDF generation, save_report, run)

# ---------------------------
# PDF generation route (full) - modified to include URLScan screenshot if available
# ---------------------------
@app.route("/download_report", methods=["POST"])
def download_report():
    url = request.form.get("url", "").strip()
    ui_prediction = request.form.get("prediction", "").strip()
    ui_pred_int = request.form.get("pred_int", None)
    ui_prob = request.form.get("prob", None)
    ui_ai_summary = request.form.get("ai_summary", "").strip()
    features_raw = request.form.get("features_json", "")
    ui_phishtank_raw = request.form.get("phishtank_raw", "").strip()

    # ---------------------------
    # FEATURE PARSING
    # ---------------------------
    items = []
    if features_raw:
        try:
            parsed = json.loads(features_raw)
            if isinstance(parsed, list):
                items = [(str(n), v) for n, v in parsed]
        except:
            items = []

    if not items:
        try:
            extractor = FeatureExtraction(url)
            vals = extractor.getFeaturesList()
            items = list(zip(FEATURE_NAMES, vals))
        except:
            items = [(n, "N/A") for n in FEATURE_NAMES]

    feature_map = {n: v for n, v in items}

    # ---------------------------
    # PROBABILITY
    # ---------------------------
    if ui_prob:
        try:
            proba_score = float(ui_prob)
        except:
            proba_score = None
    else:
        proba_score = None

    if proba_score is None:
        try:
            vals = [float(v) if str(v) not in ("N/A", "") else 0 for _, v in items]
            arr = np.array(vals).reshape(1, -1)
            proba_score = float(forest.predict_proba(arr)[0, 1])
        except:
            proba_score = 0.0

    # ---------------------------
    # PREDICTION LABEL — ALWAYS SAME AS GUI
    # ---------------------------
    prediction_label = ui_prediction


    # ---------------------------
    # FEATURE IMPORTANCE
    # ---------------------------
    try:
        if SHAP_AVAILABLE:
            explainer = shap.TreeExplainer(forest)
            shap_vals = explainer.shap_values(arr)
            shap_arr = shap_vals[1][0] if isinstance(shap_vals, list) else shap_vals[0]
            abs_vals = np.abs(shap_arr)
            importances = sorted(
                zip(FEATURE_NAMES, abs_vals),
                key=lambda x: x[1],
                reverse=True
            )[:3]
        else:
            importances = sorted(
                zip(FEATURE_NAMES, forest.feature_importances_),
                key=lambda x: x[1],
                reverse=True
            )[:3]
    except:
        importances = []

    # ---------------------------
    # WHOIS + SCREENSHOT
    # ---------------------------
    whois_info = get_whois_info(url)
    screenshot_path = download_screenshot(url)

    # ---------------------------
    # AI SUMMARY
    # ---------------------------
    if ui_ai_summary:
        ai_summary = ui_ai_summary
    else:
        ai_summary = generate_ai_summary(url, feature_map, whois_info, top_features=importances)

    # ---------------------------
    # PHISHTANK
    # ---------------------------
    if ui_phishtank_raw:
        try:
            phishtank_info = json.loads(ui_phishtank_raw)
        except:
            phishtank_info = check_phishtank_api(url)
    else:
        phishtank_info = check_phishtank_api(url)

    # ---------------------------
    # RISK SUMMARY
    # ---------------------------
    risk_bullets = generate_risk_summary(
        url,
        feature_map,
        whois_info,
        prediction_label,
        proba_score,
        top_features=importances
    )

    # ---------------------------
    # VALUE CONVERTER
    # ---------------------------
    def convert_value(val):
        try:
            vi = int(val)
        except:
            return str(val)

        if vi == 1:
            return "Legitimate / Safe"
        elif vi == 0:
            return "Suspicious"
        elif vi == -1:
            return "Phishing / Malicious"
        return str(val)

    # ---------------------------
    # PDF BUILD
    # ---------------------------
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()
    elems = []

    # LOGO
    logo_path = os.path.join("static", "image", "Blue_White_Simple_Cyber_Security_Logo-removebg-preview.png")
    if os.path.exists(logo_path):
        elems.append(Image(logo_path, width=120, height=120))
        elems.append(Spacer(1, 15))

    # TITLE
    elems.append(Paragraph("<b>CyberShield+ — URL Safety Report</b>", styles["Title"]))
    elems.append(Spacer(1, 20))

    # BASIC INFO
    elems.append(Paragraph(f"<b>URL:</b> {url}", styles["Normal"]))
    elems.append(Paragraph(f"<b>Prediction:</b> {prediction_label}", styles["Normal"]))
    elems.append(Paragraph(f"<b>Confidence:</b> {round(proba_score, 4)}", styles["Normal"]))
    elems.append(Paragraph(f"<b>Generated:</b> {datetime.utcnow().isoformat()}Z", styles["Normal"]))
    elems.append(Spacer(1, 15))

    # WHOIS
    elems.append(Paragraph("<b>WHOIS Summary</b>", styles["Heading3"]))
    for k in ["domain", "registrar", "creation_date", "expiration_date", "domain_age_days", "org", "country"]:
        elems.append(Paragraph(f"{k.title()}: {whois_info.get(k, 'N/A')}", styles["Normal"]))
    elems.append(Spacer(1, 15))

    # RISK BULLETS
    elems.append(Paragraph("<b>Risk Summary</b>", styles["Heading3"]))
    for b in risk_bullets:
        elems.append(Paragraph(f"• {b}", styles["Normal"]))
    elems.append(Spacer(1, 15))

    # AI SUMMARY
    elems.append(Paragraph("<b>AI-Based Explanation</b>", styles["Heading3"]))
    elems.append(Paragraph(ai_summary, styles["Normal"]))
    elems.append(Spacer(1, 15))

    # PHISHTANK
    elems.append(Paragraph("<b>PhishTank Result</b>", styles["Heading3"]))
    elems.append(Paragraph(str(phishtank_info), styles["Normal"]))
    elems.append(Spacer(1, 15))

    # SCREENSHOT
    elems.append(Paragraph("<b>Website Screenshot</b>", styles["Heading3"]))
    if screenshot_path and os.path.exists(screenshot_path):
        elems.append(Image(screenshot_path, width=420, height=280))
    else:
        elems.append(Paragraph("No screenshot available.", styles["Normal"]))
    elems.append(Spacer(1, 15))

    # FEATURES TABLE (STANDARD WIDTH)
   # FEATURES TABLE (STANDARD WIDTH)
    table_data = [["Feature", "Result", "Explanation"]]

    for name, val in items:

     explanation = FEATURE_EXPLANATIONS.get(name, {}).get(val, "")

     table_data.append([
        name,
        convert_value(val),
        explanation
    ])

    elems.append(Table(table_data, colWidths=[150, 120, 260]))

    # FINISH PDF
    doc.build(elems)
    buffer.seek(0)

    fname = f"cybershield_report_{safe_name_for_file(url)}.pdf"
    return send_file(buffer, as_attachment=True, download_name=fname, mimetype="application/pdf")







def save_phishing_url(url, confidence, features, whois_info, phishtank_info):
    record = {
        "url": url,
        "confidence": confidence,
        "features": features,
        "whois": whois_info,
        "phishtank": phishtank_info,
        "timestamp": datetime.utcnow()
    }

    if phishing_urls.find_one({"url": url}):
        return "URL already exists in database."

    phishing_urls.insert_one(record)
    return "URL added successfully to CyberShield database."


@app.route("/save_phishing", methods=["POST"])
def save_phishing():
    try:
        data = request.get_json() or {}

        url = data.get("url") or ""
        confidence = data.get("confidence") or 0
        features = data.get("features") or []
        whois_info = data.get("whois") or {}
        phishtank_info = data.get("phishtank") or {}

        if not url:
            return jsonify({"message": "URL missing"}), 400

        message = save_phishing_url(url, confidence, features, whois_info, phishtank_info)
        return jsonify({"message": message})

    except Exception as e:
        print("\n❌ SERVER ERROR:", e, "\n")
        return jsonify({"message": "Server error: " + str(e)}), 500




# --------- DB health check ----------
@app.route("/predict", methods=["POST"])
def predict_api():

    data = request.get_json()
    url = data.get("url")

    if not url:
        return jsonify({"error": "URL missing"}), 400

    extractor = FeatureExtraction(url)
    features = extractor.getFeaturesList()
    features_np = np.array(features).reshape(1, -1)

    pred = forest.predict(features_np)[0]

    if int(pred) == 1:
        result = "safe"
    else:
        result = "phishing"

    feature_details = []

    for name, value in zip(FEATURE_NAMES, features):

        explanation = FEATURE_EXPLANATIONS.get(name, {}).get(value, "")

        feature_details.append({
            "name": name,
            "value": value,
            "explanation": explanation
        })

    # WHOIS info
    whois_info = get_whois_info(url)

    return jsonify({
        "result": result,
        "features": feature_details,
        "domain": whois_info
    })


# --------- API: return all phishing records ----------

    
    
def api_phishing_list():
    try:
        rows = []
        cursor = phishing_urls.find().sort("timestamp", -1)
        for doc in cursor:
            rows.append({
                "_id": str(doc["_id"]),
                "url": doc.get("url", ""),
                "confidence": doc.get("confidence", 0),
                "whois": doc.get("whois", {}),
                "phishtank": doc.get("phishtank", {}),
                "features": doc.get("features", []),
                "timestamp": doc.get("timestamp").isoformat() if doc.get("timestamp") else ""
            })
        return jsonify({"ok": True, "rows": rows})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


# --------- API: return all phishing records ----------
@app.route("/api/phishing_urls", methods=["GET"])
def api_phishing_list():
    try:
        rows = []
        cursor = phishing_urls.find().sort("timestamp", -1)
        for doc in cursor:
            rows.append({
                "_id": str(doc["_id"]),
                "url": doc.get("url", ""),
                "confidence": doc.get("confidence", 0),
                "whois": doc.get("whois", {}),
                "phishtank": doc.get("phishtank", {}),
                "features": doc.get("features", []),
                "timestamp": doc.get("timestamp").isoformat() if doc.get("timestamp") else ""
            })
        return jsonify({"ok": True, "rows": rows})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/phishing_urls/<id>", methods=["DELETE"])
def api_delete_phishing(id):
    try:
        if not ObjectId.is_valid(id):
            return jsonify({"ok": False, "error": "Invalid id"}), 400
        
        res = phishing_urls.delete_one({"_id": ObjectId(id)})
        
        if res.deleted_count == 0:
            return jsonify({"ok": False, "error": "Not found"}), 404
        
        return jsonify({"ok": True, "message": "Deleted"})
    
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500
    # --------- Page: Phishing URL List UI ----------
@app.route("/phishing_list")
def phishing_list_page():
    return render_template("phishing_list.html")

if __name__ == "__main__":
    app.run(debug=True, port=5000)
