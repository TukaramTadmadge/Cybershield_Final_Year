# feature.py
# FeatureExtraction class: returns 30 features used by the model.
# Note: This uses network lookups (requests, whois). Use responsibly.

import re
import socket
import requests
from urllib.parse import urlparse
from bs4 import BeautifulSoup
import whois
from datetime import datetime

REQUEST_HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; CyberShield/1.0)"}
REQUEST_TIMEOUT = 7

class FeatureExtraction:
    def __init__(self, url):
        self.url = url if url.startswith("http") else "http://" + url
        self.domain = self.get_domain()
        self.features = []
        self.extract_features()

    def get_domain(self):
        try:
            domain = urlparse(self.url).netloc
            return domain.replace("www.", "")
        except:
            return ""

    def is_domain_resolvable(self):
        if not self.domain:
            return False
        try:
            socket.gethostbyname(self.domain)
            return True
        except:
            return False

    def extract_features(self):
        # If domain not resolvable, set all features to -1
        if not self.is_domain_resolvable():
            self.features = [-1] * 30
            return

        self.features = [
            self.using_ip(),
            self.long_url(),
            self.short_url(),
            self.symbol_at(),
            self.redirecting(),
            self.prefix_suffix(),
            self.sub_domains(),
            self.ssl_final_state(),
            self.domain_registration_length(),
            self.favicon(),
            self.port(),
            self.https_token(),
            self.request_url(),
            self.url_of_anchor(),
            self.links_in_tags(),
            self.sfh(),
            self.submit_to_email(),
            self.abnormal_url(),
            self.redirect(),
            self.on_mouseover(),
            self.right_click(),
            self.popup_window(),
            self.iframe(),
            self.age_of_domain(),
            self.dns_record(),
            self.web_traffic(),
            self.page_rank(),
            self.google_index(),
            self.links_pointing_to_page(),
            self.stats_report()
        ]

    def getFeaturesList(self):
        return self.features

    # --- Individual feature implementations ---

    def using_ip(self):
        try:
            return -1 if re.match(r"^\d+\.\d+\.\d+\.\d+", self.url) else 1
        except:
            return -1

    def long_url(self):
        try:
            return -1 if len(self.url) >= 75 else 1
        except:
            return -1

    def short_url(self):
        try:
            shortening_services = r"bit\.ly|goo\.gl|tinyurl\.com|ow\.ly|t\.co|buff\.ly"
            return -1 if re.search(shortening_services, self.url) else 1
        except:
            return -1

    def symbol_at(self):
        return -1 if "@" in self.url else 1

    def redirecting(self):
        try:
            return -1 if self.url.rfind("//") > 6 else 1
        except:
            return -1

    def prefix_suffix(self):
        return -1 if "-" in self.domain else 1

    def sub_domains(self):
        try:
            parts = self.domain.split('.')
            return -1 if len(parts) > 3 else 1
        except:
            return -1

    def ssl_final_state(self):
        return 1 if self.url.lower().startswith("https") else -1

    def domain_registration_length(self):
        try:
            w = whois.whois(self.domain)
            expiration = w.expiration_date
            if isinstance(expiration, list):
                expiration = expiration[0]
            days = (expiration - datetime.now()).days
            return 1 if days >= 365 else -1
        except:
            return -1

    def favicon(self):
        try:
            r = requests.get(self.url, headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT)
            soup = BeautifulSoup(r.text, "html.parser")
            icon = soup.find("link", rel=lambda x: x and "icon" in x.lower())
            if icon and icon.get("href"):
                href = icon.get("href")
                # If favicon not from same domain -> suspicious
                return -1 if self.domain not in href else 1
            return 1
        except:
            return -1

    def port(self):
        # placeholder: assume standard port => safe
        return 1

    def https_token(self):
        return -1 if "https" in self.domain.lower() else 1

    def request_url(self):
        try:
            r = requests.get(self.url, headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT)
            soup = BeautifulSoup(r.text, "html.parser")
            imgs = soup.find_all("img", src=True)
            total = len(imgs)
            external = sum(1 for img in imgs if self.domain not in img.get("src", ""))
            if total == 0:
                return 1
            return -1 if (external / total) > 0.5 else 1
        except:
            return -1

    def url_of_anchor(self):
        try:
            r = requests.get(self.url, headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT)
            soup = BeautifulSoup(r.text, "html.parser")
            anchors = soup.find_all("a", href=True)
            total = len(anchors)
            unsafe = sum(1 for a in anchors if "#" in a.get("href", "") or "javascript" in a.get("href", "").lower() or self.domain not in a.get("href", ""))
            if total == 0:
                return 1
            return -1 if (unsafe / total) > 0.67 else 1
        except:
            return -1

    def links_in_tags(self):
        try:
            r = requests.get(self.url, headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT)
            soup = BeautifulSoup(r.text, "html.parser")
            metas = soup.find_all("meta")
            links = soup.find_all("link")
            scripts = soup.find_all("script")
            total = len(metas) + len(links) + len(scripts)
            external = sum(1 for tag in (metas + links + scripts) if self.domain not in str(tag))
            if total == 0:
                return 1
            return -1 if (external / total) > 0.5 else 1
        except:
            return -1

    def sfh(self):
        try:
            r = requests.get(self.url, headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT)
            soup = BeautifulSoup(r.text, "html.parser")
            forms = soup.find_all("form", action=True)
            for form in forms:
                act = form.get("action", "")
                if act == "" or "about:blank" in act or self.domain not in act:
                    return -1
            return 1
        except:
            return -1

    def submit_to_email(self):
        try:
            r = requests.get(self.url, headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT)
            return -1 if "mailto:" in r.text else 1
        except:
            return -1

    def abnormal_url(self):
        try:
            w = whois.whois(self.domain)
            return 1 if w.domain_name else -1
        except:
            return -1

    def redirect(self):
        try:
            r = requests.get(self.url, headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT, allow_redirects=True)
            return -1 if len(r.history) > 1 else 1
        except:
            return -1

    def on_mouseover(self):
        try:
            r = requests.get(self.url, headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT)
            return -1 if "onmouseover" in r.text.lower() else 1
        except:
            return -1

    def right_click(self):
        try:
            r = requests.get(self.url, headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT)
            return -1 if "event.button==2" in r.text else 1
        except:
            return -1

    def popup_window(self):
        try:
            r = requests.get(self.url, headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT)
            return -1 if "alert(" in r.text.lower() else 1
        except:
            return -1

    def iframe(self):
        try:
            r = requests.get(self.url, headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT)
            return -1 if "<iframe" in r.text.lower() else 1
        except:
            return -1

    def age_of_domain(self):
        try:
            w = whois.whois(self.domain)
            creation = w.creation_date
            if isinstance(creation, list):
                creation = creation[0]
            age_days = (datetime.now() - creation).days
            return 1 if age_days > 180 else -1
        except:
            return -1

    def dns_record(self):
        try:
            w = whois.whois(self.domain)
            return 1 if w else -1
        except:
            return -1

    def web_traffic(self):
        # Unknown without external API — return 0 for 'unknown'
        return 0

    def page_rank(self):
        return 0

    def google_index(self):
        try:
            q = f"https://www.google.com/search?q=site:{self.domain}"
            r = requests.get(q, headers=REQUEST_HEADERS, timeout=REQUEST_TIMEOUT)
            return 1 if "did not match any documents" not in r.text else -1
        except:
            return -1

    def links_pointing_to_page(self):
        return 0

    def stats_report(self):
        return 0
