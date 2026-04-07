import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse


def detect_tls(url):
    result = {
        "is_tls_issue": False,
        "score": 0,
        "reasons": [],
        "features": {},
    }

    parsed = urlparse(url)
    hostname = parsed.netloc or parsed.path
    if not hostname:
        result["reasons"].append("Invalid URL")
        result["is_tls_issue"] = True
        result["score"] = 1
        return result

    if ":" in hostname:
        hostname = hostname.split(":")[0]

    context = ssl.create_default_context()

    try:
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

        # Extract certificate fields
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))

        issued_to = subject.get("commonName", "")
        issued_by = issuer.get("commonName", "")

        not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z")
        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days_left = (not_after - datetime.utcnow()).days

        result["features"] = {
            "issued_to": issued_to,
            "issued_by": issued_by,
            "valid_from": str(not_before),
            "valid_till": str(not_after),
            "days_left": days_left,
        }

        # REAL TLS ISSUES ONLY
        # 1) Certificate expired
        if days_left < 0:
            result["reasons"].append("Expired certificate")
            result["is_tls_issue"] = True
            result["score"] += 2

        # 2) Self-Signed → REAL threat
        if issued_to == issued_by:
            result["reasons"].append("Self-signed certificate")
            result["is_tls_issue"] = True
            result["score"] += 2

        # 3) Hostname mismatch (REAL issue)
        san_list = cert.get("subjectAltName", [])
        san_domains = [entry[1] for entry in san_list if entry[0] == "DNS"]

        hostname_valid = any(hostname == domain or hostname.endswith(domain.replace("*.", "")) for domain in san_domains)

        if not hostname_valid:
            result["reasons"].append("Hostname does not match certificate SAN")
            result["is_tls_issue"] = True
            result["score"] += 2

    except Exception as e:
        result["reasons"].append(f"TLS connection failed: {str(e)}")
        result["score"] = 2
        result["is_tls_issue"] = True
        return result

    return result