"""
Hosting Detector module for CyberShield.

Provides detect_hosting(url, resolved_ip=None, historical_ips=None) which inspects the
domain's hosting/IP/ASN related indicators to surface suspicious hosting behavior.

Notes:
- This module uses local DNS resolution (socket) when resolved_ip is not provided.
- ASN lookups and passive DNS history are OUTSIDE the scope of this local module and
  should be integrated via external services (e.g., Team Cymru, ipinfo, passive DNS feeds).
  The function accepts `historical_ips` and `asn_info` optional args to allow the caller
  (Flask backend) to enrich detection with external data.
- Returns a dictionary:
    {
      "is_suspicious": bool,
      "score": float (0..1),
      "reasons": [str],
      "features": {...}
    }
"""

import socket
import urllib.parse
import ipaddress
from typing import Optional, Dict, Any, List, Tuple


def _is_private_or_reserved(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        # private, loopback, reserved, multicast, unspecified are considered non-public/reserved
        return ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    except Exception:
        return False


def _reverse_dns_for_ip(ip_str: str) -> Optional[str]:
    try:
        # gethostbyaddr returns (hostname, aliaslist, ipaddrlist)
        host, aliases, ips = socket.gethostbyaddr(ip_str)
        return host
    except Exception:
        return None


def _resolve_domain(domain: str) -> Optional[str]:
    try:
        # This returns a single IPv4/IPv6; for production you may want all addrs using getaddrinfo
        return socket.gethostbyname(domain)
    except Exception:
        return None


def detect_hosting(url: str,
                   resolved_ip: Optional[str] = None,
                   historical_ips: Optional[List[Tuple[str, str]]] = None,
                   asn_info: Optional[Dict[str, Any]] = None
                   ) -> Dict[str, Any]:
    """
    Detect suspicious hosting / IP / ASN indicators for a URL.

    Parameters:
      - url: input URL string
      - resolved_ip: optional pre-resolved IP (string) so caller can provide accurate DNS result
      - historical_ips: optional list of (ip, timestamp_str) tuples representing past observed IPs
      - asn_info: optional dict with ASN metadata, e.g. {"asn": 12345, "owner": "Some ASN Owner", "is_suspicious": True}

    Returns: dict with keys "is_suspicious", "score", "reasons", "features"
    """
    reasons = []
    features: Dict[str, Any] = {}
    score = 0.0

    # Parse domain
    domain = ""
    try:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.hostname or ""
    except Exception:
        domain = ""

    features["domain"] = domain

    # Resolve IP if not provided
    ip = resolved_ip
    if not ip:
        ip = _resolve_domain(domain)
    features["resolved_ip"] = ip

    if not ip:
        reasons.append("Could not resolve domain to an IP address.")
        features["reverse_dns"] = None
        score += 0.25
        result = {
            "is_suspicious": score >= 0.5,
            "score": round(score, 3),
            "reasons": reasons,
            "features": features
        }
        return result

    # IP-level checks
    try:
        ip_obj = ipaddress.ip_address(ip)
        features["ip_version"] = 4 if ip_obj.version == 4 else 6
        features["is_private_or_reserved"] = _is_private_or_reserved(ip)
        if features["is_private_or_reserved"]:
            reasons.append("Resolved IP is private/reserved/loopback/multicast — unusual for public websites.")
            score += 0.35
    except Exception:
        features["ip_version"] = None
        features["is_private_or_reserved"] = None

    # Reverse DNS check
    rev = _reverse_dns_for_ip(ip)
    features["reverse_dns"] = rev
    if rev:
        domain_lower = domain.lower()
        if domain_lower and domain_lower.split('.')[-2:] and domain_lower not in rev.lower():
            reasons.append("Reverse DNS hostname does not contain the domain name (possible hosting mismatch).")
            score += 0.15

    # Historical IP churn check (if provided)
    features["historical_ip_count"] = 0
    if historical_ips:
        try:
            features["historical_ip_count"] = len(historical_ips)
            unique_ips = set(ip for ip, t in historical_ips)
            features["historical_unique_ip_count"] = len(unique_ips)
            if len(unique_ips) >= 3:
                reasons.append(f"Domain resolved to {len(unique_ips)} distinct IPs in recent history (hosting churn).")
                score += 0.25
            elif len(unique_ips) == 2:
                reasons.append("Domain resolved to 2 distinct IPs in recent history (possible hosting churn).")
                score += 0.08
        except Exception:
            pass

    # ASN info if provided
    features["asn_info"] = asn_info or {}
    if asn_info:
        try:
            if asn_info.get("is_suspicious"):
                reasons.append("ASN/hosting provider flagged suspicious by external feed.")
                score += 0.30
            if asn_info.get("owner_similarity_score") is not None and asn_info.get("owner_similarity_score") < 0.3:
                reasons.append("ASN owner is not similar to expected brand owner (low similarity score).")
                score += 0.18
        except Exception:
            pass

    # Optional ASN country info
    if asn_info and asn_info.get("country"):
        features["asn_country"] = asn_info.get("country")

    # Final decision
    is_suspicious = score >= 0.5

    result = {
        "is_suspicious": bool(is_suspicious),
        "score": round(min(1.0, score), 3),
        "reasons": reasons,
        "features": features
    }
    return result


# Self-test
if __name__ == "__main__":
    tests = [
        {"url": "https://example.com/", "resolved_ip": "93.184.216.34"},
        {"url": "https://localhost/", "resolved_ip": "127.0.0.1"},
        {"url": "https://suspicious.test/", "resolved_ip": "192.0.2.5",
         "historical_ips": [("192.0.2.5", "2025-10-01"), ("198.51.100.7", "2025-10-05"), ("203.0.113.9", "2025-10-09")]},
        {"url": "https://no-resolve.example/", "resolved_ip": None},
        {"url": "https://cloud.example/", "resolved_ip": "203.0.113.5",
         "asn_info": {"is_suspicious": True, "owner_similarity_score": 0.1}}
    ]

    for t in tests:
        print("="*60)
        print("Test input:", t)
        res = detect_hosting(
            t["url"],
            resolved_ip=t.get("resolved_ip"),
            historical_ips=t.get("historical_ips"),
            asn_info=t.get("asn_info")
        )
        print("Result:", res)
