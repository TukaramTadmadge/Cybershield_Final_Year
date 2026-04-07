"""
Homograph / Unicode Domain Spoofing Detector for CyberShield.

Provides detect_homograph(url, brand_list=None) which analyses the domain for:
- punycode usage (xn--...)
- presence of non-ASCII characters
- mixed ASCII + non-ASCII characters (mixed-script)
- short edit-distance to a list of popular brand domains (to detect lookalikes)

Returns:
{
  "is_homograph": bool,
  "score": float,        # 0.0 - 1.0 likelihood
  "reasons": [str],
  "features": { ... }
}

Notes:
- brand_list is optional. If not provided, a small built-in brand list is used.
- The detector focuses on SLD (second-level domain) comparison for edit distance,
  e.g., for 'xn--pple-43d.com' the SLD is 'xn--pple-43d' (converted to unicode for human display).
"""

import urllib.parse
import unicodedata
from typing import Optional, Dict, Any, List


# Small default brand list (SLDs). You can extend this list or pass your own.
_DEFAULT_BRAND_LIST = [
    "google", "apple", "amazon", "facebook", "microsoft", "paypal",
    "bankofamerica", "chase", "wellsfargo", "github", "linkedin", "instagram"
]


def _to_unicode_domain(domain: str) -> str:
    """Convert a domain to its unicode representation (decoding punycode if present)."""
    try:
        # idna codec decodes/encodes punycode; handle each label
        labels = domain.split(".")
        u_labels = []
        for lab in labels:
            try:
                # If label is punycode (xn--...), decode; else keep as is
                if lab.startswith("xn--"):
                    u_labels.append(lab.encode("ascii").decode("idna"))
                else:
                    u_labels.append(lab)
            except Exception:
                u_labels.append(lab)
        return ".".join(u_labels)
    except Exception:
        return domain


def _get_sld(domain: str) -> str:
    """Return the second-level domain (SLD). For 'www.foo.com' returns 'foo'."""
    if not domain:
        return ""
    parts = domain.split(".")
    if len(parts) >= 2:
        return parts[-2]
    return parts[0]


def _has_non_ascii(s: str) -> bool:
    return any(ord(ch) > 127 for ch in s)


def _script_mix_count(s: str) -> int:
    """
    Heuristic: count distinct Unicode script categories present in the string
    using unicodedata.name. This is a rough proxy (good enough for mixed-script detection).
    """
    scripts = set()
    for ch in s:
        if ord(ch) <= 127:
            scripts.add("LATIN/ASCII")
            continue
        try:
            name = unicodedata.name(ch)
            # name often contains script or block hints like 'CYRILLIC', 'GREEK', 'CJK', 'ARABIC'
            parts = name.split()
            # look for known script tokens
            tokens = {"CYRILLIC", "GREEK", "ARMENIAN", "HEBREW", "ARABIC", "DEVANAGARI",
                      "HANGUL", "HIRAGANA", "KATAKANA", "CJK", "HANGUL", "ETHIOPIC"}
            found = tokens.intersection(set(parts))
            if found:
                scripts.update(found)
            else:
                # fallback to using the first word (e.g., "CJK" or descriptive)
                scripts.add(parts[0])
        except ValueError:
            # unnamed char -> group it as OTHER
            scripts.add("OTHER")
    return max(0, len(scripts))


def levenshtein(a: str, b: str) -> int:
    """Classic Levenshtein distance (iterative, memory-optimized)."""
    if a == b:
        return 0
    if len(a) == 0:
        return len(b)
    if len(b) == 0:
        return len(a)
    # ensure a is the shorter
    if len(a) > len(b):
        a, b = b, a
    previous_row = list(range(len(a) + 1))
    for i, cb in enumerate(b, start=1):
        current = [i] + [0] * len(a)
        for j, ca in enumerate(a, start=1):
            insertions = previous_row[j] + 1
            deletions = current[j - 1] + 1
            substitutions = previous_row[j - 1] + (0 if ca == cb else 1)
            current[j] = min(insertions, deletions, substitutions)
        previous_row = current
    return previous_row[-1]


def detect_homograph(url: str, brand_list: Optional[List[str]] = None) -> Dict[str, Any]:
    """
    Main detector.
    - url: input URL
    - brand_list: optional list of brand SLDs (strings) to compare against.
    """
    features: Dict[str, Any] = {}
    reasons: List[str] = []
    score = 0.0

    if brand_list is None:
        brand_list = _DEFAULT_BRAND_LIST

    # parse domain
    try:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.hostname or parsed.path
        if not domain:
            domain = url
    except Exception:
        domain = url

    # normalize: lower
    domain = (domain or "").strip().lower()
    features["raw_domain"] = domain

    # get unicode form (decode punycode labels)
    unicode_domain = _to_unicode_domain(domain)
    features["unicode_domain"] = unicode_domain

    # extract SLD (second-level domain) in both ascii & unicode forms
    sld_ascii = _get_sld(domain)
    sld_unicode = _get_sld(unicode_domain)
    features["sld_ascii"] = sld_ascii
    features["sld_unicode"] = sld_unicode

    # punycode detection
    is_punycode = any(label.startswith("xn--") for label in domain.split(".")) or (sld_ascii.startswith("xn--") or sld_unicode.startswith("xn--"))
    features["punycode_flag"] = bool(is_punycode)
    if is_punycode:
        reasons.append("Domain uses punycode encoding (xn-- label).")
        score += 0.4

    # non-ascii detection
    contains_non_ascii = _has_non_ascii(unicode_domain)
    features["contains_non_ascii"] = contains_non_ascii
    if contains_non_ascii:
        reasons.append("Domain contains non-ASCII/unicode characters.")
        score += 0.25

    # script mix check (approximation)
    script_count = _script_mix_count(unicode_domain)
    features["script_mix_count"] = script_count
    # mixed scripts (e.g., Latin + Cyrillic) is strong indicator
    if script_count >= 2:
        reasons.append(f"Domain contains characters from multiple Unicode scripts ({script_count} scripts detected).")
        score += 0.2

    # check visual similarity / edit distance to known brands (compare SLDs)
    min_dist = None
    closest_brand = None
    for brand in brand_list:
        try:
            d = levenshtein(sld_unicode, brand.lower())
        except Exception:
            d = 999
        if min_dist is None or d < min_dist:
            min_dist = d
            closest_brand = brand.lower()
    features["closest_brand"] = closest_brand
    features["min_edit_distance_to_brand"] = min_dist if min_dist is not None else -1

    # if edit distance small (<=2) and domain length similar => suspect
    if min_dist is not None:
        # normalization: small domain lengths require stricter threshold, so we use ratio
        if min_dist <= 2:
            reasons.append(f"Domain SLD is edit-distance {min_dist} from popular brand '{closest_brand}'.")
            # weight depends on length: shorter domain -> stronger signal
            if len(sld_unicode) <= 6:
                score += 0.25
            else:
                score += 0.15
        else:
            # small similarity but not too close
            if min_dist <= max(3, max(1, len(sld_unicode) // 4)):
                # minor suspicion
                score += 0.05

    # final normalization and decision
    score = max(0.0, min(1.0, score))
    # decide threshold: is homograph if score >= 0.45 OR punycode present + non-ascii
    is_homograph = (score >= 0.45) or (is_punycode and contains_non_ascii)

    result = {
        "is_homograph": bool(is_homograph),
        "score": round(score, 3),
        "reasons": reasons,
        "features": features
    }
    return result


# Quick self-test
if __name__ == "__main__":
    tests = [
        "https://www.apple.com",
        "https://www.xn--pple-43d.com",  # simulated punycode label (not a real mapping)
        "https://xn--80ak6aa92e.com",    # example punycode (may decode to russian-looking domain)
        "https://аpple.com",            # using Cyrillic 'а' (U+0430) vs Latin 'a' (visual spoof) - if environment supports
        "https://goog1e.com",
        "https://gòogle.com",           # unicode accent
        "https://safe-example.org"
    ]

    for t in tests:
        print("-" * 60)
        print("URL:", t)
        out = detect_homograph(t)
        print("is_homograph:", out["is_homograph"], "score:", out["score"])
        print("reasons:", out["reasons"])
        print("features:", out["features"])