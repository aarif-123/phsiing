"""
26 Lexical & Host Feature Extractor for Fast-Gate URL Classification.
Compliant with IEEE SRS & SIH25159 Specification.
"""

from __future__ import annotations

import ipaddress
import math
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse
import numpy as np

FEATURE_NAMES: List[str] = [
    "url_length",
    "domain_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "at_symbol_count",
    "digit_ratio",
    "shannon_entropy_domain",
    "shannon_entropy_path",
    "has_ip_address",
    "is_punycode",
    "subdomain_count",
    "brand_in_subdomain",
    "suspicious_tld",
    "https_flag",
    "has_suspicious_keywords",
    "path_depth",
    "has_hex_obfuscation",
    "vowel_consonant_ratio",
    "longest_token_length",
    "token_count",
    "has_double_slash_redirect",
    "special_char_count",
    "anchor_tag_count",
    "tld_in_subdomain",
]

SUSPICIOUS_TLDS = {
    "top", "xyz", "club", "work", "click", "buzz", "fit", "gq",
    "cf", "ml", "tk", "ga", "rest", "cam", "live", "guru", "pw",
    "date", "racing", "loan", "win", "stream", "icu", "surf"
}

HIGH_VALUE_BRANDS = [
    "aicte", "sbi", "onlinesbi", "digilocker", "gov", "nic", "uidai",
    "incometax", "scholarship", "nsp", "swayam", "nptel", "ugc",
    "paypal", "google", "microsoft", "apple", "amazon", "netflix", "bank"
]

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "verification", "secure", "security", "account",
    "update", "banking", "kyc", "scholarship", "authenticate", "confirm",
    "portal", "password", "credential", "suspend", "free", "claim"
]

HEX_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")
DOUBLE_SLASH_PATTERN = re.compile(r"(?<!:)//")


def compute_shannon_entropy(string: str) -> float:
    """Computes Shannon entropy: H(S) = -sum(P(c) * log2(P(c)))."""
    if not string:
        return 0.0
    length = len(string)
    frequencies = {}
    for char in string:
        frequencies[char] = frequencies.get(char, 0) + 1

    entropy = 0.0
    for count in frequencies.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def is_ip_host(host: str) -> bool:
    """Checks whether the host is an IPv4 or IPv6 address."""
    clean = host.strip()
    if clean.startswith("[") and "]" in clean:
        # Bracketed IPv6 e.g. [2001:db8::1]:8080 or [2001:db8::1]
        clean = clean[1:clean.index("]")]
    elif clean.count(":") == 1:
        # IPv4 with port e.g. 192.168.1.1:8080
        clean = clean.split(":")[0]
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def extract_url_features(url: str) -> Tuple[Dict[str, Any], np.ndarray]:
    """
    Extracts the standardized 26-dimensional feature vector from a URL.
    Returns:
        (feature_dict, feature_vector_numpy_1x26)
    """
    url_clean = url.strip()
    parsed = urlparse(url_clean)

    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path
    query = parsed.query
    fragment = parsed.fragment

    # Split host and port
    host = netloc.split(":")[0]

    # Feature 1: Total URL length
    url_length = len(url_clean)

    # Feature 2: Domain length
    domain_length = len(host)

    # Feature 3: Path length
    path_length = len(path)

    # Feature 4: Query length
    query_length = len(query)

    # Feature 5: Dot count in domain and path
    dot_count = url_clean.count(".")

    # Feature 6: Hyphen count
    hyphen_count = url_clean.count("-")

    # Feature 7: At symbol count
    at_symbol_count = url_clean.count("@")

    # Feature 8: Digit ratio in domain
    digit_count = sum(1 for c in host if c.isdigit())
    digit_ratio = round(digit_count / max(domain_length, 1), 4)

    # Feature 9 & 10: Shannon Entropies
    entropy_domain = compute_shannon_entropy(host)
    entropy_path = compute_shannon_entropy(path)

    # Feature 11: Host is IP address
    has_ip = 1.0 if is_ip_host(host) else 0.0

    # Feature 12: Punycode or non-ascii homoglyphs
    is_punycode = 1.0 if "xn--" in host else 0.0

    # Domain tokenization
    host_parts = host.split(".")
    tld = host_parts[-1] if host_parts else ""

    # Handle 2-part ccTLDs like .gov.in, .nic.in, .ac.in, .edu.in, .co.in, .co.uk
    is_two_part_tld = len(host_parts) >= 3 and host_parts[-2] in ["gov", "nic", "ac", "edu", "co", "org", "net"] and len(host_parts[-1]) == 2
    if is_two_part_tld:
        subdomain_parts = host_parts[:-3] if len(host_parts) > 3 else []
        apex_domain = ".".join(host_parts[-3:])
    else:
        subdomain_parts = host_parts[:-2] if len(host_parts) > 2 else []
        apex_domain = ".".join(host_parts[-2:]) if len(host_parts) >= 2 else host

    subdomain_count = float(len(subdomain_parts))

    # Feature 14: Brand in subdomain
    # Triggered only if a brand appears in genuine subdomains while absent from apex domain
    brand_in_sub = 0.0
    for brand in HIGH_VALUE_BRANDS:
        for sub in subdomain_parts:
            if brand in sub and brand not in apex_domain:
                brand_in_sub = 1.0
                break
        if brand_in_sub == 1.0:
            break

    # Feature 15: Suspicious TLD
    suspicious_tld_flag = 1.0 if tld in SUSPICIOUS_TLDS else 0.0

    # Feature 16: HTTPS flag
    https_flag = 1.0 if scheme == "https" else 0.0

    # Feature 17: Suspicious keywords count in domain and path
    url_lower = url_clean.lower()
    keyword_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower)

    # Feature 18: Path depth
    path_depth = float(len([p for p in path.split("/") if p]))

    # Feature 19: Percent-encoded hex obfuscation
    has_hex = 1.0 if len(HEX_PATTERN.findall(url_clean)) > 0 else 0.0

    # Feature 20: Vowel to consonant ratio in domain
    vowels = sum(1 for c in host if c in "aeiou")
    consonants = sum(1 for c in host if c.isalpha() and c not in "aeiou")
    vowel_ratio = round(vowels / max(consonants, 1), 4)

    # Feature 21 & 22: Token length and count
    tokens = re.split(r"[-_./?=&@]", url_clean)
    tokens = [t for t in tokens if t]
    longest_token = max((len(t) for t in tokens), default=0)
    token_count = float(len(tokens))

    # Feature 23: Double slash in path redirect
    has_double_slash = 1.0 if DOUBLE_SLASH_PATTERN.search(path) is not None else 0.0

    # Feature 24: Special non-alphanumeric character count
    special_chars = sum(1 for c in url_clean if not c.isalnum() and c not in ".:/-")

    # Feature 25: Anchor fragment presence
    has_anchor = 1.0 if fragment else 0.0

    # Feature 26: Embedded secondary TLD in subdomain (e.g. sbi.com.attacker.org)
    tld_in_sub = 0.0
    for sub in subdomain_parts:
        if any(sub.endswith(f".{t}") or sub == t for t in ["com", "org", "net", "gov", "edu", "in"]):
            tld_in_sub = 1.0
            break

    feature_dict: Dict[str, Any] = {
        "url_length": float(url_length),
        "domain_length": float(domain_length),
        "path_length": float(path_length),
        "query_length": float(query_length),
        "dot_count": float(dot_count),
        "hyphen_count": float(hyphen_count),
        "at_symbol_count": float(at_symbol_count),
        "digit_ratio": float(digit_ratio),
        "shannon_entropy_domain": float(entropy_domain),
        "shannon_entropy_path": float(entropy_path),
        "has_ip_address": float(has_ip),
        "is_punycode": float(is_punycode),
        "subdomain_count": float(subdomain_count),
        "brand_in_subdomain": float(brand_in_sub),
        "suspicious_tld": float(suspicious_tld_flag),
        "https_flag": float(https_flag),
        "has_suspicious_keywords": float(keyword_hits),
        "path_depth": float(path_depth),
        "has_hex_obfuscation": float(has_hex),
        "vowel_consonant_ratio": float(vowel_ratio),
        "longest_token_length": float(longest_token),
        "token_count": float(token_count),
        "has_double_slash_redirect": float(has_double_slash),
        "special_char_count": float(special_chars),
        "anchor_tag_count": float(has_anchor),
        "tld_in_subdomain": float(tld_in_sub),
    }

    # Construct vector in exact canonical order
    vector = np.array([feature_dict[name] for name in FEATURE_NAMES], dtype=np.float32).reshape(1, -1)
    return feature_dict, vector
