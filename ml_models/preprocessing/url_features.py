"""Deterministic lexical and structural URL feature extraction + character sequence encoding.

All operations run strictly offline on the URL string without making any network connections.
"""

from collections import Counter
import ipaddress
import math
import re
from urllib.parse import urlparse

import numpy as np

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "shorturl.at", "cutt.ly", "tiny.cc", "soo.gd", "s.id", "rebrand.ly",
}

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "account", "update", "banking", "paypal",
    "signin", "wallet", "confirm", "password", "credential", "webscr",
    "support", "suspended", "unlock", "billing", "invoice", "auth",
]

FEATURE_NAMES = [
    "url_length",
    "domain_length",
    "path_length",
    "query_length",
    "dot_count",
    "subdomain_count",
    "has_ip_address",
    "uses_https",
    "has_at_symbol",
    "hyphen_count",
    "underscore_count",
    "slash_count",
    "qmark_count",
    "equal_count",
    "ampersand_count",
    "special_char_count",
    "digit_count",
    "digit_ratio",
    "letter_ratio",
    "uses_url_shortener",
    "suspicious_keyword_count",
    "has_double_slash_redirect",
    "has_non_standard_port",
    "url_entropy",
]

FEATURE_DESCRIPTIONS = {
    "url_length": "Total URL character length",
    "domain_length": "Hostname / domain length",
    "path_length": "URL path length",
    "query_length": "Query string length",
    "dot_count": "Number of '.' characters in URL",
    "subdomain_count": "Number of subdomain labels",
    "has_ip_address": "IP literal used instead of domain name",
    "uses_https": "HTTPS scheme indicator (1 = HTTPS)",
    "has_at_symbol": "Presence of '@' symbol in URL",
    "hyphen_count": "Number of '-' characters",
    "underscore_count": "Number of '_' characters",
    "slash_count": "Number of '/' characters",
    "qmark_count": "Number of '?' characters",
    "equal_count": "Number of '=' characters",
    "ampersand_count": "Number of '&' characters",
    "special_char_count": "Non-alphanumeric character count",
    "digit_count": "Total digits in URL",
    "digit_ratio": "Proportion of digits in URL",
    "letter_ratio": "Proportion of letters in URL",
    "uses_url_shortener": "Known URL shortener domain",
    "suspicious_keyword_count": "Phishing lure keyword count",
    "has_double_slash_redirect": "Extra '//' redirect sequence in path",
    "has_non_standard_port": "Non-standard port specified",
    "url_entropy": "Shannon entropy of URL characters",
}

# Fixed printable ASCII vocabulary for Deep Learning character-sequence models
CHAR_VOCAB = list(
    "abcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!$&'()*+,;=%"
)
CHAR_TO_IDX = {ch: idx + 1 for idx, ch in enumerate(CHAR_VOCAB)}  # 0 = pad, len+1 = OOV
OOV_IDX = len(CHAR_VOCAB) + 1
VOCAB_SIZE = len(CHAR_VOCAB) + 2


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


def _strip_port(netloc: str) -> tuple[str, int | None]:
    host_part = netloc.split("@")[-1]
    if host_part.startswith("["):
        # IPv6 literal
        end = host_part.find("]")
        if end != -1:
            host = host_part[1:end]
            rest = host_part[end + 1 :]
            port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else None
            return host, port
    if ":" in host_part:
        host, maybe_port = host_part.rsplit(":", 1)
        if maybe_port.isdigit():
            return host, int(maybe_port)
    return host_part, None


def _is_ip_literal(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))


def parse_url_components(raw_url: str) -> dict:
    """Parse URL safely offline without performing DNS or HTTP lookups."""
    url = (raw_url or "").strip()
    parse_target = url if "://" in url else f"http://{url}"
    parsed = urlparse(parse_target)
    host, port = _strip_port(parsed.netloc.lower())
    labels = [lbl for lbl in host.split(".") if lbl]
    if _is_ip_literal(host):
        tld = ""
        subdomain = ""
        subdomain_count = 0
    elif len(labels) >= 2:
        tld = labels[-1]
        subdomain_labels = labels[:-2]
        subdomain = ".".join(subdomain_labels)
        subdomain_count = len(subdomain_labels)
    else:
        tld = ""
        subdomain = ""
        subdomain_count = 0

    return {
        "url": url,
        "scheme": parsed.scheme.lower() if "://" in url else "",
        "domain": host,
        "port": port,
        "subdomain": subdomain,
        "subdomain_count": subdomain_count,
        "tld": tld,
        "path": parsed.path or "",
        "query": parsed.query or "",
    }


def extract_url_features(raw_url: str) -> tuple[dict, dict]:
    """Extract parsed components and 24 lexical/structural features for a URL."""
    comp = parse_url_components(raw_url)
    url = comp["url"]
    lowered = url.lower()
    url_len = len(url)
    digits = sum(1 for ch in url if ch.isdigit())
    letters = sum(1 for ch in url if ch.isalpha())
    special_chars = sum(1 for ch in url if not ch.isalnum())

    after_scheme = url.split("://", 1)[1] if "://" in url else url
    double_slash_redirect = 1 if "//" in after_scheme else 0

    kw_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lowered)
    non_std_port = 1 if (comp["port"] is not None and comp["port"] not in (80, 443)) else 0

    features = {
        "url_length": url_len,
        "domain_length": len(comp["domain"]),
        "path_length": len(comp["path"]),
        "query_length": len(comp["query"]),
        "dot_count": url.count("."),
        "subdomain_count": comp["subdomain_count"],
        "has_ip_address": 1 if _is_ip_literal(comp["domain"]) else 0,
        "uses_https": 1 if comp["scheme"] == "https" else 0,
        "has_at_symbol": 1 if "@" in url else 0,
        "hyphen_count": url.count("-"),
        "underscore_count": url.count("_"),
        "slash_count": url.count("/"),
        "qmark_count": url.count("?"),
        "equal_count": url.count("="),
        "ampersand_count": url.count("&"),
        "special_char_count": special_chars,
        "digit_count": digits,
        "digit_ratio": round(digits / max(url_len, 1), 4),
        "letter_ratio": round(letters / max(url_len, 1), 4),
        "uses_url_shortener": 1 if comp["domain"] in URL_SHORTENERS else 0,
        "suspicious_keyword_count": kw_count,
        "has_double_slash_redirect": double_slash_redirect,
        "has_non_standard_port": non_std_port,
        "url_entropy": shannon_entropy(url),
    }
    return comp, features


def vectorize_url_features(raw_url: str) -> np.ndarray:
    """Return ordered 1D float32 array matching FEATURE_NAMES."""
    _, feats = extract_url_features(raw_url)
    return np.array([float(feats[name]) for name in FEATURE_NAMES], dtype=np.float32)


def batch_extract_url_features(urls) -> np.ndarray:
    """Vectorize an iterable of URL strings into shape (N, len(FEATURE_NAMES))."""
    rows = []
    for u in urls:
        _, feats = extract_url_features(str(u))
        rows.append([float(feats[name]) for name in FEATURE_NAMES])
    return np.asarray(rows, dtype=np.float32)


def encode_url_sequence(raw_url: str, max_len: int = 200) -> np.ndarray:
    """Encode a URL string into fixed-length integer character IDs for CNN/Bi-LSTM models."""
    text = (raw_url or "").strip().lower()[:max_len]
    seq = np.zeros((max_len,), dtype=np.int32)
    for idx, ch in enumerate(text):
        seq[idx] = CHAR_TO_IDX.get(ch, OOV_IDX)
    return seq


def batch_encode_url_sequences(urls, max_len: int = 200) -> np.ndarray:
    """Batch-encode an iterable of URLs into shape (N, max_len)."""
    arr = np.zeros((len(urls), max_len), dtype=np.int32)
    for i, u in enumerate(urls):
        text = str(u).strip().lower()[:max_len]
        for j, ch in enumerate(text):
            arr[i, j] = CHAR_TO_IDX.get(ch, OOV_IDX)
    return arr
