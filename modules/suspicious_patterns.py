"""Rule-based suspicious pattern identification for files and URLs.

Clearly separated from ML/DL predictions; indicators highlight characteristics warranting
investigator review and do not assert confirmed malware or cybercrime on their own.
"""

from pathlib import Path
import re

from ml_models.preprocessing.url_features import SUSPICIOUS_KEYWORDS

DOUBLE_EXTENSION_RE = re.compile(
    r"\.(pdf|docx?|xlsx?|txt|jpg|png)\.(exe|bat|cmd|ps1|vbs|js|scr|html?)$",
    re.IGNORECASE,
)
SCRIPT_MARKER_RE = re.compile(r"(<script|powershell|eval\(|base64,|javascript:)", re.IGNORECASE)
URL_EXTRACT_RE = re.compile(r"https?://[^\s<>'\"]+", re.IGNORECASE)

EXPECTED_MAGIC_PREFIXES = {
    "pdf": {"PDF Document"},
    "png": {"PNG Image"},
    "jpg": {"JPEG Image"},
    "jpeg": {"JPEG Image"},
    "gif": {"GIF Image"},
    "bmp": {"BMP Image"},
    "webp": {"WebP Image"},
    "docx": {"DOCX OOXML Document", "ZIP / OOXML Container (DOCX/XLSX)"},
    "txt": {"Plain Text / ASCII", "HTML Document", "XML Document"},
    "csv": {"CSV / Plain Text", "Plain Text / ASCII"},
    "json": {"JSON Document", "Plain Text / ASCII"},
    "log": {"Plain Text / ASCII"},
    "xml": {"XML Document", "Plain Text / ASCII"},
    "eml": {"Plain Text / ASCII", "HTML Document"},
}


def _risk_level(score: int) -> str:
    if score >= 60:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def evaluate_file_suspicious_patterns(
    *,
    original_filename: str,
    extension: str,
    magic_format: str,
    entropy: float,
    metadata: dict,
    analysis_copy_path: Path,
) -> dict:
    """Evaluate heuristic suspicious indicators on an analysis working copy."""
    indicators = []
    score = 0
    ext = (extension or "").lower().lstrip(".")

    expected = EXPECTED_MAGIC_PREFIXES.get(ext)
    extension_mismatch = False
    if expected and magic_format not in expected:
        extension_mismatch = True
        score += 35
        indicators.append({
            "indicator": "File Extension vs Magic-Byte Mismatch",
            "severity": "High",
            "reason": (
                f"Filename declares '.{ext}' but file header signatures identify '{magic_format}'. "
                "Investigate whether the extension was renamed or obfuscated."
            ),
        })

    if DOUBLE_EXTENSION_RE.search(original_filename or ""):
        score += 30
        indicators.append({
            "indicator": "Double File Extension Pattern",
            "severity": "High",
            "reason": f"Filename '{original_filename}' uses multiple extensions, a common masquerading pattern.",
        })

    if ext in {"txt", "csv", "log", "json", "xml", "eml"} and entropy >= 6.8:
        score += 20
        indicators.append({
            "indicator": "Elevated Byte Entropy in Text File",
            "severity": "Medium",
            "reason": f"Shannon entropy is {entropy:.2f} bits/byte, higher than typical plain text (may indicate encoded/packed content).",
        })

    fmt_meta = metadata.get("format_metadata", {})
    if isinstance(fmt_meta, dict) and fmt_meta.get("pdf_encrypted"):
        score += 15
        indicators.append({
            "indicator": "Encrypted PDF Container",
            "severity": "Medium",
            "reason": "PDF document is encrypted; metadata and text streams may be restricted.",
        })

    email_headers = fmt_meta.get("email_headers") if isinstance(fmt_meta, dict) else None
    if isinstance(email_headers, dict):
        from_val = email_headers.get("From", "")
        reply_to = email_headers.get("Reply-To", "")
        if from_val and reply_to and reply_to.lower() not in from_val.lower():
            score += 25
            indicators.append({
                "indicator": "Email From vs Reply-To Divergence",
                "severity": "Medium",
                "reason": f"Reply-To ('{reply_to}') differs from From ('{from_val}'), worth checking for spoofing.",
            })

    # Inspect up to 128 KB of text-like files safely for embedded URLs or script keywords
    extracted_urls = []
    if ext in {"txt", "csv", "log", "json", "xml", "eml"}:
        try:
            sample_text = Path(analysis_copy_path).read_bytes()[:131072].decode("utf-8", errors="ignore")
            extracted_urls = sorted(set(URL_EXTRACT_RE.findall(sample_text)))[:15]
            if extracted_urls:
                score += 10
                indicators.append({
                    "indicator": "Embedded URLs Found in Document",
                    "severity": "Low",
                    "reason": f"Found {len(extracted_urls)} URL reference(s) inside file text for offline URL triage.",
                })
            if SCRIPT_MARKER_RE.search(sample_text):
                score += 20
                indicators.append({
                    "indicator": "Script or Encoded Payload Markers",
                    "severity": "Medium",
                    "reason": "Detected script/encoding keywords (e.g., <script>, powershell, eval(, base64,) in text content.",
                })
        except OSError:
            pass

    score = min(score, 100)
    return {
        "extension_mismatch": extension_mismatch,
        "indicators": indicators,
        "extracted_urls": extracted_urls,
        "rule_risk_score": score,
        "rule_risk_level": _risk_level(score),
    }


def evaluate_url_suspicious_patterns(url: str, components: dict, features: dict) -> dict:
    """Evaluate rule-based heuristic risk indicators on URL structure (distinct from ML output)."""
    indicators = []
    score = 0
    domain = components.get("domain", "")

    if features.get("has_ip_address"):
        score += 30
        indicators.append({
            "indicator": "IP Address Used as Hostname",
            "severity": "High",
            "reason": "Domain uses a raw IP literal instead of a registered domain name.",
        })
    if not features.get("uses_https"):
        score += 15
        indicators.append({
            "indicator": "Unencrypted HTTP Scheme",
            "severity": "Medium",
            "reason": "URL uses HTTP rather than HTTPS.",
        })
    if features.get("has_at_symbol"):
        score += 25
        indicators.append({
            "indicator": "'@' Symbol Userinfo Obfuscation",
            "severity": "High",
            "reason": "Presence of '@' in URL can obscure the actual destination host.",
        })
    if features.get("uses_url_shortener"):
        score += 20
        indicators.append({
            "indicator": "URL Shortener Domain",
            "severity": "Medium",
            "reason": f"Host '{domain}' is a known URL shortener masking the final destination.",
        })
    if features.get("subdomain_count", 0) >= 3:
        score += 15
        indicators.append({
            "indicator": "Excessive Subdomain Nesting",
            "severity": "Medium",
            "reason": f"URL contains {features['subdomain_count']} subdomain levels.",
        })
    if features.get("url_length", 0) >= 75:
        score += 10
        indicators.append({
            "indicator": "Unusually Long URL",
            "severity": "Low",
            "reason": f"URL length is {features['url_length']} characters (>= 75).",
        })
    if features.get("suspicious_keyword_count", 0) >= 2:
        matched = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url.lower()]
        score += 20
        indicators.append({
            "indicator": "Multiple Credential / Action Lure Keywords",
            "severity": "Medium",
            "reason": f"Contains lure terms: {', '.join(matched[:6])}.",
        })
    elif features.get("suspicious_keyword_count", 0) == 1:
        matched = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url.lower()]
        score += 8
        indicators.append({
            "indicator": "Sensitive Action Keyword in URL",
            "severity": "Low",
            "reason": f"Contains term '{matched[0]}' commonly seen in login/billing links.",
        })
    if "xn--" in domain:
        score += 25
        indicators.append({
            "indicator": "Punycode / IDN Homograph Indicator",
            "severity": "High",
            "reason": "Domain contains 'xn--' Punycode encoding which can mimic legitimate brand domains.",
        })
    if features.get("has_double_slash_redirect"):
        score += 15
        indicators.append({
            "indicator": "Double-Slash Redirect Sequence",
            "severity": "Medium",
            "reason": "URL path includes '//' after the protocol header.",
        })
    if features.get("has_non_standard_port"):
        score += 15
        indicators.append({
            "indicator": "Non-Standard Port Specified",
            "severity": "Medium",
            "reason": "URL specifies a port other than 80 or 443.",
        })

    score = min(score, 100)
    return {
        "indicators": indicators,
        "rule_risk_score": score,
        "rule_risk_level": _risk_level(score),
    }
