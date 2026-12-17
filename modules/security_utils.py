"""Shared security and validation utilities."""

from pathlib import Path
from urllib.parse import urljoin, urlparse
import re


def is_safe_redirect_url(target: str, host_url: str) -> bool:
    """Ensure post-login redirect targets remain on the same origin."""
    if not target:
        return False
    ref_url = urlparse(host_url)
    test_url = urlparse(urljoin(host_url, target))
    return test_url.scheme in ("http", "https") and ref_url.netloc == test_url.netloc


def safe_resolve_within(base_dir: Path, target_path: Path) -> Path:
    """Resolve target_path and confirm it stays strictly inside base_dir (prevents path traversal)."""
    resolved_base = Path(base_dir).resolve()
    resolved_target = Path(target_path).resolve()
    try:
        resolved_target.relative_to(resolved_base)
    except ValueError as exc:
        raise ValueError("Path escapes authorized storage root.") from exc
    return resolved_target


def sanitize_text(value: str, max_length: int = 5000) -> str:
    """Trim whitespace and strip control characters from user input."""
    if value is None:
        return ""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(value))
    return cleaned.strip()[:max_length]
