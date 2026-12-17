"""Magic-byte file format identification without executing uploaded files."""

from pathlib import Path

SIGNATURES = [
    (b"%PDF-", "PDF Document"),
    (b"\x89PNG\r\n\x1a\n", "PNG Image"),
    (b"\xff\xd8\xff", "JPEG Image"),
    (b"GIF87a", "GIF Image"),
    (b"GIF89a", "GIF Image"),
    (b"BM", "BMP Image"),
    (b"PK\x03\x04", "ZIP / OOXML Container (DOCX/XLSX)"),
    (b"MZ", "Windows PE Executable (MZ)"),
    (b"\x7fELF", "Linux ELF Executable"),
    (b"Rar!\x1a\x07", "RAR Archive"),
    (b"<!DOCTYPE html", "HTML Document"),
    (b"<html", "HTML Document"),
    (b"<?xml", "XML Document"),
]


def detect_magic_format(file_path: Path) -> str:
    """Inspect leading magic bytes of a file safely and return detected format label."""
    try:
        with Path(file_path).open("rb") as handle:
            header = handle.read(512)
    except OSError:
        return "Unreadable"

    if not header:
        return "Empty File"

    lowered = header.lstrip().lower()
    for sig, label in SIGNATURES:
        if sig.startswith(b"<"):
            if lowered.startswith(sig.lower()):
                return label
        elif header.startswith(sig):
            if sig == b"PK\x03\x04" and Path(file_path).suffix.lower() == ".docx":
                return "DOCX OOXML Document"
            return label

    if header.startswith(b"RIFF") and header[8:12] == b"WEBP":
        return "WebP Image"

    # Check if mostly printable UTF-8/ASCII text
    sample = header[:256]
    text_chars = sum(1 for b in sample if 9 <= b <= 13 or 32 <= b <= 126)
    if sample and (text_chars / len(sample)) >= 0.90:
        if Path(file_path).suffix.lower() == ".csv":
            return "CSV / Plain Text"
        if Path(file_path).suffix.lower() == ".json" and header.lstrip()[:1] in (b"{", b"["):
            return "JSON Document"
        return "Plain Text / ASCII"

    return "Unknown Binary Format"
