"""Genuine metadata extraction for images, PDFs, DOCX, text/email files, and optional ExifTool."""

from datetime import datetime, timezone
from email.parser import HeaderParser
import json
from pathlib import Path
import shutil
import subprocess

from docx import Document as DocxDocument
from PIL import ExifTags, Image
from pypdf import PdfReader


def _format_ts(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _extract_image_metadata(file_path: Path) -> dict:
    info = {}
    try:
        with Image.open(file_path) as img:
            info["image_format"] = img.format
            info["image_mode"] = img.mode
            info["dimensions"] = f"{img.width} x {img.height} px"
            exif_raw = img.getexif()
            if exif_raw:
                exif_data = {}
                for tag_id, value in exif_raw.items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    if isinstance(value, bytes):
                        exif_data[tag_name] = f"<{len(value)} bytes>"
                    else:
                        exif_data[tag_name] = str(value)[:200]
                if exif_data:
                    info["exif_tags"] = exif_data
            if "exif_tags" not in info:
                info["exif_status"] = "No embedded EXIF metadata present"
    except Exception as exc:
        info["image_extraction_note"] = f"Unable to parse image metadata: {type(exc).__name__}"
    return info


def _extract_pdf_metadata(file_path: Path) -> dict:
    info = {}
    try:
        reader = PdfReader(str(file_path))
        info["pdf_encrypted"] = bool(reader.is_encrypted)
        if not reader.is_encrypted:
            info["page_count"] = len(reader.pages)
        meta = reader.metadata
        if meta:
            doc_info = {}
            for key in ("/Title", "/Author", "/Subject", "/Creator", "/Producer", "/CreationDate", "/ModDate"):
                val = meta.get(key)
                if val:
                    doc_info[key.lstrip("/")] = str(val)[:250]
            if doc_info:
                info["pdf_document_info"] = doc_info
        if "pdf_document_info" not in info:
            info["pdf_metadata_status"] = "No embedded PDF document properties present"
    except Exception as exc:
        info["pdf_extraction_note"] = f"Unable to parse PDF metadata: {type(exc).__name__}"
    return info


def _extract_docx_metadata(file_path: Path) -> dict:
    info = {}
    try:
        doc = DocxDocument(str(file_path))
        props = doc.core_properties
        core = {}
        for attr in ("author", "title", "subject", "keywords", "last_modified_by", "revision"):
            val = getattr(props, attr, None)
            if val is not None and str(val).strip():
                core[attr] = str(val)[:200]
        if props.created:
            core["created"] = props.created.isoformat()
        if props.modified:
            core["modified"] = props.modified.isoformat()
        if core:
            info["docx_core_properties"] = core
        else:
            info["docx_metadata_status"] = "No embedded DOCX core properties present"
        info["paragraph_count"] = len(doc.paragraphs)
        info["table_count"] = len(doc.tables)
    except Exception as exc:
        info["docx_extraction_note"] = f"Unable to parse DOCX metadata: {type(exc).__name__}"
    return info


def _extract_text_or_eml_metadata(file_path: Path, ext: str) -> dict:
    info = {}
    try:
        raw = file_path.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()
        info["line_count"] = len(lines)
        info["character_count"] = len(text)
        if ext == "eml":
            headers = HeaderParser().parsestr(text, headersonly=True)
            email_meta = {}
            for hdr in ("From", "To", "Subject", "Date", "Reply-To", "Return-Path", "Message-ID"):
                val = headers.get(hdr)
                if val:
                    email_meta[hdr] = str(val)[:250]
            received_hops = headers.get_all("Received") or []
            email_meta["Received_Hop_Count"] = len(received_hops)
            info["email_headers"] = email_meta
    except Exception as exc:
        info["text_extraction_note"] = f"Unable to inspect text metadata: {type(exc).__name__}"
    return info


def _run_optional_exiftool(file_path: Path) -> dict | None:
    exiftool_bin = shutil.which("exiftool")
    if not exiftool_bin:
        return None
    try:
        proc = subprocess.run(
            [exiftool_bin, "-j", "-n", str(file_path)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            parsed = json.loads(proc.stdout)
            if isinstance(parsed, list) and parsed:
                cleaned = {
                    k: str(v)[:200]
                    for k, v in parsed[0].items()
                    if k not in ("SourceFile", "Directory")
                }
                return cleaned
    except Exception:
        return None
    return None


def extract_file_metadata(analysis_copy_path: Path, original_filename: str, extension: str) -> dict:
    """Extract factual metadata from the analysis working copy without fabricating missing fields."""
    path = Path(analysis_copy_path)
    stat = path.stat()
    ext = (extension or "").lower().lstrip(".")

    metadata = {
        "original_filename": original_filename,
        "file_extension": f".{ext}" if ext else "none",
        "file_size_bytes": stat.st_size,
        "copy_modified_timestamp": _format_ts(stat.st_mtime),
        "copy_created_timestamp": _format_ts(stat.st_ctime),
    }

    if ext in {"png", "jpg", "jpeg", "gif", "bmp", "webp"}:
        metadata["format_metadata"] = _extract_image_metadata(path)
    elif ext == "pdf":
        metadata["format_metadata"] = _extract_pdf_metadata(path)
    elif ext == "docx":
        metadata["format_metadata"] = _extract_docx_metadata(path)
    elif ext in {"txt", "csv", "json", "log", "xml", "eml"}:
        metadata["format_metadata"] = _extract_text_or_eml_metadata(path, ext)
    else:
        metadata["format_metadata"] = {"note": "Format-specific parser not applicable for this extension"}

    exiftool_tags = _run_optional_exiftool(path)
    if exiftool_tags:
        metadata["exiftool_tags"] = exiftool_tags
    else:
        metadata["exiftool_status"] = "ExifTool binary not installed on host; native Python metadata extractors applied."

    return metadata
