"""Digital Evidence upload, preservation, working-copy isolation, and inspection blueprint."""

from datetime import datetime, timezone
import mimetypes
import os
from pathlib import Path
import shutil
from urllib.parse import urlparse
import uuid

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, send_file, url_for
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

from database.db import db
from database.models import Case, Evidence
from modules.chain_of_custody import record_custody_event
from modules.file_signatures import detect_magic_format
from modules.hashing import calculate_sha256_file, calculate_sha256_text
from modules.security_utils import safe_resolve_within, sanitize_text

evidence_bp = Blueprint("evidence", __name__)

DISALLOWED_EXECUTABLE_SIGNATURES = {
    "Windows PE Executable (MZ)",
    "Linux ELF Executable",
}


def generate_evidence_code() -> str:
    """Generate a unique Evidence ID such as EVD-2026-0001."""
    year = datetime.now(timezone.utc).year
    prefix = f"EVD-{year}-"
    existing = (
        Evidence.query.filter(Evidence.evidence_code.like(f"{prefix}%"))
        .order_by(Evidence.id.desc())
        .first()
    )
    seq = 1
    if existing:
        try:
            seq = int(existing.evidence_code.split("-")[-1]) + 1
        except (ValueError, IndexError):
            seq = Evidence.query.count() + 1
    candidate = f"{prefix}{seq:04d}"
    while Evidence.query.filter_by(evidence_code=candidate).first() is not None:
        seq += 1
        candidate = f"{prefix}{seq:04d}"
    return candidate


@evidence_bp.route("/evidence")
@login_required
def list_evidence():
    """List preserved digital evidence and provide upload forms."""
    case_id = request.args.get("case_id", type=int)
    query = Evidence.query
    if case_id:
        query = query.filter_by(case_id=case_id)
    items = query.order_by(Evidence.uploaded_at.desc()).all()
    cases = Case.query.order_by(Case.created_at.desc()).all()
    return render_template(
        "evidence.html",
        evidence_items=items,
        cases=cases,
        selected_case_id=case_id,
        allowed_extensions=sorted(current_app.config["ALLOWED_EVIDENCE_EXTENSIONS"]),
        max_mb=round(current_app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024), 1),
    )


@evidence_bp.route("/evidence/upload", methods=["POST"])
@login_required
def upload_evidence():
    """Securely ingest digital file or suspicious URL evidence and create custody log."""
    case_id = request.form.get("case_id", type=int)
    evidence_type = request.form.get("evidence_type", "file")
    notes = sanitize_text(request.form.get("notes", ""), 2000)

    case_obj = db.session.get(Case, case_id) if case_id else None
    if case_obj is None:
        flash("Please select a valid investigation case before submitting evidence.", "danger")
        return redirect(url_for("evidence.list_evidence")), 400

    if evidence_type == "url":
        submitted_url = sanitize_text(request.form.get("submitted_url", ""), 2048)
        parsed = urlparse(submitted_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            flash("Please enter a valid HTTP/HTTPS suspicious URL (it will not be visited).", "danger")
            return redirect(url_for("evidence.list_evidence", case_id=case_obj.id)), 400

        sha256_hash = calculate_sha256_text(submitted_url)
        ev = Evidence(
            evidence_code=generate_evidence_code(),
            case_id=case_obj.id,
            uploaded_by_id=current_user.id,
            evidence_type="url",
            original_filename=parsed.netloc[:255],
            submitted_url=submitted_url,
            mime_type="text/uri-list",
            detected_format="Suspicious URL String (Offline Record)",
            file_size=len(submitted_url.encode("utf-8")),
            sha256_hash=sha256_hash,
            status="Preserved",
            notes=notes or None,
        )
        db.session.add(ev)
        db.session.flush()
        record_custody_event(
            evidence=ev,
            actor_id=current_user.id,
            action_performed="URL Evidence Recorded",
            current_hash=sha256_hash,
            action_description=f"Suspicious URL archived offline for case {case_obj.case_code} without accessing target.",
        )
        db.session.commit()
        flash(f"URL evidence {ev.evidence_code} preserved with SHA-256 hash.", "success")
        return redirect(url_for("evidence.evidence_details", evidence_id=ev.id))

    # File evidence branch
    uploaded = request.files.get("evidence_file")
    if uploaded is None or not uploaded.filename:
        flash("No evidence file selected for upload.", "danger")
        return redirect(url_for("evidence.list_evidence", case_id=case_obj.id)), 400

    original_filename = Path(uploaded.filename).name
    cleaned_name = secure_filename(original_filename)
    if not cleaned_name or "." not in cleaned_name:
        flash("Invalid filename. File must include a supported extension.", "danger")
        return redirect(url_for("evidence.list_evidence", case_id=case_obj.id)), 400

    ext = cleaned_name.rsplit(".", 1)[1].lower()
    allowed = current_app.config["ALLOWED_EVIDENCE_EXTENSIONS"]
    if ext not in allowed:
        flash(f"File extension '.{ext}' is not permitted for evidence ingestion.", "danger")
        return redirect(url_for("evidence.list_evidence", case_id=case_obj.id)), 400

    orig_root = Path(current_app.config["ORIGINAL_EVIDENCE_DIR"])
    copy_root = Path(current_app.config["ANALYSIS_COPIES_DIR"])
    case_orig_dir = safe_resolve_within(orig_root, orig_root / case_obj.case_code)
    case_copy_dir = safe_resolve_within(copy_root, copy_root / case_obj.case_code)
    case_orig_dir.mkdir(parents=True, exist_ok=True)
    case_copy_dir.mkdir(parents=True, exist_ok=True)

    unique_prefix = uuid.uuid4().hex[:12]
    stored_filename = f"{unique_prefix}_{cleaned_name}"
    original_path = safe_resolve_within(case_orig_dir, case_orig_dir / stored_filename)
    copy_path = safe_resolve_within(case_copy_dir, case_copy_dir / f"work_{stored_filename}")

    uploaded.save(original_path)
    file_size = original_path.stat().st_size
    max_bytes = current_app.config["MAX_CONTENT_LENGTH"]

    if file_size <= 0 or file_size > max_bytes:
        original_path.unlink(missing_ok=True)
        flash("Uploaded file is empty or exceeds the maximum permitted size.", "danger")
        return redirect(url_for("evidence.list_evidence", case_id=case_obj.id)), 400

    detected_format = detect_magic_format(original_path)
    if detected_format in DISALLOWED_EXECUTABLE_SIGNATURES:
        original_path.unlink(missing_ok=True)
        flash("Native executable binaries are blocked from upload for laboratory safety.", "danger")
        return redirect(url_for("evidence.list_evidence", case_id=case_obj.id)), 400

    sha256_hash = calculate_sha256_file(original_path)
    shutil.copy2(original_path, copy_path)
    try:
        # Mark preserved original read-only to prevent accidental modification during analysis
        os.chmod(original_path, 0o444)
    except OSError:
        pass

    guessed_mime, _ = mimetypes.guess_type(original_filename)
    ev = Evidence(
        evidence_code=generate_evidence_code(),
        case_id=case_obj.id,
        uploaded_by_id=current_user.id,
        evidence_type="file",
        original_filename=original_filename[:255],
        stored_filename=stored_filename,
        original_path=str(original_path),
        analysis_copy_path=str(copy_path),
        file_extension=ext,
        mime_type=guessed_mime or uploaded.mimetype or "application/octet-stream",
        detected_format=detected_format,
        file_size=file_size,
        sha256_hash=sha256_hash,
        status="Preserved",
        notes=notes or None,
    )
    db.session.add(ev)
    db.session.flush()

    record_custody_event(
        evidence=ev,
        actor_id=current_user.id,
        action_performed="Evidence Preserved",
        current_hash=sha256_hash,
        action_description=(
            f"Original file '{original_filename}' preserved read-only; working copy created for "
            f"forensic analysis in case {case_obj.case_code}."
        ),
    )
    db.session.commit()
    flash(f"Evidence {ev.evidence_code} preserved and hashed ({sha256_hash[:16]}...).", "success")
    return redirect(url_for("evidence.evidence_details", evidence_id=ev.id))


@evidence_bp.route("/evidence/<int:evidence_id>")
@login_required
def evidence_details(evidence_id: int):
    """Display full forensic custody, original vs working copy paths, and linked analyses."""
    ev = db.session.get(Evidence, evidence_id)
    if ev is None:
        abort(404)
    return render_template("evidence_details.html", evidence=ev)


@evidence_bp.route("/evidence/<int:evidence_id>/download-copy")
@login_required
def download_analysis_copy(evidence_id: int):
    """Safely export the working analysis copy (never modifies original) and log custody."""
    ev = db.session.get(Evidence, evidence_id)
    if ev is None or ev.evidence_type != "file" or not ev.analysis_copy_path:
        abort(404)

    copy_root = Path(current_app.config["ANALYSIS_COPIES_DIR"])
    resolved_copy = safe_resolve_within(copy_root, Path(ev.analysis_copy_path))
    if not resolved_copy.exists():
        abort(404)

    record_custody_event(
        evidence=ev,
        actor_id=current_user.id,
        action_performed="Analysis Copy Exported",
        previous_hash=ev.sha256_hash,
        current_hash=ev.sha256_hash,
        action_description=f"Working analysis copy downloaded by {current_user.username} as attachment.",
    )
    db.session.commit()

    return send_file(
        resolved_copy,
        as_attachment=True,
        download_name=f"working_copy_{ev.original_filename}",
        mimetype="application/octet-stream",
    )
