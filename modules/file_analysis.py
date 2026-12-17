"""Digital Forensic File Analysis and Metadata Examination blueprint."""

from collections import Counter
import json
import math
from pathlib import Path

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from database.db import db
from database.models import Case, Evidence, ForensicAnalysis
from modules.chain_of_custody import record_custody_event
from modules.file_signatures import detect_magic_format
from modules.hashing import calculate_sha256_file
from modules.metadata_extraction import extract_file_metadata
from modules.security_utils import safe_resolve_within
from modules.suspicious_patterns import evaluate_file_suspicious_patterns

forensics_bp = Blueprint("forensics", __name__)


def compute_file_entropy(file_path: Path, sample_limit: int = 1024 * 1024) -> float:
    """Compute Shannon byte entropy (0.0 to 8.0) on working copy."""
    data = Path(file_path).read_bytes()[:sample_limit]
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 4)


def perform_file_forensics(evidence: Evidence, actor_id: int) -> ForensicAnalysis:
    """Execute non-destructive forensic inspection on the isolated analysis working copy."""
    copy_root = Path(current_app.config["ANALYSIS_COPIES_DIR"])
    copy_path = safe_resolve_within(copy_root, Path(evidence.analysis_copy_path))
    if not copy_path.exists():
        raise FileNotFoundError("Isolated analysis working copy is missing.")

    copy_hash = calculate_sha256_file(copy_path)
    magic_format = detect_magic_format(copy_path)
    entropy = compute_file_entropy(copy_path)
    metadata = extract_file_metadata(copy_path, evidence.original_filename, evidence.file_extension or "")
    pattern_res = evaluate_file_suspicious_patterns(
        original_filename=evidence.original_filename,
        extension=evidence.file_extension or "",
        magic_format=magic_format,
        entropy=entropy,
        metadata=metadata,
        analysis_copy_path=copy_path,
    )
    if pattern_res.get("extracted_urls"):
        metadata["extracted_urls_in_text"] = pattern_res["extracted_urls"]

    record = ForensicAnalysis(
        evidence_id=evidence.id,
        case_id=evidence.case_id,
        analyzed_by_id=actor_id,
        file_extension=evidence.file_extension,
        declared_mime_type=evidence.mime_type,
        magic_detected_format=magic_format,
        extension_mismatch=pattern_res["extension_mismatch"],
        file_size=copy_path.stat().st_size,
        sha256_hash=copy_hash,
        entropy=entropy,
        metadata_json=json.dumps(metadata),
        suspicious_indicators_json=json.dumps(pattern_res["indicators"]),
        rule_risk_score=pattern_res["rule_risk_score"],
        rule_risk_level=pattern_res["rule_risk_level"],
        analysis_notes=(
            f"Analyzed isolated working copy; copy SHA-256 matches original: {copy_hash == evidence.sha256_hash}."
        ),
    )
    db.session.add(record)

    if evidence.status == "Preserved":
        evidence.status = "Analyzed"

    record_custody_event(
        evidence=evidence,
        actor_id=actor_id,
        action_performed="Forensic & Metadata Analysis",
        previous_hash=evidence.sha256_hash,
        current_hash=copy_hash,
        action_description=(
            f"Executed non-destructive file & metadata extraction on working copy "
            f"(Rule Risk: {pattern_res['rule_risk_level']}, Score: {pattern_res['rule_risk_score']}/100)."
        ),
    )
    db.session.commit()
    return record


@forensics_bp.route("/forensic-analysis")
@login_required
def file_forensics():
    """Digital Forensic File & Metadata Analysis workspace."""
    case_id = request.args.get("case_id", type=int)
    file_evidence_q = Evidence.query.filter_by(evidence_type="file")
    analysis_q = ForensicAnalysis.query

    if case_id:
        file_evidence_q = file_evidence_q.filter_by(case_id=case_id)
        analysis_q = analysis_q.filter_by(case_id=case_id)

    file_evidence = file_evidence_q.order_by(Evidence.uploaded_at.desc()).all()
    analyses = analysis_q.order_by(ForensicAnalysis.analyzed_at.desc()).all()
    cases = Case.query.order_by(Case.created_at.desc()).all()

    parsed_analyses = []
    for item in analyses:
        parsed_analyses.append({
            "record": item,
            "metadata": json.loads(item.metadata_json or "{}"),
            "indicators": json.loads(item.suspicious_indicators_json or "[]"),
        })

    return render_template(
        "forensic_analysis.html",
        cases=cases,
        file_evidence=file_evidence,
        parsed_analyses=parsed_analyses,
        selected_case_id=case_id,
    )


@forensics_bp.route("/forensic-analysis/run/<int:evidence_id>", methods=["POST"])
@login_required
def run_file_analysis(evidence_id: int):
    """Run forensic and metadata analysis on an evidence item's working copy."""
    ev = db.session.get(Evidence, evidence_id)
    if ev is None:
        abort(404)
    if ev.evidence_type != "file" or not ev.analysis_copy_path:
        flash("Selected evidence item is not a file artifact.", "warning")
        return redirect(url_for("forensics.file_forensics"))

    try:
        perform_file_forensics(ev, current_user.id)
        flash(f"Forensic & metadata analysis completed on working copy of {ev.evidence_code}.", "success")
    except Exception:
        db.session.rollback()
        flash("Unable to complete forensic analysis on the working copy.", "danger")

    return redirect(url_for("forensics.file_forensics", case_id=ev.case_id))
