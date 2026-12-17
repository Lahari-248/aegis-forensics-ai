"""Evidence Integrity Verification blueprint (never overwrites the original recorded hash)."""

from pathlib import Path

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from database.db import db
from database.models import Case, Evidence, IntegrityVerification
from modules.chain_of_custody import record_custody_event
from modules.hashing import calculate_sha256_file, calculate_sha256_text
from modules.security_utils import safe_resolve_within

integrity_bp = Blueprint("integrity", __name__)


def perform_integrity_check(evidence: Evidence, actor_id: int) -> IntegrityVerification:
    """Recalculate SHA-256 on preserved original evidence and compare against recorded hash."""
    original_hash = evidence.sha256_hash
    recalculated_hash = None

    if evidence.evidence_type == "url":
        if evidence.submitted_url:
            recalculated_hash = calculate_sha256_text(evidence.submitted_url)
            if recalculated_hash == original_hash:
                status = "INTEGRITY VERIFIED"
                details = "Recalculated SHA-256 of archived URL string matches the original recorded digest."
            else:
                status = "INTEGRITY MISMATCH"
                details = "ALERT: Archived URL string digest differs from the original recorded SHA-256 hash."
        else:
            status = "VERIFICATION FAILED"
            details = "Archived URL string is missing from the evidence record."
    else:
        if not evidence.original_path:
            status = "VERIFICATION FAILED"
            details = "Original evidence storage path is not recorded."
        else:
            try:
                orig_root = Path(current_app.config["ORIGINAL_EVIDENCE_DIR"])
                resolved_orig = safe_resolve_within(orig_root, Path(evidence.original_path))
                if not resolved_orig.exists():
                    status = "VERIFICATION FAILED"
                    details = "Preserved original evidence file is missing from vault storage."
                else:
                    recalculated_hash = calculate_sha256_file(resolved_orig)
                    if recalculated_hash == original_hash:
                        status = "INTEGRITY VERIFIED"
                        details = "Recalculated SHA-256 of preserved original matches the baseline recorded hash."
                    else:
                        status = "INTEGRITY MISMATCH"
                        details = (
                            "ALERT: Recalculated SHA-256 of the preserved original file does NOT match the "
                            "baseline hash! Potential tampering or file corruption detected."
                        )
            except Exception as exc:
                status = "VERIFICATION FAILED"
                details = f"Verification could not be completed due to storage/read error ({type(exc).__name__})."

    # Never overwrite evidence.sha256_hash; update status only if verified/mismatch
    if status == "INTEGRITY VERIFIED" and evidence.status in {"Preserved", "Analyzed"}:
        evidence.status = "Verified"
    elif status == "INTEGRITY MISMATCH":
        evidence.status = "Integrity Mismatch"

    record = IntegrityVerification(
        evidence_id=evidence.id,
        case_id=evidence.case_id,
        verified_by_id=actor_id,
        original_sha256=original_hash,
        recalculated_sha256=recalculated_hash,
        result_status=status,
        details=details,
    )
    db.session.add(record)

    record_custody_event(
        evidence=evidence,
        actor_id=actor_id,
        action_performed=f"Integrity Check: {status}",
        previous_hash=original_hash,
        current_hash=recalculated_hash or "UNAVAILABLE",
        action_description=details,
    )
    db.session.commit()
    return record


@integrity_bp.route("/integrity-verification")
@login_required
def verify_home():
    """Evidence Integrity Verification console and verification audit history."""
    case_id = request.args.get("case_id", type=int)
    ev_q = Evidence.query
    chk_q = IntegrityVerification.query
    if case_id:
        ev_q = ev_q.filter_by(case_id=case_id)
        chk_q = chk_q.filter_by(case_id=case_id)

    evidence_items = ev_q.order_by(Evidence.uploaded_at.desc()).all()
    checks = chk_q.order_by(IntegrityVerification.verified_at.desc()).all()
    cases = Case.query.order_by(Case.created_at.desc()).all()

    return render_template(
        "integrity_verification.html",
        cases=cases,
        evidence_items=evidence_items,
        checks=checks,
        selected_case_id=case_id,
    )


@integrity_bp.route("/integrity-verification/verify/<int:evidence_id>", methods=["POST"])
@login_required
def verify_evidence(evidence_id: int):
    """Trigger cryptographic SHA-256 verification on a single preserved evidence item."""
    ev = db.session.get(Evidence, evidence_id)
    if ev is None:
        abort(404)

    result = perform_integrity_check(ev, current_user.id)
    if result.result_status == "INTEGRITY VERIFIED":
        flash(f"{ev.evidence_code}: INTEGRITY VERIFIED.", "success")
    elif result.result_status == "INTEGRITY MISMATCH":
        flash(f"SECURITY ALERT — {ev.evidence_code}: INTEGRITY MISMATCH detected!", "danger")
    else:
        flash(f"{ev.evidence_code}: VERIFICATION FAILED — {result.details}", "warning")

    return redirect(url_for("integrity.verify_home", case_id=ev.case_id))
