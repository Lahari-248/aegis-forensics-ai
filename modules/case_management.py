"""Case Management CRUD blueprint with safeguards and unique Case ID generation."""

from datetime import datetime, timezone
import os
from pathlib import Path
from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from database.db import db
from database.models import Case, User
from modules.security_utils import safe_resolve_within, sanitize_text

cases_bp = Blueprint("cases", __name__)

CASE_CATEGORIES = [
    "Phishing & Credential Theft",
    "Financial / Banking Fraud",
    "Malware & Ransomware",
    "Unauthorized Access / Intrusion",
    "Identity Theft & Impersonation",
    "Data Breach / Exfiltration",
    "Online Harassment / Cyberbullying",
    "Other Cybercrime",
]
CASE_PRIORITIES = ["Low", "Medium", "High", "Critical"]
CASE_STATUSES = ["Open", "In Progress", "Under Review", "Completed", "Closed"]


def generate_case_code() -> str:
    """Generate a unique Case ID such as CASE-2026-0001."""
    year = datetime.now(timezone.utc).year
    prefix = f"CASE-{year}-"
    existing = (
        Case.query.filter(Case.case_code.like(f"{prefix}%"))
        .order_by(Case.id.desc())
        .first()
    )
    seq = 1
    if existing:
        try:
            seq = int(existing.case_code.split("-")[-1]) + 1
        except (ValueError, IndexError):
            seq = Case.query.count() + 1
    candidate = f"{prefix}{seq:04d}"
    while Case.query.filter_by(case_code=candidate).first() is not None:
        seq += 1
        candidate = f"{prefix}{seq:04d}"
    return candidate


def _remove_file_safely(path_str: str | None, allowed_root: Path) -> None:
    if not path_str:
        return
    try:
        resolved = safe_resolve_within(allowed_root, Path(path_str))
        if resolved.exists() and resolved.is_file():
            os.chmod(resolved, 0o644)
            resolved.unlink()
    except (ValueError, OSError):
        pass


@cases_bp.route("/cases")
@login_required
def list_cases():
    """List and filter cybercrime investigation cases."""
    status_filter = sanitize_text(request.args.get("status", ""), 40)
    priority_filter = sanitize_text(request.args.get("priority", ""), 30)
    search_query = sanitize_text(request.args.get("q", ""), 120)

    query = Case.query
    if status_filter:
        query = query.filter_by(status=status_filter)
    if priority_filter:
        query = query.filter_by(priority=priority_filter)
    if search_query:
        like_term = f"%{search_query}%"
        query = query.filter(
            (Case.case_code.ilike(like_term))
            | (Case.title.ilike(like_term))
            | (Case.category.ilike(like_term))
        )

    cases = query.order_by(Case.created_at.desc()).all()
    return render_template(
        "cases.html",
        cases=cases,
        statuses=CASE_STATUSES,
        priorities=CASE_PRIORITIES,
        filters={"status": status_filter, "priority": priority_filter, "q": search_query},
    )


@cases_bp.route("/cases/create", methods=["GET", "POST"])
@login_required
def create_case():
    """Create a new cybercrime investigation case."""
    investigators = User.query.order_by(User.full_name.asc()).all()

    if request.method == "POST":
        title = sanitize_text(request.form.get("title", ""), 200)
        description = sanitize_text(request.form.get("description", ""), 4000)
        category = sanitize_text(request.form.get("category", ""), 80)
        priority = sanitize_text(request.form.get("priority", "Medium"), 30)
        status = sanitize_text(request.form.get("status", "Open"), 40)
        incident_date = sanitize_text(request.form.get("incident_date", ""), 40)
        lead_id = request.form.get("lead_investigator_id", type=int) or current_user.id

        if len(title) < 4 or len(description) < 10:
            flash("Case title (min 4 chars) and detailed description (min 10 chars) are required.", "danger")
            return render_template(
                "create_case.html",
                categories=CASE_CATEGORIES,
                priorities=CASE_PRIORITIES,
                statuses=CASE_STATUSES,
                investigators=investigators,
                form_data=request.form,
            ), 400

        if category not in CASE_CATEGORIES:
            category = "Other Cybercrime"
        if priority not in CASE_PRIORITIES:
            priority = "Medium"
        if status not in CASE_STATUSES:
            status = "Open"
        if db.session.get(User, lead_id) is None:
            lead_id = current_user.id

        new_case = Case(
            case_code=generate_case_code(),
            title=title,
            description=description,
            category=category,
            priority=priority,
            status=status,
            lead_investigator_id=lead_id,
            incident_date=incident_date or None,
        )
        db.session.add(new_case)
        db.session.commit()
        flash(f"Investigation case {new_case.case_code} created successfully.", "success")
        return redirect(url_for("cases.case_details", case_id=new_case.id))

    return render_template(
        "create_case.html",
        categories=CASE_CATEGORIES,
        priorities=CASE_PRIORITIES,
        statuses=CASE_STATUSES,
        investigators=investigators,
        form_data={},
    )


@cases_bp.route("/cases/<int:case_id>")
@login_required
def case_details(case_id: int):
    """View detailed records linked to a single investigation case."""
    case_obj = db.session.get(Case, case_id)
    if case_obj is None:
        abort(404)

    evidence_items = case_obj.evidence_items.order_by(db.desc("uploaded_at")).all()
    custody_logs = case_obj.custody_logs.order_by(db.desc("created_at")).limit(20).all()
    forensic_analyses = case_obj.forensic_analyses.order_by(db.desc("analyzed_at")).all()
    url_analyses = case_obj.url_analyses.order_by(db.desc("analyzed_at")).all()
    ai_predictions = case_obj.ai_predictions.order_by(db.desc("predicted_at")).all()
    findings = case_obj.findings.order_by(db.desc("created_at")).all()
    integrity_checks = case_obj.integrity_checks.order_by(db.desc("verified_at")).all()
    reports = case_obj.reports.order_by(db.desc("generated_at")).all()

    return render_template(
        "case_details.html",
        case=case_obj,
        evidence_items=evidence_items,
        custody_logs=custody_logs,
        forensic_analyses=forensic_analyses,
        url_analyses=url_analyses,
        ai_predictions=ai_predictions,
        findings=findings,
        integrity_checks=integrity_checks,
        reports=reports,
        categories=CASE_CATEGORIES,
        priorities=CASE_PRIORITIES,
        statuses=CASE_STATUSES,
    )


@cases_bp.route("/cases/<int:case_id>/edit", methods=["POST"])
@login_required
def update_case(case_id: int):
    """Update case details, status, or priority."""
    case_obj = db.session.get(Case, case_id)
    if case_obj is None:
        abort(404)

    title = sanitize_text(request.form.get("title", ""), 200)
    description = sanitize_text(request.form.get("description", ""), 4000)
    category = sanitize_text(request.form.get("category", ""), 80)
    priority = sanitize_text(request.form.get("priority", ""), 30)
    status = sanitize_text(request.form.get("status", ""), 40)
    incident_date = sanitize_text(request.form.get("incident_date", ""), 40)

    if len(title) < 4 or len(description) < 10:
        flash("Title and description cannot be empty when updating a case.", "danger")
        return redirect(url_for("cases.case_details", case_id=case_id))

    case_obj.title = title
    case_obj.description = description
    if category in CASE_CATEGORIES:
        case_obj.category = category
    if priority in CASE_PRIORITIES:
        case_obj.priority = priority
    if status in CASE_STATUSES:
        case_obj.status = status
    case_obj.incident_date = incident_date or None

    db.session.commit()
    flash(f"Case {case_obj.case_code} updated.", "success")
    return redirect(url_for("cases.case_details", case_id=case_id))


@cases_bp.route("/cases/<int:case_id>/delete", methods=["POST"])
@login_required
def delete_case(case_id: int):
    """Delete a case only after lead-investigator check and explicit case-code confirmation."""
    case_obj = db.session.get(Case, case_id)
    if case_obj is None:
        abort(404)

    if case_obj.lead_investigator_id != current_user.id and current_user.role != "Admin":
        flash("Only the assigned lead investigator or an Admin may delete this case.", "danger")
        return redirect(url_for("cases.case_details", case_id=case_id)), 403

    confirm_code = sanitize_text(request.form.get("confirm_case_code", ""), 40)
    ack = request.form.get("confirm_ack")
    if confirm_code != case_obj.case_code or ack != "yes":
        flash("Case deletion blocked: enter the exact Case ID and check the safeguard confirmation box.", "warning")
        return redirect(url_for("cases.case_details", case_id=case_id)), 400

    orig_root = Path(current_app.config["ORIGINAL_EVIDENCE_DIR"])
    copy_root = Path(current_app.config["ANALYSIS_COPIES_DIR"])
    reports_root = Path(current_app.config["REPORTS_DIR"])

    for ev in case_obj.evidence_items.all():
        _remove_file_safely(ev.original_path, orig_root)
        _remove_file_safely(ev.analysis_copy_path, copy_root)
    for rpt in case_obj.reports.all():
        _remove_file_safely(rpt.file_path, reports_root)

    code = case_obj.case_code
    db.session.delete(case_obj)
    db.session.commit()
    flash(f"Case {code} and associated records were permanently deleted.", "info")
    return redirect(url_for("cases.list_cases"))
