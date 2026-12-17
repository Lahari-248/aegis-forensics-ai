"""Append-only Chain of Custody logging and viewing blueprint."""

from flask import Blueprint, render_template, request
from flask_login import login_required
from database.db import db
from database.models import Case, CustodyLog, Evidence

custody_bp = Blueprint("custody", __name__)


def record_custody_event(
    *,
    evidence: Evidence,
    actor_id: int,
    action_performed: str,
    action_description: str,
    previous_hash: str | None = None,
    current_hash: str | None = None,
) -> CustodyLog:
    """Append an immutable custody record to custody_logs (never updates or deletes existing rows)."""
    entry = CustodyLog(
        evidence_id=evidence.id,
        case_id=evidence.case_id,
        actor_id=actor_id,
        action_performed=action_performed,
        previous_hash=previous_hash,
        current_hash=current_hash or evidence.sha256_hash,
        action_description=action_description,
    )
    db.session.add(entry)
    return entry


@custody_bp.route("/chain-of-custody")
@login_required
def view_custody():
    """Display append-only Chain of Custody ledger filterable by case or evidence."""
    case_id = request.args.get("case_id", type=int)
    evidence_id = request.args.get("evidence_id", type=int)

    query = CustodyLog.query
    if case_id:
        query = query.filter_by(case_id=case_id)
    if evidence_id:
        query = query.filter_by(evidence_id=evidence_id)

    logs = query.order_by(CustodyLog.created_at.desc(), CustodyLog.id.desc()).all()
    cases = Case.query.order_by(Case.created_at.desc()).all()
    evidence_items = Evidence.query.order_by(Evidence.uploaded_at.desc()).all()

    return render_template(
        "chain_of_custody.html",
        logs=logs,
        cases=cases,
        evidence_items=evidence_items,
        selected_case_id=case_id,
        selected_evidence_id=evidence_id,
    )
