"""Consolidated Investigation Findings and Investigator Conclusions blueprint."""

import json

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from database.db import db
from database.models import (
    AIPrediction,
    Case,
    Evidence,
    ForensicAnalysis,
    IntegrityVerification,
    InvestigationFinding,
    URLAnalysis,
)
from modules.security_utils import sanitize_text

findings_bp = Blueprint("findings", __name__)


def build_automated_case_summary(case_obj: Case) -> dict:
    """Build a factual summary strictly from stored database records for a case."""
    evidence_items = case_obj.evidence_items.order_by(Evidence.uploaded_at.desc()).all()
    forensic_analyses = case_obj.forensic_analyses.order_by(ForensicAnalysis.analyzed_at.desc()).all()
    url_analyses = case_obj.url_analyses.order_by(URLAnalysis.analyzed_at.desc()).all()
    ai_predictions = case_obj.ai_predictions.order_by(AIPrediction.predicted_at.desc()).all()
    integrity_checks = case_obj.integrity_checks.order_by(IntegrityVerification.verified_at.desc()).all()

    phishing_preds = [p for p in ai_predictions if p.predicted_label == 1]
    legit_preds = [p for p in ai_predictions if p.predicted_label == 0]
    mismatches = [c for c in integrity_checks if c.result_status == "INTEGRITY MISMATCH"]
    verified = [c for c in integrity_checks if c.result_status == "INTEGRITY VERIFIED"]
    high_rule_alerts = [
        f for f in forensic_analyses if f.rule_risk_level == "High" or f.extension_mismatch
    ] + [u for u in url_analyses if u.rule_risk_level == "High"]

    lines = [
        f"Case {case_obj.case_code} ({case_obj.title}) currently tracks {len(evidence_items)} preserved evidence item(s).",
        f"Digital forensic file inspections completed: {len(forensic_analyses)}; offline URL analyses completed: {len(url_analyses)}.",
        f"AI phishing detection runs: {len(ai_predictions)} total ({len(phishing_preds)} Phishing, {len(legit_preds)} Legitimate).",
        f"Rule-based heuristic high-risk alerts: {len(high_rule_alerts)} (separate from ML/DL predictions).",
        f"Evidence integrity checks: {len(integrity_checks)} total ({len(verified)} verified, {len(mismatches)} mismatch alerts).",
    ]

    parsed_forensics = [
        {
            "record": fa,
            "metadata": json.loads(fa.metadata_json or "{}"),
            "indicators": json.loads(fa.suspicious_indicators_json or "[]"),
        }
        for fa in forensic_analyses
    ]
    parsed_urls = [
        {
            "record": ua,
            "features": json.loads(ua.features_json or "{}"),
            "patterns": json.loads(ua.suspicious_patterns_json or "[]"),
        }
        for ua in url_analyses
    ]
    parsed_ai = [
        {
            "record": pred,
            "shap": json.loads(pred.shap_explanation_json or "{}"),
            "lime": json.loads(pred.lime_explanation_json or "{}"),
        }
        for pred in ai_predictions
    ]

    return {
        "summary_lines": lines,
        "evidence_items": evidence_items,
        "parsed_forensics": parsed_forensics,
        "parsed_urls": parsed_urls,
        "parsed_ai": parsed_ai,
        "integrity_checks": integrity_checks,
        "stats": {
            "evidence_count": len(evidence_items),
            "forensic_count": len(forensic_analyses),
            "url_count": len(url_analyses),
            "phishing_count": len(phishing_preds),
            "legit_count": len(legit_preds),
            "mismatch_count": len(mismatches),
        },
    }


@findings_bp.route("/findings", methods=["GET", "POST"])
@login_required
def findings_home():
    """Consolidated Investigation Findings and manual investigator conclusions."""
    cases = Case.query.order_by(Case.created_at.desc()).all()
    case_id = request.args.get("case_id", type=int) or request.form.get("case_id", type=int)
    selected_case = db.session.get(Case, case_id) if case_id else (cases[0] if cases else None)

    if request.method == "POST":
        if selected_case is None:
            flash("Select a valid case before adding investigator conclusions.", "danger")
            return redirect(url_for("findings.findings_home"))

        title = sanitize_text(request.form.get("title", ""), 200)
        conclusion = sanitize_text(request.form.get("investigator_conclusion", ""), 5000)
        severity = sanitize_text(request.form.get("severity", "Medium"), 30)
        if severity not in {"Low", "Medium", "High", "Critical"}:
            severity = "Medium"

        if len(title) < 3 or len(conclusion) < 10:
            flash("Observation title and conclusion text are required.", "danger")
            return redirect(url_for("findings.findings_home", case_id=selected_case.id)), 400

        snapshot = build_automated_case_summary(selected_case)
        entry = InvestigationFinding(
            case_id=selected_case.id,
            author_id=current_user.id,
            finding_type="Investigator Conclusion",
            title=title,
            summary_text=" ".join(snapshot["summary_lines"]),
            automated_snapshot_json=json.dumps(snapshot["stats"]),
            investigator_conclusion=conclusion,
            severity=severity,
        )
        db.session.add(entry)
        db.session.commit()
        flash("Investigator observation and conclusion saved.", "success")
        return redirect(url_for("findings.findings_home", case_id=selected_case.id))

    automated_summary = build_automated_case_summary(selected_case) if selected_case else None
    manual_findings = (
        selected_case.findings.order_by(InvestigationFinding.created_at.desc()).all()
        if selected_case
        else []
    )

    return render_template(
        "findings.html",
        cases=cases,
        selected_case=selected_case,
        automated_summary=automated_summary,
        manual_findings=manual_findings,
    )
