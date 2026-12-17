"""Offline URL Forensic Feature Extraction and Rule-Based Pattern Triage blueprint."""

import json
from urllib.parse import urlparse

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from database.db import db
from database.models import Case, Evidence, URLAnalysis
from ml_models.preprocessing.url_features import FEATURE_DESCRIPTIONS, FEATURE_NAMES, extract_url_features
from modules.chain_of_custody import record_custody_event
from modules.security_utils import sanitize_text
from modules.suspicious_patterns import evaluate_url_suspicious_patterns

url_forensics_bp = Blueprint("url_forensics", __name__)


def run_offline_url_analysis(*, raw_url: str, case_id: int, actor_id: int, evidence_id: int | None = None) -> URLAnalysis:
    """Analyze a URL lexically offline (never connects to or executes the URL)."""
    components, features = extract_url_features(raw_url)
    patterns = evaluate_url_suspicious_patterns(raw_url, components, features)

    record = URLAnalysis(
        evidence_id=evidence_id,
        case_id=case_id,
        analyzed_by_id=actor_id,
        url=components["url"],
        scheme=components["scheme"],
        domain=components["domain"],
        subdomain=components["subdomain"],
        tld=components["tld"],
        path=components["path"],
        features_json=json.dumps(features),
        suspicious_patterns_json=json.dumps(patterns["indicators"]),
        rule_risk_score=patterns["rule_risk_score"],
        rule_risk_level=patterns["rule_risk_level"],
    )
    db.session.add(record)

    if evidence_id:
        ev = db.session.get(Evidence, evidence_id)
        if ev is not None:
            if ev.status == "Preserved":
                ev.status = "Analyzed"
            record_custody_event(
                evidence=ev,
                actor_id=actor_id,
                action_performed="Offline URL Forensic Analysis",
                previous_hash=ev.sha256_hash,
                current_hash=ev.sha256_hash,
                action_description=(
                    f"Extracted {len(FEATURE_NAMES)} lexical URL features offline "
                    f"(Rule Risk: {patterns['rule_risk_level']}, Score: {patterns['rule_risk_score']}/100)."
                ),
            )

    db.session.commit()
    return record


@url_forensics_bp.route("/url-analysis", methods=["GET", "POST"])
@login_required
def analyze_url_view():
    """Analyze suspicious URLs offline and inspect structured lexical feature tables."""
    cases = Case.query.order_by(Case.created_at.desc()).all()
    url_evidence = Evidence.query.filter_by(evidence_type="url").order_by(Evidence.uploaded_at.desc()).all()

    if request.method == "POST":
        case_id = request.form.get("case_id", type=int)
        evidence_id = request.form.get("evidence_id", type=int) or None
        raw_url = sanitize_text(request.form.get("url", ""), 2048)

        if evidence_id and not raw_url:
            ev = db.session.get(Evidence, evidence_id)
            if ev and ev.submitted_url:
                raw_url = ev.submitted_url
                case_id = case_id or ev.case_id

        case_obj = db.session.get(Case, case_id) if case_id else None
        parsed = urlparse(raw_url if "://" in raw_url else f"http://{raw_url}")
        if case_obj is None or not parsed.netloc:
            flash("Select a valid investigation case and provide a valid URL.", "danger")
            return redirect(url_for("url_forensics.analyze_url_view"))

        record = run_offline_url_analysis(
            raw_url=raw_url,
            case_id=case_obj.id,
            actor_id=current_user.id,
            evidence_id=evidence_id,
        )
        flash(f"Offline URL forensic analysis recorded (Rule Risk: {record.rule_risk_level}).", "success")
        return redirect(url_for("url_forensics.analyze_url_view", case_id=case_obj.id, selected=record.id))

    selected_case_id = request.args.get("case_id", type=int)
    selected_id = request.args.get("selected", type=int)
    prefill_url = sanitize_text(request.args.get("url", ""), 2048)
    prefill_evidence_id = request.args.get("evidence_id", type=int)

    history_q = URLAnalysis.query
    if selected_case_id:
        history_q = history_q.filter_by(case_id=selected_case_id)
    analyses = history_q.order_by(URLAnalysis.analyzed_at.desc()).limit(25).all()

    active_record = db.session.get(URLAnalysis, selected_id) if selected_id else (analyses[0] if analyses else None)
    active_features = json.loads(active_record.features_json) if active_record else {}
    active_patterns = json.loads(active_record.suspicious_patterns_json) if active_record else []

    return render_template(
        "url_analysis.html",
        cases=cases,
        url_evidence=url_evidence,
        analyses=analyses,
        active_record=active_record,
        active_features=active_features,
        active_patterns=active_patterns,
        feature_names=FEATURE_NAMES,
        feature_descriptions=FEATURE_DESCRIPTIONS,
        selected_case_id=selected_case_id,
        prefill_url=prefill_url,
        prefill_evidence_id=prefill_evidence_id,
    )
