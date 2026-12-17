"""Flask application entrypoint and factory for AegisForensics AI."""

import os
from flask import Flask, redirect, render_template, url_for
from flask_login import LoginManager, current_user, login_required
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import func

from config import Config
from database.db import db, init_db
from database.models import AIPrediction, Case, CustodyLog, Evidence, User
from modules.authentication import auth_bp
from modules.case_management import cases_bp
from modules.chain_of_custody import custody_bp
from modules.evidence_management import evidence_bp
from modules.file_analysis import forensics_bp
from modules.findings import findings_bp
from modules.integrity_verification import integrity_bp
from modules.phishing_detection import ai_bp
from modules.report_generation import reports_bp
from modules.url_analysis import url_forensics_bp

csrf = CSRFProtect()
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message_category = "warning"


@login_manager.user_loader
def load_user(user_id: str):
    return db.session.get(User, int(user_id))


def create_app(config_class=Config) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    init_db(app)

    app.register_blueprint(auth_bp)
    app.register_blueprint(cases_bp)
    app.register_blueprint(evidence_bp)
    app.register_blueprint(custody_bp)
    app.register_blueprint(forensics_bp)
    app.register_blueprint(url_forensics_bp)
    app.register_blueprint(ai_bp)
    app.register_blueprint(findings_bp)
    app.register_blueprint(integrity_bp)
    app.register_blueprint(reports_bp)

    @app.context_processor
    def inject_helpers():
        def has_endpoint(endpoint_name: str) -> bool:
            return endpoint_name in app.view_functions

        return {"has_endpoint": has_endpoint}

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return response

    @app.route("/")
    def index():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))
        return redirect(url_for("auth.login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        total_cases = Case.query.count()
        active_cases = Case.query.filter(Case.status.in_(["Open", "In Progress", "Under Review"])).count()
        completed_cases = Case.query.filter(Case.status.in_(["Completed", "Closed"])).count()
        total_evidence = Evidence.query.count()
        phishing_detected = AIPrediction.query.filter_by(predicted_label=1).count()
        legitimate_detected = AIPrediction.query.filter_by(predicted_label=0).count()

        status_rows = (
            db.session.query(Case.status, func.count(Case.id))
            .group_by(Case.status)
            .all()
        )
        status_chart = {
            "labels": [row[0] for row in status_rows],
            "values": [row[1] for row in status_rows],
        }

        recent_custody = (
            CustodyLog.query.order_by(CustodyLog.created_at.desc()).limit(10).all()
        )
        recent_cases = Case.query.order_by(Case.created_at.desc()).limit(8).all()

        stats = {
            "total_cases": total_cases,
            "active_cases": active_cases,
            "completed_cases": completed_cases,
            "total_evidence": total_evidence,
            "phishing_detected": phishing_detected,
            "legitimate_detected": legitimate_detected,
        }
        return render_template(
            "dashboard.html",
            stats=stats,
            status_chart=status_chart,
            recent_custody=recent_custody,
            recent_cases=recent_cases,
        )

    @app.errorhandler(403)
    def forbidden(_err):
        return render_template(
            "error.html",
            status_code=403,
            title="Access Denied",
            message="You do not have permission to perform this action.",
        ), 403

    @app.errorhandler(404)
    def not_found(_err):
        return render_template(
            "error.html",
            status_code=404,
            title="Resource Not Found",
            message="The requested forensic record or page could not be found.",
        ), 404

    @app.errorhandler(413)
    def payload_too_large(_err):
        return render_template(
            "error.html",
            status_code=413,
            title="File Too Large",
            message="The uploaded file exceeds the configured maximum evidence size.",
        ), 413

    @app.errorhandler(500)
    def internal_error(_err):
        db.session.rollback()
        return render_template(
            "error.html",
            status_code=500,
            title="Internal Server Error",
            message="An unexpected application error occurred. Details were not exposed for security.",
        ), 500

    return app


app = create_app()

if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="127.0.0.1", port=5000, debug=debug_mode)
