"""SQLAlchemy ORM models for all 11 forensic investigation tables."""

from datetime import datetime, timezone
from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash
from database.db import db


def utc_now():
    """Return timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    """Registered forensic investigators and administrators."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(150), unique=True, nullable=False, index=True)
    full_name = db.Column(db.String(150), nullable=False)
    badge_id = db.Column(db.String(60), nullable=True)
    department = db.Column(db.String(120), nullable=False, default="Cyber Forensics Unit")
    role = db.Column(db.String(40), nullable=False, default="Investigator")
    password_hash = db.Column(db.String(256), nullable=False)
    is_active_account = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)

    cases = db.relationship("Case", back_populates="investigator", lazy="dynamic")
    custody_actions = db.relationship("CustodyLog", back_populates="actor", lazy="dynamic")

    def set_password(self, raw_password: str) -> None:
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        return check_password_hash(self.password_hash, raw_password)

    @property
    def is_active(self) -> bool:
        return self.is_active_account


class Case(db.Model):
    """Cybercrime investigation cases."""

    __tablename__ = "cases"

    id = db.Column(db.Integer, primary_key=True)
    case_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(80), nullable=False)
    priority = db.Column(db.String(30), nullable=False, default="Medium")
    status = db.Column(db.String(40), nullable=False, default="Open")
    lead_investigator_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    incident_date = db.Column(db.String(40), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    investigator = db.relationship("User", back_populates="cases")
    evidence_items = db.relationship("Evidence", back_populates="case", cascade="all, delete-orphan", lazy="dynamic")
    custody_logs = db.relationship("CustodyLog", back_populates="case", cascade="all, delete-orphan", lazy="dynamic")
    forensic_analyses = db.relationship("ForensicAnalysis", back_populates="case", cascade="all, delete-orphan", lazy="dynamic")
    url_analyses = db.relationship("URLAnalysis", back_populates="case", cascade="all, delete-orphan", lazy="dynamic")
    ai_predictions = db.relationship("AIPrediction", back_populates="case", cascade="all, delete-orphan", lazy="dynamic")
    findings = db.relationship("InvestigationFinding", back_populates="case", cascade="all, delete-orphan", lazy="dynamic")
    integrity_checks = db.relationship("IntegrityVerification", back_populates="case", cascade="all, delete-orphan", lazy="dynamic")
    reports = db.relationship("InvestigationReport", back_populates="case", cascade="all, delete-orphan", lazy="dynamic")


class Evidence(db.Model):
    """Preserved digital evidence records (files and suspicious URLs)."""

    __tablename__ = "evidence"

    id = db.Column(db.Integer, primary_key=True)
    evidence_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    uploaded_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    evidence_type = db.Column(db.String(20), nullable=False, default="file")  # 'file' or 'url'
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), nullable=True)
    original_path = db.Column(db.String(500), nullable=True)
    analysis_copy_path = db.Column(db.String(500), nullable=True)
    submitted_url = db.Column(db.Text, nullable=True)
    file_extension = db.Column(db.String(30), nullable=True)
    mime_type = db.Column(db.String(120), nullable=True)
    detected_format = db.Column(db.String(120), nullable=True)
    file_size = db.Column(db.BigInteger, nullable=False, default=0)
    sha256_hash = db.Column(db.String(64), nullable=False, index=True)
    status = db.Column(db.String(40), nullable=False, default="Preserved")
    notes = db.Column(db.Text, nullable=True)
    uploaded_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    case = db.relationship("Case", back_populates="evidence_items")
    uploaded_by = db.relationship("User")
    custody_logs = db.relationship("CustodyLog", back_populates="evidence", cascade="all, delete-orphan", order_by="CustodyLog.created_at.asc()")
    forensic_analyses = db.relationship("ForensicAnalysis", back_populates="evidence", cascade="all, delete-orphan")
    url_analyses = db.relationship("URLAnalysis", back_populates="evidence", cascade="all, delete-orphan")
    ai_predictions = db.relationship("AIPrediction", back_populates="evidence", cascade="all, delete-orphan")
    integrity_checks = db.relationship("IntegrityVerification", back_populates="evidence", cascade="all, delete-orphan")


class CustodyLog(db.Model):
    """Append-only Chain of Custody history for every evidence item."""

    __tablename__ = "custody_logs"

    id = db.Column(db.Integer, primary_key=True)
    evidence_id = db.Column(db.Integer, db.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False, index=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    action_performed = db.Column(db.String(80), nullable=False)
    previous_hash = db.Column(db.String(64), nullable=True)
    current_hash = db.Column(db.String(64), nullable=False)
    action_description = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    evidence = db.relationship("Evidence", back_populates="custody_logs")
    case = db.relationship("Case", back_populates="custody_logs")
    actor = db.relationship("User", back_populates="custody_actions")


class ForensicAnalysis(db.Model):
    """File forensic analysis and metadata extraction results performed on analysis copies."""

    __tablename__ = "forensic_analysis"

    id = db.Column(db.Integer, primary_key=True)
    evidence_id = db.Column(db.Integer, db.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False, index=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    analyzed_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    file_extension = db.Column(db.String(30), nullable=True)
    declared_mime_type = db.Column(db.String(120), nullable=True)
    magic_detected_format = db.Column(db.String(120), nullable=True)
    extension_mismatch = db.Column(db.Boolean, nullable=False, default=False)
    file_size = db.Column(db.BigInteger, nullable=False, default=0)
    sha256_hash = db.Column(db.String(64), nullable=False)
    entropy = db.Column(db.Float, nullable=True)
    metadata_json = db.Column(db.Text, nullable=False, default="{}")
    suspicious_indicators_json = db.Column(db.Text, nullable=False, default="[]")
    rule_risk_score = db.Column(db.Integer, nullable=False, default=0)
    rule_risk_level = db.Column(db.String(30), nullable=False, default="Low")
    analysis_notes = db.Column(db.Text, nullable=True)
    analyzed_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    evidence = db.relationship("Evidence", back_populates="forensic_analyses")
    case = db.relationship("Case", back_populates="forensic_analyses")
    analyzed_by = db.relationship("User")


class URLAnalysis(db.Model):
    """Lexical and structural forensic analysis of URLs (performed offline without visiting target)."""

    __tablename__ = "url_analysis"

    id = db.Column(db.Integer, primary_key=True)
    evidence_id = db.Column(db.Integer, db.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=True, index=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    analyzed_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    url = db.Column(db.Text, nullable=False)
    scheme = db.Column(db.String(20), nullable=True)
    domain = db.Column(db.String(255), nullable=True)
    subdomain = db.Column(db.String(255), nullable=True)
    tld = db.Column(db.String(60), nullable=True)
    path = db.Column(db.Text, nullable=True)
    features_json = db.Column(db.Text, nullable=False, default="{}")
    suspicious_patterns_json = db.Column(db.Text, nullable=False, default="[]")
    rule_risk_score = db.Column(db.Integer, nullable=False, default=0)
    rule_risk_level = db.Column(db.String(30), nullable=False, default="Low")
    analyzed_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    evidence = db.relationship("Evidence", back_populates="url_analyses")
    case = db.relationship("Case", back_populates="url_analyses")
    analyzed_by = db.relationship("User")
    ai_predictions = db.relationship("AIPrediction", back_populates="url_analysis")


class AIPrediction(db.Model):
    """Phishing detection predictions and SHAP/LIME explainability records."""

    __tablename__ = "ai_predictions"

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_id = db.Column(db.Integer, db.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=True, index=True)
    url_analysis_id = db.Column(db.Integer, db.ForeignKey("url_analysis.id", ondelete="SET NULL"), nullable=True)
    predicted_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    target_url = db.Column(db.Text, nullable=False)
    model_name = db.Column(db.String(80), nullable=False)
    model_type = db.Column(db.String(20), nullable=False)  # 'ML' or 'DL'
    predicted_label = db.Column(db.Integer, nullable=False)  # 0 = Legitimate, 1 = Phishing
    predicted_class = db.Column(db.String(30), nullable=False)
    phishing_probability = db.Column(db.Float, nullable=False)
    confidence = db.Column(db.Float, nullable=False)
    shap_explanation_json = db.Column(db.Text, nullable=False, default="{}")
    lime_explanation_json = db.Column(db.Text, nullable=False, default="{}")
    natural_language_explanation = db.Column(db.Text, nullable=False)
    feature_vector_json = db.Column(db.Text, nullable=False, default="{}")
    predicted_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    case = db.relationship("Case", back_populates="ai_predictions")
    evidence = db.relationship("Evidence", back_populates="ai_predictions")
    url_analysis = db.relationship("URLAnalysis", back_populates="ai_predictions")
    predicted_by = db.relationship("User")


class ModelPerformance(db.Model):
    """Evaluation metrics from actual ML/DL model training runs."""

    __tablename__ = "model_performance"

    id = db.Column(db.Integer, primary_key=True)
    training_run_id = db.Column(db.String(60), nullable=False, index=True)
    dataset_name = db.Column(db.String(200), nullable=False)
    target_column = db.Column(db.String(80), nullable=False)
    label_mapping_json = db.Column(db.Text, nullable=False, default="{}")
    sample_count = db.Column(db.Integer, nullable=False, default=0)
    train_count = db.Column(db.Integer, nullable=False, default=0)
    test_count = db.Column(db.Integer, nullable=False, default=0)
    model_name = db.Column(db.String(80), nullable=False)
    model_family = db.Column(db.String(20), nullable=False)  # 'ML' or 'DL'
    accuracy = db.Column(db.Float, nullable=True)
    precision = db.Column(db.Float, nullable=True)
    recall = db.Column(db.Float, nullable=True)
    f1_score = db.Column(db.Float, nullable=True)
    roc_auc = db.Column(db.Float, nullable=True)
    confusion_matrix_json = db.Column(db.Text, nullable=False, default="[]")
    training_time_sec = db.Column(db.Float, nullable=True)
    is_best_model = db.Column(db.Boolean, nullable=False, default=False)
    status = db.Column(db.String(30), nullable=False, default="Trained")
    notes = db.Column(db.Text, nullable=True)
    trained_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)


class InvestigationFinding(db.Model):
    """Consolidated automated findings and manual investigator conclusions per case."""

    __tablename__ = "investigation_findings"

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    author_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    finding_type = db.Column(db.String(50), nullable=False, default="Investigator Conclusion")
    title = db.Column(db.String(200), nullable=False)
    summary_text = db.Column(db.Text, nullable=False)
    automated_snapshot_json = db.Column(db.Text, nullable=False, default="{}")
    investigator_conclusion = db.Column(db.Text, nullable=True)
    severity = db.Column(db.String(30), nullable=False, default="Medium")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    case = db.relationship("Case", back_populates="findings")
    author = db.relationship("User")


class IntegrityVerification(db.Model):
    """Cryptographic SHA-256 verification history for preserved evidence."""

    __tablename__ = "integrity_verification"

    id = db.Column(db.Integer, primary_key=True)
    evidence_id = db.Column(db.Integer, db.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False, index=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    verified_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    original_sha256 = db.Column(db.String(64), nullable=False)
    recalculated_sha256 = db.Column(db.String(64), nullable=True)
    result_status = db.Column(db.String(40), nullable=False)  # INTEGRITY VERIFIED / INTEGRITY MISMATCH / VERIFICATION FAILED
    details = db.Column(db.Text, nullable=False)
    verified_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    evidence = db.relationship("Evidence", back_populates="integrity_checks")
    case = db.relationship("Case", back_populates="integrity_checks")
    verified_by = db.relationship("User")


class InvestigationReport(db.Model):
    """Generated PDF investigation report records."""

    __tablename__ = "investigation_reports"

    id = db.Column(db.Integer, primary_key=True)
    report_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    case_id = db.Column(db.Integer, db.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    generated_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    filename = db.Column(db.String(255), nullable=False)
    file_path = db.Column(db.String(500), nullable=False)
    report_sha256 = db.Column(db.String(64), nullable=False)
    included_sections_json = db.Column(db.Text, nullable=False, default="[]")
    generated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    case = db.relationship("Case", back_populates="reports")
    generated_by = db.relationship("User")
