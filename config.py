"""Application configuration for the AI-Based Digital Forensics & Cybercrime Investigation System."""

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


class Config:
    """Base application configuration using environment variables with safe development defaults."""

    APP_NAME = "AegisForensics AI"
    APP_SUBTITLE = "AI-Based Digital Forensics & Cybercrime Investigation Management System"

    # Security & Session Settings
    SECRET_KEY = os.environ.get("AEGIS_SECRET_KEY") or os.environ.get("SECRET_KEY") or "dev-change-this-secret-key-in-production"
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME = 3600 * 4  # 4 hours

    # Database
    INSTANCE_DIR = BASE_DIR / "instance"
    DATABASE_PATH = Path(os.environ.get("AEGIS_DB_PATH", str(INSTANCE_DIR / "forensics.db")))
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{DATABASE_PATH.as_posix()}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Storage Directories
    UPLOAD_ROOT = BASE_DIR / "uploads"
    ORIGINAL_EVIDENCE_DIR = UPLOAD_ROOT / "original"
    ANALYSIS_COPIES_DIR = UPLOAD_ROOT / "analysis_copies"
    REPORTS_DIR = BASE_DIR / "reports"
    DATASETS_DIR = BASE_DIR / "datasets"
    SAVED_MODELS_DIR = BASE_DIR / "ml_models" / "saved_models"

    # File Upload Constraints
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_UPLOAD_BYTES", 25 * 1024 * 1024))  # 25 MB
    ALLOWED_EVIDENCE_EXTENSIONS = {
        "pdf", "txt", "csv", "docx", "png", "jpg", "jpeg", "gif", "bmp", "webp", "json", "log", "xml", "eml"
    }
    ALLOWED_DATASET_EXTENSIONS = {"csv"}

    # ML / DL Defaults
    DEFAULT_DATASET_PATH = DATASETS_DIR / "phiusiil_phishing_urls.csv"
    MAX_URL_SEQ_LEN = 200


class TestConfig(Config):
    """Isolated configuration for automated pytest runs."""

    TESTING = True
    WTF_CSRF_ENABLED = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SECRET_KEY = "test-secret-key-for-pytest"
