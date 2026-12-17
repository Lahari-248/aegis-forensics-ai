"""Pytest fixtures for isolated end-to-end testing of AegisForensics AI."""

from pathlib import Path
import pytest

from app import create_app
from config import TestConfig
from database.db import db
from database.models import Case, User


@pytest.fixture()
def app(tmp_path):
    """Create a fresh Flask application with isolated temp storage and in-memory DB."""
    class IsolatedTestConfig(TestConfig):
        INSTANCE_DIR = tmp_path / "instance"
        UPLOAD_ROOT = tmp_path / "uploads"
        ORIGINAL_EVIDENCE_DIR = UPLOAD_ROOT / "original"
        ANALYSIS_COPIES_DIR = UPLOAD_ROOT / "analysis_copies"
        REPORTS_DIR = tmp_path / "reports"
        DATASETS_DIR = tmp_path / "datasets"
        SAVED_MODELS_DIR = tmp_path / "saved_models"
        MAX_CONTENT_LENGTH = 2 * 1024 * 1024

    application = create_app(IsolatedTestConfig)
    yield application
    with application.app_context():
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def auth_client(app, client):
    """Register and log in a test investigator, returning (client, user_id)."""
    resp = client.post(
        "/register",
        data={
            "full_name": "Forensic Tester",
            "username": "tester01",
            "email": "tester01@forensics.local",
            "badge_id": "DF-900",
            "department": "Digital Forensics Lab",
            "password": "Password123",
            "confirm_password": "Password123",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200

    login_resp = client.post(
        "/login",
        data={"username": "tester01", "password": "Password123"},
        follow_redirects=True,
    )
    assert login_resp.status_code == 200

    with app.app_context():
        user = User.query.filter_by(username="tester01").first()
        return client, user.id


@pytest.fixture()
def sample_case(app, auth_client):
    """Create and return an investigation case ID for tests."""
    client, _ = auth_client
    resp = client.post(
        "/cases/create",
        data={
            "title": "Test Phishing Case",
            "description": "Automated pytest investigation case covering phishing triage.",
            "category": "Phishing & Credential Theft",
            "priority": "High",
            "status": "Open",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    with app.app_context():
        c = Case.query.first()
        return c.id
