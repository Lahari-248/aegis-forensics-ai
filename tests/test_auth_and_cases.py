"""Tests for Authentication, Settings, Case Management CRUD, and DB relationships."""

from database.db import db
from database.models import Case, User


def test_registration_validation_and_duplicate_rejection(client):
    # Weak password fails
    bad_pw = client.post(
        "/register",
        data={
            "full_name": "Bad Password User",
            "username": "baduser",
            "email": "bad@forensics.local",
            "password": "short",
            "confirm_password": "short",
        },
    )
    assert bad_pw.status_code == 400

    # Valid registration succeeds
    ok = client.post(
        "/register",
        data={
            "full_name": "Alice Investigator",
            "username": "alice_inv",
            "email": "alice@forensics.local",
            "password": "StrongPass1",
            "confirm_password": "StrongPass1",
        },
        follow_redirects=True,
    )
    assert ok.status_code == 200

    # Duplicate username fails
    dup = client.post(
        "/register",
        data={
            "full_name": "Alice Clone",
            "username": "alice_inv",
            "email": "alice2@forensics.local",
            "password": "StrongPass1",
            "confirm_password": "StrongPass1",
        },
    )
    assert dup.status_code == 400


def test_login_failures_and_protected_routes(app, client):
    # Protected route redirects when unauthenticated
    assert client.get("/dashboard").status_code == 302
    assert client.get("/cases").status_code == 302

    client.post(
        "/register",
        data={
            "full_name": "Bob Investigator",
            "username": "bob_inv",
            "email": "bob@forensics.local",
            "password": "Password123",
            "confirm_password": "Password123",
        },
    )

    # Wrong password returns 401
    bad_login = client.post("/login", data={"username": "bob_inv", "password": "WrongPassword9"})
    assert bad_login.status_code == 401

    # Valid login reaches dashboard
    ok_login = client.post(
        "/login",
        data={"username": "bob_inv", "password": "Password123"},
        follow_redirects=True,
    )
    assert ok_login.status_code == 200
    assert b"Cybercrime Investigation Dashboard" in ok_login.data

    with app.app_context():
        user = User.query.filter_by(username="bob_inv").first()
        assert user.last_login_at is not None


def test_case_crud_and_delete_safeguards(app, auth_client):
    client, _ = auth_client

    # Invalid short title fails
    bad_case = client.post(
        "/cases/create",
        data={"title": "ab", "description": "short", "category": "Other Cybercrime"},
    )
    assert bad_case.status_code == 400

    # Valid creation generates unique code
    r1 = client.post(
        "/cases/create",
        data={
            "title": "Credential Phishing Campaign",
            "description": "Reported spear-phishing links sent to HR.",
            "category": "Phishing & Credential Theft",
            "priority": "Critical",
            "status": "Open",
        },
        follow_redirects=True,
    )
    assert r1.status_code == 200

    with app.app_context():
        c = Case.query.first()
        assert c.case_code.startswith("CASE-")
        cid = c.id
        code = c.case_code

    # Update case
    upd = client.post(
        f"/cases/{cid}/edit",
        data={
            "title": "Credential Phishing Campaign (Updated)",
            "description": "Updated forensic investigation scope and affected accounts.",
            "category": "Phishing & Credential Theft",
            "priority": "High",
            "status": "In Progress",
        },
        follow_redirects=True,
    )
    assert upd.status_code == 200
    with app.app_context():
        assert db.session.get(Case, cid).status == "In Progress"

    # Delete safeguard rejects wrong confirmation code
    blocked = client.post(
        f"/cases/{cid}/delete",
        data={"confirm_case_code": "WRONG-CODE", "confirm_ack": "yes"},
    )
    assert blocked.status_code == 400

    # Valid confirmation deletes case
    deleted = client.post(
        f"/cases/{cid}/delete",
        data={"confirm_case_code": code, "confirm_ack": "yes"},
        follow_redirects=True,
    )
    assert deleted.status_code == 200
    with app.app_context():
        assert db.session.get(Case, cid) is None
