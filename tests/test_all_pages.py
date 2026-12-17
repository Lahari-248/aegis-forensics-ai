"""Smoke tests verifying all 18 required UI routes render cleanly without template or server errors."""

import io
from pathlib import Path

from database.models import Case, Evidence


def test_all_18_required_pages_render(app, auth_client, sample_case):
    client, _ = auth_client

    # Upload one file evidence so evidence_details renders with real data
    client.post(
        "/evidence/upload",
        data={
            "case_id": sample_case,
            "evidence_type": "file",
            "evidence_file": (io.BytesIO(b"Forensic log line 1\n"), "audit.log"),
        },
        content_type="multipart/form-data",
    )

    with app.app_context():
        ev_id = Evidence.query.first().id

    protected_routes = [
        "/dashboard",
        "/cases",
        "/cases/create",
        f"/cases/{sample_case}",
        "/evidence",
        f"/evidence/{ev_id}",
        "/chain-of-custody",
        "/forensic-analysis",
        "/url-analysis",
        "/ai-detection",
        "/model-comparison",
        "/explainable-ai",
        "/findings",
        "/integrity-verification",
        "/reports",
        "/settings",
    ]
    for route in protected_routes:
        resp = client.get(route)
        assert resp.status_code == 200, f"Route {route} returned {resp.status_code}"

    # Logout and verify public auth pages return 200
    client.post("/logout")
    assert client.get("/login").status_code == 200
    assert client.get("/register").status_code == 200
