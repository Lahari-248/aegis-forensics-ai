"""Tests for Evidence Upload, SHA-256 Hashing, Chain of Custody, Forensics, URL Analysis, and Integrity."""

import io
import json
import os
from pathlib import Path

from docx import Document as DocxDocument
from PIL import Image
from pypdf import PdfWriter

from database.db import db
from database.models import CustodyLog, Evidence, ForensicAnalysis, IntegrityVerification, URLAnalysis
from modules.hashing import calculate_sha256_file
from modules.security_utils import safe_resolve_within


def test_evidence_upload_validation_and_preservation(app, auth_client, sample_case):
    client, _ = auth_client

    # Reject disallowed extension
    bad_ext = client.post(
        "/evidence/upload",
        data={
            "case_id": sample_case,
            "evidence_type": "file",
            "evidence_file": (io.BytesIO(b"echo hello"), "payload.bat"),
        },
        content_type="multipart/form-data",
    )
    assert bad_ext.status_code == 400

    # Reject PE executable masquerading as .txt
    bad_magic = client.post(
        "/evidence/upload",
        data={
            "case_id": sample_case,
            "evidence_type": "file",
            "evidence_file": (io.BytesIO(b"MZ\x90\x00\x03\x00\x00\x00"), "fake.txt"),
        },
        content_type="multipart/form-data",
    )
    assert bad_magic.status_code == 400

    # Reject invalid URL scheme
    bad_url = client.post(
        "/evidence/upload",
        data={
            "case_id": sample_case,
            "evidence_type": "url",
            "submitted_url": "javascript:alert(1)",
        },
    )
    assert bad_url.status_code == 400

    # Valid file upload preserves original and creates separate working copy + custody log
    payload = b"From: phish@evil.example\nSubject: Verify account\nURL: http://192.168.1.10/login\n"
    ok_file = client.post(
        "/evidence/upload",
        data={
            "case_id": sample_case,
            "evidence_type": "file",
            "notes": "Phishing email sample",
            "evidence_file": (io.BytesIO(payload), "phish_sample.eml"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert ok_file.status_code == 200

    with app.app_context():
        ev = Evidence.query.first()
        assert ev is not None
        assert ev.evidence_code.startswith("EVD-")
        assert ev.original_path != ev.analysis_copy_path
        assert Path(ev.original_path).exists()
        assert Path(ev.analysis_copy_path).exists()
        assert calculate_sha256_file(Path(ev.original_path)) == ev.sha256_hash
        logs = CustodyLog.query.filter_by(evidence_id=ev.id).all()
        assert len(logs) == 1
        assert logs[0].action_performed == "Evidence Preserved"


def test_path_traversal_guard(tmp_path):
    base = tmp_path / "vault"
    base.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    try:
        safe_resolve_within(base, base / ".." / "outside.txt")
        assert False, "Expected ValueError for path traversal"
    except ValueError:
        pass


def test_metadata_extraction_and_mismatch_detection(app, auth_client, sample_case):
    client, _ = auth_client

    # 1. PNG Image
    img_buf = io.BytesIO()
    Image.new("RGB", (64, 48), color=(0, 128, 255)).save(img_buf, format="PNG")
    img_buf.seek(0)
    client.post(
        "/evidence/upload",
        data={"case_id": sample_case, "evidence_type": "file", "evidence_file": (img_buf, "capture.png")},
        content_type="multipart/form-data",
    )

    # 2. Real PDF with metadata
    pdf_buf = io.BytesIO()
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.add_metadata({"/Title": "Forensic Test PDF", "/Author": "Lab Unit"})
    writer.write(pdf_buf)
    pdf_buf.seek(0)
    client.post(
        "/evidence/upload",
        data={"case_id": sample_case, "evidence_type": "file", "evidence_file": (pdf_buf, "report.pdf")},
        content_type="multipart/form-data",
    )

    # 3. DOCX with core properties
    docx_buf = io.BytesIO()
    doc = DocxDocument()
    doc.core_properties.author = "Analyst X"
    doc.add_paragraph("Sample evidence document")
    doc.save(docx_buf)
    docx_buf.seek(0)
    client.post(
        "/evidence/upload",
        data={"case_id": sample_case, "evidence_type": "file", "evidence_file": (docx_buf, "memo.docx")},
        content_type="multipart/form-data",
    )

    # 4. Disguised PDF (actually HTML) -> triggers extension_mismatch
    client.post(
        "/evidence/upload",
        data={
            "case_id": sample_case,
            "evidence_type": "file",
            "evidence_file": (io.BytesIO(b"<html><body><script>eval(1)</script></body></html>"), "disguised.pdf"),
        },
        content_type="multipart/form-data",
    )

    with app.app_context():
        evs = Evidence.query.order_by(Evidence.id.asc()).all()
        ev_ids = [e.id for e in evs]

    for eid in ev_ids:
        assert client.post(f"/forensic-analysis/run/{eid}", follow_redirects=True).status_code == 200

    with app.app_context():
        analyses = ForensicAnalysis.query.order_by(ForensicAnalysis.id.asc()).all()
        assert len(analyses) == 4
        png_meta = json.loads(analyses[0].metadata_json)
        assert png_meta["format_metadata"]["dimensions"] == "64 x 48 px"
        assert png_meta["format_metadata"]["exif_status"] == "No embedded EXIF metadata present"

        pdf_meta = json.loads(analyses[1].metadata_json)
        assert pdf_meta["format_metadata"]["pdf_document_info"]["Author"] == "Lab Unit"

        docx_meta = json.loads(analyses[2].metadata_json)
        assert docx_meta["format_metadata"]["docx_core_properties"]["author"] == "Analyst X"

        assert analyses[3].extension_mismatch is True
        assert analyses[3].rule_risk_score >= 35


def test_url_feature_extraction_and_integrity_verification(app, auth_client, sample_case):
    client, _ = auth_client

    # Offline URL analysis
    r_url = client.post(
        "/url-analysis",
        data={
            "case_id": sample_case,
            "url": "http://192.168.0.10/paypal/login@verify?id=1//redirect",
        },
        follow_redirects=True,
    )
    assert r_url.status_code == 200
    with app.app_context():
        ua = URLAnalysis.query.first()
        feats = json.loads(ua.features_json)
        assert feats["has_ip_address"] == 1
        assert feats["has_at_symbol"] == 1
        assert feats["uses_https"] == 0
        assert feats["has_double_slash_redirect"] == 1
        assert ua.rule_risk_level == "High"

    # Upload file evidence and test INTEGRITY VERIFIED, INTEGRITY MISMATCH, VERIFICATION FAILED
    client.post(
        "/evidence/upload",
        data={
            "case_id": sample_case,
            "evidence_type": "file",
            "evidence_file": (io.BytesIO(b"Immutable evidence payload"), "vault_item.txt"),
        },
        content_type="multipart/form-data",
    )
    with app.app_context():
        ev = Evidence.query.first()
        eid = ev.id
        orig_hash = ev.sha256_hash
        orig_path = Path(ev.original_path)

    # 1. Verified
    client.post(f"/integrity-verification/verify/{eid}", follow_redirects=True)
    with app.app_context():
        chk1 = IntegrityVerification.query.order_by(IntegrityVerification.id.desc()).first()
        assert chk1.result_status == "INTEGRITY VERIFIED"
        assert db.session.get(Evidence, eid).sha256_hash == orig_hash

    # 2. Tamper simulation on original file -> Mismatch, baseline hash preserved!
    os.chmod(orig_path, 0o644)
    orig_path.write_bytes(b"TAMPERED evidence payload")
    client.post(f"/integrity-verification/verify/{eid}", follow_redirects=True)
    with app.app_context():
        chk2 = IntegrityVerification.query.order_by(IntegrityVerification.id.desc()).first()
        assert chk2.result_status == "INTEGRITY MISMATCH"
        assert db.session.get(Evidence, eid).sha256_hash == orig_hash
        assert db.session.get(Evidence, eid).status == "Integrity Mismatch"

    # 3. Missing original file -> Verification Failed
    orig_path.unlink()
    client.post(f"/integrity-verification/verify/{eid}", follow_redirects=True)
    with app.app_context():
        chk3 = IntegrityVerification.query.order_by(IntegrityVerification.id.desc()).first()
        assert chk3.result_status == "VERIFICATION FAILED"
