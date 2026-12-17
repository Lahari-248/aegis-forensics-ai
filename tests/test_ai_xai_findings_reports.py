"""Tests for ML/DL Training, Model Comparison, Predictions, SHAP/LIME XAI, Findings, and PDF Reports."""

import json
from pathlib import Path

import pandas as pd

from database.models import AIPrediction, InvestigationFinding, InvestigationReport, ModelPerformance
from modules.model_training import inspect_csv_dataset, train_all_models
from modules.phishing_detection import clear_model_cache


def _build_synthetic_phishing_csv(csv_path: Path, n_per_class: int = 45) -> None:
    """Create a deterministic offline test CSV mimicking PhiUSIIL raw encoding (0=Phishing, 1=Legit)."""
    rows = []
    for i in range(n_per_class):
        rows.append({
            "URL": f"https://www.university-org-{i}.edu/research/page-{i}",
            "label": 1,  # Legitimate raw=1
        })
        rows.append({
            "URL": f"http://192.168.1.{i % 250}/secure-login-verify-paypal-{i}/auth@confirm?id={i}",
            "label": 0,  # Phishing raw=0
        })
    # Add 1 duplicate row to test duplicate cleanup
    rows.append(rows[0].copy())
    pd.DataFrame(rows).to_csv(csv_path, index=False)


def test_ml_training_prediction_shap_lime_findings_and_pdf(app, auth_client, sample_case):
    client, _ = auth_client
    clear_model_cache()

    csv_path = Path(app.config["DATASETS_DIR"]) / "test_phishing.csv"
    _build_synthetic_phishing_csv(csv_path, n_per_class=75)

    # 1. Dataset inspection verifies raw label values without assuming encoding
    inspection = inspect_csv_dataset(csv_path)
    assert "URL" in inspection["columns"]
    assert "label" in inspection["label_summaries"]

    # 2. Train RF + XGBoost (+ DL skipped or fast 1-epoch test)
    saved_dir = Path(app.config["SAVED_MODELS_DIR"])
    manifest = train_all_models(
        dataset_path=csv_path,
        saved_models_dir=saved_dir,
        url_column="URL",
        target_column="label",
        phishing_raw_value="0",
        legitimate_raw_value="1",
        max_samples=200,
        epochs=1,
        train_dl=True,
    )
    assert manifest["best_model"] in {"Random Forest", "XGBoost", "CNN", "Bi-LSTM", "CNN-BiLSTM"}
    assert (saved_dir / "random_forest.joblib").exists()
    assert (saved_dir / "xgboost.joblib").exists()

    # Visit model-comparison route (auto-syncs manifest into ModelPerformance table)
    comp_resp = client.get("/model-comparison")
    assert comp_resp.status_code == 200
    with app.app_context():
        assert ModelPerformance.query.count() == 5
        assert ModelPerformance.query.filter_by(is_best_model=True).count() == 1

    # 3. Run predictions + SHAP & LIME on both ML (XGBoost) and DL (CNN)
    r_ml = client.post(
        "/ai-detection",
        data={
            "case_id": sample_case,
            "url": "http://192.168.1.99/secure-login-verify-paypal-9/auth@confirm?id=9",
            "model_name": "XGBoost",
        },
        follow_redirects=True,
    )
    assert r_ml.status_code == 200

    r_dl = client.post(
        "/ai-detection",
        data={
            "case_id": sample_case,
            "url": "https://www.university-org-4.edu/research/page-4",
            "model_name": "CNN",
        },
        follow_redirects=True,
    )
    assert r_dl.status_code == 200

    with app.app_context():
        preds = AIPrediction.query.order_by(AIPrediction.id.asc()).all()
        assert len(preds) == 2
        ml_pred, dl_pred = preds[0], preds[1]
        assert ml_pred.predicted_label == 1  # Phishing
        assert ml_pred.predicted_class == "Phishing"
        ml_shap = json.loads(ml_pred.shap_explanation_json)
        ml_lime = json.loads(ml_pred.lime_explanation_json)
        assert len(ml_shap["top_features"]) > 0
        assert len(ml_lime["local_weights"]) > 0
        assert "XGBoost" in ml_pred.natural_language_explanation

        dl_shap = json.loads(dl_pred.shap_explanation_json)
        dl_lime = json.loads(dl_pred.lime_explanation_json)
        assert len(dl_shap["top_features"]) > 0
        assert len(dl_lime["local_weights"]) > 0

        # Check XAI page renders
        assert client.get(f"/explainable-ai?prediction_id={ml_pred.id}").status_code == 200

    # 4. Investigation Findings (Automated + Manual)
    r_find = client.post(
        "/findings",
        data={
            "case_id": sample_case,
            "title": "Confirmed Credential Harvesting Indicator",
            "severity": "High",
            "investigator_conclusion": "Phishing URL exhibits IP-based hosting and credential lure path.",
        },
        follow_redirects=True,
    )
    assert r_find.status_code == 200
    with app.app_context():
        assert InvestigationFinding.query.count() == 1

    # 5. Automated PDF Report Generation & Download
    r_pdf = client.post("/reports", data={"case_id": sample_case}, follow_redirects=True)
    assert r_pdf.status_code == 200
    with app.app_context():
        rpt = InvestigationReport.query.first()
        assert rpt is not None
        assert rpt.report_code.startswith("RPT-")
        pdf_file = Path(rpt.file_path)
        assert pdf_file.exists()
        assert pdf_file.read_bytes().startswith(b"%PDF-")
        from pypdf import PdfReader
        pdf_text = "\n".join(page.extract_text() or "" for page in PdfReader(str(pdf_file)).pages)
        assert "Trained Model Evaluation Summary" not in pdf_text
        assert "Metadata Examination" not in pdf_text
        assert "1. Case & Investigator Details" in pdf_text
        assert "5. AI Phishing Detection" in pdf_text
        assert "7. Investigation Findings" in pdf_text
        rpt_id = rpt.id

    dl = client.get(f"/reports/{rpt_id}/download")
    assert dl.status_code == 200
    assert dl.data.startswith(b"%PDF-")
    assert client.get("/reports/99999/download").status_code == 404
