"""AI-Based Phishing Detection, Model Comparison, Custom Dataset Training, and XAI blueprint."""

from functools import lru_cache
import json
from pathlib import Path
from urllib.parse import urlparse

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
import joblib
from werkzeug.utils import secure_filename

from database.db import db
from database.models import AIPrediction, Case, Evidence, ModelPerformance, URLAnalysis
from ml_models.preprocessing.url_features import (
    FEATURE_NAMES,
    batch_encode_url_sequences,
    extract_url_features,
    vectorize_url_features,
)
from modules.chain_of_custody import record_custody_event
from modules.explainable_ai import explain_dl_prediction, explain_ml_prediction
from modules.model_training import inspect_csv_dataset, train_all_models
from modules.security_utils import safe_resolve_within, sanitize_text
from modules.url_analysis import run_offline_url_analysis

ai_bp = Blueprint("ai_detection", __name__)

MODEL_FILES = {
    "Random Forest": ("ML", "random_forest.joblib"),
    "XGBoost": ("ML", "xgboost.joblib"),
    "CNN": ("DL", "cnn_model.keras"),
    "Bi-LSTM": ("DL", "bilstm_model.keras"),
    "CNN-BiLSTM": ("DL", "cnn_bilstm_model.keras"),
}


@lru_cache(maxsize=8)
def _load_ml_artifact(model_path_str: str):
    return joblib.load(model_path_str)


@lru_cache(maxsize=6)
def _load_dl_artifact(model_path_str: str):
    import tensorflow as tf
    return tf.keras.models.load_model(model_path_str)


def clear_model_cache() -> None:
    _load_ml_artifact.cache_clear()
    _load_dl_artifact.cache_clear()


def get_available_models(saved_dir: Path) -> list[str]:
    available = []
    for name, (_, fname) in MODEL_FILES.items():
        if (Path(saved_dir) / fname).exists():
            available.append(name)
    return available


def sync_manifest_to_db_if_empty(saved_dir: Path) -> None:
    """Load saved training_manifest.json into model_performance if DB table has no records yet."""
    if ModelPerformance.query.count() > 0:
        return
    manifest_path = Path(saved_dir) / "training_manifest.json"
    if not manifest_path.exists():
        return
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for m in manifest.get("models", []):
        db.session.add(
            ModelPerformance(
                training_run_id=manifest["training_run_id"],
                dataset_name=manifest["dataset_name"],
                target_column=manifest["target_column"],
                label_mapping_json=json.dumps(manifest.get("label_mapping", {})),
                sample_count=manifest.get("sample_count", 0),
                train_count=manifest.get("train_count", 0),
                test_count=manifest.get("test_count", 0),
                model_name=m["model_name"],
                model_family=m["model_family"],
                accuracy=m.get("accuracy"),
                precision=m.get("precision"),
                recall=m.get("recall"),
                f1_score=m.get("f1_score"),
                roc_auc=m.get("roc_auc"),
                confusion_matrix_json=json.dumps(m.get("confusion_matrix", [])),
                training_time_sec=m.get("training_time_sec"),
                is_best_model=bool(m.get("is_best_model")),
                status=m.get("status", "Trained"),
                notes=m.get("notes"),
            )
        )
    db.session.commit()


def run_phishing_prediction(
    *,
    raw_url: str,
    case_id: int,
    actor_id: int,
    model_name: str,
    saved_models_dir: Path,
    evidence_id: int | None = None,
    url_analysis_id: int | None = None,
) -> AIPrediction:
    """Run genuine ML or DL phishing classification + SHAP/LIME explainability and save to DB."""
    if model_name not in MODEL_FILES:
        raise ValueError(f"Unknown model '{model_name}'.")

    model_type, fname = MODEL_FILES[model_name]
    artifact_path = Path(saved_models_dir) / fname
    if not artifact_path.exists():
        raise FileNotFoundError(f"Trained model artifact '{fname}' not found. Train models first.")

    if url_analysis_id is None:
        ua = run_offline_url_analysis(
            raw_url=raw_url,
            case_id=case_id,
            actor_id=actor_id,
            evidence_id=evidence_id,
        )
        url_analysis_id = ua.id

    _, features_dict = extract_url_features(raw_url)
    x_vec = vectorize_url_features(raw_url).reshape(1, -1)

    if model_type == "ML":
        clf = _load_ml_artifact(str(artifact_path))
        prob_phishing = float(clf.predict_proba(x_vec)[0, 1])
        predicted_label = 1 if prob_phishing >= 0.5 else 0
        xai = explain_ml_prediction(
            model=clf,
            model_name=model_name,
            raw_url=raw_url,
            saved_models_dir=saved_models_dir,
            predicted_label=predicted_label,
        )
    else:
        dl_model = _load_dl_artifact(str(artifact_path))
        seq = batch_encode_url_sequences([raw_url], max_len=current_app.config.get("MAX_URL_SEQ_LEN", 200))
        prob_phishing = float(dl_model.predict(seq, verbose=0).reshape(-1)[0])
        predicted_label = 1 if prob_phishing >= 0.5 else 0
        xai = explain_dl_prediction(
            dl_model=dl_model,
            model_name=model_name,
            raw_url=raw_url,
            predicted_label=predicted_label,
            max_len=current_app.config.get("MAX_URL_SEQ_LEN", 200),
        )

    predicted_class = "Phishing" if predicted_label == 1 else "Legitimate"
    confidence = prob_phishing if predicted_label == 1 else (1.0 - prob_phishing)

    pred_record = AIPrediction(
        case_id=case_id,
        evidence_id=evidence_id,
        url_analysis_id=url_analysis_id,
        predicted_by_id=actor_id,
        target_url=raw_url,
        model_name=model_name,
        model_type=model_type,
        predicted_label=predicted_label,
        predicted_class=predicted_class,
        phishing_probability=round(prob_phishing, 6),
        confidence=round(confidence, 6),
        shap_explanation_json=json.dumps(xai["shap"]),
        lime_explanation_json=json.dumps(xai["lime"]),
        natural_language_explanation=xai["natural_language"],
        feature_vector_json=json.dumps(features_dict),
    )
    db.session.add(pred_record)

    if evidence_id:
        ev = db.session.get(Evidence, evidence_id)
        if ev is not None:
            record_custody_event(
                evidence=ev,
                actor_id=actor_id,
                action_performed="AI Phishing Detection",
                previous_hash=ev.sha256_hash,
                current_hash=ev.sha256_hash,
                action_description=(
                    f"Classified via {model_name} ({model_type}) as {predicted_class} "
                    f"with {confidence * 100:.1f}% confidence."
                ),
            )

    db.session.commit()
    return pred_record


@ai_bp.route("/ai-detection", methods=["GET", "POST"])
@login_required
def detect_phishing():
    """Run AI phishing detection (ML & DL) on suspicious URLs linked to a case."""
    saved_dir = Path(current_app.config["SAVED_MODELS_DIR"])
    sync_manifest_to_db_if_empty(saved_dir)
    available_models = get_available_models(saved_dir)
    cases = Case.query.order_by(Case.created_at.desc()).all()
    url_evidence = Evidence.query.filter_by(evidence_type="url").order_by(Evidence.uploaded_at.desc()).all()

    best_row = ModelPerformance.query.filter_by(is_best_model=True).order_by(ModelPerformance.trained_at.desc()).first()
    default_model = best_row.model_name if (best_row and best_row.model_name in available_models) else (available_models[0] if available_models else "")

    if request.method == "POST":
        case_id = request.form.get("case_id", type=int)
        evidence_id = request.form.get("evidence_id", type=int) or None
        url_analysis_id = request.form.get("url_analysis_id", type=int) or None
        raw_url = sanitize_text(request.form.get("url", ""), 2048)
        selected_model = sanitize_text(request.form.get("model_name", default_model), 80)

        if evidence_id and not raw_url:
            ev = db.session.get(Evidence, evidence_id)
            if ev and ev.submitted_url:
                raw_url = ev.submitted_url
                case_id = case_id or ev.case_id

        parsed = urlparse(raw_url if "://" in raw_url else f"http://{raw_url}")
        case_obj = db.session.get(Case, case_id) if case_id else None
        if case_obj is None or not parsed.netloc:
            flash("Please select a valid investigation case and enter a valid URL.", "danger")
            return redirect(url_for("ai_detection.detect_phishing"))

        if selected_model not in available_models:
            flash("Selected AI model is not trained yet. Train models in Model Comparison.", "warning")
            return redirect(url_for("ai_detection.model_comparison"))

        try:
            pred = run_phishing_prediction(
                raw_url=raw_url,
                case_id=case_obj.id,
                actor_id=current_user.id,
                model_name=selected_model,
                saved_models_dir=saved_dir,
                evidence_id=evidence_id,
                url_analysis_id=url_analysis_id,
            )
            flash(
                f"{selected_model} classified URL as {pred.predicted_class} ({pred.confidence * 100:.1f}% confidence).",
                "danger" if pred.predicted_label == 1 else "success",
            )
            return redirect(url_for("ai_detection.detect_phishing", selected=pred.id))
        except Exception as exc:
            db.session.rollback()
            flash(f"Prediction could not be completed ({type(exc).__name__}).", "danger")
            return redirect(url_for("ai_detection.detect_phishing"))

    selected_id = request.args.get("selected", type=int)
    predictions = AIPrediction.query.order_by(AIPrediction.predicted_at.desc()).limit(25).all()
    active_pred = db.session.get(AIPrediction, selected_id) if selected_id else (predictions[0] if predictions else None)

    return render_template(
        "ai_detection.html",
        cases=cases,
        url_evidence=url_evidence,
        available_models=available_models,
        default_model=default_model,
        predictions=predictions,
        active_pred=active_pred,
        active_shap=json.loads(active_pred.shap_explanation_json) if active_pred else {},
        active_lime=json.loads(active_pred.lime_explanation_json) if active_pred else {},
        prefill_case_id=request.args.get("case_id", type=int),
        prefill_url=sanitize_text(request.args.get("url", ""), 2048),
        prefill_url_analysis_id=request.args.get("url_analysis_id", type=int),
    )


@ai_bp.route("/model-comparison", methods=["GET", "POST"])
@login_required
def model_comparison():
    """Compare ML & DL evaluation metrics and inspect/train on built-in or custom CSV datasets."""
    saved_dir = Path(current_app.config["SAVED_MODELS_DIR"])
    datasets_dir = Path(current_app.config["DATASETS_DIR"])
    sync_manifest_to_db_if_empty(saved_dir)

    dataset_inspection = None
    inspected_path_name = ""

    if request.method == "POST":
        action = request.form.get("action", "inspect")
        if action == "upload_inspect":
            csv_file = request.files.get("dataset_csv")
            if csv_file and csv_file.filename:
                fname = secure_filename(Path(csv_file.filename).name)
                if not fname.lower().endswith(".csv"):
                    flash("Only CSV dataset files are supported.", "danger")
                else:
                    dest = safe_resolve_within(datasets_dir, datasets_dir / fname)
                    csv_file.save(dest)
                    dataset_inspection = inspect_csv_dataset(dest)
                    inspected_path_name = fname
                    flash(f"Dataset '{fname}' inspected. Verify target column and label mapping below before training.", "info")
            else:
                default_csv = Path(current_app.config["DEFAULT_DATASET_PATH"])
                if default_csv.exists():
                    dataset_inspection = inspect_csv_dataset(default_csv)
                    inspected_path_name = default_csv.name
        elif action == "train":
            dataset_name = secure_filename(request.form.get("dataset_name", "phiusiil_phishing_urls.csv"))
            url_col = sanitize_text(request.form.get("url_column", "URL"), 80)
            target_col = sanitize_text(request.form.get("target_column", "label"), 80)
            phishing_raw = sanitize_text(request.form.get("phishing_raw_value", "0"), 40)
            legit_raw = sanitize_text(request.form.get("legitimate_raw_value", "1"), 40)
            max_samples = min(max(request.form.get("max_samples", type=int) or 8000, 100), 50000)
            include_dl = request.form.get("include_dl") == "yes"

            dataset_path = safe_resolve_within(datasets_dir, datasets_dir / dataset_name)
            if not dataset_path.exists():
                flash("Selected dataset file was not found.", "danger")
                return redirect(url_for("ai_detection.model_comparison"))

            try:
                manifest = train_all_models(
                    dataset_path=dataset_path,
                    saved_models_dir=saved_dir,
                    url_column=url_col,
                    target_column=target_col,
                    phishing_raw_value=phishing_raw,
                    legitimate_raw_value=legit_raw,
                    max_samples=max_samples,
                    epochs=4,
                    train_dl=include_dl,
                )
                clear_model_cache()
                ModelPerformance.query.update({ModelPerformance.is_best_model: False})
                for m in manifest["models"]:
                    db.session.add(
                        ModelPerformance(
                            training_run_id=manifest["training_run_id"],
                            dataset_name=manifest["dataset_name"],
                            target_column=manifest["target_column"],
                            label_mapping_json=json.dumps(manifest["label_mapping"]),
                            sample_count=manifest["sample_count"],
                            train_count=manifest["train_count"],
                            test_count=manifest["test_count"],
                            model_name=m["model_name"],
                            model_family=m["model_family"],
                            accuracy=m["accuracy"],
                            precision=m["precision"],
                            recall=m["recall"],
                            f1_score=m["f1_score"],
                            roc_auc=m["roc_auc"],
                            confusion_matrix_json=json.dumps(m["confusion_matrix"]),
                            training_time_sec=m["training_time_sec"],
                            is_best_model=m["is_best_model"],
                            status=m["status"],
                            notes=m["notes"],
                        )
                    )
                db.session.commit()
                flash(f"Training run {manifest['training_run_id']} finished. Best model: {manifest['best_model']}.", "success")
                return redirect(url_for("ai_detection.model_comparison"))
            except Exception as exc:
                db.session.rollback()
                flash(f"Training error: {exc}", "danger")

    latest_run = ModelPerformance.query.order_by(ModelPerformance.trained_at.desc(), ModelPerformance.id.desc()).first()
    if latest_run:
        run_models = (
            ModelPerformance.query.filter_by(training_run_id=latest_run.training_run_id)
            .order_by(ModelPerformance.id.asc())
            .all()
        )
    else:
        run_models = []

    parsed_models = []
    for row in run_models:
        parsed_models.append({
            "row": row,
            "confusion_matrix": json.loads(row.confusion_matrix_json or "[]"),
            "label_mapping": json.loads(row.label_mapping_json or "{}"),
        })

    available_csvs = sorted(p.name for p in datasets_dir.glob("*.csv"))
    if dataset_inspection is None and available_csvs:
        default_csv = Path(current_app.config["DEFAULT_DATASET_PATH"])
        target_inspect = default_csv if default_csv.exists() else (datasets_dir / available_csvs[0])
        dataset_inspection = inspect_csv_dataset(target_inspect)
        inspected_path_name = target_inspect.name

    return render_template(
        "model_comparison.html",
        latest_run=latest_run,
        parsed_models=parsed_models,
        available_csvs=available_csvs,
        dataset_inspection=dataset_inspection,
        inspected_path_name=inspected_path_name,
    )


@ai_bp.route("/explainable-ai")
@login_required
def explainable_ai_view():
    """Dedicated Explainable AI (SHAP & LIME) inspection page for stored predictions."""
    pred_id = request.args.get("prediction_id", type=int)
    predictions = AIPrediction.query.order_by(AIPrediction.predicted_at.desc()).limit(30).all()
    active_pred = db.session.get(AIPrediction, pred_id) if pred_id else (predictions[0] if predictions else None)

    shap_data = json.loads(active_pred.shap_explanation_json) if active_pred else {}
    lime_data = json.loads(active_pred.lime_explanation_json) if active_pred else {}
    features_data = json.loads(active_pred.feature_vector_json) if active_pred else {}

    return render_template(
        "explainable_ai.html",
        predictions=predictions,
        active_pred=active_pred,
        shap_data=shap_data,
        lime_data=lime_data,
        features_data=features_data,
        feature_names=FEATURE_NAMES,
    )
