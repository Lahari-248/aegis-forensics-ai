"""CLI entrypoint to train all 5 phishing detection models and record metrics in the database."""

import argparse
import json
from pathlib import Path

from app import create_app
from config import Config
from database.db import db
from database.models import ModelPerformance
from modules.model_training import train_all_models


def persist_manifest_to_db(manifest: dict) -> None:
    """Persist training run model evaluation metrics into model_performance table."""
    ModelPerformance.query.update({ModelPerformance.is_best_model: False})
    for m in manifest["models"]:
        row = ModelPerformance(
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
        db.session.add(row)
    db.session.commit()


def main():
    parser = argparse.ArgumentParser(description="Train ML & DL phishing detection models.")
    parser.add_argument("--dataset", default=str(Config.DEFAULT_DATASET_PATH), help="Path to CSV dataset")
    parser.add_argument("--url-col", default="URL", help="URL column name")
    parser.add_argument("--target-col", default="label", help="Target label column name")
    parser.add_argument("--phishing-raw", default="0", help="Raw target value representing Phishing (mapped to 1)")
    parser.add_argument("--legit-raw", default="1", help="Raw target value representing Legitimate (mapped to 0)")
    parser.add_argument("--max-samples", type=int, default=24000, help="Stratified sample cap")
    parser.add_argument("--epochs", type=int, default=6, help="Max DL epochs")
    args = parser.parse_args()

    manifest = train_all_models(
        dataset_path=Path(args.dataset),
        saved_models_dir=Config.SAVED_MODELS_DIR,
        url_column=args.url_col,
        target_column=args.target_col,
        phishing_raw_value=args.phishing_raw,
        legitimate_raw_value=args.legit_raw,
        max_samples=args.max_samples,
        epochs=args.epochs,
        train_dl=True,
    )

    app = create_app(Config)
    with app.app_context():
        persist_manifest_to_db(manifest)

    print(f"Training run {manifest['training_run_id']} complete. Best model: {manifest['best_model']}")
    for m in manifest["models"]:
        print(
            f"  - {m['model_name']:12s} | {m['status']:7s} | Acc={m['accuracy']} "
            f"| Prec={m['precision']} | Rec={m['recall']} | F1={m['f1_score']} | AUC={m['roc_auc']} | {m['training_time_sec']}s"
        )


if __name__ == "__main__":
    main()
