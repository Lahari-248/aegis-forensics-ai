"""Model training, evaluation, and dataset inspection engine for ML & DL phishing detection."""

from datetime import datetime, timezone
import json
from pathlib import Path
import time
import uuid

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from ml_models.preprocessing.url_features import (
    FEATURE_NAMES,
    VOCAB_SIZE,
    batch_encode_url_sequences,
    batch_extract_url_features,
)


def inspect_csv_dataset(csv_path: Path, sample_rows: int = 8) -> dict:
    """Inspect an uploaded or built-in CSV dataset without assuming label encoding."""
    df_head = pd.read_csv(csv_path, nrows=5000)
    columns = list(df_head.columns)

    # Guess candidate URL and target columns for convenience (user still confirms)
    url_candidates = [c for c in columns if "url" in c.lower() or "domain" in c.lower()]
    target_candidates = [c for c in columns if c.lower() in {"label", "target", "class", "phishing", "status", "result"}]

    label_summaries = {}
    for col in target_candidates[:3] or columns[-2:]:
        vc = df_head[col].value_counts(dropna=False).head(10)
        summary = {}
        for val, cnt in vc.items():
            samples = []
            if url_candidates:
                ucol = url_candidates[0]
                samples = df_head[df_head[col] == val][ucol].dropna().astype(str).head(3).tolist()
            summary[str(val)] = {"count": int(cnt), "sample_urls": samples}
        label_summaries[col] = summary

    return {
        "filename": Path(csv_path).name,
        "columns": columns,
        "preview_row_count_checked": int(len(df_head)),
        "suggested_url_column": url_candidates[0] if url_candidates else "",
        "suggested_target_column": target_candidates[0] if target_candidates else columns[-1],
        "label_summaries": label_summaries,
        "preview_rows": df_head.head(sample_rows).fillna("").to_dict(orient="records"),
    }


def _build_dl_model(architecture: str, max_len: int, vocab_size: int):
    """Build CNN, Bi-LSTM, or CNN-BiLSTM Keras sequence classifier."""
    import tensorflow as tf  # Local import keeps startup fast when DL isn't needed immediately

    tf.keras.utils.set_random_seed(42)
    inputs = tf.keras.Input(shape=(max_len,), dtype="int32", name="url_char_seq")
    x = tf.keras.layers.Embedding(input_dim=vocab_size, output_dim=32, mask_zero=False)(inputs)
    x = tf.keras.layers.SpatialDropout1D(0.15)(x)

    if architecture == "CNN":
        x = tf.keras.layers.Conv1D(64, kernel_size=5, padding="same", activation="relu")(x)
        x = tf.keras.layers.MaxPooling1D(pool_size=2)(x)
        x = tf.keras.layers.Conv1D(64, kernel_size=3, padding="same", activation="relu")(x)
        x = tf.keras.layers.GlobalMaxPooling1D()(x)
        x = tf.keras.layers.Dense(64, activation="relu")(x)
    elif architecture == "Bi-LSTM":
        x = tf.keras.layers.Bidirectional(tf.keras.layers.LSTM(48, dropout=0.2))(x)
        x = tf.keras.layers.Dense(48, activation="relu")(x)
    elif architecture == "CNN-BiLSTM":
        x = tf.keras.layers.Conv1D(64, kernel_size=5, padding="same", activation="relu")(x)
        x = tf.keras.layers.MaxPooling1D(pool_size=2)(x)
        x = tf.keras.layers.Bidirectional(tf.keras.layers.LSTM(48, dropout=0.2))(x)
        x = tf.keras.layers.Dense(48, activation="relu")(x)
    else:
        raise ValueError(f"Unsupported DL architecture: {architecture}")

    x = tf.keras.layers.Dropout(0.3)(x)
    outputs = tf.keras.layers.Dense(1, activation="sigmoid")(x)
    model = tf.keras.Model(inputs=inputs, outputs=outputs, name=architecture.replace("-", "_"))
    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=1e-3),
        loss="binary_crossentropy",
        metrics=["accuracy"],
    )
    return model


def _compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray, elapsed: float) -> dict:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist()
    try:
        auc = float(roc_auc_score(y_true, y_prob)) if len(np.unique(y_true)) > 1 else None
    except ValueError:
        auc = None

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(auc, 4) if auc is not None else None,
        "confusion_matrix": cm,
        "training_time_sec": round(float(elapsed), 3),
    }


def _select_best_model_name(results: list[dict]) -> str | None:
    """Rank models using F1-score, ROC-AUC, and Recall rather than accuracy alone."""
    trained = [r for r in results if r.get("status") == "Trained" and r.get("f1_score") is not None]
    if not trained:
        return None

    def composite_score(r: dict) -> float:
        f1 = r.get("f1_score") or 0.0
        auc = r.get("roc_auc") or 0.0
        rec = r.get("recall") or 0.0
        return 0.45 * f1 + 0.35 * auc + 0.20 * rec

    best = max(trained, key=composite_score)
    return best["model_name"]


def train_all_models(
    *,
    dataset_path: Path,
    saved_models_dir: Path,
    url_column: str = "URL",
    target_column: str = "label",
    phishing_raw_value: str = "0",
    legitimate_raw_value: str = "1",
    max_samples: int = 24000,
    epochs: int = 6,
    train_dl: bool = True,
) -> dict:
    """Preprocess dataset, train RF, XGBoost, CNN, Bi-LSTM, and CNN-BiLSTM, and save artifacts."""
    saved_models_dir = Path(saved_models_dir)
    saved_models_dir.mkdir(parents=True, exist_ok=True)
    training_run_id = f"RUN-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"

    df = pd.read_csv(dataset_path)
    if url_column not in df.columns or target_column not in df.columns:
        raise ValueError(f"Dataset must contain columns '{url_column}' and '{target_column}'.")

    work = df[[url_column, target_column]].copy()
    work.columns = ["url", "raw_label"]
    work["url"] = work["url"].astype(str).str.strip()
    work["raw_label_str"] = work["raw_label"].astype(str).str.strip()

    # Handle missing values and duplicates
    work = work[work["url"].ne("") & work["url"].ne("nan")]
    work = work.dropna(subset=["url", "raw_label"])
    work = work.drop_duplicates(subset=["url"])

    # Map verified raw labels into canonical 0 = Legitimate, 1 = Phishing
    label_map = {
        str(legitimate_raw_value).strip(): 0,
        str(phishing_raw_value).strip(): 1,
    }
    work["y"] = work["raw_label_str"].map(label_map)
    work = work.dropna(subset=["y"])
    work["y"] = work["y"].astype(int)

    if len(work) < 40 or work["y"].nunique() < 2:
        raise ValueError("After label mapping and cleaning, dataset needs both classes (0 & 1) and at least 40 samples.")

    # Stratified sample cap so CPU training completes reliably and fairly
    if max_samples and len(work) > max_samples:
        work, _ = train_test_split(
            work,
            train_size=max_samples,
            stratify=work["y"],
            random_state=42,
        )

    urls = work["url"].tolist()
    y = work["y"].to_numpy(dtype=np.int32)

    idx_all = np.arange(len(urls))
    train_idx, test_idx = train_test_split(idx_all, test_size=0.20, stratify=y, random_state=42)

    X_tab = batch_extract_url_features(urls)
    X_tab_train, X_tab_test = X_tab[train_idx], X_tab[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    scaler = StandardScaler()
    scaler.fit(X_tab_train)

    # Save small background sample (up to 300 rows) for real LIME/SHAP explainability
    bg_count = min(300, len(X_tab_train))
    rng = np.random.default_rng(42)
    bg_indices = rng.choice(len(X_tab_train), size=bg_count, replace=False)
    np.save(saved_models_dir / "lime_background.npy", X_tab_train[bg_indices])
    joblib.dump(scaler, saved_models_dir / "feature_scaler.joblib")

    results = []

    # 1. Random Forest
    t0 = time.perf_counter()
    rf = RandomForestClassifier(
        n_estimators=180,
        max_depth=18,
        min_samples_leaf=2,
        class_weight="balanced",
        n_jobs=-1,
        random_state=42,
    )
    rf.fit(X_tab_train, y_train)
    rf_time = time.perf_counter() - t0
    rf_prob = rf.predict_proba(X_tab_test)[:, 1]
    rf_pred = (rf_prob >= 0.5).astype(int)
    rf_metrics = _compute_metrics(y_test, rf_pred, rf_prob, rf_time)
    joblib.dump(rf, saved_models_dir / "random_forest.joblib")
    results.append({"model_name": "Random Forest", "model_family": "ML", "status": "Trained", "notes": "24 offline lexical URL features", **rf_metrics})

    # 2. XGBoost
    neg_count = int((y_train == 0).sum())
    pos_count = max(int((y_train == 1).sum()), 1)
    scale_pos = neg_count / pos_count

    t0 = time.perf_counter()
    xgb = XGBClassifier(
        n_estimators=180,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.85,
        colsample_bytree=0.85,
        scale_pos_weight=scale_pos,
        eval_metric="logloss",
        random_state=42,
        n_jobs=-1,
    )
    xgb.fit(X_tab_train, y_train)
    xgb_time = time.perf_counter() - t0
    xgb_prob = xgb.predict_proba(X_tab_test)[:, 1]
    xgb_pred = (xgb_prob >= 0.5).astype(int)
    xgb_metrics = _compute_metrics(y_test, xgb_pred, xgb_prob, xgb_time)
    joblib.dump(xgb, saved_models_dir / "xgboost.joblib")
    results.append({"model_name": "XGBoost", "model_family": "ML", "status": "Trained", "notes": "24 offline lexical URL features", **xgb_metrics})

    # 3-5. Deep Learning Sequence Models (CNN, Bi-LSTM, CNN-BiLSTM)
    if train_dl and len(y_train) >= 100:
        import tensorflow as tf

        X_seq = batch_encode_url_sequences(urls, max_len=200)
        X_seq_train, X_seq_test = X_seq[train_idx], X_seq[test_idx]

        total_tr = len(y_train)
        dl_class_weights = {
            0: total_tr / (2.0 * max(neg_count, 1)),
            1: total_tr / (2.0 * max(pos_count, 1)),
        }

        dl_specs = [
            ("CNN", "cnn_model.keras"),
            ("Bi-LSTM", "bilstm_model.keras"),
            ("CNN-BiLSTM", "cnn_bilstm_model.keras"),
        ]
        for arch_name, filename in dl_specs:
            try:
                t0 = time.perf_counter()
                model = _build_dl_model(arch_name, max_len=200, vocab_size=VOCAB_SIZE)
                early_stop = tf.keras.callbacks.EarlyStopping(
                    monitor="val_loss", patience=2, restore_best_weights=True
                )
                model.fit(
                    X_seq_train,
                    y_train,
                    validation_split=0.15,
                    epochs=epochs,
                    batch_size=128,
                    class_weight=dl_class_weights,
                    callbacks=[early_stop],
                    verbose=0,
                )
                elapsed = time.perf_counter() - t0
                prob = model.predict(X_seq_test, batch_size=256, verbose=0).reshape(-1)
                pred = (prob >= 0.5).astype(int)
                metrics = _compute_metrics(y_test, pred, prob, elapsed)
                model.save(saved_models_dir / filename)
                results.append({
                    "model_name": arch_name,
                    "model_family": "DL",
                    "status": "Trained",
                    "notes": "Character-sequence URL representation (len=200)",
                    **metrics,
                })
            except Exception as exc:
                results.append({
                    "model_name": arch_name,
                    "model_family": "DL",
                    "status": "Failed",
                    "notes": f"Training failed: {type(exc).__name__}",
                    "accuracy": None,
                    "precision": None,
                    "recall": None,
                    "f1_score": None,
                    "roc_auc": None,
                    "confusion_matrix": [],
                    "training_time_sec": None,
                })
    else:
        for arch_name in ("CNN", "Bi-LSTM", "CNN-BiLSTM"):
            results.append({
                "model_name": arch_name,
                "model_family": "DL",
                "status": "Skipped",
                "notes": "Dataset too small (<100 train rows) or DL training disabled.",
                "accuracy": None,
                "precision": None,
                "recall": None,
                "f1_score": None,
                "roc_auc": None,
                "confusion_matrix": [],
                "training_time_sec": None,
            })

    best_name = _select_best_model_name(results)
    for row in results:
        row["is_best_model"] = (row["model_name"] == best_name)

    manifest = {
        "training_run_id": training_run_id,
        "dataset_name": Path(dataset_path).name,
        "url_column": url_column,
        "target_column": target_column,
        "label_mapping": {
            f"raw '{legitimate_raw_value}'": "0 (Legitimate)",
            f"raw '{phishing_raw_value}'": "1 (Phishing)",
        },
        "sample_count": int(len(work)),
        "train_count": int(len(train_idx)),
        "test_count": int(len(test_idx)),
        "feature_names": FEATURE_NAMES,
        "best_model": best_name,
        "models": results,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    (saved_models_dir / "training_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest
