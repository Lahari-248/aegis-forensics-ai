"""Genuine Explainable AI (SHAP & LIME) for both ML tabular models and DL sequence models."""

from pathlib import Path
import re

from lime.lime_tabular import LimeTabularExplainer
from lime.lime_text import LimeTextExplainer
import numpy as np
import shap

from ml_models.preprocessing.url_features import (
    FEATURE_DESCRIPTIONS,
    FEATURE_NAMES,
    batch_encode_url_sequences,
    extract_url_features,
    vectorize_url_features,
)

URL_TOKEN_SPLIT_RE = re.compile(r"[A-Za-z0-9]+|[^A-Za-z0-9\s]")


def _normalize_shap_row(shap_values, n_features: int) -> np.ndarray:
    """Normalize SHAP output shapes across TreeExplainer versions for class 1 (Phishing)."""
    if isinstance(shap_values, list):
        arr = np.asarray(shap_values[1] if len(shap_values) > 1 else shap_values[0])
        return arr[0].astype(float)
    arr = np.asarray(shap_values)
    if arr.ndim == 3 and arr.shape[-1] >= 2:
        return arr[0, :, 1].astype(float)
    if arr.ndim == 2:
        return arr[0].astype(float)
    return arr.reshape(-1)[:n_features].astype(float)


def _format_feature_label(name: str, value) -> str:
    desc = FEATURE_DESCRIPTIONS.get(name, name)
    return f"{desc} ({name}={value})"


def _build_natural_language_explanation(
    *,
    predicted_label: int,
    model_name: str,
    positive_factors: list[dict],
    negative_factors: list[dict],
    is_dl: bool = False,
) -> str:
    """Construct human-readable forensic explanation strictly from real attribution outputs."""
    verdict = "potentially phishing" if predicted_label == 1 else "likely legitimate"
    if predicted_label == 1:
        drivers = [f["label"] for f in positive_factors[:3]]
        counter = [f["label"] for f in negative_factors[:2]]
    else:
        drivers = [f["label"] for f in negative_factors[:3]]
        counter = [f["label"] for f in positive_factors[:2]]

    if not drivers:
        drivers = [f["label"] for f in (positive_factors + negative_factors)[:2]]

    driver_text = ", ".join(drivers) if drivers else "overall URL pattern"
    msg = f"URL classified as {verdict} by {model_name} primarily due to {driver_text}."
    if counter:
        msg += f" Mitigating/opposing signals observed: {', '.join(counter)}."
    if is_dl:
        msg += " (Token-level attributions computed directly against the neural sequence model.)"
    return msg


def explain_ml_prediction(
    *,
    model,
    model_name: str,
    raw_url: str,
    saved_models_dir: Path,
    predicted_label: int,
) -> dict:
    """Compute real SHAP (TreeExplainer) and LIME (LimeTabularExplainer) attributions for RF/XGBoost."""
    _, feature_dict = extract_url_features(raw_url)
    x_vec = vectorize_url_features(raw_url).reshape(1, -1)

    # 1. SHAP TreeExplainer
    tree_explainer = shap.TreeExplainer(model)
    raw_shap = tree_explainer.shap_values(x_vec)
    shap_row = _normalize_shap_row(raw_shap, len(FEATURE_NAMES))

    shap_items = []
    for fname, sval in zip(FEATURE_NAMES, shap_row):
        val = feature_dict[fname]
        shap_items.append({
            "feature": fname,
            "value": val,
            "contribution": round(float(sval), 5),
            "direction": "phishing" if sval >= 0 else "legitimate",
            "label": _format_feature_label(fname, val),
        })
    shap_items.sort(key=lambda d: abs(d["contribution"]), reverse=True)

    # 2. LIME Tabular Explainer
    bg_path = Path(saved_models_dir) / "lime_background.npy"
    if bg_path.exists():
        bg_data = np.load(bg_path)
    else:
        bg_data = np.repeat(x_vec, 10, axis=0)

    lime_items = []
    try:
        lime_exp = LimeTabularExplainer(
            training_data=bg_data,
            feature_names=FEATURE_NAMES,
            class_names=["Legitimate", "Phishing"],
            mode="classification",
            discretize_continuous=True,
            random_state=42,
        )
        explanation = lime_exp.explain_instance(
            x_vec[0],
            model.predict_proba,
            num_features=8,
            labels=(1,),
        )
        for cond, weight in explanation.as_list(label=1):
            lime_items.append({
                "rule": cond,
                "weight": round(float(weight), 5),
                "direction": "phishing" if weight >= 0 else "legitimate",
            })
    except Exception as exc:
        lime_items.append({"rule": f"LIME unavailable ({type(exc).__name__})", "weight": 0.0, "direction": "neutral"})

    pos_factors = [x for x in shap_items if x["contribution"] > 0]
    neg_factors = [x for x in shap_items if x["contribution"] < 0]
    nl_summary = _build_natural_language_explanation(
        predicted_label=predicted_label,
        model_name=model_name,
        positive_factors=pos_factors,
        negative_factors=neg_factors,
        is_dl=False,
    )

    return {
        "shap": {
            "method": "SHAP TreeExplainer",
            "top_features": shap_items[:10],
            "positive_contributors": pos_factors[:5],
            "negative_contributors": neg_factors[:5],
        },
        "lime": {
            "method": "LIME TabularExplainer",
            "local_weights": lime_items,
        },
        "natural_language": nl_summary,
    }


def explain_dl_prediction(
    *,
    dl_model,
    model_name: str,
    raw_url: str,
    predicted_label: int,
    max_len: int = 200,
) -> dict:
    """Compute real token-level SHAP KernelExplainer and LIME TextExplainer for Keras sequence models."""
    def predict_proba_urls(url_list: list[str]) -> np.ndarray:
        seqs = batch_encode_url_sequences(url_list, max_len=max_len)
        probs_p = dl_model.predict(seqs, batch_size=64, verbose=0).reshape(-1)
        probs_p = np.clip(probs_p, 1e-6, 1.0 - 1e-6)
        return np.column_stack([1.0 - probs_p, probs_p])

    # 1. LIME TextExplainer over URL alphanumeric tokens
    lime_items = []
    try:
        text_explainer = LimeTextExplainer(
            class_names=["Legitimate", "Phishing"],
            split_expression=r"[^A-Za-z0-9]+",
            random_state=42,
        )
        lime_res = text_explainer.explain_instance(
            raw_url,
            predict_proba_urls,
            num_features=8,
            num_samples=160,
            labels=(1,),
        )
        for token, weight in lime_res.as_list(label=1):
            lime_items.append({
                "rule": f"URL token '{token}'",
                "weight": round(float(weight), 5),
                "direction": "phishing" if weight >= 0 else "legitimate",
            })
    except Exception as exc:
        lime_items.append({"rule": f"LIME unavailable ({type(exc).__name__})", "weight": 0.0, "direction": "neutral"})

    # 2. SHAP KernelExplainer over alphanumeric URL segments (up to 14 segments)
    segments = [tok for tok in re.findall(r"[A-Za-z0-9.-]+", raw_url) if tok][:14]
    shap_items = []
    if segments:
        def mask_to_prob(masks: np.ndarray) -> np.ndarray:
            reconstructed = []
            for row in masks:
                kept = [seg for seg, flag in zip(segments, row) if flag >= 0.5]
                reconstructed.append("/".join(kept) if kept else "")
            return predict_proba_urls(reconstructed)[:, 1]

        try:
            baseline = np.zeros((1, len(segments)), dtype=np.float32)
            full_mask = np.ones((1, len(segments)), dtype=np.float32)
            k_exp = shap.KernelExplainer(mask_to_prob, baseline)
            k_vals = np.asarray(k_exp.shap_values(full_mask, nsamples=min(120, 2 * len(segments) + 40), silent=True)).reshape(-1)
            for seg, sval in zip(segments, k_vals):
                shap_items.append({
                    "feature": seg,
                    "value": seg,
                    "contribution": round(float(sval), 5),
                    "direction": "phishing" if sval >= 0 else "legitimate",
                    "label": f"URL token '{seg}'",
                })
            shap_items.sort(key=lambda d: abs(d["contribution"]), reverse=True)
        except Exception as exc:
            shap_items.append({
                "feature": "error",
                "value": type(exc).__name__,
                "contribution": 0.0,
                "direction": "neutral",
                "label": f"SHAP KernelExplainer note: {type(exc).__name__}",
            })

    pos_factors = [x for x in shap_items if x["contribution"] > 0]
    neg_factors = [x for x in shap_items if x["contribution"] < 0]
    nl_summary = _build_natural_language_explanation(
        predicted_label=predicted_label,
        model_name=model_name,
        positive_factors=pos_factors,
        negative_factors=neg_factors,
        is_dl=True,
    )

    return {
        "shap": {
            "method": "SHAP KernelExplainer (URL Token Segments)",
            "top_features": shap_items[:10],
            "positive_contributors": pos_factors[:5],
            "negative_contributors": neg_factors[:5],
        },
        "lime": {
            "method": "LIME TextExplainer (URL Tokens)",
            "local_weights": lime_items,
        },
        "natural_language": nl_summary,
    }
