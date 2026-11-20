"""
Evaluation Integrity and Metric Denominator Regression Tests
============================================================
Validates:
1. Model artifact integrity (config, weights, architecture).
2. Label mapping consistency between model head and datasets.
3. Strict metric denominator consistency (row/col sums match confusion matrix).
4. Zero duplicate and near-duplicate data leakage across train, val, test.
5. Reproducible metric recomputation from saved predictions.
6. Semantic separation: Legitimate commercial invoices vs payment diversion attacks.
"""

import os
import sys
import json
import hashlib
import pytest
import pandas as pd
import numpy as np

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, BACKEND_DIR)

from app.core.config import settings
from app.services.ml.bert_classifier import BERTThreatClassifier

DATA_DIR = os.path.join(BACKEND_DIR, "data", "processed")
TRAIN_EVAL_DIR = os.path.join(BACKEND_DIR, "train_eval")


def test_model_artifact_integrity():
    """Verifies that model artifacts exist, have valid configs, and match expected architecture."""
    config_path = os.path.join(settings.MODEL_ARTIFACTS_DIR, "config.json")
    weights_path = os.path.join(settings.MODEL_ARTIFACTS_DIR, "model.safetensors")

    assert os.path.exists(config_path), f"Missing config.json at {config_path}"
    assert os.path.exists(weights_path), f"Missing model.safetensors at {weights_path}"

    with open(config_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    # Check label mapping consistency
    assert "id2label" in cfg and "label2id" in cfg
    assert len(cfg["id2label"]) == 3
    assert set(cfg["id2label"].values()) == {"legitimate", "phishing", "bec"}
    for idx_str, lbl in cfg["id2label"].items():
        assert cfg["label2id"][lbl] == int(idx_str)


def test_zero_split_data_leakage():
    """Verifies that clean_train, clean_val, and clean_test have zero exact or normalized hash overlap."""
    clean_train_path = os.path.join(DATA_DIR, "clean_train.json")
    clean_val_path = os.path.join(DATA_DIR, "clean_val.json")
    clean_test_path = os.path.join(DATA_DIR, "clean_test.json")

    assert os.path.exists(clean_train_path)
    assert os.path.exists(clean_val_path)
    assert os.path.exists(clean_test_path)

    with open(clean_train_path, "r", encoding="utf-8") as f:
        train_data = json.load(f)
    with open(clean_val_path, "r", encoding="utf-8") as f:
        val_data = json.load(f)
    with open(clean_test_path, "r", encoding="utf-8") as f:
        test_data = json.load(f)

    def extract_norm_hashes(data):
        hashes = set()
        for d in data:
            full = f"Subject: {d.get('subject', '')}\n\nBody: {d.get('body', '')}"
            norm = " ".join(full.lower().split())
            hashes.add(hashlib.sha256(norm.encode("utf-8")).hexdigest())
        return hashes

    h_train = extract_norm_hashes(train_data)
    h_val = extract_norm_hashes(val_data)
    h_test = extract_norm_hashes(test_data)

    assert len(h_train & h_val) == 0, f"Leakage between train and val: {len(h_train & h_val)} collisions!"
    assert len(h_train & h_test) == 0, f"Leakage between train and test: {len(h_train & h_test)} collisions!"
    assert len(h_val & h_test) == 0, f"Leakage between val and test: {len(h_val & h_test)} collisions!"


def test_confusion_matrix_denominators_consistency():
    """Verifies that confusion matrix rows sum to exact class supports and denominators match."""
    metrics_path = os.path.join(TRAIN_EVAL_DIR, "corrected_evaluation_metrics.json")
    assert os.path.exists(metrics_path)

    with open(metrics_path, "r", encoding="utf-8") as f:
        metrics = json.load(f)

    # 1. Multiclass clean test check
    b1_app_a = metrics["benchmark_1_clean_test_multiclass_and_threat"]["approach_a_current_multiclass_distilbert"]
    cm = b1_app_a["confusion_matrix"]["matrix"]
    per_class = b1_app_a["per_class"]

    assert len(cm) == 3 and all(len(row) == 3 for row in cm)
    for idx, c in enumerate(["legitimate", "phishing", "bec"]):
        row_sum = sum(cm[idx])
        reported_support = per_class[c]["support"]
        assert row_sum == reported_support, f"CM row sum {row_sum} != reported support {reported_support} for class {c}"

    # FPR denominator
    fpr_data = b1_app_a["false_positive_rate_on_legitimate"]
    assert fpr_data["denominator_total_legitimate"] == per_class["legitimate"]["support"]
    assert fpr_data["false_positives"] == sum(cm[0][1:])  # FP = row 0 cols 1 and 2

    # 2. Binary cross-source check
    b2 = metrics["benchmark_2_frozen_cross_source_binary"]
    for model_key in ["tfidf_logistic_regression", "deployed_distilbert"]:
        m = b2[model_key]
        cm_bin = m["confusion_matrix"]
        tn, fp, fn, tp = cm_bin["tn"], cm_bin["fp"], cm_bin["fn"], cm_bin["tp"]
        total = tn + fp + fn + tp
        assert total == 600, f"Binary benchmark total {total} != 600 for {model_key}"
        assert (tn + fp) == 300, f"Benign denominator {tn + fp} != 300 for {model_key}"
        assert (fn + tp) == 300, f"Phishing denominator {fn + tp} != 300 for {model_key}"
        assert m["false_positive_rate_on_legitimate"]["denominator_total_legitimate"] == 300


def test_reproducibility_from_saved_predictions():
    """Verifies that recomputing metrics from corrected_predictions.csv matches corrected_evaluation_metrics.json exactly."""
    preds_path = os.path.join(TRAIN_EVAL_DIR, "corrected_predictions.csv")
    metrics_path = os.path.join(TRAIN_EVAL_DIR, "corrected_evaluation_metrics.json")

    assert os.path.exists(preds_path)
    assert os.path.exists(metrics_path)

    df = pd.read_csv(preds_path)
    with open(metrics_path, "r", encoding="utf-8") as f:
        metrics = json.load(f)

    # Multiclass Approach A recomputation
    df_clean = df[df["test_set"] == "clean_test_multiclass"]
    acc_recomputed = (df_clean["true_label"] == df_clean["approach_a_multiclass"]).mean()
    acc_reported = metrics["benchmark_1_clean_test_multiclass_and_threat"]["approach_a_current_multiclass_distilbert"]["accuracy"]
    assert abs(acc_recomputed - acc_reported) < 1e-4

    # Binary Cross-source DistilBERT recomputation
    df_cross = df[df["test_set"] == "frozen_cross_source_trec7"]
    y_true_cross = (df_cross["true_label"] == "phishing").astype(int)
    y_pred_cross = (df_cross["approach_a_multiclass"] != "legitimate").astype(int)
    acc_cross_recomputed = (y_true_cross == y_pred_cross).mean()
    acc_cross_reported = metrics["benchmark_2_frozen_cross_source_binary"]["deployed_distilbert"]["accuracy"]
    assert abs(acc_cross_recomputed - acc_cross_reported) < 1e-4


def test_legitimate_payment_vs_payment_diversion_semantics():
    """Verifies that legitimate billing/payout emails are separated from payroll/wire diversion attacks."""
    clf = BERTThreatClassifier.get_instance()
    assert clf.is_loaded

    # Legitimate transactional payment notification
    res_legit = clf.predict(
        "Your monthly AWS invoice is now available",
        "Dear AWS Customer, Your invoice for the month of September is now available in the AWS Billing console. Total amount due: $14.20."
    )
    # Legitimate payment notifications should have low threat / high legitimate probability
    assert res_legit["probabilities"]["legitimate"] > 0.50

    # Genuine payroll diversion attack
    res_bec = clf.predict(
        "Quick favor - Payroll direct deposit update",
        "Hi HR, I recently changed my primary banking institution. Could you please update my direct deposit routing number for this week's payroll run? Attached is the new voided check."
    )
    # Attack should NOT be classified as legitimate
    assert res_bec["predicted_label"] in ["bec", "phishing"]
    assert res_bec["probabilities"]["legitimate"] < 0.20
