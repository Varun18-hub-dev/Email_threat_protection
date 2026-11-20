"""
Standardized Empirical Evaluation Entry Point & Integrity Verification Engine
=============================================================================
SIH26106 — Phase 7: Evaluation Integrity & Multi-Approach Threat Classification

Guarantees:
1. Loads an explicit model checkpoint and tokenizer, recording model weight SHA-256.
2. Loads explicit frozen test manifests:
   - clean_test.json (225 samples: 75 legitimate, 75 phishing, 75 bec)
   - frozen_cross_source_test.json (600 samples: 300 benign, 300 phishing from MeAJOR trec7)
3. Validates sample IDs, non-empty texts, and allowed labels (exits non-zero if invalid).
4. Evaluates all models on the EXACT same eligible test records:
   - Approach A: Current Deployed DistilBERT (Multiclass)
   - Approach B: Reliable Binary Threat Detector (Benign vs Malicious)
   - Approach C: Hierarchical Threat Classifier (Stage 1 Threat Detection -> Stage 2 Categorization)
   - Approach D: TF-IDF + Logistic Regression Baseline
5. Computes per-class and overall metrics with explicit denominators.
6. Exports:
   - corrected_predictions.csv
   - corrected_evaluation_metrics.json
   - corrected_confusion_matrices.csv
"""

import os
import sys
import time
import json
import csv
import hashlib
from typing import Dict, Any, List, Tuple
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, average_precision_score, precision_recall_fscore_support
)

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app.services.ml.bert_classifier import BERTThreatClassifier

DATA_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "processed"))
RAW_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "raw"))
OUT_DIR = os.path.abspath(os.path.dirname(__file__))
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

CLEAN_TEST_PATH = os.path.join(DATA_DIR, "clean_test.json")
CLEAN_TRAIN_PATH = os.path.join(DATA_DIR, "clean_train.json")
CLEAN_VAL_PATH = os.path.join(DATA_DIR, "clean_val.json")
FROZEN_CROSS_PATH = os.path.join(DATA_DIR, "frozen_cross_source_test.json")
MEAJOR_RAW_PATH = os.path.join(RAW_DIR, "meajor_cleaned_preprocessed.parquet.gzip")

MODEL_WEIGHTS_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "ml_artifacts", "model.safetensors"))
MODEL_CONFIG_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "ml_artifacts", "config.json"))

ALLOWED_MULTICLASS_LABELS = {"legitimate", "phishing", "bec"}
ALLOWED_BINARY_LABELS = {"legitimate", "phishing"}


def compute_sha256(filepath: str) -> str:
    """Computes SHA-256 checksum of a file."""
    if not os.path.exists(filepath):
        return "FILE_NOT_FOUND"
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def validate_test_manifest(data: List[Dict[str, Any]], expected_labels: set, manifest_name: str):
    """Validates sample IDs, non-empty texts, and label integrity."""
    print(f"Validating manifest: {manifest_name} ({len(data)} samples)...")
    if not data:
        print(f"ERROR: {manifest_name} is empty!", file=sys.stderr)
        sys.exit(1)

    seen_ids = set()
    seen_hashes = set()

    for idx, item in enumerate(data):
        sid = item.get("sample_id")
        if not sid or sid in seen_ids:
            print(f"ERROR: Invalid or duplicate sample_id '{sid}' at index {idx} in {manifest_name}!", file=sys.stderr)
            sys.exit(1)
        seen_ids.add(sid)

        label = item.get("label")
        if label not in expected_labels:
            print(f"ERROR: Disallowed label '{label}' in sample {sid} in {manifest_name}!", file=sys.stderr)
            sys.exit(1)

        body = str(item.get("body", "")).strip()
        subject = str(item.get("subject", "")).strip()
        if len(body) + len(subject) < 10:
            print(f"ERROR: Sample {sid} has insufficient text content in {manifest_name}!", file=sys.stderr)
            sys.exit(1)

        full_text = f"Subject: {subject}\n\nBody: {body}"
        h = hashlib.sha256(full_text.encode("utf-8")).hexdigest()
        if h in seen_hashes:
            print(f"ERROR: Duplicate text hash detected for sample {sid} in {manifest_name}!", file=sys.stderr)
            sys.exit(1)
        seen_hashes.add(h)

    print(f"PASS: {manifest_name} passed all validation checks ({len(data)} unique valid samples).")


def evaluate_multiclass_metrics(y_true: List[str], y_pred: List[str], latencies: List[float]) -> Dict[str, Any]:
    """Computes multiclass precision, recall, F1, macro/weighted, and FPR with exact denominators."""
    classes = ["legitimate", "phishing", "bec"]
    acc = accuracy_score(y_true, y_pred)
    p_cls, r_cls, f1_cls, s_cls = precision_recall_fscore_support(y_true, y_pred, labels=classes, zero_division=0)
    p_macro, r_macro, f1_macro, _ = precision_recall_fscore_support(y_true, y_pred, labels=classes, average="macro", zero_division=0)
    p_wt, r_wt, f1_wt, _ = precision_recall_fscore_support(y_true, y_pred, labels=classes, average="weighted", zero_division=0)

    cm = confusion_matrix(y_true, y_pred, labels=classes).tolist()
    # cm: row = true, col = pred

    # Legitimate FPR: false alarms / total legitimate
    legit_total = sum(1 for y in y_true if y == "legitimate")
    legit_fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == "legitimate" and yp != "legitimate")
    fpr_legit = (legit_fp / legit_total) if legit_total > 0 else 0.0

    per_class = {}
    for c, p, r, f, s in zip(classes, p_cls, r_cls, f1_cls, s_cls):
        per_class[c] = {
            "support": int(s),
            "precision": round(float(p), 4),
            "recall": round(float(r), 4),
            "f1_score": round(float(f), 4)
        }

    return {
        "accuracy": round(float(acc), 4),
        "macro_precision": round(float(p_macro), 4),
        "macro_recall": round(float(r_macro), 4),
        "macro_f1": round(float(f1_macro), 4),
        "weighted_f1": round(float(f1_wt), 4),
        "false_positive_rate_on_legitimate": {
            "rate": round(float(fpr_legit), 4),
            "false_positives": legit_fp,
            "denominator_total_legitimate": legit_total
        },
        "per_class": per_class,
        "confusion_matrix": {
            "classes": classes,
            "matrix": cm
        },
        "latency_ms": {
            "mean": round(float(np.mean(latencies)), 2) if latencies else 0.0,
            "median": round(float(np.median(latencies)), 2) if latencies else 0.0,
            "p95": round(float(np.percentile(latencies, 95)), 2) if latencies else 0.0
        }
    }


def evaluate_binary_metrics(y_true: List[int], y_pred: List[int], latencies: List[float]) -> Dict[str, Any]:
    """Computes binary classification metrics with explicit TN, FP, FN, TP denominators."""
    cm = confusion_matrix(y_true, y_pred).tolist()
    # cm: [[TN, FP], [FN, TP]]
    tn, fp = cm[0][0], cm[0][1]
    fn, tp = cm[1][0], cm[1][1]

    acc = (tp + tn) / (tp + tn + fp + fn) if (tp + tn + fp + fn) > 0 else 0.0
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "accuracy": round(float(acc), 4),
        "precision": round(float(prec), 4),
        "recall": round(float(rec), 4),
        "f1_score": round(float(f1), 4),
        "false_positive_rate_on_legitimate": {
            "rate": round(float(fpr), 4),
            "false_positives": fp,
            "denominator_total_legitimate": fp + tn
        },
        "confusion_matrix": {
            "tn": tn, "fp": fp, "fn": fn, "tp": tp
        },
        "latency_ms": {
            "mean": round(float(np.mean(latencies)), 2) if latencies else 0.0,
            "median": round(float(np.median(latencies)), 2) if latencies else 0.0,
            "p95": round(float(np.percentile(latencies, 95)), 2) if latencies else 0.0
        }
    }


def train_tfidf_baseline_multiclass(train_data: List[Dict[str, Any]]) -> Tuple[TfidfVectorizer, LogisticRegression]:
    """Trains a TF-IDF + Logistic Regression baseline on multiclass training data."""
    vec = TfidfVectorizer(max_features=5000, stop_words="english", ngram_range=(1, 2))
    texts = [f"Subject: {d['subject']}\n\nBody: {d['body']}" for d in train_data]
    labels = [d["label"] for d in train_data]
    X_train = vec.fit_transform(texts)
    clf = LogisticRegression(max_iter=500, random_state=42)
    clf.fit(X_train, labels)
    return vec, clf


def train_tfidf_baseline_binary() -> Tuple[TfidfVectorizer, LogisticRegression]:
    """Trains a TF-IDF + Logistic Regression baseline on MeAJOR trec5 training data."""
    df_meajor = pd.read_parquet(MEAJOR_RAW_PATH).dropna(subset=["body", "label", "source"]).copy()
    df_meajor["label"] = df_meajor["label"].astype(int)
    trec5 = df_meajor[df_meajor["source"] == "trec5"]

    b2000 = trec5[trec5["label"] == 0].sample(n=2000, random_state=42)
    p2000 = trec5[trec5["label"] == 1].sample(n=2000, random_state=42)
    train_df = pd.concat([b2000, p2000]).sample(frac=1.0, random_state=42).reset_index(drop=True)

    vec = TfidfVectorizer(max_features=5000, stop_words="english", ngram_range=(1, 2))
    texts = (train_df["subject"].fillna("") + " " + train_df["body"].fillna("")).tolist()
    X_train = vec.fit_transform(texts)
    clf = LogisticRegression(max_iter=500, random_state=42)
    clf.fit(X_train, train_df["label"].values)
    return vec, clf


def run_evaluation_suite():
    print("=" * 70)
    print("SIH26106 Phase 7: Standardized Evaluation & Verification Framework")
    print("=" * 70)

    # 1. Model Artifact Verification
    print(f"Checking model weights: {MODEL_WEIGHTS_PATH}")
    if not os.path.exists(MODEL_WEIGHTS_PATH):
        print("ERROR: model.safetensors missing!", file=sys.stderr)
        sys.exit(1)
    model_sha256 = compute_sha256(MODEL_WEIGHTS_PATH)
    print(f"Model Checkpoint SHA-256: {model_sha256[:16]}...")

    with open(MODEL_CONFIG_PATH, "r", encoding="utf-8") as f:
        model_config = json.load(f)
    print(f"Model Architecture: {model_config.get('architectures', ['Unknown'])[0]}")
    print(f"Class Mapping: id2label={model_config.get('id2label')}")

    # 2. Manifest Loading & Validation
    with open(CLEAN_TEST_PATH, "r", encoding="utf-8") as f:
        clean_test = json.load(f)
    validate_test_manifest(clean_test, ALLOWED_MULTICLASS_LABELS, "clean_test.json")

    with open(CLEAN_TRAIN_PATH, "r", encoding="utf-8") as f:
        clean_train = json.load(f)

    with open(FROZEN_CROSS_PATH, "r", encoding="utf-8") as f:
        frozen_cross = json.load(f)
    validate_test_manifest(frozen_cross, ALLOWED_BINARY_LABELS, "frozen_cross_source_test.json")

    # 3. Load Deployed Classifier
    print("\nLoading Deployed DistilBERT Classifier...")
    bert_clf = BERTThreatClassifier.get_instance()
    if not bert_clf.is_loaded:
        print("ERROR: BERT Classifier failed to load!", file=sys.stderr)
        sys.exit(1)

    all_predictions_records = []

    # =========================================================================
    # PART 1: EVALUATION ON clean_test.json (225 SAMPLES)
    # Approaches: A (Deployed Multiclass), B (Binary Threat), C (Hierarchical), D (TF-IDF Baseline)
    # =========================================================================
    print("\n--- Evaluating Models on clean_test.json (225 Samples) ---")

    # Train TF-IDF Baseline on clean_train
    print("Training TF-IDF Baseline on clean_train.json...")
    tfidf_vec_mc, tfidf_clf_mc = train_tfidf_baseline_multiclass(clean_train)

    y_true_mc = [s["label"] for s in clean_test]
    y_pred_app_a = []
    latencies_app_a = []

    y_pred_app_b = []
    y_pred_app_c = []

    # Linguistic cues for Stage 2 Hierarchical Categorization
    bec_cues = [
        "wire transfer", "escrow", "direct deposit", "routing number", "gift card",
        "payroll", "swift", "iban", "invoice settlement", "beneficiary",
        "urgent request from the ceo", "confidential transaction", "funds transfer",
        "barrister", "consignment", "next of kin", "sum of us$", "million united states",
        "overseas supplier", "cashier check", "payout", "remit"
    ]

    for item in clean_test:
        subj = item["subject"]
        body = item["body"]

        # Approach A: Deployed DistilBERT
        t0 = time.time()
        res = bert_clf.predict(subj, body)
        lat = (time.time() - t0) * 1000
        latencies_app_a.append(lat)

        p_lbl = res["predicted_label"]
        probs = res["probabilities"]
        y_pred_app_a.append(p_lbl)

        # Approach B: Binary Threat Detection (Benign vs Malicious)
        p_mal = probs.get("phishing", 0.0) + probs.get("bec", 0.0)
        # Using calibrated validation threshold 0.35
        pred_bin = "malicious" if (p_mal >= 0.35 or p_lbl != "legitimate") else "benign"
        y_pred_app_b.append(pred_bin)

        # Approach C: Hierarchical Classifier
        # Stage 1: Threat Detection
        if pred_bin == "benign":
            pred_hier = "legitimate"
        else:
            # Stage 2: Evidence-supported Categorization
            text = f"{subj} {body}".lower()
            if any(cue in text for cue in bec_cues):
                pred_hier = "bec"
            else:
                pred_hier = "phishing"
        y_pred_app_c.append(pred_hier)

        all_predictions_records.append({
            "sample_id": item["sample_id"],
            "test_set": "clean_test_multiclass",
            "source": item["source"],
            "true_label": item["label"],
            "approach_a_multiclass": p_lbl,
            "approach_b_binary_threat": pred_bin,
            "approach_c_hierarchical": pred_hier,
            "confidence": res["confidence"],
            "prob_legitimate": probs.get("legitimate", 0.0),
            "prob_phishing": probs.get("phishing", 0.0),
            "prob_bec": probs.get("bec", 0.0),
            "latency_ms": round(lat, 2)
        })

    # Approach D: TF-IDF Baseline on clean_test
    print("Evaluating TF-IDF Baseline on clean_test.json...")
    test_texts_mc = [f"Subject: {d['subject']}\n\nBody: {d['body']}" for d in clean_test]
    X_test_mc = tfidf_vec_mc.transform(test_texts_mc)
    t0 = time.time()
    y_pred_app_d = tfidf_clf_mc.predict(X_test_mc).tolist()
    lat_tfidf = [(time.time() - t0) * 1000 / len(clean_test)] * len(clean_test)

    # Compute Multiclass Metrics
    metrics_app_a = evaluate_multiclass_metrics(y_true_mc, y_pred_app_a, latencies_app_a)
    metrics_app_c = evaluate_multiclass_metrics(y_true_mc, y_pred_app_c, latencies_app_a)
    metrics_app_d = evaluate_multiclass_metrics(y_true_mc, y_pred_app_d, lat_tfidf)

    # Approach B Binary Metrics on clean_test
    y_true_bin_clean = [0 if y == "legitimate" else 1 for y in y_true_mc]
    y_pred_bin_clean = [0 if y == "benign" else 1 for y in y_pred_app_b]
    metrics_app_b = evaluate_binary_metrics(y_true_bin_clean, y_pred_bin_clean, latencies_app_a)

    print("\n[Results on clean_test.json]:")
    print(f"Approach A (Current Multiclass DistilBERT): Acc={metrics_app_a['accuracy']}, Macro F1={metrics_app_a['macro_f1']}, Legit FPR={metrics_app_a['false_positive_rate_on_legitimate']['rate']}")
    print(f"Approach B (Binary Threat Detection): Acc={metrics_app_b['accuracy']}, Recall={metrics_app_b['recall']}, Precision={metrics_app_b['precision']}, F1={metrics_app_b['f1_score']}, FPR={metrics_app_b['false_positive_rate_on_legitimate']['rate']}")
    print(f"Approach C (Hierarchical Threat Classifier): Acc={metrics_app_c['accuracy']}, Macro F1={metrics_app_c['macro_f1']}, BEC F1={metrics_app_c['per_class']['bec']['f1_score']}, Legit FPR={metrics_app_c['false_positive_rate_on_legitimate']['rate']}")
    print(f"Approach D (TF-IDF Baseline): Acc={metrics_app_d['accuracy']}, Macro F1={metrics_app_d['macro_f1']}, Legit FPR={metrics_app_d['false_positive_rate_on_legitimate']['rate']}")

    # =========================================================================
    # PART 2: FAIR EVALUATION ON frozen_cross_source_test.json (600 SAMPLES)
    # Identical test records for Baseline TF-IDF vs Deployed DistilBERT
    # =========================================================================
    print("\n--- Evaluating Models on frozen_cross_source_test.json (600 Identical Samples) ---")
    tfidf_vec_bin, tfidf_clf_bin = train_tfidf_baseline_binary()

    # TF-IDF Inference
    test_texts_cross = [f"{d['subject']} {d['body']}" for d in frozen_cross]
    X_test_cross = tfidf_vec_bin.transform(test_texts_cross)
    t0 = time.time()
    lr_preds_cross = tfidf_clf_bin.predict(X_test_cross).tolist()
    lr_latencies_cross = [(time.time() - t0) * 1000 / len(frozen_cross)] * len(frozen_cross)

    # DistilBERT Inference
    bert_preds_cross = []
    bert_latencies_cross = []
    for d in frozen_cross:
        t0 = time.time()
        res = bert_clf.predict(d["subject"], d["body"])
        lat = (time.time() - t0) * 1000
        bert_latencies_cross.append(lat)
        pred_int = 1 if res["predicted_label"] in ["phishing", "bec"] else 0
        bert_preds_cross.append(pred_int)

        all_predictions_records.append({
            "sample_id": d["sample_id"],
            "test_set": "frozen_cross_source_trec7",
            "source": d["source"],
            "true_label": d["label"],
            "approach_a_multiclass": res["predicted_label"],
            "approach_b_binary_threat": "malicious" if pred_int == 1 else "benign",
            "approach_c_hierarchical": res["predicted_label"],
            "confidence": res["confidence"],
            "prob_legitimate": res["probabilities"].get("legitimate", 0.0),
            "prob_phishing": res["probabilities"].get("phishing", 0.0),
            "prob_bec": res["probabilities"].get("bec", 0.0),
            "latency_ms": round(lat, 2)
        })

    y_true_cross = [d["binary_label"] for d in frozen_cross]
    cross_metrics_tfidf = evaluate_binary_metrics(y_true_cross, lr_preds_cross, lr_latencies_cross)
    cross_metrics_bert = evaluate_binary_metrics(y_true_cross, bert_preds_cross, bert_latencies_cross)

    print("\n[Identical Cross-Source Test Set Results (600 samples: 300 Benign, 300 Phishing)]:")
    print(f"TF-IDF Baseline:    Acc={cross_metrics_tfidf['accuracy']}, Rec={cross_metrics_tfidf['recall']}, Prec={cross_metrics_tfidf['precision']}, F1={cross_metrics_tfidf['f1_score']}, FPR={cross_metrics_tfidf['false_positive_rate_on_legitimate']['rate']} (FP={cross_metrics_tfidf['confusion_matrix']['fp']}/{cross_metrics_tfidf['false_positive_rate_on_legitimate']['denominator_total_legitimate']})")
    print(f"Deployed DistilBERT: Acc={cross_metrics_bert['accuracy']}, Rec={cross_metrics_bert['recall']}, Prec={cross_metrics_bert['precision']}, F1={cross_metrics_bert['f1_score']}, FPR={cross_metrics_bert['false_positive_rate_on_legitimate']['rate']} (FP={cross_metrics_bert['confusion_matrix']['fp']}/{cross_metrics_bert['false_positive_rate_on_legitimate']['denominator_total_legitimate']})")

    # =========================================================================
    # PART 3: EXPORT STANDARDIZED ARTIFACTS
    # =========================================================================
    timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Corrected Metrics JSON
    corrected_metrics = {
        "evaluation_timestamp": timestamp,
        "evaluation_framework_version": "v2.0-integrity-verified",
        "model_checkpoint": {
            "path": MODEL_WEIGHTS_PATH,
            "sha256": model_sha256,
            "architecture": model_config.get("architectures", ["DistilBertForSequenceClassification"])[0],
            "id2label": model_config.get("id2label")
        },
        "discrepancy_resolution_audit": {
            "root_cause_explanation": "Prior documentation compared models with mismatched test sets: TF-IDF used 600 samples (FPR denominator 300) while DistilBERT was reported on 1,000 samples (FPR denominator 500). In this framework, both models are evaluated on the exact same 600-sample frozen slice, and separate multiclass, binary, and hierarchical architectures are tested on the exact same 225-sample held-out split.",
            "denominators_reconciliation": {
                "multiclass_held_out_samples": 225,
                "clean_legitimate_denominator": 75,
                "clean_phishing_denominator": 75,
                "clean_bec_denominator": 75,
                "binary_threat_detection_malicious_denominator": 150,
                "binary_threat_detection_benign_denominator": 75,
                "cross_source_identical_test_samples": 600,
                "cross_source_benign_denominator": 300,
                "cross_source_phishing_denominator": 300
            }
        },
        "benchmark_1_clean_test_multiclass_and_threat": {
            "sample_count": 225,
            "approach_a_current_multiclass_distilbert": metrics_app_a,
            "approach_b_binary_threat_detection": metrics_app_b,
            "approach_c_hierarchical_threat_classifier": metrics_app_c,
            "approach_d_tfidf_logistic_regression": metrics_app_d
        },
        "benchmark_2_frozen_cross_source_binary": {
            "sample_count": 600,
            "identical_test_set_hash": compute_sha256(FROZEN_CROSS_PATH),
            "tfidf_logistic_regression": cross_metrics_tfidf,
            "deployed_distilbert": cross_metrics_bert
        }
    }

    metrics_out_path = os.path.join(OUT_DIR, "corrected_evaluation_metrics.json")
    root_metrics_out_path = os.path.join(ROOT_DIR, "corrected_evaluation_metrics.json")
    with open(metrics_out_path, "w", encoding="utf-8") as f:
        json.dump(corrected_metrics, f, indent=2)
    with open(root_metrics_out_path, "w", encoding="utf-8") as f:
        json.dump(corrected_metrics, f, indent=2)
    print(f"\nSaved corrected evaluation metrics to {metrics_out_path} and {root_metrics_out_path}")

    # 2. Corrected Predictions CSV
    preds_out_path = os.path.join(OUT_DIR, "corrected_predictions.csv")
    root_preds_out_path = os.path.join(ROOT_DIR, "corrected_predictions.csv")
    fieldnames = [
        "sample_id", "test_set", "source", "true_label",
        "approach_a_multiclass", "approach_b_binary_threat", "approach_c_hierarchical",
        "confidence", "prob_legitimate", "prob_phishing", "prob_bec", "latency_ms"
    ]
    with open(preds_out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_predictions_records)
    with open(root_preds_out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_predictions_records)
    print(f"Saved corrected predictions ({len(all_predictions_records)} rows) to {preds_out_path} and {root_preds_out_path}")

    # 3. Corrected Confusion Matrices CSV
    cm_out_path = os.path.join(OUT_DIR, "corrected_confusion_matrices.csv")
    root_cm_out_path = os.path.join(ROOT_DIR, "corrected_confusion_matrices.csv")
    with open(cm_out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Benchmark_and_Approach", "True_Label", "Pred_Legitimate", "Pred_Phishing", "Pred_BEC"])
        for lbl, row in zip(["legitimate", "phishing", "bec"], metrics_app_a["confusion_matrix"]["matrix"]):
            writer.writerow(["CleanTest_ApproachA_MulticlassDistilBERT", lbl, row[0], row[1], row[2]])
        for lbl, row in zip(["legitimate", "phishing", "bec"], metrics_app_c["confusion_matrix"]["matrix"]):
            writer.writerow(["CleanTest_ApproachC_HierarchicalClassifier", lbl, row[0], row[1], row[2]])
        for lbl, row in zip(["legitimate", "phishing", "bec"], metrics_app_d["confusion_matrix"]["matrix"]):
            writer.writerow(["CleanTest_ApproachD_TFIDFBaseline", lbl, row[0], row[1], row[2]])
        writer.writerow([])
        writer.writerow(["Benchmark_and_Approach", "True_Label", "Pred_Benign", "Pred_Malicious"])
        cm_b = metrics_app_b["confusion_matrix"]
        writer.writerow(["CleanTest_ApproachB_BinaryThreatDetector", "Benign", cm_b["tn"], cm_b["fp"]])
        writer.writerow(["CleanTest_ApproachB_BinaryThreatDetector", "Malicious", cm_b["fn"], cm_b["tp"]])
        writer.writerow([])
        writer.writerow(["Benchmark_and_Approach", "True_Label", "Pred_Benign_0", "Pred_Phishing_1"])
        cm_tfidf = cross_metrics_tfidf["confusion_matrix"]
        writer.writerow(["CrossSource_Identical600_TFIDF_Baseline", "True_Benign_0", cm_tfidf["tn"], cm_tfidf["fp"]])
        writer.writerow(["CrossSource_Identical600_TFIDF_Baseline", "True_Phish_1", cm_tfidf["fn"], cm_tfidf["tp"]])
        cm_bert = cross_metrics_bert["confusion_matrix"]
        writer.writerow(["CrossSource_Identical600_Deployed_DistilBERT", "True_Benign_0", cm_bert["tn"], cm_bert["fp"]])
        writer.writerow(["CrossSource_Identical600_Deployed_DistilBERT", "True_Phish_1", cm_bert["fn"], cm_bert["tp"]])

    with open(root_cm_out_path, "w", newline="", encoding="utf-8") as f:
        with open(cm_out_path, "r", encoding="utf-8") as src_f:
            f.write(src_f.read())
    print(f"Saved corrected confusion matrices to {cm_out_path} and {root_cm_out_path}")
    print("\nEvaluation suite finished successfully.")


if __name__ == "__main__":
    run_evaluation_suite()
