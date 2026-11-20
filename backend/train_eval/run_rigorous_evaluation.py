"""
Rigorous Model Evaluation Engine (SIH26106)
===========================================
Generates empirical, reproducible metrics from actual predictions:
1. Benchmark 1: Multiclass Enterprise Threat Benchmark (clean_test.json, 225 samples)
   - 75 Legitimate, 75 Phishing, 75 BEC (Zero-leakage, deduplicated)
2. Benchmark 2: Cross-Source Binary Benchmark (MeAJOR trec7, 1000 samples)
   - 500 Benign, 500 Phishing (Strict source separation from trec5)

Produces:
- backend/train_eval/evaluation_metrics.json
- backend/train_eval/confusion_matrix.csv
- backend/train_eval/predictions.csv (Privacy-safe: no email bodies)
"""

import os
import sys
import time
import json
import csv
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, average_precision_score, brier_score_loss
)
from sklearn.preprocessing import label_binarize

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app.services.ml.bert_classifier import BERTThreatClassifier
from app.services.scoring.threat_scorer import ThreatScorer

PROCESSED_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "processed"))
RAW_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "raw"))

OUTPUT_DIR = os.path.abspath(os.path.dirname(__file__))
METRICS_JSON_PATH = os.path.join(OUTPUT_DIR, "evaluation_metrics.json")
CONFUSION_CSV_PATH = os.path.join(OUTPUT_DIR, "confusion_matrix.csv")
PREDICTIONS_CSV_PATH = os.path.join(OUTPUT_DIR, "predictions.csv")

CLASSES = ["legitimate", "phishing", "bec"]
LABEL2ID = {c: i for i, c in enumerate(CLASSES)}
ID2LABEL = {i: c for i, c in enumerate(CLASSES)}

def calculate_ece(probs, true_labels, n_bins=10):
    """Calculates Expected Calibration Error (ECE)"""
    bin_boundaries = np.linspace(0, 1, n_bins + 1)
    ece = 0.0
    n = len(probs)
    for i in range(n_bins):
        bin_lower = bin_boundaries[i]
        bin_upper = bin_boundaries[i + 1]
        in_bin = (probs >= bin_lower) & (probs < bin_upper)
        prop_in_bin = np.mean(in_bin)
        if prop_in_bin > 0:
            accuracy_in_bin = np.mean(true_labels[in_bin])
            avg_confidence_in_bin = np.mean(probs[in_bin])
            ece += np.abs(avg_confidence_in_bin - accuracy_in_bin) * prop_in_bin
    return float(round(ece, 4))

def run_evaluation():
    print("=" * 65)
    print("Starting Comprehensive Empirical Model Evaluation (SIH26106)")
    print("=" * 65)

    # 1. Load Multiclass Test Set (clean_test.json)
    test_json_path = os.path.join(PROCESSED_DIR, "clean_test.json")
    with open(test_json_path, "r", encoding="utf-8") as f:
        clean_test_samples = json.load(f)
    print(f"Loaded Clean Held-Out Multiclass Test Set: {len(clean_test_samples)} samples")

    # 2. Load Cross-Source trec7 Benchmark (1000 samples)
    meajor_path = os.path.join(RAW_DIR, "meajor_cleaned_preprocessed.parquet.gzip")
    df_meajor = pd.read_parquet(meajor_path)
    df_trec7 = df_meajor[df_meajor["source"] == "trec7"].dropna(subset=["body", "label"]).copy()
    df_trec7["label"] = df_trec7["label"].astype(int)

    trec7_benign = df_trec7[df_trec7["label"] == 0].sample(n=500, random_state=42)
    trec7_phish = df_trec7[df_trec7["label"] == 1].sample(n=500, random_state=42)
    trec7_combined = pd.concat([trec7_benign, trec7_phish]).sample(frac=1.0, random_state=42).reset_index(drop=True)
    print(f"Loaded Cross-Source trec7 Binary Benchmark: {len(trec7_combined)} samples (500 benign, 500 phishing)")

    # 3. Load Deployed DistilBERT Classifier
    clf = BERTThreatClassifier.get_instance()
    print(f"Loaded Classifier: is_loaded={clf.is_loaded}, Version={clf.model_version}")

    predictions_records = []

    # =========================================================================
    # A. MULTICLASS BENCHMARK EVALUATION (clean_test.json)
    # =========================================================================
    print("\nEvaluating Multiclass Held-Out Test Benchmark...")
    # Warmup runs (5 samples)
    for s in clean_test_samples[:5]:
        clf.predict(s["subject"], s["body"])

    latencies_mc = []
    y_true_mc = []
    y_pred_mc = []
    probs_mc = []

    for s in clean_test_samples:
        t0 = time.perf_counter()
        res = clf.predict(s["subject"], s["body"])
        t1 = time.perf_counter()
        latencies_mc.append((t1 - t0) * 1000)

        true_lbl = s["label"]
        pred_lbl = res["predicted_label"]
        conf = res["confidence"]
        p_dict = res["probabilities"]

        y_true_mc.append(true_lbl)
        y_pred_mc.append(pred_lbl)
        probs_mc.append([p_dict.get(c, 0.0) for c in CLASSES])

        # Compute heuristic threat score for record
        threat_eval = ThreatScorer.calculate_score(
            bert_result=res,
            auth_results={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            url_analyses=[],
            attachment_analyses=[],
            qr_codes=[],
            sender_email=f"sender@{s.get('source', 'test.com')}.com",
            sender_name="Sender",
            sender_domain=f"{s.get('source', 'test')}.com"
        )

        predictions_records.append({
            "sample_id": s["sample_id"],
            "test_set": "multiclass_held_out",
            "source": s.get("source", "unknown"),
            "true_label": true_lbl,
            "predicted_label": pred_lbl,
            "confidence": round(conf, 4),
            "prob_legitimate": round(p_dict.get("legitimate", 0.0), 4),
            "prob_phishing": round(p_dict.get("phishing", 0.0), 4),
            "prob_bec": round(p_dict.get("bec", 0.0), 4),
            "composite_threat_score": round(threat_eval["threat_score"], 3),
            "threat_level": threat_eval["threat_level"]
        })

    # Multiclass Metrics Calculation
    acc_mc = accuracy_score(y_true_mc, y_pred_mc)
    macro_p_mc = precision_score(y_true_mc, y_pred_mc, average="macro", zero_division=0)
    macro_r_mc = recall_score(y_true_mc, y_pred_mc, average="macro", zero_division=0)
    macro_f1_mc = f1_score(y_true_mc, y_pred_mc, average="macro", zero_division=0)
    weighted_f1_mc = f1_score(y_true_mc, y_pred_mc, average="weighted", zero_division=0)

    cm_mc = confusion_matrix(y_true_mc, y_pred_mc, labels=CLASSES).tolist()

    # Per-Class Breakdown
    per_class_mc = {}
    for i, c in enumerate(CLASSES):
        yt = [1 if y == c else 0 for y in y_true_mc]
        yp = [1 if y == c else 0 for y in y_pred_mc]
        y_prob = [p[i] for p in probs_mc]
        per_class_mc[c] = {
            "support": sum(yt),
            "precision": round(float(precision_score(yt, yp, zero_division=0)), 4),
            "recall": round(float(recall_score(yt, yp, zero_division=0)), 4),
            "f1_score": round(float(f1_score(yt, yp, zero_division=0)), 4),
            "pr_auc": round(float(average_precision_score(yt, y_prob)), 4)
        }

    # False Positive Rate on Legitimate Emails: FP / (FP + TN)
    # Ground truth = legitimate. Predicted != legitimate
    legit_total = sum(1 for y in y_true_mc if y == "legitimate")
    legit_fp = sum(1 for y, p in zip(y_true_mc, y_pred_mc) if y == "legitimate" and p != "legitimate")
    legit_fpr = legit_fp / legit_total if legit_total > 0 else 0.0

    # Calibration Metrics (Brier Score on one-hot multiclass)
    y_true_onehot = label_binarize(y_true_mc, classes=CLASSES)
    brier_mc = float(round(np.mean([brier_score_loss(y_true_onehot[:, i], [p[i] for p in probs_mc]) for i in range(3)]), 4))
    
    # ECE on top prediction
    max_probs = np.array([max(p) for p in probs_mc])
    correct_preds = np.array([1 if y == p else 0 for y, p in zip(y_true_mc, y_pred_mc)])
    ece_mc = calculate_ece(max_probs, correct_preds)

    print(f"Multiclass Accuracy: {acc_mc:.2%}")
    print(f"Multiclass Macro F1: {macro_f1_mc:.4f}")
    print(f"Legitimate FPR: {legit_fpr:.2%} ({legit_fp}/{legit_total})")

    # =========================================================================
    # B. BINARY CROSS-SOURCE BENCHMARK (trec7, 1000 samples)
    # =========================================================================
    print("\nEvaluating Cross-Source trec7 Binary Benchmark (1000 samples)...")
    y_true_bin = []
    y_pred_bin = []
    phish_probs_bin = []
    latencies_bin = []

    for i, row in trec7_combined.iterrows():
        subj = str(row["subject"]) if pd.notna(row["subject"]) else ""
        body = str(row["body"]) if pd.notna(row["body"]) else ""
        true_label_bin = int(row["label"]) # 0 = benign, 1 = phishing

        t0 = time.perf_counter()
        res = clf.predict(subj, body)
        t1 = time.perf_counter()
        latencies_bin.append((t1 - t0) * 1000)

        pred_bin = 1 if res["predicted_label"] in ["phishing", "bec"] else 0
        p_phish = res["probabilities"].get("phishing", 0.0) + res["probabilities"].get("bec", 0.0)

        y_true_bin.append(true_label_bin)
        y_pred_bin.append(pred_bin)
        phish_probs_bin.append(p_phish)

        predictions_records.append({
            "sample_id": f"trec7_{i:04d}",
            "test_set": "cross_source_trec7",
            "source": "meajor_trec7",
            "true_label": "phishing" if true_label_bin == 1 else "legitimate",
            "predicted_label": res["predicted_label"],
            "confidence": round(res["confidence"], 4),
            "prob_legitimate": round(res["probabilities"].get("legitimate", 0.0), 4),
            "prob_phishing": round(res["probabilities"].get("phishing", 0.0), 4),
            "prob_bec": round(res["probabilities"].get("bec", 0.0), 4),
            "composite_threat_score": round(p_phish * 0.35, 3),
            "threat_level": "medium" if p_phish * 0.35 >= 0.55 else ("low" if p_phish * 0.35 >= 0.25 else "safe")
        })

    acc_bin = accuracy_score(y_true_bin, y_pred_bin)
    prec_bin = precision_score(y_true_bin, y_pred_bin, zero_division=0)
    rec_bin = recall_score(y_true_bin, y_pred_bin, zero_division=0)
    f1_bin = f1_score(y_true_bin, y_pred_bin, zero_division=0)
    pr_auc_bin = average_precision_score(y_true_bin, phish_probs_bin)
    cm_bin = confusion_matrix(y_true_bin, y_pred_bin).tolist() # [[TN, FP], [FN, TP]]
    tn_b, fp_b, fn_b, tp_b = cm_bin[0][0], cm_bin[0][1], cm_bin[1][0], cm_bin[1][1]
    fpr_bin = fp_b / (fp_b + tn_b) if (fp_b + tn_b) > 0 else 0.0

    print(f"Binary Cross-Source Accuracy: {acc_bin:.2%}")
    print(f"Binary Cross-Source Recall (Phishing): {rec_bin:.2%}")
    print(f"Binary Cross-Source Legitimate FPR: {fpr_bin:.2%} ({fp_b}/{fp_b + tn_b})")

    # =========================================================================
    # C. EXPORT ARTIFACTS
    # =========================================================================
    
    # 1. Write predictions.csv (Strictly excludes email body text)
    with open(PREDICTIONS_CSV_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "sample_id", "test_set", "source", "true_label", "predicted_label",
            "confidence", "prob_legitimate", "prob_phishing", "prob_bec",
            "composite_threat_score", "threat_level"
        ])
        writer.writeheader()
        writer.writerows(predictions_records)
    print(f"\nSaved privacy-safe predictions ({len(predictions_records)} rows) to: {PREDICTIONS_CSV_PATH}")

    # 2. Write confusion_matrix.csv
    with open(CONFUSION_CSV_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Benchmark", "True_Label", "Pred_Legitimate", "Pred_Phishing", "Pred_BEC"])
        for i, c in enumerate(CLASSES):
            writer.writerow(["Multiclass_Clean_Test", c] + cm_mc[i])
        writer.writerow([])
        writer.writerow(["Benchmark", "True_Label", "Pred_Benign_0", "Pred_Phishing_1"])
        writer.writerow(["Binary_trec7_CrossSource", "True_Benign_0", tn_b, fp_b])
        writer.writerow(["Binary_trec7_CrossSource", "True_Phish_1", fn_b, tp_b])
    print(f"Saved confusion matrices to: {CONFUSION_CSV_PATH}")

    # 3. Assemble Comprehensive evaluation_metrics.json
    metrics_report = {
        "evaluation_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "model_version": clf.model_version,
        "is_fallback": clf.is_fallback if hasattr(clf, "is_fallback") else False,
        "discrepancy_investigation_resolution": {
            "root_cause": (
                "The prior report accidentally combined numbers from two separate benchmarks into a single table column: "
                "Run A evaluated 600 binary samples on cross-source trec7, while Run B evaluated 180 samples (62 legit, 55 phish, 63 bec) "
                "from a synthetic 3-class split. Furthermore, the synthetic 3-class split contained template duplication leakage (* 15, * 20, * 50). "
                "This rigorous evaluation resolves the discrepancy by separating benchmarks, eliminating template leakage, and reporting exact sample counts."
            ),
            "reconciliation": {
                "multiclass_test_samples": len(clean_test_samples),
                "binary_cross_source_samples": len(trec7_combined)
            }
        },
        "multiclass_held_out_benchmark": {
            "dataset_split": "clean_test.json (Deduplicated, zero-leakage)",
            "sample_count": len(clean_test_samples),
            "class_distribution": {
                "legitimate": int(sum(1 for y in y_true_mc if y == "legitimate")),
                "phishing": int(sum(1 for y in y_true_mc if y == "phishing")),
                "bec": int(sum(1 for y in y_true_mc if y == "bec"))
            },
            "overall_metrics": {
                "accuracy": round(float(acc_mc), 4),
                "macro_precision": round(float(macro_p_mc), 4),
                "macro_recall": round(float(macro_r_mc), 4),
                "macro_f1": round(float(macro_f1_mc), 4),
                "weighted_f1": round(float(weighted_f1_mc), 4),
                "false_positive_rate_on_legitimate": {
                    "rate": round(float(legit_fpr), 4),
                    "numerator_false_positives": legit_fp,
                    "denominator_total_legitimate": legit_total
                },
                "phishing_recall": per_class_mc["phishing"]["recall"],
                "bec_recall": per_class_mc["bec"]["recall"]
            },
            "per_class_breakdown": per_class_mc,
            "confusion_matrix": {
                "classes_order": CLASSES,
                "matrix": cm_mc
            },
            "calibration_metrics": {
                "brier_score": brier_mc,
                "expected_calibration_error_ece": ece_mc,
                "note": "Probabilities are direct softmax outputs from DistilBERT sequence classification head."
            },
            "cpu_inference_latency_ms": {
                "sample_count": len(latencies_mc),
                "warmup_runs": 5,
                "mean": round(float(np.mean(latencies_mc)), 2),
                "median": round(float(np.median(latencies_mc)), 2),
                "p95": round(float(np.percentile(latencies_mc, 95)), 2),
                "min": round(float(np.min(latencies_mc)), 2),
                "max": round(float(np.max(latencies_mc)), 2)
            }
        },
        "binary_cross_source_benchmark": {
            "dataset": "MeAJOR v2.0 trec7 (Zero overlap with trec5 training corpus)",
            "sample_count": len(trec7_combined),
            "class_distribution": {"benign_0": 500, "phishing_1": 500},
            "metrics": {
                "accuracy": round(float(acc_bin), 4),
                "precision": round(float(prec_bin), 4),
                "recall": round(float(rec_bin), 4),
                "f1_score": round(float(f1_bin), 4),
                "pr_auc": round(float(pr_auc_bin), 4),
                "false_positive_rate_on_legitimate": {
                    "rate": round(float(fpr_bin), 4),
                    "numerator_fp": fp_b,
                    "denominator_tn_plus_fp": tn_b + fp_b
                },
                "confusion_matrix": {
                    "tn": tn_b, "fp": fp_b, "fn": fn_b, "tp": tp_b
                }
            },
            "cpu_inference_latency_ms": {
                "mean": round(float(np.mean(latencies_bin)), 2),
                "median": round(float(np.median(latencies_bin)), 2),
                "p95": round(float(np.percentile(latencies_bin, 95)), 2)
            }
        }
    }

    with open(METRICS_JSON_PATH, "w", encoding="utf-8") as f:
        json.dump(metrics_report, f, indent=2)
    print(f"Saved evaluation metrics to: {METRICS_JSON_PATH}")

if __name__ == "__main__":
    run_evaluation()
