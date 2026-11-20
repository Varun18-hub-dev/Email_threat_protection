import os
import sys
import time
import json
import psutil
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    precision_recall_fscore_support,
    confusion_matrix,
    precision_recall_curve,
    auc
)
from sklearn.preprocessing import label_binarize

# Add backend directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.services.ml.bert_classifier import BERTThreatClassifier
from train_eval.dataset_loader import ThreatDatasetLoader

def run_evaluation():
    print("=" * 65)
    print("SIH26106 Email Threat Detection: ML Model Evaluation Pipeline")
    print("=" * 65)

    # 1. Load Dataset
    raw_data = ThreatDatasetLoader.get_dataset()
    print(f"Total dataset samples: {len(raw_data)}")
    
    classes = ["legitimate", "phishing", "bec"]
    X = [f"{d['subject']} {d['body']}" for d in raw_data]
    y = [d["label"] for d in raw_data]

    # 2. Stratified Train / Held-Out Test Split (80 / 20)
    X_train, X_test, y_train, y_test = train_test_split(
        raw_data, y, test_size=0.20, random_state=42, stratify=y
    )
    print(f"Training set: {len(X_train)} samples | Held-out test set: {len(X_test)} samples")
    print(f"Test set label distribution: { {k: y_test.count(k) for k in classes} }")

    # 3. Initialize Model
    classifier = BERTThreatClassifier.get_instance()
    print(f"Model version: {classifier.model_version}")

    # 4. Measure Inference on Held-Out Test Set
    latencies = []
    y_pred = []
    y_probs = []

    for item in X_test:
        t0 = time.perf_counter()
        res = classifier.predict(item["subject"], item["body"])
        t1 = time.perf_counter()
        latencies.append((t1 - t0) * 1000)

        y_pred.append(res["predicted_label"])
        probs_dict = res["probabilities"]
        # Ordered probabilities vector
        y_probs.append([probs_dict.get(c, 0.0) for c in classes])

    y_probs = np.array(y_probs)

    # 5. Precision, Recall, F1
    precision, recall, f1, support = precision_recall_fscore_support(
        y_test, y_pred, labels=classes, zero_division=0
    )
    p_macro, r_macro, f1_macro, _ = precision_recall_fscore_support(
        y_test, y_pred, average="macro", zero_division=0
    )
    p_weighted, r_weighted, f1_weighted, _ = precision_recall_fscore_support(
        y_test, y_pred, average="weighted", zero_division=0
    )

    # 6. Confusion Matrix
    cm = confusion_matrix(y_test, y_pred, labels=classes)

    # 7. False Positive Rate (FPR) for Legitimate class (classified as phish/bec)
    # Legitimate index = 0
    legit_total = sum(1 for y_true in y_test if y_true == "legitimate")
    legit_fp = sum(1 for y_true, pred in zip(y_test, y_pred) if y_true == "legitimate" and pred != "legitimate")
    fpr = legit_fp / legit_total if legit_total > 0 else 0.0

    # 8. PR-AUC (Multi-class One-vs-Rest)
    y_test_bin = label_binarize(y_test, classes=classes)
    pr_auc_scores = {}
    for i, c in enumerate(classes):
        if np.sum(y_test_bin[:, i]) > 0:
            p_curve, r_curve, _ = precision_recall_curve(y_test_bin[:, i], y_probs[:, i])
            pr_auc_scores[c] = round(float(auc(r_curve, p_curve)), 4)
        else:
            pr_auc_scores[c] = 1.0
    mean_pr_auc = round(float(np.mean(list(pr_auc_scores.values()))), 4)

    # 9. Resource Usage & Latency
    process = psutil.Process()
    mem_mb = round(process.memory_info().rss / (1024 * 1024), 2)
    avg_latency_ms = round(float(np.mean(latencies)), 2)
    p95_latency_ms = round(float(np.percentile(latencies, 95)), 2)

    # 10. Compile Report
    report = {
        "model_version": classifier.model_version,
        "is_fallback": classifier.is_loaded is False,
        "test_samples_count": len(y_test),
        "classes": classes,
        "macro_metrics": {
            "precision": round(float(p_macro), 4),
            "recall": round(float(r_macro), 4),
            "f1_score": round(float(f1_macro), 4),
            "pr_auc": mean_pr_auc
        },
        "weighted_metrics": {
            "precision": round(float(p_weighted), 4),
            "recall": round(float(r_weighted), 4),
            "f1_score": round(float(f1_weighted), 4)
        },
        "per_class_metrics": {
            classes[i]: {
                "precision": round(float(precision[i]), 4),
                "recall": round(float(recall[i]), 4),
                "f1_score": round(float(f1[i]), 4),
                "support": int(support[i]),
                "pr_auc": pr_auc_scores.get(classes[i], 0.0)
            }
            for i in range(len(classes))
        },
        "confusion_matrix": {
            "labels": classes,
            "matrix": cm.tolist()
        },
        "false_positive_rate": round(fpr, 4),
        "inference_latency": {
            "mean_ms": avg_latency_ms,
            "p95_ms": p95_latency_ms
        },
        "resource_footprint": {
            "memory_usage_mb": mem_mb,
            "device": "cpu"
        }
    }

    # Save to JSON
    report_path = os.path.join(os.path.dirname(__file__), "evaluation_report.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("\n--- Model Evaluation Summary ---")
    print(f"Macro F1-Score:    {report['macro_metrics']['f1_score']:.4f}")
    print(f"Macro Precision:   {report['macro_metrics']['precision']:.4f}")
    print(f"Macro Recall:      {report['macro_metrics']['recall']:.4f}")
    print(f"Mean PR-AUC:       {report['macro_metrics']['pr_auc']:.4f}")
    print(f"False Positive Rt: {report['false_positive_rate']:.2%}")
    print(f"Average Latency:   {report['inference_latency']['mean_ms']} ms/email")
    print(f"Memory Footprint:  {report['resource_footprint']['memory_usage_mb']} MB")
    print(f"\nReport successfully saved to: {report_path}")
    print("=" * 65)
    return report

if __name__ == "__main__":
    run_evaluation()
