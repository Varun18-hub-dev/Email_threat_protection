"""
MeAJOR Benchmark & Model Comparison
===================================
Conducts leak-free evaluation on MeAJOR v2.0 (Zenodo 18471483):
- Cross-source evaluation: Trains on trec5 split, evaluates on isolated trec7 cross-source benchmark.
- Compares:
  1. Baseline TF-IDF + Logistic Regression (calibrated scikit-learn pipeline)
  2. Current DistilBERT classifier (backend/app/ml_artifacts)
- Measures:
  - Accuracy, Precision, Recall, F1, PR-AUC, Confusion Matrix
  - Legitimate False Positive Rate (FPR) = FP / (FP + TN)
  - Inference latency (mean & median)
"""

import os
import sys
import time
import json
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, average_precision_score
)

# Ensure backend in path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app.services.ml.bert_classifier import BERTThreatClassifier

PARQUET_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "raw", "meajor_cleaned_preprocessed.parquet.gzip"))
BENCHMARK_REPORT_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "meajor_model_comparison.json"))

def load_and_split_data(sample_train=5000, sample_test=1000, seed=42):
    print(f"Loading MeAJOR dataset from {PARQUET_PATH}...")
    df = pd.read_parquet(PARQUET_PATH)
    
    # Clean nulls
    df = df.dropna(subset=["body", "label", "source"]).copy()
    df["label"] = df["label"].astype(int)
    df["text"] = df["subject"].fillna("") + " " + df["body"].fillna("")
    
    # Source separation: Train from trec5, Cross-source Test from trec7
    df_train_source = df[df["source"] == "trec5"]
    df_test_source = df[df["source"] == "trec7"]
    
    # Balanced sampling for training
    train_benign = df_train_source[df_train_source["label"] == 0].sample(n=min(sample_train // 2, len(df_train_source[df_train_source["label"] == 0])), random_state=seed)
    train_phish = df_train_source[df_train_source["label"] == 1].sample(n=min(sample_train // 2, len(df_train_source[df_train_source["label"] == 1])), random_state=seed)
    train_df = pd.concat([train_benign, train_phish]).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    
    # Balanced sampling for isolated cross-source test
    test_benign = df_test_source[df_test_source["label"] == 0].sample(n=min(sample_test // 2, len(df_test_source[df_test_source["label"] == 0])), random_state=seed)
    test_phish = df_test_source[df_test_source["label"] == 1].sample(n=min(sample_test // 2, len(df_test_source[df_test_source["label"] == 1])), random_state=seed)
    test_df = pd.concat([test_benign, test_phish]).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    
    print(f"Train set (trec5): {len(train_df)} samples (Benign: {sum(train_df['label']==0)}, Phishing: {sum(train_df['label']==1)})")
    print(f"Cross-source Test set (trec7): {len(test_df)} samples (Benign: {sum(test_df['label']==0)}, Phishing: {sum(test_df['label']==1)})")
    return train_df, test_df

def evaluate_predictions(y_true, y_pred, y_probs, latency_list):
    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred, zero_division=0)
    rec = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    pr_auc = average_precision_score(y_true, y_probs) if y_probs is not None else 0.0
    cm = confusion_matrix(y_true, y_pred).tolist()
    
    # cm: [[TN, FP], [FN, TP]]
    tn, fp = cm[0][0], cm[0][1]
    fn, tp = cm[1][0], cm[1][1]
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    
    return {
        "accuracy": round(float(acc), 4),
        "precision": round(float(prec), 4),
        "recall": round(float(rec), 4),
        "f1_score": round(float(f1), 4),
        "pr_auc": round(float(pr_auc), 4),
        "false_positive_rate_on_legitimate": round(float(fpr), 4),
        "confusion_matrix": {
            "tn": tn, "fp": fp, "fn": fn, "tp": tp
        },
        "latency_ms": {
            "mean": round(float(np.mean(latency_list)), 2),
            "median": round(float(np.median(latency_list)), 2),
            "p95": round(float(np.percentile(latency_list, 95)), 2)
        }
    }

def main():
    train_df, test_df = load_and_split_data(sample_train=4000, sample_test=600, seed=42)
    
    # -------------------------------------------------------------
    # 1. Baseline: TF-IDF + Logistic Regression
    # -------------------------------------------------------------
    print("\n--- Training TF-IDF + Logistic Regression Baseline ---")
    t0 = time.time()
    vectorizer = TfidfVectorizer(max_features=5000, stop_words="english", ngram_range=(1, 2))
    X_train = vectorizer.fit_transform(train_df["text"])
    y_train = train_df["label"].values
    
    clf_lr = LogisticRegression(max_iter=500, random_state=42)
    clf_lr.fit(X_train, y_train)
    print(f"Trained Logistic Regression in {time.time() - t0:.2f}s")
    
    # Inference on Test set
    X_test = vectorizer.transform(test_df["text"])
    lr_latencies = []
    lr_preds = []
    lr_probs = []
    for i in range(len(test_df)):
        sub_x = X_test[i:i+1]
        start = time.time()
        p = clf_lr.predict(sub_x)[0]
        prob = clf_lr.predict_proba(sub_x)[0][1]
        lr_latencies.append((time.time() - start) * 1000)
        lr_preds.append(int(p))
        lr_probs.append(float(prob))
        
    lr_metrics = evaluate_predictions(test_df["label"].values, lr_preds, lr_probs, lr_latencies)
    print("\n[TF-IDF + Logistic Regression Metrics]:")
    print(json.dumps(lr_metrics, indent=2))
    
    # -------------------------------------------------------------
    # 2. Existing Fine-Tuned DistilBERT Classifier
    # -------------------------------------------------------------
    print("\n--- Evaluating Existing Fine-Tuned DistilBERT Classifier ---")
    bert = BERTThreatClassifier.get_instance()
    print(f"Model loaded: {bert.is_loaded}, Version: {bert.model_version}")
    
    bert_latencies = []
    bert_preds = []
    bert_probs = []
    
    for _, row in test_df.iterrows():
        subj = str(row["subject"])
        body = str(row["body"])
        start = time.time()
        res = bert.predict(subj, body)
        bert_latencies.append((time.time() - start) * 1000)
        
        # Binary mapping: label in ['phishing', 'bec'] -> 1 (malicious), 'legitimate' -> 0 (benign)
        pred_bin = 1 if res["predicted_label"] in ["phishing", "bec"] else 0
        phish_prob = res["probabilities"].get("phishing", 0.0) + res["probabilities"].get("bec", 0.0)
        
        bert_preds.append(pred_bin)
        bert_probs.append(phish_prob)
        
    bert_metrics = evaluate_predictions(test_df["label"].values, bert_preds, bert_probs, bert_latencies)
    print("\n[Existing DistilBERT Metrics]:")
    print(json.dumps(bert_metrics, indent=2))
    
    comparison = {
        "evaluation_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dataset": "MeAJOR v2.0 (Zenodo 18471483)",
        "split_method": "Cross-Source Leak-Free (Train: trec5, Test: trec7)",
        "test_sample_count": len(test_df),
        "test_class_distribution": {
            "benign_0": int(sum(test_df["label"] == 0)),
            "phishing_1": int(sum(test_df["label"] == 1))
        },
        "models": {
            "tfidf_logistic_regression": lr_metrics,
            "existing_distilbert": bert_metrics
        }
    }
    
    with open(BENCHMARK_REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(comparison, f, indent=2)
    print(f"\nModel comparison report written to {BENCHMARK_REPORT_PATH}")

if __name__ == "__main__":
    main()
