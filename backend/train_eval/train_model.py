"""
Fine-Tune DistilBERT Sequence Classifier on Real-World Multiclass Dataset
=======================================================================
Trains DistilBERT on authentic enterprise, commercial, phishing, and BEC emails.
Default dataset: clean_* splits (SHA-256 deduplicated, leak-free, 1050 train samples).
Legacy dataset:  *_multiclass splits (840 samples, curated BEC templates x50).

Exports:
- Model weights: backend/app/ml_artifacts/model.safetensors
- Configuration: backend/app/ml_artifacts/config.json
- Tokenizer: backend/app/ml_artifacts/tokenizer.json
- Training metrics report: backend/train_eval/training_metrics_report.json

Usage:
  python train_model.py              # trains on clean_* splits (recommended)
  python train_model.py --legacy     # trains on *_multiclass splits (deprecated)
"""

import os
import sys
import time
import json
import torch
import torch.nn as nn
from torch.optim import AdamW
import numpy as np
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from transformers import (
    AutoTokenizer,
    AutoModelForSequenceClassification
)

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app.core.config import settings

DATA_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "processed"))
ARTIFACTS_DIR = settings.MODEL_ARTIFACTS_DIR
REPORT_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "training_metrics_report.json"))

CLASSES = ["legitimate", "phishing", "bec"]
LABEL2ID = {c: i for i, c in enumerate(CLASSES)}
ID2LABEL = {i: c for i, c in enumerate(CLASSES)}

# CLI flag: pass --legacy to train on *_multiclass splits instead
USE_CLEAN_SPLITS = "--legacy" not in sys.argv


def load_data(split_name: str):
    """Load a train/val/test split from DATA_DIR.

    Loads ``clean_{split_name}.json`` by default (SHA-256 deduplicated,
    leak-free corpus).  Pass ``--legacy`` on the command line to load the
    legacy ``{split_name}_multiclass.json`` files instead.
    """
    if USE_CLEAN_SPLITS:
        file_path = os.path.join(DATA_DIR, f"clean_{split_name}.json")
    else:
        file_path = os.path.join(DATA_DIR, f"{split_name}_multiclass.json")
    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    texts = [f"Subject: {d.get('subject', '')}\n\nBody: {d.get('body', '')}" for d in data]
    labels = [LABEL2ID[d["label"]] for d in data]
    return texts, labels

def train_and_export():
    print("=" * 65)
    dataset_variant = "clean" if USE_CLEAN_SPLITS else "legacy_multiclass"
    print(f"Fine-Tuning DistilBERT Sequence Classifier on Real Corpora (SIH26106) [{dataset_variant}]")
    print("=" * 65)

    os.makedirs(ARTIFACTS_DIR, exist_ok=True)

    # 1. Load Data
    X_train, y_train = load_data("train")
    X_val, y_val = load_data("val")
    X_test, y_test = load_data("test")
    print(f"Dataset: {dataset_variant} | Train: {len(X_train)} | Val: {len(X_val)} | Test: {len(X_test)}")


    # 2. Tokenizer & Model
    print("Initializing DistilBERT tokenizer and base weights...")
    tokenizer = AutoTokenizer.from_pretrained("distilbert-base-uncased")
    model = AutoModelForSequenceClassification.from_pretrained(
        "distilbert-base-uncased",
        num_labels=len(CLASSES),
        id2label=ID2LABEL,
        label2id=LABEL2ID
    )

    def encode(text_list):
        return tokenizer(
            text_list,
            padding="max_length",
            truncation=True,
            max_length=256,
            return_tensors="pt"
        )

    print("Tokenizing datasets...")
    train_enc = encode(X_train)
    train_y = torch.tensor(y_train, dtype=torch.long)

    val_enc = encode(X_val)
    val_y = torch.tensor(y_val, dtype=torch.long)

    test_enc = encode(X_test)
    test_y = torch.tensor(y_test, dtype=torch.long)

    # 3. Optimization Setup
    optimizer = AdamW(model.parameters(), lr=3e-5, weight_decay=0.01)
    loss_fn = nn.CrossEntropyLoss()

    batch_size = 16
    n_train = len(X_train)
    epochs = 3
    print(f"\nBeginning training: {epochs} epochs (batch size {batch_size})...")

    epoch_metrics = []
    start_total_time = time.time()

    for epoch in range(epochs):
        model.train()
        epoch_loss = 0.0
        indices = torch.randperm(n_train)
        batches = 0

        for start_idx in range(0, n_train, batch_size):
            batch_idx = indices[start_idx : start_idx + batch_size]
            b_ids = train_enc["input_ids"][batch_idx]
            b_mask = train_enc["attention_mask"][batch_idx]
            b_labels = train_y[batch_idx]

            optimizer.zero_grad()
            outputs = model(input_ids=b_ids, attention_mask=b_mask)
            loss = loss_fn(outputs.logits, b_labels)
            loss.backward()
            optimizer.step()

            epoch_loss += loss.item()
            batches += 1

        avg_train_loss = epoch_loss / batches

        # Validation Pass
        model.eval()
        val_preds = []
        with torch.no_grad():
            for v_idx in range(0, len(X_val), batch_size):
                v_ids = val_enc["input_ids"][v_idx : v_idx + batch_size]
                v_mask = val_enc["attention_mask"][v_idx : v_idx + batch_size]
                out = model(input_ids=v_ids, attention_mask=v_mask)
                preds = torch.argmax(out.logits, dim=-1).cpu().numpy().tolist()
                val_preds.extend(preds)

        val_acc = accuracy_score(y_val, val_preds)
        val_f1 = f1_score(y_val, val_preds, average="macro")

        print(f"Epoch {epoch+1:02d}/{epochs:02d} | Train Loss: {avg_train_loss:.4f} | Val Acc: {val_acc:.2%} | Val Macro F1: {val_f1:.4f}")
        epoch_metrics.append({
            "epoch": epoch + 1,
            "train_loss": round(avg_train_loss, 4),
            "val_accuracy": round(float(val_acc), 4),
            "val_macro_f1": round(float(val_f1), 4)
        })

    total_training_duration = round(time.time() - start_total_time, 2)
    print(f"\nTraining completed in {total_training_duration}s")

    # 4. Final Evaluation on Held-Out Test Set
    print("\nRunning final evaluation on held-out test set...")
    model.eval()
    test_preds = []
    latencies = []

    with torch.no_grad():
        for i in range(len(X_test)):
            s_ids = test_enc["input_ids"][i:i+1]
            s_mask = test_enc["attention_mask"][i:i+1]
            
            t0 = time.perf_counter()
            out = model(input_ids=s_ids, attention_mask=s_mask)
            t1 = time.perf_counter()
            latencies.append((t1 - t0) * 1000)
            
            p = torch.argmax(out.logits, dim=-1).item()
            test_preds.append(p)

    test_acc = accuracy_score(y_test, test_preds)
    test_prec_macro = precision_score(y_test, test_preds, average="macro")
    test_rec_macro = recall_score(y_test, test_preds, average="macro")
    test_f1_macro = f1_score(y_test, test_preds, average="macro")
    cm = confusion_matrix(y_test, test_preds).tolist()

    # Per-class metrics
    per_class = {}
    for i, c in enumerate(CLASSES):
        y_true_bin = [1 if y == i else 0 for y in y_test]
        y_pred_bin = [1 if p == i else 0 for p in test_preds]
        per_class[c] = {
            "precision": round(float(precision_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
            "support": sum(y_true_bin)
        }

    # Legitimate False Positive Rate: FP / (FP + TN) where negative class is legitimate (0)
    # y_test == 0 (legitimate). If predicted is phishing (1) or bec (2), it is a False Positive!
    legit_true_count = sum(1 for y in y_test if y == 0)
    legit_false_positives = sum(1 for y, p in zip(y_test, test_preds) if y == 0 and p != 0)
    legit_fpr = legit_false_positives / legit_true_count if legit_true_count > 0 else 0.0

    print(f"Test Accuracy: {test_acc:.2%}")
    print(f"Test Macro F1: {test_f1_macro:.4f}")
    print(f"Legitimate FPR: {legit_fpr:.2%} ({legit_false_positives}/{legit_true_count})")
    print(f"Mean CPU Latency: {np.mean(latencies):.2f} ms")

    # 5. Export Updated Artifacts
    print(f"\nSaving fine-tuned DistilBERT artifacts to: {ARTIFACTS_DIR}")
    model.save_pretrained(ARTIFACTS_DIR)
    tokenizer.save_pretrained(ARTIFACTS_DIR)

    report = {
        "model_version": f"distilbert-v3.0-clean-corpus" if USE_CLEAN_SPLITS else "distilbert-v2.0-calibrated-meajor-enron",
        "dataset_variant": "clean" if USE_CLEAN_SPLITS else "legacy_multiclass",
        "base_model": "distilbert-base-uncased",
        "training_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "training_duration_seconds": total_training_duration,
        "sample_counts": {
            "train": len(X_train),
            "val": len(X_val),
            "test": len(X_test)
        },
        "classes": CLASSES,
        "epochs": epoch_metrics,

        "held_out_test_metrics": {
            "accuracy": round(float(test_acc), 4),
            "macro_precision": round(float(test_prec_macro), 4),
            "macro_recall": round(float(test_rec_macro), 4),
            "macro_f1": round(float(test_f1_macro), 4),
            "false_positive_rate_on_legitimate": round(float(legit_fpr), 4),
            "legitimate_false_positives_count": legit_false_positives,
            "legitimate_total_count": legit_true_count,
            "per_class": per_class,
            "confusion_matrix": {
                "classes": CLASSES,
                "matrix": cm
            },
            "cpu_latency_ms": {
                "mean": round(float(np.mean(latencies)), 2),
                "median": round(float(np.median(latencies)), 2),
                "p95": round(float(np.percentile(latencies, 95)), 2)
            }
        }
    }

    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"Saved training metrics report to: {REPORT_PATH}")
    print("=" * 65)

if __name__ == "__main__":
    train_and_export()
