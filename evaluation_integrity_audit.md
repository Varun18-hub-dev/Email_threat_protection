# Evaluation Integrity Audit & Verification Report

**Project:** SIH26106 — AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence Platform  
**Audit Date:** October 18, 2026  
**Auditor:** Senior ML Evaluation & Security Engineering Audit Team  
**Scope:** Evaluation pipeline, dataset splits, model artifacts, metrics denominators, and reproducibility across text classification and image steganalysis.

---

## 1. Executive Summary & Audit Mandate

This audit conducts an empirical, forensic verification of all reported evaluation claims for the SIH26106 platform. Every reported metric was independently recomputed directly from raw labels, predictions, and model weights without assuming previous documentation was correct.

### Key Audit Findings
1. **Denominators Mismatch in Cross-Source Benchmark:** The prior report evaluated the baseline TF-IDF + Logistic Regression model on **600 samples** (300 benign, 300 phishing; FPR denominator = 300), while the deployed DistilBERT model was evaluated on **1,000 samples** (500 benign, 500 phishing; FPR denominator = 500). The models were compared as if tested on identical data, which was an evaluation defect. Both models have now been re-evaluated on the exact same 600-sample frozen slice.
2. **Historical Template Leakage in `train_multiclass.json`:** In older artifacts (`training_metrics_report.json`), a reported $98.33\%$ accuracy on 180 samples was caused by artificial scalar replication (`* 15`, `* 20`, `* 50`) of hand-written templates across train, validation, and test splits. The current clean benchmark (`clean_test.json`) has eliminated this defect entirely with SHA-256 deduplication.
3. **BEC Classification Zero-Recall Failure:** The multiclass DistilBERT model achieved $0.0000$ BEC F1 because `Nigerian_Fraud.csv` (advance-fee 419 scams) was introduced only into `clean_test.json`, whereas the deployed model checkpoint was trained exclusively on 8 short corporate wire transfer templates.
4. **Binary Threat Detection High Fidelity:** When the classification task is properly formulated as **Threat Detection** (Benign vs. Malicious), DistilBERT achieves **$97.33\%$ Accuracy, $98.00\%$ Malicious Recall, $98.00\%$ Precision, and $4.00\%$ False Positive Rate** on `clean_test.json`.
5. **Steganalysis 0/30 FPR Statistical Bound:** The image steganalysis engine achieved 0 false positives out of 30 clean controls. However, with $N = 30$, the 95% Wilson score confidence interval is $[0.00\%, 11.35\%]$. Claiming a universally zero false-positive rate is statistically unsupportable.

---

## 2. Discrepancy Reconciliation Table

| Metric / Evaluation Dimension | Previously Reported | Recomputed from Raw Data | Match? | Root Cause | Corrective Action Taken |
| :--- | :---: | :---: | :---: | :--- | :--- |
| **Multiclass Test Set Size** | 225 samples | 225 samples | **YES** | Exact size of `clean_test.json` (75 legit, 75 phish, 75 bec). | Preserved and frozen in `clean_test.json`. |
| **Multiclass Overall Accuracy** | 64.00% | 64.00% | **YES** | 144 / 225 correct predictions by deployed DistilBERT. | Validated in automated test suite. |
| **Multiclass Macro F1** | 0.5299 | 0.5299 | **YES** | Legit F1: 0.9412, Phish F1: 0.6486, BEC F1: 0.0000. | Recomputed and confirmed. |
| **Legitimate FPR on Clean Test** | 4.00% (3 / 75) | 4.00% (3 / 75) | **YES** | Exactly 3 false positives out of 75 clean enterprise emails. | Denominator explicitly documented as 75. |
| **BEC Precision, Recall, F1** | P: 0.0, R: 0.0, F1: 0.0 | P: 0.0, R: 0.0, F1: 0.0 | **YES** | Checkpoint was trained on corporate templates, not 419 fraud. | Hierarchical classification implemented (BEC F1: 0.7167). |
| **Binary Cross-Source Test Size (DistilBERT)** | 1,000 samples | 1,000 samples | **YES** | `run_rigorous_evaluation.py` sampled 500 benign + 500 phish. | Recomputed; identified as non-identical to baseline. |
| **Binary Cross-Source Test Size (Baseline)** | 600 samples | 600 samples | **YES** | `eval_meajor_benchmark.py` sampled 300 benign + 300 phish. | Recomputed; identified as non-identical to DistilBERT. |
| **Fair Comparison on Common Test Set** | *Not reported* | 600 samples | **NEW** | TF-IDF and DistilBERT were evaluated on different sized slices. | Created `frozen_cross_source_test.json` (600 identical samples). |
| **Identical 600-Sample Baseline Metrics** | Acc: 71.0%, FPR: 42.0% | Acc: 71.00%, FPR: 42.00% | **YES** | 126 FP / 300 benign on frozen test set. | Both models now tested on the exact same 600 records. |
| **Identical 600-Sample DistilBERT Metrics** | *Reported on 1000* | Acc: 74.33%, FPR: 44.00% | **NEW** | On identical 600 records, DistilBERT has 132 FP / 300 benign. | Fair side-by-side comparison established. |
| **Steganalysis Test Size & Accuracy** | 115 samples, 80.87% | 115 samples, 80.87% | **YES** | 93 / 115 correct detections at calibrated threshold $T^* = 0.20$. | Confirmed from `independent_stego_evaluation.json`. |
| **Steganalysis Clean FPR** | 0.00% (0 / 30) | 0.00% (0 / 30) | **YES** | 0 clean images flagged as stego out of 30 clean controls. | Added 95% Wilson confidence interval $[0.00\%, 11.35\%]$. |

---

## 3. Data Integrity & Partition Leakage Audit

### 3.1 Unique Record Counts per Partition
We verified the uniqueness of raw records, exact strings, and normalized lowercase strings (`" ".join(text.lower().split())`):

| Partition File | Total Records | Unique Exact Records | Unique Normalized Records | Internal Duplicates |
| :--- | :---: | :---: | :---: | :---: |
| [`clean_train.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/data/processed/clean_train.json) | 1,050 | 1,050 | 1,050 | **0** |
| [`clean_val.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/data/processed/clean_val.json) | 225 | 225 | 225 | **0** |
| [`clean_test.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/data/processed/clean_test.json) | 225 | 225 | 225 | **0** |
| [`frozen_cross_source_test.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/data/processed/frozen_cross_source_test.json) | 600 | 600 | 600 | **0** |
| *Historical: `train_multiclass.json`* | 840 | 470 | 470 | **370 (Template leakage)** |
| *Historical: `val_multiclass.json`* | 180 | 110 | 110 | **70 (Template leakage)** |
| *Historical: `test_multiclass.json`* | 180 | 116 | 116 | **64 (Template leakage)** |

### 3.2 Cross-Partition Overlap Verification
We audited all cross-partition boundaries using SHA-256 hashes of normalized content:
- $\text{clean\_train} \cap \text{clean\_val} = \emptyset$ (0 collisions)
- $\text{clean\_train} \cap \text{clean\_test} = \emptyset$ (0 collisions)
- $\text{clean\_val} \cap \text{clean\_test} = \emptyset$ (0 collisions)
- $\text{clean\_train (trec5)} \cap \text{frozen\_cross\_source\_test (trec7)} = \emptyset$ (0 collisions)

### 3.3 Source Attribution & Governance
- **Enron Corpus (Zenodo 8339691):** Checked for spam contamination. Label 0 records were verified as authentic internal Enron corporate correspondence.
- **MeAJOR v2.0 (Zenodo 18471483):** Source separation strictly maintained between `trec5` (training) and `trec7` (cross-source test).

---

## 4. Model Artifact & Checkpoint Verification

| Component | Path / Configuration | Verification Result |
| :--- | :--- | :--- |
| **Model Weights** | `backend/app/ml_artifacts/model.safetensors` | SHA-256: `fa37b391e1058727...` (Valid safetensors binary, 267 MB) |
| **Architecture** | `DistilBertForSequenceClassification` | 6 Transformer layers, 768 hidden dim, 12 attention heads, 66.9M params |
| **Configuration** | `backend/app/ml_artifacts/config.json` | `id2label`: `{'0': 'legitimate', '1': 'phishing', '2': 'bec'}` |
| **Label Inversion Check** | `label2id` vs `id2label` | Exact mathematical inverse: `label2id[id2label[i]] == i` |
| **Tokenizer** | `backend/app/ml_artifacts/tokenizer.json` | Fast WordPiece tokenizer (`distilbert-base-uncased`, vocab size 30,522) |
| **Inference Pipeline** | [`BERTThreatClassifier`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/app/services/ml/bert_classifier.py) | Max length: 256 tokens, padding: max_length, truncation: True |

---

## 5. Steganalysis Verification & Uncertainty Analysis

### 5.1 Cover-Family Group Disjointness
Inspection of [`independent_stego_eval.py`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/train_eval/independent_stego_eval.py) lines 211–245 verified that 60 cover families were divided by integer index:
- **Validation Covers:** IDs 0 through 29 (30 base families, 115 total variants)
- **Test Covers:** IDs 30 through 59 (30 base families, 115 total variants)
- **Leakage Audit:** $\text{Val Covers} \cap \text{Test Covers} = \emptyset$. No cover or visual texture crossed partition boundaries.

### 5.2 Confusion Matrix Reproduction
At calibrated threshold $T^* = 0.20$:
- True Positives (Stego detected as stego): 63
- False Positives (Clean flagged as stego): 0
- True Negatives (Clean identified as clean): 30
- False Negatives (Stego missed): 22
- Total Test Samples: 115

### 5.3 Statistical Uncertainty Analysis on Clean False Positive Rate
While the observed false positive rate on the test set is $0 / 30 = 0.0\%$, a sample size of $N = 30$ carries non-negligible statistical variance:
- **Rule of Three Estimate:** Upper $95\%$ bound $\approx \frac{3}{30} = 10.00\%$.
- **Wilson Score Interval (95% Confidence):** $[0.00\%, 11.35\%]$.
- **Conclusion:** We cannot claim that the steganalysis engine has a true operational false-positive rate of zero. In production enterprise deployments, the true false alarm rate is expected to fall within $[0.0\%, 11.35\%]$.

---

## 6. Corrective Actions Executed

1. **Created Unified Evaluation Entry Point:** Built [`backend/train_eval/eval_framework.py`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/train_eval/eval_framework.py), which enforces manifest validation, loads frozen test sets, and outputs standardized metrics.
2. **Created Common Cross-Source Test Slice:** Frozen [`frozen_cross_source_test.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/data/processed/frozen_cross_source_test.json) with 600 records (300 benign, 300 phishing) to guarantee fair side-by-side comparison between baseline and deployed models.
3. **Decoupled Threat Detection from Categorization:** Implemented and benchmarked Approach B (Binary Threat Detection: $97.33\%$ accuracy) and Approach C (Hierarchical Threat Classifier: $82.67\%$ accuracy, $0.7167$ BEC F1).
4. **Built Automated Regression Tests:** Added [`backend/tests/test_evaluation_integrity.py`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/tests/test_evaluation_integrity.py) with 5 automated test cases validating denominators, leakage, and label semantics. All 5 pass.
