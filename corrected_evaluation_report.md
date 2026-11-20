# Corrected Email Threat Detection & Forensic Intelligence Evaluation Report

**Project:** SIH26106 — AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence Platform  
**Report Version:** 2.0 (Post-Integrity Audit & Denominator Correction)  
**Evaluation Date:** October 18, 2026  
**Evaluator:** Senior ML Evaluation & Security Engineering Team  
**Evaluation Engine:** [`backend/train_eval/eval_framework.py`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/train_eval/eval_framework.py)  

---

## 1. Overview & Reconciled Evaluation Design

This report supersedes all prior evaluation documents. In accordance with Phase 7 integrity directives, this evaluation:
1. Reconciles all class-specific supports and confusion matrix denominators.
2. Compares models on **identical, frozen eligible test sets** ([`clean_test.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/data/processed/clean_test.json) for multiclass/threat detection; [`frozen_cross_source_test.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/data/processed/frozen_cross_source_test.json) for cross-source binary).
3. Separates **Threat Detection** (Is the email malicious?) from **Threat Categorization** (Is the attack phishing, BEC, or another vector?).
4. Derives operational thresholds strictly from held-out validation data ([`clean_val.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/data/processed/clean_val.json)).
5. Accurately reports statistical confidence intervals on image steganalysis.

---

## 2. Benchmark 1: Held-Out Threat Benchmark (`clean_test.json`, 225 Samples)

Evaluated across four distinct classification paradigms on the exact same 225 test records (75 legitimate, 75 phishing, 75 BEC):

### 2.1 Multi-Approach Comparison Table
| Classification Approach | Accuracy | Macro F1 | Weighted F1 | Legitimate FPR (Denominator: 75) | Phishing Recall | BEC Recall | Mean CPU Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Approach A: Current Multiclass DistilBERT** | $64.00\%$ | $0.5299$ | $0.5299$ | **$4.00\%$** ($3 / 75$) | $96.00\%$ ($72 / 75$) | $0.00\%$ ($0 / 75$) | $368.5\text{ ms}$ |
| **Approach B: Binary Threat Detection** | **97.33%** | **0.9702** | **0.9733** | **$4.00\%$** ($3 / 75$) | $98.00\%$ ($147 / 150$) | $98.00\%$ ($147 / 150$) | $368.5\text{ ms}$ |
| **Approach C: Hierarchical Threat Classifier** | **82.67%** | **0.8219** | **0.8267** | **$4.00\%$** ($3 / 75$) | $94.67\%$ ($71 / 75$) | **$57.33\%$** ($43 / 75$) | $369.1\text{ ms}$ |
| **Approach D: Baseline TF-IDF + Logistic Reg.** | $91.11\%$ | $0.9091$ | $0.9111$ | $5.33\%$ ($4 / 75$) | $85.33\%$ ($64 / 75$) | $93.33\%$ ($70 / 75$) | **$0.21\text{ ms}$** |

*Note: In Approach B (Binary Threat Detection), malicious includes both phishing and BEC ($150$ total malicious samples).*

---

### 2.2 Detailed Breakdown: Approach B (Binary Threat Detection)
When formulated as identifying whether an email is malicious (requiring defensive action) versus benign:
- **Total Test Samples:** 225 (75 Benign, 150 Malicious)
- **Accuracy:** $97.33\%$ ($219 / 225$)
- **Malicious Recall:** $98.00\%$ ($147 / 150$)
- **Malicious Precision:** $98.00\%$ ($147 / 150$)
- **Malicious F1 Score:** $0.9800$
- **Legitimate False Positive Rate:** **$4.00\%$** ($3 / 75$)
- **Confusion Matrix:**
  $$\begin{bmatrix} \text{TN: } 72 & \text{FP: } 3 \\ \text{FN: } 3 & \text{TP: } 147 \end{bmatrix}$$

---

### 2.3 Detailed Breakdown: Approach C (Hierarchical Threat Classifier)
Approach C combines the deep semantic representation of DistilBERT for threat detection with forensic evidence categorization:
- **Accuracy:** $82.67\%$ ($186 / 225$)
- **Macro F1:** $0.8219$
- **Legitimate Detection:** Precision: $92.31\%$, Recall: $96.00\%$, F1: $0.9412$ (FPR: $4.00\%$)
- **Phishing Detection:** Precision: $69.61\%$, Recall: $94.67\%$, F1: $0.8023$
- **BEC Detection:** Precision: **$95.56\%$**, Recall: **$57.33\%$**, F1: **$0.7167$**
- **3x3 Confusion Matrix:**
  | True \ Predicted | Pred Legitimate | Pred Phishing | Pred BEC | Total Support |
  | :--- | :---: | :---: | :---: | :---: |
  | **True Legitimate** | **72** | 2 | 1 | 75 |
  | **True Phishing** | 3 | **71** | 1 | 75 |
  | **True BEC** | 3 | 29 | **43** | 75 |

---

## 3. Benchmark 2: Fair Cross-Source Binary Benchmark (`frozen_cross_source_test.json`, 600 Identical Samples)

Prior evaluation suffered from an evaluation flaw where TF-IDF was tested on 600 records while DistilBERT was reported on 1,000 records. We constructed [`frozen_cross_source_test.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/data/processed/frozen_cross_source_test.json) with 600 frozen records (300 benign, 300 phishing from MeAJOR `trec7`, strictly disjoint from the `trec5` training corpus).

### 3.1 Identical Record Model Comparison
| Model | Evaluated Records | Accuracy | Phishing Recall (Denominator: 300) | Precision | F1-Score | Legitimate FPR (Denominator: 300) | False Positives |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline TF-IDF + Logistic Reg.** | 600 | $71.00\%$ | $84.00\%$ ($252 / 300$) | $66.67\%$ | $0.7434$ | **$42.00\%$** | $126 / 300$ |
| **Deployed DistilBERT** | 600 | **74.33%** | **92.67%** ($278 / 300$) | **67.80%** | **0.7831** | $44.00\%$ | $132 / 300$ |

- **Phishing Recall Advantage:** DistilBERT captures **$92.67\%$** of cross-source phishing attacks compared to $84.00\%$ for TF-IDF (+8.67% detection gain on unseen domains).
- **Out-of-Domain FPR Challenge:** Both models exhibit elevated false positive rates on historical mailing list archives ($42.0\%$ and $44.0\%$), demonstrating that raw lexical models without SPF/DKIM/DMARC headers require corroboration when analyzing out-of-domain technical emails.

---

## 4. Standalone Image Steganalysis Verification

The five-layer steganalysis suite was evaluated independently across 30 disjoint cover families (zero visual leakage from validation):
- **Total Test Images:** 115 (30 Clean Controls, 85 Stego Variants)
- **Calibrated Operating Threshold:** $T^* = 0.20$
- **Overall Accuracy:** $80.87\%$ ($93 / 115$)
- **Precision:** $100.00\%$ ($63 / 63$)
- **Recall:** $74.12\%$ ($63 / 85$)
- **Observed False Positive Rate:** $0.00\%$ ($0 / 30$)
- **Statistical Uncertainty:** 95% Wilson Score Confidence Interval on FPR: **$[0.00\%, 11.35\%]$**

---

## 5. Artifact & Manifest File Index

| Deliverable | Location | Description |
| :--- | :--- | :--- |
| **Corrected Metrics JSON** | [`corrected_evaluation_metrics.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/corrected_evaluation_metrics.json) | Standardized metrics for all benchmarks and approaches |
| **Corrected Predictions CSV** | [`corrected_predictions.csv`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/corrected_predictions.csv) | Full 825-row prediction record (privacy-safe) |
| **Corrected Confusion Matrices** | [`corrected_confusion_matrices.csv`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/corrected_confusion_matrices.csv) | Machine-readable confusion matrices for all models |
| **Dataset Manifest** | [`dataset_manifest.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/dataset_manifest.json) | Source provenance, Zenodo DOIs, checksums, and frozen splits |
| **Integrity Audit Report** | [`evaluation_integrity_audit.md`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/evaluation_integrity_audit.md) | Discrepancy reconciliation, root cause analysis, and audits |
| **Integrity Test Suite** | [`backend/tests/test_evaluation_integrity.py`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/tests/test_evaluation_integrity.py) | 5 automated pytest tests passing in 22.64s |
