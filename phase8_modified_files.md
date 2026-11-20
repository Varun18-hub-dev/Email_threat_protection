# Phase 8 — Modified Files Summary

**Date:** 2026-10-18  
**Phase:** Core Model Improvement, Evaluation, and Operational Reliability  
**Commit baseline:** `2cb04e2` (master)

---

## Source Files Modified

| File | Type | Change Summary |
|---|---|---|
| `backend/train_eval/train_model.py` | Modified | Added `--legacy` CLI flag; defaults to `clean_*` splits (1050 samples, balanced 350/class). Added `USE_CLEAN_SPLITS` flag, updated `load_data()` docstring, updated `dataset_variant` in training report. |
| `backend/app/core/config.py` | Modified | Corrected `MAX_SEQUENCE_LENGTH` from 512 to 256 to match actual tokenizer configuration used during training and inference. |
| `backend/app/services/ml/bert_classifier.py` | Modified | Updated tokenizer `max_length` to reference `settings.MAX_SEQUENCE_LENGTH` (now correctly 256). Added comment documenting Phase 8 correction. |

## New Files Created

| File | Type | Purpose |
|---|---|---|
| `backend/tests/test_threat_scorer_integration.py` | Test | 6 new integration tests for ThreatScorer: uncorroborated ML cap, weaponized attachment floor, malicious URL corroboration, missing auth behavior, auth-fail compounding, clean email baseline. All 6 pass. |

## New Deliverable Files (Project Root)

| File | Contents |
|---|---|
| `core_model_audit.md` | Full audit of deployed DistilBERT v2.0: checkpoint hash, training config, dataset quality issues, preprocessing pipeline, baseline metrics, root cause analysis, threat scorer config, and recommendations. |
| `core_model_error_analysis.md` | Detailed error breakdown for all 4 approaches: confusion matrices, error source attribution, confidence analysis, calibration findings, actionable findings. |
| `core_model_comparison.json` | JSON comparison of v2.0, TF-IDF baseline, Approach B/C/D approaches. v3.0 section pending retraining completion. |

## Existing Deliverables (Unchanged — Phase 7)

| File | Contents |
|---|---|
| `evaluation_integrity_audit.md` | Phase 7 audit of metric denominator mismatches |
| `corrected_evaluation_report.md` | Corrected evaluation report with reconciled denominators |
| `corrected_evaluation_metrics.json` | Machine-readable corrected metrics (baseline for Phase 8) |
| `corrected_predictions.csv` | 825-row predictions CSV (225 multiclass + 600 cross-source) |
| `corrected_confusion_matrices.csv` | Per-approach confusion matrix data |
| `false_positive_analysis.md` | FP root cause analysis report |
| `bec_classification_report.md` | BEC classification root cause report |
| `model_comparison_report.md` | Model comparison narrative |
| `backend/train_eval/eval_framework.py` | Standardized evaluation entry point |
| `backend/tests/test_evaluation_integrity.py` | 5 evaluation integrity tests |
| `backend/data/processed/frozen_cross_source_test.json` | 600-sample frozen test set (seed=42) |
| `backend/train_eval/split_manifest.json` | Clean split manifest with SHA-256 hashes |

---

## Changes NOT Made (Intentionally)

| Area | Reason |
|---|---|
| Frontend / dashboard | Out of scope for Phase 8 |
| Steganalysis | Out of scope for Phase 8 |
| Gmail/OAuth connector | Out of scope for Phase 8 |
| Email parser | Out of scope for Phase 8 |
| IOC correlator, case management | Out of scope for Phase 8 |
| LLM replacement for BERT | Explicitly prohibited — DistilBERT preserved |
| Threshold lowering to reduce FPR | Evidence does not support this — 44% FPR is trec7 OOD artifact |
| Nigerian fraud relabeling | Documented as limitation; relabeling would be dishonest |

---

## Retraining Status — COMPLETE ✅

Model v3.0 trained on `clean_train.json` (1050 samples, balanced 350/class). Completed 2026-10-18T19:44:06Z in 3456s (~57 min).

**v3.0 checkpoint:** `backend/app/ml_artifacts/model.safetensors`  
**SHA-256:** `5ac69c03a36da1ffd00d39ec73da0829fc1d9ead72c86a3f99857e7324c8910c`

### Verified v3.0 Results (eval_framework.py — actual execution)

| Metric | v2.0 | v3.0 | Δ |
|---|---|---|---|
| Accuracy (clean_test) | 64.00% | **94.67%** | +30.67pp |
| Macro F1 | 0.5299 | **0.9465** | +0.4166 |
| **BEC F1** | 0.0000 | **0.9868** ✅ | +0.9868 |
| Phishing F1 | 0.6486 | 0.9315 | +0.2829 |
| Legit FPR (clean_test) | 4.00% | 6.67% | +2.67pp |
| OOD FPR (frozen trec7) | 44.00% | **31.33%** | −12.67pp |
| Phishing recall (frozen) | 92.67% | 87.00% | −5.67pp |
| Latency (mean) | 345ms | **200ms** | −146ms |

---

## Regression Test Status

| Test Suite | Tests | Status |
|---|---|---|
| `test_threat_scorer_integration.py` (new) | 6 | ✅ 6/6 pass |
| Full backend test suite (incl. new tests) | 92 | ✅ 92/92 pass — 192s runtime |
| `test_evaluation_integrity.py` | 5 | ✅ included in the 92 above |
