# Phase 9: BEC Leakage Audit and Anonymization Robustness Report

**Project**: SIH26106 — AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence Platform  
**Date**: October 18, 2026  
**Auditor**: ML Evaluation & Security Engineering  
**Scope**: Dataset builder, split manifests, template leakage elimination, group-based partitioning, and synthetic token shortcut analysis.

---

## 1. Executive Summary

In Phase 9, we audited the multi-class training and evaluation partitions (`clean_train.json`, `clean_val.json`, `clean_test.json`) to investigate reported template leakage, high out-of-domain false positives, and BEC generalization limits.

### Primary Audit Findings:
1. **Hash Deduplication Was Insufficient**: While exact SHA-256 collision deduplication was enforced (0 exact byte-for-byte duplicates across splits), historical Nigerian Fraud emails frequently share boilerplate legal and banking phrasing with slight numerical or name changes (e.g., claiming \$25.5M vs \$30M). Because random stratified shuffling was used, **30 near-duplicate BEC clusters (encompassing 71 cross-split pairwise near-duplicate edges at $Jaccard \ge 0.60$)** crossed between training, validation, and test partitions.
2. **Elimination of Template Leakage via Group-Aware Clustering**: We implemented graph connected-component clustering ($Jaccard \ge 0.45$ on word unigrams + bigrams) across all 1,500 samples. Each complete cluster was assigned to exactly one split. This required reassigning **692 of 1,500 records (46.1%)** while maintaining strict balance (350 train / 75 val / 75 test per class).
3. **Cross-Split Leakage Reduced to Absolute Zero**: Post-reassignment automated verification confirmed **0 exact hash collisions** and **0 near-duplicate edges ($Jaccard \ge 0.45$)** across splits.
4. **Anonymization Placeholder Artifacts as Adversarial Phishing Shortcuts**: Controlled paired ablation testing demonstrated that synthetic dataset placeholders (`<|URL|>`, `[PRODUCT]`, `[ORGANIZATION]`) tokenize into fragments (`< | url | >`) that act as shortcuts for phishing. On a benign order delivery confirmation, inserting these placeholders caused the model's phishing probability to spike by **+47.5%**, flipping a 96.5% confident legitimate prediction into a 50.0% false positive.

---

## 2. Investigation of Existing Splits & Leakage Mechanisms

### 2.1 The Split Builder Architecture
In `backend/train_eval/build_clean_evaluation_splits.py`, samples were collected using SHA-256 deduplication:
```python
def get_hash(text: str) -> str:
    cleaned = " ".join(text.lower().split())
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()
```
While this successfully eliminated exact duplicates, the subsequent partition logic used uniform random shuffling:
```python
random.shuffle(final_bec)
train_data = final_bec[:350]
val_data = final_bec[350:425]
test_data = final_bec[425:500]
```

### 2.2 Why Random Shuffling Leaked BEC Templates
In `Nigerian_Fraud.csv`, organized crime syndicates send high-volume campaigns derived from the same base templates. Variations include:
- Changing the sender name (e.g. *Dr. Kunle Owolo* vs *Dr. Tunde Cole*).
- Modifying the purported agency (*Federal Ministry of Aviation* vs *NNPC*).
- Altering the transaction sum (*US\$18.5M* vs *US\$28.5M*).

Because random shuffling treats every unique hash independently, template variants were uniformly scattered across train, val, and test. Consequently:
- `clean_test.json` evaluated whether DistilBERT could memorize variants of Nigerian 419 campaigns seen during training.
- The model scored **0.9868 BEC F1** on in-domain test data, but had blind spots when confronted with modern corporate BEC vectors (e.g., gift card scratch codes, vendor ACH changes).

### 2.3 Cross-Split Leakage Pre-Grouping Audit

| Class | Total Samples | Total Clusters ($Jaccard \ge 0.60$) | Multi-Item Clusters | Clusters Crossing Split Boundaries | Cross-Split Near-Duplicate Edges |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Legitimate** | 500 | 472 | 13 | 13 | 42 |
| **Phishing** | 500 | 444 | 25 | 18 | 68 |
| **BEC** | 500 | 422 | 47 | **30** | **71** |
| **Total** | **1,500** | **1,338** | **85** | **61** | **181** |

---

## 3. Group-Aware Split Construction & Cluster Assignment

To eliminate all leakage without artificially replicating data, we implemented an indivisible cluster-based group allocator:

```
                  Raw Email Texts (n=1,500)
                             │
                             ▼
     Normalized Text Tokenization (Unigrams + Bigrams)
                             │
                             ▼
   Pairwise Jaccard Similarity Graph (Edge if Jaccard >= 0.45)
                             │
                             ▼
       Connected Components (Indivisible Cluster IDs)
                             │
                             ▼
      Greedy Group-Balanced Split Bin Packing
        ├── Train Split (70% — 350 / class)
        ├── Val Split   (15% — 75 / class)
        └── Test Split  (15% — 75 / class)
```

### 3.1 Cluster Statistics Post-Grouping

| Metric | Legitimate | Phishing | BEC | Combined |
| :--- | :---: | :---: | :---: | :---: |
| **Total Samples** | 500 | 500 | 500 | 1,500 |
| **Total Clusters** | 472 | 434 | 400 | 1,306 |
| **Singletons (Unique)** | 459 | 406 | 351 | 1,216 |
| **Multi-Item Clusters** | 13 | 28 | 49 | 90 |
| **Max Cluster Size** | 5 | 7 | 6 | 7 |
| **Reassigned Records** | **227** | **232** | **233** | **692 (46.1%)** |

### 3.2 Post-Grouping Leakage Verification
- **Exact SHA-256 Collisions**: **0**.
- **Cross-Split Near-Duplicate Edges ($Jaccard \ge 0.45$)**: **0**.
- **Automated Test**: Integrated in [`backend/tests/test_leakage_group_aware.py`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/tests/test_leakage_group_aware.py) and passing cleanly.

### 3.3 Manifest Preservation
The previous split manifest was backed up to [`backend/train_eval/split_manifest_v1_phase8_backup.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/train_eval/split_manifest_v1_phase8_backup.json).  
The new active manifest is recorded in [`backend/train_eval/group_aware_split_manifest.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/train_eval/group_aware_split_manifest.json) and mirrored to [`backend/train_eval/split_manifest.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/train_eval/split_manifest.json).

---

## 4. Anonymization Placeholder Shortcut Audit

We investigated why out-of-domain benchmarks (TREC-7) exhibited an elevated 31.33% false positive rate.

### 4.1 Tokenizer WordPiece Splitting
When an email contains synthetic tokens such as `<|URL|>`, the standard BERT WordPiece tokenizer (`distilbert-base-uncased`) splits the token as:
```
"<|URL|>"  ──►  ['<', '|', 'url', '|', '>']
```
Because historical MeAJOR phishing datasets replaced actual malicious URLs with `<|URL|>`, the model associated the sub-token sequence `['<', '|', 'url']` with phishing. When benign datasets (such as TREC-7) were anonymized using identical tokens, the model misclassified clean messages.

### 4.2 Controlled Paired Ablation Experiment
We evaluated identical benign emails with natural text versus synthetic placeholder tokens:

| Scenario | Natural Phishing Prob | Synthetic Artifact Phishing Prob | Phishing Probability Delta | Verdict Impact |
| :--- | :---: | :---: | :---: | :--- |
| **Routine Project Status Update** | 0.43% | 1.23% | +0.80% | Remains Legitimate |
| **Order Delivery Confirmation** | 2.52% | **50.02%** | **+47.50%** | **Flipped to Phishing FP** |
| **Technical Documentation Link** | 1.89% | 10.08% | +8.19% | Confidence degraded |
| **Corporate Calendar Invite** | 0.59% | 2.04% | +1.45% | Slight degradation |

### 4.3 Conclusion & Preprocessing Guidance
- Real production emails received from Gmail or Microsoft 365 OAuth never contain `<|URL|>` or `[PRODUCT]`; they contain authentic HTTP/HTTPS links and natural brand names.
- The 31.33% false positive rate on TREC-7 was largely an artifact of benchmark synthetic pre-processing.
- In production, email parsing extracts raw URLs into `url_analyses`, leaving the text clean for BERT inference.
