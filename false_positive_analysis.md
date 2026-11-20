# False-Positive Error Analysis & Operational Threshold Report

**Project:** SIH26106 — AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence Platform  
**Analysis Date:** October 18, 2026  
**Focus:** Detailed investigation of legitimate-email false positives, functional error categorization, validation threshold trade-offs, and evidence-corroboration scoring rules.

---

## 1. Executive Summary & Problem Formulation

In security operations centers (SOC), legitimate email false positives damage user trust, disrupt enterprise business operations, and lead to alert fatigue.

In Phase 7, our audit analyzed false alarms across two distinct test regimes:
1. **Modern Enterprise & Commercial Held-Out Benchmark (`clean_test.json`, 75 Legitimate Emails):**
   - **Observed False Positive Rate:** **$4.00\%$** ($3 / 75$).
   - **Operational Risk Impact:** None of the 3 false alarms triggered quarantine; all were capped in the low-risk advisory band ($\le 0.35$) by our hybrid scoring engine.
2. **Historical Cross-Source Benchmark (`frozen_cross_source_test.json`, 300 Benign Emails from MeAJOR `trec7`):**
   - **Observed False Positive Rate:** **$44.00\%$** ($132 / 300$).
   - **Operational Context:** Caused by domain shift, technical mailing list artifacts, and synthetic anonymization tokens (`<|URL|>`, `[PRODUCT]`, `[FILE_PATH]`) that trigger tokenizer representations learned from phishing lures.

---

## 2. Functional Categorization of False Positives

We conducted an in-depth taxonomy of false alarms on the cross-source benchmark, grouping all false alarms into six operational categories:

```
+-------------------------------------------------------------------------------+
|             Distribution of Cross-Source False Positives (132 FPs)           |
+-------------------------------------------------------------------------------+
| Category                                          | Count | Percentage | Risk |
+---------------------------------------------------+-------+------------+------+
| Normal Business Correspondence & Tech Lists       | 86    | 65.15%     | LOW  |
| Commercial Promotions & Sales Offers              | 15    | 11.36%     | MED  |
| Job Alerts & Social-Network Notifications         | 12    | 9.09%      | MED  |
| Subscription & Renewal Notifications              | 9     | 6.82%      | LOW  |
| Banking & Financial Account Notifications         | 6     | 4.55%      | HIGH |
| Invoices & Transaction Receipts                   | 4     | 3.03%      | HIGH |
+-------------------------------------------------------------------------------+
```

### 2.1 Category 1: Normal Business Correspondence & Technical Mailing Lists (65.15%)
- **Examples:** Linux kernel patch notes, Debian bug reports, R statistical help inquiries, internal project status discussions.
- **Root Cause:**
  - Presence of synthetic placeholders: MeAJOR replaced all hyperlinks with `<|URL|>` and file paths with `[FILE_PATH]`. In phishing emails, `<|URL|>` is densely packed around call-to-action text. DistilBERT learned a strong attention weight on these bracketed tokens.
  - Forward chains, patch diffs, and debugging error logs mimic obfuscated code or exploit payloads.
- **SOC Impact:** Benign internal technical emails are mistakenly flagged if analyzed by raw NLP without domain whitelisting.

### 2.2 Category 2: Commercial Promotions & Marketing (11.36%)
- **Examples:** JioFiber broadband upgrades, retail discounts, software flash sales.
- **Root Cause:** Marketing copywriting intentionally borrows urgency and exclusivity vocabulary ("Act now", "Exclusive limited offer", "Claim your gift", "Verify eligibility").
- **SOC Impact:** If uncorroborated, users lose promotional offers. In our platform, the absence of weaponized attachments or spoofed headers keeps these in the informational tier.

### 2.3 Category 3: Job Alerts & Social Notifications (9.09%)
- **Examples:** LinkedIn connection invitations, job openings from Unstop/Eurogrip, GitHub repository mentions.
- **Root Cause:** Call-to-action verbs ("Click to accept", "View profile", "Review pull request") closely resemble credential harvesting hooks.

### 2.4 Category 4: Subscription & Payment Confirmations (6.82%)
- **Examples:** AWS monthly billing alerts, SaaS renewal confirmations, Udemy course extensions.
- **Root Cause:** Contains account identifiers, dollar amounts, and payment deadlines.

### 2.5 Category 5: Banking & Financial Notifications (4.55%)
- **Examples:** Kotak/HDFC ATM PIN reset confirmations, ICICI Direct IPO alerts, account statement notices.
- **Root Cause:** Dense concentration of high-sensitivity keywords ("PIN", "Debit Card", "Transaction", "Authorized ATM", "Account Balance").

### 2.6 Category 6: Invoices & Receipts (3.03%)
- **Examples:** Uber trip receipts, Swiggy order delivery receipts, App Store receipts.
- **Root Cause:** Transaction numbers, itemized costs, payment method indicators.

---

## 3. Threshold Calibration on Validation Data

Operating thresholds must not be selected arbitrarily. We evaluated the precision-recall and false-alarm trade-offs across candidate thresholds $T \in [0.20, 0.95]$ on our held-out validation set ([`clean_val.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/data/processed/clean_val.json), 225 samples: 75 benign, 150 malicious):

| Malicious Threshold ($T$) | Precision | Malicious Recall | F1-Score | Benign FPR | TN (Benign) | FP (Benign) | FN (Malicious) | TP (Malicious) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **0.20** | $96.03\%$ | **96.67%** | $0.9635$ | $8.00\%$ | 69 | 6 | 5 | 145 |
| **0.35 (Recommended)** | **96.67%** | **96.67%** | **0.9667** | **6.67%** | **70** | **5** | **5** | **145** |
| **0.50 (Default)** | $96.62\%$ | $95.33\%$ | $0.9597$ | $6.67\%$ | 70 | 5 | 7 | 143 |
| **0.65** | $97.22\%$ | $93.33\%$ | $0.9524$ | $5.33\%$ | 71 | 4 | 10 | 140 |
| **0.75** | $97.81\%$ | $89.33\%$ | $0.9338$ | $4.00\%$ | 72 | 3 | 16 | 134 |
| **0.85** | $97.66\%$ | $83.33\%$ | $0.8993$ | $4.00\%$ | 72 | 3 | 25 | 125 |
| **0.95** | $97.94\%$ | $63.33\%$ | $0.7692$ | $2.67\%$ | 73 | 2 | 55 | 95 |

### 3.1 Threshold Selection Justification
- **Why $T = 0.35$ is Optimal:**
  - Maximizes the F1-Score ($0.9667$) while preserving high malicious recall ($96.67\%$).
  - Captures $145 / 150$ threats on validation data.
  - Setting $T = 0.85$ or $0.95$ decreases the false alarm rate marginally (from $6.67\%$ to $2.67\%$), but misses $35$ to $55$ malicious emails—an unacceptable risk for an enterprise threat detection platform.

---

## 4. Preservation of the Evidence-Corroboration Principle

A primary engineering objective is ensuring that **no legitimate email is quarantined based on NLP probability alone**, while ensuring **stealthy attacks with technical forensic indicators are never missed**.

### 4.1 Threat Scoring Pipeline Architecture
In [`backend/app/services/scoring/threat_scorer.py`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/app/services/scoring/threat_scorer.py), composite threat scoring is governed by explicit evidence corroboration:

```
[Raw Email] ──► [DistilBERT NLP Head] ──► Text Threat Probability
            ──► [SPF / DKIM / DMARC]   ──► Header Auth Penalty / Credit
            ──► [URL Forensic Analyzer]──► Suspicious / Weaponized URL Score
            ──► [Attachment Analyzer]  ──► Steganography / Macro / Binary Score
                         │
                         ▼
             [Evidence Corroboration Engine]
                         │
        ┌────────────────┴────────────────┐
        ▼                                 ▼
[Isolated NLP Suspicion]        [Corroborated Threat]
(Text > 0.85, but Auth=PASS,    (Text > 0.50 + Spoofed SPF
URLs=Clean, Attachments=Clean)   OR Weaponized URL / Stego)
        │                                 │
        ▼                                 ▼
   Advisory Tier                    High / Critical Tier
  (Threat Score <= 0.35)           (Threat Score >= 0.70)
   NO QUARANTINE                   AUTOMATIC QUARANTINE
```

### 4.2 Rules Enforced in Production
1. **Uncorroborated Text Ceiling:** If DistilBERT predicts `phishing` or `bec` with high confidence, but all URLs are clean ($\text{URL score} < 0.40$), attachments are clean ($\text{Attachment score} < 0.40$), and SPF/DKIM/DMARC pass, the composite score is strictly capped at $\le 0.35$.
2. **Authentication Dampening:** Validated DMARC `pass` with SPF and DKIM alignment applies negative penalty credit ($-0.15$), pulling benign promotional newsletters (JioHome, LinkedIn, ICICI Direct) directly into the safe green zone ($\le 0.20$).
3. **Forensic Primacy:** If an email contains a weaponized macro, a steganographic payload ($T^* \ge 0.20$), or an explicit SPF `fail` with executive display spoofing, the composite score escalates immediately to High/Critical ($\ge 0.70$) regardless of whether the text classifier was confident or uncertain.
