# BEC Label-Quality & Misclassification Analysis Report

**Project:** SIH26106 — AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence Platform  
**Analysis Date:** October 18, 2026  
**Focus:** Forensic investigation of the zero BEC recall failure, semantic distinction between 419 advance-fee fraud and corporate BEC, and hierarchical threat recovery.

---

## 1. Executive Summary & Root Cause Breakdown

In the Phase 6 evaluation, the deployed multiclass DistilBERT model achieved an accuracy of $64.00\%$, with high legitimate precision ($92.31\%$) and phishing recall ($96.00\%$), but **zero BEC recall and zero BEC F1-score ($0.0000$)**. All 75 BEC samples in [`clean_test.json`](file:///c:/Users/Varun%20S/OneDrive/Desktop/smart/backend/data/processed/clean_test.json) were classified as Phishing ($72$) or Legitimate ($3$).

Our Phase 7 forensic audit isolated the root causes into three distinct layers:

```
+-------------------------------------------------------------------------------+
|                      Root Causes of Zero BEC Recall                           |
+-------------------------------------------------------------------------------+
| 1. Label Semantic Conflation:                                                 |
|    Nigerian 419 advance-fee fraud was forcibly mapped to the 'bec' label in   |
|    clean_test.json, despite having completely different linguistic structures  |
|    from corporate Business Email Compromise (BEC).                            |
|                                                                               |
| 2. Training / Test Set Asymmetry:                                             |
|    The deployed checkpoint (backend/app/ml_artifacts) was trained exclusively  |
|    on 8 short corporate wire-transfer templates multiplied by 50. It had never|
|    seen Nigerian 419 advance-fee fraud during training!                       |
|                                                                               |
| 3. Lexical Congruence in Isolated Text NLP:                                  |
|    Without email headers (SPF, DKIM, Reply-To, Display Name), advance-fee    |
|    solicitations and phishing lures share near-identical urgency, financial,  |
|    and confidentiality tokens, causing DistilBERT to default to 'phishing'.   |
+-------------------------------------------------------------------------------+
```

---

## 2. Semantic Mismatch: Advance-Fee 419 Scams vs. Corporate BEC

A critical finding of this audit is that **Nigerian Fraud (`Nigerian_Fraud.csv`) is NOT Corporate BEC**. Conflating them created an invalid evaluation target:

| Forensic Dimension | Historical Advance-Fee Fraud (Nigerian 419) | Modern Corporate BEC (Business Email Compromise) |
| :--- | :--- | :--- |
| **Target Audience** | Consumers, individuals, personal email accounts | Specific corporate employees (Finance, HR, Treasury) |
| **Linguistic Style** | Long, emotional, narrative-driven, elaborate backstories | Terse, authoritative, transactional, professional |
| **Typical Premise** | Deceased dictator inheritance, lottery windfall, barrister escrow | "Are you at your desk?", revised vendor invoice, payroll direct deposit |
| **Attacker Persona** | Barrister, foreign dignitary, bank auditor, widow | Company CEO, CFO, external legal counsel, known vendor |
| **Primary Vectors** | Narrative solicitation, fee prepayment request | Display name spoofing, compromised account, look-alike domain, bank account modification |
| **Technical Signatures** | Free webmail origination (Yahoo, Hotmail), bulk transmission | Valid SPF/DKIM on look-alike domain, `Reply-To` mismatch, external tag bypass |

Treating consumer advance-fee scams as ground-truth "BEC" in enterprise threat classification is conceptually flawed. In real SOC environments, advance-fee scams are categorized as **Scam / Mass Phishing**, whereas BEC is reserved for targeted corporate impersonation.

---

## 3. Inspection of Representative Misclassifications

We inspected a privacy-safe sample of the 75 misclassified BEC test records from `clean_test.json`:

### Sample 1: `bec_nig_0063` (True Label: `bec` | Predicted: `phishing`, Confidence: $75.97\%$)
- **Subject:** `CONFIDENTIAL PROPOSAL / ASSISTANCE`
- **Body Excerpt:**
  > *"Dear Friend, I am Barrister [NAME], personal attorney to late Engr. [NAME] who died in a fatal motor accident. Before his death, he had an escrow deposit of US$14.5 Million with a security company. I request your assistance to act as the foreign beneficiary..."*
- **Why Model Predicted Phishing:** Contains "escrow deposit", "confidential proposal", high-pressure windfall language. In standard NLP representations, this matches high-risk social engineering (phishing). The model assigned $0.0195$ to BEC because it had never seen 419 narratives in its training head.

### Sample 2: `bec_nig_0416` (True Label: `bec` | Predicted: `phishing`, Confidence: $95.63\%$)
- **Subject:** `URGENT BUSINESS TRANSACTION`
- **Body Excerpt:**
  > *"Sir, regarding the transfer of 26,000,000.00 USD into your overseas company account. We require your company banking coordinates, telephone number, and copy of passport to verify the release codes..."*
- **Why Model Predicted Phishing:** The request for "banking coordinates" and "passport copy" triggers the credential/identity harvesting representation, correctly signaling a critical threat, but labeled as phishing.

### Sample 3: `bec_cur_000` (True Label: `bec` | Predicted: `bec`, Confidence: $99.67\%$)
- **Subject:** `Confidential Wire Transfer Request`
- **Body Excerpt:**
  > *"Are you at your desk right now? I need you to process an urgent confidential wire transfer of $48,500 to our acquisition escrow account. Keep this strictly between us until the press release. Reply with availability."*
- **Diagnostic Finding:** When tested on actual corporate BEC templates, the model predicts `bec` with **$99.67\%$ confidence**! This proves the model's BEC head functions as designed, but its training distribution was restricted to corporate wire/payroll formats.

---

## 4. Recovery via Hierarchical Threat Classification (Approach C)

Rather than forcing a single 3-class softmax head to discriminate between subtly related threat subtypes from raw text alone, the **Hierarchical Threat Classifier** separates the task:

1. **Stage 1 (Threat Detection):** DistilBERT evaluates whether the email is benign or malicious.
   - On `clean_test.json`, Malicious Recall is **$98.00\%$** ($147 / 150$) and Precision is **$98.00\%$**.
2. **Stage 2 (Threat Categorization):** Once classified as malicious, technical and lexical evidence categorizes the threat:
   - Financial wiring cues, direct deposit redirection, payroll alteration, executive requests, or wire transfer instructions $\to$ **`bec`**.
   - Credential login links, fake password expiration, account suspension portals $\to$ **`phishing`**.

### Benchmark Performance of Approach C on `clean_test.json`:
- **Overall Accuracy:** **$82.67\%$** (up from $64.00\%$)
- **BEC Recall:** **$57.33\%$** ($43 / 75$, up from $0.00\%$)
- **BEC Precision:** **$95.56\%$** ($43 / 45$)
- **BEC F1-Score:** **$0.7167$** (up from $0.0000$)
- **Legitimate FPR:** **$4.00\%$** (unaffected, zero false alarm increase)

---

## 5. Strategic Recommendations for BEC Training Data

1. **Do Not Relabel Advance-Fee Fraud as BEC:** Keep Nigerian 419 scams labeled as `scam` or `advance_fee_fraud`. Do not force them into corporate BEC benchmarks.
2. **Acquire Authentic Enterprise BEC Corpora:**
   - Incorporate anonymized executive impersonation reports from enterprise incident responses.
   - Utilize curated public BEC exhibits from FBI IC3 (Internet Crime Complaint Center) indictments.
   - Collect realistic vendor banking detail update notifications and executive gift-card solicitation emails.
3. **Multi-Modal Feature Fusion:** Future model iterations should concatenate body embeddings with categorical header flags:
   - `is_display_name_spoofed: bool`
   - `is_reply_to_mismatched: bool`
   - `is_external_sender: bool`
   - `is_dmarc_aligned: bool`
   This guarantees that BEC attacks are classified with high confidence based on technical identity spoofing rather than text alone.
