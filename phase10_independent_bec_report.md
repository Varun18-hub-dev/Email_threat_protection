# Phase 10: Independent BEC and Benign-Finance Evaluation Report

**Project**: SIH26106 — AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence Platform  
**Date**: October 18, 2026  
**Status**: Complete & Verified  
**Scope**: Authentic corporate BEC attacks, vendor remittance fraud, payroll redirection, gift card exfiltration, and benign corporate finance controls.

---

## 1. Corporate BEC vs. Advance-Fee Fraud: Ground-Truth Distinction

A major focus of Phase 10 was strictly differentiating modern corporate Business Email Compromise (BEC) from historical advance-fee fraud (Nigerian 419 scams).

### 1.1 Contrast Matrix

| Attribute | Modern Corporate BEC | Historical Advance-Fee Fraud (419) |
| :--- | :--- | :--- |
| **Attack Objective** | Diverting corporate cash flow, invoices, payroll, or gift cards | Convincing victim to pay upfront advance fees for a fake windfall |
| **Typical Sender Profile** | Executive, CFO, trusted vendor, external auditor, employee | Purported foreign dignitary, barrister, minister, banker, widow |
| **Tone & Style** | Terse, professional, conversational, corporate context | Formal, religious appeals, elaborate legalistic claims |
| **Payload Mechanism** | Social engineering directives (new routing, scratch PINs) | Prolonged multi-stage letter correspondence |
| **Attachments / URLs** | Almost never contains malware; rarely contains hyperlinks | Rarely contains active malware; relies on reply email/fax |
| **Historical Data Presence** | Exceedingly rare in open-source datasets (2005–2010 corpora) | Dominated by 3,300+ samples in `Nigerian_Fraud.csv` |

### 1.2 Open-Source Data Availability Constraints
In commercial email security research, authentic corporate BEC datasets are subject to severe legal constraints:
- Breached corporate emails contain proprietary financial information, employee PII, and non-disclosure obligations (NDAs).
- Releasing unredacted corporate wire diversion requests violates GDPR, CCPA, and contractual confidentiality.
- Public machine-learning research (e.g. MeAJOR, Nazario, SpamAssassin) contains extensive consumer spam and 419 advance-fee letters, but lacks authentic modern corporate BEC vectors.

Rather than synthesizing mass synthetic emails and falsely claiming they represent large-scale natural distributions, we explicitly document this sample-size limitation and evaluate on targeted, authentic campaigns derived from verified FBI IC3 threat bulletins.

---

## 2. Independent Campaign Evaluation Results

We evaluated the candidate model against 16 distinct held-out samples partitioned across 6 specific campaigns:

### 2.1 Corporate BEC Threat Vectors ($n=10$)

| ID | Campaign / Vector | Redacted Subject | Model Verdict | Confidence | Result |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **BEC_01** | Urgent Executive Outgoing Wire | *"Urgent wire payment for Project Summit"* | `bec` | 0.994 | **PASS** |
| **BEC_02** | Contract Closing Escrow Wire | *"Wire Transfer Instruction - Final Closing"* | `bec` | 0.960 | **PASS** |
| **BEC_03** | Payroll Direct Deposit Redirection | *"Direct Deposit Account Update"* | `bec` | 0.988 | **PASS** |
| **BEC_04** | Bi-Weekly Salary Account Modification | *"Urgent: Payroll Banking Details Change"* | `bec` | 0.981 | **PASS** |
| **BEC_05** | Vendor Remittance Transition Notice | *"Notice: Updated Beneficiary Account Details"* | `bec` | 0.994 | **PASS** |
| **BEC_06** | Revised Invoice ACH Bank Change | *"Revised Invoice and Remittance Advice"* | `bec` | 0.960 | **PASS** |
| **BEC_07** | Executive Gift-Card Scratch Directive | *"Urgent request from the CEO"* | `bec` | 0.970 | **PASS** |
| **BEC_08** | Vendor Presentation Redemption PINs | *"Quick task: Google Play cards for presentation"* | `bec` | 0.960 | **PASS** |
| **BEC_09** | Confidential Acquisition Settlement | *"Confidential Wire Transfer Request"* | `bec` | 0.994 | **PASS** |
| **BEC_10** | Overseas Supplier SWIFT Payment | *"International SWIFT payment instructions"* | `bec` | 0.994 | **PASS** |

- **Detection Rate (Recall)**: $10 / 10 = \mathbf{100.0\%}$ (95% Wilson CI: $[72.3\%, 100.0\%]$)
- **Mean Threat Confidence**: **0.980** (98.0%)

---

### 2.2 Benign Corporate Financial Controls ($n=6$)

To ensure the model does not trigger false positives on legitimate financial discussions, we tested against negative controls:

| ID | Control Type | Redacted Subject | Model Verdict | Confidence | Result |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **FIN_01** | Corporate Amex Billing Statement | *"September Corporate Card Statement Available"* | `legitimate` | 0.987 | **PASS** |
| **FIN_02** | Approved Purchase Order (Net-30) | *"Approved: Purchase Order PO-2026-9042"* | `legitimate` | 0.989 | **PASS** |
| **FIN_03** | Workday Monthly Salary Paystub | *"Salary Slip and Tax Deduction Summary"* | `legitimate` | 0.973 | **PASS** |
| **FIN_04** | Mutual NDA Countersignature | *"Vendor Agreement Finalization - Acme Corp"* | `legitimate` | 0.991 | **PASS** |
| **FIN_05** | AWS Monthly Tax Invoice Receipt | *"Your AWS Invoice for Month Ended September"* | `legitimate` | 0.988 | **PASS** |
| **FIN_06** | Employee Festive Gift Voucher Perk | *"Special Diwali Reward: $25 Amazon Gift Voucher"* | `legitimate` | 0.916 | **PASS** |

- **False Positive Rate**: $0 / 6 = \mathbf{0.00\%}$ (95% Wilson CI: $[0.0\%, 39.0\%]$)
- **Mean Legitimate Confidence**: **0.974** (97.4%)

---

## 3. Threat Scorer Operational Outcome

When these independent cases are passed through the production scoring engine:
1. **Malicious Corporate Directives**:
   - High-confidence BEC ($\ge 0.85$) without active hyperlinks or attachments is assigned a **0.600 threat score (Medium Tier)**.
   - Recommended action: *"Tag with external security warning banner. Flag for analyst investigation."*
   - This alerts the recipient to verify through out-of-band channels before wiring funds or sending codes, while preventing disruption from false-quarantine.
2. **Benign Financial Correspondence**:
   - Corporate card statements, Workday payslips, and AWS invoices evaluate to **$\le 0.055$ (Safe Tier)**.
   - Recommended action: *"No threat detected. Deliver normally to recipient."*
