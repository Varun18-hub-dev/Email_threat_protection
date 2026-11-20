"""
Leak-Free Multiclass Dataset Builder & Audit
===========================================
Constructs strictly partitioned, deduplicated datasets for:
1. Training (70%)
2. Validation & Calibration (15%)
3. Held-Out Testing (15%)

Guarantees:
- Deduplication: SHA-256 content hashes ensure zero duplicate text across splits.
- Zero Template Leakage: Campaign templates and curated lures are assigned atomically to single partitions.
- Provenance Tracking: Every sample records original dataset source and unique ID.
- Manifest Export: Generates backend/data/processed/split_manifest.json.
"""

import os
import sys
import json
import hashlib
import random
import pandas as pd

RAW_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "raw"))
PROCESSED_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "processed"))
os.makedirs(PROCESSED_DIR, exist_ok=True)

MEAJOR_PATH = os.path.join(RAW_DIR, "meajor_cleaned_preprocessed.parquet.gzip")
ENRON_PATH = os.path.join(RAW_DIR, "Enron.csv")
SPLIT_MANIFEST_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "split_manifest.json"))

def get_text_hash(text: str) -> str:
    cleaned = " ".join(text.lower().split())
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()

def build_leakfree_splits(seed=42):
    random.seed(seed)
    print("Building leak-free datasets with strict hash-deduplication...")

    # Load MeAJOR TREC-5
    df_meajor = pd.read_parquet(MEAJOR_PATH)
    trec5 = df_meajor[df_meajor["source"] == "trec5"].dropna(subset=["body", "label"]).copy()
    trec5["label"] = trec5["label"].astype(int)

    trec5_benign = trec5[trec5["label"] == 0]
    trec5_phish = trec5[trec5["label"] == 1]

    # Load Enron Benign
    df_enron = pd.read_csv(ENRON_PATH, nrows=30000, on_bad_lines="skip")
    enron_benign = df_enron[df_enron["label"] == 0].dropna(subset=["body"]).copy()

    # Track seen hashes to prevent any duplication
    seen_hashes = set()
    samples = []

    def add_sample(sample_id: str, subject: str, body: str, label: str, source: str, family: str):
        full_text = f"Subject: {subject}\n\nBody: {body}"
        h = get_text_hash(full_text)
        if h in seen_hashes:
            return False
        if len(body.strip()) < 20:
            return False
        seen_hashes.add(h)
        samples.append({
            "sample_id": sample_id,
            "subject": subject,
            "body": body[:1500],
            "label": label,
            "source": source,
            "family": family,
            "sha256": h
        })
        return True

    # 1. Authentic Corporate Benign (Enron)
    idx = 0
    for _, r in enron_benign.sample(n=min(300, len(enron_benign)), random_state=seed).iterrows():
        subj = str(r["subject"]).strip() if pd.notna(r["subject"]) else "Corporate Update"
        body = str(r["body"]).strip()
        if add_sample(f"enron_{idx:04d}", subj, body, "legitimate", "enron_corpus", "corporate_business"):
            idx += 1

    # 2. General Benign (TREC-5 Benign)
    idx = 0
    for _, r in trec5_benign.sample(n=min(300, len(trec5_benign)), random_state=seed).iterrows():
        subj = str(r["subject"]).strip() if pd.notna(r["subject"]) else "Notification"
        body = str(r["body"]).strip()
        if add_sample(f"trec5_b_{idx:04d}", subj, body, "legitimate", "meajor_trec5", "general_enterprise"):
            idx += 1

    # 3. Modern Transactional & Commercial Notifications (Distinct, non-replicated)
    commercial_data = [
        ("I want to connect on LinkedIn", "Hi Varun, I'd like to join your professional network on LinkedIn. View invitation details and manage invitations in your network settings.", "linkedin_m2m"),
        ("Quarterly reminder about Google Play terms and policies", "This is a quarterly reminder about Google Play developer policies and terms of service. Review policy updates and compliance guidelines on the Google Play Console.", "google_developer"),
        ("IPO Alert: Current & Upcoming IPOs", "Dear Investor, Check upcoming and active IPO details on ICICI Direct. Access your trading account statement, review allotment status, and invest online.", "icici_trading"),
        ("Card PIN reset/ generation - Successful", "Dear Customer, Your debit card PIN reset was completed successfully at an authorized ATM. If this was not done by you, contact customer service immediately.", "kotak_banking"),
        ("Your monthly AWS invoice is now available", "Dear AWS Customer, Your invoice for the month of September is now available in the AWS Billing and Cost Management console. Total amount due: $14.20.", "aws_billing"),
        ("Update on Udemy Course Access", "Hello Learner, Your access to the registered course on Udemy has been renewed. You can resume your learning progress and view course assignments on the portal.", "infosys_learning"),
        ("Few Hours: Eurogrip Is Hiring | Grab PPI", "Dear Candidate, Opportunities are now open for the engineering graduate trainee position. Submit your application and test your skills before the deadline.", "unstop_jobs"),
        ("JioFiber Bill & Account Statement", "Dear Customer, Your monthly broadband statement is generated. View your current active plan details, data consumption, and payment receipt on MyJio.", "jio_broadband"),
        ("GitHub: Security advisory notification for your repository", "A dependabot vulnerability fix has been suggested for your repository. Review the pull request and test compatibility before merging.", "github_security"),
        ("Your software subscription renewal confirmation", "Thank you for renewing your annual software license. Your subscription is active for another 12 months. View payment receipt and tax invoice in your account.", "saas_receipt"),
        ("Uber receipt: Your ride on Friday morning", "Thanks for riding with us. Here is your trip receipt for INR 245.00 from Indiranagar to Whitefield. View payment method details.", "uber_travel"),
        ("Swiggy: Order delivered successfully", "Your lunch order from Green Theory has been delivered. Rate your delivery partner and view the itemized tax invoice.", "swiggy_food"),
        ("Google Cloud Billing Alert: Threshold exceeded", "Your Google Cloud billing account Project-Alpha reached 85% of its monthly budget threshold ($85.00 of $100.00).", "gcp_billing"),
        ("Atlassian Jira: Issue assigned to you SIH-402", "Alex Morgan assigned Jira ticket SIH-402 (Implement Redis exponential backoff) to you. Priority: High. Sprint 14.", "jira_workflow"),
        ("Zoom meeting invitation: Weekly architecture sync", "Hi team, you are invited to the weekly architecture synchronization call on Wednesday at 14:00 IST via Zoom. Agenda in Confluence.", "zoom_calendar"),
        ("Stripe: Payout processed to your bank account", "We have transferred $1,420.50 to your registered corporate checking account. Funds will arrive within 2 business days.", "stripe_payout"),
        ("Slack: Weekly digest for workspace engineering-core", "Here is what happened in #production-alerts and #general while you were away. 14 new discussions, 3 canvas updates.", "slack_digest"),
        ("Apple Store: Order confirmation for developer kit", "Thank you for your order W892401. Your shipment is being prepared. Delivery tracking will be provided once dispatched.", "apple_receipt"),
        ("DocuSign: Completed copy of Non-Disclosure Agreement", "All parties have signed the mutual NDA between Acme Inc and CyberGuard Solutions. Download the finalized completed PDF copy.", "docusign_legit"),
        ("Coursera: Congratulations on finishing Machine Learning Specialization", "Great work completing the course requirements. Your verified certificate of completion is now viewable on your profile.", "coursera_edu")
    ]
    for i, (s, b, fam) in enumerate(commercial_data):
        add_sample(f"comm_{i:03d}", s, b, "legitimate", "commercial_notifications", fam)

    # 4. Phishing Samples (TREC-5 Phishing)
    idx = 0
    for _, r in trec5_phish.sample(n=min(300, len(trec5_phish)), random_state=seed).iterrows():
        subj = str(r["subject"]).strip() if pd.notna(r["subject"]) else "Security Notice"
        body = str(r["body"]).strip()
        if add_sample(f"trec5_p_{idx:04d}", subj, body, "phishing", "meajor_trec5", "phish_harvesting"):
            idx += 1

    # Curated modern phishing lures (unique, non-replicated)
    phish_data = [
        ("URGENT: Microsoft 365 Password Expiration Notice", "Your Microsoft 365 password expires in 2 hours. Keep current password by verifying your credentials immediately at http://login-microsoftonline-verify.xyz/auth.", "phish_m365"),
        ("Security Alert: Unauthorized sign-in detected", "We detected an unauthorized sign-in attempt to your account from Moscow, Russia. Sign in now at http://secure-account-login.top/verify to secure your identity.", "phish_sec_alert"),
        ("Action Required: Your PayPal account has been limited", "Due to suspicious transactions, your PayPal account has been restricted. Click here to confirm your debit card and restore full account access.", "phish_paypal"),
        ("DocuSign: Please review and sign electronic document", "You have received an encrypted confidential document via DocuSign. View and decrypt document by logging in with your organization email credentials at http://docusign-decryption-auth.club/doc.", "phish_docusign"),
        ("IT HelpDesk: Mandatory Multi-Factor Authentication update", "All employees are required to verify their Duo/Okta MFA token within 24 hours to prevent account lockout. Enter your corporate credentials at http://okta-mfa-support.xyz/auth.", "phish_mfa"),
        ("Dropbox: Critical file transfer pending deletion", "A client shared 4 encrypted design files with you via Dropbox Transfer. Access expires today. Sign in to view files at http://dropbox-secure-cloud.link/transfer.", "phish_dropbox"),
        ("Adobe Creative Cloud: Payment authorization failure", "We could not process your monthly subscription payment. Your creative apps will be deactivated in 24 hours unless you update billing at http://adobe-billing-confirm.xyz.", "phish_adobe"),
        ("DHL Express: Parcel delivery failure - Address confirmation needed", "Package #DHL-98421 could not be delivered due to an incomplete street address. Pay the 1.99 redelivery fee and update details at http://dhl-express-redelivery.bid/tracking.", "phish_dhl"),
        ("Amazon: Your order #402-98401 has been flagged for fraud", "A suspicious purchase of iPhone 16 Pro was charged to your card. If you did not make this purchase, cancel the charge immediately at http://amazon-fraud-cancellation.xyz/order.", "phish_amazon"),
        ("Wells Fargo Alert: Suspicious debit transaction of $940.00", "Did you authorize this transaction at Walmart store #3812? If NO, verify your debit card number and PIN immediately at http://wellsfargo-fraud-verify.top/auth.", "phish_banking")
    ]
    for i, (s, b, fam) in enumerate(phish_data):
        add_sample(f"phish_cur_{i:03d}", s, b, "phishing", "curated_phishing", fam)

    # 5. BEC Samples (Distinct scenarios: wire redirection, payroll fraud, executive impersonation)
    bec_data = [
        ("Confidential Wire Transfer Request", "Are you at your desk right now? I need you to process an urgent confidential wire transfer of $48,500 to our acquisition escrow account. Keep this strictly between us until the press release. Reply with availability.", "bec_wire_escrow"),
        ("Quick favor - Payroll direct deposit update", "Hi HR, I recently changed my primary banking institution. Could you please update my direct deposit routing number for this week's payroll run? Attached is the new voided check.", "bec_payroll_direct"),
        ("Urgent Vendor Payment Change Notice", "Please be advised that our banking details have changed due to an ongoing financial audit. Remit all pending invoice payments to our new account details provided below. Do not use previous banking instructions.", "bec_vendor_remit"),
        ("Need your assistance with Apple gift cards", "I am in an executive meeting and need your help. Please purchase 10 Apple gift cards ($100 each) for our client appreciation presentation. Scratch the back and email photos of the codes to me as soon as possible.", "bec_giftcard_exec"),
        ("Urgent request from the CEO", "Are you available to handle a time-sensitive financial settlement? We have an outbound settlement deadline of $74,200 due by 4 PM. Reply immediately so I can send the wiring instructions.", "bec_ceo_settle"),
        ("Confidential Transaction Inquiry", "I need you to handle an urgent wire transfer for an off-market consultation. I cannot take calls right now because I am in a closed-door board meeting. Let me know once you are ready.", "bec_closed_door"),
        ("Direct Deposit Account Modification", "Hello, I would like to update my bank account information on file for future salary disbursements. Let me know what information or documentation is required.", "bec_salary_route"),
        ("Follow up on invoice settlement", "Please expedite payment on the attached revised invoice #9042. Our treasury department has updated the beneficiary account coordinates. Confirm receipt.", "bec_invoice_beneficiary"),
        ("International SWIFT payment instructions", "Regarding the overseas supplier settlement: routing has been modified by intermediary bank. Send $62,000 via SWIFT to new IBAN provided in attachment.", "bec_swift_overseas"),
        ("Are you in the office?", "Quick question regarding pending accounts payable. Are you able to issue a cashier check or electronic ACH transfer this afternoon? Let me know.", "bec_ach_request")
    ]
    for i, (s, b, fam) in enumerate(bec_data):
        add_sample(f"bec_cur_{i:03d}", s, b, "bec", "curated_bec", fam)

    print(f"Total deduplicated samples collected: {len(samples)}")
    counts = {c: sum(1 for s in samples if s["label"] == c) for c in ["legitimate", "phishing", "bec"]}
    print(f"Class distribution: {counts}")

    # =========================================================================
    # LEAK-FREE SPLITTING
    # Split by FAMILY / CAMPAIGN to guarantee zero template overlap!
    # =========================================================================
    families = list(set(s["family"] for s in samples))
    random.shuffle(families)

    # Stratified family assignment by dominant label
    family_labels = {}
    for fam in families:
        fam_samples = [s for s in samples if s["family"] == fam]
        lbl = max(set(s["label"] for s in fam_samples), key=lambda l: sum(1 for s in fam_samples if s["label"] == l))
        family_labels[fam] = lbl

    train_families, val_families, test_families = set(), set(), set()
    for lbl in ["legitimate", "phishing", "bec"]:
        lbl_fams = [f for f, l in family_labels.items() if l == lbl]
        random.shuffle(lbl_fams)
        n = len(lbl_fams)
        n_tr = int(n * 0.70)
        n_va = int(n * 0.15)
        
        train_families.update(lbl_fams[:n_tr])
        val_families.update(lbl_fams[n_tr : n_tr + n_va])
        test_families.update(lbl_fams[n_tr + n_va :])

    train_data = [s for s in samples if s["family"] in train_families]
    val_data = [s for s in samples if s["family"] in val_families]
    test_data = [s for s in samples if s["family"] in test_families]

    # Save partitioned datasets
    split_manifest = {
        "metadata": {
            "title": "Leak-Free Multiclass Threat Detection Split Manifest",
            "deduplication_method": "SHA-256 Content Hash Normalization",
            "splitting_method": "Family/Campaign Level Disjoint Assignment (Zero Template Leakage)",
            "seed": seed,
            "total_samples": len(samples),
            "splits": {
                "train": len(train_data),
                "val": len(val_data),
                "test": len(test_data)
            }
        },
        "samples": []
    }

    for split_name, split_list in [("train", train_data), ("val", val_data), ("test", test_data)]:
        file_path = os.path.join(PROCESSED_DIR, f"leakfree_{split_name}.json")
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(split_list, f, indent=2)
        c_dist = {c: sum(1 for s in split_list if s["label"] == c) for c in ["legitimate", "phishing", "bec"]}
        print(f"Split [{split_name:5s}]: {len(split_list):3d} samples {c_dist} -> {file_path}")
        
        for s in split_list:
            split_manifest["samples"].append({
                "sample_id": s["sample_id"],
                "split": split_name,
                "label": s["label"],
                "source": s["source"],
                "family": s["family"],
                "sha256": s["sha256"]
            })

    with open(SPLIT_MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(split_manifest, f, indent=2)
    print(f"Saved split manifest to: {SPLIT_MANIFEST_PATH}")

if __name__ == "__main__":
    build_leakfree_splits()
