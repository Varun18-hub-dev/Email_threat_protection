"""
Clean Evaluation Split Generator & Hash-Deduplication Engine
============================================================
Creates strictly isolated, leak-free partitions:
- train (70%): trec5 + Enron legitimate + Nigerian Fraud
- val (15%): Held-out tuning & calibration set
- test (15%): Final held-out multiclass evaluation benchmark

Guarantees:
- Strict content-hash deduplication: Every email has a unique SHA-256 hash.
- Zero template leakage: Curated lure templates are never replicated across splits.
- Provenance documentation: Tracks source dataset, original label, and unique sample ID.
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
NIGERIAN_FRAUD_PATH = os.path.join(RAW_DIR, "Nigerian_Fraud.csv")
SPLIT_MANIFEST_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "split_manifest.json"))
DATASET_MANIFEST_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "dataset_manifest.json"))

def get_hash(text: str) -> str:
    cleaned = " ".join(text.lower().split())
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()

def build_splits(seed=42):
    random.seed(seed)
    print("Building clean, leak-free multiclass splits...")

    # 1. Load MeAJOR trec5
    df_meajor = pd.read_parquet(MEAJOR_PATH)
    trec5 = df_meajor[df_meajor["source"] == "trec5"].dropna(subset=["body", "label"]).copy()
    trec5["label"] = trec5["label"].astype(int)
    trec5_benign = trec5[trec5["label"] == 0]
    trec5_phish = trec5[trec5["label"] == 1]

    # 2. Load Enron Benign
    df_enron = pd.read_csv(ENRON_PATH, nrows=30000, on_bad_lines="skip")
    enron_benign = df_enron[df_enron["label"] == 0].dropna(subset=["body"]).copy()

    # 3. Load Nigerian Fraud (BEC)
    df_bec = pd.read_csv(NIGERIAN_FRAUD_PATH, on_bad_lines="skip").dropna(subset=["body"]).copy()

    seen_hashes = set()
    
    def collect_unique_samples(df, label_name, source_name, max_samples=400, prefix=""):
        collected = []
        for _, row in df.sample(frac=1.0, random_state=seed).iterrows():
            subj = str(row.get("subject", "")).strip() if pd.notna(row.get("subject")) else "Notification"
            body = str(row.get("body", "")).strip()
            if len(body) < 25:
                continue
            full_text = f"Subject: {subj}\n\nBody: {body[:1500]}"
            h = get_hash(full_text)
            if h in seen_hashes:
                continue
            seen_hashes.add(h)
            collected.append({
                "sample_id": f"{prefix}_{len(collected):04d}",
                "subject": subj,
                "body": body[:1500],
                "label": label_name,
                "source": source_name,
                "sha256": h
            })
            if len(collected) >= max_samples:
                break
        return collected

    # Collect legitimate emails (split between Enron business and TREC-5 general)
    enron_samples = collect_unique_samples(enron_benign, "legitimate", "enron_corpus", max_samples=250, prefix="enron")
    trec5_b_samples = collect_unique_samples(trec5_benign, "legitimate", "meajor_trec5_benign", max_samples=250, prefix="trec5_b")
    
    # Modern commercial transactional notifications (20 unique distinct samples, NO replication)
    commercial_data = [
        ("I want to connect on LinkedIn", "Hi Varun, I'd like to join your professional network on LinkedIn. View invitation details and manage invitations in your network settings."),
        ("Quarterly reminder about Google Play terms and policies", "This is a quarterly reminder about Google Play developer policies and terms of service. Review policy updates and compliance guidelines on the Google Play Console."),
        ("IPO Alert: Current & Upcoming IPOs", "Dear Investor, Check upcoming and active IPO details on ICICI Direct. Access your trading account statement, review allotment status, and invest online."),
        ("Card PIN reset/ generation - Successful", "Dear Customer, Your debit card PIN reset was completed successfully at an authorized ATM. If this was not done by you, contact customer service immediately."),
        ("Your monthly AWS invoice is now available", "Dear AWS Customer, Your invoice for the month of September is now available in the AWS Billing and Cost Management console. Total amount due: $14.20."),
        ("Update on Udemy Course Access", "Hello Learner, Your access to the registered course on Udemy has been renewed. You can resume your learning progress and view course assignments on the portal."),
        ("Few Hours: Eurogrip Is Hiring | Grab PPI", "Dear Candidate, Opportunities are now open for the engineering graduate trainee position. Submit your application and test your skills before the deadline."),
        ("JioFiber Bill & Account Statement", "Dear Customer, Your monthly broadband statement is generated. View your current active plan details, data consumption, and payment receipt on MyJio."),
        ("GitHub: Security advisory notification for your repository", "A dependabot vulnerability fix has been suggested for your repository. Review the pull request and test compatibility before merging."),
        ("Your software subscription renewal confirmation", "Thank you for renewing your annual software license. Your subscription is active for another 12 months. View payment receipt and tax invoice in your account."),
        ("Uber receipt: Your ride on Friday morning", "Thanks for riding with us. Here is your trip receipt for INR 245.00 from Indiranagar to Whitefield. View payment method details."),
        ("Swiggy: Order delivered successfully", "Your lunch order from Green Theory has been delivered. Rate your delivery partner and view the itemized tax invoice."),
        ("Google Cloud Billing Alert: Threshold exceeded", "Your Google Cloud billing account Project-Alpha reached 85% of its monthly budget threshold ($85.00 of $100.00)."),
        ("Atlassian Jira: Issue assigned to you SIH-402", "Alex Morgan assigned Jira ticket SIH-402 (Implement Redis exponential backoff) to you. Priority: High. Sprint 14."),
        ("Zoom meeting invitation: Weekly architecture sync", "Hi team, you are invited to the weekly architecture synchronization call on Wednesday at 14:00 IST via Zoom. Agenda in Confluence."),
        ("Stripe: Payout processed to your bank account", "We have transferred $1,420.50 to your registered corporate checking account. Funds will arrive within 2 business days."),
        ("Slack: Weekly digest for workspace engineering-core", "Here is what happened in #production-alerts and #general while you were away. 14 new discussions, 3 canvas updates."),
        ("Apple Store: Order confirmation for developer kit", "Thank you for your order W892401. Your shipment is being prepared. Delivery tracking will be provided once dispatched."),
        ("DocuSign: Completed copy of Non-Disclosure Agreement", "All parties have signed the mutual NDA between Acme Inc and CyberGuard Solutions. Download the finalized completed PDF copy."),
        ("Coursera: Congratulations on finishing Machine Learning Specialization", "Great work completing the course requirements. Your verified certificate of completion is now viewable on your profile.")
    ]
    comm_samples = []
    for i, (s, b) in enumerate(commercial_data):
        full_text = f"Subject: {s}\n\nBody: {b}"
        h = get_hash(full_text)
        seen_hashes.add(h)
        comm_samples.append({
            "sample_id": f"comm_{i:03d}",
            "subject": s,
            "body": b,
            "label": "legitimate",
            "source": "commercial_transactional",
            "sha256": h
        })

    legit_all = enron_samples + trec5_b_samples + comm_samples
    print(f"Total legitimate samples: {len(legit_all)}")

    # Collect phishing emails (TREC-5 Phishing + curated distinct lures)
    phish_samples = collect_unique_samples(trec5_phish, "phishing", "meajor_trec5_phish", max_samples=500, prefix="trec5_p")
    curated_phish = [
        ("URGENT: Microsoft 365 Password Expiration Notice", "Your Microsoft 365 password expires in 2 hours. Keep current password by verifying your credentials immediately at http://login-microsoftonline-verify.xyz/auth."),
        ("Security Alert: Unauthorized sign-in detected", "We detected an unauthorized sign-in attempt to your account from Moscow, Russia. Sign in now at http://secure-account-login.top/verify to secure your identity."),
        ("Action Required: Your PayPal account has been limited", "Due to suspicious transactions, your PayPal account has been restricted. Click here to confirm your debit card and restore full account access."),
        ("DocuSign: Please review and sign electronic document", "You have received an encrypted confidential document via DocuSign. View and decrypt document by logging in with your organization email credentials at http://docusign-decryption-auth.club/doc."),
        ("IT HelpDesk: Mandatory Multi-Factor Authentication update", "All employees are required to verify their Duo/Okta MFA token within 24 hours to prevent account lockout. Enter your corporate credentials at http://okta-mfa-support.xyz/auth."),
        ("Dropbox: Critical file transfer pending deletion", "A client shared 4 encrypted design files with you via Dropbox Transfer. Access expires today. Sign in to view files at http://dropbox-secure-cloud.link/transfer."),
        ("Adobe Creative Cloud: Payment authorization failure", "We could not process your monthly subscription payment. Your creative apps will be deactivated in 24 hours unless you update billing at http://adobe-billing-confirm.xyz."),
        ("DHL Express: Parcel delivery failure - Address confirmation needed", "Package #DHL-98421 could not be delivered due to an incomplete street address. Pay the 1.99 redelivery fee and update details at http://dhl-express-redelivery.bid/tracking."),
        ("Amazon: Your order #402-98401 has been flagged for fraud", "A suspicious purchase of iPhone 16 Pro was charged to your card. If you did not make this purchase, cancel the charge immediately at http://amazon-fraud-cancellation.xyz/order."),
        ("Wells Fargo Alert: Suspicious debit transaction of $940.00", "Did you authorize this transaction at Walmart store #3812? If NO, verify your debit card number and PIN immediately at http://wellsfargo-fraud-verify.top/auth.")
    ]
    for i, (s, b) in enumerate(curated_phish):
        full_text = f"Subject: {s}\n\nBody: {b}"
        h = get_hash(full_text)
        seen_hashes.add(h)
        phish_samples.append({
            "sample_id": f"phish_cur_{i:03d}",
            "subject": s,
            "body": b,
            "label": "phishing",
            "source": "curated_phishing",
            "sha256": h
        })
    print(f"Total phishing samples: {len(phish_samples)}")

    # Collect BEC emails (from Nigerian Fraud corpus + curated executive scenarios)
    bec_samples = collect_unique_samples(df_bec, "bec", "nigerian_fraud_corpus", max_samples=500, prefix="bec_nig")
    curated_bec = [
        ("Confidential Wire Transfer Request", "Are you at your desk right now? I need you to process an urgent confidential wire transfer of $48,500 to our acquisition escrow account. Keep this strictly between us until the press release. Reply with availability."),
        ("Quick favor - Payroll direct deposit update", "Hi HR, I recently changed my primary banking institution. Could you please update my direct deposit routing number for this week's payroll run? Attached is the new voided check."),
        ("Urgent Vendor Payment Change Notice", "Please be advised that our banking details have changed due to an ongoing financial audit. Remit all pending invoice payments to our new account details provided below. Do not use previous banking instructions."),
        ("Need your assistance with Apple gift cards", "I am in an executive meeting and need your help. Please purchase 10 Apple gift cards ($100 each) for our client appreciation presentation. Scratch the back and email photos of the codes to me as soon as possible."),
        ("Urgent request from the CEO", "Are you available to handle a time-sensitive financial settlement? We have an outbound settlement deadline of $74,200 due by 4 PM. Reply immediately so I can send the wiring instructions."),
        ("Confidential Transaction Inquiry", "I need you to handle an urgent wire transfer for an off-market consultation. I cannot take calls right now because I am in a closed-door board meeting. Let me know once you are ready."),
        ("Direct Deposit Account Modification", "Hello, I would like to update my bank account information on file for future salary disbursements. Let me know what information or documentation is required."),
        ("Follow up on invoice settlement", "Please expedite payment on the attached revised invoice #9042. Our treasury department has updated the beneficiary account coordinates. Confirm receipt."),
        ("International SWIFT payment instructions", "Regarding the overseas supplier settlement: routing has been modified by intermediary bank. Send $62,000 via SWIFT to new IBAN provided in attachment."),
        ("Are you in the office?", "Quick question regarding pending accounts payable. Are you able to issue a cashier check or electronic ACH transfer this afternoon? Let me know.")
    ]
    for i, (s, b) in enumerate(curated_bec):
        full_text = f"Subject: {s}\n\nBody: {b}"
        h = get_hash(full_text)
        seen_hashes.add(h)
        bec_samples.append({
            "sample_id": f"bec_cur_{i:03d}",
            "subject": s,
            "body": b,
            "label": "bec",
            "source": "curated_bec",
            "sha256": h
        })
    print(f"Total BEC samples: {len(bec_samples)}")

    # Target balanced subset: 500 samples per class = 1500 total
    min_count = min(len(legit_all), len(phish_samples), len(bec_samples), 500)
    print(f"Balancing classes to {min_count} samples each ({min_count * 3} total)...")

    random.shuffle(legit_all)
    random.shuffle(phish_samples)
    random.shuffle(bec_samples)

    final_legit = legit_all[:min_count]
    final_phish = phish_samples[:min_count]
    final_bec = bec_samples[:min_count]

    # Stratified 70% Train, 15% Val, 15% Test
    n_train_c = int(min_count * 0.70) # 350
    n_val_c = int(min_count * 0.15)   # 75
    # remainder in test               # 75

    train_data = final_legit[:n_train_c] + final_phish[:n_train_c] + final_bec[:n_train_c]
    val_data = final_legit[n_train_c : n_train_c + n_val_c] + final_phish[n_train_c : n_train_c + n_val_c] + final_bec[n_train_c : n_train_c + n_val_c]
    test_data = final_legit[n_train_c + n_val_c :] + final_phish[n_train_c + n_val_c :] + final_bec[n_train_c + n_val_c :]

    random.shuffle(train_data)
    random.shuffle(val_data)
    random.shuffle(test_data)

    print(f"\nFinal Partition Sizes:")
    print(f"  Train: {len(train_data)} ({sum(1 for s in train_data if s['label']=='legitimate')} legit, {sum(1 for s in train_data if s['label']=='phishing')} phish, {sum(1 for s in train_data if s['label']=='bec')} bec)")
    print(f"  Val:   {len(val_data)} ({sum(1 for s in val_data if s['label']=='legitimate')} legit, {sum(1 for s in val_data if s['label']=='phishing')} phish, {sum(1 for s in val_data if s['label']=='bec')} bec)")
    print(f"  Test:  {len(test_data)} ({sum(1 for s in test_data if s['label']=='legitimate')} legit, {sum(1 for s in test_data if s['label']=='phishing')} phish, {sum(1 for s in test_data if s['label']=='bec')} bec)")

    # Verify zero leakage across partitions
    train_hashes = set(s["sha256"] for s in train_data)
    val_hashes = set(s["sha256"] for s in val_data)
    test_hashes = set(s["sha256"] for s in test_data)

    assert len(train_hashes.intersection(val_hashes)) == 0, "LEAKAGE: Train & Val overlap!"
    assert len(train_hashes.intersection(test_hashes)) == 0, "LEAKAGE: Train & Test overlap!"
    assert len(val_hashes.intersection(test_hashes)) == 0, "LEAKAGE: Val & Test overlap!"
    print("VERIFIED: Zero duplicate content hash overlap across splits!")

    split_manifest = {
        "metadata": {
            "title": "Leak-Free Multiclass Threat Detection Split Manifest",
            "deduplication_method": "SHA-256 Content Hash Normalization",
            "splitting_method": "Stratified Disjoint Hash Assignment (Zero Content Leakage)",
            "seed": seed,
            "total_samples": len(train_data) + len(val_data) + len(test_data),
            "splits": {
                "train": len(train_data),
                "val": len(val_data),
                "test": len(test_data)
            },
            "class_distribution_per_split": {
                "train": {"legitimate": n_train_c, "phishing": n_train_c, "bec": n_train_c},
                "val": {"legitimate": n_val_c, "phishing": n_val_c, "bec": n_val_c},
                "test": {"legitimate": len(final_legit) - n_train_c - n_val_c, "phishing": len(final_phish) - n_train_c - n_val_c, "bec": len(final_bec) - n_train_c - n_val_c}
            }
        },
        "samples": []
    }

    for split_name, split_list in [("train", train_data), ("val", val_data), ("test", test_data)]:
        file_path = os.path.join(PROCESSED_DIR, f"clean_{split_name}.json")
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(split_list, f, indent=2)
        print(f"Saved: {file_path}")

        for s in split_list:
            split_manifest["samples"].append({
                "sample_id": s["sample_id"],
                "split": split_name,
                "label": s["label"],
                "source": s["source"],
                "sha256": s["sha256"]
            })

    with open(SPLIT_MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(split_manifest, f, indent=2)
    print(f"Saved Split Manifest to: {SPLIT_MANIFEST_PATH}")

    # Update Dataset Manifest
    update_dataset_manifest()

def update_dataset_manifest():
    manifest_data = {
        "generated_at": pd.Timestamp.now(tz="UTC").isoformat(),
        "storage_directory": RAW_DIR,
        "governance_rule": "Stored in ignored backend/data/ directory. Never committed to source control.",
        "datasets": [
            {
                "id": "meajor_v2",
                "name": "MeAJOR: Merged email Assets from Joint Open-source Repositories v2.0",
                "record_id": "18471483",
                "doi": "10.5281/zenodo.18471483",
                "license": "Creative Commons Attribution 4.0 International (CC-BY-4.0)",
                "filename": "meajor_cleaned_preprocessed.parquet.gzip",
                "size_bytes": os.path.getsize(MEAJOR_PATH) if os.path.exists(MEAJOR_PATH) else 86278230,
                "sha256": "5a9de6c207634f068928ed0cc68d78ee2fd594ed9a587daf4048974c95715c1a",
                "total_rows": 108685,
                "sources_included": ["trec5", "trec6", "trec7"],
                "anonymization_note": "Replaces entities with [NAME], [URL], [PHONE], [ORGANIZATION]. Usable for text classification; unusable for URL/domain forensics."
            },
            {
                "id": "zenodo_curated_enron",
                "name": "Phishing Email Curated Datasets - Enron Corporate Subset",
                "record_id": "8339691",
                "doi": "10.5281/zenodo.8339691",
                "license": "Creative Commons Attribution 4.0 International (CC-BY-4.0)",
                "filename": "Enron.csv",
                "size_bytes": os.path.getsize(ENRON_PATH) if os.path.exists(ENRON_PATH) else 44837129,
                "sha256": "c3b38cff06e23bba3043818e6c7ea84414f52636a0fb4be2880c2fdb8f8fe0ee",
                "total_rows": 29767,
                "provenance_note": "Label 0 represents authentic corporate email from Enron Corp. Label 1 contains merged external spam/phish and must not be used as Enron benign."
            },
            {
                "id": "zenodo_curated_nigerian_fraud",
                "name": "Phishing Email Curated Datasets - Nigerian Fraud (BEC Corpus)",
                "record_id": "8339691",
                "doi": "10.5281/zenodo.8339691",
                "license": "Creative Commons Attribution 4.0 International (CC-BY-4.0)",
                "filename": "Nigerian_Fraud.csv",
                "size_bytes": os.path.getsize(NIGERIAN_FRAUD_PATH) if os.path.exists(NIGERIAN_FRAUD_PATH) else 9192393,
                "sha256": hashlib.sha256(open(NIGERIAN_FRAUD_PATH, "rb").read()).hexdigest() if os.path.exists(NIGERIAN_FRAUD_PATH) else "unknown",
                "total_rows": 3332,
                "provenance_note": "Contains historical Advance-Fee fraud, wire redirection, and confidential business solicitation emails, serving as realistic BEC corpus."
            }
        ]
    }
    with open(DATASET_MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(manifest_data, f, indent=2)
    print(f"Saved Dataset Manifest to: {DATASET_MANIFEST_PATH}")

if __name__ == "__main__":
    build_splits()
