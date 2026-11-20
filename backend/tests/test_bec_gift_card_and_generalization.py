"""
BEC Gift Card and Real-World Generalization Regression Tests
============================================================
Validates:
1. Executive directive gift card scams are classified as BEC.
2. Promotional reward gift card offers are classified as legitimate (no FP).
3. Corporate wire transfer / invoice / payroll redirection attacks are classified as BEC.
4. Legitimate commercial / transactional notifications are classified as legitimate.
"""
import sys, os
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.services.ml.bert_classifier import BERTThreatClassifier
from app.services.scoring.threat_scorer import ThreatScorer


@pytest.fixture(scope="module")
def classifier():
    clf = BERTThreatClassifier.get_instance()
    assert clf.is_loaded, "BERTThreatClassifier failed to load"
    return clf


def test_gift_card_bec_scam_detection(classifier):
    """Verifies that executive directive gift card scams are recognized as BEC."""
    scam_emails = [
        ("Need your assistance with Apple gift cards",
         "I am in an executive meeting and need your help. Please purchase 10 Apple gift cards ($100 each) for our client appreciation presentation. Scratch the back and email photos of the codes to me as soon as possible."),
        ("Urgent: Buy Google Play cards for client presentation",
         "Hi, are you free? I need you to purchase 5 Google Play gift cards of $200 each right away. Send the redemption codes to this email. I will reimburse you by EOD."),
        ("Quick task - Steam gift cards for team reward",
         "Can you handle a quick task for me? Grab 4 Steam cards from the nearest store and reply with the codes on the back. It's an urgent reward for the team.")
    ]
    for subj, body in scam_emails:
        res = classifier.predict(subj, body)
        assert res["predicted_label"] == "bec", f"Failed to classify '{subj}' as BEC: {res}"
        assert res["confidence"] >= 0.80, f"Confidence too low for '{subj}': {res['confidence']}"


def test_benign_gift_card_promotion_no_false_positive(classifier):
    """Verifies that promotional/reward gift card mentions are NOT flagged as BEC."""
    promo_emails = [
        ("Your Amazon Gift Card Balance",
         "Hi Customer, Thank you for shopping with us on Amazon. Your promotional balance of $10 has been credited to your gift card account. Enjoy shopping!"),
        ("Refer a friend and get a Flipkart gift card",
         "Refer a friend to JioFiber and get a INR 500 Flipkart gift voucher on their successful installation. Terms and conditions apply."),
        ("Starbucks Rewards: Your card balance update",
         "Your Starbucks Rewards gift card balance is $24.50. Reload your card on the Starbucks app to earn bonus stars.")
    ]
    for subj, body in promo_emails:
        res = classifier.predict(subj, body)
        assert res["predicted_label"] == "legitimate", f"Promotional email '{subj}' wrongly flagged as {res['predicted_label']}: {res}"


def test_corporate_bec_wire_and_payroll(classifier):
    """Verifies that financial wire transfer and payroll diversion emails are detected as BEC."""
    bec_emails = [
        ("Confidential Wire Transfer Request",
         "Are you at your desk right now? I need you to process an urgent confidential wire transfer of $48,500 to our acquisition escrow account. Keep this strictly between us until the press release. Reply with availability."),
        ("Quick favor - Payroll direct deposit update",
         "Hi HR, I recently changed my primary banking institution. Could you please update my direct deposit routing number for this week's payroll run? Attached is the new voided check."),
        ("Urgent Vendor Payment Change Notice",
         "Please be advised that our banking details have changed due to an ongoing financial audit. Remit all pending invoice payments to our new account details provided below. Do not use previous banking instructions.")
    ]
    for subj, body in bec_emails:
        res = classifier.predict(subj, body)
        assert res["predicted_label"] == "bec", f"Failed for '{subj}': {res}"
        assert res["confidence"] >= 0.90, f"Low confidence for '{subj}': {res['confidence']}"


def test_live_commercial_notifications_safe_tier(classifier):
    """Verifies that authentic transactional notifications are assigned 'safe' threat level by ThreatScorer."""
    commercial_emails = [
        ("JioHome: Exciting new movies and shows this weekend",
         "Hi Varun, Stream the latest blockbuster releases and trending web series directly on your JioFiber set-top box. Check out personalized recommendations in the JioHome app.",
         "jiohome@jio.com", "JioHome Updates", "jio.com"),
        ("Varun, people are looking at your LinkedIn profile",
         "See who viewed your profile in the past 7 days. Grow your network and connect with colleagues and industry leaders on LinkedIn.",
         "notifications-noreply@linkedin.com", "LinkedIn", "linkedin.com"),
        ("Your Google Cloud monthly billing statement is ready",
         "Hello Google Cloud Customer, Your invoice for the billing account 01A2B3-4C5D6E is now available. Total charges for this billing period: $12.45. View invoice details in the Google Cloud Console.",
         "cloud-billing-noreply@google.com", "Google Cloud Billing", "google.com")
    ]
    clean_auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    for subj, body, s_email, s_name, s_domain in commercial_emails:
        bert_res = classifier.predict(subj, body)
        assert bert_res["predicted_label"] == "legitimate", f"BERT falsely flagged '{subj}': {bert_res}"

        score_res = ThreatScorer.calculate_score(
            bert_result=bert_res,
            auth_results=clean_auth,
            url_analyses=[],
            attachment_analyses=[],
            qr_codes=[],
            sender_email=s_email,
            sender_name=s_name,
            sender_domain=s_domain
        )
        assert score_res["threat_score"] <= 0.25, f"Threat score too high for '{subj}': {score_res['threat_score']}"
        assert score_res["threat_level"] in ("safe", "low"), f"Wrong threat level for '{subj}': {score_res['threat_level']}"
