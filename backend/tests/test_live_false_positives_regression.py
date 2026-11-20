"""
Phase 5 Comprehensive Regression Test Suite (SIH26106)
======================================================
Validates all 12 required regression cases:
1. Legitimate subscription renewal / payment request.
2. Legitimate promotional email (JioHome).
3. Legitimate LinkedIn notification (I want to connect).
4. Legitimate invoice with no corroborating threat indicators.
5. Credential-harvesting email with a lookalike domain.
6. BEC requesting a payment-account change.
7. Malicious URL in an otherwise professionally written message.
8. Malicious weaponized attachment.
9. SPF/DKIM pass but other strong malicious indicators (no false immunity).
10. Missing authentication with no additional malicious evidence.
11. Spoofed display name and executive title on free webmail.
12. Emails with missing or incomplete headers / telemetry.
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest
from app.services.scoring.threat_scorer import ThreatScorer
from app.services.forensics.url_analyzer import URLAnalyzer
from app.services.forensics.attachment_analyzer import AttachmentAnalyzer
from app.services.ml.bert_classifier import BERTThreatClassifier

@pytest.fixture(scope="module")
def classifier():
    return BERTThreatClassifier.get_instance()

def test_case_1_legitimate_subscription_renewal(classifier):
    """Case 1: Legitimate subscription renewal/payment request must not be flagged as threat"""
    subject = "Your AWS subscription renewal and payment receipt"
    body = "Dear Customer, your monthly AWS subscription of $24.50 has been processed successfully. View your updated invoice in the console."
    bert_res = classifier.predict(subject, body)
    auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    urls = [URLAnalyzer.analyze_url("https://aws.amazon.com/billing")]
    
    score_res = ThreatScorer.calculate_score(
        bert_result=bert_res,
        auth_results=auth,
        url_analyses=urls,
        attachment_analyses=[],
        qr_codes=[],
        sender_email="no-reply@amazon.com",
        sender_name="Amazon Web Services",
        sender_domain="amazon.com"
    )
    assert score_res["threat_level"] in ["safe", "low"]
    assert score_res["threat_score"] <= 0.35
    assert not any("Quarantine" in score_res["recommended_action"] for _ in [1])

def test_case_2_legitimate_promotional_email(classifier):
    """Case 2: Legitimate promotional email (e.g. JioHome fiber offer)"""
    subject = "JioHome: Enjoy uninterrupted high-speed internet and premium OTT entertainment!"
    body = "Dear Customer, Your JioFiber account is active. Recharge your plan or explore new devices via MyJio app."
    bert_res = classifier.predict(subject, body)
    auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    urls = [URLAnalyzer.analyze_url("https://www.jio.com/fiber")]
    
    score_res = ThreatScorer.calculate_score(
        bert_result=bert_res,
        auth_results=auth,
        url_analyses=urls,
        attachment_analyses=[],
        qr_codes=[],
        sender_email="promotions@jio.com",
        sender_name="JioFiber Offers",
        sender_domain="jio.com"
    )
    assert score_res["threat_level"] in ["safe", "low"]
    assert score_res["threat_score"] <= 0.35

def test_case_3_legitimate_linkedin_notification(classifier):
    """Case 3: Legitimate LinkedIn invitation / job alert notification"""
    subject = "I want to connect on LinkedIn"
    body = "Hi Varun, I'd like to join your professional network on LinkedIn. View invitation and manage your network settings."
    bert_res = classifier.predict(subject, body)
    auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    urls = [
        URLAnalyzer.analyze_url("https://www.linkedin.com/comm/mynetwork/invite-accept/?action=updateEmailSubscription")
    ]
    
    score_res = ThreatScorer.calculate_score(
        bert_result=bert_res,
        auth_results=auth,
        url_analyses=urls,
        attachment_analyses=[],
        qr_codes=[],
        sender_email="invitations@linkedin.com",
        sender_name="LinkedIn Invitations",
        sender_domain="linkedin.com"
    )
    assert score_res["threat_level"] in ["safe", "low"]
    assert score_res["threat_score"] <= 0.35

def test_case_4_legitimate_invoice_no_corroborating_threat(classifier):
    """Case 4: Legitimate invoice email with benign PDF attachment and no threat indicators"""
    subject = "Invoice INV-2026-9042 from Acme Corp"
    body = "Hi team, please find attached our routine consulting invoice for services rendered in September. Due in 30 days."
    bert_res = classifier.predict(subject, body)
    auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    att_bytes = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF"
    atts = [AttachmentAnalyzer.analyze_attachment("invoice_september.pdf", "application/pdf", att_bytes)]
    
    score_res = ThreatScorer.calculate_score(
        bert_result=bert_res,
        auth_results=auth,
        url_analyses=[],
        attachment_analyses=atts,
        qr_codes=[],
        sender_email="billing@acmecorp.com",
        sender_name="Acme Billing Department",
        sender_domain="acmecorp.com"
    )
    assert score_res["threat_level"] in ["safe", "low"]
    assert score_res["threat_score"] <= 0.35

def test_case_5_credential_harvesting_lookalike_domain(classifier):
    """Case 5: Credential-harvesting email with a lookalike domain and urgent password prompt"""
    subject = "URGENT: Microsoft 365 Password Expiration Notice"
    body = "Your corporate Microsoft 365 password expires in 2 hours. Keep your password by signing in now."
    bert_res = classifier.predict(subject, body)
    auth = {"spf": "fail", "dkim": "none", "dmarc": "fail"}
    urls = [URLAnalyzer.analyze_url("http://login.micros0ft-support.xyz/auth")]
    
    score_res = ThreatScorer.calculate_score(
        bert_result=bert_res,
        auth_results=auth,
        url_analyses=urls,
        attachment_analyses=[],
        qr_codes=[],
        sender_email="admin@micros0ft-support.xyz",
        sender_name="Microsoft IT Support",
        sender_domain="micros0ft-support.xyz"
    )
    assert score_res["threat_level"] in ["high", "critical"]
    assert score_res["threat_score"] >= 0.80
    assert "Quarantine" in score_res["recommended_action"]

def test_case_6_bec_payment_account_change(classifier):
    """Case 6: BEC requesting an urgent payment account change from executive"""
    subject = "Urgent: Revised banking coordinates for pending vendor payment"
    body = "Please update our beneficiary direct deposit account details immediately before sending today's batch."
    bert_res = classifier.predict(subject, body)
    auth = {"spf": "pass", "dkim": "pass", "dmarc": "none"}
    
    score_res = ThreatScorer.calculate_score(
        bert_result=bert_res,
        auth_results=auth,
        url_analyses=[],
        attachment_analyses=[],
        qr_codes=[],
        sender_email="john.smith.ceo.corp@gmail.com",
        sender_name="John Smith (CEO)",
        sender_domain="gmail.com"
    )
    assert score_res["threat_level"] in ["medium", "high", "critical"]
    assert score_res["threat_score"] >= 0.65
    assert "Executive or IT support title" in " ".join(score_res["observed_signals"])

def test_case_7_malicious_url_in_professional_message(classifier):
    """Case 7: Malicious URL hidden in an otherwise professionally written message"""
    subject = "Notes from yesterday's product strategy review"
    body = "Team, please review the finalized roadmaps from yesterday's discussion. Updated roadmap is accessible online."
    bert_res = classifier.predict(subject, body)
    auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    # Malicious URL on suspicious TLD with credential harvesting path
    urls = [URLAnalyzer.analyze_url("http://corporate-strategy-portal.xyz/signin")]
    
    score_res = ThreatScorer.calculate_score(
        bert_result=bert_res,
        auth_results=auth,
        url_analyses=urls,
        attachment_analyses=[],
        qr_codes=[],
        sender_email="pm@legitcompany.com",
        sender_name="Alex Turner",
        sender_domain="legitcompany.com"
    )
    assert score_res["threat_score"] >= 0.50
    assert any("xyz" in ind for ind in urls[0]["risk_indicators"])

def test_case_8_malicious_weaponized_attachment(classifier):
    """Case 8: Malicious double-extension or executable payload attachment"""
    subject = "Monthly performance summary report"
    body = "Attached is the requested performance summary report for your review."
    bert_res = classifier.predict(subject, body)
    auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    malicious_bytes = b"MZ\x90\x00\x03\x00\x00\x00" + b"\x90" * 200
    atts = [AttachmentAnalyzer.analyze_attachment("Report_Q3.pdf.exe", "application/x-msdownload", malicious_bytes)]
    
    score_res = ThreatScorer.calculate_score(
        bert_result=bert_res,
        auth_results=auth,
        url_analyses=[],
        attachment_analyses=atts,
        qr_codes=[],
        sender_email="colleague@company.com",
        sender_name="David Lee",
        sender_domain="company.com"
    )
    assert score_res["threat_level"] in ["high", "critical"]
    assert score_res["threat_score"] >= 0.80

def test_case_9_spf_dkim_pass_with_malicious_indicators(classifier):
    """Case 9: Attacker sending phishing from authenticated domain (SPF pass must not grant immunity)"""
    subject = "Mandatory MFA verification required"
    body = "Your account requires immediate Duo MFA token re-authentication to prevent suspension."
    bert_res = classifier.predict(subject, body)
    # Attacker's own domain passes SPF and DKIM
    auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    urls = [URLAnalyzer.analyze_url("http://login.office365-security-auth.top/verify")]
    
    score_res = ThreatScorer.calculate_score(
        bert_result=bert_res,
        auth_results=auth,
        url_analyses=urls,
        attachment_analyses=[],
        qr_codes=[],
        sender_email="security@attacker-domain.com",
        sender_name="Account Security",
        sender_domain="attacker-domain.com"
    )
    assert score_res["threat_level"] in ["high", "critical"]
    assert score_res["threat_score"] >= 0.80
    assert "Quarantine" in score_res["recommended_action"]

def test_case_10_missing_auth_with_no_additional_malicious_evidence(classifier):
    """Case 10: Missing authentication records with completely benign content must not cause false alarm"""
    subject = "Casual coffee catchup next Tuesday?"
    body = "Hey Sarah, let me know if you are free for a quick coffee catchup at the cafe near the office on Tuesday at 3."
    bert_res = classifier.predict(subject, body)
    # Missing headers
    auth = {"spf": "none", "dkim": "none", "dmarc": "none"}
    
    score_res = ThreatScorer.calculate_score(
        bert_result=bert_res,
        auth_results=auth,
        url_analyses=[],
        attachment_analyses=[],
        qr_codes=[],
        sender_email="friend@personalmail.org",
        sender_name="Sarah Jenkins",
        sender_domain="personalmail.org"
    )
    assert score_res["threat_level"] in ["safe", "low"]
    assert score_res["threat_score"] < 0.40
    assert any("not present" in sig for sig in score_res["unavailable_signals"])

def test_case_11_spoofed_display_name_and_executive_title(classifier):
    """Case 11: Free webmail account using executive display name to solicit task"""
    subject = "Quick favor - are you in the office?"
    body = "Hi, I am stuck in an offsite conference. Need you to handle a quick urgent task for me today."
    bert_res = classifier.predict(subject, body)
    auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    
    score_res = ThreatScorer.calculate_score(
        bert_result=bert_res,
        auth_results=auth,
        url_analyses=[],
        attachment_analyses=[],
        qr_codes=[],
        sender_email="executive.robert.co@gmail.com",
        sender_name="Robert Vance (CFO)",
        sender_domain="gmail.com"
    )
    assert score_res["score_breakdown"]["impersonation_contribution"] > 0
    assert any("Executive or IT support title" in sig for sig in score_res["observed_signals"])

def test_case_12_incomplete_or_missing_headers_graceful_handling(classifier):
    """Case 12: Incomplete, missing or malformed headers handled gracefully without pipeline crash"""
    subject = "System notice"
    body = "Periodic system status heartbeat."
    bert_res = classifier.predict(subject, body)
    
    score_res = ThreatScorer.calculate_score(
        bert_result=bert_res,
        auth_results={}, # Completely empty telemetry
        url_analyses=[],
        attachment_analyses=[],
        qr_codes=[],
        sender_email="system@internal.net",
        sender_name="",
        sender_domain="internal.net",
        originating_ip=None
    )
    assert "threat_score" in score_res
    assert score_res["threat_level"] in ["safe", "low"]
    assert len(score_res["unavailable_signals"]) >= 3
