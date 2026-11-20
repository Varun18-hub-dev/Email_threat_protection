import os
import pytest
from app.services.parser.email_parser import EmailParser

FIXTURES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures")

def test_parse_legitimate_eml():
    eml_path = os.path.join(FIXTURES_DIR, "legitimate_business.eml")
    with open(eml_path, "rb") as f:
        norm = EmailParser.parse_eml_bytes(f.read())

    assert "Cloud Infrastructure" in norm.subject
    assert norm.sender_email == "david.chen@enterprise-corp.com"
    assert norm.sender_name == "David Chen"
    assert norm.auth_results["spf"] == "pass"
    assert norm.auth_results["dkim"] == "pass"
    assert norm.auth_results["dmarc"] == "pass"
    assert norm.originating_ip == "8.8.8.8"

def test_parse_phishing_eml():
    eml_path = os.path.join(FIXTURES_DIR, "phishing_credential_theft.eml")
    with open(eml_path, "rb") as f:
        norm = EmailParser.parse_eml_bytes(f.read())

    assert "password expires" in norm.subject.lower()
    assert norm.sender_email == "support@microsoft-security-alert-center.xyz"
    assert norm.auth_results["spf"] == "fail"
    assert norm.originating_ip == "194.26.29.112"
    assert len(norm.urls) >= 1
    assert any("login.microsoftonline-verify-auth.xyz" in u for u in norm.urls)

def test_parse_weaponized_attachment():
    eml_path = os.path.join(FIXTURES_DIR, "weaponized_attachment.eml")
    with open(eml_path, "rb") as f:
        norm = EmailParser.parse_eml_bytes(f.read())

    assert len(norm.attachments) == 1
    att = norm.attachments[0]
    assert att["name"] == "Statement_Invoice_99102.pdf.exe"
    assert len(att["sha256"]) == 64
