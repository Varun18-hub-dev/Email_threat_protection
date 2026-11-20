import pytest
from app.services.forensics.url_analyzer import URLAnalyzer
from app.services.forensics.attachment_analyzer import AttachmentAnalyzer
from app.services.forensics.ip_geolocation import IPGeolocationService

def test_url_analyzer_defanging():
    raw = "http://malicious-login-site.xyz/verify?token=123"
    defanged = URLAnalyzer.defang(raw)
    assert defanged == "hxxp://malicious-login-site[.]xyz/verify?token=123"

def test_url_analyzer_brand_impersonation():
    # Attempted typo-squat of microsoft
    res = URLAnalyzer.analyze_url("https://login.micros0ft-support.xyz/auth")
    assert res["impersonated_brand"] == "microsoft"
    assert res["is_suspicious_tld"] is True
    assert res["risk_score"] >= 0.5

def test_url_analyzer_entropy():
    # Random DGA domain
    res = URLAnalyzer.analyze_url("http://x89qzk2mwpq91a0.biz/endpoint")
    assert res["domain_entropy"] > 3.0

def test_attachment_double_extension():
    data = b"MZ\x90\x00\x03TestPayload"
    res = AttachmentAnalyzer.analyze_attachment("invoice.pdf.exe", "application/octet-stream", data)
    assert res["is_suspicious"] is True
    assert res["risk_score"] >= 0.8
    assert len(res["sha256"]) == 64

def test_ip_geolocation():
    geo = IPGeolocationService.get_geolocation("8.8.8.8")
    assert geo["valid"] is True
    assert geo["country"] == "United States"
    assert "Does NOT pinpoint an individual perpetrator" in geo["disclaimer"]
