"""
Phase 6 Modular Forensics Evaluation Suite (SIH26106)
=====================================================
Independent evaluation of non-ML forensic intelligence components:
1. Header & relay reconstruction (trust boundaries & untrusted hops)
2. IP geolocation lookup & physical attribution limitation reporting
3. Domain and URL intelligence (entropy, typo-squatting, defanging)
4. IOC and graph correlation across multi-message incidents
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest
from app.services.parser.email_parser import EmailParser, NormalizedEmail
from app.services.forensics.ip_geolocation import IPGeolocationService
from app.services.forensics.url_analyzer import URLAnalyzer
from app.services.correlation.threat_correlator import ThreatCorrelator
from app.core.database import get_db, SessionLocal
from app.models.email_message import EmailMessage
from app.models.account import Account
from app.models.indicator import Indicator, EmailIndicator

# -------------------------------------------------------------
# 1. Header and Relay Reconstruction
# -------------------------------------------------------------
def test_header_relay_trust_boundary_reconstruction():
    """Verify that internal hops are excluded and external originating IP is correctly isolated"""
    eml = (
        "From: alert@external-service.com\r\n"
        "To: victim@company.com\r\n"
        "Subject: Routine Notification\r\n"
        "Date: Fri, 17 Oct 2026 10:00:00 +0000\r\n"
        "Message-ID: <msg-12345@external-service.com>\r\n"
        "Received: from internal-gateway.company.local (10.0.1.5) by mail.company.com (10.0.1.2);\r\n"
        "Received: from edge-relay.external-service.com (185.220.101.5) by internal-gateway.company.local (10.0.1.5);\r\n"
        "Received: from client-origin.dsl.net (45.33.32.156) by edge-relay.external-service.com;\r\n"
        "\r\n"
        "This is a message body.\r\n"
    )
    norm = EmailParser.parse_eml_string(eml)
    
    # Earliest public IP in the Received chain (oldest hop) is 45.33.32.156
    assert norm.originating_ip == "45.33.32.156"
    assert norm.originating_ip_trusted is False
    assert len(norm.received_headers) == 3

def test_header_relay_no_public_ip_graceful_handling():
    """Verify when only internal/private addresses are present, originating IP reports None rather than crashing"""
    eml = (
        "From: local@corp.local\r\n"
        "To: dev@corp.local\r\n"
        "Subject: Internal memo\r\n"
        "Received: from app01.corp.local (192.168.1.10) by exchange.corp.local (10.0.0.1);\r\n"
        "\r\n"
        "Internal test message.\r\n"
    )
    norm = EmailParser.parse_eml_string(eml)
    assert norm.originating_ip is None

# -------------------------------------------------------------
# 2. IP Geolocation & Attribution Boundaries
# -------------------------------------------------------------
def test_ip_geolocation_accuracy_and_disclaimer():
    """Verify IP geolocation resolves known public ranges and explicitly states attribution boundaries"""
    geo_us = IPGeolocationService.get_geolocation("8.8.8.8")
    assert geo_us["valid"] is True
    assert geo_us["country"] == "United States"
    assert geo_us["country_code"] == "US"
    assert "Does NOT pinpoint an individual perpetrator" in geo_us["disclaimer"]

    geo_au = IPGeolocationService.get_geolocation("1.1.1.1")
    assert geo_au["valid"] is True
    assert geo_au["country"] == "Australia"
    assert geo_au["country_code"] == "AU"

def test_ip_geolocation_private_and_invalid_ips():
    """Verify private/loopback/invalid IPs return structured non-error response with valid=False or Internal label"""
    # Private / internal IPs
    for priv in ["127.0.0.1", "10.0.0.1", "192.168.1.50"]:
        res = IPGeolocationService.get_geolocation(priv)
        assert res["country"] == "Internal/Private Network"
    
    # Invalid / unparseable IPs
    for invalid in ["999.999.999.999", "not-an-ip", ""]:
        res = IPGeolocationService.get_geolocation(invalid)
        assert res["valid"] is False
        assert res["country"] == "Unknown"

# -------------------------------------------------------------
# 3. Domain & URL Intelligence
# -------------------------------------------------------------
def test_url_intelligence_metrics():
    """Verify domain entropy, defanging, homoglyph mapping, and brand impersonation independently"""
    # 1. Defanging
    assert URLAnalyzer.defang("http://phish.net/login") == "hxxp://phish[.]net/login"
    
    # 2. Entropy
    dga_domain = "x981273hjkalsd981273asdf.biz"
    assert URLAnalyzer.calculate_entropy(dga_domain) > 3.2
    
    # 3. Impersonation detection
    res = URLAnalyzer.analyze_url("https://login.micros0ft-portal.xyz/signin")
    assert res["impersonated_brand"] == "microsoft"
    assert res["is_suspicious_tld"] is True
    assert "signin" in res["suspicious_keywords_found"]

def test_url_intelligence_resilience_to_malformed():
    """Verify malformed and empty URLs do not raise exceptions"""
    res = URLAnalyzer.analyze_url("http://")
    assert res["is_suspicious"] is True
    assert any("Malformed" in ind for ind in res["risk_indicators"])

# -------------------------------------------------------------
# 4. IOC & Graph Correlation Across Messages
# -------------------------------------------------------------
def test_threat_correlator_cross_message_indexing():
    """Verify that multiple emails sharing malicious domains or hashes are linked to the same Indicator node"""
    import uuid
    uid = uuid.uuid4().hex[:8]
    test_domain = f"evil-gateway-{uid}.xyz"
    test_email = f"test_soc_{uid}@example.com"
    
    db = SessionLocal()
    try:
        # Create a test account
        account = Account(
            email_address=test_email,
            provider="gmail",
            sync_status="active",
            is_demo=True
        )
        db.add(account)
        db.commit()

        # Email 1: From campaign X with domain evil-gateway
        msg1 = EmailMessage(
            account_id=account.id,
            provider_message_id=f"campaign-msg-001-{uid}",
            subject="Urgent Security Check",
            sender_name="Security Desk",
            sender_email=f"support@{test_domain}",
            sender_domain=test_domain,
            threat_score=0.85,
            threat_level="high",
            threat_category="Credential Harvesting",
            is_demo=True
        )
        db.add(msg1)
        db.commit()

        url_analyses_1 = [{
            "url": f"http://{test_domain}/login",
            "domain": test_domain,
            "risk_score": 0.85,
            "risk_indicators": ["Suspicious TLD: .xyz"]
        }]
        ThreatCorrelator.index_email_indicators(db, msg1, url_analyses_1, [])

        # Email 2: Different user inbox, same campaign domain
        msg2 = EmailMessage(
            account_id=account.id,
            provider_message_id=f"campaign-msg-002-{uid}",
            subject="Account Locked Notice",
            sender_name="IT Support",
            sender_email=f"admin@{test_domain}",
            sender_domain=test_domain,
            threat_score=0.88,
            threat_level="high",
            threat_category="Credential Harvesting",
            is_demo=True
        )
        db.add(msg2)
        db.commit()

        url_analyses_2 = [{
            "url": f"http://{test_domain}/reset",
            "domain": test_domain,
            "risk_score": 0.85,
            "risk_indicators": ["Suspicious TLD: .xyz"]
        }]
        ThreatCorrelator.index_email_indicators(db, msg2, url_analyses_2, [])

        # Verify: Only ONE indicator record was created for the shared domain
        domain_inds = db.query(Indicator).filter(Indicator.value == test_domain).all()
        assert len(domain_inds) == 1
        ind = domain_inds[0]

        # Verify: Indicator is linked to BOTH emails
        links = db.query(EmailIndicator).filter(EmailIndicator.indicator_id == ind.id).all()
        linked_email_ids = [l.email_id for l in links]
        assert msg1.id in linked_email_ids
        assert msg2.id in linked_email_ids

    finally:
        db.rollback()
        db.close()
