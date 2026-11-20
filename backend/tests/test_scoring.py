import pytest
from app.services.scoring.threat_scorer import ThreatScorer

def test_threat_scorer_safe_email():
    bert_result = {
        "predicted_label": "legitimate",
        "confidence": 0.94,
        "probabilities": {"legitimate": 0.94, "phishing": 0.03, "bec": 0.03}
    }
    auth_results = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    
    score_res = ThreatScorer.calculate_score(
        bert_result=bert_result,
        auth_results=auth_results,
        url_analyses=[],
        attachment_analyses=[],
        qr_codes=[],
        sender_email="alice@company.com",
        sender_name="Alice Smith",
        sender_domain="company.com"
    )

    assert score_res["threat_level"] == "safe"
    assert score_res["threat_score"] < 0.25
    assert "No threat detected" in score_res["recommended_action"]
    assert len(score_res["observed_signals"]) > 0

def test_threat_scorer_phishing_email():
    bert_result = {
        "predicted_label": "phishing",
        "confidence": 0.91,
        "probabilities": {"legitimate": 0.02, "phishing": 0.91, "bec": 0.07}
    }
    auth_results = {"spf": "fail", "dkim": "none", "dmarc": "fail"}
    url_analyses = [{
        "url": "http://login.micros0ft-portal.xyz/verify",
        "defanged": "hxxp://login.micros0ft-portal[.]xyz/verify",
        "impersonated_brand": "microsoft",
        "risk_score": 0.85,
        "risk_indicators": ["Brand impersonation: microsoft", "Suspicious TLD: .xyz"]
    }]

    score_res = ThreatScorer.calculate_score(
        bert_result=bert_result,
        auth_results=auth_results,
        url_analyses=url_analyses,
        attachment_analyses=[],
        qr_codes=[],
        sender_email="security@micros0ft-portal.xyz",
        sender_name="Microsoft Support",
        sender_domain="micros0ft-portal.xyz"
    )

    assert score_res["threat_level"] in ["high", "critical"]
    assert score_res["threat_score"] >= 0.80
    assert "Quarantine" in score_res["recommended_action"]
    assert "score_breakdown" in score_res

def test_threat_scorer_bec_email():
    bert_result = {
        "predicted_label": "bec",
        "confidence": 0.92,
        "probabilities": {"legitimate": 0.03, "phishing": 0.05, "bec": 0.92}
    }
    auth_results = {"spf": "pass", "dkim": "pass", "dmarc": "none"}
    
    score_res = ThreatScorer.calculate_score(
        bert_result=bert_result,
        auth_results=auth_results,
        url_analyses=[],
        attachment_analyses=[],
        qr_codes=[],
        sender_email="john.smith.ceo.exec@gmail.com",
        sender_name="John Smith (CEO)",
        sender_domain="gmail.com"
    )

    assert score_res["threat_level"] in ["medium", "high", "critical"]
    assert "Executive or IT support title" in " ".join(score_res["observed_signals"])
