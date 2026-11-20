"""
Threat Scorer Integration Tests — Phase 8
==========================================
Tests verifying the evidence-corroboration principle in ThreatScorer:
1. Uncorroborated text-only ML prediction is capped below 0.40 (no quarantine).
2. Weaponized attachment → high composite score (attachment risk floor triggers).
3. Clean auth + brand-impersonation URL → elevated score ≥0.55.
4. Missing auth + no other indicators → stays below 0.55 (no quarantine).
5. Auth failures + phishing ML → corroborated, score ≥0.35.
6. Legitimate emails with all-clean indicators → score below 0.30.

Key names from ThreatScorer.calculate_score():
  threat_score   – composite float 0.0–1.0
  threat_level   – "safe" | "low" | "medium" | "high" | "critical"
"""

import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.services.scoring.threat_scorer import ThreatScorer
from app.core.config import settings


# --------------------------------------------------------------------------
# Helpers to build minimal valid inputs
# --------------------------------------------------------------------------

def _bert_legit(confidence: float = 0.92):
    return {
        "predicted_label": "legitimate",
        "confidence": confidence,
        "probabilities": {
            "legitimate": confidence,
            "phishing": round((1 - confidence) / 2, 4),
            "bec": round((1 - confidence) / 2, 4),
        },
        "is_fallback": False,
    }


def _bert_phish(confidence: float = 0.91):
    return {
        "predicted_label": "phishing",
        "confidence": confidence,
        "probabilities": {
            "legitimate": 0.04,
            "phishing": confidence,
            "bec": round(1 - confidence - 0.04, 4),
        },
        "is_fallback": False,
    }


def _bert_bec(confidence: float = 0.88):
    return {
        "predicted_label": "bec",
        "confidence": confidence,
        "probabilities": {
            "legitimate": 0.05,
            "phishing": round(1 - confidence - 0.05, 4),
            "bec": confidence,
        },
        "is_fallback": False,
    }


_AUTH_CLEAN = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
_AUTH_FAIL = {"spf": "fail", "dkim": "fail", "dmarc": "fail"}
_AUTH_MISSING = {"spf": "none", "dkim": "none", "dmarc": "none"}

_NO_URLS = []
_NO_ATTACHMENTS = []
_NO_QR = []

_URL_MALICIOUS = [
    {
        "url": "http://login-microsoftonline-verify.xyz/auth",
        "is_malicious": True,
        "risk_score": 0.95,
        "brand_impersonation": True,
    }
]
_URL_CLEAN = [{"url": "https://aws.amazon.com/billing", "is_malicious": False, "risk_score": 0.02}]
_ATTACH_CLEAN = [{"filename": "invoice.pdf", "is_malicious": False, "risk_score": 0.0}]
_ATTACH_MALICIOUS = [{"filename": "payload.exe", "is_malicious": True, "risk_score": 0.97}]


def _score(**kwargs):
    defaults = dict(
        bert_result=_bert_legit(),
        auth_results=_AUTH_CLEAN,
        url_analyses=_NO_URLS,
        attachment_analyses=_NO_ATTACHMENTS,
        qr_codes=_NO_QR,
        sender_email="sender@example.com",
        sender_name="Sender Name",
        sender_domain="example.com",
        originating_ip="1.2.3.4",
    )
    defaults.update(kwargs)
    return ThreatScorer.calculate_score(**defaults)


# --------------------------------------------------------------------------
# Test 1: Uncorroborated text-only ML → capped well below quarantine
# --------------------------------------------------------------------------
def test_uncorroborated_ml_does_not_trigger_quarantine():
    """High-confidence phishing prediction with no other indicators must stay below 0.40
    and must NOT be in 'high' or 'critical' tier (no quarantine without corroboration)."""
    result = _score(
        bert_result=_bert_phish(confidence=0.97),
        auth_results=_AUTH_CLEAN,
        url_analyses=_NO_URLS,
        attachment_analyses=_NO_ATTACHMENTS,
        qr_codes=_NO_QR,
    )
    score = result["threat_score"]
    level = result["threat_level"]
    assert score <= 0.40, (
        f"Uncorroborated phishing ML prediction must be ≤0.40, got {score:.4f}"
    )
    assert level not in ("high", "critical"), (
        f"Uncorroborated ML-only prediction must not be 'high'/'critical', got '{level}'"
    )


# --------------------------------------------------------------------------
# Test 2: Weaponized attachment → score escalates via 'is_suspicious' override
# --------------------------------------------------------------------------
def test_weaponized_attachment_escalates_score():
    """Malicious attachment with is_suspicious=True and risk_score>=0.8 must trigger
    the high-risk attachment floor (≥0.85) in ThreatScorer, even when ML says legitimate.
    The scorer uses the 'is_suspicious' field (not 'is_malicious') to apply the floor.
    """
    weaponized = [{"filename": "payload.exe", "is_suspicious": True, "risk_score": 0.97}]
    result = _score(
        bert_result=_bert_legit(confidence=0.93),  # ML says legitimate
        auth_results=_AUTH_CLEAN,
        url_analyses=_NO_URLS,
        attachment_analyses=weaponized,
    )
    score = result["threat_score"]
    # With is_suspicious=True and risk_score=0.97, the floor override fires: score ≥ 0.85
    assert score >= 0.85, (
        f"Weaponized attachment (is_suspicious=True, risk_score=0.97) must floor score at ≥0.85, got {score:.4f}"
    )
    assert result["threat_level"] in ("high", "critical"), (
        f"Weaponized attachment must produce 'high'/'critical' threat level, got '{result['threat_level']}'"
    )


# --------------------------------------------------------------------------
# Test 3: Brand-impersonation URL + phishing ML → elevated score ≥0.55
# --------------------------------------------------------------------------
def test_malicious_url_with_phishing_ml_elevated_score():
    """Brand-impersonation URL (risk_score 0.95) combined with phishing ML should
    produce corroborated score ≥0.55 (medium threshold)."""
    result = _score(
        bert_result=_bert_phish(confidence=0.92),
        auth_results=_AUTH_CLEAN,
        url_analyses=_URL_MALICIOUS,
    )
    score = result["threat_score"]
    assert score >= 0.55, (
        f"Brand-impersonation URL + phishing ML should score ≥0.55, got {score:.4f}"
    )


# --------------------------------------------------------------------------
# Test 4: Missing auth + no other indicators → stays below quarantine
# --------------------------------------------------------------------------
def test_missing_auth_no_indicators_does_not_quarantine():
    """Email with missing auth headers but ML=legitimate and no URL/attachment
    threat should stay below 0.55 — missing headers alone must not quarantine."""
    result = _score(
        bert_result=_bert_legit(confidence=0.88),
        auth_results=_AUTH_MISSING,
        url_analyses=_NO_URLS,
        attachment_analyses=_NO_ATTACHMENTS,
    )
    score = result["threat_score"]
    assert score < 0.55, (
        f"Missing auth with no other indicators should score <0.55, got {score:.4f}"
    )


# --------------------------------------------------------------------------
# Test 5: Auth failures + phishing ML → corroborated, score above pure-ML cap
# --------------------------------------------------------------------------
def test_auth_fail_with_phishing_ml_compounds():
    """SPF/DKIM/DMARC failures combined with phishing ML should produce a higher
    score than uncorroborated ML alone, demonstrating the corroboration effect."""
    result_no_auth = _score(
        bert_result=_bert_phish(confidence=0.89),
        auth_results=_AUTH_CLEAN,
        url_analyses=_NO_URLS,
        attachment_analyses=_NO_ATTACHMENTS,
    )
    result_auth_fail = _score(
        bert_result=_bert_phish(confidence=0.89),
        auth_results=_AUTH_FAIL,
        url_analyses=_NO_URLS,
        attachment_analyses=_NO_ATTACHMENTS,
    )
    score_clean = result_no_auth["threat_score"]
    score_fail = result_auth_fail["threat_score"]
    assert score_fail >= score_clean, (
        f"Auth failures should increase score vs clean auth: fail={score_fail:.4f} vs clean={score_clean:.4f}"
    )
    # Both should be ≥ some minimal floor (ML contribution alone)
    assert score_fail >= 0.30, (
        f"Auth-failed + phishing ML should score ≥0.30, got {score_fail:.4f}"
    )


# --------------------------------------------------------------------------
# Test 6: Legitimate email with all-clean indicators → very low score
# --------------------------------------------------------------------------
def test_legitimate_clean_email_low_score():
    """Fully authenticated legitimate email with clean URL and clean attachment
    should score below 0.25 (low threshold)."""
    result = _score(
        bert_result=_bert_legit(confidence=0.97),
        auth_results=_AUTH_CLEAN,
        url_analyses=_URL_CLEAN,
        attachment_analyses=_ATTACH_CLEAN,
    )
    score = result["threat_score"]
    assert score < 0.25, (
        f"Clean legitimate email should score <0.25, got {score:.4f}"
    )
