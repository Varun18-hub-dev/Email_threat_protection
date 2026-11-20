import os
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.core.database import SessionLocal
from app.models.account import Account
from app.models.email_message import EmailMessage

client = TestClient(app)
FIXTURES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures")

def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["project_id"] == "SIH26106"

def test_create_and_list_accounts():
    payload = {
        "provider": "eml_upload",
        "email_address": "test-analyst@corp.internal",
        "account_name": "Test Integration Mailbox",
        "scan_frequency_minutes": 10
    }
    # Create
    resp = client.post("/api/v1/accounts/", json=payload)
    assert resp.status_code in [200, 400]  # 400 if already created in earlier run

    # List
    list_resp = client.get("/api/v1/accounts/")
    assert list_resp.status_code == 200
    accounts = list_resp.json()
    assert len(accounts) >= 1

def test_upload_eml_endpoint():
    phish_path = os.path.join(FIXTURES_DIR, "phishing_credential_theft.eml")
    with open(phish_path, "rb") as f:
        files = {"file": ("phishing_credential_theft.eml", f, "message/rfc822")}
        resp = client.post("/api/v1/emails/upload-eml", files=files)

    assert resp.status_code == 200
    email_data = resp.json()
    assert email_data["threat_level"] in ["medium", "high", "critical"]
    assert email_data["threat_score"] >= 0.5
    assert len(email_data["urls_json"]) >= 1

def test_quarantine_authorized_workflow():
    # First get an email
    emails_resp = client.get("/api/v1/emails/")
    emails = emails_resp.json()
    assert len(emails) > 0
    target_id = emails[0]["id"]

    # Unauthorized quarantine attempt should fail
    unauth_resp = client.post(
        f"/api/v1/emails/{target_id}/quarantine",
        json={"authorized": False, "reason": "Accidental trigger"}
    )
    assert unauth_resp.status_code == 400

    # Authorized quarantine
    auth_resp = client.post(
        f"/api/v1/emails/{target_id}/quarantine",
        json={"authorized": True, "reason": "Confirmed credential theft targeting Office 365"}
    )
    assert auth_resp.status_code == 200
    assert auth_resp.json()["status"] == "quarantined"

def test_analytics_dashboard_and_summary():
    dash_resp = client.get("/api/v1/analytics/dashboard")
    assert dash_resp.status_code == 200
    dash_data = dash_resp.json()
    assert "total_emails_scanned" in dash_data
    assert "threat_distribution" in dash_data

    sum_resp = client.get("/api/v1/analytics/daily-summary")
    assert sum_resp.status_code == 200
    sum_data = sum_resp.json()
    assert "executive_briefing" in sum_data
    assert "threat_breakdown" in sum_data
