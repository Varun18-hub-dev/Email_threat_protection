import base64
import pytest
from unittest.mock import MagicMock, patch
import requests

from app.services.email_providers.gmail_provider import GmailProvider
from app.services.email_providers.microsoft_provider import MicrosoftGraphProvider
from app.services.parser.email_parser import NormalizedEmail


# =============================================================================
# 1. GMAIL PROVIDER TESTS (MOCKED FIXTURES)
# =============================================================================

def test_gmail_auth_url_and_scopes():
    provider = GmailProvider(
        client_id="test-google-client-id",
        client_secret="test-google-client-secret",
        redirect_uri="http://localhost:8000/api/v1/auth/google/callback"
    )
    url = provider.get_authorization_url(state="security_state_xyz")
    assert "https://accounts.google.com/o/oauth2/v2/auth" in url
    assert "client_id=test-google-client-id" in url
    assert "access_type=offline" in url
    assert "state=security_state_xyz" in url
    assert "gmail.readonly" in url


@patch("requests.post")
@patch("requests.get")
def test_gmail_exchange_code_and_userinfo(mock_get, mock_post):
    provider = GmailProvider(client_id="cid", client_secret="csec", redirect_uri="http://cb")

    # Mock token exchange
    mock_post_resp = MagicMock()
    mock_post_resp.status_code = 200
    mock_post_resp.json.return_value = {
        "access_token": "ya29.fake-access-token",
        "refresh_token": "1//fake-refresh-token",
        "expires_in": 3600
    }
    mock_post_resp.raise_for_status.return_value = None
    mock_post.return_value = mock_post_resp

    # Mock userinfo email retrieval
    mock_get_resp = MagicMock()
    mock_get_resp.status_code = 200
    mock_get_resp.json.return_value = {"email": "security.analyst@enterprise.com"}
    mock_get_resp.raise_for_status.return_value = None
    mock_get.return_value = mock_get_resp

    tokens = provider.exchange_code_for_tokens("test-auth-code")
    assert tokens["access_token"] == "ya29.fake-access-token"
    assert tokens["refresh_token"] == "1//fake-refresh-token"
    assert tokens["email_address"] == "security.analyst@enterprise.com"


@patch("requests.post")
def test_gmail_token_refresh(mock_post):
    provider = GmailProvider(client_id="cid", client_secret="csec", redirect_uri="http://cb")
    mock_post_resp = MagicMock()
    mock_post_resp.status_code = 200
    mock_post_resp.json.return_value = {
        "access_token": "ya29.refreshed-token",
        "expires_in": 3600
    }
    mock_post_resp.raise_for_status.return_value = None
    mock_post.return_value = mock_post_resp

    refreshed = provider.refresh_access_token("1//fake-refresh-token")
    assert refreshed["access_token"] == "ya29.refreshed-token"
    assert refreshed["expires_in"] == 3600


@patch("requests.get")
def test_gmail_fetch_initial_messages(mock_get):
    provider = GmailProvider(client_id="cid", client_secret="csec", redirect_uri="http://cb")

    # Raw RFC822 fixture
    sample_rfc822 = (
        b"From: billing@vendor.com\r\n"
        b"To: finance@corp.com\r\n"
        b"Subject: Monthly Service Invoice\r\n"
        b"Date: Mon, 14 Oct 2026 10:00:00 +0000\r\n\r\n"
        b"Please find attached your monthly service invoice.\r\n"
    )
    b64_url_raw = base64.urlsafe_b64encode(sample_rfc822).decode("ascii")

    def mock_get_dispatcher(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.raise_for_status.return_value = None
        if "messages?" in url:
            resp.json.return_value = {
                "messages": [{"id": "msg_001", "threadId": "th_001"}],
                "resultSizeEstimate": 1
            }
        elif "messages/msg_001" in url:
            resp.json.return_value = {
                "id": "msg_001",
                "historyId": "100992",
                "internalDate": "1728900000000",
                "raw": b64_url_raw
            }
        elif "profile" in url:
            resp.json.return_value = {"historyId": "100995", "messagesTotal": 100}
        return resp

    mock_get.side_effect = mock_get_dispatcher

    emails, cursor = provider.fetch_initial_messages("ya29.token", max_messages=10)
    assert len(emails) == 1
    assert isinstance(emails[0], NormalizedEmail)
    assert emails[0].subject == "Monthly Service Invoice"
    assert emails[0].sender_email == "billing@vendor.com"
    assert cursor == "100995"


@patch("requests.get")
def test_gmail_fetch_incremental_history(mock_get):
    provider = GmailProvider(client_id="cid", client_secret="csec", redirect_uri="http://cb")

    sample_rfc822 = (
        b"From: hr@corp.com\r\n"
        b"To: all@corp.com\r\n"
        b"Subject: Benefits Update\r\n"
        b"Date: Mon, 14 Oct 2026 11:00:00 +0000\r\n\r\n"
        b"Open enrollment reminder.\r\n"
    )
    b64_url_raw = base64.urlsafe_b64encode(sample_rfc822).decode("ascii")

    def mock_get_dispatcher(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.raise_for_status.return_value = None
        if "history" in url:
            resp.json.return_value = {
                "history": [
                    {
                        "messagesAdded": [
                            {"message": {"id": "msg_002", "threadId": "th_002"}}
                        ]
                    }
                ],
                "historyId": "100999"
            }
        elif "messages/msg_002" in url:
            resp.json.return_value = {
                "id": "msg_002",
                "historyId": "100999",
                "raw": b64_url_raw
            }
        return resp

    mock_get.side_effect = mock_get_dispatcher

    emails, next_cursor = provider.fetch_incremental_messages("ya29.token", last_sync_marker="100992")
    assert len(emails) == 1
    assert emails[0].subject == "Benefits Update"
    assert next_cursor == "100999"


# =============================================================================
# 2. MICROSOFT GRAPH PROVIDER TESTS (MOCKED FIXTURES)
# =============================================================================

def test_microsoft_graph_auth_url_and_scopes():
    provider = MicrosoftGraphProvider(
        client_id="test-ms-client-id",
        client_secret="test-ms-secret",
        tenant_id="common",
        redirect_uri="http://localhost:8000/api/v1/auth/microsoft/callback"
    )
    url = provider.get_authorization_url(state="ms_security_state")
    assert "https://login.microsoftonline.com/common/oauth2/v2.0/authorize" in url
    assert "client_id=test-ms-client-id" in url
    assert "Mail.Read" in url
    assert "state=ms_security_state" in url


@patch("requests.post")
@patch("requests.get")
def test_microsoft_graph_exchange_code(mock_get, mock_post):
    provider = MicrosoftGraphProvider(client_id="cid", client_secret="csec", redirect_uri="http://cb")

    mock_post_resp = MagicMock()
    mock_post_resp.status_code = 200
    mock_post_resp.json.return_value = {
        "access_token": "EwB...fake-graph-token",
        "refresh_token": "M.R3_fake-refresh-token",
        "expires_in": 3600
    }
    mock_post_resp.raise_for_status.return_value = None
    mock_post.return_value = mock_post_resp

    mock_get_resp = MagicMock()
    mock_get_resp.status_code = 200
    mock_get_resp.json.return_value = {"mail": "exec@m365enterprise.onmicrosoft.com"}
    mock_get_resp.raise_for_status.return_value = None
    mock_get.return_value = mock_get_resp

    tokens = provider.exchange_code_for_tokens("ms-auth-code")
    assert tokens["access_token"] == "EwB...fake-graph-token"
    assert tokens["refresh_token"] == "M.R3_fake-refresh-token"
    assert tokens["email_address"] == "exec@m365enterprise.onmicrosoft.com"


@patch("requests.get")
def test_microsoft_graph_fetch_initial_messages(mock_get):
    provider = MicrosoftGraphProvider(client_id="cid", client_secret="csec", redirect_uri="http://cb")

    sample_mime = (
        b"From: ceo@company.com\r\n"
        b"To: cfo@company.com\r\n"
        b"Subject: Urgent Wire Needed\r\n"
        b"Date: Mon, 14 Oct 2026 12:00:00 +0000\r\n\r\n"
        b"Please process urgent transfer immediately.\r\n"
    )

    def mock_get_dispatcher(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.raise_for_status.return_value = None
        if "/mailFolders/inbox/messages/delta" in url:
            resp.json.return_value = {
                "value": [{"id": "ms_msg_101"}],
                "@odata.deltaLink": "https://graph.microsoft.com/v1.0/deltaLinkTokenXYZ"
            }
        elif "/messages/ms_msg_101/$value" in url:
            resp.content = sample_mime
        return resp

    mock_get.side_effect = mock_get_dispatcher

    emails, delta_link = provider.fetch_initial_messages("graph-token", max_messages=5)
    assert len(emails) == 1
    assert isinstance(emails[0], NormalizedEmail)
    assert emails[0].subject == "Urgent Wire Needed"
    assert delta_link == "https://graph.microsoft.com/v1.0/deltaLinkTokenXYZ"


@patch("requests.post")
def test_microsoft_graph_quarantine_action(mock_post):
    provider = MicrosoftGraphProvider(client_id="cid", client_secret="csec", redirect_uri="http://cb")

    mock_post_resp = MagicMock()
    mock_post_resp.status_code = 200
    mock_post_resp.json.return_value = {"id": "ms_msg_quarantined_99"}
    mock_post_resp.raise_for_status.return_value = None
    mock_post.return_value = mock_post_resp

    success = provider.quarantine_message("graph-token", provider_message_id="ms_msg_101")
    assert success is True
    mock_post.assert_called_once()
    assert "deleteditems" in str(mock_post.call_args)


# =============================================================================
# 3. OAUTH STATE AND CSRF VALIDATION TESTS
# =============================================================================

def test_oauth_state_validation_routes():
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)

    # 1. Google OAuth callback without valid state should return 400
    bad_google = client.get("/api/v1/auth/google/callback?code=fake_code&state=forged_state")
    assert bad_google.status_code == 400
    assert "Invalid or missing OAuth state" in bad_google.json()["detail"]

    # 2. Microsoft OAuth callback without valid state should return 400
    bad_ms = client.get("/api/v1/auth/microsoft/callback?code=fake_code&state=forged_state")
    assert bad_ms.status_code == 400
    assert "Invalid or missing OAuth state" in bad_ms.json()["detail"]


# =============================================================================
# 4. GMAIL OAUTH LIFECYCLE, ERROR HANDLING, AND PAGINATION TESTS (MOCKED)
# =============================================================================

def test_google_oauth_missing_config():
    from fastapi.testclient import TestClient
    from app.main import app
    from app.core.config import settings

    client = TestClient(app)

    orig_id = settings.GOOGLE_CLIENT_ID
    orig_secret = settings.GOOGLE_CLIENT_SECRET
    try:
        settings.GOOGLE_CLIENT_ID = None
        settings.GOOGLE_CLIENT_SECRET = None
        resp = client.get("/api/v1/auth/google/authorize", follow_redirects=False)
        assert resp.status_code == 400
        assert "not configured" in resp.json()["detail"].lower()
    finally:
        settings.GOOGLE_CLIENT_ID = orig_id
        settings.GOOGLE_CLIENT_SECRET = orig_secret


def test_google_oauth_authorize_redirect():
    from fastapi.testclient import TestClient
    from app.main import app
    from app.core.config import settings

    client = TestClient(app)

    orig_id = settings.GOOGLE_CLIENT_ID
    orig_secret = settings.GOOGLE_CLIENT_SECRET
    try:
        settings.GOOGLE_CLIENT_ID = "mock-client-id-12345"
        settings.GOOGLE_CLIENT_SECRET = "mock-client-secret-abcde"
        resp = client.get("/api/v1/auth/google/authorize", follow_redirects=False)
        assert resp.status_code in [302, 307]
        loc = resp.headers.get("location", "")
        assert "accounts.google.com" in loc
        assert "client_id=mock-client-id-12345" in loc
        assert "gmail.readonly" in loc
        assert "state=sih26106_google_oauth" in loc
    finally:
        settings.GOOGLE_CLIENT_ID = orig_id
        settings.GOOGLE_CLIENT_SECRET = orig_secret


def test_google_oauth_user_denial_handling():
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    # When user clicks Cancel on Google consent screen
    resp = client.get(
        "/api/v1/auth/google/callback?error=access_denied&error_description=User+cancelled&state=sih26106_google_oauth",
        follow_redirects=False
    )
    assert resp.status_code in [302, 307]
    assert "/settings?error=access_denied" in resp.headers.get("location", "")


def test_google_oauth_missing_code_error():
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    # Missing authorization code parameter
    resp = client.get(
        "/api/v1/auth/google/callback?state=sih26106_google_oauth",
        follow_redirects=False
    )
    assert resp.status_code == 400
    assert "Missing authorization code" in resp.json()["detail"]


@patch.object(GmailProvider, "exchange_code_for_tokens")
def test_google_oauth_successful_callback_persists_account(mock_exchange):
    from fastapi.testclient import TestClient
    from app.main import app
    from app.core.database import SessionLocal
    from app.models.account import Account
    from app.models.audit_log import AuditLog

    client = TestClient(app)
    mock_exchange.return_value = {
        "access_token": "ya29.live-mock-token",
        "refresh_token": "1//live-mock-refresh",
        "expires_in": 3600,
        "email_address": "analyst.personal@gmail.com"
    }

    resp = client.get(
        "/api/v1/auth/google/callback?code=mock_valid_auth_code&state=sih26106_google_oauth",
        follow_redirects=False
    )
    assert resp.status_code in [302, 307]
    assert "/settings?connected=gmail" in resp.headers.get("location", "")

    # Verify Account record in DB
    db = SessionLocal()
    try:
        acc = db.query(Account).filter(Account.provider == "gmail", Account.email_address == "analyst.personal@gmail.com").first()
        assert acc is not None
        assert acc.access_token == "ya29.live-mock-token"
        assert acc.refresh_token == "1//live-mock-refresh"
        assert acc.sync_status == "idle"
        assert acc.is_active is True

        # Verify audit log
        audit = db.query(AuditLog).filter(AuditLog.target_id == "analyst.personal@gmail.com").first()
        assert audit is not None
        assert audit.action == "oauth_connect_gmail"
    finally:
        db.close()


@patch.object(GmailProvider, "exchange_code_for_tokens")
def test_google_oauth_token_exchange_failure_redirect(mock_exchange):
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    mock_exchange.side_effect = Exception("400 Bad Request: Invalid grant code")

    resp = client.get(
        "/api/v1/auth/google/callback?code=bad_or_expired_code&state=sih26106_google_oauth",
        follow_redirects=False
    )
    assert resp.status_code in [302, 307]
    assert "/settings?error=exchange_failed" in resp.headers.get("location", "")


@patch("requests.get")
def test_gmail_pagination_multiple_pages(mock_get):
    provider = GmailProvider(client_id="cid", client_secret="csec", redirect_uri="http://cb")

    def mock_get_dispatcher(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.raise_for_status.return_value = None

        if "/profile" in url:
            resp.json.return_value = {"historyId": "99999"}
        elif "/messages?" in url:
            if "pageToken=page2_token" in url:
                resp.json.return_value = {
                    "messages": [{"id": "msg_003"}, {"id": "msg_004"}],
                    "nextPageToken": None
                }
            else:
                resp.json.return_value = {
                    "messages": [{"id": "msg_001"}, {"id": "msg_002"}],
                    "nextPageToken": "page2_token"
                }
        elif "/messages/msg_" in url:
            sample_eml = b"From: user@test.com\r\nTo: me@test.com\r\nSubject: Test\r\n\r\nHello"
            raw_b64 = base64.urlsafe_b64encode(sample_eml).decode("ascii")
            resp.json.return_value = {"raw": raw_b64}
        return resp

    mock_get.side_effect = mock_get_dispatcher

    emails, history_id = provider.fetch_initial_messages("fake_token", max_messages=4)
    assert len(emails) == 4
    assert history_id == "99999"
    assert [e.message_id for e in emails] == ["msg_001", "msg_002", "msg_003", "msg_004"]


@patch("requests.post")
def test_gmail_provider_exchange_http_error_diagnostic_log(mock_post, caplog):
    import logging
    provider = GmailProvider(client_id="cid", client_secret="csec", redirect_uri="http://localhost:8000/api/v1/auth/google/callback")

    mock_resp = MagicMock()
    mock_resp.status_code = 400
    mock_resp.json.return_value = {"error": "redirect_uri_mismatch", "error_description": "Bad Request"}
    mock_resp.raise_for_status.side_effect = requests.exceptions.HTTPError("400 Client Error", response=mock_resp)
    mock_post.return_value = mock_resp

    with caplog.at_level(logging.ERROR):
        with pytest.raises(requests.exceptions.HTTPError):
            provider.exchange_code_for_tokens("test-auth-code-12345")

    # Verify diagnostic log emitted with error details
    assert "[OAuth Diagnostic]" in caplog.text
    assert "redirect_uri_mismatch" in caplog.text
    assert "Redirect URI used in request='http://localhost:8000/api/v1/auth/google/callback'" in caplog.text
    assert "Client ID Configured=True" in caplog.text
    # Verify sensitive auth code is NOT in log
    assert "test-auth-code-12345" not in caplog.text


def test_google_oauth_diagnostic_logging_in_callback(caplog):
    import logging
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)

    with patch.object(GmailProvider, "exchange_code_for_tokens", side_effect=ValueError("Test diagnostic exception")):
        with caplog.at_level(logging.ERROR):
            resp = client.get(
                "/api/v1/auth/google/callback?code=sensitive_auth_code_secret&state=sih26106_google_oauth",
                follow_redirects=False
            )
            assert resp.status_code in [302, 307]
            assert "/settings?error=exchange_failed" in resp.headers.get("location", "")

    assert "[OAuth Diagnostic]" in caplog.text
    assert "ValueError: Test diagnostic exception" in caplog.text
    assert "Redirect URI used" in caplog.text
    # Ensure sensitive code was NEVER logged
    assert "sensitive_auth_code_secret" not in caplog.text
