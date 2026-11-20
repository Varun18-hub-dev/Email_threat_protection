from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
import datetime
import logging
from typing import Optional

from app.core.database import get_db
from app.core.config import settings
from app.models.account import Account
from app.models.audit_log import AuditLog
from app.services.email_providers.gmail_provider import GmailProvider
from app.services.email_providers.microsoft_provider import MicrosoftGraphProvider

logger = logging.getLogger("sih26106.auth_oauth")

router = APIRouter()

@router.get("/google/authorize")
def authorize_google(redirect: bool = Query(True)):
    """Generates and redirects to Google OAuth 2.0 consent page"""
    if not settings.GOOGLE_CLIENT_ID or not settings.GOOGLE_CLIENT_SECRET:
        raise HTTPException(
            status_code=400,
            detail="Google Client ID and Secret not configured. Please set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in .env."
        )
    provider = GmailProvider()
    auth_url = provider.get_authorization_url(state="sih26106_google_oauth")
    if redirect:
        return RedirectResponse(url=auth_url)
    return {"authorization_url": auth_url}

@router.get("/google/callback")
def google_callback(
    code: Optional[str] = Query(None),
    state: Optional[str] = None,
    error: Optional[str] = None,
    error_description: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Receives authorization code from Google and stores access/refresh tokens with CSRF validation"""
    if error:
        return RedirectResponse(url=f"{settings.FRONTEND_URL}/settings?error={error}")

    if not state or not state.startswith("sih26106_google_oauth"):
        raise HTTPException(
            status_code=400,
            detail="Invalid or missing OAuth state parameter. Request rejected to prevent CSRF."
        )

    if not code:
        raise HTTPException(
            status_code=400,
            detail="Missing authorization code parameter in Google callback."
        )

    try:
        provider = GmailProvider()
        tokens = provider.exchange_code_for_tokens(code)
        email_addr = tokens.get("email_address", "unknown@gmail.com")

        # Save or update Account
        account = db.query(Account).filter(Account.provider == "gmail", Account.email_address == email_addr).first()
        if not account:
            account = Account(
                provider="gmail",
                email_address=email_addr,
                account_name=f"Gmail ({email_addr})",
                scan_frequency_minutes=settings.MONITORING_DEFAULT_INTERVAL_MINUTES
            )
            db.add(account)

        account.access_token = tokens["access_token"]
        if tokens.get("refresh_token"):
            account.refresh_token = tokens["refresh_token"]
        account.token_expires_at = datetime.datetime.utcnow() + datetime.timedelta(seconds=tokens.get("expires_in", 3600))
        account.sync_status = "idle"
        account.is_active = True
        account.error_message = None

        audit = AuditLog(
            actor="analyst",
            action="oauth_connect_gmail",
            target_type="account",
            target_id=email_addr,
            details_json={"provider": "gmail", "email": email_addr}
        )
        db.add(audit)
        db.commit()

        # Redirect back to frontend dashboard settings page
        return RedirectResponse(url=f"{settings.FRONTEND_URL}/settings?connected=gmail")
    except Exception as e:
        status_code = getattr(getattr(e, 'response', None), 'status_code', None)
        google_details = None
        if hasattr(e, 'response') and e.response is not None:
            try:
                err_data = e.response.json()
                google_details = f"error='{err_data.get('error')}', description='{err_data.get('error_description')}'"
            except Exception:
                google_details = f"body='{e.response.text[:200]}'"

        provider_ref = GmailProvider()
        logger.error(
            f"[OAuth Diagnostic] Google token exchange failed | "
            f"Exception: {e.__class__.__name__}: {str(e)} | "
            f"HTTP Status: {status_code} | "
            f"Google Error: {google_details} | "
            f"Redirect URI used: '{provider_ref.redirect_uri}' | "
            f"Client ID Configured: {bool(provider_ref.client_id)} | "
            f"Client Secret Configured: {bool(provider_ref.client_secret)}"
        )
        return RedirectResponse(url=f"{settings.FRONTEND_URL}/settings?error=exchange_failed")

@router.get("/microsoft/authorize")
def authorize_microsoft():
    """Generates and redirects to Microsoft Graph OAuth 2.0 consent page"""
    if not settings.MS_GRAPH_CLIENT_ID:
        raise HTTPException(
            status_code=400,
            detail="Microsoft Client ID not configured. Please set MS_GRAPH_CLIENT_ID in .env or connect via EML intake."
        )
    provider = MicrosoftGraphProvider()
    auth_url = provider.get_authorization_url(state="sih26106_ms_oauth")
    return {"authorization_url": auth_url}

@router.get("/microsoft/callback")
def microsoft_callback(code: str = Query(...), state: Optional[str] = None, db: Session = Depends(get_db)):
    """Receives authorization code from Microsoft and stores access/refresh tokens with CSRF validation"""
    if not state or not state.startswith("sih26106_ms_oauth"):
        raise HTTPException(
            status_code=400,
            detail="Invalid or missing OAuth state parameter. Request rejected to prevent CSRF."
        )
    try:
        provider = MicrosoftGraphProvider()
        tokens = provider.exchange_code_for_tokens(code)
        email_addr = tokens.get("email_address", "unknown@office365.com")

        account = db.query(Account).filter(Account.provider == "microsoft", Account.email_address == email_addr).first()
        if not account:
            account = Account(
                provider="microsoft",
                email_address=email_addr,
                account_name=f"Microsoft 365 ({email_addr})",
                scan_frequency_minutes=settings.MONITORING_DEFAULT_INTERVAL_MINUTES
            )
            db.add(account)

        account.access_token = tokens["access_token"]
        if tokens.get("refresh_token"):
            account.refresh_token = tokens["refresh_token"]
        account.token_expires_at = datetime.datetime.utcnow() + datetime.timedelta(seconds=tokens.get("expires_in", 3600))
        account.sync_status = "idle"
        account.is_active = True
        account.error_message = None

        audit = AuditLog(
            actor="analyst",
            action="oauth_connect_microsoft",
            target_type="account",
            target_id=email_addr,
            details_json={"provider": "microsoft", "email": email_addr}
        )
        db.add(audit)
        db.commit()

        return RedirectResponse(url=f"{settings.FRONTEND_URL}/settings?connected=microsoft")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to complete Microsoft OAuth exchange: {str(e)}")
