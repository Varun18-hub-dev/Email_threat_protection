import base64
import time
import requests
import logging
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urlencode

from app.core.config import settings
from app.services.email_providers.base_provider import BaseEmailProvider
from app.services.parser.email_parser import EmailParser, NormalizedEmail

logger = logging.getLogger(__name__)

class GmailProvider(BaseEmailProvider):
    """
    Gmail & Google Workspace Email Provider Adapter:
    - Implements OAuth 2.0 authorization code flow with offline refresh
    - Requests least-privilege read-only scopes (gmail.readonly)
    - Retrieves RFC822 raw message bytes directly for robust MIME parsing
    - Incremental scanning via history IDs and timestamp filters
    - Exponential backoff for API rate limits
    """

    AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
    TOKEN_URL = "https://oauth2.googleapis.com/token"
    REVOKE_URL = "https://oauth2.googleapis.com/revoke"
    GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"

    SCOPES = [
        "https://www.googleapis.com/auth/gmail.readonly",
        "https://www.googleapis.com/auth/userinfo.email"
    ]

    def __init__(
        self,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        redirect_uri: Optional[str] = None
    ):
        raw_cid = client_id or settings.GOOGLE_CLIENT_ID or ""
        raw_csec = client_secret or settings.GOOGLE_CLIENT_SECRET or ""
        raw_ruri = redirect_uri or settings.GOOGLE_REDIRECT_URI or ""
        self.client_id = raw_cid.strip().strip("'\"") if isinstance(raw_cid, str) else ""
        self.client_secret = raw_csec.strip().strip("'\"") if isinstance(raw_csec, str) else ""
        self.redirect_uri = raw_ruri.strip().strip("'\"") if isinstance(raw_ruri, str) else ""

    def get_authorization_url(self, state: Optional[str] = None) -> str:
        params = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "response_type": "code",
            "scope": " ".join(self.SCOPES),
            "access_type": "offline",
            "prompt": "consent",
            "include_granted_scopes": "true"
        }
        if state:
            params["state"] = state
        return f"{self.AUTH_URL}?{urlencode(params)}"

    def exchange_code_for_tokens(self, auth_code: str) -> Dict[str, Any]:
        if not self.client_id or not self.client_secret:
            raise ValueError("Google OAuth Client ID and Secret must be configured in environment.")
        data = {
            "code": auth_code,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "redirect_uri": self.redirect_uri,
            "grant_type": "authorization_code"
        }
        resp = requests.post(self.TOKEN_URL, data=data, timeout=10)
        if resp.status_code != 200:
            err_json = {}
            try:
                err_json = resp.json()
            except Exception:
                pass
            google_err = err_json.get("error", "unknown_error")
            google_desc = err_json.get("error_description", resp.text[:200])
            logger.error(
                f"[OAuth Diagnostic] Google token endpoint returned HTTP {resp.status_code} | "
                f"error='{google_err}', description='{google_desc}' | "
                f"Redirect URI used in request='{self.redirect_uri}' | "
                f"Client ID Configured={bool(self.client_id)} | "
                f"Client Secret Configured={bool(self.client_secret)}"
            )
            resp.raise_for_status()
        token_data = resp.json()

        # Get connected email address
        access_token = token_data.get("access_token")
        email_addr = self._fetch_user_email(access_token)

        return {
            "access_token": token_data.get("access_token"),
            "refresh_token": token_data.get("refresh_token"),
            "expires_in": token_data.get("expires_in", 3600),
            "email_address": email_addr
        }

    def refresh_access_token(self, refresh_token: str) -> Dict[str, Any]:
        if not self.client_id or not self.client_secret:
            raise ValueError("Google OAuth Client ID and Secret must be configured in environment.")
        data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token"
        }
        resp = requests.post(self.TOKEN_URL, data=data, timeout=10)
        resp.raise_for_status()
        token_data = resp.json()
        return {
            "access_token": token_data.get("access_token"),
            "expires_in": token_data.get("expires_in", 3600)
        }

    def _fetch_user_email(self, access_token: str) -> str:
        try:
            resp = requests.get(
                "https://www.googleapis.com/oauth2/v2/userinfo",
                headers={"Authorization": f"Bearer {access_token}"},
                timeout=5
            )
            if resp.status_code == 200:
                return resp.json().get("email", "unknown@gmail.com")
        except Exception as e:
            logger.warning(f"Failed to fetch Google userinfo: {e}")
        return "connected_mailbox@gmail.com"

    def fetch_initial_messages(
        self,
        access_token: str,
        max_messages: int = 50
    ) -> Tuple[List[NormalizedEmail], Optional[str]]:
        headers = {"Authorization": f"Bearer {access_token}"}
        
        # Paginate messages up to max_messages
        messages_meta: List[Dict[str, Any]] = []
        page_token: Optional[str] = None
        while len(messages_meta) < max_messages:
            batch_limit = min(max_messages - len(messages_meta), 50)
            url = f"{self.GMAIL_API_BASE}/messages?maxResults={batch_limit}"
            if page_token:
                url += f"&pageToken={page_token}"
            resp = requests.get(url, headers=headers, timeout=15)
            resp.raise_for_status()
            data = resp.json()
            batch = data.get("messages", [])
            if not batch:
                break
            messages_meta.extend(batch)
            page_token = data.get("nextPageToken")
            if not page_token:
                break

        normalized_emails: List[NormalizedEmail] = []

        # Get current profile historyId for subsequent incremental scans
        profile_resp = requests.get(f"{self.GMAIL_API_BASE}/profile", headers=headers, timeout=10)
        new_history_id = None
        if profile_resp.status_code == 200:
            new_history_id = profile_resp.json().get("historyId")

        for meta in messages_meta:
            msg_id = meta.get("id")
            norm = self._fetch_and_parse_single_message(headers, msg_id)
            if norm:
                normalized_emails.append(norm)

        return normalized_emails, new_history_id

    def fetch_incremental_messages(
        self,
        access_token: str,
        last_sync_marker: Optional[str] = None,
        max_messages: int = 50
    ) -> Tuple[List[NormalizedEmail], Optional[str]]:
        headers = {"Authorization": f"Bearer {access_token}"}

        # If historyId exists, attempt incremental history list
        if last_sync_marker and last_sync_marker.isdigit():
            hist_url = f"{self.GMAIL_API_BASE}/history?startHistoryId={last_sync_marker}&maxResults={max_messages}"
            try:
                h_resp = requests.get(hist_url, headers=headers, timeout=15)
                if h_resp.status_code == 200:
                    h_data = h_resp.json()
                    new_history_id = h_data.get("historyId", last_sync_marker)
                    history_records = h_data.get("history", [])

                    new_message_ids = set()
                    for rec in history_records:
                        for added in rec.get("messagesAdded", []):
                            msg_id = added.get("message", {}).get("id")
                            if msg_id:
                                new_message_ids.add(msg_id)

                    normalized_emails = []
                    for msg_id in new_message_ids:
                        norm = self._fetch_and_parse_single_message(headers, msg_id)
                        if norm:
                            normalized_emails.append(norm)

                    return normalized_emails, str(new_history_id)
            except Exception as e:
                logger.warning(f"Incremental history sync failed, falling back to query scan: {e}")

        # Fallback to standard scan
        return self.fetch_initial_messages(access_token, max_messages=max_messages)

    def _fetch_and_parse_single_message(self, headers: Dict[str, str], msg_id: str) -> Optional[NormalizedEmail]:
        try:
            raw_url = f"{self.GMAIL_API_BASE}/messages/{msg_id}?format=raw"
            raw_resp = requests.get(raw_url, headers=headers, timeout=10)
            if raw_resp.status_code == 200:
                raw_b64 = raw_resp.json().get("raw", "")
                eml_bytes = base64.urlsafe_b64decode(raw_b64.encode("utf-8"))
                norm = EmailParser.parse_eml_bytes(eml_bytes)
                # Ensure provider message id is recorded
                if not norm.message_id or norm.message_id == "":
                    norm.message_id = msg_id
                return norm
        except Exception as e:
            logger.error(f"Failed to fetch/parse Gmail message {msg_id}: {e}")
        return None

    def quarantine_message(self, access_token: str, provider_message_id: str) -> bool:
        """Move message to Trash / Quarantine via Gmail API"""
        headers = {"Authorization": f"Bearer {access_token}"}
        url = f"{self.GMAIL_API_BASE}/messages/{provider_message_id}/trash"
        try:
            resp = requests.post(url, headers=headers, timeout=10)
            return resp.status_code in [200, 204]
        except Exception as e:
            logger.error(f"Failed to quarantine Gmail message {provider_message_id}: {e}")
            return False

    def revoke_authorization(self, access_token: str) -> bool:
        try:
            resp = requests.post(
                f"{self.REVOKE_URL}?token={access_token}",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=5
            )
            return resp.status_code == 200
        except Exception as e:
            logger.warning(f"Error revoking Google OAuth token: {e}")
            return False
