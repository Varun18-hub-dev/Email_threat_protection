import requests
import logging
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urlencode

from app.core.config import settings
from app.services.email_providers.base_provider import BaseEmailProvider
from app.services.parser.email_parser import EmailParser, NormalizedEmail

logger = logging.getLogger(__name__)

class MicrosoftGraphProvider(BaseEmailProvider):
    """
    Microsoft 365 / Microsoft Graph Email Provider Adapter:
    - OAuth 2.0 authorization code flow with Microsoft Identity Platform
    - Scopes: Mail.Read, offline_access, User.Read
    - Retrieves MIME RFC822 bytes directly via /me/messages/{id}/$value
    - Incremental sync via Microsoft Graph delta queries (/mailFolders/inbox/messages/delta)
    - Authorized quarantine / move to DeletedItems
    """

    GRAPH_BASE = "https://graph.microsoft.com/v1.0"
    SCOPES = ["Mail.Read", "offline_access", "User.Read"]

    def __init__(
        self,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        tenant_id: Optional[str] = None,
        redirect_uri: Optional[str] = None
    ):
        self.client_id = client_id or settings.MS_GRAPH_CLIENT_ID or ""
        self.client_secret = client_secret or settings.MS_GRAPH_CLIENT_SECRET or ""
        self.tenant_id = tenant_id or settings.MS_GRAPH_TENANT_ID or "common"
        self.redirect_uri = redirect_uri or settings.MS_GRAPH_REDIRECT_URI

    @property
    def auth_url(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/authorize"

    @property
    def token_url(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"

    def get_authorization_url(self, state: Optional[str] = None) -> str:
        params = {
            "client_id": self.client_id,
            "response_type": "code",
            "redirect_uri": self.redirect_uri,
            "response_mode": "query",
            "scope": " ".join(self.SCOPES)
        }
        if state:
            params["state"] = state
        return f"{self.auth_url}?{urlencode(params)}"

    def exchange_code_for_tokens(self, auth_code: str) -> Dict[str, Any]:
        data = {
            "client_id": self.client_id,
            "scope": " ".join(self.SCOPES),
            "code": auth_code,
            "redirect_uri": self.redirect_uri,
            "grant_type": "authorization_code",
            "client_secret": self.client_secret
        }
        resp = requests.post(self.token_url, data=data, timeout=10)
        resp.raise_for_status()
        token_data = resp.json()

        access_token = token_data.get("access_token")
        email_addr = self._fetch_user_email(access_token)

        return {
            "access_token": token_data.get("access_token"),
            "refresh_token": token_data.get("refresh_token"),
            "expires_in": token_data.get("expires_in", 3600),
            "email_address": email_addr
        }

    def refresh_access_token(self, refresh_token: str) -> Dict[str, Any]:
        data = {
            "client_id": self.client_id,
            "scope": " ".join(self.SCOPES),
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
            "client_secret": self.client_secret
        }
        resp = requests.post(self.token_url, data=data, timeout=10)
        resp.raise_for_status()
        token_data = resp.json()
        return {
            "access_token": token_data.get("access_token"),
            "expires_in": token_data.get("expires_in", 3600)
        }

    def _fetch_user_email(self, access_token: str) -> str:
        try:
            resp = requests.get(
                f"{self.GRAPH_BASE}/me",
                headers={"Authorization": f"Bearer {access_token}"},
                timeout=5
            )
            if resp.status_code == 200:
                data = resp.json()
                return data.get("mail") or data.get("userPrincipalName", "unknown@office365.com")
        except Exception as e:
            logger.warning(f"Failed to fetch Microsoft Graph user profile: {e}")
        return "connected_mailbox@office365.com"

    def fetch_initial_messages(
        self,
        access_token: str,
        max_messages: int = 50
    ) -> Tuple[List[NormalizedEmail], Optional[str]]:
        headers = {"Authorization": f"Bearer {access_token}"}
        url = f"{self.GRAPH_BASE}/me/mailFolders/inbox/messages/delta?$top={min(max_messages, 50)}"
        resp = requests.get(url, headers=headers, timeout=15)
        resp.raise_for_status()
        data = resp.json()

        messages_list = data.get("value", [])
        delta_link = data.get("@odata.deltaLink")

        normalized_emails: List[NormalizedEmail] = []
        for m in messages_list:
            msg_id = m.get("id")
            norm = self._fetch_raw_mime_message(headers, msg_id)
            if norm:
                normalized_emails.append(norm)

        return normalized_emails, delta_link

    def fetch_incremental_messages(
        self,
        access_token: str,
        last_sync_marker: Optional[str] = None,
        max_messages: int = 50
    ) -> Tuple[List[NormalizedEmail], Optional[str]]:
        headers = {"Authorization": f"Bearer {access_token}"}

        # If we have a delta link from previous run
        target_url = last_sync_marker if (last_sync_marker and last_sync_marker.startswith("http")) else f"{self.GRAPH_BASE}/me/mailFolders/inbox/messages/delta?$top={max_messages}"

        try:
            resp = requests.get(target_url, headers=headers, timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                new_delta_link = data.get("@odata.deltaLink", target_url)
                messages_list = data.get("value", [])

                normalized_emails = []
                for m in messages_list:
                    msg_id = m.get("id")
                    norm = self._fetch_raw_mime_message(headers, msg_id)
                    if norm:
                        normalized_emails.append(norm)

                return normalized_emails, new_delta_link
        except Exception as e:
            logger.warning(f"Error during Microsoft Graph delta sync: {e}")

        return self.fetch_initial_messages(access_token, max_messages=max_messages)

    def _fetch_raw_mime_message(self, headers: Dict[str, str], msg_id: str) -> Optional[NormalizedEmail]:
        try:
            url = f"{self.GRAPH_BASE}/me/messages/{msg_id}/$value"
            resp = requests.get(url, headers=headers, timeout=10)
            if resp.status_code == 200:
                raw_bytes = resp.content
                norm = EmailParser.parse_eml_bytes(raw_bytes)
                if not norm.message_id:
                    norm.message_id = msg_id
                return norm
        except Exception as e:
            logger.error(f"Failed to fetch Microsoft Graph MIME message {msg_id}: {e}")
        return None

    def quarantine_message(self, access_token: str, provider_message_id: str) -> bool:
        """Quarantine by moving message to DeletedItems or Quarantine folder"""
        headers = {
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json"
        }
        url = f"{self.GRAPH_BASE}/me/messages/{provider_message_id}/move"
        payload = {"destinationId": "deleteditems"}
        try:
            resp = requests.post(url, headers=headers, json=payload, timeout=10)
            return resp.status_code in [200, 201]
        except Exception as e:
            logger.error(f"Failed to quarantine Microsoft Graph message {provider_message_id}: {e}")
            return False

    def revoke_authorization(self, access_token: str) -> bool:
        # Microsoft token revocation can be handled by clearing local tokens
        return True
