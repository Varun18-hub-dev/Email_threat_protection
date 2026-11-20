import os
import glob
from typing import Dict, Any, List, Optional, Tuple
from app.services.email_providers.base_provider import BaseEmailProvider
from app.services.parser.email_parser import EmailParser, NormalizedEmail

class EMLFileProvider(BaseEmailProvider):
    """
    Offline & Repeatable Test EML Provider Adapter:
    - Parses files from fixtures or upload directory
    - Enables comprehensive integration testing without requiring external credentials
    """

    def __init__(self, fixtures_dir: Optional[str] = None):
        if fixtures_dir and os.path.exists(fixtures_dir):
            self.fixtures_dir = fixtures_dir
        else:
            backend_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
            self.fixtures_dir = os.path.join(backend_dir, "fixtures")

    def get_authorization_url(self, state: Optional[str] = None) -> str:
        return "/api/v1/auth/eml/connect"

    def exchange_code_for_tokens(self, auth_code: str) -> Dict[str, Any]:
        return {
            "access_token": "eml_mock_access_token",
            "refresh_token": "eml_mock_refresh_token",
            "expires_in": 9999999,
            "email_address": "security-analyst-mailbox@corp-test.local"
        }

    def refresh_access_token(self, refresh_token: str) -> Dict[str, Any]:
        return {"access_token": "eml_mock_access_token", "expires_in": 9999999}

    def fetch_initial_messages(
        self,
        access_token: str,
        max_messages: int = 50
    ) -> Tuple[List[NormalizedEmail], Optional[str]]:
        return self._load_fixtures(max_messages=max_messages)

    def fetch_incremental_messages(
        self,
        access_token: str,
        last_sync_marker: Optional[str] = None,
        max_messages: int = 50
    ) -> Tuple[List[NormalizedEmail], Optional[str]]:
        # In mock mode, returns fixtures
        return self._load_fixtures(max_messages=max_messages)

    def _load_fixtures(self, max_messages: int = 50) -> Tuple[List[NormalizedEmail], Optional[str]]:
        emails: List[NormalizedEmail] = []
        if os.path.exists(self.fixtures_dir):
            eml_files = sorted(glob.glob(os.path.join(self.fixtures_dir, "*.eml")))[:max_messages]
            for fpath in eml_files:
                try:
                    with open(fpath, "rb") as f:
                        norm = EmailParser.parse_eml_bytes(f.read())
                        if not norm.message_id:
                            norm.message_id = os.path.basename(fpath)
                        emails.append(norm)
                except Exception as e:
                    pass
        return emails, "eml_sync_marker_v1"

    def quarantine_message(self, access_token: str, provider_message_id: str) -> bool:
        return True

    def revoke_authorization(self, access_token: str) -> bool:
        return True
