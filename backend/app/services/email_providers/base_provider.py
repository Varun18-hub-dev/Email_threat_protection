from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional, Tuple
from app.services.parser.email_parser import NormalizedEmail

class BaseEmailProvider(ABC):
    """Abstract Base Class for Mailbox Integration Adapters"""

    @abstractmethod
    def get_authorization_url(self, state: Optional[str] = None) -> str:
        """Returns provider OAuth 2.0 consent URL requesting read-only scopes"""
        pass

    @abstractmethod
    def exchange_code_for_tokens(self, auth_code: str) -> Dict[str, Any]:
        """Exchanges authorization code for access and refresh tokens"""
        pass

    @abstractmethod
    def refresh_access_token(self, refresh_token: str) -> Dict[str, Any]:
        """Refreshes expired access token using stored refresh token"""
        pass

    @abstractmethod
    def fetch_initial_messages(
        self,
        access_token: str,
        max_messages: int = 50
    ) -> Tuple[List[NormalizedEmail], Optional[str]]:
        """
        Initial mailbox scan subject to limits.
        Returns: (List of normalized emails, delta_sync_marker)
        """
        pass

    @abstractmethod
    def fetch_incremental_messages(
        self,
        access_token: str,
        last_sync_marker: Optional[str] = None,
        max_messages: int = 50
    ) -> Tuple[List[NormalizedEmail], Optional[str]]:
        """
        Incremental scan retrieving only newly received messages since last_sync_marker.
        Returns: (List of newly received normalized emails, new_sync_marker)
        """
        pass

    @abstractmethod
    def quarantine_message(
        self,
        access_token: str,
        provider_message_id: str
    ) -> bool:
        """Authorized mailbox quarantine (e.g., move to Quarantine folder)"""
        pass

    @abstractmethod
    def revoke_authorization(self, access_token: str) -> bool:
        """Revokes OAuth authorization with provider"""
        pass
