from app.services.email_providers.base_provider import BaseEmailProvider
from app.services.email_providers.gmail_provider import GmailProvider
from app.services.email_providers.microsoft_provider import MicrosoftGraphProvider
from app.services.email_providers.eml_provider import EMLFileProvider

def get_email_provider(provider_name: str) -> BaseEmailProvider:
    name = (provider_name or "").lower()
    if name == "gmail":
        return GmailProvider()
    elif name in ["microsoft", "m365", "office365"]:
        return MicrosoftGraphProvider()
    else:
        return EMLFileProvider()

__all__ = [
    "BaseEmailProvider",
    "GmailProvider",
    "MicrosoftGraphProvider",
    "EMLFileProvider",
    "get_email_provider",
]
