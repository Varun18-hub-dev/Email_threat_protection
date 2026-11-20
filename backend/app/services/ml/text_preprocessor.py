import re
from typing import Optional

class EmailTextPreprocessor:
    """
    Cleans and normalizes email text for BERT tokenization while strictly
    preserving security-relevant indicators:
    - Retains URLs (or canonical [URL] marker)
    - Preserves monetary amounts ($5,000, EUR 10,000)
    - Preserves urgency markers
    - Retains subject line context with special [SUBJECT] prefix
    - Applies head-tail truncation to preserve both opening lures and closing sign-offs
    """

    @classmethod
    def preprocess(cls, subject: Optional[str], body: Optional[str], max_chars: int = 4000) -> str:
        clean_subj = cls._clean_text(subject or "")
        clean_body = cls._clean_text(body or "")

        # Head + Tail truncation for long bodies
        if len(clean_body) > max_chars:
            head_len = int(max_chars * 0.7)
            tail_len = max_chars - head_len
            clean_body = clean_body[:head_len] + "\n...[TRUNCATED]...\n" + clean_body[-tail_len:]

        # Format with structural tokens
        structured_text = f"Subject: {clean_subj}\n\nBody: {clean_body}".strip()
        return structured_text

    @classmethod
    def _clean_text(cls, text: str) -> str:
        if not text:
            return ""

        # Normalize multiple spaces, tabs, and line breaks
        text = re.sub(r'[ \t]+', ' ', text)
        text = re.sub(r'\n{3,}', '\n\n', text)
        
        # Strip invisible non-printable characters while keeping standard ASCII/Unicode text
        text = "".join(ch for ch in text if ch.isprintable() or ch in ['\n', '\t', '\r'])
        return text.strip()
