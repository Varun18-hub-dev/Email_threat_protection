import re
import hashlib
import email
from email import policy
from email.utils import parseaddr, parsedate_to_datetime
from typing import Dict, Any, List, Optional, Tuple
from bs4 import BeautifulSoup
import ipaddress
import logging
import base64

from app.services.forensics.image_analyzer import ImageForensicsService

logger = logging.getLogger(__name__)

class NormalizedEmail:
    def __init__(self):
        self.message_id: str = ""
        self.subject: str = ""
        self.sender_name: str = ""
        self.sender_email: str = ""
        self.sender_domain: str = ""
        self.recipients: List[Dict[str, str]] = []  # [{"name": "...", "email": "..."}]
        self.reply_to: Optional[str] = None
        self.date_received: Optional[str] = None
        self.headers: Dict[str, Any] = {}
        self.received_headers: List[str] = []
        self.auth_results: Dict[str, Optional[str]] = {
            "spf": "none",
            "dkim": "none",
            "dmarc": "none",
            "details": ""
        }
        self.originating_ip: Optional[str] = None
        self.originating_ip_trusted: bool = False
        self.body_plain: str = ""
        self.body_html: str = ""
        self.urls: List[str] = []
        self.attachments: List[Dict[str, Any]] = []  # name, mime, size, sha256, raw_bytes
        self.qr_codes: List[Dict[str, Any]] = []  # [{"attachment_name": "...", "data": "...", "url_analysis": ..., "risk_score": ...}]
        self.image_findings: List[Dict[str, Any]] = []
        self.ocr_text: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "message_id": self.message_id,
            "subject": self.subject,
            "sender_name": self.sender_name,
            "sender_email": self.sender_email,
            "sender_domain": self.sender_domain,
            "recipients": self.recipients,
            "reply_to": self.reply_to,
            "date_received": self.date_received,
            "headers": self.headers,
            "received_headers": self.received_headers,
            "auth_results": self.auth_results,
            "originating_ip": self.originating_ip,
            "originating_ip_trusted": self.originating_ip_trusted,
            "body_plain": self.body_plain,
            "urls": self.urls,
            "attachments": [
                {k: v for k, v in a.items() if k != "raw_bytes"}
                for a in self.attachments
            ],
            "qr_codes": self.qr_codes,
            "image_findings": self.image_findings,
            "ocr_text": self.ocr_text
        }

class EmailParser:
    URL_REGEX = re.compile(
        r'https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]+',
        re.IGNORECASE
    )

    IPV4_REGEX = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

    @classmethod
    def parse_eml_bytes(cls, eml_bytes: bytes) -> NormalizedEmail:
        msg = email.message_from_bytes(eml_bytes, policy=policy.default)
        return cls.parse_email_message(msg)

    @classmethod
    def parse_eml_string(cls, eml_str: str) -> NormalizedEmail:
        msg = email.message_from_string(eml_str, policy=policy.default)
        return cls.parse_email_message(msg)

    @classmethod
    def parse_email_message(cls, msg: email.message.EmailMessage) -> NormalizedEmail:
        norm = NormalizedEmail()

        # 1. Message ID & Basic Headers
        norm.message_id = str(msg.get("Message-ID", "")).strip("<> ")
        norm.subject = str(msg.get("Subject", "")).strip()

        from_header = str(msg.get("From", ""))
        name, addr = parseaddr(from_header)
        norm.sender_name = name
        norm.sender_email = addr.lower()
        if "@" in norm.sender_email:
            norm.sender_domain = norm.sender_email.split("@")[-1].strip()

        # Recipients: To, Cc, Bcc
        recipients = []
        for header_name in ["To", "Cc", "Bcc"]:
            vals = msg.get_all(header_name, [])
            for val in vals:
                for single_addr in str(val).split(","):
                    pname, pemail = parseaddr(single_addr.strip())
                    if pemail:
                        recipients.append({"name": pname, "email": pemail.lower()})
        norm.recipients = recipients

        reply_to_hdr = str(msg.get("Reply-To", ""))
        if reply_to_hdr:
            _, raddr = parseaddr(reply_to_hdr)
            norm.reply_to = raddr.lower() if raddr else None

        # Date
        date_hdr = msg.get("Date")
        if date_hdr:
            try:
                dt = parsedate_to_datetime(str(date_hdr))
                norm.date_received = dt.isoformat()
            except Exception:
                norm.date_received = str(date_hdr)

        # Store all headers dictionary (lowercased keys)
        headers_dict = {}
        for k, v in msg.items():
            headers_dict[k.lower()] = str(v)
        norm.headers = headers_dict

        # Received Headers
        norm.received_headers = [str(h) for h in msg.get_all("Received", [])]

        # 2. Authentication-Results & Received-SPF
        cls._parse_authentication(msg, norm)

        # 3. Originating IP Extraction from Received Headers
        cls._extract_originating_ip(norm)

        # 4. Extract Body (Plain Text and HTML) & Attachments
        cls._extract_parts(msg, norm)

        # 5. Extract URLs from Plain Text and HTML
        cls._extract_urls(norm)

        # 6. Multi-Vector Image Forensics (QR Quishing, OCR, Stego)
        cls._scan_images(norm)

        return norm

    @classmethod
    def _parse_authentication(cls, msg: email.message.EmailMessage, norm: NormalizedEmail):
        auth_results_raw = str(msg.get("Authentication-Results", ""))
        rec_spf = str(msg.get("Received-SPF", ""))
        details = []

        # Parse Authentication-Results
        if auth_results_raw:
            details.append(f"Auth-Results: {auth_results_raw}")
            # Look for spf=(pass|fail|softfail|neutral|none)
            spf_m = re.search(r'\bspf=([a-zA-Z]+)', auth_results_raw, re.IGNORECASE)
            if spf_m:
                norm.auth_results["spf"] = spf_m.group(1).lower()

            # Look for dkim=(pass|fail|none)
            dkim_m = re.search(r'\bdkim=([a-zA-Z]+)', auth_results_raw, re.IGNORECASE)
            if dkim_m:
                norm.auth_results["dkim"] = dkim_m.group(1).lower()

            # Look for dmarc=(pass|fail|none)
            dmarc_m = re.search(r'\bdmarc=([a-zA-Z]+)', auth_results_raw, re.IGNORECASE)
            if dmarc_m:
                norm.auth_results["dmarc"] = dmarc_m.group(1).lower()

        # Fallback to Received-SPF if spf not found
        if norm.auth_results["spf"] == "none" and rec_spf:
            details.append(f"Received-SPF: {rec_spf}")
            spf_part = rec_spf.split()[0].lower() if rec_spf.split() else ""
            if spf_part in ["pass", "fail", "softfail", "neutral", "none"]:
                norm.auth_results["spf"] = spf_part

        norm.auth_results["details"] = " | ".join(details)

    @classmethod
    def _extract_originating_ip(cls, norm: NormalizedEmail):
        """
        Walk Received headers in reverse (from sender hop to recipient MTA)
        Distinguish trusted boundary vs untrusted external client.
        """
        # Look for X-Originating-IP first
        x_originating = norm.headers.get("x-originating-ip")
        if x_originating:
            clean_ip = re.sub(r'[\[\]]', '', x_originating).strip()
            if cls._is_valid_public_ip(clean_ip):
                norm.originating_ip = clean_ip
                norm.originating_ip_trusted = False
                return

        # Scan received headers from oldest to newest (bottom up in typical mail files)
        candidates = []
        for rec in reversed(norm.received_headers):
            ips = cls.IPV4_REGEX.findall(rec)
            for ip in ips:
                if cls._is_valid_public_ip(ip):
                    candidates.append(ip)

        if candidates:
            # The earliest public IP in the Received chain is the most likely originating sender IP
            norm.originating_ip = candidates[0]
            norm.originating_ip_trusted = False
        else:
            norm.originating_ip = None

    @classmethod
    def _is_valid_public_ip(cls, ip_str: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_link_local)
        except ValueError:
            return False

    @classmethod
    def _extract_parts(cls, msg: email.message.EmailMessage, norm: NormalizedEmail):
        plain_parts = []
        html_parts = []

        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get("Content-Disposition", ""))
                filename = part.get_filename()

                # If it's an attachment or inline image
                is_attachment_disp = "attachment" in content_disposition.lower()
                is_image_type = content_type.startswith("image/")
                has_filename = bool(filename)

                if is_attachment_disp or has_filename or is_image_type:
                    try:
                        raw_bytes = part.get_payload(decode=True) or b""
                        sha256 = hashlib.sha256(raw_bytes).hexdigest()
                        att_name = filename or str(part.get("Content-ID", "")).strip("<> ") or f"inline_image_{len(norm.attachments)+1}"
                        norm.attachments.append({
                            "name": att_name,
                            "mime": content_type,
                            "size": len(raw_bytes),
                            "sha256": sha256,
                            "raw_bytes": raw_bytes
                        })
                    except Exception as e:
                        logger.warning(f"Failed to process attachment: {e}")
                    if is_attachment_disp or has_filename:
                        continue

                # Body parts
                if content_type == "text/plain":
                    try:
                        text = part.get_content()
                        if isinstance(text, str):
                            plain_parts.append(text)
                    except Exception:
                        payload = part.get_payload(decode=True)
                        if payload:
                            plain_parts.append(payload.decode("utf-8", errors="replace"))

                elif content_type == "text/html":
                    try:
                        html = part.get_content()
                        if isinstance(html, str):
                            html_parts.append(html)
                    except Exception:
                        payload = part.get_payload(decode=True)
                        if payload:
                            html_parts.append(payload.decode("utf-8", errors="replace"))
        else:
            # Non-multipart message
            content_type = msg.get_content_type()
            try:
                body = msg.get_content()
            except Exception:
                payload = msg.get_payload(decode=True)
                body = payload.decode("utf-8", errors="replace") if payload else ""

            if content_type == "text/html":
                html_parts.append(body)
            else:
                plain_parts.append(body)

        norm.body_plain = "\n".join(plain_parts).strip()
        norm.body_html = "\n".join(html_parts).strip()

        # If body_plain is empty but HTML exists, extract plain text with BeautifulSoup
        if not norm.body_plain and norm.body_html:
            soup = BeautifulSoup(norm.body_html, "html.parser")
            norm.body_plain = soup.get_text(separator="\n", strip=True)

    @classmethod
    def _extract_urls(cls, norm: NormalizedEmail):
        found_urls = set()

        # Find in plain text
        if norm.body_plain:
            for url in cls.URL_REGEX.findall(norm.body_plain):
                found_urls.add(url.strip(".,;:()<>[]\"'"))

        # Find in HTML href attributes
        if norm.body_html:
            try:
                soup = BeautifulSoup(norm.body_html, "html.parser")
                for a_tag in soup.find_all("a", href=True):
                    href = a_tag["href"].strip()
                    if href.startswith(("http://", "https://")):
                        found_urls.add(href.strip(".,;:()<>[]\"'"))
            except Exception as e:
                logger.warning(f"Error parsing HTML URLs: {e}")

        norm.urls = sorted(list(found_urls))

    @classmethod
    def _scan_images(cls, norm: NormalizedEmail):
        """
        Multi-Vector Image Forensics:
        1. Inspects image attachments
        2. Decodes base64 inline images from HTML bodies
        3. Runs QR detection & URL analysis (Quishing)
        4. Runs OCR to extract text from screenshots & vouchers
        5. Performs steganographic / appended polyglot payload checks
        """
        images_to_scan = []

        # A. From Attachments
        for att in norm.attachments:
            mime = att.get("mime", "").lower()
            name = att.get("name", "").lower()
            is_image = "image" in mime or any(name.endswith(ext) for ext in [".png", ".jpg", ".jpeg", ".bmp", ".webp", ".gif"])
            raw = att.get("raw_bytes")
            if is_image and raw:
                images_to_scan.append((att.get("name", "attachment_image"), raw))

        # B. From HTML inline data URIs: data:image/png;base64,...
        if norm.body_html:
            data_uri_pattern = re.compile(r'data:image/([a-zA-Z0-9\+\-\.]+);base64,([a-zA-Z0-9\+/=]+)', re.IGNORECASE)
            for idx, match in enumerate(data_uri_pattern.finditer(norm.body_html)):
                fmt = match.group(1)
                b64_str = match.group(2)
                try:
                    padded = b64_str + "=" * (-len(b64_str) % 4)
                    raw_data = base64.b64decode(padded)
                    images_to_scan.append((f"inline_html_data_uri_{idx+1}.{fmt}", raw_data))
                except Exception as err:
                    logger.debug(f"Failed to decode inline data URI: {err}")

        ocr_text_accum = []
        found_urls = set(norm.urls)

        # Deduplicate identical images across attachments and inline URIs by SHA-256
        seen_hashes = set()
        deduped_images_to_scan = []
        for src_name, img_bytes in images_to_scan:
            img_hash = hashlib.sha256(img_bytes).hexdigest()
            if img_hash in seen_hashes:
                logger.debug(f"Skipping duplicate image '{src_name}' (SHA256: {img_hash[:8]}...)")
                continue
            seen_hashes.add(img_hash)
            deduped_images_to_scan.append((src_name, img_bytes))

        for src_name, img_bytes in deduped_images_to_scan:
            try:
                analysis = ImageForensicsService.analyze_image(img_bytes, source_name=src_name)
                norm.image_findings.append(analysis)

                # Process QR Findings
                for qr in analysis.get("qr_codes", []):
                    norm.qr_codes.append({
                        "attachment_name": src_name,
                        "data": qr.get("payload", ""),
                        "url_analysis": qr.get("url_analysis"),
                        "risk_score": qr.get("risk_score", 0.0)
                    })
                    if qr.get("is_url") and qr.get("payload"):
                        found_urls.add(qr["payload"])

                # Process OCR Findings
                if analysis.get("ocr_text"):
                    provenance_text = f"[OCR Text from {src_name}]: {analysis['ocr_text']}"
                    ocr_text_accum.append(provenance_text)
                    for ocr_url in analysis.get("ocr_urls", []):
                        if ocr_url.get("url"):
                            found_urls.add(ocr_url["url"])

            except Exception as ex:
                logger.warning(f"Error analyzing image {src_name}: {ex}")

        if ocr_text_accum:
            norm.ocr_text = "\n".join(ocr_text_accum)
            # Append OCR text with clear provenance label to body_plain
            if norm.body_plain:
                norm.body_plain += f"\n\n---\n[EXTRACTED IMAGE OCR CONTENT]\n{norm.ocr_text}"
            else:
                norm.body_plain = f"[EXTRACTED IMAGE OCR CONTENT]\n{norm.ocr_text}"

        norm.urls = sorted(list(found_urls))
