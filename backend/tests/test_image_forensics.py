import io
import os
import email
from email.message import EmailMessage as PyEmailMessage
from PIL import Image, ImageDraw
import qrcode
import pytest

from app.services.forensics.image_analyzer import ImageForensicsService
from app.services.parser.email_parser import EmailParser
from app.services.scoring.threat_scorer import ThreatScorer

def create_solid_image(color=(255, 255, 255), size=(200, 200)) -> bytes:
    img = Image.new("RGB", size, color=color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()

def create_qr_image(payload: str) -> bytes:
    qr = qrcode.QRCode(
        version=1,
        box_size=10,
        border=4,
        error_correction=qrcode.constants.ERROR_CORRECT_L
    )
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()

def create_text_image(text: str, size=(600, 150)) -> bytes:
    img = Image.new("RGB", size, color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    # Draw plain black text
    draw.text((20, 50), text, fill=(0, 0, 0))
    # Double resolution for clear OCR letter boundary
    img = img.resize((img.width * 2, img.height * 2), Image.Resampling.NEAREST)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_benign_image_no_qr():
    """Verify clean image contains 0 QR codes and low risk score"""
    raw_img = create_solid_image(color=(100, 150, 200))
    res = ImageForensicsService.analyze_image(raw_img, source_name="clean_logo.png", enable_ocr=False)

    assert res["is_valid_image"] is True
    assert res["format"] == "PNG"
    assert len(res["qr_codes"]) == 0
    assert res["risk_score"] == 0.0
    assert len(res["steganography_findings"]) == 0


def test_benign_qr_code():
    """Verify benign QR code is detected and correctly categorized with low risk"""
    benign_url = "https://www.google.com"
    raw_qr = create_qr_image(benign_url)
    res = ImageForensicsService.analyze_image(raw_qr, source_name="benign_qr.png", enable_ocr=False)

    assert res["is_valid_image"] is True
    assert len(res["qr_codes"]) == 1
    qr = res["qr_codes"][0]
    assert qr["is_url"] is True
    assert qr["payload"] == benign_url
    assert qr["url_analysis"]["is_suspicious"] is False
    assert res["risk_score"] < 0.20


def test_phishing_qr_quishing():
    """Verify suspicious QR code is detected and flagged as high-risk Quishing threat"""
    phish_url = "http://microsoftonline-verify-auth.xyz/signin"
    raw_qr = create_qr_image(phish_url)
    res = ImageForensicsService.analyze_image(raw_qr, source_name="security_update_qr.png", enable_ocr=False)

    assert res["is_valid_image"] is True
    assert len(res["qr_codes"]) == 1
    qr = res["qr_codes"][0]
    assert qr["is_url"] is True
    assert qr["url_analysis"]["is_suspicious"] is True
    assert qr["url_analysis"]["domain"] == "microsoftonline-verify-auth.xyz"
    assert res["risk_score"] >= 0.70
    assert any("Quishing Threat" in ind for ind in res["risk_indicators"])


def test_ocr_phishing_text_extraction():
    """Verify OCR engine extracts text and flags embedded phishing lures"""
    text = "password expire verify your account"
    raw_img = create_text_image(text)
    res = ImageForensicsService.analyze_image(raw_img, source_name="credential_alert.png", enable_ocr=True)

    assert res["is_valid_image"] is True
    assert len(res["ocr_text"]) > 0
    assert any("OCR Phishing Lure" in ind for ind in res["risk_indicators"])
    assert res["risk_score"] >= 0.65


def test_malformed_and_unsupported_images():
    """Verify garbage bytes, empty bytes, and corrupted files do not crash the pipeline"""
    # 1. Empty bytes
    res_empty = ImageForensicsService.analyze_image(b"", source_name="empty.png")
    assert res_empty["is_valid_image"] is False

    # 2. Corrupted random bytes
    res_garbage = ImageForensicsService.analyze_image(b"NOT_A_VALID_IMAGE_HEADER_000111", source_name="corrupt.png")
    assert res_garbage["is_valid_image"] is False
    assert res_garbage["risk_score"] == 0.0

    # 3. Oversized image (> 10MB)
    fake_huge_image = b"\x00" * (11 * 1024 * 1024)
    res_huge = ImageForensicsService.analyze_image(fake_huge_image, source_name="huge.png")
    assert any("exceeds maximum inspection size" in ind for ind in res_huge["risk_indicators"])


def test_steganography_appended_payload():
    """Verify appended high-entropy data beyond PNG IEND marker is flagged"""
    base_img = create_solid_image()
    # Append 256 high-entropy pseudo-random bytes past the EOF IEND chunk
    appended_payload = bytes(range(256)) * 2
    polyglot_img = base_img + appended_payload

    res = ImageForensicsService.analyze_image(polyglot_img, source_name="stego_sample.png", enable_ocr=False)
    assert res["is_valid_image"] is True
    assert len(res["steganography_findings"]) == 1
    finding = res["steganography_findings"][0]
    assert finding["type"] == "appended_trailing_payload"
    assert finding["format"] == "PNG"
    assert finding["trailing_bytes"] == len(appended_payload)
    assert finding["is_high_entropy"] is True
    assert res["risk_score"] >= 0.80


def test_multiple_images_in_email_parser():
    """Verify EmailParser extracts both inline base64 and attached QR images without duplicates"""
    msg = PyEmailMessage()
    msg["Subject"] = "Urgent: Complete Multifactor Security Authentication"
    msg["From"] = "security-desk@enterprise-corp.com"
    msg["To"] = "employee@enterprise-corp.com"

    benign_qr = create_qr_image("https://www.google.com")
    phish_qr = create_qr_image("http://paypal-verification-login.top/auth")

    # Add HTML with inline base64 image and text
    import base64
    b64_inline = base64.b64encode(benign_qr).decode("utf-8")
    msg.set_content("Please scan the attached QR code to verify your profile.")
    msg.add_alternative(
        f'<html><body><p>Inline QR:</p><img src="data:image/png;base64,{b64_inline}"></body></html>',
        subtype="html"
    )

    # Add phishing QR as an attachment
    msg.add_attachment(
        phish_qr,
        maintype="image",
        subtype="png",
        filename="Security_Validation_QR.png"
    )

    norm = EmailParser.parse_email_message(msg)
    assert len(norm.qr_codes) == 2
    assert "https://www.google.com" in norm.urls
    assert "http://paypal-verification-login.top/auth" in norm.urls

    # Check threat scoring on this normalized email
    threat_eval = ThreatScorer.calculate_score(
        bert_result={"predicted_label": "phishing", "confidence": 0.95, "probabilities": {"phishing": 0.95}},
        auth_results={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
        url_analyses=[{"url": "http://paypal-verification-login.top/auth", "defanged": "hxxp://paypal[.]top", "is_suspicious": True, "risk_score": 0.9}],
        attachment_analyses=[],
        qr_codes=norm.qr_codes,
        sender_email="security-desk@enterprise-corp.com",
        sender_name="Security Desk",
        sender_domain="enterprise-corp.com"
    )

    assert threat_eval["threat_level"] in ["medium", "high", "critical"]
    assert threat_eval["score_breakdown"]["quishing_contribution"] > 0
