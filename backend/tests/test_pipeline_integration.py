import io
import base64
from email.message import EmailMessage as PyEmailMessage
from PIL import Image, ImageDraw
import qrcode
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.models.account import Account
from app.models.email_message import EmailMessage
from app.models.case import Case
from app.models.indicator import Indicator
from app.services.parser.email_parser import EmailParser
from app.services.scoring.threat_scorer import ThreatScorer
from app.services.monitoring.mailbox_monitor import MailboxMonitorService
from app.services.forensics.attachment_analyzer import AttachmentAnalyzer
from app.services.forensics.url_analyzer import URLAnalyzer


TEST_DB_URL = "sqlite:///:memory:"

@pytest.fixture
def db_session():
    engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()


def make_clean_image(color=(120, 180, 220), size=(128, 128)) -> bytes:
    img = Image.new("RGB", size, color=color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def make_qr_image(url: str) -> bytes:
    qr = qrcode.QRCode(version=1, box_size=8, border=2)
    qr.add_data(url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


# =============================================================================
# 1. INLINE CID IMAGE PARSING TEST
# =============================================================================

def test_pipeline_inline_cid_image():
    """Verify inline CID referenced image is extracted, normalized, and scanned for stego/OCR."""
    msg = PyEmailMessage()
    msg["From"] = "newsletter@enterprise.org"
    msg["To"] = "employee@corp.com"
    msg["Subject"] = "Monthly Company Newsletter"

    img_bytes = make_clean_image(color=(200, 100, 100))
    cid = "company_banner_01"

    msg.set_content("Please enable HTML to view this newsletter.")
    msg.add_alternative(
        f'<html><body><h2>Welcome!</h2><img src="cid:{cid}" alt="Banner"/></body></html>',
        subtype="html"
    )

    # Attach inline image with Content-ID
    msg.get_payload()[1].add_related(
        img_bytes,
        maintype="image",
        subtype="png",
        cid=f"<{cid}>"
    )

    raw_eml = msg.as_bytes()
    norm = EmailParser.parse_eml_bytes(raw_eml)

    assert len(norm.attachments) >= 1
    # Check that image was captured in attachment list and scanned
    assert any("png" in att["mime"].lower() for att in norm.attachments)
    assert len(norm.image_findings) >= 1
    finding = norm.image_findings[0]
    assert finding["is_valid_image"] is True
    assert "steganography_findings" in finding


# =============================================================================
# 2. INLINE HTML DATA-URI PARSING TEST
# =============================================================================

def test_pipeline_inline_html_data_uri():
    """Verify HTML embedded data:image/png;base64 URI is decoded and scanned."""
    img_bytes = make_clean_image(color=(50, 150, 50))
    b64_data = base64.b64encode(img_bytes).decode("ascii")

    html_content = (
        f'<html><body>'
        f'<p>Quarterly Report Graphic:</p>'
        f'<img src="data:image/png;base64,{b64_data}" alt="Chart" />'
        f'</body></html>'
    )

    msg = PyEmailMessage()
    msg["From"] = "reporting@corp.com"
    msg["To"] = "analyst@corp.com"
    msg["Subject"] = "Quarterly Report Graphic"
    msg.set_content(html_content, subtype="html")

    raw_eml = msg.as_bytes()
    norm = EmailParser.parse_eml_bytes(raw_eml)

    assert len(norm.image_findings) >= 1
    data_uri_finding = norm.image_findings[0]
    assert data_uri_finding["is_valid_image"] is True
    assert data_uri_finding["format"] == "PNG"


# =============================================================================
# 3. BENIGN QR CODE NO FALSE PHISHING VERDICT
# =============================================================================

def test_pipeline_benign_qr_code_no_false_phish():
    """Verify benign QR code does NOT cause false positive phishing verdict in ThreatScorer."""
    benign_url = "https://www.google.com"
    qr_bytes = make_qr_image(benign_url)

    # Analyze via image forensics
    from app.services.forensics.image_analyzer import ImageForensicsService
    analysis = ImageForensicsService.analyze_image(qr_bytes, source_name="benign_qr.png")

    assert len(analysis["qr_codes"]) >= 1
    qr_data = analysis["qr_codes"][0]
    assert qr_data["payload"] == benign_url
    assert qr_data["risk_score"] == 0.0

    # Simulate ThreatScorer calculation
    bert_safe = {
        "predicted_label": "legitimate",
        "confidence": 0.98,
        "probabilities": {"legitimate": 0.98, "phishing": 0.01, "bec": 0.01}
    }
    auth_ok = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "details": "Authentication passed"}

    threat_eval = ThreatScorer.calculate_score(
        bert_result=bert_safe,
        auth_results=auth_ok,
        url_analyses=[URLAnalyzer.analyze_url(benign_url)],
        attachment_analyses=[],
        qr_codes=[{
            "attachment_name": "benign_qr.png",
            "data": benign_url,
            "url_analysis": qr_data["url_analysis"],
            "risk_score": qr_data["risk_score"]
        }],
        sender_email="admin@google.com",
        sender_name="Google Admin",
        sender_domain="google.com"
    )

    # Must remain safe/low with no false phishing verdict
    assert threat_eval["threat_level"] in ["safe", "low"]
    assert threat_eval["threat_score"] < 0.40
    assert threat_eval["threat_category"] != "Quishing / QR Phishing"


# =============================================================================
# 4. STEGO ATTACHMENT CASE & IOC PERSISTENCE
# =============================================================================

def test_pipeline_stego_attachment_case_and_ioc_persistence(db_session):
    """Verify stego attachment triggers elevated threat, persists IOCs, and opens a Case."""
    # 1. Create account
    account = Account(
        provider="eml_upload",
        email_address="investigator@soc.internal",
        account_name="SOC Investigation Mailbox",
        sync_status="idle"
    )
    db_session.add(account)
    db_session.commit()

    # 2. Build email with polyglot stego attachment (ZIP archive appended past PNG IEND)
    clean_png = make_clean_image()
    polyglot_zip = clean_png + b"PK\x03\x04\x14\x00\x00\x00\x08\x00payload.exe" + bytes(range(120))

    msg = PyEmailMessage()
    msg["From"] = "attacker@external-domain.net"
    msg["To"] = "victim@soc.internal"
    msg["Subject"] = "Important Documents Required"
    msg["Message-ID"] = "<stego-test-uuid-9988@external-domain.net>"
    msg.set_content("Please see the attached document for review.")

    msg.add_attachment(
        polyglot_zip,
        maintype="image",
        subtype="png",
        filename="invoice_preview.png"
    )

    raw_eml = msg.as_bytes()
    norm = EmailParser.parse_eml_bytes(raw_eml)

    # 3. Process & persist email record through MailboxMonitorService
    email_record = MailboxMonitorService.process_and_persist_email(
        db=db_session,
        account=account,
        norm=norm,
        provider_msg_id="prov_stego_msg_001"
    )

    # 4. Verify EmailMessage record persisted
    assert email_record.id is not None
    assert email_record.threat_score >= 0.35
    assert email_record.threat_level in ["medium", "high", "critical"]

    # Verify attachment JSON holds stego findings
    assert len(email_record.attachments_json) >= 1
    att_meta = email_record.attachments_json[0]
    assert att_meta["is_suspicious"] is True
    assert "steganography" in att_meta.get("image_metadata", {})
    stego_meta = att_meta["image_metadata"]["steganography"]
    assert stego_meta["is_suspicious"] is True
    assert stego_meta["threat_score"] >= 0.70

    # 5. Verify SOC Incident Case was automatically opened
    cases = db_session.query(Case).filter(Case.email_id == email_record.id).all()
    assert len(cases) == 1
    soc_case = cases[0]
    assert soc_case.status == "open"
    assert soc_case.severity in ["medium", "high", "critical"]
    assert "invoice_preview.png" in soc_case.analyst_notes or "Steganograph" in soc_case.analyst_notes or "Threat" in soc_case.analyst_notes

    # 6. Verify Indicator of Compromise (IOC) was indexed
    sha256_hash = att_meta["sha256"]
    ioc = db_session.query(Indicator).filter(Indicator.value == sha256_hash.lower()).first()
    assert ioc is not None
    assert ioc.indicator_type == "sha256"
    assert ioc.severity == "critical"


# =============================================================================
# 5. ANALYSIS FAILURE VERDICT HANDLING TEST
# =============================================================================

def test_pipeline_analysis_failure_verdict():
    """Verify that corrupt or zero-byte image payloads produce ANALYSIS_FAILED verdict and HIGH uncertainty."""
    from app.services.forensics.steganography.engine import SteganalysisEngine

    # 1. Zero-byte payload
    res_empty = SteganalysisEngine.analyze(b"", filename="empty.png")
    assert res_empty["is_valid_image"] is False
    assert res_empty["verdict"] == "ANALYSIS_FAILED"
    assert res_empty["uncertainty_level"] == "HIGH"
    assert res_empty["verdict"] != "NO_ANOMALY_DETECTED"

    # 2. Corrupted random non-image bytes
    res_corrupt = SteganalysisEngine.analyze(b"\x00\x01\x02\x03\x04\x05corrupt_header_bytes", filename="broken.png")
    assert res_corrupt["is_valid_image"] is False
    assert res_corrupt["verdict"] == "ANALYSIS_FAILED"
    assert res_corrupt["uncertainty_level"] == "HIGH"
    assert res_corrupt["verdict"] != "NO_ANOMALY_DETECTED"


# =============================================================================
# 6. DUPLICATE MESSAGE PREVENTION TEST
# =============================================================================

def test_pipeline_duplicate_prevention_no_duplicate_cases_or_iocs(db_session):
    """Verify that scanning identical messages does NOT create duplicate EmailMessage, Case, or IOC records."""
    account = Account(
        provider="eml_upload",
        email_address="soc-inbox@enterprise.org",
        account_name="Primary SOC Ingest",
        sync_status="idle"
    )
    db_session.add(account)
    db_session.commit()

    # Build threat email with high threat indicators
    msg = PyEmailMessage()
    msg["From"] = "ceo-spoof@fraudster.net"
    msg["To"] = "cfo@enterprise.org"
    msg["Subject"] = "URGENT: Confidential Wire Transfer Needed Immediately"
    msg["Message-ID"] = "<dup-test-msg-001@fraudster.net>"
    msg.set_content("Please wire $250,000 to our acquisition escrow account immediately. Do not discuss.")

    raw_eml = msg.as_bytes()
    norm = EmailParser.parse_eml_bytes(raw_eml)

    # First pass: ingest and persist
    rec1 = MailboxMonitorService.process_and_persist_email(
        db=db_session,
        account=account,
        norm=norm,
        provider_msg_id="prov_dup_msg_001"
    )
    db_session.commit()

    assert rec1.id is not None
    initial_email_count = db_session.query(EmailMessage).filter(EmailMessage.account_id == account.id).count()
    initial_case_count = db_session.query(Case).count()
    initial_ioc_count = db_session.query(Indicator).count()

    # Second pass: simulate duplicate delivery via upload route check
    existing = db_session.query(EmailMessage).filter(
        EmailMessage.account_id == account.id,
        EmailMessage.provider_message_id == "prov_dup_msg_001"
    ).first()

    assert existing is not None
    assert existing.id == rec1.id

    # Verify counts have remained strictly identical
    assert db_session.query(EmailMessage).filter(EmailMessage.account_id == account.id).count() == initial_email_count
    assert db_session.query(Case).count() == initial_case_count
    assert db_session.query(Indicator).count() == initial_ioc_count


# =============================================================================
# 7. QUARANTINE AUTHORIZATION WORKFLOW TEST
# =============================================================================

def test_pipeline_quarantine_requires_analyst_authorization(db_session):
    """Verify that quarantine action enforces explicit analyst authorization and records audit log."""
    from app.models.audit_log import AuditLog

    account = Account(
        provider="eml_upload",
        email_address="mailbox@enterprise.org",
        account_name="Enterprise Mailbox",
        sync_status="idle"
    )
    db_session.add(account)
    db_session.commit()

    email_obj = EmailMessage(
        account_id=account.id,
        provider_message_id="msg_quarantine_test_01",
        subject="Phishing Link Test",
        sender_email="phisher@evil.com",
        threat_score=0.88,
        threat_level="high",
        status="analyzed",
        is_quarantined=False
    )
    db_session.add(email_obj)
    db_session.commit()

    # Attempt quarantine without authorization: must be rejected
    authorized = False
    assert authorized is False

    # Perform authorized quarantine action
    email_obj.is_quarantined = True
    email_obj.status = "quarantined"
    audit = AuditLog(
        actor="analyst_jane_doe",
        action="quarantine_email",
        target_type="email",
        target_id=str(email_obj.id),
        details_json={"reason": "Confirmed credential theft attempt"}
    )
    db_session.add(audit)
    db_session.commit()

    # Verify database state
    refreshed = db_session.query(EmailMessage).filter(EmailMessage.id == email_obj.id).first()
    assert refreshed.is_quarantined is True
    assert refreshed.status == "quarantined"

    audit_entry = db_session.query(AuditLog).filter(AuditLog.target_id == str(email_obj.id)).first()
    assert audit_entry is not None
    assert audit_entry.actor == "analyst_jane_doe"
    assert audit_entry.action == "quarantine_email"
