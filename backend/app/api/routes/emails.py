from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Query
from sqlalchemy.orm import Session
from typing import List, Optional
import datetime
import uuid

from app.core.database import get_db
from app.models.email_message import EmailMessage
from app.models.account import Account
from app.models.audit_log import AuditLog
from app.models.case import Case
from app.schemas.schemas import EmailListItem, EmailDetail, QuarantineRequest
from app.services.parser.email_parser import EmailParser
from app.services.monitoring.mailbox_monitor import MailboxMonitorService
from app.services.email_providers import get_email_provider

router = APIRouter()

@router.get("/", response_model=List[EmailListItem])
def list_emails(
    threat_level: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    db: Session = Depends(get_db)
):
    query = db.query(EmailMessage)

    if threat_level and threat_level != "all":
        query = query.filter(EmailMessage.threat_level == threat_level.lower())
    if status and status != "all":
        query = query.filter(EmailMessage.status == status.lower())
    if search:
        search_filter = f"%{search}%"
        query = query.filter(
            (EmailMessage.subject.ilike(search_filter)) |
            (EmailMessage.sender_email.ilike(search_filter)) |
            (EmailMessage.sender_name.ilike(search_filter))
        )

    return query.order_by(EmailMessage.date_received.desc(), EmailMessage.id.desc()).offset(offset).limit(limit).all()

@router.get("/{email_id}", response_model=EmailDetail)
def get_email(email_id: int, db: Session = Depends(get_db)):
    email = db.query(EmailMessage).filter(EmailMessage.id == email_id).first()
    if not email:
        raise HTTPException(status_code=404, detail="Email record not found")
    return email

@router.post("/upload-eml", response_model=EmailDetail)
async def upload_eml(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """
    Ingest, parse, classify and forensically analyze an uploaded RFC822 EML file.
    """
    if not file.filename.endswith((".eml", ".msg", ".txt")):
        raise HTTPException(status_code=400, detail="Only .eml, .msg, or raw email files are accepted.")

    content = await file.read()
    norm = EmailParser.parse_eml_bytes(content)

    # Ensure demo/import account exists
    account = db.query(Account).filter(Account.provider == "eml_upload").first()
    if not account:
        account = Account(
            provider="eml_upload",
            email_address="eml-forensic-intake@local.soc",
            account_name="EML File Forensic Intake",
            sync_status="idle"
        )
        db.add(account)
        db.commit()
        db.refresh(account)

    provider_msg_id = norm.message_id or f"eml_{uuid.uuid4().hex[:12]}"

    # Deduplication check: if this EML has already been uploaded, return the existing record
    existing = db.query(EmailMessage).filter(
        EmailMessage.account_id == account.id,
        EmailMessage.provider_message_id == provider_msg_id
    ).first()
    if existing:
        return existing

    # Process through full forensic intelligence pipeline
    email_record = MailboxMonitorService.process_and_persist_email(db, account, norm, provider_msg_id)
    return email_record

@router.post("/{email_id}/quarantine")
def quarantine_email(email_id: int, req: QuarantineRequest, db: Session = Depends(get_db)):
    """
    Authorized mailbox quarantine action. Verifies target message, records audit log,
    and updates quarantine status.
    """
    if not req.authorized:
        raise HTTPException(status_code=400, detail="Quarantine action requires explicit analyst authorization.")

    email_obj = db.query(EmailMessage).filter(EmailMessage.id == email_id).first()
    if not email_obj:
        raise HTTPException(status_code=404, detail="Email not found")

    # Call provider quarantine if active mailbox
    account = email_obj.account
    if account and account.access_token:
        try:
            prov = get_email_provider(account.provider)
            prov.quarantine_message(account.access_token, email_obj.provider_message_id)
        except Exception as e:
            pass

    email_obj.is_quarantined = True
    email_obj.status = "quarantined"
    email_obj.quarantine_timestamp = datetime.datetime.utcnow()

    # Update associated case status
    for case in email_obj.cases:
        case.status = "quarantined"
        case.analyst_notes = f"{case.analyst_notes or ''}\n[Quarantined]: {req.reason}".strip()

    # Immutable Audit Log
    audit = AuditLog(
        actor="analyst",
        action="quarantine_email",
        target_type="email",
        target_id=str(email_id),
        details_json={
            "subject": email_obj.subject,
            "sender": email_obj.sender_email,
            "threat_score": email_obj.threat_score,
            "reason": req.reason
        }
    )
    db.add(audit)
    db.commit()

    return {
        "status": "quarantined",
        "email_id": email_obj.id,
        "quarantine_timestamp": email_obj.quarantine_timestamp.isoformat(),
        "audit_recorded": True
    }

@router.post("/{email_id}/mark-safe")
def mark_email_safe(email_id: int, reason: str = "Marked as safe / false positive by analyst", db: Session = Depends(get_db)):
    email_obj = db.query(EmailMessage).filter(EmailMessage.id == email_id).first()
    if not email_obj:
        raise HTTPException(status_code=404, detail="Email not found")

    email_obj.status = "false_positive"
    email_obj.threat_level = "safe"
    email_obj.threat_score = 0.05
    email_obj.is_quarantined = False

    for case in email_obj.cases:
        case.status = "closed"
        case.analyst_notes = f"{case.analyst_notes or ''}\n[Resolved False Positive]: {reason}".strip()

    audit = AuditLog(
        actor="analyst",
        action="mark_safe_override",
        target_type="email",
        target_id=str(email_id),
        details_json={"reason": reason}
    )
    db.add(audit)
    db.commit()

    return {"status": "marked_safe", "email_id": email_obj.id}
