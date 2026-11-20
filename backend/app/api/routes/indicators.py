from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List, Optional, Dict, Any

from app.core.database import get_db
from app.models.indicator import Indicator, EmailIndicator
from app.models.email_message import EmailMessage
from app.schemas.schemas import IndicatorResponse
from app.services.correlation.threat_correlator import ThreatCorrelator

router = APIRouter()

@router.get("/", response_model=List[IndicatorResponse])
def list_indicators(
    indicator_type: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    query = db.query(Indicator)
    if indicator_type and indicator_type != "all":
        query = query.filter(Indicator.indicator_type == indicator_type.lower())
    if severity and severity != "all":
        query = query.filter(Indicator.severity == severity.lower())
    if search:
        query = query.filter(Indicator.value.ilike(f"%{search}%"))

    return query.order_by(Indicator.occurrence_count.desc(), Indicator.last_seen.desc()).limit(limit).all()

@router.get("/{indicator_id}/related-emails")
def get_related_emails_for_indicator(indicator_id: int, db: Session = Depends(get_db)):
    links = db.query(EmailIndicator).filter(EmailIndicator.indicator_id == indicator_id).all()
    results = []
    for link in links:
        email = db.query(EmailMessage).filter(EmailMessage.id == link.email_id).first()
        if email:
            results.append({
                "email_id": email.id,
                "subject": email.subject,
                "sender_email": email.sender_email,
                "threat_level": email.threat_level,
                "threat_score": email.threat_score,
                "date_received": email.date_received.isoformat() if email.date_received else None,
                "context": link.context
            })
    return results

@router.get("/correlate/{email_id}")
def get_correlated_emails(email_id: int, db: Session = Depends(get_db)):
    """
    Finds other emails that share at least one IOC with this email
    """
    correlated = ThreatCorrelator.find_correlated_emails(db, email_id)
    return {
        "email_id": email_id,
        "correlated_count": len(correlated),
        "related_emails": correlated
    }
