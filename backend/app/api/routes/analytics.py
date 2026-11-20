from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from typing import Dict, Any, List
import datetime

from app.core.database import get_db
from app.models.email_message import EmailMessage
from app.models.account import Account
from app.models.case import Case
from app.models.audit_log import AuditLog
from app.schemas.schemas import DashboardMetrics, EmailListItem
from app.services.notifications.summary_service import SecuritySummaryService

router = APIRouter()

@router.get("/dashboard", response_model=DashboardMetrics)
def get_dashboard_metrics(db: Session = Depends(get_db)):
    total_scanned = db.query(EmailMessage).count()
    
    threat_counts = {
        "critical": db.query(EmailMessage).filter(EmailMessage.threat_level == "critical").count(),
        "high": db.query(EmailMessage).filter(EmailMessage.threat_level == "high").count(),
        "medium": db.query(EmailMessage).filter(EmailMessage.threat_level == "medium").count(),
        "low": db.query(EmailMessage).filter(EmailMessage.threat_level == "low").count(),
        "safe": db.query(EmailMessage).filter(EmailMessage.threat_level == "safe").count(),
    }
    total_threats = threat_counts["critical"] + threat_counts["high"] + threat_counts["medium"]

    high_risk_cases = db.query(Case).filter(
        Case.status == "open",
        Case.severity.in_(["high", "critical"])
    ).count()

    accounts = db.query(Account).all()
    active_mailboxes = sum(1 for a in accounts if a.is_active)

    last_sync = None
    for a in accounts:
        if a.last_synced_at and (last_sync is None or a.last_synced_at > last_sync):
            last_sync = a.last_synced_at

    recent_alerts = db.query(EmailMessage).filter(
        EmailMessage.threat_level.in_(["medium", "high", "critical"])
    ).order_by(EmailMessage.created_at.desc()).limit(6).all()

    monitoring_health = [
        {
            "id": a.id,
            "account": a.email_address,
            "provider": a.provider,
            "status": a.sync_status,
            "is_demo": getattr(a, "is_demo", False),
            "last_synced": a.last_synced_at.isoformat() if a.last_synced_at else None,
            "next_scheduled_scan": a.next_scheduled_scan.isoformat() if a.next_scheduled_scan else None,
            "frequency_min": a.scan_frequency_minutes,
            "error": a.error_message
        }
        for a in accounts
    ]

    return {
        "total_emails_scanned": total_scanned,
        "threats_detected": total_threats,
        "high_risk_cases": high_risk_cases,
        "active_mailboxes": active_mailboxes,
        "last_sync_time": last_sync,
        "threat_distribution": threat_counts,
        "recent_alerts": recent_alerts,
        "monitoring_health": monitoring_health
    }

@router.get("/daily-summary")
def get_daily_summary(hours: int = 24, db: Session = Depends(get_db)):
    return SecuritySummaryService.generate_daily_summary(db, hours=hours)

@router.get("/audit-logs")
def get_audit_logs(limit: int = 50, db: Session = Depends(get_db)):
    logs = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).all()
    return [
        {
            "id": l.id,
            "actor": l.actor,
            "action": l.action,
            "target_type": l.target_type,
            "target_id": l.target_id,
            "details": l.details_json,
            "created_at": l.created_at.isoformat()
        }
        for l in logs
    ]
