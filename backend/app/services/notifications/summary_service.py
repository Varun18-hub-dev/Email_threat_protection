import datetime
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.models.email_message import EmailMessage
from app.models.account import Account
from app.models.case import Case
from app.models.indicator import Indicator

class SecuritySummaryService:
    """
    Security Summary & Threat Notification Generator:
    - Generates 24-hour executive and analyst threat digests
    - Aggregates threat counts, category breakdown, top IOCs
    - Formats actionable daily briefings for SOC teams
    """

    @classmethod
    def generate_daily_summary(cls, db: Session, hours: int = 24) -> Dict[str, Any]:
        cutoff_time = datetime.datetime.utcnow() - datetime.timedelta(hours=hours)

        # 1. Total emails scanned in interval
        total_scanned = db.query(EmailMessage).filter(EmailMessage.created_at >= cutoff_time).count()

        # 2. Counts by threat level
        threat_level_counts = {
            "critical": db.query(EmailMessage).filter(EmailMessage.created_at >= cutoff_time, EmailMessage.threat_level == "critical").count(),
            "high": db.query(EmailMessage).filter(EmailMessage.created_at >= cutoff_time, EmailMessage.threat_level == "high").count(),
            "medium": db.query(EmailMessage).filter(EmailMessage.created_at >= cutoff_time, EmailMessage.threat_level == "medium").count(),
            "low": db.query(EmailMessage).filter(EmailMessage.created_at >= cutoff_time, EmailMessage.threat_level == "low").count(),
            "safe": db.query(EmailMessage).filter(EmailMessage.created_at >= cutoff_time, EmailMessage.threat_level == "safe").count(),
        }

        # 3. Quarantined emails
        quarantined_count = db.query(EmailMessage).filter(
            EmailMessage.created_at >= cutoff_time,
            EmailMessage.is_quarantined == True
        ).count()

        # 4. Open Cases
        open_cases = db.query(Case).filter(Case.status == "open").count()

        # 5. Top Threat Categories
        top_categories = db.query(
            EmailMessage.threat_category, func.count(EmailMessage.id).label("count")
        ).filter(
            EmailMessage.created_at >= cutoff_time,
            EmailMessage.threat_level.in_(["medium", "high", "critical"])
        ).group_by(EmailMessage.threat_category).order_by(func.count(EmailMessage.id).desc()).limit(5).all()

        # 6. Top High-Severity IOCs
        top_iocs = db.query(Indicator).filter(
            Indicator.severity.in_(["high", "critical"])
        ).order_by(Indicator.occurrence_count.desc()).limit(10).all()

        # 7. Connected Mailboxes Health
        accounts = db.query(Account).all()
        mailboxes_status = [
            {
                "email": acc.email_address,
                "provider": acc.provider,
                "sync_status": acc.sync_status,
                "last_synced_at": acc.last_synced_at.isoformat() if acc.last_synced_at else None,
                "has_error": bool(acc.error_message)
            }
            for acc in accounts
        ]

        total_threats = threat_level_counts["critical"] + threat_level_counts["high"] + threat_level_counts["medium"]

        return {
            "period_hours": hours,
            "generated_at": datetime.datetime.utcnow().isoformat(),
            "total_emails_processed": total_scanned,
            "total_threats_detected": total_threats,
            "threat_breakdown": threat_level_counts,
            "quarantined_count": quarantined_count,
            "open_cases_count": open_cases,
            "top_threat_categories": [
                {"category": cat, "count": cnt} for cat, cnt in top_categories if cat
            ],
            "top_iocs": [
                {
                    "type": ioc.indicator_type,
                    "value": ioc.value,
                    "severity": ioc.severity,
                    "occurrences": ioc.occurrence_count
                }
                for ioc in top_iocs
            ],
            "connected_mailboxes": mailboxes_status,
            "executive_briefing": (
                f"In the past {hours} hours, the platform analyzed {total_scanned} emails across "
                f"{len(accounts)} connected mailboxes. Detected {total_threats} threats "
                f"({threat_level_counts['critical']} critical, {threat_level_counts['high']} high, "
                f"{threat_level_counts['medium']} medium). {open_cases} incident cases require SOC review."
            )
        }
