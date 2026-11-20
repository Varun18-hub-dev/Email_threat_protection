import logging
from typing import List, Dict, Any, Set
from sqlalchemy.orm import Session
from app.models.email_message import EmailMessage
from app.models.indicator import Indicator, EmailIndicator

logger = logging.getLogger(__name__)

class ThreatCorrelator:
    """
    Threat Intelligence Correlation Service:
    - Extracts, normalizes, and indexes IOCs (domains, URLs, IPs, SHA-256 hashes)
    - Links emails through shared indicators in SQL
    - Identifies campaigns and shared infrastructure across separate inboxes/messages
    """

    @classmethod
    def index_email_indicators(
        cls,
        db: Session,
        email_msg: EmailMessage,
        url_analyses: List[Dict[str, Any]],
        attachment_analyses: List[Dict[str, Any]]
    ) -> List[Indicator]:
        """
        Extracts IOCs from analyzed email, persists or updates Indicator records,
        and links them via EmailIndicator association.
        """
        indexed = []

        # 1. Sender Domain IOC
        if email_msg.sender_domain:
            ind = cls._get_or_create_indicator(
                db, "domain", email_msg.sender_domain.lower(),
                severity="medium" if email_msg.threat_level in ["high", "critical"] else "low",
                context=f"Sender domain of '{email_msg.sender_email}'"
            )
            cls._link_indicator(db, email_msg.id, ind.id, "Sender Domain")
            indexed.append(ind)

        # 2. Originating IP IOC
        if email_msg.originating_ip and not email_msg.originating_ip.startswith("Internal"):
            ind = cls._get_or_create_indicator(
                db, "ip", email_msg.originating_ip,
                severity="high" if email_msg.threat_level in ["high", "critical"] else "low",
                context=f"Originating MTA IP in Received header"
            )
            cls._link_indicator(db, email_msg.id, ind.id, "Originating IP")
            indexed.append(ind)

        # 3. URL and Domain IOCs
        for u in url_analyses:
            raw_url = u.get("url")
            domain = u.get("domain")
            risk = u.get("risk_score", 0.0)
            sev = "critical" if risk >= 0.8 else ("high" if risk >= 0.5 else "medium")

            if raw_url:
                ind = cls._get_or_create_indicator(
                    db, "url", raw_url,
                    severity=sev,
                    context=f"Embedded URL: {', '.join(u.get('risk_indicators', []))}"
                )
                cls._link_indicator(db, email_msg.id, ind.id, "Embedded Body URL")
                indexed.append(ind)

            if domain and domain != email_msg.sender_domain:
                ind_dom = cls._get_or_create_indicator(
                    db, "domain", domain.lower(),
                    severity=sev,
                    context=f"Hyperlink Target Domain"
                )
                cls._link_indicator(db, email_msg.id, ind_dom.id, "Hyperlink Target Domain")
                indexed.append(ind_dom)

        # 4. Attachment SHA-256 Hashes
        for att in attachment_analyses:
            sha = att.get("sha256")
            if sha:
                sev = "critical" if att.get("is_suspicious") else "low"
                ind = cls._get_or_create_indicator(
                    db, "sha256", sha.lower(),
                    severity=sev,
                    context=f"Attachment payload: {att.get('name')} ({att.get('mime_type')})"
                )
                cls._link_indicator(db, email_msg.id, ind.id, f"Attachment Hash ({att.get('name')})")
                indexed.append(ind)

        db.commit()
        return indexed

    @classmethod
    def _get_or_create_indicator(
        cls,
        db: Session,
        indicator_type: str,
        value: str,
        severity: str = "low",
        context: str = ""
    ) -> Indicator:
        ind = db.query(Indicator).filter(
            Indicator.indicator_type == indicator_type,
            Indicator.value == value
        ).first()

        if ind:
            ind.occurrence_count += 1
            # Escalate severity if new occurrence has higher threat
            sev_levels = {"low": 1, "medium": 2, "high": 3, "critical": 4}
            if sev_levels.get(severity, 1) > sev_levels.get(ind.severity, 1):
                ind.severity = severity
        else:
            ind = Indicator(
                indicator_type=indicator_type,
                value=value,
                severity=severity,
                notes=context,
                occurrence_count=1
            )
            db.add(ind)
            db.flush()
        return ind

    @classmethod
    def _link_indicator(cls, db: Session, email_id: int, indicator_id: int, context: str):
        exists = db.query(EmailIndicator).filter(
            EmailIndicator.email_id == email_id,
            EmailIndicator.indicator_id == indicator_id
        ).first()

        if not exists:
            link = EmailIndicator(
                email_id=email_id,
                indicator_id=indicator_id,
                context=context
            )
            db.add(link)

    @classmethod
    def find_correlated_emails(cls, db: Session, email_id: int) -> List[Dict[str, Any]]:
        """
        Finds other emails that share at least one indicator (URL, domain, hash, or IP)
        with the given email.
        """
        # 1. Get all indicator IDs for this email
        ind_ids = [
            ei.indicator_id for ei in db.query(EmailIndicator.indicator_id).filter(
                EmailIndicator.email_id == email_id
            ).all()
        ]

        if not ind_ids:
            return []

        # 2. Query other emails linked to these indicator IDs
        related_links = db.query(EmailIndicator).filter(
            EmailIndicator.indicator_id.in_(ind_ids),
            EmailIndicator.email_id != email_id
        ).all()

        correlated_map: Dict[int, Dict[str, Any]] = {}
        for rl in related_links:
            target_email_id = rl.email_id
            if target_email_id not in correlated_map:
                email_obj = db.query(EmailMessage).filter(EmailMessage.id == target_email_id).first()
                if email_obj:
                    correlated_map[target_email_id] = {
                        "email_id": email_obj.id,
                        "subject": email_obj.subject,
                        "sender_email": email_obj.sender_email,
                        "date_received": email_obj.date_received.isoformat() if email_obj.date_received else None,
                        "threat_level": email_obj.threat_level,
                        "threat_score": email_obj.threat_score,
                        "shared_indicators": []
                    }

            # Find indicator detail
            ind_obj = db.query(Indicator).filter(Indicator.id == rl.indicator_id).first()
            if ind_obj and target_email_id in correlated_map:
                correlated_map[target_email_id]["shared_indicators"].append({
                    "type": ind_obj.indicator_type,
                    "value": ind_obj.value,
                    "severity": ind_obj.severity
                })

        return list(correlated_map.values())
