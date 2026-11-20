import time
import datetime
import logging
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.models.account import Account
from app.models.email_message import EmailMessage
from app.models.case import Case
from app.models.scan_history import ScanHistory
from app.services.email_providers import get_email_provider
from app.services.parser.email_parser import NormalizedEmail
from app.services.forensics.url_analyzer import URLAnalyzer
from app.services.forensics.attachment_analyzer import AttachmentAnalyzer
from app.services.forensics.ip_geolocation import IPGeolocationService
from app.services.ml.bert_classifier import BERTThreatClassifier
from app.services.scoring.threat_scorer import ThreatScorer
from app.services.correlation.threat_correlator import ThreatCorrelator

logger = logging.getLogger(__name__)

class MailboxMonitorService:
    """
    Mailbox Monitoring & Synchronization Coordinator:
    - Incremental retrieval of new messages
    - Strict duplicate prevention using provider message IDs
    - Token refresh before scanning
    - Complete forensic, ML and scoring pipeline
    - Auto-generates SOC incident cases for medium/high/critical threats
    - Tracks persistent scan metrics & health status
    """

    @classmethod
    def sync_account_mailbox(
        cls,
        db: Session,
        account: Account,
        scan_type: str = "scheduled"
    ) -> Dict[str, Any]:
        start_time = time.time()
        account.sync_status = "syncing"
        account.error_message = None
        db.commit()

        messages_scanned = 0
        messages_flagged = 0
        newly_processed = 0

        try:
            provider = get_email_provider(account.provider)

            # 1. Check & refresh OAuth token if expiring
            if account.token_expires_at and account.token_expires_at <= datetime.datetime.utcnow() and account.refresh_token:
                try:
                    refreshed = provider.refresh_access_token(account.refresh_token)
                    account.access_token = refreshed["access_token"]
                    account.token_expires_at = datetime.datetime.utcnow() + datetime.timedelta(seconds=refreshed.get("expires_in", 3600))
                    db.commit()
                except Exception as ex:
                    logger.warning(f"Token refresh failed for account {account.email_address}: {ex}")

            # 2. Fetch messages (Initial vs Incremental)
            access_tok = account.access_token or ""
            is_initial = account.last_history_id is None

            if is_initial:
                raw_emails, new_marker = provider.fetch_initial_messages(access_tok, max_messages=50)
            else:
                raw_emails, new_marker = provider.fetch_incremental_messages(
                    access_tok, last_sync_marker=account.last_history_id, max_messages=50
                )

            messages_scanned = len(raw_emails)

            # 3. Process each message with deduplication
            for norm_email in raw_emails:
                prov_id = norm_email.message_id or f"msg_{int(time.time()*1000)}"

                # Deduplication check
                existing = db.query(EmailMessage).filter(
                    EmailMessage.account_id == account.id,
                    EmailMessage.provider_message_id == prov_id
                ).first()

                if existing:
                    # Message has already been processed in a prior scan; skip to avoid re-processing
                    continue

                # Run Full Forensic & ML Intelligence Pipeline
                email_record = cls.process_and_persist_email(db, account, norm_email, prov_id)
                newly_processed += 1

                if email_record.threat_level in ["medium", "high", "critical"]:
                    messages_flagged += 1

            # 4. Update Account Sync State
            account.last_synced_at = datetime.datetime.utcnow()
            if new_marker:
                account.last_history_id = str(new_marker)
            account.sync_status = "idle"
            account.error_message = None

            duration = round(time.time() - start_time, 2)

            # 5. Record Scan History
            scan_rec = ScanHistory(
                account_id=account.id,
                scan_type=scan_type,
                messages_scanned=messages_scanned,
                messages_flagged=messages_flagged,
                duration_seconds=duration,
                status="success"
            )
            db.add(scan_rec)
            db.commit()

            return {
                "account_id": account.id,
                "email_address": account.email_address,
                "messages_scanned": messages_scanned,
                "newly_processed": newly_processed,
                "threats_flagged": messages_flagged,
                "duration_seconds": duration,
                "status": "success"
            }

        except Exception as e:
            db.rollback()
            err_msg = str(e)
            logger.error(f"Error syncing mailbox for {account.email_address}: {err_msg}")
            account.sync_status = "error"
            account.error_message = err_msg

            duration = round(time.time() - start_time, 2)
            scan_rec = ScanHistory(
                account_id=account.id,
                scan_type=scan_type,
                messages_scanned=messages_scanned,
                messages_flagged=messages_flagged,
                duration_seconds=duration,
                status="failed",
                error_message=err_msg
            )
            db.add(scan_rec)
            db.commit()

            return {
                "account_id": account.id,
                "email_address": account.email_address,
                "status": "failed",
                "error": err_msg,
                "duration_seconds": duration
            }

    @classmethod
    def process_and_persist_email(
        cls,
        db: Session,
        account: Account,
        norm: NormalizedEmail,
        provider_msg_id: str
    ) -> EmailMessage:
        """
        Executes the complete multi-tier intelligence pipeline on a normalized email
        and persists the record, indicators, and incident case.
        """
        # A. URL Analysis
        url_analyses = [URLAnalyzer.analyze_url(u) for u in norm.urls]

        # B. Attachment Analysis
        att_analyses = [
            AttachmentAnalyzer.analyze_attachment(
                att.get("name", "unnamed"),
                att.get("mime", ""),
                att.get("raw_bytes") or b""
            )
            for att in norm.attachments
        ]

        # C. IP Geolocation
        geo_info = IPGeolocationService.get_geolocation(norm.originating_ip)

        # D. BERT Text Classification
        classifier = BERTThreatClassifier.get_instance()
        bert_result = classifier.predict(norm.subject, norm.body_plain)

        # E. Explainable Threat Scoring
        threat_eval = ThreatScorer.calculate_score(
            bert_result=bert_result,
            auth_results=norm.auth_results,
            url_analyses=url_analyses,
            attachment_analyses=att_analyses,
            qr_codes=norm.qr_codes,
            sender_email=norm.sender_email,
            sender_name=norm.sender_name,
            sender_domain=norm.sender_domain,
            originating_ip=norm.originating_ip
        )

        # Parse date_received
        dt_received = datetime.datetime.utcnow()
        if norm.date_received:
            try:
                dt_received = datetime.datetime.fromisoformat(norm.date_received.replace("Z", "+00:00"))
            except Exception:
                pass

        # F. Persist Email Record
        email_record = EmailMessage(
            account_id=account.id,
            provider_message_id=provider_msg_id,
            subject=norm.subject[:500] if norm.subject else "No Subject",
            sender_name=norm.sender_name[:255] if norm.sender_name else "",
            sender_email=norm.sender_email[:255] if norm.sender_email else "unknown@unknown.com",
            sender_domain=norm.sender_domain[:255] if norm.sender_domain else "",
            recipients_json=norm.recipients,
            date_received=dt_received,
            headers_json=norm.headers,
            spf_result=norm.auth_results.get("spf"),
            dkim_result=norm.auth_results.get("dkim"),
            dmarc_result=norm.auth_results.get("dmarc"),
            auth_summary=norm.auth_results.get("details"),
            originating_ip=norm.originating_ip,
            originating_ip_trusted=norm.originating_ip_trusted,
            ip_geolocation_json=geo_info,
            body_plain=norm.body_plain[:10000] if norm.body_plain else "",
            body_html_snippet=norm.body_html[:3000] if norm.body_html else "",
            urls_json=url_analyses,
            attachments_json=att_analyses,
            bert_predicted_label=bert_result.get("predicted_label"),
            bert_confidence=bert_result.get("confidence", 0.0),
            bert_probabilities_json=bert_result.get("probabilities", {}),
            bert_model_version=bert_result.get("model_version"),
            threat_score=threat_eval.get("threat_score", 0.0),
            threat_level=threat_eval.get("threat_level", "safe"),
            threat_category=threat_eval.get("threat_category"),
            score_breakdown_json=threat_eval.get("score_breakdown", {}),
            explanation_summary=threat_eval.get("rationale"),
            recommended_action=threat_eval.get("recommended_action"),
            status="analyzed",
            is_demo=getattr(account, "is_demo", False)
        )
        db.add(email_record)
        db.flush()

        # G. Index & Correlate Indicators
        ThreatCorrelator.index_email_indicators(db, email_record, url_analyses, att_analyses)

        # H. Create SOC Case if medium/high/critical
        if email_record.threat_level in ["medium", "high", "critical"]:
            case = Case(
                email_id=email_record.id,
                title=f"[{email_record.threat_level.upper()}] {email_record.threat_category}: {email_record.subject}",
                status="open",
                severity=email_record.threat_level,
                recommended_action=email_record.recommended_action,
                analyst_notes=f"Auto-generated by Threat Scorer. {email_record.explanation_summary}"
            )
            db.add(case)

        db.commit()
        return email_record
