import os
import sys
import logging

# Add backend directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from app.core.database import SessionLocal, Base, engine
from app.models.account import Account
from app.models.email_message import EmailMessage
from app.models.audit_log import AuditLog
from app.services.monitoring.mailbox_monitor import MailboxMonitorService

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("seed")

def seed():
    logger.info("Initializing database schema...")
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    try:
        # 1. Seed demo connected mailboxes
        accounts_to_seed = [
            {
                "provider": "eml_upload",
                "email_address": "soc-analyst-intake@enterprise-defense.org",
                "account_name": "EML Intake & Sandbox Feed",
                "scan_frequency_minutes": 15,
                "is_demo": True
            },
            {
                "provider": "gmail",
                "email_address": "sarah.jenkins@enterprise-corp.com",
                "account_name": "Executive Mailbox (Sarah Jenkins)",
                "scan_frequency_minutes": 10,
                "is_demo": True
            },
            {
                "provider": "microsoft",
                "email_address": "finance-dept@enterprise-corp.com",
                "account_name": "Finance & Wire Operations M365",
                "scan_frequency_minutes": 5,
                "is_demo": True
            }
        ]

        created_accounts = []
        for acc_data in accounts_to_seed:
            existing = db.query(Account).filter(
                Account.provider == acc_data["provider"],
                Account.email_address == acc_data["email_address"]
            ).first()
            if not existing:
                account = Account(
                    provider=acc_data["provider"],
                    email_address=acc_data["email_address"],
                    account_name=acc_data["account_name"],
                    scan_frequency_minutes=acc_data["scan_frequency_minutes"],
                    sync_status="idle",
                    is_demo=acc_data.get("is_demo", True)
                )
                db.add(account)
                db.commit()
                db.refresh(account)
                created_accounts.append(account)
                logger.info(f"Created account: {account.email_address} ({account.provider})")
            else:
                existing.is_demo = acc_data.get("is_demo", True)
                db.commit()
                created_accounts.append(existing)

        # 2. Ingest EML fixtures into the first account
        eml_acc = created_accounts[0]
        logger.info(f"Triggering initial synchronization for {eml_acc.email_address}...")
        res = MailboxMonitorService.sync_account_mailbox(db, eml_acc, scan_type="initial")
        logger.info(f"Sync complete: {res}")

        # 3. Create initial audit log
        audit = AuditLog(
            actor="system_installer",
            action="seed_database",
            target_type="system",
            target_id="SIH26106",
            details_json={"accounts_count": len(created_accounts), "status": "initialized"}
        )
        db.add(audit)
        db.commit()

        total_emails = db.query(EmailMessage).count()
        logger.info(f"Database successfully seeded! Total processed emails in platform: {total_emails}")

    finally:
        db.close()

if __name__ == "__main__":
    seed()
