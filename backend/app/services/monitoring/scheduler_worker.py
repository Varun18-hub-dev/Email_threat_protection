"""
Standalone Mailbox Monitoring Scheduler Worker

Designed for multi-worker and containerized deployments to avoid duplicate scheduler
execution when running FastAPI behind multi-process servers (e.g. uvicorn --workers 4).

Usage:
    python -m app.services.monitoring.scheduler_worker          # Runs continuous blocking scheduler
    python -m app.services.monitoring.scheduler_worker --once   # Executes a single poll cycle and exits
"""

import sys
import signal
import logging
import argparse
from apscheduler.schedulers.blocking import BlockingScheduler

from app.core.config import settings
from app.core.database import SessionLocal, Base, engine
from app.models import *  # Register all models with Base metadata
from app.models.account import Account
from app.services.monitoring.mailbox_monitor import MailboxMonitorService

# Ensure database tables exist if worker initializes before or independently of web API
Base.metadata.create_all(bind=engine)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("sih26106.scheduler_worker")


def execute_sync_cycle():
    """Polls all active mailboxes and runs forensic/ML ingestion pipelines."""
    logger.info("Executing standalone mailbox monitoring sync cycle...")
    db = SessionLocal()
    try:
        active_accounts = db.query(Account).filter(Account.is_active == True).all()
        logger.info(f"Discovered {len(active_accounts)} active connected account(s) to poll.")
        for account in active_accounts:
            try:
                res = MailboxMonitorService.sync_account_mailbox(db, account, scan_type="scheduled")
                logger.info(
                    f"Sync complete for {account.email_address} ({account.provider}): "
                    f"{res.get('newly_processed', 0)} new, {res.get('flagged', 0)} flagged."
                )
            except Exception as e:
                logger.error(f"Error syncing mailbox {account.email_address}: {e}", exc_info=True)
    finally:
        db.close()


def main():
    parser = argparse.ArgumentParser(description="SIH26106 Mailbox Monitoring Scheduler Worker")
    parser.add_argument("--once", action="store_true", help="Run a single sync cycle and exit immediately")
    args = parser.parse_args()

    if args.once:
        logger.info("Starting single execution run of mailbox sync...")
        execute_sync_cycle()
        logger.info("Single execution run completed.")
        return

    interval_minutes = settings.MONITORING_DEFAULT_INTERVAL_MINUTES
    logger.info(f"Starting standalone BlockingScheduler (polling interval: {interval_minutes}m)...")

    scheduler = BlockingScheduler()
    scheduler.add_job(
        execute_sync_cycle,
        'interval',
        minutes=interval_minutes,
        id='standalone_mailbox_sync'
    )

    def handle_signal(sig, frame):
        logger.info(f"Received exit signal ({sig}). Shutting down scheduler worker gracefully...")
        scheduler.shutdown(wait=False)
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    # Run immediate initial sync on startup
    try:
        execute_sync_cycle()
    except Exception as e:
        logger.error(f"Initial sync run encountered error: {e}")

    try:
        scheduler.start()
    except (KeyboardInterrupt, SystemExit):
        logger.info("Scheduler worker exited.")


if __name__ == "__main__":
    main()
