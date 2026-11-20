import os
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.models.account import Account
from app.models.email_message import EmailMessage
from app.models.scan_history import ScanHistory
from app.services.monitoring.mailbox_monitor import MailboxMonitorService

TEST_DB_URL = "sqlite:///:memory:"

@pytest.fixture
def db_session():
    engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()

def test_monitoring_initial_and_incremental_deduplication(db_session):
    # 1. Create test account connected to EML fixtures
    account = Account(
        provider="eml_upload",
        email_address="analyst@soc-test.org",
        account_name="Test SOC Mailbox",
        sync_status="idle"
    )
    db_session.add(account)
    db_session.commit()

    # 2. Run Initial Scan
    res_initial = MailboxMonitorService.sync_account_mailbox(db_session, account, scan_type="initial")
    assert res_initial["status"] == "success"
    assert res_initial["messages_scanned"] > 0
    assert res_initial["newly_processed"] > 0
    initial_processed_count = res_initial["newly_processed"]

    # Verify Account metadata updated
    assert account.last_synced_at is not None
    assert account.last_history_id is not None
    assert account.sync_status == "idle"

    # Verify ScanHistory recorded
    scans = db_session.query(ScanHistory).filter(ScanHistory.account_id == account.id).all()
    assert len(scans) == 1
    assert scans[0].messages_scanned == res_initial["messages_scanned"]

    # 3. Run Incremental Scan with same fixtures (Deduplication Check)
    res_incremental = MailboxMonitorService.sync_account_mailbox(db_session, account, scan_type="scheduled")
    assert res_incremental["status"] == "success"
    # Even though provider returns files, duplicate prevention ensures newly_processed == 0!
    assert res_incremental["newly_processed"] == 0

    # Ensure total emails in database matches initial scan
    total_stored = db_session.query(EmailMessage).filter(EmailMessage.account_id == account.id).count()
    assert total_stored == initial_processed_count
