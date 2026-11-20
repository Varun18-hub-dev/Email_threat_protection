from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from typing import List
import datetime

from app.core.database import get_db
from app.models.account import Account
from app.models.audit_log import AuditLog
from app.schemas.schemas import AccountResponse, AccountCreate
from app.services.monitoring.mailbox_monitor import MailboxMonitorService

router = APIRouter()

@router.get("/", response_model=List[AccountResponse])
def get_accounts(db: Session = Depends(get_db)):
    return db.query(Account).order_by(Account.created_at.desc()).all()

@router.post("/", response_model=AccountResponse)
def create_account(account_in: AccountCreate, db: Session = Depends(get_db)):
    existing = db.query(Account).filter(
        Account.provider == account_in.provider,
        Account.email_address == account_in.email_address
    ).first()
    if existing:
        raise HTTPException(status_code=400, detail="Account already registered for this provider.")

    account = Account(
        provider=account_in.provider,
        email_address=account_in.email_address,
        account_name=account_in.account_name or account_in.email_address,
        scan_frequency_minutes=account_in.scan_frequency_minutes,
        sync_status="idle"
    )
    db.add(account)
    db.commit()
    db.refresh(account)

    # Log audit
    audit = AuditLog(
        actor="analyst",
        action="connect_account",
        target_type="account",
        target_id=str(account.id),
        details_json={"provider": account.provider, "email": account.email_address}
    )
    db.add(audit)
    db.commit()

    return account

@router.post("/{account_id}/sync")
def trigger_sync(account_id: int, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    account = db.query(Account).filter(Account.id == account_id).first()
    if not account:
        raise HTTPException(status_code=404, detail="Account not found")

    result = MailboxMonitorService.sync_account_mailbox(db, account, scan_type="manual")
    return {"status": "sync_completed", "details": result}

@router.post("/sync-all")
def trigger_sync_all(db: Session = Depends(get_db)):
    """Triggers an immediate incremental sync across all active mailboxes (useful for external web cron triggers)"""
    active_accounts = db.query(Account).filter(Account.is_active == True).all()
    results = []
    for account in active_accounts:
        try:
            res = MailboxMonitorService.sync_account_mailbox(db, account, scan_type="external_trigger")
            results.append({"account": account.email_address, "result": res})
        except Exception as e:
            results.append({"account": account.email_address, "error": str(e)})
    return {"status": "batch_sync_completed", "processed_accounts": len(results), "details": results}

@router.delete("/{account_id}")
def disconnect_account(account_id: int, db: Session = Depends(get_db)):
    account = db.query(Account).filter(Account.id == account_id).first()
    if not account:
        raise HTTPException(status_code=404, detail="Account not found")

    audit = AuditLog(
        actor="analyst",
        action="disconnect_account",
        target_type="account",
        target_id=str(account.id),
        details_json={"email": account.email_address, "provider": account.provider}
    )
    db.add(audit)
    db.delete(account)
    db.commit()
    return {"message": "Account disconnected successfully"}
