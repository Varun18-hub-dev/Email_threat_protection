import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from apscheduler.schedulers.background import BackgroundScheduler

from app.core.config import settings
from app.core.database import engine, Base, SessionLocal
from app.models import *  # Ensure all models are registered with Base metadata
from app.models.account import Account
from app.services.monitoring.mailbox_monitor import MailboxMonitorService

from app.api.routes import accounts, emails, cases, indicators, analytics, auth_oauth

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("sih26106.main")

# Auto-create database tables
Base.metadata.create_all(bind=engine)

# Scheduled worker function
def run_scheduled_mailbox_sync():
    """Persistent scheduler task that incrementally polls all active connected mailboxes"""
    logger.info("Executing scheduled mailbox monitoring cycle...")
    db = SessionLocal()
    try:
        active_accounts = db.query(Account).filter(Account.is_active == True).all()
        for account in active_accounts:
            try:
                res = MailboxMonitorService.sync_account_mailbox(db, account, scan_type="scheduled")
                logger.info(f"Sync complete for {account.email_address}: {res.get('newly_processed', 0)} new msgs")
            except Exception as e:
                logger.error(f"Scheduled sync error on {account.email_address}: {e}")
    finally:
        db.close()

# APScheduler instance
scheduler = BackgroundScheduler()

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Start persistent scheduler only if enabled
    if settings.ENABLE_IN_APP_SCHEDULER:
        logger.info("Starting SIH26106 Threat Platform In-App Background Scheduler...")
        scheduler.add_job(
            run_scheduled_mailbox_sync,
            'interval',
            minutes=settings.MONITORING_DEFAULT_INTERVAL_MINUTES,
            id='mailbox_sync_job'
        )
        scheduler.start()
    else:
        logger.info("In-App Background Scheduler disabled via ENABLE_IN_APP_SCHEDULER=False (standalone worker mode).")
    yield
    # Shutdown: Stop scheduler
    if settings.ENABLE_IN_APP_SCHEDULER and scheduler.running:
        logger.info("Shutting down In-App Background Scheduler...")
        scheduler.shutdown(wait=False)

app = FastAPI(
    title=settings.PROJECT_NAME,
    description="SIH26106: AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence Platform",
    version="1.0.0",
    lifespan=lifespan
)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.BACKEND_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API Routers
app.include_router(auth_oauth.router, prefix=f"{settings.API_V1_STR}/auth", tags=["Authentication & OAuth"])
app.include_router(accounts.router, prefix=f"{settings.API_V1_STR}/accounts", tags=["Connected Mailboxes"])
app.include_router(emails.router, prefix=f"{settings.API_V1_STR}/emails", tags=["Emails & Forensic Analysis"])
app.include_router(cases.router, prefix=f"{settings.API_V1_STR}/cases", tags=["SOC Incident Cases"])
app.include_router(indicators.router, prefix=f"{settings.API_V1_STR}/indicators", tags=["Forensic IOCs & Correlation"])
app.include_router(analytics.router, prefix=f"{settings.API_V1_STR}/analytics", tags=["Dashboard Analytics & Summaries"])

@app.get("/health", tags=["System"])
def health_check():
    return {
        "status": "healthy",
        "project": settings.PROJECT_NAME,
        "project_id": settings.PROJECT_ID,
        "environment": settings.ENVIRONMENT,
        "scheduler_running": scheduler.running
    }

@app.get("/", tags=["System"])
def root():
    return {
        "message": "AI-Powered Email Threat Detection Platform API (SIH26106)",
        "docs_url": "/docs",
        "api_v1": settings.API_V1_STR
    }
