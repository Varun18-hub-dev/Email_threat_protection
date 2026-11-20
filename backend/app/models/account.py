import datetime
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, UniqueConstraint
from sqlalchemy.orm import relationship
from app.core.database import Base

class Account(Base):
    __tablename__ = "accounts"

    id = Column(Integer, primary_key=True, index=True)
    provider = Column(String(50), nullable=False)  # 'gmail', 'microsoft', 'eml_upload'
    email_address = Column(String(255), nullable=False, index=True)
    account_name = Column(String(255), nullable=True)
    access_token = Column(Text, nullable=True)
    refresh_token = Column(Text, nullable=True)
    token_expires_at = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True)
    is_demo = Column(Boolean, default=False)
    sync_status = Column(String(50), default="idle")  # 'idle', 'syncing', 'error'
    last_synced_at = Column(DateTime, nullable=True)
    last_history_id = Column(String(255), nullable=True)  # Provider delta sync marker
    scan_frequency_minutes = Column(Integer, default=15)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

    emails = relationship("EmailMessage", back_populates="account", cascade="all, delete-orphan")
    scan_history = relationship("ScanHistory", back_populates="account", cascade="all, delete-orphan")

    @property
    def next_scheduled_scan(self):
        if self.last_synced_at:
            return self.last_synced_at + datetime.timedelta(minutes=self.scan_frequency_minutes)
        return None

    __table_args__ = (
        UniqueConstraint("provider", "email_address", name="uq_provider_email"),
    )
