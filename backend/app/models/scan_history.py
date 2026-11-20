import datetime
from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey, Float
from sqlalchemy.orm import relationship
from app.core.database import Base

class ScanHistory(Base):
    __tablename__ = "scan_histories"

    id = Column(Integer, primary_key=True, index=True)
    account_id = Column(Integer, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_type = Column(String(50), default="scheduled")  # 'initial', 'scheduled', 'manual', 'eml_import'
    messages_scanned = Column(Integer, default=0)
    messages_flagged = Column(Integer, default=0)
    duration_seconds = Column(Float, default=0.0)
    status = Column(String(50), default="success")  # 'success', 'failed', 'partial'
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow, index=True)

    account = relationship("Account", back_populates="scan_history")
