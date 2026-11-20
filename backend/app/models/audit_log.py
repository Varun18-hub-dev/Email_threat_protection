import datetime
from sqlalchemy import Column, Integer, String, DateTime, Text, JSON
from app.core.database import Base

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    actor = Column(String(100), default="system")  # user email or 'system' / 'scheduler'
    action = Column(String(100), nullable=False)  # 'quarantine_email', 'release_email', 'status_update', 'scan_triggered'
    target_type = Column(String(50), nullable=False)  # 'email', 'account', 'case'
    target_id = Column(String(100), nullable=False)
    details_json = Column(JSON, default=dict)
    ip_address = Column(String(50), nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow, index=True)
