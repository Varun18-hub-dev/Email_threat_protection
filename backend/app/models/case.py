import datetime
from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey
from sqlalchemy.orm import relationship
from app.core.database import Base

class Case(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("email_messages.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    status = Column(String(50), default="open", index=True)  # 'open', 'in_investigation', 'quarantined', 'closed', 'false_positive'
    severity = Column(String(50), default="medium", index=True)  # 'low', 'medium', 'high', 'critical'
    analyst_notes = Column(Text, nullable=True)
    assigned_to = Column(String(100), nullable=True)
    recommended_action = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

    email = relationship("EmailMessage", back_populates="cases")
