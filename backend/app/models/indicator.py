import datetime
from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey, Float
from sqlalchemy.orm import relationship
from app.core.database import Base

class EmailIndicator(Base):
    __tablename__ = "email_indicators"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("email_messages.id", ondelete="CASCADE"), nullable=False, index=True)
    indicator_id = Column(Integer, ForeignKey("indicators.id", ondelete="CASCADE"), nullable=False, index=True)
    context = Column(Text, nullable=True)  # E.g., 'Found in body URL', 'Originating IP header'
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

class Indicator(Base):
    __tablename__ = "indicators"

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String(50), nullable=False, index=True)  # 'url', 'domain', 'ip', 'sha256', 'sender_email'
    value = Column(String(512), nullable=False, unique=True, index=True)
    severity = Column(String(50), default="low")  # 'low', 'medium', 'high', 'critical'
    reputation_score = Column(Float, default=0.0)  # 0.0 - 1.0 (1.0 = malicious)
    notes = Column(Text, nullable=True)
    first_seen = Column(DateTime, default=datetime.datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.datetime.utcnow)
    occurrence_count = Column(Integer, default=1)

    # Relationships
    email_associations = relationship("EmailIndicator", backref="indicator", cascade="all, delete-orphan")
