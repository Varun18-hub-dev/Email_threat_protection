import datetime
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, ForeignKey, Float, JSON, UniqueConstraint
from sqlalchemy.orm import relationship
from app.core.database import Base

class EmailMessage(Base):
    __tablename__ = "email_messages"

    id = Column(Integer, primary_key=True, index=True)
    account_id = Column(Integer, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False, index=True)
    provider_message_id = Column(String(255), nullable=False, index=True)
    thread_id = Column(String(255), nullable=True)
    
    # Message metadata
    subject = Column(String(500), nullable=True)
    sender_name = Column(String(255), nullable=True)
    sender_email = Column(String(255), nullable=False, index=True)
    sender_domain = Column(String(255), nullable=True, index=True)
    recipients_json = Column(JSON, default=list)  # [{'name': '...', 'email': '...'}]
    date_received = Column(DateTime, nullable=True, index=True)
    
    # Header Forensics & Auth Results
    headers_json = Column(JSON, default=dict)
    spf_result = Column(String(50), nullable=True)      # 'pass', 'fail', 'softfail', 'neutral', 'none'
    dkim_result = Column(String(50), nullable=True)     # 'pass', 'fail', 'none'
    dmarc_result = Column(String(50), nullable=True)    # 'pass', 'fail', 'none'
    auth_summary = Column(Text, nullable=True)
    
    # Network Forensics
    originating_ip = Column(String(100), nullable=True, index=True)
    originating_ip_trusted = Column(Boolean, default=False)
    ip_geolocation_json = Column(JSON, default=dict)  # country, city, asn, org, lat, lon
    
    # Body & Content Forensics
    body_plain = Column(Text, nullable=True)
    body_html_snippet = Column(Text, nullable=True)  # sanitized preview
    urls_json = Column(JSON, default=list)  # list of extracted and analyzed URLs
    attachments_json = Column(JSON, default=list)  # list of {name, mime, size, sha256, qr_decoded}
    
    # BERT Model Classification
    bert_predicted_label = Column(String(50), nullable=True)  # 'legitimate', 'phishing', 'bec', 'impersonation'
    bert_confidence = Column(Float, default=0.0)
    bert_probabilities_json = Column(JSON, default=dict)
    bert_model_version = Column(String(100), nullable=True)
    
    # Explainable Threat Scoring
    threat_score = Column(Float, default=0.0, index=True)  # Normalized 0.0 - 1.0 (or 0 - 100)
    threat_level = Column(String(50), default="low", index=True)  # 'safe', 'low', 'medium', 'high', 'critical'
    threat_category = Column(String(100), nullable=True)  # e.g., 'Credential Harvesting', 'BEC Impersonation'
    score_breakdown_json = Column(JSON, default=dict)  # components contributing to the score
    explanation_summary = Column(Text, nullable=True)
    recommended_action = Column(String(255), nullable=True)
    
    # Workflow status
    status = Column(String(50), default="analyzed", index=True)  # 'analyzed', 'quarantined', 'false_positive', 'resolved'
    is_quarantined = Column(Boolean, default=False)
    is_demo = Column(Boolean, default=False, index=True)
    quarantine_timestamp = Column(DateTime, nullable=True)
    
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

    # Relationships
    account = relationship("Account", back_populates="emails")
    cases = relationship("Case", back_populates="email", cascade="all, delete-orphan")
    indicator_associations = relationship("EmailIndicator", backref="email", cascade="all, delete-orphan")

    __table_args__ = (
        UniqueConstraint("account_id", "provider_message_id", name="uq_account_message_id"),
    )
