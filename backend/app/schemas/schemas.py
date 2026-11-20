from pydantic import BaseModel, Field, ConfigDict
from typing import List, Dict, Any, Optional
import datetime

# ----------------- Account Schemas -----------------
class AccountBase(BaseModel):
    provider: str
    email_address: str
    account_name: Optional[str] = None
    scan_frequency_minutes: int = 15

class AccountCreate(AccountBase):
    pass

class AccountResponse(AccountBase):
    id: int
    is_active: bool
    is_demo: bool = False
    sync_status: str
    last_synced_at: Optional[datetime.datetime] = None
    next_scheduled_scan: Optional[datetime.datetime] = None
    error_message: Optional[str] = None
    created_at: datetime.datetime

    model_config = ConfigDict(from_attributes=True)

# ----------------- Email Schemas -----------------
class EmailListItem(BaseModel):
    id: int
    subject: Optional[str] = None
    sender_name: Optional[str] = None
    sender_email: str
    date_received: Optional[datetime.datetime] = None
    threat_score: float
    threat_level: str
    threat_category: Optional[str] = None
    bert_predicted_label: Optional[str] = None
    bert_confidence: float
    spf_result: Optional[str] = None
    dkim_result: Optional[str] = None
    dmarc_result: Optional[str] = None
    originating_ip: Optional[str] = None
    is_quarantined: bool
    is_demo: bool = False
    status: str

    model_config = ConfigDict(from_attributes=True)

class EmailDetail(EmailListItem):
    account_id: int
    provider_message_id: str
    thread_id: Optional[str] = None
    recipients_json: List[Dict[str, Any]] = []
    headers_json: Dict[str, Any] = {}
    auth_summary: Optional[str] = None
    ip_geolocation_json: Dict[str, Any] = {}
    body_plain: Optional[str] = None
    body_html_snippet: Optional[str] = None
    urls_json: List[Dict[str, Any]] = []
    attachments_json: List[Dict[str, Any]] = []
    bert_probabilities_json: Dict[str, float] = {}
    bert_model_version: Optional[str] = None
    score_breakdown_json: Dict[str, float] = {}
    explanation_summary: Optional[str] = None
    recommended_action: Optional[str] = None
    quarantine_timestamp: Optional[datetime.datetime] = None
    created_at: datetime.datetime

    model_config = ConfigDict(from_attributes=True)

# ----------------- Case Schemas -----------------
class CaseResponse(BaseModel):
    id: int
    email_id: int
    title: str
    status: str
    severity: str
    analyst_notes: Optional[str] = None
    assigned_to: Optional[str] = None
    recommended_action: Optional[str] = None
    created_at: datetime.datetime
    updated_at: datetime.datetime
    email: Optional[EmailListItem] = None

    model_config = ConfigDict(from_attributes=True)

class CaseUpdate(BaseModel):
    status: Optional[str] = None
    analyst_notes: Optional[str] = None
    assigned_to: Optional[str] = None

class QuarantineRequest(BaseModel):
    authorized: bool = Field(..., description="Must be explicitly authorized by analyst")
    reason: str = Field(..., description="Audit rationale for mailbox quarantine action")

# ----------------- Indicator Schemas -----------------
class IndicatorResponse(BaseModel):
    id: int
    indicator_type: str
    value: str
    severity: str
    reputation_score: float
    notes: Optional[str] = None
    occurrence_count: int
    first_seen: datetime.datetime
    last_seen: datetime.datetime

    model_config = ConfigDict(from_attributes=True)

# ----------------- Dashboard & Stats Schemas -----------------
class DashboardMetrics(BaseModel):
    total_emails_scanned: int
    threats_detected: int
    high_risk_cases: int
    active_mailboxes: int
    last_sync_time: Optional[datetime.datetime] = None
    threat_distribution: Dict[str, int]
    recent_alerts: List[EmailListItem]
    monitoring_health: List[Dict[str, Any]]
