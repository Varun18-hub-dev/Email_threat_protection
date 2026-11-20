import os
from typing import List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    PROJECT_NAME: str = "AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence Platform"
    PROJECT_ID: str = "SIH26106"
    API_V1_STR: str = "/api/v1"
    
    # Environment
    ENVIRONMENT: str = "development"
    DEBUG: bool = True
    
    # Database (Defaults to SQLite for local development/tests, PostgreSQL in production)
    DATABASE_URL: str = "sqlite:///./email_threat_platform.db"
    
    # Security & Auth
    SECRET_KEY: str = "sih26106-super-secret-production-quality-token-change-in-env"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 hours
    
    # CORS
    BACKEND_CORS_ORIGINS: List[str] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]
    
    # OAuth Provider Configurations
    GOOGLE_CLIENT_ID: Optional[str] = None
    GOOGLE_CLIENT_SECRET: Optional[str] = None
    GOOGLE_REDIRECT_URI: str = "http://localhost:8000/api/v1/auth/google/callback"
    
    MS_GRAPH_CLIENT_ID: Optional[str] = None
    MS_GRAPH_CLIENT_SECRET: Optional[str] = None
    MS_GRAPH_TENANT_ID: Optional[str] = "common"
    MS_GRAPH_REDIRECT_URI: str = "http://localhost:8000/api/v1/auth/microsoft/callback"
    
    # ML Model Settings
    BERT_MODEL_NAME_OR_PATH: str = "distilbert-base-uncased"
    MODEL_ARTIFACTS_DIR: str = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ml_artifacts")
    INFERENCE_BATCH_SIZE: int = 8
    MAX_SEQUENCE_LENGTH: int = 256  # Matches train_model.py max_length=256 (was 512 — corrected Phase 8)
    
    # Mailbox Monitoring
    MONITORING_DEFAULT_INTERVAL_MINUTES: int = 15
    MAX_EMAILS_PER_BATCH: int = 50
    ENABLE_IN_APP_SCHEDULER: bool = True  # Set False in multi-worker production when using standalone scheduler worker
    
    # Threat Scoring Thresholds
    THREAT_THRESHOLD_LOW: float = 0.25
    THREAT_THRESHOLD_MEDIUM: float = 0.55
    THREAT_THRESHOLD_HIGH: float = 0.80
    
    FRONTEND_URL: str = "http://localhost:3000"
    NEXT_PUBLIC_API_URL: Optional[str] = None
    
    model_config = SettingsConfigDict(env_file=[".env", "../.env"], case_sensitive=True, extra="ignore")

settings = Settings()
