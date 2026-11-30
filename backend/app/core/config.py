from functools import lru_cache
from pathlib import Path
from typing import List
from urllib.parse import urlsplit, urlunsplit

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "AppShield AI"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False
    API_PREFIX: str = "/api"

    # Security & JWT (supports both JWT_SECRET and JWT_SECRET_KEY)
    JWT_SECRET_KEY: str = Field(
        default="dev-insecure-secret-change-in-production-min-32-chars",
        validation_alias=AliasChoices("JWT_SECRET", "JWT_SECRET_KEY"),
    )
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # CORS
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # MongoDB
    MONGODB_URI: str = "mongodb://localhost:27017"
    MONGODB_DATABASE: str = "appshield_ai"
    MONGODB_CONNECT_TIMEOUT_MS: int = 5000

    # Scanner & SSRF Controls
    SCAN_TIMEOUT_SECONDS: int = 10
    SCAN_MAX_REDIRECTS: int = 5
    SCAN_MAX_RESPONSE_BYTES: int = 1_048_576
    SCAN_MIN_INTERVAL_SECONDS: int = 60
    SCAN_USER_AGENT: str = "AppShield-AI-Scanner/1.0 (+https://appshield.local/security)"
    ALLOW_PRIVATE_SCAN_TARGETS: bool = False

    # Reports
    REPORTS_DIR: str = "./generated_reports"

    # AI Provider
    AI_ENABLED: bool = True
    AI_PROVIDER: str = "ollama"
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3.1"
    CLOUD_AI_BASE_URL: str = ""
    CLOUD_AI_API_KEY: str = ""
    CLOUD_AI_MODEL: str = ""
    AI_TIMEOUT_SECONDS: int = 45

    # SMTP Alerts
    SMTP_ENABLED: bool = False
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USERNAME: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM_EMAIL: str = "alerts@appshield.example"
    SMTP_USE_TLS: bool = True

    # Background Scheduler
    SCHEDULER_ENABLED: bool = True
    SCHEDULER_POLL_SECONDS: int = 60

    # Demo Mode (isolated demo collections & configurable demo credentials)
    DEMO_ENABLED: bool = True
    DEMO_USER_EMAIL: str = "demo@appshield.ai"
    DEMO_USER_PASSWORD: str = "AppShieldDemo!2026"

    @field_validator("REPORTS_DIR", mode="after")
    @classmethod
    def ensure_reports_dir(cls, v: str) -> str:
        Path(v).mkdir(parents=True, exist_ok=True)
        return v

    @property
    def cors_origins_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    @property
    def redacted_mongodb_uri(self) -> str:
        """Return MongoDB URI with credentials stripped for safe logging."""
        try:
            parts = urlsplit(self.MONGODB_URI)
            netloc = parts.hostname or "localhost"
            if parts.port:
                netloc = f"{netloc}:{parts.port}"
            return urlunsplit((parts.scheme, netloc, parts.path or "", "", ""))
        except Exception:
            return "<redacted-mongodb-uri>"


@lru_cache
def get_settings() -> Settings:
    return Settings()
