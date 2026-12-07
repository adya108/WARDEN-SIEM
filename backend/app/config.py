"""Application configuration loaded securely from environment variables."""

from functools import lru_cache
import secrets
from typing import List
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "WARDEN SIEM"
    APP_ENV: str = "development"
    DEBUG: bool = False
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Database (SQLite default; PostgreSQL-ready)
    DATABASE_URL: str = "sqlite:///./warden_siem.db"

    # JWT Security & Rate Limiting
    JWT_SECRET_KEY: str = ""
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_MINUTES: int = 1440
    LOGIN_RATE_LIMIT_MAX_ATTEMPTS: int = 5
    LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = 60
    BACKUP_DIR: str = "./backups"

    # Synthetic Demo Seeding (only applied on empty DB when enabled)
    SEED_DEMO_DATA: bool = True
    DEMO_ADMIN_USERNAME: str = "admin"
    DEMO_ADMIN_PASSWORD: str = "WardenAdmin#2026"
    DEMO_ANALYST_USERNAME: str = "analyst"
    DEMO_ANALYST_PASSWORD: str = "WardenAnalyst#2026"
    DEMO_VIEWER_USERNAME: str = "viewer"
    DEMO_VIEWER_PASSWORD: str = "WardenViewer#2026"

    # Splunk Cloud Integration (leave empty for simulated demo mode)
    SPLUNK_HOST: str = ""
    SPLUNK_PORT: int = 8089
    SPLUNK_USERNAME: str = ""
    SPLUNK_PASSWORD: str = ""
    SPLUNK_TOKEN: str = ""
    SPLUNK_INDEX: str = "windows_security"
    SPLUNK_HEC_URL: str = ""
    SPLUNK_HEC_TOKEN: str = ""
    SPLUNK_VERIFY_SSL: bool = True

    # Threat Intelligence (backend only; never exposed to frontend)
    VIRUSTOTAL_API_KEY: str = ""

    @field_validator("JWT_SECRET_KEY", mode="before")
    @classmethod
    def ensure_jwt_secret(cls, value: str) -> str:
        if value and not value.startswith("CHANGE_ME"):
            return value
        # Ephemeral secret for local/test runs if env var is unset
        return secrets.token_urlsafe(48)

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def splunk_configured(self) -> bool:
        has_rest = bool(self.SPLUNK_HOST and (self.SPLUNK_TOKEN or (self.SPLUNK_USERNAME and self.SPLUNK_PASSWORD)))
        return has_rest

    @property
    def splunk_hec_configured(self) -> bool:
        return bool(self.SPLUNK_HEC_URL and self.SPLUNK_HEC_TOKEN)


@lru_cache()
def get_settings() -> Settings:
    return Settings()
