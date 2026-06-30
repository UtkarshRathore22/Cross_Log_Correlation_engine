"""
ONGC Cybersecurity Platform - Application Configuration
========================================================
Centralized settings management using Pydantic Settings.
Loads configuration from environment variables and .env files.
"""

import os
from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    """Application-wide configuration loaded from environment."""

    # ── Application ──────────────────────────────────────────────
    APP_NAME: str = "ONGC Cross-Log Correlation Engine"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = True
    HOST: str = "0.0.0.0"
    PORT: int = 8000

    # ── Database ─────────────────────────────────────────────────
    DATABASE_URL: str = "postgresql+asyncpg://ongc:ongc_secure_2024@localhost:5432/ongc_cybersecurity"
    DATABASE_SYNC_URL: str = "postgresql+psycopg2://ongc:ongc_secure_2024@localhost:5432/ongc_cybersecurity"

    # ── Redis ────────────────────────────────────────────────────
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_CACHE_TTL: int = 300  # seconds

    # ── Security ─────────────────────────────────────────────────
    SECRET_KEY: str = "ongc-cybersecurity-secret-key-change-in-production"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    ALGORITHM: str = "HS256"

    # ── CORS ─────────────────────────────────────────────────────
    CORS_ORIGINS: list[str] = ["http://localhost:3000", "http://localhost:5173"]

    # ── AI Engine ────────────────────────────────────────────────
    MODEL_PATH: str = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
        "backend", "models", "trained"
    )
    ANOMALY_THRESHOLD: float = 0.7
    CORRELATION_WINDOW_SECONDS: int = 600  # 10-minute window

    # ── Log Simulation ───────────────────────────────────────────
    SIMULATION_INTERVAL: float = 2.0  # seconds between generated events
    ENABLE_LIVE_SIMULATION: bool = True

    # ── RASP ─────────────────────────────────────────────────────
    RASP_ENABLED: bool = True
    RASP_LOG_SUSPICIOUS: bool = True

    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()
