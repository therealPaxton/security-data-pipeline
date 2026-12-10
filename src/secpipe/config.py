"""Runtime settings, read from environment variables only (no secrets in code)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    database_url: str
    abuseipdb_api_key: str | None
    enable_ip_api_fallback: bool
    brute_force_threshold: int
    brute_force_window_minutes: int
    lookback_hours: int
    reputation_ttl_hours: int
    incoming_dir: Path
    archive_dir: Path
    equipment_storm_threshold: int = 3
    api_db_pool_size: int = 10
    api_db_pool_timeout: float = 5.0
    api_db_startup_timeout: float = 60.0

    @classmethod
    def from_env(cls) -> "Settings":
        database_url = os.getenv("SECURITY_DATABASE_URL")
        if not database_url:
            raise RuntimeError(
                "SECURITY_DATABASE_URL is not set. Copy .env.example to .env and fill it in."
            )
        api_key = (os.getenv("ABUSEIPDB_API_KEY") or "").strip() or None
        return cls(
            database_url=database_url,
            abuseipdb_api_key=api_key,
            enable_ip_api_fallback=_env_bool("ENABLE_IP_API_FALLBACK", True),
            brute_force_threshold=int(os.getenv("BRUTE_FORCE_THRESHOLD", "5")),
            brute_force_window_minutes=int(os.getenv("BRUTE_FORCE_WINDOW_MINUTES", "5")),
            lookback_hours=int(os.getenv("DETECTION_LOOKBACK_HOURS", "24")),
            reputation_ttl_hours=int(os.getenv("REPUTATION_TTL_HOURS", "24")),
            incoming_dir=Path(os.getenv("INCOMING_DIR", "data/incoming")),
            archive_dir=Path(os.getenv("ARCHIVE_DIR", "data/archive")),
            equipment_storm_threshold=int(os.getenv("EQUIPMENT_ALARM_STORM_THRESHOLD", "3")),
            api_db_pool_size=int(os.getenv("API_DB_POOL_SIZE", "10")),
            api_db_pool_timeout=float(os.getenv("API_DB_POOL_TIMEOUT_SECONDS", "5")),
            api_db_startup_timeout=float(os.getenv("API_DB_STARTUP_TIMEOUT_SECONDS", "60")),
        )
