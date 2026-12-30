"""Centralized, environment-driven configuration for SaringAman."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Dict, List


def _get_float(name: str, default: float, min_val: float, max_val: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    val = float(raw)
    if val < min_val or val > max_val:
        raise ValueError(f"{name} must be between {min_val} and {max_val}, got {val}")
    return val


def _get_int(name: str, default: int, min_val: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    val = int(raw)
    if val < min_val:
        raise ValueError(f"{name} must be >= {min_val}, got {val}")
    return val


def _get_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    # Application
    env: str = field(default_factory=lambda: os.getenv("SARINGAMAN_ENV", "development"))
    app_title: str = "SaringAman Command Center"
    allow_cors_origins: List[str] = field(
        default_factory=lambda: [
            o.strip()
            for o in os.getenv("SARINGAMAN_CORS_ORIGINS", "").split(",")
            if o.strip()
        ]
    )

    # Database (postgresql://... for production, sqlite:///... for local/testing)
    database_url: str = field(
        default_factory=lambda: os.getenv(
            "DATABASE_URL", "sqlite:///./saringaman_local.db"
        )
    )

    # Security / Auth
    token_secret: str = field(
        default_factory=lambda: os.getenv("SARINGAMAN_TOKEN_SECRET", "")
    )
    token_ttl_seconds: int = field(
        default_factory=lambda: _get_int("SARINGAMAN_TOKEN_TTL_SECONDS", 3600, 60)
    )
    rate_limit_requests: int = field(
        default_factory=lambda: _get_int("SARINGAMAN_RATE_LIMIT_REQUESTS", 60, 1)
    )
    rate_limit_window_seconds: int = field(
        default_factory=lambda: _get_int("SARINGAMAN_RATE_LIMIT_WINDOW_SECONDS", 60, 1)
    )

    # Cryptography & Key Management
    # Comma-separated kid:base64_32byte_key pairs for AES-256-GCM key rotation.
    aes_keys_env: str = field(default_factory=lambda: os.getenv("SARINGAMAN_AES_KEYS", ""))
    active_aes_key_id: str = field(
        default_factory=lambda: os.getenv("SARINGAMAN_ACTIVE_AES_KEY_ID", "")
    )
    # ONLY public keys are stored on the server. Private Ed25519 owner key stays off-server.
    trusted_owner_public_keys_env: str = field(
        default_factory=lambda: os.getenv("SARINGAMAN_TRUSTED_OWNER_PUBKEYS", "")
    )
    decoy_public_keys_env: str = field(
        default_factory=lambda: os.getenv("SARINGAMAN_DECOY_PUBKEYS", "")
    )
    # Optional path to out-of-band alert webhook when decoy key is touched/used
    alert_webhook_url: str = field(
        default_factory=lambda: os.getenv("SARINGAMAN_ALERT_WEBHOOK_URL", "")
    )

    # AI Classification Provider (OpenAI-compatible or Gemini REST API)
    ai_provider: str = field(
        default_factory=lambda: os.getenv("SARINGAMAN_AI_PROVIDER", "openai").lower()
    )
    ai_api_key: str = field(
        default_factory=lambda: os.getenv("SARINGAMAN_AI_API_KEY", "")
    )
    ai_api_url: str = field(
        default_factory=lambda: os.getenv("SARINGAMAN_AI_API_URL", "")
    )
    ai_model: str = field(
        default_factory=lambda: os.getenv("SARINGAMAN_AI_MODEL", "")
    )
    ai_timeout_seconds: float = field(
        default_factory=lambda: _get_float("SARINGAMAN_AI_TIMEOUT_SECONDS", 10.0, 1.0, 60.0)
    )
    ai_max_retries: int = field(
        default_factory=lambda: _get_int("SARINGAMAN_AI_MAX_RETRIES", 2, 0)
    )
    ai_confidence_threshold: float = field(
        default_factory=lambda: _get_float("SARINGAMAN_AI_CONFIDENCE_THRESHOLD", 0.70, 0.0, 1.0)
    )

    # Moderation Queue
    audit_sample_rate: float = field(
        default_factory=lambda: _get_float("SARINGAMAN_AUDIT_SAMPLE_RATE", 0.075, 0.05, 0.10)
    )
    repeat_sender_threshold: int = field(
        default_factory=lambda: _get_int("SARINGAMAN_REPEAT_SENDER_THRESHOLD", 3, 2)
    )
    repeat_sender_window_seconds: int = field(
        default_factory=lambda: _get_int("SARINGAMAN_REPEAT_SENDER_WINDOW_SECONDS", 600, 10)
    )

    # OSINT
    enable_external_osint_lookups: bool = field(
        default_factory=lambda: _get_bool("SARINGAMAN_ENABLE_EXTERNAL_OSINT", False)
    )
    osint_timeout_seconds: float = field(
        default_factory=lambda: _get_float("SARINGAMAN_OSINT_TIMEOUT_SECONDS", 4.0, 1.0, 15.0)
    )
    osint_max_response_bytes: int = field(
        default_factory=lambda: _get_int("SARINGAMAN_OSINT_MAX_RESPONSE_BYTES", 65536, 1024)
    )

    def parse_key_map(self, raw: str) -> Dict[str, str]:
        result: Dict[str, str] = {}
        for entry in raw.split(","):
            entry = entry.strip()
            if not entry or ":" not in entry:
                continue
            kid, val = entry.split(":", 1)
            kid = kid.strip()
            val = val.strip()
            if kid and val:
                result[kid] = val
        return result


def load_settings() -> Settings:
    return Settings()
