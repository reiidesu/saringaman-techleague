"""Strict Pydantic request schemas with bounds checking and validation."""

from __future__ import annotations

import ipaddress
import re
from typing import List, Literal, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator

_EMAIL_SIMPLE_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(..., min_length=8, max_length=128)


class IngestRequest(BaseModel):
    platform: str = Field(
        default="Chrome Extension (Social Media DOM)",
        min_length=2,
        max_length=120,
    )
    raw_text: str = Field(..., min_length=1, max_length=4000)
    context_lines: List[str] = Field(default_factory=list, max_length=10)
    source_url: str = Field(..., min_length=8, max_length=500)
    handle: str = Field(..., min_length=1, max_length=64)
    email: Optional[str] = Field(default=None, max_length=254)
    ip_addr: Optional[str] = Field(default=None, max_length=45)

    @field_validator("context_lines")
    @classmethod
    def validate_context_lines(cls, v: List[str]) -> List[str]:
        return [line[:500] for line in v]

    @field_validator("source_url")
    @classmethod
    def validate_source_url(cls, v: str) -> str:
        parsed = urlparse(v.strip())
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            raise ValueError("source_url must be a valid http(s) URL")
        return v.strip()

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v.strip() == "":
            return None
        cleaned = v.strip().lower()
        if not _EMAIL_SIMPLE_RE.match(cleaned):
            raise ValueError("Invalid email format")
        return cleaned

    @field_validator("ip_addr")
    @classmethod
    def validate_ip_addr(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v.strip() == "":
            return None
        ipaddress.ip_address(v.strip())
        return v.strip()


class VerdictRequest(BaseModel):
    verdict: Literal["TRUE_FLAG", "FALSE_FLAG"]
    corrected_bucket: Optional[
        Literal[
            "GAMING_OR_EDU",
            "EDGY_JOKE_OR_MEME",
            "AMBIGUOUS_CONTEXT",
            "SUPPORT_OR_RECRUITMENT",
        ]
    ] = None
    note: Optional[str] = Field(default=None, max_length=500)


class SubmitSignatureRequest(BaseModel):
    signature_b64: str = Field(..., min_length=16, max_length=256)
    signer_key_id: Optional[str] = Field(default=None, max_length=64)


class VerifyRequest(BaseModel):
    tamper_1_byte: bool = False


class KeyRotateRequest(BaseModel):
    new_key_id: str = Field(..., min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    reencrypt_existing: bool = True
