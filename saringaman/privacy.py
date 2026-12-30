"""UU PDP (Law No. 27/2022) aligned PII redaction and response sanitization."""

from __future__ import annotations

import re
from typing import Any, Dict, List

# Email addresses
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# Indonesian & international phone numbers (handles spaces, dashes, parentheses)
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?62|0)[\s\-().]*8[1-9](?:[\s\-().]*\d){6,11}(?!\w)"
)

# Indonesian NIK (16-digit national ID number)
_NIK_RE = re.compile(r"\b\d{16}\b")

# Social handles / @mentions (avoids matching already-redacted placeholders)
_MENTION_RE = re.compile(r"(?<![\w.])@[A-Za-z0-9_.-]{3,32}\b")

# Query strings on URLs that may hold tokens, emails, or personal identifiers
_URL_QUERY_RE = re.compile(r"(https?://[^\s?#]+)\?[^\s#]+")

# Standalone IPv4 addresses in message text
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)\b"
)


def redact_pii(text: str) -> str:
    """Redact personal identifiers from message text before AI processing or display."""
    if not text:
        return ""
    redacted = _EMAIL_RE.sub("[EMAIL_REDACTED]", text)
    redacted = _URL_QUERY_RE.sub(r"\1?[QUERY_REDACTED]", redacted)
    redacted = _PHONE_RE.sub("[PHONE_REDACTED]", redacted)
    redacted = _NIK_RE.sub("[NIK_REDACTED]", redacted)
    redacted = _IPV4_RE.sub("[IP_REDACTED]", redacted)
    redacted = _MENTION_RE.sub("[USER_REDACTED]", redacted)
    return redacted


def redact_context_lines(lines: List[str]) -> List[str]:
    """Redact PII across all surrounding conversation context lines."""
    return [redact_pii(line) for line in lines]


def sanitize_case_for_response(
    case: Dict[str, Any],
    *,
    role: str,
    include_evidence_metadata: bool = False,
) -> Dict[str, Any]:
    """Build a role-scoped view of a case without leaking sensitive identity/OSINT.

    - viewer / ingestor: only redacted public metadata (no ciphertext, no identity, no OSINT).
    - moderator: redacted text, context, triage metadata, decision fields (no raw identity/OSINT
      unless explicitly requested via privileged unlock endpoint after TRUE_FLAG).
    - admin / owner: may also inspect evidence metadata and signature verification status,
      still without exposing raw plaintext identity in bulk list responses.
    """
    safe: Dict[str, Any] = {
        "item_id": case["item_id"],
        "platform": case["platform"],
        "redacted_text": case["redacted_text"],
        "context_lines": case["context_lines"],
        "matched_keywords": case["matched_keywords"],
        "override_signals": case["override_signals"],
        "ai_flag": case["ai_flag"],
        "ai_confidence": case["ai_confidence"],
        "ai_reason": case["ai_reason"],
        "ai_provider": case.get("ai_provider", "unknown"),
        "ai_trigger_phrases": case.get("ai_trigger_phrases", []),
        "routed_queue": case["routed_queue"],
        "severity_score": case.get("severity_score", 0),
        "audit_sampled": bool(case.get("audit_sampled", False)),
        "human_flag": case["human_flag"],
        "human_corrected_bucket": case.get("human_corrected_bucket"),
        "reviewed_by": case.get("reviewed_by"),
        "reviewed_at": case.get("reviewed_at"),
        "moderator_note": case.get("moderator_note"),
        "created_at": case.get("created_at"),
        "updated_at": case.get("updated_at"),
    }

    if role in ("moderator", "admin", "owner"):
        safe["identity_locked"] = True
        safe["has_evidence_bundle"] = bool(case.get("evidence_bundle"))
        safe["aes_key_id"] = case.get("aes_key_id")

    if include_evidence_metadata and role in ("admin", "owner"):
        bundle = case.get("evidence_bundle")
        if bundle:
            safe["evidence_bundle"] = {
                "schema_version": bundle.get("schema_version"),
                "item_id": bundle["metadata"]["item_id"],
                "captured_at": bundle["metadata"]["captured_at"],
                "aes_key_id": bundle["metadata"].get("aes_key_id"),
                "sha256_digest": bundle["sha256_digest"],
                "signature_b64": bundle.get("signature_b64"),
                "signer_key_id": bundle.get("signer_key_id"),
                "verification_status": bundle.get("verification_status"),
            }

    return safe
