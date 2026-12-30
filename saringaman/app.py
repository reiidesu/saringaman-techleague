"""SaringAman FastAPI application integrating all security, privacy, AI, queue, crypto, OSINT, and DB modules."""

from __future__ import annotations

import base64
import copy
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .ai_classifier import ContextClassifier
from .config import Settings, load_settings
from .crypto import (
    AESKeyRing,
    EvidenceVault,
    load_ed25519_public_key,
)
from .db import DatabaseRepository
from .detection import AhoCorasickScanner, RepeatSenderTracker, run_deterministic_detection
from .osint import run_passive_osint
from .privacy import redact_context_lines, redact_pii, sanitize_case_for_response
from .queue_manager import UrgentPriorityQueue, route_case
from .schemas import (
    IngestRequest,
    KeyRotateRequest,
    LoginRequest,
    SubmitSignatureRequest,
    VerdictRequest,
    VerifyRequest,
)
from .security import (
    AuthenticatedUser,
    SlidingWindowRateLimiter,
    TokenManager,
    apply_security_headers,
    hash_password,
    require_roles,
    verify_password,
)

logger = logging.getLogger("saringaman.app")
_STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def _build_keyring(settings: Settings) -> AESKeyRing:
    raw_map = settings.parse_key_map(settings.aes_keys_env)
    decoded: Dict[str, bytes] = {}
    for kid, b64_key in raw_map.items():
        decoded[kid] = base64.b64decode(b64_key)
    return AESKeyRing(
        keys=decoded or None,
        active_key_id=settings.active_aes_key_id or None,
    )


def _build_vault(
    settings: Settings,
    db: DatabaseRepository,
    keyring: AESKeyRing,
) -> EvidenceVault:
    trusted_pubs = {}
    for kid, encoded in settings.parse_key_map(settings.trusted_owner_public_keys_env).items():
        trusted_pubs[kid] = load_ed25519_public_key(encoded)

    decoy_pubs = {}
    for kid, encoded in settings.parse_key_map(settings.decoy_public_keys_env).items():
        decoy_pubs[kid] = load_ed25519_public_key(encoded)

    def _on_decoy_alert(item_id: str, decoy_kid: str, digest_hex: str) -> None:
        logger.critical(
            "COMPROMISED_DECOY_USED alert: item=%s decoy_kid=%s digest=%s",
            item_id,
            decoy_kid,
            digest_hex,
        )
        db.append_audit_log(
            actor="security_tripwire",
            role="system",
            action="COMPROMISED_DECOY_USED",
            target_id=item_id,
            details={"decoy_key_id": decoy_kid, "sha256_digest": digest_hex},
        )

    return EvidenceVault(
        keyring=keyring,
        trusted_owner_pubkeys=trusted_pubs,
        decoy_pubkeys=decoy_pubs,
        on_decoy_alert=_on_decoy_alert,
    )


def create_app(
    *,
    settings: Optional[Settings] = None,
    db: Optional[DatabaseRepository] = None,
    vault: Optional[EvidenceVault] = None,
    ai_classifier: Optional[ContextClassifier] = None,
    bootstrap_users: Optional[List[tuple[str, str, str]]] = None,
) -> FastAPI:
    cfg = settings or load_settings()
    repo = db or DatabaseRepository(cfg.database_url)
    keyring = vault.keyring if vault is not None else _build_keyring(cfg)
    ev_vault = vault or _build_vault(cfg, repo, keyring)
    classifier = ai_classifier or ContextClassifier(cfg)
    scanner = AhoCorasickScanner()
    repeat_tracker = RepeatSenderTracker(
        threshold=cfg.repeat_sender_threshold,
        window_seconds=cfg.repeat_sender_window_seconds,
    )
    token_mgr = TokenManager(
        secret=cfg.token_secret,
        ttl_seconds=cfg.token_ttl_seconds,
    )
    rate_limiter = SlidingWindowRateLimiter(
        max_requests=cfg.rate_limit_requests,
        window_seconds=cfg.rate_limit_window_seconds,
    )

    if bootstrap_users:
        for username, password, role in bootstrap_users:
            repo.upsert_user(username, hash_password(password), role)

    app = FastAPI(title=cfg.app_title, version="2.0.0")

    if cfg.allow_cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.allow_cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type"],
        )

    # Expose state for diagnostics & integration testing
    app.state.settings = cfg
    app.state.db = repo
    app.state.vault = ev_vault
    app.state.classifier = classifier
    app.state.scanner = scanner
    app.state.token_manager = token_mgr
    app.state.rate_limiter = rate_limiter

    def _get_token_mgr() -> TokenManager:
        return app.state.token_manager

    @app.middleware("http")
    async def security_and_rate_limit_middleware(request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/") and path != "/api/health":
            client_ip = request.client.host if request.client else "unknown"
            bucket = f"{client_ip}:{path.split('/')[2] if len(path.split('/')) > 2 else 'root'}"
            if not app.state.rate_limiter.check(bucket):
                resp = JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={"detail": "Rate limit exceeded. Please try again later."},
                )
                apply_security_headers(resp, path)
                return resp
        response = await call_next(request)
        apply_security_headers(response, path)
        return response

    # Role dependencies
    require_viewer = require_roles(_get_token_mgr, {"viewer", "moderator", "admin", "owner"})
    require_ingestor = require_roles(_get_token_mgr, {"ingestor", "moderator", "admin", "owner"})
    require_moderator = require_roles(_get_token_mgr, {"moderator", "admin", "owner"})
    require_admin = require_roles(_get_token_mgr, {"admin", "owner"})

    # ------------------------------------------------------------------
    # Public liveness & authentication
    # ------------------------------------------------------------------
    @app.get("/api/health")
    def health():
        return {"status": "ok", "database": repo.backend_name}

    @app.post("/api/auth/login")
    def login(req: LoginRequest):
        user = repo.get_user(req.username)
        if not user or not user["is_active"] or not verify_password(req.password, user["password_hash"]):
            repo.append_audit_log(
                actor=req.username,
                role="anonymous",
                action="LOGIN_FAILED",
                target_id=req.username,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password",
            )
        token = token_mgr.issue_token(user["username"], user["role"])
        repo.append_audit_log(
            actor=user["username"],
            role=user["role"],
            action="LOGIN_SUCCESS",
            target_id=user["username"],
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": cfg.token_ttl_seconds,
            "username": user["username"],
            "role": user["role"],
        }

    # ------------------------------------------------------------------
    # Ingestion pipeline (Steps 1-5)
    # ------------------------------------------------------------------
    @app.post("/api/ingest", status_code=status.HTTP_201_CREATED)
    def api_ingest(
        req: IngestRequest,
        user: AuthenticatedUser = Depends(require_ingestor),
    ):
        # Step 1: UU PDP PII redaction on BOTH message text and surrounding context
        redacted_text = redact_pii(req.raw_text)
        redacted_context = redact_context_lines(req.context_lines)

        # Step 2: Deterministic normalized Aho-Corasick & override signal detection
        det = run_deterministic_detection(
            scanner=scanner,
            raw_text=req.raw_text,
            redacted_text=redacted_text,
            sender_handle=req.handle,
            repeat_tracker=repeat_tracker,
        )

        # Step 3: Fast-path skips AI when zero hits and zero override signals
        if det.fast_path_unflagged:
            ai_flag = "UNFLAGGED"
            ai_confidence = 0.0
            ai_reason = "Lolos penyaringan awal Aho-Corasick (zero hits); AI tidak dipanggil."
            ai_provider = "prefilter_skip"
            ai_triggers: List[str] = []
        else:
            feedback_examples = repo.recent_false_flag_examples(limit=5)
            cls_res = classifier.classify(
                redacted_text=redacted_text,
                redacted_context=redacted_context,
                matched_keywords=det.matched_keywords,
                feedback_examples=feedback_examples,
            )
            ai_flag = cls_res.ai_flag
            ai_confidence = cls_res.confidence
            ai_reason = cls_res.reason
            ai_provider = cls_res.provider
            ai_triggers = cls_res.trigger_phrases

        # Steps 4 & 5: Disguised-recruitment override & tiered queue routing + 5-10% audit sample
        routing = route_case(
            ai_flag=ai_flag,
            ai_confidence=ai_confidence,
            matched_keywords=det.matched_keywords,
            override_signals=det.override_signals,
            audit_sample_rate=cfg.audit_sample_rate,
            confidence_threshold=cfg.ai_confidence_threshold,
            sender_hit_count=det.sender_hit_count,
        )

        # Encrypt sensitive identity immediately with active AES-256-GCM key & AAD
        item_id = repo.next_case_id()
        aes_kid, nonce_b64, ct_b64 = ev_vault.keyring.encrypt_identity(
            item_id=item_id,
            raw_text=req.raw_text,
            source_url=req.source_url,
            sender_handle=req.handle,
            email=req.email,
            ip_addr=req.ip_addr,
        )

        stored = repo.insert_case(
            {
                "item_id": item_id,
                "platform": req.platform,
                "redacted_text": redacted_text,
                "context_lines": redacted_context,
                "matched_keywords": det.matched_keywords,
                "override_signals": det.override_signals,
                "ai_flag": ai_flag,
                "ai_confidence": ai_confidence,
                "ai_reason": ai_reason,
                "ai_provider": ai_provider,
                "ai_trigger_phrases": ai_triggers,
                "routed_queue": routing.routed_queue,
                "severity_score": routing.severity_score,
                "audit_sampled": routing.audit_sampled,
                "aes_key_id": aes_kid,
                "nonce_b64": nonce_b64,
                "encrypted_identity_b64": ct_b64,
                "human_flag": "PENDING",
            }
        )

        repo.append_audit_log(
            actor=user.username,
            role=user.role,
            action="CASE_INGESTED",
            target_id=item_id,
            details={
                "routed_queue": routing.routed_queue,
                "severity_score": routing.severity_score,
                "audit_sampled": routing.audit_sampled,
                "override_applied": routing.override_applied,
                "ai_provider": ai_provider,
                "aes_key_id": aes_kid,
            },
        )
        return sanitize_case_for_response(stored, role=user.role)

    # ------------------------------------------------------------------
    # Queue & Case Retrieval (Privacy-Filtered)
    # ------------------------------------------------------------------
    @app.get("/api/cases")
    def list_cases(
        queue: Optional[str] = Query(default=None),
        human_flag: Optional[str] = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        user: AuthenticatedUser = Depends(require_viewer),
    ):
        cases = repo.list_cases(queue=queue, human_flag=human_flag, limit=limit)
        metrics = repo.compute_metrics()
        return {
            "metrics": metrics,
            "cases": [
                sanitize_case_for_response(
                    c,
                    role=user.role,
                    include_evidence_metadata=(user.role in ("admin", "owner")),
                )
                for c in cases
            ],
        }

    @app.get("/api/cases/urgent/next")
    def next_urgent_case(
        user: AuthenticatedUser = Depends(require_moderator),
    ):
        urgent_pending = repo.list_cases(queue="URGENT", human_flag="PENDING", limit=500)
        pq = UrgentPriorityQueue()
        for c in urgent_pending:
            pq.push(c)
        top = pq.pop_next()
        if not top:
            return {"case": None, "remaining_urgent": 0}
        return {
            "case": sanitize_case_for_response(top, role=user.role),
            "remaining_urgent": len(pq),
        }

    @app.get("/api/cases/{item_id}")
    def get_case_detail(
        item_id: str,
        user: AuthenticatedUser = Depends(require_viewer),
    ):
        case = repo.get_case(item_id)
        if not case:
            raise HTTPException(status_code=404, detail="Case not found")
        return sanitize_case_for_response(
            case,
            role=user.role,
            include_evidence_metadata=(user.role in ("admin", "owner")),
        )

    # ------------------------------------------------------------------
    # Step 6 & 7: Human Verdict, OSINT & Encrypt-then-Sign Bundle
    # ------------------------------------------------------------------
    @app.post("/api/cases/{item_id}/verdict")
    async def set_human_verdict(
        item_id: str,
        req: VerdictRequest,
        user: AuthenticatedUser = Depends(require_moderator),
    ):
        case = repo.get_case(item_id)
        if not case:
            raise HTTPException(status_code=404, detail="Case not found")

        if req.verdict == "FALSE_FLAG":
            corrected = req.corrected_bucket or "EDGY_JOKE_OR_MEME"
            updated = repo.update_case_verdict(
                item_id=item_id,
                human_flag="FALSE_FLAG",
                human_corrected_bucket=corrected,
                reviewed_by=user.username,
                moderator_note=req.note,
                osint_enrichment=None,
                evidence_bundle=None,
            )
            repo.append_audit_log(
                actor=user.username,
                role=user.role,
                action="HUMAN_VERDICT_FALSE_FLAG",
                target_id=item_id,
                details={
                    "ai_flag": case["ai_flag"],
                    "corrected_bucket": corrected,
                    "note_present": bool(req.note),
                },
            )
            return sanitize_case_for_response(updated, role=user.role)

        # TRUE_FLAG: decrypt identity transiently to run minimized SSRF-safe OSINT,
        # and build canonical Encrypt-then-Sign bundle with NO plaintext PII or OSINT.
        identity = ev_vault.keyring.decrypt_identity(
            item_id=item_id,
            key_id=case["aes_key_id"],
            nonce_b64=case["nonce_b64"],
            ciphertext_b64=case["encrypted_identity_b64"],
        )
        osint_data = await run_passive_osint(
            handle=identity.get("sender_handle", ""),
            email=identity.get("captured_email"),
            ip_addr=identity.get("captured_ip"),
            raw_text=identity.get("raw_text", ""),
            enable_external_lookups=cfg.enable_external_osint_lookups,
            timeout_seconds=cfg.osint_timeout_seconds,
            max_response_bytes=cfg.osint_max_response_bytes,
            enable_dns_resolution=cfg.enable_external_osint_lookups,
        )
        bundle = ev_vault.prepare_unsigned_bundle(
            item_id=item_id,
            redacted_text=case["redacted_text"],
            ai_flag=case["ai_flag"],
            human_flag="TRUE_FLAG",
            override_signals=case["override_signals"],
            aes_key_id=case["aes_key_id"],
            nonce_b64=case["nonce_b64"],
            ciphertext_b64=case["encrypted_identity_b64"],
        )
        updated = repo.update_case_verdict(
            item_id=item_id,
            human_flag="TRUE_FLAG",
            human_corrected_bucket=req.corrected_bucket,
            reviewed_by=user.username,
            moderator_note=req.note,
            osint_enrichment=osint_data,
            evidence_bundle=bundle,
        )
        repo.append_audit_log(
            actor=user.username,
            role=user.role,
            action="HUMAN_VERDICT_TRUE_FLAG",
            target_id=item_id,
            details={
                "ai_flag": case["ai_flag"],
                "sha256_digest": bundle["sha256_digest"],
                "osint_policy": osint_data.get("collection_policy"),
            },
        )
        return sanitize_case_for_response(
            updated,
            role=user.role,
            include_evidence_metadata=True,
        )

    # Privileged endpoints for unlocked identity & OSINT (never leaked in list/ingest)
    @app.get("/api/cases/{item_id}/identity")
    def get_unlocked_identity(
        item_id: str,
        user: AuthenticatedUser = Depends(require_admin),
    ):
        case = repo.get_case(item_id)
        if not case:
            raise HTTPException(status_code=404, detail="Case not found")
        if case["human_flag"] != "TRUE_FLAG":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Identity vault remains locked until human TRUE_FLAG confirmation",
            )
        identity = ev_vault.keyring.decrypt_identity(
            item_id=item_id,
            key_id=case["aes_key_id"],
            nonce_b64=case["nonce_b64"],
            ciphertext_b64=case["encrypted_identity_b64"],
        )
        repo.append_audit_log(
            actor=user.username,
            role=user.role,
            action="IDENTITY_VAULT_ACCESSED",
            target_id=item_id,
        )
        return {"item_id": item_id, "identity": identity}

    @app.get("/api/cases/{item_id}/osint")
    def get_case_osint(
        item_id: str,
        user: AuthenticatedUser = Depends(require_moderator),
    ):
        case = repo.get_case(item_id)
        if not case:
            raise HTTPException(status_code=404, detail="Case not found")
        if case["human_flag"] != "TRUE_FLAG" or not case.get("osint_enrichment"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="OSINT enrichment is only available after TRUE_FLAG confirmation",
            )
        repo.append_audit_log(
            actor=user.username,
            role=user.role,
            action="OSINT_ACCESSED",
            target_id=item_id,
        )
        return {"item_id": item_id, "osint_enrichment": case["osint_enrichment"]}

    # ------------------------------------------------------------------
    # Step 8: Off-Server Owner Signature Submission & Verification
    # ------------------------------------------------------------------
    @app.post("/api/cases/{item_id}/signature")
    def submit_owner_signature(
        item_id: str,
        req: SubmitSignatureRequest,
        user: AuthenticatedUser = Depends(require_admin),
    ):
        case = repo.get_case(item_id)
        if not case or not case.get("evidence_bundle"):
            raise HTTPException(
                status_code=400,
                detail="Case must have a TRUE_FLAG evidence bundle awaiting signature",
            )
        bundle = copy.deepcopy(case["evidence_bundle"])
        bundle["signature_b64"] = req.signature_b64.strip()
        verification = ev_vault.verify_bundle(bundle)
        bundle["verification_status"] = verification.status
        bundle["signer_key_id"] = verification.signer_key_id

        # Only persist valid signatures OR record decoy alarm without trusting the signature
        if verification.valid or verification.decoy_compromised:
            repo.update_case_bundle(item_id, bundle)

        repo.append_audit_log(
            actor=user.username,
            role=user.role,
            action="OWNER_SIGNATURE_SUBMITTED",
            target_id=item_id,
            details={
                "verification_status": verification.status,
                "signer_key_id": verification.signer_key_id,
                "valid": verification.valid,
                "decoy_compromised": verification.decoy_compromised,
            },
        )
        return {
            "item_id": item_id,
            "valid": verification.valid,
            "status": verification.status,
            "message": verification.message,
            "sha256_digest": verification.recomputed_digest,
            "signer_key_id": verification.signer_key_id,
            "decoy_compromised": verification.decoy_compromised,
        }

    @app.post("/api/cases/{item_id}/verify")
    def verify_case_bundle(
        item_id: str,
        req: Optional[VerifyRequest] = None,
        user: AuthenticatedUser = Depends(require_viewer),
    ):
        case = repo.get_case(item_id)
        if not case or not case.get("evidence_bundle"):
            raise HTTPException(status_code=400, detail="No evidence bundle available")
        bundle = case["evidence_bundle"]
        tamper = bool(req and req.tamper_1_byte)
        meta_override = None
        if tamper:
            meta_override = copy.deepcopy(bundle["metadata"])
            meta_override["redacted_text"] = meta_override["redacted_text"] + "X"

        verification = ev_vault.verify_bundle(bundle, metadata_override=meta_override)
        if tamper or not verification.valid:
            repo.append_audit_log(
                actor=user.username,
                role=user.role,
                action="BUNDLE_VERIFICATION_CHECK",
                target_id=item_id,
                details={
                    "simulated_tamper": tamper,
                    "status": verification.status,
                    "valid": verification.valid,
                },
            )
        return {
            "item_id": item_id,
            "simulated_tamper": tamper,
            "valid": verification.valid,
            "status": verification.status,
            "message": verification.message,
            "sha256_digest": verification.recomputed_digest,
            "signer_key_id": verification.signer_key_id,
            "decoy_compromised": verification.decoy_compromised,
        }

    # ------------------------------------------------------------------
    # Audit Logs, Decisions & Key Rotation
    # ------------------------------------------------------------------
    @app.get("/api/audit/logs")
    def get_audit_logs(
        limit: int = Query(default=100, ge=1, le=1000),
        user: AuthenticatedUser = Depends(require_admin),
    ):
        return {"entries": repo.list_audit_logs(limit=limit)}

    @app.get("/api/audit/verify")
    def verify_audit_integrity(
        user: AuthenticatedUser = Depends(require_admin),
    ):
        ok, failed_seq, message = repo.verify_audit_log_chain()
        return {"valid": ok, "failed_seq": failed_seq, "message": message}

    @app.get("/api/decisions")
    def get_decisions(
        item_id: Optional[str] = Query(default=None),
        user: AuthenticatedUser = Depends(require_moderator),
    ):
        return {"decisions": repo.list_moderation_decisions(item_id=item_id)}

    @app.post("/api/admin/keys/rotate")
    def rotate_aes_key(
        req: KeyRotateRequest,
        user: AuthenticatedUser = Depends(require_admin),
    ):
        old_kid = ev_vault.keyring.active_key_id
        try:
            new_kid = ev_vault.keyring.rotate(req.new_key_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        reencrypted_count = 0
        if req.reencrypt_existing:
            for c in repo.list_cases(limit=10_000):
                if c["aes_key_id"] != new_kid:
                    ak, nb, cb = ev_vault.keyring.reencrypt_identity(
                        item_id=c["item_id"],
                        old_key_id=c["aes_key_id"],
                        nonce_b64=c["nonce_b64"],
                        ciphertext_b64=c["encrypted_identity_b64"],
                    )
                    repo.update_case_ciphertext(
                        c["item_id"],
                        aes_key_id=ak,
                        nonce_b64=nb,
                        encrypted_identity_b64=cb,
                    )
                    reencrypted_count += 1

        repo.append_audit_log(
            actor=user.username,
            role=user.role,
            action="AES_KEY_ROTATED",
            target_id=new_kid,
            details={
                "previous_key_id": old_kid,
                "new_key_id": new_kid,
                "reencrypted_cases": reencrypted_count,
            },
        )
        return {
            "previous_key_id": old_kid,
            "active_key_id": new_kid,
            "available_key_ids": ev_vault.keyring.key_ids,
            "reencrypted_cases": reencrypted_count,
        }

    # Static dashboard (only mount if directory exists)
    if _STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

        @app.get("/")
        def serve_dashboard():
            index_file = _STATIC_DIR / "index.html"
            if index_file.exists():
                return FileResponse(str(index_file))
            return {"service": cfg.app_title, "docs": "/docs"}

    return app


app = create_app()
