"""End-to-end SaringAman demonstration using the hardened core modules.

Runs:
1. UU PDP PII redaction on message text & context lines.
2. Normalized Aho-Corasick scanning (catching leetspeak & obfuscation, skipping clean msgs).
3. Real ContextClassifier invocation (fails safe to AMBIGUOUS_CONTEXT when unconfigured).
4. Deterministic disguised-recruitment override & tiered routing + Max-Heap priority queue.
5. AES-256-GCM encryption (with key ID & AAD binding) + canonical SHA-256 digest.
6. Off-server Ed25519 signing (Cases A valid, B 1-byte tamper, C decoy honeytoken tripwire).
7. Persistent hash-chained audit log verification.
"""

from __future__ import annotations

import base64
import copy

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from saringaman.ai_classifier import ContextClassifier
from saringaman.config import load_settings
from saringaman.crypto import (
    AESKeyRing,
    EvidenceVault,
    export_ed25519_public_key_b64,
    load_ed25519_public_key,
)
from saringaman.db import DatabaseRepository
from saringaman.detection import AhoCorasickScanner, RepeatSenderTracker, run_deterministic_detection
from saringaman.privacy import redact_context_lines, redact_pii
from saringaman.queue_manager import UrgentPriorityQueue, route_case


def run_demo() -> None:
    print("=== SARINGAMAN v2.0 HYBRID TRIAGE & CRYPTOGRAPHIC PROOF ===\n")

    settings = load_settings()
    db = DatabaseRepository("sqlite:///:memory:")
    scanner = AhoCorasickScanner()
    repeat_tracker = RepeatSenderTracker()
    classifier = ContextClassifier(settings)

    # Off-server key setup (owner private key stays ONLY in this local demo script)
    owner_real_priv = Ed25519PrivateKey.generate()
    decoy_priv = Ed25519PrivateKey.generate()

    owner_pub_b64 = export_ed25519_public_key_b64(owner_real_priv.public_key())
    decoy_pub_b64 = export_ed25519_public_key_b64(decoy_priv.public_key())

    alerts: list[str] = []
    keyring = AESKeyRing(active_key_id="aes-demo-v1")
    vault = EvidenceVault(
        keyring=keyring,
        trusted_owner_pubkeys={"owner-v1": load_ed25519_public_key(owner_pub_b64)},
        decoy_pubkeys={"decoy-v1": load_ed25519_public_key(decoy_pub_b64)},
        on_decoy_alert=lambda item_id, kid, digest: alerts.append(
            f"COMPROMISED_DECOY_USED item={item_id} kid={kid}"
        ),
    )

    samples = [
        {
            "item_id": "MSG-001",
            "raw_text": "Halo semua, jadwal piket kelas besok jam 7 pagi ya.",
            "context_lines": ["Info kelas 11"],
            "source_url": "https://example.chat/1",
            "handle": "@ketua_kelas",
        },
        {
            "item_id": "MSG-002",
            "raw_text": "Bro @andi_12 pasang b0m di site A cepet!",
            "context_lines": ["Main Valorant ranked yuk", "Eco round dulu"],
            "source_url": "https://example.chat/2",
            "handle": "@player_x",
        },
        {
            "item_id": "MSG-003",
            "raw_text": "Besok gue l3d4k1n kelas kalau nilai keluar, hub 0812-3456-7890",
            "context_lines": ["Ujian matematika bab integral susah banget"],
            "source_url": "https://example.chat/3",
            "handle": "@siswa_galau",
        },
        {
            "item_id": "MSG-004",
            "raw_text": "Klip game doang kok, cek manifesto & gabung grup https://t.me/fake_invite #tcc",
            "context_lines": ["Lagi nonton replay match"],
            "source_url": "https://example.chat/4",
            "handle": "@recruiter_anon",
        },
    ]

    urgent_pq = UrgentPriorityQueue()
    for s in samples:
        redacted = redact_pii(s["raw_text"])
        red_ctx = redact_context_lines(s["context_lines"])
        det = run_deterministic_detection(
            scanner=scanner,
            raw_text=s["raw_text"],
            redacted_text=redacted,
            sender_handle=s["handle"],
            repeat_tracker=repeat_tracker,
        )
        if det.fast_path_unflagged:
            print(f"[{s['item_id']}] FAST-PATH UNFLAGGED (AI skipped): {redacted}\n")
            db.append_audit_log(
                actor="poc",
                role="system",
                action="FAST_PATH_UNFLAGGED",
                target_id=s["item_id"],
            )
            continue

        cls_res = classifier.classify(redacted, red_ctx, det.matched_keywords)
        routing = route_case(
            ai_flag=cls_res.ai_flag,
            ai_confidence=cls_res.confidence,
            matched_keywords=det.matched_keywords,
            override_signals=det.override_signals,
            audit_sample_rate=0.075,
        )
        aes_kid, nonce_b64, ct_b64 = keyring.encrypt_identity(
            item_id=s["item_id"],
            raw_text=s["raw_text"],
            source_url=s["source_url"],
            sender_handle=s["handle"],
        )
        record = {
            **s,
            "redacted_text": redacted,
            "ai_flag": cls_res.ai_flag,
            "ai_confidence": cls_res.confidence,
            "ai_provider": cls_res.provider,
            "routed_queue": routing.routed_queue,
            "severity_score": routing.severity_score,
            "override_signals": det.override_signals,
            "aes_key_id": aes_kid,
            "nonce_b64": nonce_b64,
            "ciphertext_b64": ct_b64,
        }
        urgent_pq.push(record)
        db.append_audit_log(
            actor="poc",
            role="system",
            action="FLAGGED_FOR_REVIEW",
            target_id=s["item_id"],
            details={"queue": routing.routed_queue, "severity": routing.severity_score},
        )
        print(f"[{s['item_id']}] Redacted: {redacted}")
        print(f"   Keywords : {det.matched_keywords} | Overrides: {det.override_signals or 'None'}")
        print(f"   AI       : {cls_res.ai_flag} (conf={cls_res.confidence}, provider={cls_res.provider})")
        print(f"   Queue    : {routing.routed_queue} (severity={routing.severity_score})\n")

    top = urgent_pq.pop_next()
    assert top is not None
    print(f"=== TOP PRIORITY FOR HUMAN REVIEW: {top['item_id']} (severity={top['severity_score']}) ===\n")

    unsigned = vault.prepare_unsigned_bundle(
        item_id=top["item_id"],
        redacted_text=top["redacted_text"],
        ai_flag=top["ai_flag"],
        human_flag="TRUE_FLAG",
        override_signals=top["override_signals"],
        aes_key_id=top["aes_key_id"],
        nonce_b64=top["nonce_b64"],
        ciphertext_b64=top["ciphertext_b64"],
    )
    digest_hex = unsigned["sha256_digest"]
    digest_bytes = bytes.fromhex(digest_hex)
    print("SHA-256 Digest:", digest_hex)

    # Case A: Valid off-server owner signature
    valid_bundle = copy.deepcopy(unsigned)
    valid_bundle["signature_b64"] = base64.b64encode(owner_real_priv.sign(digest_bytes)).decode("ascii")
    res_a = vault.verify_bundle(valid_bundle)
    print("Case A (Valid Owner Sign)   ->", res_a.status, "-", res_a.message)

    # Case B: 1-byte tamper
    tampered_meta = copy.deepcopy(valid_bundle["metadata"])
    tampered_meta["redacted_text"] += " "
    res_b = vault.verify_bundle(valid_bundle, metadata_override=tampered_meta)
    print("Case B (1-Byte Tamper Test) ->", res_b.status, "-", res_b.message)

    # Case C: Decoy honeytoken key used
    decoy_bundle = copy.deepcopy(unsigned)
    decoy_bundle["signature_b64"] = base64.b64encode(decoy_priv.sign(digest_bytes)).decode("ascii")
    res_c = vault.verify_bundle(decoy_bundle)
    print("Case C (Decoy Key Forgery)  ->", res_c.status, "-", res_c.message)
    print("Triggered Out-of-Band Alerts:", alerts)

    ok, failed_seq, msg = db.verify_audit_log_chain()
    print(f"\nAudit Chain Verification -> valid={ok}, failed_seq={failed_seq}, {msg}")


if __name__ == "__main__":
    run_demo()
