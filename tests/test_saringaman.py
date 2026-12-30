"""Comprehensive automated test suite for SaringAman v2.0."""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from saringaman.ai_classifier import ContextClassifier
from saringaman.app import create_app
from saringaman.config import Settings
from saringaman.crypto import (
    AESKeyRing,
    EvidenceVault,
    export_ed25519_public_key_b64,
    load_ed25519_public_key,
    verify_audit_chain,
)
from saringaman.db import DatabaseRepository
from saringaman.detection import (
    AhoCorasickScanner,
    RepeatSenderTracker,
    run_deterministic_detection,
)
from saringaman.osint import (
    is_safe_public_ip,
    resolve_host_safely,
    run_passive_osint,
    validate_url_for_osint,
)
from saringaman.owner_signer import generate_owner_keypair, sign_digest_offline
from saringaman.privacy import redact_context_lines, redact_pii
from saringaman.queue_manager import UrgentPriorityQueue, route_case
from saringaman.security import hash_password, verify_password


class TestPrivacyAndRedaction(unittest.TestCase):
    def test_redacts_all_pii_types(self) -> None:
        raw = (
            "Hub @budi_99 di 0812-3456-7890 atau budi@sekolah.sch.id, "
            "NIK 3201234567890123, IP 203.0.113.10, "
            "link https://example.com/profile?token=secret123"
        )
        red = redact_pii(raw)
        self.assertNotIn("@budi_99", red)
        self.assertNotIn("0812-3456-7890", red)
        self.assertNotIn("budi@sekolah.sch.id", red)
        self.assertNotIn("3201234567890123", red)
        self.assertNotIn("203.0.113.10", red)
        self.assertNotIn("token=secret123", red)
        self.assertIn("[USER_REDACTED]", red)
        self.assertIn("[PHONE_REDACTED]", red)
        self.assertIn("[EMAIL_REDACTED]", red)
        self.assertIn("[NIK_REDACTED]", red)
        self.assertIn("[IP_REDACTED]", red)
        self.assertIn("[QUERY_REDACTED]", red)

    def test_redacts_context_lines(self) -> None:
        ctx = ["Chat dengan @andi_12", "Email a@b.co.id"]
        red = redact_context_lines(ctx)
        self.assertEqual(red, ["Chat dengan [USER_REDACTED]", "Email [EMAIL_REDACTED]"])


class TestDetectionEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.scanner = AhoCorasickScanner()

    def test_catches_leetspeak_zero_width_punctuation_and_repeats(self) -> None:
        self.assertIn("ledakin", self.scanner.search("Besok gue l3d4k1n sekolah"))
        self.assertIn("bom", self.scanner.search("Ada b.o.m di sini"))
        self.assertIn("bom", self.scanner.search("Pasang b\u200bom cepat"))
        self.assertIn("bom", self.scanner.search("Pasang booom di site A"))
        self.assertIn("gabung grup", self.scanner.search("ayo g4bung grup sekarang"))

    def test_avoids_substring_false_positives(self) -> None:
        # "bom" must not match inside "abominasi" or "pembombardiran"
        self.assertEqual(self.scanner.search("Itu perbuatan abominasi"), [])
        self.assertEqual(self.scanner.search("Halo selamat pagi teman-teman"), [])

    def test_repeat_sender_and_fast_path(self) -> None:
        tracker = RepeatSenderTracker(threshold=3, window_seconds=60)
        clean = run_deterministic_detection(
            self.scanner, "Piket kelas besok ya", "Piket kelas besok ya", "@ketua", tracker
        )
        self.assertTrue(clean.fast_path_unflagged)
        self.assertFalse(clean.should_invoke_ai)

        d1 = run_deterministic_detection(
            self.scanner, "cek t.me/abc", "cek t.me/abc", "@spammer", tracker
        )
        d2 = run_deterministic_detection(
            self.scanner, "cek t.me/def", "cek t.me/def", "@spammer", tracker
        )
        d3 = run_deterministic_detection(
            self.scanner, "cek t.me/ghi", "cek t.me/ghi", "@spammer", tracker
        )
        self.assertNotIn("REPEAT_SENDER_PATTERN", d1.override_signals)
        self.assertNotIn("REPEAT_SENDER_PATTERN", d2.override_signals)
        self.assertIn("REPEAT_SENDER_PATTERN", d3.override_signals)


class TestAIClassifier(unittest.TestCase):
    def test_unconfigured_fails_safe_without_fabricated_confidence(self) -> None:
        cfg = Settings(ai_api_key="")
        clf = ContextClassifier(cfg)
        res = clf.classify("ada bom", ["main valorant"], ["bom"])
        self.assertEqual(res.ai_flag, "AMBIGUOUS_CONTEXT")
        self.assertEqual(res.confidence, 0.0)
        self.assertEqual(res.provider, "unconfigured")

    def test_openai_compatible_valid_and_low_confidence_downgrade(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "category": "GAMING_OR_EDU",
                                        "confidence": 0.55,
                                        "reason": "Konteks gim kurang jelas",
                                        "trigger_phrases": ["bom"],
                                    }
                                )
                            }
                        }
                    ]
                },
            )

        cfg = Settings(ai_provider="openai", ai_api_key="test-key", ai_confidence_threshold=0.70)
        client = httpx.Client(transport=httpx.MockTransport(handler))
        clf = ContextClassifier(cfg, http_client=client)
        res = clf.classify("pasang bom", ["eco round"], ["bom"])
        self.assertEqual(res.raw_category, "GAMING_OR_EDU")
        self.assertEqual(res.ai_flag, "AMBIGUOUS_CONTEXT")
        self.assertTrue(res.low_confidence_downgraded)
        self.assertEqual(res.confidence, 0.55)
        self.assertEqual(res.provider, "openai")

    def test_gemini_provider_and_error_fallback(self) -> None:
        def ok_handler(request: httpx.Request) -> httpx.Response:
            self.assertIn("x-goog-api-key", request.headers)
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {
                                        "text": json.dumps(
                                            {
                                                "category": "SUPPORT_OR_RECRUITMENT",
                                                "confidence": 0.91,
                                                "reason": "Ajakan eksplisit ke kanal ekstremis",
                                                "trigger_phrases": ["gabung grup", "manifesto"],
                                            }
                                        )
                                    }
                                ]
                            }
                        }
                    ]
                },
            )

        cfg = Settings(ai_provider="gemini", ai_api_key="gem-test", ai_max_retries=0)
        clf_ok = ContextClassifier(cfg, http_client=httpx.Client(transport=httpx.MockTransport(ok_handler)))
        res = clf_ok.classify("manifesto & gabung grup", [], ["manifesto", "gabung grup"])
        self.assertEqual(res.ai_flag, "SUPPORT_OR_RECRUITMENT")
        self.assertEqual(res.confidence, 0.91)
        self.assertEqual(res.provider, "gemini")

        def err_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="server error")

        clf_err = ContextClassifier(cfg, http_client=httpx.Client(transport=httpx.MockTransport(err_handler)))
        res_err = clf_err.classify("manifesto", [], ["manifesto"])
        self.assertEqual(res_err.ai_flag, "AMBIGUOUS_CONTEXT")
        self.assertEqual(res_err.confidence, 0.0)
        self.assertEqual(res_err.provider, "gemini_error")


class TestQueueAndRouting(unittest.TestCase):
    def test_disguised_recruitment_override(self) -> None:
        dec = route_case(
            ai_flag="GAMING_OR_EDU",
            ai_confidence=0.95,
            matched_keywords=["bom"],
            override_signals=["EXTERNAL_INVITE_LINK"],
        )
        self.assertTrue(dec.override_applied)
        self.assertEqual(dec.effective_category, "AMBIGUOUS_CONTEXT")
        self.assertEqual(dec.routed_queue, "SPOTCHECK")

    def test_archive_and_random_audit_sampling(self) -> None:
        sampled = route_case(
            ai_flag="GAMING_OR_EDU",
            ai_confidence=0.92,
            matched_keywords=["bom"],
            override_signals=[],
            audit_sample_rate=0.075,
            rng_roll=0.02,
        )
        self.assertTrue(sampled.audit_sampled)
        self.assertEqual(sampled.routed_queue, "SPOTCHECK")

        archived = route_case(
            ai_flag="GAMING_OR_EDU",
            ai_confidence=0.92,
            matched_keywords=["bom"],
            override_signals=[],
            audit_sample_rate=0.075,
            rng_roll=0.50,
        )
        self.assertFalse(archived.audit_sampled)
        self.assertEqual(archived.routed_queue, "ARCHIVE")

    def test_max_heap_priority_order(self) -> None:
        pq = UrgentPriorityQueue()
        pq.push({"item_id": "A", "severity_score": 80, "created_at": "2026-01-01T00:00:01Z"})
        pq.push({"item_id": "B", "severity_score": 98, "created_at": "2026-01-01T00:00:02Z"})
        pq.push({"item_id": "C", "severity_score": 90, "created_at": "2026-01-01T00:00:00Z"})
        self.assertEqual(pq.pop_next()["item_id"], "B")
        self.assertEqual(pq.pop_next()["item_id"], "C")
        self.assertEqual(pq.pop_next()["item_id"], "A")


class TestCryptographyAndKeyRotation(unittest.TestCase):
    def test_aes_gcm_aad_and_rotation(self) -> None:
        ring = AESKeyRing(active_key_id="k1")
        kid1, n1, c1 = ring.encrypt_identity(
            item_id="CASE-1",
            raw_text="secret",
            source_url="https://example.com/1",
            sender_handle="@alice",
            email="alice@example.com",
            ip_addr="203.0.113.5",
        )
        kid1b, n1b, c1b = ring.encrypt_identity(
            item_id="CASE-1",
            raw_text="secret",
            source_url="https://example.com/1",
            sender_handle="@alice",
        )
        self.assertNotEqual(n1, n1b)  # unique 96-bit nonces
        self.assertNotEqual(c1, c1b)

        # Cross-item AAD transplant must fail
        with self.assertRaises(Exception):
            ring.decrypt_identity(
                item_id="CASE-2", key_id=kid1, nonce_b64=n1, ciphertext_b64=c1
            )

        # Rotate key and confirm old ciphertext still decrypts & re-encrypts
        ring.rotate("k2")
        dec = ring.decrypt_identity(
            item_id="CASE-1", key_id=kid1, nonce_b64=n1, ciphertext_b64=c1
        )
        self.assertEqual(dec["sender_handle"], "@alice")
        kid2, n2, c2 = ring.reencrypt_identity(
            item_id="CASE-1", old_key_id=kid1, nonce_b64=n1, ciphertext_b64=c1
        )
        self.assertEqual(kid2, "k2")
        dec2 = ring.decrypt_identity(
            item_id="CASE-1", key_id=kid2, nonce_b64=n2, ciphertext_b64=c2
        )
        self.assertEqual(dec2["captured_email"], "alice@example.com")

    def test_off_server_ed25519_tamper_and_decoy_tripwire(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            priv_path, pub_path, pub_b64 = generate_owner_keypair(tmp)
            decoy_priv = Ed25519PrivateKey.generate()
            decoy_pub_b64 = export_ed25519_public_key_b64(decoy_priv.public_key())
            untrusted_priv = Ed25519PrivateKey.generate()

            alerts = []
            ring = AESKeyRing(active_key_id="aes-v1")
            vault = EvidenceVault(
                keyring=ring,
                trusted_owner_pubkeys={"owner-v1": load_ed25519_public_key(pub_b64)},
                decoy_pubkeys={"decoy-v1": load_ed25519_public_key(decoy_pub_b64)},
                on_decoy_alert=lambda item_id, kid, dg: alerts.append((item_id, kid)),
            )
            kid, nb, cb = ring.encrypt_identity(
                item_id="CASE-900",
                raw_text="manifesto",
                source_url="https://example.com/900",
                sender_handle="@bad",
            )
            bundle = vault.prepare_unsigned_bundle(
                item_id="CASE-900",
                redacted_text="manifesto",
                ai_flag="SUPPORT_OR_RECRUITMENT",
                human_flag="TRUE_FLAG",
                override_signals=["CODED_EXTREMIST_TAG"],
                aes_key_id=kid,
                nonce_b64=nb,
                ciphertext_b64=cb,
            )
            # Case A: valid off-server signature
            valid_sig = sign_digest_offline(priv_path.read_bytes(), bundle["sha256_digest"])
            signed_ok = copy.deepcopy(bundle)
            signed_ok["signature_b64"] = valid_sig
            res_ok = vault.verify_bundle(signed_ok)
            self.assertTrue(res_ok.valid)
            self.assertEqual(res_ok.status, "VERIFIED_OK")

            # Case B: 1-byte tamper
            tampered_meta = copy.deepcopy(signed_ok["metadata"])
            tampered_meta["redacted_text"] += " "
            res_tamper = vault.verify_bundle(signed_ok, metadata_override=tampered_meta)
            self.assertFalse(res_tamper.valid)
            self.assertEqual(res_tamper.status, "FAILED_TAMPERING_DETECTED")

            # Case C: decoy honeytoken tripwire
            decoy_sig = base64.b64encode(
                decoy_priv.sign(bytes.fromhex(bundle["sha256_digest"]))
            ).decode("ascii")
            signed_decoy = copy.deepcopy(bundle)
            signed_decoy["signature_b64"] = decoy_sig
            res_decoy = vault.verify_bundle(signed_decoy)
            self.assertFalse(res_decoy.valid)
            self.assertTrue(res_decoy.decoy_compromised)
            self.assertEqual(res_decoy.status, "COMPROMISED_DECOY_USED")
            self.assertEqual(alerts, [("CASE-900", "decoy-v1")])

            # Untrusted random key rejected
            untrusted_sig = base64.b64encode(
                untrusted_priv.sign(bytes.fromhex(bundle["sha256_digest"]))
            ).decode("ascii")
            signed_bad = copy.deepcopy(bundle)
            signed_bad["signature_b64"] = untrusted_sig
            res_bad = vault.verify_bundle(signed_bad)
            self.assertFalse(res_bad.valid)
            self.assertEqual(res_bad.status, "FAILED_UNTRUSTED_SIGNATURE")

    def test_audit_chain_tamper_detection(self) -> None:
        db = DatabaseRepository("sqlite:///:memory:")
        db.append_audit_log(actor="u1", role="admin", action="A1", target_id="C1")
        db.append_audit_log(actor="u2", role="moderator", action="A2", target_id="C1")
        ok, failed, _ = db.verify_audit_log_chain()
        self.assertTrue(ok)
        self.assertIsNone(failed)

        entries = db.list_audit_logs()
        entries[0]["action"] = "TAMPERED"
        ok2, failed2, _ = verify_audit_chain(entries)
        self.assertFalse(ok2)
        self.assertEqual(failed2, 1)


class TestOSINTSecurity(unittest.TestCase):
    def test_blocks_internal_and_ssrf_targets(self) -> None:
        for bad_ip in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.5",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
        ]:
            ok, _ = is_safe_public_ip(bad_ip)
            self.assertFalse(ok, f"Expected {bad_ip} to be blocked")

        ok_pub, _ = is_safe_public_ip("8.8.8.8")
        self.assertTrue(ok_pub)

        for bad_url in [
            "http://localhost/admin",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/",
            "https://user:pass@example.com/",
            "https://example.com:8443/",
            "http://service.internal/",
        ]:
            ok, _, _ = validate_url_for_osint(bad_url)
            self.assertFalse(ok, f"Expected {bad_url} to be blocked")

    def test_dns_resolver_blocks_internal_resolution(self) -> None:
        fake_resolver = lambda host, port, type=0: [(2, 1, 6, "", ("127.0.0.1", 0))]
        res = resolve_host_safely("evil.example", resolver=fake_resolver)
        self.assertEqual(res["status"], "blocked_internal_resolution")
        self.assertEqual(res["public_ips"], [])

    def test_minimized_osint_does_not_leak_email_local_part(self) -> None:
        report = asyncio.run(
            run_passive_osint(
                handle="@suspect",
                email="secret.person@example.org",
                ip_addr="192.168.10.20",
                raw_text="visit http://169.254.169.254/meta and https://example.org/info",
                enable_external_lookups=False,
                enable_dns_resolution=False,
            )
        )
        serialized = json.dumps(report)
        self.assertNotIn("secret.person", serialized)
        self.assertNotIn("sherlock", serialized)
        self.assertNotIn("holehe", serialized)
        self.assertNotIn("gravatar", serialized)
        self.assertEqual(report["email_domain_intel"]["domain"], "example.org")
        self.assertEqual(report["ip_intel"]["status"], "blocked")
        self.assertEqual(report["url_intel"][0]["status"], "blocked")
        self.assertEqual(report["url_intel"][1]["domain"], "example.org")


class TestDatabasePersistence(unittest.TestCase):
    def test_sqlite_file_persistence_and_migrations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "test.db"
            url = f"sqlite:///{db_path}"

            db1 = DatabaseRepository(url)
            db1.upsert_user("mod1", hash_password("StrongPass123!"), "moderator")
            db1.insert_case(
                {
                    "item_id": "CASE-101",
                    "platform": "Discord",
                    "redacted_text": "test [USER_REDACTED]",
                    "context_lines": ["ctx"],
                    "matched_keywords": ["bom"],
                    "override_signals": [],
                    "ai_flag": "AMBIGUOUS_CONTEXT",
                    "ai_confidence": 0.5,
                    "ai_reason": "test",
                    "routed_queue": "SPOTCHECK",
                    "severity_score": 50,
                    "aes_key_id": "k1",
                    "nonce_b64": "AAAA",
                    "encrypted_identity_b64": "BBBB",
                }
            )
            db1.append_audit_log(actor="mod1", role="moderator", action="TEST", target_id="CASE-101")
            db1.close()

            # Reopen fresh instance — data must persist & migrations must be idempotent
            db2 = DatabaseRepository(url)
            self.assertEqual(db2.run_migrations(), [])
            loaded = db2.get_case("CASE-101")
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded["redacted_text"], "test [USER_REDACTED]")
            ok, _, _ = db2.verify_audit_log_chain()
            self.assertTrue(ok)
            db2.close()

    def test_postgres_migration_exists(self) -> None:
        pg_sql = Path("migrations/postgres/001_initial_schema.sql").read_text(encoding="utf-8")
        self.assertIn("CREATE TABLE IF NOT EXISTS cases", pg_sql)
        self.assertIn("CREATE TABLE IF NOT EXISTS audit_logs", pg_sql)
        self.assertIn("CREATE TABLE IF NOT EXISTS moderation_decisions", pg_sql)


class TestAPISecurityAndIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.owner_priv = Ed25519PrivateKey.generate()
        self.decoy_priv = Ed25519PrivateKey.generate()
        self.owner_pub_b64 = export_ed25519_public_key_b64(self.owner_priv.public_key())
        self.decoy_pub_b64 = export_ed25519_public_key_b64(self.decoy_priv.public_key())

        def fake_ai(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            prompt = body["messages"][1]["content"].lower()
            if "gabung grup" in prompt or "manifesto" in prompt:
                cat, conf, reason = "SUPPORT_OR_RECRUITMENT", 0.94, "Ajakan rekrutmen terdeteksi"
            elif "ujian" in prompt:
                cat, conf, reason = "EDGY_JOKE_OR_MEME", 0.89, "Hiperbola ujian"
            else:
                cat, conf, reason = "GAMING_OR_EDU", 0.92, "Konteks gim"
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "category": cat,
                                        "confidence": conf,
                                        "reason": reason,
                                        "trigger_phrases": ["test"],
                                    }
                                )
                            }
                        }
                    ]
                },
            )

        self.settings = Settings(
            database_url="sqlite:///:memory:",
            token_secret="unit-test-token-secret-32-bytes-min!",
            rate_limit_requests=100,
            rate_limit_window_seconds=60,
            trusted_owner_public_keys_env=f"owner-v1:{self.owner_pub_b64}",
            decoy_public_keys_env=f"decoy-v1:{self.decoy_pub_b64}",
            ai_provider="openai",
            ai_api_key="test-key",
            audit_sample_rate=0.075,
        )
        self.db = DatabaseRepository("sqlite:///:memory:")
        self.clf = ContextClassifier(
            self.settings, http_client=httpx.Client(transport=httpx.MockTransport(fake_ai))
        )
        self.app = create_app(
            settings=self.settings,
            db=self.db,
            ai_classifier=self.clf,
            bootstrap_users=[
                ("viewer1", "ViewerPass123!", "viewer"),
                ("ingestor1", "IngestPass123!", "ingestor"),
                ("mod1", "ModPass12345!", "moderator"),
                ("admin1", "AdminPass123!", "admin"),
            ],
        )
        self.client = TestClient(self.app)

    def _login(self, username: str, password: str) -> dict[str, str]:
        resp = self.client.post(
            "/api/auth/login", json={"username": username, "password": password}
        )
        self.assertEqual(resp.status_code, 200)
        token = resp.json()["access_token"]
        return {"Authorization": f"Bearer {token}"}

    def test_full_end_to_end_secure_flow(self) -> None:
        # 1. Security headers & auth enforcement
        h = self.client.get("/api/health")
        self.assertEqual(h.status_code, 200)
        self.assertEqual(h.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(h.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(self.client.get("/api/cases").status_code, 401)

        viewer_hdr = self._login("viewer1", "ViewerPass123!")
        ingestor_hdr = self._login("ingestor1", "IngestPass123!")
        mod_hdr = self._login("mod1", "ModPass12345!")
        admin_hdr = self._login("admin1", "AdminPass123!")

        # 2. RBAC: viewer cannot ingest or set verdict
        bad_ingest = self.client.post(
            "/api/ingest",
            headers=viewer_hdr,
            json={"raw_text": "hi", "source_url": "https://example.com", "handle": "@u"},
        )
        self.assertEqual(bad_ingest.status_code, 403)

        # 3. Input validation rejects non-http source URL
        bad_url = self.client.post(
            "/api/ingest",
            headers=ingestor_hdr,
            json={"raw_text": "hi", "source_url": "ftp://example.com", "handle": "@u"},
        )
        self.assertEqual(bad_url.status_code, 422)

        # 4. Clean message hits fast-path UNFLAGGED
        clean = self.client.post(
            "/api/ingest",
            headers=ingestor_hdr,
            json={
                "raw_text": "Besok ada rapat OSIS jam 3",
                "context_lines": ["Info sekolah"],
                "source_url": "https://example.com/1",
                "handle": "@osis_admin",
            },
        )
        self.assertEqual(clean.status_code, 201)
        self.assertEqual(clean.json()["routed_queue"], "UNFLAGGED")
        self.assertEqual(clean.json()["ai_provider"], "prefilter_skip")

        # 5. Threat message triggers AI, routes URGENT, hides identity/ciphertext/OSINT
        threat = self.client.post(
            "/api/ingest",
            headers=ingestor_hdr,
            json={
                "raw_text": "Cek manifesto & gabung grup https://t.me/fake_invite #tcc email rahasia@test.id",
                "context_lines": ["Chat dengan @target_user"],
                "source_url": "https://example.com/2",
                "handle": "@recruiter_x",
                "email": "rahasia@test.id",
                "ip_addr": "192.168.1.50",
            },
        )
        self.assertEqual(threat.status_code, 201)
        td = threat.json()
        self.assertEqual(td["routed_queue"], "URGENT")
        self.assertNotIn("encrypted_identity_b64", td)
        self.assertNotIn("unlocked_identity", td)
        self.assertNotIn("osint_enrichment", td)
        self.assertNotIn("rahasia@test.id", json.dumps(td))
        self.assertNotIn("@target_user", json.dumps(td))
        item_id = td["item_id"]

        # 6. Priority queue returns the urgent case
        nxt = self.client.get("/api/cases/urgent/next", headers=mod_hdr)
        self.assertEqual(nxt.status_code, 200)
        self.assertEqual(nxt.json()["case"]["item_id"], item_id)

        # 7. Identity vault locked before TRUE_FLAG
        self.assertEqual(
            self.client.get(f"/api/cases/{item_id}/identity", headers=admin_hdr).status_code,
            403,
        )

        # 8. Moderator marks TRUE_FLAG -> builds canonical bundle + minimized SSRF-safe OSINT
        verd = self.client.post(
            f"/api/cases/{item_id}/verdict",
            headers=mod_hdr,
            json={"verdict": "TRUE_FLAG", "note": "Verified threat"},
        )
        self.assertEqual(verd.status_code, 200)

        # Viewer/moderator cannot unlock identity; admin can
        self.assertEqual(
            self.client.get(f"/api/cases/{item_id}/identity", headers=mod_hdr).status_code,
            403,
        )
        ident = self.client.get(f"/api/cases/{item_id}/identity", headers=admin_hdr)
        self.assertEqual(ident.status_code, 200)
        self.assertEqual(ident.json()["identity"]["sender_handle"], "@recruiter_x")

        # Moderator can inspect minimized OSINT (blocked private IP, no local email)
        osint = self.client.get(f"/api/cases/{item_id}/osint", headers=mod_hdr)
        self.assertEqual(osint.status_code, 200)
        self.assertEqual(osint.json()["osint_enrichment"]["ip_intel"]["status"], "blocked")
        self.assertNotIn("rahasia", json.dumps(osint.json()))

        # 9. Off-server signature submission: valid owner key succeeds
        detail = self.client.get(f"/api/cases/{item_id}", headers=admin_hdr).json()
        digest_hex = detail["evidence_bundle"]["sha256_digest"]
        owner_sig = base64.b64encode(
            self.owner_priv.sign(bytes.fromhex(digest_hex))
        ).decode("ascii")
        sub = self.client.post(
            f"/api/cases/{item_id}/signature",
            headers=admin_hdr,
            json={"signature_b64": owner_sig},
        )
        self.assertEqual(sub.status_code, 200)
        self.assertTrue(sub.json()["valid"])
        self.assertEqual(sub.json()["status"], "VERIFIED_OK")

        # 10. 1-byte tamper verification fails WITHOUT mutating stored bundle
        tamp = self.client.post(
            f"/api/cases/{item_id}/verify",
            headers=viewer_hdr,
            json={"tamper_1_byte": True},
        )
        self.assertFalse(tamp.json()["valid"])
        self.assertEqual(tamp.json()["status"], "FAILED_TAMPERING_DETECTED")
        recheck = self.client.post(f"/api/cases/{item_id}/verify", headers=viewer_hdr)
        self.assertTrue(recheck.json()["valid"])

        # 11. Decoy signature triggers COMPROMISED_DECOY_USED audit alert
        decoy_sig = base64.b64encode(
            self.decoy_priv.sign(bytes.fromhex(digest_hex))
        ).decode("ascii")
        dec_sub = self.client.post(
            f"/api/cases/{item_id}/signature",
            headers=admin_hdr,
            json={"signature_b64": decoy_sig},
        )
        self.assertTrue(dec_sub.json()["decoy_compromised"])
        self.assertEqual(dec_sub.json()["status"], "COMPROMISED_DECOY_USED")

        # 12. Key rotation re-encrypts existing cases and keeps identity decryptable
        rot = self.client.post(
            "/api/admin/keys/rotate",
            headers=admin_hdr,
            json={"new_key_id": "aes-v2", "reencrypt_existing": True},
        )
        self.assertEqual(rot.status_code, 200)
        self.assertEqual(rot.json()["reencrypted_cases"], 2)
        ident_after = self.client.get(f"/api/cases/{item_id}/identity", headers=admin_hdr)
        self.assertEqual(ident_after.status_code, 200)
        self.assertEqual(ident_after.json()["identity"]["sender_handle"], "@recruiter_x")

        # 13. Hash-chained audit log is intact across the entire session
        audit = self.client.get("/api/audit/verify", headers=admin_hdr)
        self.assertEqual(audit.status_code, 200)
        self.assertTrue(audit.json()["valid"])

    def test_rate_limiting_triggers_429(self) -> None:
        self.app.state.rate_limiter.max_requests = 2
        hdr = self._login("viewer1", "ViewerPass123!")
        self.assertEqual(self.client.get("/api/cases", headers=hdr).status_code, 200)
        self.assertEqual(self.client.get("/api/cases", headers=hdr).status_code, 200)
        self.assertEqual(self.client.get("/api/cases", headers=hdr).status_code, 429)

    def test_password_hashing_scrypt(self) -> None:
        hashed = hash_password("MySecurePass!99")
        self.assertTrue(verify_password("MySecurePass!99", hashed))
        self.assertFalse(verify_password("WrongPass!99", hashed))


if __name__ == "__main__":
    unittest.main()
