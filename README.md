# SaringAman v2.0

Hybrid content safety triage and cryptographic evidence system implementing the architecture from *PROPOSAL TEKNIS SOFTWARE DEVELOPMENT* (Tech League 2026/2027 — GDGoC IPB University).

## Architecture Overview

1. **UU PDP PII Redaction (`saringaman/privacy.py`)** — Redacts emails, Indonesian/international phone numbers, 16-digit NIK, IPv4 addresses, URL query tokens, and `@mentions` from both the message and surrounding context lines before AI invocation or API display. Role-scoped sanitizers prevent raw identity, ciphertext, or OSINT from leaking through list/ingest responses.
2. **Normalized Aho-Corasick Detection (`saringaman/detection.py`)** — Normalizes zero-width characters, leetspeak, obfuscated separators, repeated letters, and single-letter splits with word-boundary filtering to reduce false positives (e.g., `bom` inside `abominasi`). Clean messages skip AI (`UNFLAGGED`). Tracks repeat-sender patterns using SHA-256 sender keys.
3. **Real AI Context Classifier (`saringaman/ai_classifier.py`)** — Uses `httpx` to call an OpenAI-compatible or Gemini REST API with strict JSON schema validation, confidence thresholding (`< 0.70` downgraded to `AMBIGUOUS_CONTEXT`), and recent `FALSE_FLAG` human corrections as few-shot examples. Never fabricates confidence scores: when unconfigured or unreachable, it fails safe to `AMBIGUOUS_CONTEXT` (`confidence=0.0`).
4. **Moderation Queue (`saringaman/queue_manager.py`)** — Deterministic disguised-recruitment override forces `GAMING_OR_EDU`/`EDGY_JOKE_OR_MEME` with override signals to `AMBIGUOUS_CONTEXT` (`SPOTCHECK`). High-confidence `GAMING_OR_EDU` without overrides routes to `ARCHIVE` with configurable 5–10% random audit sampling (default `7.5%`). `SUPPORT_OR_RECRUITMENT` routes to `URGENT` backed by a `heapq` Max-Heap priority queue ordered by severity score.
5. **Cryptographic Vault (`saringaman/crypto.py`, `saringaman/owner_signer.py`)** —
   - **AES-256-GCM Keyring**: random 96-bit nonces per record, AAD binding (`saringaman:v2.0:<item_id>:<key_id>`), and versioned key rotation with re-encryption.
   - **Off-Server Ed25519 Signing**: the server stores **only public keys**. The owner signs SHA-256 digests locally via `python -m saringaman.owner_signer`.
   - **Decoy Honeytoken Tripwire**: signatures made with registered decoy keys trigger `COMPROMISED_DECOY_USED` and record a critical audit alert.
   - **Hash-Chained Audit Log**: every security and moderation event is SHA-256 chained (`prev_hash` + canonical JSON).
6. **SSRF-Hardened Passive OSINT (`saringaman/osint.py`)** — Runs only after human `TRUE_FLAG`. Blocks internal/private/loopback/link-local/reserved/CGNAT/IPv4-mapped IPv6 targets, disables redirects, caps response bytes, minimizes collected data (domain only, no MD5 Gravatar / CLI enumeration commands), and keeps outbound lookups opt-in (`SARINGAMAN_ENABLE_EXTERNAL_OSINT=false` by default).
7. **Database Persistence (`saringaman/db.py`, `migrations/`)** — Supports PostgreSQL/Supabase (`postgresql://...` via `psycopg`) and SQLite (`sqlite:///...`) with versioned SQL migrations, transactional verdict + decision logging, and persistent hash-chained audit logs.
8. **API Security (`saringaman/security.py`, `saringaman/app.py`)** — `scrypt` password hashing, HMAC-SHA256 signed bearer tokens, RBAC (`viewer`, `ingestor`, `moderator`, `admin`, `owner`), sliding-window rate limiting, strict Pydantic validation, and security response headers.

## Quick Start

```bash
# 1. Generate off-server owner Ed25519 keypair (KEEP PRIVATE KEY OFF-SERVER!)
python3 -m saringaman.owner_signer keygen --out-dir ./owner_keys

# 2. Run the end-to-end proof of concept
python3 proof_of_concept.py

# 3. Run the automated test suite
python3 -m unittest discover -s tests -v

# 4. Run the FastAPI server
uvicorn app:app --reload
```

## Signing a Case Digest Off-Server

```bash
python3 -m saringaman.owner_signer sign \
  --key ./owner_keys/owner_ed25519.pem \
  --digest <64_char_sha256_digest_hex>
```

Submit the returned base64 signature to `POST /api/cases/{item_id}/signature`.

## Honest Limitations

- Post-capture cryptographic proofs guarantee integrity after SaringAman receives content, not the authenticity of screenshots altered before upload.
- Long-term quantum threat mitigation (Grover on symmetric keys, Shor on Ed25519) will require future migration to post-quantum signatures (e.g., ML-DSA).
- In environments without a running PostgreSQL server or `psycopg` installed, the test suite and local server run against the SQLite backend (`migrations/sqlite/001_initial_schema.sql`). PostgreSQL schema/migration files are provided in `migrations/postgres/001_initial_schema.sql` and wired into `DatabaseRepository`.
