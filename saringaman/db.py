"""Persistent database layer supporting PostgreSQL (production) and SQLite (local/test).

Includes SQL migration runner, transactional hash-chained audit logging,
moderation decision history, and live evaluation metrics.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .crypto import GENESIS_HASH, compute_audit_entry_hash, verify_audit_chain

_ROOT_DIR = Path(__file__).resolve().parent.parent
_PG_MIGRATIONS_DIR = _ROOT_DIR / "migrations" / "postgres"
_SQLITE_MIGRATIONS_DIR = _ROOT_DIR / "migrations" / "sqlite"

_JSON_FIELDS = (
    "context_lines",
    "matched_keywords",
    "override_signals",
    "ai_trigger_phrases",
    "osint_enrichment",
    "evidence_bundle",
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_sqlite_path(database_url: str) -> str:
    if database_url == "sqlite:///:memory:":
        return ":memory:"
    if database_url.startswith("sqlite:///"):
        return database_url[len("sqlite:///") :]
    if database_url.startswith("sqlite://"):
        return database_url[len("sqlite://") :]
    return database_url


class DatabaseRepository:
    """Unified repository for PostgreSQL (via psycopg v3) and SQLite."""

    def __init__(self, database_url: str):
        self.database_url = database_url
        self.is_postgres = database_url.startswith(("postgresql://", "postgres://"))
        self.backend_name = "postgresql" if self.is_postgres else "sqlite"
        self._lock = threading.RLock()
        self._sqlite_conn: Optional[sqlite3.Connection] = None

        if self.is_postgres:
            try:
                import psycopg  # type: ignore
                from psycopg.rows import dict_row  # type: ignore
            except ImportError as exc:
                raise RuntimeError(
                    "PostgreSQL DATABASE_URL configured, but 'psycopg' is not installed. "
                    "Install psycopg[binary]>=3.1."
                ) from exc
            self._psycopg = psycopg
            self._dict_row = dict_row
        else:
            path = _parse_sqlite_path(database_url)
            if path != ":memory:":
                Path(path).parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            self._sqlite_conn = conn

        self.run_migrations()

    def close(self) -> None:
        with self._lock:
            if self._sqlite_conn is not None:
                self._sqlite_conn.close()
                self._sqlite_conn = None

    def _pg_connect(self):
        return self._psycopg.connect(self.database_url, row_factory=self._dict_row)

    def run_migrations(self) -> List[str]:
        applied_now: List[str] = []
        migrations_dir = _PG_MIGRATIONS_DIR if self.is_postgres else _SQLITE_MIGRATIONS_DIR
        sql_files = sorted(migrations_dir.glob("*.sql"))

        if self.is_postgres:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        CREATE TABLE IF NOT EXISTS schema_migrations (
                            version TEXT PRIMARY KEY,
                            applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                        )
                        """
                    )
                    cur.execute("SELECT version FROM schema_migrations")
                    existing = {row["version"] for row in cur.fetchall()}
                    for sql_file in sql_files:
                        version = sql_file.stem
                        if version in existing:
                            continue
                        cur.execute(sql_file.read_text(encoding="utf-8"))
                        cur.execute(
                            "INSERT INTO schema_migrations (version) VALUES (%s)",
                            (version,),
                        )
                        applied_now.append(version)
                conn.commit()
        else:
            assert self._sqlite_conn is not None
            with self._lock:
                self._sqlite_conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version TEXT PRIMARY KEY,
                        applied_at TEXT NOT NULL
                    )
                    """
                )
                rows = self._sqlite_conn.execute(
                    "SELECT version FROM schema_migrations"
                ).fetchall()
                existing = {row["version"] for row in rows}
                for sql_file in sql_files:
                    version = sql_file.stem
                    if version in existing:
                        continue
                    self._sqlite_conn.executescript(sql_file.read_text(encoding="utf-8"))
                    self._sqlite_conn.execute(
                        "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                        (version, _utc_now_iso()),
                    )
                    applied_now.append(version)
        return applied_now

    # ------------------------------------------------------------------
    # Users
    # ------------------------------------------------------------------
    def upsert_user(self, username: str, password_hash: str, role: str) -> None:
        now = _utc_now_iso()
        if self.is_postgres:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO users (username, password_hash, role, is_active, created_at, updated_at)
                        VALUES (%s, %s, %s, TRUE, %s, %s)
                        ON CONFLICT (username) DO UPDATE SET
                            password_hash = EXCLUDED.password_hash,
                            role = EXCLUDED.role,
                            is_active = TRUE,
                            updated_at = EXCLUDED.updated_at
                        """,
                        (username, password_hash, role, now, now),
                    )
                conn.commit()
        else:
            assert self._sqlite_conn is not None
            with self._lock:
                self._sqlite_conn.execute(
                    """
                    INSERT INTO users (username, password_hash, role, is_active, created_at, updated_at)
                    VALUES (?, ?, ?, 1, ?, ?)
                    ON CONFLICT(username) DO UPDATE SET
                        password_hash = excluded.password_hash,
                        role = excluded.role,
                        is_active = 1,
                        updated_at = excluded.updated_at
                    """,
                    (username, password_hash, role, now, now),
                )

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        if self.is_postgres:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM users WHERE username = %s", (username,))
                    row = cur.fetchone()
                    return dict(row) if row else None
        assert self._sqlite_conn is not None
        with self._lock:
            row = self._sqlite_conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
            if not row:
                return None
            data = dict(row)
            data["is_active"] = bool(data["is_active"])
            return data

    def count_users(self) -> int:
        if self.is_postgres:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT COUNT(*) AS cnt FROM users")
                    return int(cur.fetchone()["cnt"])
        assert self._sqlite_conn is not None
        with self._lock:
            row = self._sqlite_conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"])

    # ------------------------------------------------------------------
    # Cases
    # ------------------------------------------------------------------
    @staticmethod
    def _deserialize_case(row: Any) -> Dict[str, Any]:
        data = dict(row)
        for field in _JSON_FIELDS:
            val = data.get(field)
            if isinstance(val, str):
                data[field] = json.loads(val)
        data["audit_sampled"] = bool(data.get("audit_sampled", False))
        return data

    def next_case_id(self) -> str:
        if self.is_postgres:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT COUNT(*) AS cnt FROM cases")
                    cnt = int(cur.fetchone()["cnt"])
        else:
            assert self._sqlite_conn is not None
            with self._lock:
                row = self._sqlite_conn.execute("SELECT COUNT(*) AS cnt FROM cases").fetchone()
                cnt = int(row["cnt"])
        return f"CASE-{101 + cnt}"

    def insert_case(self, case: Dict[str, Any]) -> Dict[str, Any]:
        now = case.get("created_at") or _utc_now_iso()
        updated = case.get("updated_at") or now
        record = {
            **case,
            "created_at": now,
            "updated_at": updated,
        }
        if self.is_postgres:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO cases (
                            item_id, platform, redacted_text, context_lines,
                            matched_keywords, override_signals, ai_flag, ai_confidence,
                            ai_reason, ai_provider, ai_trigger_phrases, routed_queue,
                            severity_score, audit_sampled, aes_key_id, nonce_b64,
                            encrypted_identity_b64, human_flag, human_corrected_bucket,
                            reviewed_by, reviewed_at, moderator_note, osint_enrichment,
                            evidence_bundle, created_at, updated_at
                        ) VALUES (
                            %s, %s, %s, %s::jsonb,
                            %s::jsonb, %s::jsonb, %s, %s,
                            %s, %s, %s::jsonb, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s, %s::jsonb,
                            %s::jsonb, %s, %s
                        )
                        """,
                        (
                            record["item_id"],
                            record["platform"],
                            record["redacted_text"],
                            json.dumps(record.get("context_lines", [])),
                            json.dumps(record.get("matched_keywords", [])),
                            json.dumps(record.get("override_signals", [])),
                            record["ai_flag"],
                            float(record["ai_confidence"]),
                            record["ai_reason"],
                            record.get("ai_provider", "unconfigured"),
                            json.dumps(record.get("ai_trigger_phrases", [])),
                            record["routed_queue"],
                            int(record.get("severity_score", 0)),
                            bool(record.get("audit_sampled", False)),
                            record["aes_key_id"],
                            record["nonce_b64"],
                            record["encrypted_identity_b64"],
                            record.get("human_flag", "PENDING"),
                            record.get("human_corrected_bucket"),
                            record.get("reviewed_by"),
                            record.get("reviewed_at"),
                            record.get("moderator_note"),
                            json.dumps(record["osint_enrichment"]) if record.get("osint_enrichment") is not None else None,
                            json.dumps(record["evidence_bundle"]) if record.get("evidence_bundle") is not None else None,
                            now,
                            updated,
                        ),
                    )
                conn.commit()
        else:
            assert self._sqlite_conn is not None
            with self._lock:
                self._sqlite_conn.execute(
                    """
                    INSERT INTO cases (
                        item_id, platform, redacted_text, context_lines,
                        matched_keywords, override_signals, ai_flag, ai_confidence,
                        ai_reason, ai_provider, ai_trigger_phrases, routed_queue,
                        severity_score, audit_sampled, aes_key_id, nonce_b64,
                        encrypted_identity_b64, human_flag, human_corrected_bucket,
                        reviewed_by, reviewed_at, moderator_note, osint_enrichment,
                        evidence_bundle, created_at, updated_at
                    ) VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                    )
                    """,
                    (
                        record["item_id"],
                        record["platform"],
                        record["redacted_text"],
                        json.dumps(record.get("context_lines", [])),
                        json.dumps(record.get("matched_keywords", [])),
                        json.dumps(record.get("override_signals", [])),
                        record["ai_flag"],
                        float(record["ai_confidence"]),
                        record["ai_reason"],
                        record.get("ai_provider", "unconfigured"),
                        json.dumps(record.get("ai_trigger_phrases", [])),
                        record["routed_queue"],
                        int(record.get("severity_score", 0)),
                        1 if record.get("audit_sampled", False) else 0,
                        record["aes_key_id"],
                        record["nonce_b64"],
                        record["encrypted_identity_b64"],
                        record.get("human_flag", "PENDING"),
                        record.get("human_corrected_bucket"),
                        record.get("reviewed_by"),
                        record.get("reviewed_at"),
                        record.get("moderator_note"),
                        json.dumps(record["osint_enrichment"]) if record.get("osint_enrichment") is not None else None,
                        json.dumps(record["evidence_bundle"]) if record.get("evidence_bundle") is not None else None,
                        now,
                        updated,
                    ),
                )
        return self.get_case(record["item_id"])  # type: ignore[return-value]

    def get_case(self, item_id: str) -> Optional[Dict[str, Any]]:
        if self.is_postgres:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM cases WHERE item_id = %s", (item_id,))
                    row = cur.fetchone()
                    return self._deserialize_case(row) if row else None
        assert self._sqlite_conn is not None
        with self._lock:
            row = self._sqlite_conn.execute(
                "SELECT * FROM cases WHERE item_id = ?", (item_id,)
            ).fetchone()
            return self._deserialize_case(row) if row else None

    def list_cases(
        self,
        *,
        queue: Optional[str] = None,
        human_flag: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        ph = "%s" if self.is_postgres else "?"
        if queue:
            clauses.append(f"routed_queue = {ph}")
            params.append(queue)
        if human_flag:
            clauses.append(f"human_flag = {ph}")
            params.append(human_flag)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT * FROM cases {where} "
            f"ORDER BY severity_score DESC, created_at ASC LIMIT {ph}"
        )
        params.append(limit)

        if self.is_postgres:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(sql, tuple(params))
                    return [self._deserialize_case(r) for r in cur.fetchall()]
        assert self._sqlite_conn is not None
        with self._lock:
            rows = self._sqlite_conn.execute(sql, tuple(params)).fetchall()
            return [self._deserialize_case(r) for r in rows]

    def update_case_verdict(
        self,
        *,
        item_id: str,
        human_flag: str,
        human_corrected_bucket: Optional[str],
        reviewed_by: str,
        moderator_note: Optional[str],
        osint_enrichment: Optional[Dict[str, Any]],
        evidence_bundle: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Atomically update a case verdict and append a moderation_decisions row."""
        now = _utc_now_iso()
        if self.is_postgres:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT human_flag, ai_flag FROM cases WHERE item_id = %s FOR UPDATE",
                        (item_id,),
                    )
                    existing = cur.fetchone()
                    if not existing:
                        raise KeyError(f"Case {item_id!r} not found")
                    prev_flag = existing["human_flag"]
                    ai_flag = existing["ai_flag"]
                    disagreement = human_flag == "FALSE_FLAG" or (
                        human_corrected_bucket is not None
                        and human_corrected_bucket != ai_flag
                    )
                    cur.execute(
                        """
                        UPDATE cases SET
                            human_flag = %s,
                            human_corrected_bucket = %s,
                            reviewed_by = %s,
                            reviewed_at = %s,
                            moderator_note = %s,
                            osint_enrichment = %s::jsonb,
                            evidence_bundle = %s::jsonb,
                            updated_at = %s
                        WHERE item_id = %s
                        """,
                        (
                            human_flag,
                            human_corrected_bucket,
                            reviewed_by,
                            now,
                            moderator_note,
                            json.dumps(osint_enrichment) if osint_enrichment is not None else None,
                            json.dumps(evidence_bundle) if evidence_bundle is not None else None,
                            now,
                            item_id,
                        ),
                    )
                    cur.execute(
                        """
                        INSERT INTO moderation_decisions (
                            item_id, moderator_username, previous_flag, new_flag,
                            corrected_bucket, ai_flag_snapshot, ai_disagreement, note, created_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            item_id,
                            reviewed_by,
                            prev_flag,
                            human_flag,
                            human_corrected_bucket,
                            ai_flag,
                            disagreement,
                            moderator_note,
                            now,
                        ),
                    )
                conn.commit()
        else:
            assert self._sqlite_conn is not None
            with self._lock:
                self._sqlite_conn.execute("BEGIN IMMEDIATE")
                try:
                    existing = self._sqlite_conn.execute(
                        "SELECT human_flag, ai_flag FROM cases WHERE item_id = ?",
                        (item_id,),
                    ).fetchone()
                    if not existing:
                        raise KeyError(f"Case {item_id!r} not found")
                    prev_flag = existing["human_flag"]
                    ai_flag = existing["ai_flag"]
                    disagreement = 1 if (
                        human_flag == "FALSE_FLAG"
                        or (
                            human_corrected_bucket is not None
                            and human_corrected_bucket != ai_flag
                        )
                    ) else 0
                    self._sqlite_conn.execute(
                        """
                        UPDATE cases SET
                            human_flag = ?,
                            human_corrected_bucket = ?,
                            reviewed_by = ?,
                            reviewed_at = ?,
                            moderator_note = ?,
                            osint_enrichment = ?,
                            evidence_bundle = ?,
                            updated_at = ?
                        WHERE item_id = ?
                        """,
                        (
                            human_flag,
                            human_corrected_bucket,
                            reviewed_by,
                            now,
                            moderator_note,
                            json.dumps(osint_enrichment) if osint_enrichment is not None else None,
                            json.dumps(evidence_bundle) if evidence_bundle is not None else None,
                            now,
                            item_id,
                        ),
                    )
                    self._sqlite_conn.execute(
                        """
                        INSERT INTO moderation_decisions (
                            item_id, moderator_username, previous_flag, new_flag,
                            corrected_bucket, ai_flag_snapshot, ai_disagreement, note, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            item_id,
                            reviewed_by,
                            prev_flag,
                            human_flag,
                            human_corrected_bucket,
                            ai_flag,
                            disagreement,
                            moderator_note,
                            now,
                        ),
                    )
                    self._sqlite_conn.execute("COMMIT")
                except Exception:
                    self._sqlite_conn.execute("ROLLBACK")
                    raise
        return self.get_case(item_id)  # type: ignore[return-value]

    def update_case_bundle(self, item_id: str, evidence_bundle: Dict[str, Any]) -> None:
        now = _utc_now_iso()
        if self.is_postgres:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE cases SET evidence_bundle = %s::jsonb, updated_at = %s WHERE item_id = %s",
                        (json.dumps(evidence_bundle), now, item_id),
                    )
                conn.commit()
        else:
            assert self._sqlite_conn is not None
            with self._lock:
                self._sqlite_conn.execute(
                    "UPDATE cases SET evidence_bundle = ?, updated_at = ? WHERE item_id = ?",
                    (json.dumps(evidence_bundle), now, item_id),
                )

    def update_case_ciphertext(
        self,
        item_id: str,
        *,
        aes_key_id: str,
        nonce_b64: str,
        encrypted_identity_b64: str,
    ) -> None:
        now = _utc_now_iso()
        if self.is_postgres:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE cases SET
                            aes_key_id = %s,
                            nonce_b64 = %s,
                            encrypted_identity_b64 = %s,
                            updated_at = %s
                        WHERE item_id = %s
                        """,
                        (aes_key_id, nonce_b64, encrypted_identity_b64, now, item_id),
                    )
                conn.commit()
        else:
            assert self._sqlite_conn is not None
            with self._lock:
                self._sqlite_conn.execute(
                    """
                    UPDATE cases SET
                        aes_key_id = ?,
                        nonce_b64 = ?,
                        encrypted_identity_b64 = ?,
                        updated_at = ?
                    WHERE item_id = ?
                    """,
                    (aes_key_id, nonce_b64, encrypted_identity_b64, now, item_id),
                )

    def list_moderation_decisions(self, item_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if self.is_postgres:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    if item_id:
                        cur.execute(
                            "SELECT * FROM moderation_decisions WHERE item_id = %s ORDER BY id DESC",
                            (item_id,),
                        )
                    else:
                        cur.execute("SELECT * FROM moderation_decisions ORDER BY id DESC LIMIT 100")
                    return [dict(r) for r in cur.fetchall()]
        assert self._sqlite_conn is not None
        with self._lock:
            if item_id:
                rows = self._sqlite_conn.execute(
                    "SELECT * FROM moderation_decisions WHERE item_id = ? ORDER BY id DESC",
                    (item_id,),
                ).fetchall()
            else:
                rows = self._sqlite_conn.execute(
                    "SELECT * FROM moderation_decisions ORDER BY id DESC LIMIT 100"
                ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["ai_disagreement"] = bool(d["ai_disagreement"])
                result.append(d)
            return result

    def recent_false_flag_examples(self, limit: int = 5) -> List[Dict[str, str]]:
        """Fetch recent human-corrected FALSE_FLAG examples for AI few-shot feedback."""
        cases = self.list_cases(human_flag="FALSE_FLAG", limit=limit)
        examples: List[Dict[str, str]] = []
        for c in cases:
            examples.append(
                {
                    "context": " | ".join(c.get("context_lines", [])[:3]),
                    "text": c["redacted_text"],
                    "ai_flag": c["ai_flag"],
                    "human_bucket": c.get("human_corrected_bucket") or "EDGY_JOKE_OR_MEME",
                }
            )
        return examples

    # ------------------------------------------------------------------
    # Hash-Chained Audit Log
    # ------------------------------------------------------------------
    def append_audit_log(
        self,
        *,
        actor: str,
        role: str,
        action: str,
        target_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Atomically append a SHA-256 hash-chained audit entry."""
        now = _utc_now_iso()
        payload_details = details or {}

        if self.is_postgres:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("LOCK TABLE audit_logs IN EXCLUSIVE MODE")
                    cur.execute(
                        "SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1"
                    )
                    last = cur.fetchone()
                    next_seq = (int(last["seq"]) + 1) if last else 1
                    prev_hash = last["entry_hash"] if last else GENESIS_HASH
                    entry_hash = compute_audit_entry_hash(
                        seq=next_seq,
                        prev_hash=prev_hash,
                        timestamp=now,
                        actor=actor,
                        role=role,
                        action=action,
                        target_id=target_id,
                        details=payload_details,
                    )
                    cur.execute(
                        """
                        INSERT INTO audit_logs (seq, prev_hash, entry_hash, timestamp, actor, role, action, target_id, details)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                        """,
                        (
                            next_seq,
                            prev_hash,
                            entry_hash,
                            now,
                            actor,
                            role,
                            action,
                            target_id,
                            json.dumps(payload_details),
                        ),
                    )
                conn.commit()
        else:
            assert self._sqlite_conn is not None
            with self._lock:
                self._sqlite_conn.execute("BEGIN IMMEDIATE")
                try:
                    last = self._sqlite_conn.execute(
                        "SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1"
                    ).fetchone()
                    next_seq = (int(last["seq"]) + 1) if last else 1
                    prev_hash = last["entry_hash"] if last else GENESIS_HASH
                    entry_hash = compute_audit_entry_hash(
                        seq=next_seq,
                        prev_hash=prev_hash,
                        timestamp=now,
                        actor=actor,
                        role=role,
                        action=action,
                        target_id=target_id,
                        details=payload_details,
                    )
                    self._sqlite_conn.execute(
                        """
                        INSERT INTO audit_logs (seq, prev_hash, entry_hash, timestamp, actor, role, action, target_id, details)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            next_seq,
                            prev_hash,
                            entry_hash,
                            now,
                            actor,
                            role,
                            action,
                            target_id,
                            json.dumps(payload_details),
                        ),
                    )
                    self._sqlite_conn.execute("COMMIT")
                except Exception:
                    self._sqlite_conn.execute("ROLLBACK")
                    raise

        return {
            "seq": next_seq,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "timestamp": now,
            "actor": actor,
            "role": role,
            "action": action,
            "target_id": target_id,
            "details": payload_details,
        }

    def list_audit_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        if self.is_postgres:
            with self._pg_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT * FROM audit_logs ORDER BY seq ASC LIMIT %s", (limit,)
                    )
                    rows = [dict(r) for r in cur.fetchall()]
        else:
            assert self._sqlite_conn is not None
            with self._lock:
                rows = [
                    dict(r)
                    for r in self._sqlite_conn.execute(
                        "SELECT * FROM audit_logs ORDER BY seq ASC LIMIT ?", (limit,)
                    ).fetchall()
                ]
        for row in rows:
            if isinstance(row.get("details"), str):
                row["details"] = json.loads(row["details"])
        return rows

    def verify_audit_log_chain(self) -> Tuple[bool, Optional[int], str]:
        entries = self.list_audit_logs(limit=100_000)
        return verify_audit_chain(entries)

    # ------------------------------------------------------------------
    # Metrics
    # ------------------------------------------------------------------
    def compute_metrics(self) -> Dict[str, Any]:
        cases = self.list_cases(limit=10_000)
        total = len(cases)
        unflagged = sum(1 for c in cases if c["routed_queue"] == "UNFLAGGED")
        urgent = sum(1 for c in cases if c["routed_queue"] == "URGENT")
        spotcheck = sum(1 for c in cases if c["routed_queue"] == "SPOTCHECK")
        archive = sum(1 for c in cases if c["routed_queue"] == "ARCHIVE")
        audit_sampled = sum(1 for c in cases if c.get("audit_sampled"))
        reviewed = [c for c in cases if c["human_flag"] != "PENDING"]
        mistakes = [c for c in reviewed if c["human_flag"] == "FALSE_FLAG"]
        ai_mistake_rate = (
            round((len(mistakes) / len(reviewed)) * 100.0, 2) if reviewed else 0.0
        )
        prefilter_reduction = (
            round((unflagged / total) * 100.0, 2) if total else 0.0
        )
        return {
            "total_ingested": total,
            "total_flagged": total - unflagged,
            "prefilter_unflagged": unflagged,
            "prefilter_reduction_rate_pct": prefilter_reduction,
            "queue_counts": {
                "URGENT": urgent,
                "SPOTCHECK": spotcheck,
                "ARCHIVE": archive,
                "UNFLAGGED": unflagged,
            },
            "audit_sampled_count": audit_sampled,
            "reviewed_count": len(reviewed),
            "false_flag_count": len(mistakes),
            "ai_mistake_rate_pct": ai_mistake_rate,
        }
