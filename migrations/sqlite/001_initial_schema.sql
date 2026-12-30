-- SaringAman Initial SQLite Schema (Migration 001 - local dev / testing fallback)

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'ingestor', 'moderator', 'admin', 'owner')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cases (
    item_id TEXT PRIMARY KEY,
    platform TEXT NOT NULL,
    redacted_text TEXT NOT NULL,
    context_lines TEXT NOT NULL DEFAULT '[]',
    matched_keywords TEXT NOT NULL DEFAULT '[]',
    override_signals TEXT NOT NULL DEFAULT '[]',
    ai_flag TEXT NOT NULL CHECK (
        ai_flag IN (
            'UNFLAGGED',
            'GAMING_OR_EDU',
            'EDGY_JOKE_OR_MEME',
            'AMBIGUOUS_CONTEXT',
            'SUPPORT_OR_RECRUITMENT'
        )
    ),
    ai_confidence REAL NOT NULL CHECK (ai_confidence >= 0.0 AND ai_confidence <= 1.0),
    ai_reason TEXT NOT NULL,
    ai_provider TEXT NOT NULL DEFAULT 'unconfigured',
    ai_trigger_phrases TEXT NOT NULL DEFAULT '[]',
    routed_queue TEXT NOT NULL CHECK (
        routed_queue IN ('UNFLAGGED', 'ARCHIVE', 'SPOTCHECK', 'URGENT')
    ),
    severity_score INTEGER NOT NULL DEFAULT 0 CHECK (severity_score >= 0 AND severity_score <= 100),
    audit_sampled INTEGER NOT NULL DEFAULT 0,
    aes_key_id TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    encrypted_identity_b64 TEXT NOT NULL,
    human_flag TEXT NOT NULL DEFAULT 'PENDING' CHECK (
        human_flag IN ('PENDING', 'TRUE_FLAG', 'FALSE_FLAG')
    ),
    human_corrected_bucket TEXT CHECK (
        human_corrected_bucket IS NULL OR human_corrected_bucket IN (
            'GAMING_OR_EDU',
            'EDGY_JOKE_OR_MEME',
            'AMBIGUOUS_CONTEXT',
            'SUPPORT_OR_RECRUITMENT'
        )
    ),
    reviewed_by TEXT REFERENCES users(username) ON DELETE SET NULL,
    reviewed_at TEXT,
    moderator_note TEXT,
    osint_enrichment TEXT,
    evidence_bundle TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cases_queue_severity
    ON cases (routed_queue, severity_score DESC, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_cases_human_flag
    ON cases (human_flag);

CREATE TABLE IF NOT EXISTS moderation_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id TEXT NOT NULL REFERENCES cases(item_id) ON DELETE CASCADE,
    moderator_username TEXT NOT NULL,
    previous_flag TEXT NOT NULL,
    new_flag TEXT NOT NULL,
    corrected_bucket TEXT,
    ai_flag_snapshot TEXT NOT NULL,
    ai_disagreement INTEGER NOT NULL DEFAULT 0,
    note TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_moderation_decisions_item_id
    ON moderation_decisions (item_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    target_id TEXT,
    details TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_action
    ON audit_logs (action, seq DESC);
