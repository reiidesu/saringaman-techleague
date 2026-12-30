-- SaringAman Initial PostgreSQL Schema (Migration 001)
-- Compatible with PostgreSQL 14+ and Supabase

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'ingestor', 'moderator', 'admin', 'owner')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cases (
    item_id TEXT PRIMARY KEY,
    platform TEXT NOT NULL,
    redacted_text TEXT NOT NULL,
    context_lines JSONB NOT NULL DEFAULT '[]'::jsonb,
    matched_keywords JSONB NOT NULL DEFAULT '[]'::jsonb,
    override_signals JSONB NOT NULL DEFAULT '[]'::jsonb,
    ai_flag TEXT NOT NULL CHECK (
        ai_flag IN (
            'UNFLAGGED',
            'GAMING_OR_EDU',
            'EDGY_JOKE_OR_MEME',
            'AMBIGUOUS_CONTEXT',
            'SUPPORT_OR_RECRUITMENT'
        )
    ),
    ai_confidence DOUBLE PRECISION NOT NULL CHECK (ai_confidence >= 0.0 AND ai_confidence <= 1.0),
    ai_reason TEXT NOT NULL,
    ai_provider TEXT NOT NULL DEFAULT 'unconfigured',
    ai_trigger_phrases JSONB NOT NULL DEFAULT '[]'::jsonb,
    routed_queue TEXT NOT NULL CHECK (
        routed_queue IN ('UNFLAGGED', 'ARCHIVE', 'SPOTCHECK', 'URGENT')
    ),
    severity_score INTEGER NOT NULL DEFAULT 0 CHECK (severity_score >= 0 AND severity_score <= 100),
    audit_sampled BOOLEAN NOT NULL DEFAULT FALSE,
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
    reviewed_at TIMESTAMPTZ,
    moderator_note TEXT,
    osint_enrichment JSONB,
    evidence_bundle JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cases_queue_severity
    ON cases (routed_queue, severity_score DESC, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_cases_human_flag
    ON cases (human_flag);
CREATE INDEX IF NOT EXISTS idx_cases_aes_key_id
    ON cases (aes_key_id);

CREATE TABLE IF NOT EXISTS moderation_decisions (
    id BIGSERIAL PRIMARY KEY,
    item_id TEXT NOT NULL REFERENCES cases(item_id) ON DELETE CASCADE,
    moderator_username TEXT NOT NULL,
    previous_flag TEXT NOT NULL,
    new_flag TEXT NOT NULL,
    corrected_bucket TEXT,
    ai_flag_snapshot TEXT NOT NULL,
    ai_disagreement BOOLEAN NOT NULL DEFAULT FALSE,
    note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_moderation_decisions_item_id
    ON moderation_decisions (item_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
    seq BIGSERIAL PRIMARY KEY,
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL UNIQUE,
    timestamp TIMESTAMPTZ NOT NULL,
    actor TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    target_id TEXT,
    details JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_action
    ON audit_logs (action, seq DESC);
