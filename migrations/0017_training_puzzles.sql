-- 0017_training_puzzles.sql
-- Unified cloud training puzzle catalog (tactic / endgame / blindfold / anti_trap / daily)
-- with monotonic version sequence for incremental delta sync & soft-delete tombstones.

CREATE SEQUENCE IF NOT EXISTS training_puzzles_version_seq AS BIGINT START WITH 1 INCREMENT BY 1;

CREATE TABLE IF NOT EXISTS training_puzzles (
    item_key            TEXT PRIMARY KEY,
    kind                TEXT NOT NULL CHECK (kind IN ('tactic', 'endgame', 'blindfold', 'anti_trap', 'daily')),
    title               TEXT NOT NULL,
    category            TEXT NOT NULL DEFAULT '',
    category_label      TEXT NOT NULL DEFAULT '',
    fen                 TEXT NOT NULL,
    solution_iccs       JSONB NOT NULL DEFAULT '[]'::jsonb,
    meta_json           JSONB NOT NULL DEFAULT '{}'::jsonb,
    min_client_version  TEXT,
    sort_order          INTEGER NOT NULL DEFAULT 0,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    version             BIGINT NOT NULL DEFAULT nextval('training_puzzles_version_seq'),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_training_puzzles_kind_version
    ON training_puzzles (kind, version);

CREATE INDEX IF NOT EXISTS idx_training_puzzles_version
    ON training_puzzles (version);
