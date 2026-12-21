-- 0018_training_tier_and_pack_access.sql
-- Free/Pro access tiering & thematic pack grouping for cloud training puzzles and content packs.

ALTER TABLE training_puzzles
    ADD COLUMN IF NOT EXISTS access_tier TEXT NOT NULL DEFAULT 'free'
        CHECK (access_tier IN ('free', 'pro')),
    ADD COLUMN IF NOT EXISTS pack_tag TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_training_puzzles_kind_tier_version
    ON training_puzzles (kind, access_tier, version);

ALTER TABLE IF EXISTS content_packs
    ADD COLUMN IF NOT EXISTS access_tier TEXT NOT NULL DEFAULT 'free'
        CHECK (access_tier IN ('free', 'pro'));
