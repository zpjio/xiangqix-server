-- User-submitted board recognition feedback samples for vision model iteration & post-fix notifications.

CREATE TABLE IF NOT EXISTS vision_feedback_samples (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    app_name TEXT NOT NULL DEFAULT '',
    image_sha256 TEXT NOT NULL,
    oss_key TEXT NOT NULL,
    image_bytes INT NOT NULL DEFAULT 0,
    predicted_fen TEXT NOT NULL DEFAULT '',
    corrected_fen TEXT NOT NULL DEFAULT '',
    orientation TEXT NOT NULL DEFAULT '',
    model_id TEXT NOT NULL DEFAULT '',
    confidence_pct SMALLINT,
    platform TEXT NOT NULL DEFAULT '',
    app_version TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    fixed_in_model_version TEXT,
    notified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_vision_feedback_created_at
    ON vision_feedback_samples (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_vision_feedback_status_app
    ON vision_feedback_samples (status, app_name);

CREATE INDEX IF NOT EXISTS idx_vision_feedback_user_created
    ON vision_feedback_samples (user_id, created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_vision_feedback_user_sha256
    ON vision_feedback_samples (user_id, image_sha256);
