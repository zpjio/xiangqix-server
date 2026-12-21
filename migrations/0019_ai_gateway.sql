-- AI Gateway: provider pool (encrypted keys), per-task model routing & budget caps, and token usage ledger.

CREATE TABLE IF NOT EXISTS ai_providers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL,
    api_key_enc TEXT NOT NULL DEFAULT '',
    api_key_hint TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    timeout_sec INT NOT NULL DEFAULT 20,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ai_task_routes (
    task_key TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    provider_id TEXT REFERENCES ai_providers(id) ON DELETE SET NULL,
    model_name TEXT NOT NULL DEFAULT '',
    fallback_provider_id TEXT REFERENCES ai_providers(id) ON DELETE SET NULL,
    fallback_model_name TEXT NOT NULL DEFAULT '',
    temperature DOUBLE PRECISION NOT NULL DEFAULT 0.2,
    max_tokens INT NOT NULL DEFAULT 512,
    input_price_per_1m_fen INT NOT NULL DEFAULT 0,
    output_price_per_1m_fen INT NOT NULL DEFAULT 0,
    daily_budget_fen INT NOT NULL DEFAULT 0,
    local_onnx_min_confidence SMALLINT NOT NULL DEFAULT 85,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO ai_task_routes (
    task_key, display_name, model_name, temperature, max_tokens,
    input_price_per_1m_fen, output_price_per_1m_fen, daily_budget_fen, local_onnx_min_confidence, enabled
)
VALUES
    ('vision_fallback', '拍照识谱（ONNX 优先 + VLM 兜底）', 'qwen-vl-max', 0.0, 512, 300, 900, 0, 85, TRUE),
    ('coach_explain', 'AI 教练局面讲解', 'deepseek-chat', 0.3, 400, 200, 800, 0, 85, FALSE),
    ('game_summary', '整局复盘总结', 'qwen-plus', 0.3, 800, 80, 200, 0, 85, FALSE)
ON CONFLICT (task_key) DO NOTHING;

CREATE TABLE IF NOT EXISTS ai_usage_logs (
    id BIGSERIAL PRIMARY KEY,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    task_key TEXT NOT NULL,
    engine_used TEXT NOT NULL,
    provider_id TEXT NOT NULL DEFAULT '',
    model_name TEXT NOT NULL DEFAULT '',
    prompt_tokens INT NOT NULL DEFAULT 0,
    completion_tokens INT NOT NULL DEFAULT 0,
    total_tokens INT NOT NULL DEFAULT 0,
    cost_fen DOUBLE PRECISION NOT NULL DEFAULT 0,
    latency_ms INT NOT NULL DEFAULT 0,
    cache_hit BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL,
    error_code TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ai_usage_logs_created_at
    ON ai_usage_logs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_ai_usage_logs_task_created
    ON ai_usage_logs (task_key, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_ai_usage_logs_user_created
    ON ai_usage_logs (user_id, created_at DESC)
    WHERE user_id IS NOT NULL;
