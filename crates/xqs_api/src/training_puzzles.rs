//! Unified cloud training puzzle catalog routes (`/v1/content/training-puzzles` & `/v1/admin/content/training-puzzles/*`).

use axum::extract::{Path, Query, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use utoipa::ToSchema;
use xq_sync_proto::ProblemDetails;

use crate::error::ApiError;
use crate::jwt::sha256_hex;
use crate::state::AppState;
use crate::xiangqi_validate::{build_board_preview, validate_training_puzzle};

const VALID_KINDS: &[&str] = &["tactic", "endgame", "blindfold", "anti_trap", "daily"];
const VALID_TIERS: &[&str] = &["free", "pro"];

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrainingPuzzleDto {
    pub item_key: String,
    pub kind: String,
    pub title: String,
    pub category: String,
    pub category_label: String,
    pub fen: String,
    pub solution_iccs: Vec<String>,
    pub meta: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_client_version: Option<String>,
    pub access_tier: String,
    pub pack_tag: String,
    pub sort_order: i32,
    pub is_active: bool,
    pub version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrainingPuzzleCatalogResponse {
    pub version: i64,
    pub items: Vec<TrainingPuzzleDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrainingPuzzleQuery {
    pub kind: Option<String>,
    pub since_version: Option<i64>,
    pub client_version: Option<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpsertTrainingPuzzleRequest {
    pub item_key: String,
    pub kind: String,
    pub title: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub category_label: String,
    pub fen: String,
    #[serde(default)]
    pub solution_iccs: Vec<String>,
    #[serde(default = "default_meta_obj")]
    pub meta: Value,
    #[serde(default = "default_free_tier")]
    pub access_tier: String,
    #[serde(default)]
    pub pack_tag: String,
    pub min_client_version: Option<String>,
    #[serde(default)]
    pub sort_order: i32,
    #[serde(default = "default_true")]
    pub is_active: bool,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BatchImportTrainingPuzzlesRequest {
    pub items: Vec<UpsertTrainingPuzzleRequest>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BatchImportTrainingPuzzlesResponse {
    pub imported: usize,
    pub latest_version: i64,
}

fn default_true() -> bool {
    true
}

fn default_free_tier() -> String {
    "free".to_string()
}

fn default_meta_obj() -> Value {
    Value::Object(serde_json::Map::new())
}

fn parse_semver_tuple(v: &str) -> Option<(u32, u32, u32)> {
    let cleaned = v.trim().trim_start_matches('v');
    let mut parts = cleaned.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts
        .next()
        .unwrap_or("0")
        .split('-')
        .next()
        .unwrap_or("0")
        .parse()
        .ok()?;
    Some((major, minor, patch))
}

fn client_meets_min_version(client: Option<&str>, min_required: Option<&str>) -> bool {
    let Some(min_req) = min_required.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let Some(cli) = client.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    match (parse_semver_tuple(cli), parse_semver_tuple(min_req)) {
        (Some(c), Some(m)) => c >= m,
        _ => true,
    }
}

fn extract_client_ip(headers: &HeaderMap) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff
            .split(',')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return first.to_string();
        }
    }
    if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let trimmed = xri.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown".to_string()
}

async fn require_admin_auth(state: &AppState, headers: &HeaderMap) -> Result<String, ApiError> {
    let ip = extract_client_ip(headers);
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::trim)
        .or_else(|| {
            headers
                .get("x-admin-token")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
        })
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::unauthorized("admin_auth_required", "需要管理员身份认证"))?;

    if token.starts_with("adm_") {
        let sess_key = format!("admin:sess:{}", sha256_hex(token));
        let exists = state
            .ephemeral
            .get(&sess_key)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
            .is_some();
        if exists {
            return Ok(ip);
        }
        return Err(ApiError::unauthorized(
            "admin_session_expired",
            "管理端会话已过期",
        ));
    }

    if let Some(configured) = state.config.admin_token.as_deref() {
        if !configured.is_empty() && sha256_hex(token) == sha256_hex(configured) {
            return Ok(ip);
        }
    }

    Err(ApiError::unauthorized(
        "invalid_admin_token",
        "管理员令牌无效",
    ))
}

fn validate_upsert_request(
    req: &UpsertTrainingPuzzleRequest,
) -> Result<(), (&'static str, String)> {
    let key = req.item_key.trim();
    if key.is_empty() || key.len() > 96 {
        return Err((
            "invalid_item_key",
            "itemKey 长度需在 1..=96 之间".to_string(),
        ));
    }
    if !VALID_KINDS.contains(&req.kind.as_str()) {
        return Err((
            "invalid_kind",
            "kind 必须为 tactic / endgame / blindfold / anti_trap / daily 之一".to_string(),
        ));
    }
    if req.title.trim().is_empty() || req.title.chars().count() > 120 {
        return Err(("invalid_title", "title 不能为空且不超过 120 字".to_string()));
    }
    if !VALID_TIERS.contains(&req.access_tier.as_str()) {
        return Err((
            "invalid_access_tier",
            "accessTier 必须为 free 或 pro".to_string(),
        ));
    }
    if req.is_active {
        validate_training_puzzle(&req.fen, &req.solution_iccs)
            .map_err(|msg| ("illegal_xiangqi_puzzle", msg))?;
    }
    Ok(())
}

fn row_to_dto(row: &sqlx::postgres::PgRow) -> Result<TrainingPuzzleDto, ApiError> {
    let sol_val: Value = row
        .try_get("solution_iccs")
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let solution_iccs: Vec<String> = serde_json::from_value(sol_val).unwrap_or_default();
    let meta: Value = row
        .try_get("meta_json")
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(TrainingPuzzleDto {
        item_key: row
            .try_get("item_key")
            .map_err(|e| ApiError::internal(e.to_string()))?,
        kind: row
            .try_get("kind")
            .map_err(|e| ApiError::internal(e.to_string()))?,
        title: row
            .try_get("title")
            .map_err(|e| ApiError::internal(e.to_string()))?,
        category: row
            .try_get("category")
            .map_err(|e| ApiError::internal(e.to_string()))?,
        category_label: row
            .try_get("category_label")
            .map_err(|e| ApiError::internal(e.to_string()))?,
        fen: row
            .try_get("fen")
            .map_err(|e| ApiError::internal(e.to_string()))?,
        solution_iccs,
        meta,
        access_tier: row
            .try_get("access_tier")
            .map_err(|e| ApiError::internal(e.to_string()))?,
        pack_tag: row
            .try_get("pack_tag")
            .map_err(|e| ApiError::internal(e.to_string()))?,
        min_client_version: row
            .try_get("min_client_version")
            .map_err(|e| ApiError::internal(e.to_string()))?,
        sort_order: row
            .try_get("sort_order")
            .map_err(|e| ApiError::internal(e.to_string()))?,
        is_active: row
            .try_get("is_active")
            .map_err(|e| ApiError::internal(e.to_string()))?,
        version: row
            .try_get("version")
            .map_err(|e| ApiError::internal(e.to_string()))?,
    })
}

#[utoipa::path(
    get,
    path = "/v1/content/training-puzzles",
    tag = "Content",
    responses(
        (status = 200, description = "Incremental cloud training puzzle catalog", body = TrainingPuzzleCatalogResponse),
        (status = 304, description = "Catalog unchanged (ETag matched)")
    )
)]
pub async fn list_training_puzzles(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<TrainingPuzzleQuery>,
) -> Result<Response, ApiError> {
    let kind_filter = match query
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(k) if VALID_KINDS.contains(&k) => Some(k.to_string()),
        Some(_) => {
            return Err(ApiError::bad_request(
                "invalid_kind",
                "kind 必须为 tactic / endgame / blindfold / anti_trap / daily",
            ))
        }
        None => None,
    };
    let since_version = query.since_version.unwrap_or(0).max(0);

    let max_version: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(version), 0) FROM training_puzzles WHERE ($1::text IS NULL OR kind = $1)",
    )
    .bind(kind_filter.as_deref())
    .fetch_one(&state.db)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;

    let etag_val = format!(
        "W/\"tp-{}-v{}-s{}\"",
        kind_filter.as_deref().unwrap_or("all"),
        max_version,
        since_version
    );
    if headers
        .get(IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|inm| inm.trim() == etag_val)
    {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        if let Ok(hv) = HeaderValue::from_str(&etag_val) {
            resp.headers_mut().insert(ETAG, hv);
        }
        return Ok(resp);
    }

    let rows = sqlx::query(
        r#"
        SELECT item_key, kind, title, category, category_label, fen, solution_iccs, meta_json,
               access_tier, pack_tag, min_client_version, sort_order, is_active, version
        FROM training_puzzles
        WHERE ($1::text IS NULL OR kind = $1)
          AND version > $2
          AND ($2 > 0 OR is_active = TRUE)
        ORDER BY sort_order ASC, version ASC
        LIMIT 500
        "#,
    )
    .bind(kind_filter.as_deref())
    .bind(since_version)
    .fetch_all(&state.db)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;

    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        let dto = row_to_dto(row)?;
        if client_meets_min_version(
            query.client_version.as_deref(),
            dto.min_client_version.as_deref(),
        ) {
            items.push(dto);
        }
    }

    let mut resp = Json(TrainingPuzzleCatalogResponse {
        version: max_version,
        items,
    })
    .into_response();
    if let Ok(hv) = HeaderValue::from_str(&etag_val) {
        resp.headers_mut().insert(ETAG, hv);
    }
    resp.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );
    Ok(resp)
}

#[utoipa::path(
    get,
    path = "/v1/admin/content/training-puzzles",
    tag = "Admin",
    responses(
        (status = 200, description = "Admin list of all training puzzles", body = TrainingPuzzleCatalogResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn admin_list_training_puzzles(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<TrainingPuzzleQuery>,
) -> Result<Json<TrainingPuzzleCatalogResponse>, ApiError> {
    require_admin_auth(&state, &headers).await?;
    let kind_filter = query
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let rows = sqlx::query(
        r#"
        SELECT item_key, kind, title, category, category_label, fen, solution_iccs, meta_json,
               access_tier, pack_tag, min_client_version, sort_order, is_active, version
        FROM training_puzzles
        WHERE ($1::text IS NULL OR kind = $1)
        ORDER BY kind ASC, sort_order ASC, version DESC
        LIMIT 1000
        "#,
    )
    .bind(kind_filter)
    .fetch_all(&state.db)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;

    let mut items = Vec::with_capacity(rows.len());
    let mut max_ver = 0i64;
    for row in &rows {
        let dto = row_to_dto(row)?;
        max_ver = max_ver.max(dto.version);
        items.push(dto);
    }
    Ok(Json(TrainingPuzzleCatalogResponse {
        version: max_ver,
        items,
    }))
}

#[utoipa::path(
    post,
    path = "/v1/admin/content/training-puzzles",
    tag = "Admin",
    request_body = UpsertTrainingPuzzleRequest,
    responses(
        (status = 200, description = "Upserted training puzzle", body = TrainingPuzzleDto),
        (status = 400, description = "Illegal FEN or move sequence", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn admin_upsert_training_puzzle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpsertTrainingPuzzleRequest>,
) -> Result<Json<TrainingPuzzleDto>, ApiError> {
    let ip = require_admin_auth(&state, &headers).await?;
    validate_upsert_request(&req).map_err(|(code, msg)| ApiError::bad_request(code, msg))?;

    let sol_json =
        serde_json::to_value(&req.solution_iccs).map_err(|e| ApiError::internal(e.to_string()))?;
    let row = sqlx::query(
        r#"
        INSERT INTO training_puzzles (
            item_key, kind, title, category, category_label, fen, solution_iccs,
            meta_json, access_tier, pack_tag, min_client_version, sort_order, is_active, version, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, nextval('training_puzzles_version_seq'), NOW())
        ON CONFLICT (item_key) DO UPDATE SET
            kind = EXCLUDED.kind,
            title = EXCLUDED.title,
            category = EXCLUDED.category,
            category_label = EXCLUDED.category_label,
            fen = EXCLUDED.fen,
            solution_iccs = EXCLUDED.solution_iccs,
            meta_json = EXCLUDED.meta_json,
            access_tier = EXCLUDED.access_tier,
            pack_tag = EXCLUDED.pack_tag,
            min_client_version = EXCLUDED.min_client_version,
            sort_order = EXCLUDED.sort_order,
            is_active = EXCLUDED.is_active,
            version = nextval('training_puzzles_version_seq'),
            updated_at = NOW()
        RETURNING item_key, kind, title, category, category_label, fen, solution_iccs, meta_json,
                  access_tier, pack_tag, min_client_version, sort_order, is_active, version
        "#,
    )
    .bind(req.item_key.trim())
    .bind(req.kind.trim())
    .bind(req.title.trim())
    .bind(req.category.trim())
    .bind(req.category_label.trim())
    .bind(req.fen.trim())
    .bind(sol_json)
    .bind(&req.meta)
    .bind(req.access_tier.trim())
    .bind(req.pack_tag.trim())
    .bind(req.min_client_version.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(req.sort_order)
    .bind(req.is_active)
    .fetch_one(&state.db)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;

    let dto = row_to_dto(&row)?;
    crate::routes::admin::write_audit_log(
        &state.db,
        None,
        "admin",
        "content.training_puzzle_upserted",
        &ip,
        json!({
            "itemKey": dto.item_key,
            "kind": dto.kind,
            "title": dto.title,
            "accessTier": dto.access_tier,
            "isActive": dto.is_active,
        }),
    )
    .await;
    Ok(Json(dto))
}

#[utoipa::path(
    post,
    path = "/v1/admin/content/training-puzzles/import",
    tag = "Admin",
    request_body = BatchImportTrainingPuzzlesRequest,
    responses(
        (status = 200, description = "Batch imported training puzzles", body = BatchImportTrainingPuzzlesResponse),
        (status = 400, description = "Validation failed on one or more puzzles", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn admin_import_training_puzzles(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BatchImportTrainingPuzzlesRequest>,
) -> Result<Json<BatchImportTrainingPuzzlesResponse>, ApiError> {
    let ip = require_admin_auth(&state, &headers).await?;
    if req.items.is_empty() || req.items.len() > 200 {
        return Err(ApiError::bad_request(
            "invalid_batch_size",
            "单次导入题量需在 1..=200 之间",
        ));
    }
    for (idx, item) in req.items.iter().enumerate() {
        validate_upsert_request(item).map_err(|(code, msg)| {
            ApiError::bad_request(
                code,
                format!("第 {} 题（{}）校验失败：{}", idx + 1, item.item_key, msg),
            )
        })?;
    }

    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let mut latest_version = 0i64;
    for item in &req.items {
        let sol_json = serde_json::to_value(&item.solution_iccs)
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let ver: i64 = sqlx::query_scalar(
            r#"
            INSERT INTO training_puzzles (
                item_key, kind, title, category, category_label, fen, solution_iccs,
                meta_json, access_tier, pack_tag, min_client_version, sort_order, is_active, version, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, nextval('training_puzzles_version_seq'), NOW())
            ON CONFLICT (item_key) DO UPDATE SET
                kind = EXCLUDED.kind,
                title = EXCLUDED.title,
                category = EXCLUDED.category,
                category_label = EXCLUDED.category_label,
                fen = EXCLUDED.fen,
                solution_iccs = EXCLUDED.solution_iccs,
                meta_json = EXCLUDED.meta_json,
                access_tier = EXCLUDED.access_tier,
                pack_tag = EXCLUDED.pack_tag,
                min_client_version = EXCLUDED.min_client_version,
                sort_order = EXCLUDED.sort_order,
                is_active = EXCLUDED.is_active,
                version = nextval('training_puzzles_version_seq'),
                updated_at = NOW()
            RETURNING version
            "#,
        )
        .bind(item.item_key.trim())
        .bind(item.kind.trim())
        .bind(item.title.trim())
        .bind(item.category.trim())
        .bind(item.category_label.trim())
        .bind(item.fen.trim())
        .bind(sol_json)
        .bind(&item.meta)
        .bind(item.access_tier.trim())
        .bind(item.pack_tag.trim())
        .bind(item.min_client_version.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .bind(item.sort_order)
        .bind(item.is_active)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
        latest_version = latest_version.max(ver);
    }
    tx.commit()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    crate::routes::admin::write_audit_log(
        &state.db,
        None,
        "admin",
        "content.training_puzzles_imported",
        &ip,
        json!({
            "imported": req.items.len(),
            "latestVersion": latest_version,
        }),
    )
    .await;

    Ok(Json(BatchImportTrainingPuzzlesResponse {
        imported: req.items.len(),
        latest_version,
    }))
}

#[derive(Debug, Deserialize)]
pub struct DeleteTrainingPuzzleQuery {
    pub hard: Option<bool>,
}

#[utoipa::path(
    delete,
    path = "/v1/admin/content/training-puzzles/{item_key}",
    tag = "Admin",
    params(
        ("item_key" = String, Path, description = "Training puzzle item key"),
        ("hard" = Option<bool>, Query, description = "Physical hard delete when true; defaults to soft-delete tombstone")
    ),
    responses(
        (status = 204, description = "Deleted or soft-deleted training puzzle"),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Item not found", body = ProblemDetails)
    )
)]
pub async fn admin_delete_training_puzzle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(item_key): Path<String>,
    Query(query): Query<DeleteTrainingPuzzleQuery>,
) -> Result<StatusCode, ApiError> {
    let ip = require_admin_auth(&state, &headers).await?;
    let hard = query.hard.unwrap_or(false);
    let trimmed_key = item_key.trim();

    let title: Option<String> = if hard {
        sqlx::query_scalar("DELETE FROM training_puzzles WHERE item_key = $1 RETURNING title")
            .bind(trimmed_key)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
    } else {
        sqlx::query_scalar(
            r#"
            UPDATE training_puzzles
            SET is_active = FALSE,
                version = nextval('training_puzzles_version_seq'),
                updated_at = NOW()
            WHERE item_key = $1
            RETURNING title
            "#,
        )
        .bind(trimmed_key)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
    };

    let Some(title) = title else {
        return Err(ApiError::not_found(
            "training_puzzle_not_found",
            "未找到指定训练题",
        ));
    };

    crate::routes::admin::write_audit_log(
        &state.db,
        None,
        "admin",
        if hard {
            "content.training_puzzle_deleted"
        } else {
            "content.training_puzzle_deactivated"
        },
        &ip,
        json!({
            "itemKey": trimmed_key,
            "title": title,
            "hard": hard,
        }),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrainingPuzzlePreviewItem {
    pub item_key: String,
    pub title: String,
    pub kind: String,
    pub access_tier: String,
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub side_to_move: Option<String>,
    pub piece_count: usize,
    pub board_rows: Vec<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BatchPreviewTrainingPuzzlesResponse {
    pub total: usize,
    pub valid_count: usize,
    pub invalid_count: usize,
    pub results: Vec<TrainingPuzzlePreviewItem>,
}

#[utoipa::path(
    post,
    path = "/v1/admin/content/training-puzzles/preview",
    tag = "Admin",
    request_body = BatchImportTrainingPuzzlesRequest,
    responses(
        (status = 200, description = "Dry-run FEN & move validation with 9x10 board preview", body = BatchPreviewTrainingPuzzlesResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails)
    )
)]
pub async fn admin_preview_training_puzzles(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BatchImportTrainingPuzzlesRequest>,
) -> Result<Json<BatchPreviewTrainingPuzzlesResponse>, ApiError> {
    require_admin_auth(&state, &headers).await?;
    if req.items.is_empty() || req.items.len() > 200 {
        return Err(ApiError::bad_request(
            "invalid_batch_size",
            "单次预览题量需在 1..=200 之间",
        ));
    }
    let mut results = Vec::with_capacity(req.items.len());
    let mut valid_count = 0usize;
    for item in &req.items {
        let preview = build_board_preview(&item.fen).ok();
        let validation = validate_upsert_request(item);
        let (valid, error) = match validation {
            Ok(()) => {
                valid_count += 1;
                (true, None)
            }
            Err((_, msg)) => (false, Some(msg)),
        };
        results.push(TrainingPuzzlePreviewItem {
            item_key: item.item_key.clone(),
            title: item.title.clone(),
            kind: item.kind.clone(),
            access_tier: item.access_tier.clone(),
            valid,
            error,
            side_to_move: preview.as_ref().map(|p| p.side_to_move.to_string()),
            piece_count: preview.as_ref().map(|p| p.piece_count).unwrap_or(0),
            board_rows: preview.map(|p| p.rows).unwrap_or_default(),
        });
    }
    let total = results.len();
    Ok(Json(BatchPreviewTrainingPuzzlesResponse {
        total,
        valid_count,
        invalid_count: total - valid_count,
        results,
    }))
}

/// Self-contained Admin UI for training puzzle dry-run board preview, Free/Pro tiering, and import.
pub async fn admin_training_puzzles_console() -> Response {
    let html = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>象棋X · 云端题库校验预览与分级运营台</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", sans-serif; background:#141210; color:#efe8dc; margin:0; padding:24px; }
  h1 { font-size:20px; margin:0 0 12px; color:#f3d28a; }
  .bar { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:14px; }
  input, textarea, select, button { background:#221f1b; color:#efe8dc; border:1px solid #3c352d; border-radius:8px; padding:8px 10px; font-size:13px; }
  button { cursor:pointer; background:#9e2a2b; border-color:#b83b3c; font-weight:600; }
  button.sec { background:#2d2822; border-color:#4b4238; }
  textarea { width:100%; min-height:150px; font-family:ui-monospace, monospace; box-sizing:border-box; }
  .grid { display:grid; grid-template-columns: repeat(auto-fill, minmax(310px, 1fr)); gap:14px; margin-top:16px; }
  .card { background:#1d1a16; border:1px solid #352e27; border-radius:12px; padding:12px; }
  .ok { color:#6ee7b7; } .err { color:#fca5a5; }
  .badge { display:inline-block; padding:2px 7px; border-radius:999px; font-size:11px; margin-left:6px; background:#2e2820; }
  .badge.pro { background:#78350f; color:#fde68a; }
  .board { display:grid; grid-template-columns:repeat(9, 26px); gap:2px; background:#d8bc8c; padding:6px; border-radius:6px; width:max-content; margin-top:8px; }
  .cell { width:26px; height:26px; display:flex; align-items:center; justify-content:center; font-size:13px; font-weight:700; border-radius:50%; }
  .red { background:#faf3e3; color:#b91c1c; border:1px solid #b91c1c; }
  .blk { background:#292524; color:#fef3c7; border:1px solid #78716c; }
</style>
</head>
<body>
  <h1>象棋X · 云端题库导入预览与 Free/Pro 分级台</h1>
  <div class="bar">
    <input id="tok" type="password" placeholder="管理员 Token / adm_ 会话令牌" style="min-width:280px" />
    <button class="sec" onclick="previewBatch()">校验并预览棋盘</button>
    <button onclick="importBatch()">确认入库上线</button>
    <button class="sec" onclick="loadList()">刷新线上题库</button>
  </div>
  <textarea id="jsonInput">[
  {
    "itemKey": "tactic-cloud-demo-1",
    "kind": "tactic",
    "title": "高兵铁门栓（云端示例）",
    "category": "rook",
    "categoryLabel": "车杀体系",
    "accessTier": "free",
    "packTag": "经典杀法进阶",
    "fen": "3k5/4a4/3P5/9/2R6/9/9/4C4/9/4K4 w - - 0 1",
    "solutionIccs": ["c5c9"],
    "meta": { "mnemonic": "中炮镇中钉铁栓，重车肋道沉底斩。", "drillHint": "七路车沉底绝杀。" }
  }
]</textarea>
  <div id="status" style="margin-top:10px;font-size:13px;"></div>
  <div id="previewGrid" class="grid"></div>
<script>
const MAP = {K:'帥',A:'仕',B:'相',N:'傌',R:'俥',C:'炮',P:'兵',k:'將',a:'士',b:'象',n:'馬',r:'車',c:'砲',p:'卒'};
function headers() {
  const t = document.getElementById('tok').value.trim();
  return { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + t };
}
function renderBoard(rows) {
  if (!rows || !rows.length) return '';
  let html = '<div class="board">';
  for (const r of rows) {
    for (const ch of r) {
      if (ch === '.') html += '<div class="cell"></div>';
      else {
        const cls = ch === ch.toUpperCase() ? 'red' : 'blk';
        html += '<div class="cell ' + cls + '">' + (MAP[ch] || ch) + '</div>';
      }
    }
  }
  return html + '</div>';
}
async function previewBatch() {
  const items = JSON.parse(document.getElementById('jsonInput').value);
  const res = await fetch('/v1/admin/content/training-puzzles/preview', { method:'POST', headers:headers(), body:JSON.stringify({items}) });
  const data = await res.json();
  if (!res.ok) { document.getElementById('status').innerHTML = '<span class="err">' + (data.detail || JSON.stringify(data)) + '</span>'; return; }
  document.getElementById('status').innerHTML = '共 ' + data.total + ' 题：<span class="ok">合法 ' + data.validCount + '</span> / <span class="err">非法 ' + data.invalidCount + '</span>';
  document.getElementById('previewGrid').innerHTML = data.results.map(r =>
    '<div class="card"><div><b>' + r.title + '</b><span class="badge ' + (r.accessTier==='pro'?'pro':'') + '">' + r.accessTier.toUpperCase() + '</span></div>' +
    '<div style="font-size:12px;opacity:.8">' + r.itemKey + ' · ' + r.kind + '</div>' +
    '<div class="' + (r.valid?'ok':'err') + '" style="margin-top:6px;font-size:12px">' + (r.valid ? '✅ 局面与着法合法' : '❌ ' + r.error) + '</div>' +
    renderBoard(r.boardRows) + '</div>'
  ).join('');
}
async function importBatch() {
  const items = JSON.parse(document.getElementById('jsonInput').value);
  const res = await fetch('/v1/admin/content/training-puzzles/import', { method:'POST', headers:headers(), body:JSON.stringify({items}) });
  const data = await res.json();
  document.getElementById('status').innerHTML = res.ok
    ? '<span class="ok">已成功入库 ' + data.imported + ' 题（最新版本 v' + data.latestVersion + '）</span>'
    : '<span class="err">入库失败：' + (data.detail || JSON.stringify(data)) + '</span>';
}
async function loadList() {
  const res = await fetch('/v1/admin/content/training-puzzles', { headers:headers() });
  const data = await res.json();
  if (!res.ok) { document.getElementById('status').innerHTML = '<span class="err">' + (data.detail || '鉴权失败') + '</span>'; return; }
  document.getElementById('status').innerHTML = '当前线上题库 v' + data.version + '，共 ' + data.items.length + ' 题';
}
</script>
</body>
</html>"#;
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response()
}
