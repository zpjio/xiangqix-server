//! Unified cloud training puzzle catalog routes (`/v1/content/training-puzzles` & `/v1/admin/content/training-puzzles/*`).

use axum::extract::{Path, Query, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use utoipa::ToSchema;
use xq_sync_proto::ProblemDetails;

use crate::error::ApiError;
use crate::jwt::sha256_hex;
use crate::state::AppState;
use crate::xiangqi_validate::validate_training_puzzle;

const VALID_KINDS: &[&str] = &["tactic", "endgame", "blindfold", "anti_trap", "daily"];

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

async fn require_admin_auth(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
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
            return Ok(());
        }
        return Err(ApiError::unauthorized(
            "admin_session_expired",
            "管理端会话已过期",
        ));
    }

    if let Some(configured) = state.config.admin_token.as_deref() {
        if !configured.is_empty() && sha256_hex(token) == sha256_hex(configured) {
            return Ok(());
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
               min_client_version, sort_order, is_active, version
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
               min_client_version, sort_order, is_active, version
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
    require_admin_auth(&state, &headers).await?;
    validate_upsert_request(&req).map_err(|(code, msg)| ApiError::bad_request(code, msg))?;

    let sol_json =
        serde_json::to_value(&req.solution_iccs).map_err(|e| ApiError::internal(e.to_string()))?;
    let row = sqlx::query(
        r#"
        INSERT INTO training_puzzles (
            item_key, kind, title, category, category_label, fen, solution_iccs,
            meta_json, min_client_version, sort_order, is_active, version, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, nextval('training_puzzles_version_seq'), NOW())
        ON CONFLICT (item_key) DO UPDATE SET
            kind = EXCLUDED.kind,
            title = EXCLUDED.title,
            category = EXCLUDED.category,
            category_label = EXCLUDED.category_label,
            fen = EXCLUDED.fen,
            solution_iccs = EXCLUDED.solution_iccs,
            meta_json = EXCLUDED.meta_json,
            min_client_version = EXCLUDED.min_client_version,
            sort_order = EXCLUDED.sort_order,
            is_active = EXCLUDED.is_active,
            version = nextval('training_puzzles_version_seq'),
            updated_at = NOW()
        RETURNING item_key, kind, title, category, category_label, fen, solution_iccs, meta_json,
                  min_client_version, sort_order, is_active, version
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
    .bind(req.min_client_version.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(req.sort_order)
    .bind(req.is_active)
    .fetch_one(&state.db)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;

    Ok(Json(row_to_dto(&row)?))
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
    require_admin_auth(&state, &headers).await?;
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
                meta_json, min_client_version, sort_order, is_active, version, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, nextval('training_puzzles_version_seq'), NOW())
            ON CONFLICT (item_key) DO UPDATE SET
                kind = EXCLUDED.kind,
                title = EXCLUDED.title,
                category = EXCLUDED.category,
                category_label = EXCLUDED.category_label,
                fen = EXCLUDED.fen,
                solution_iccs = EXCLUDED.solution_iccs,
                meta_json = EXCLUDED.meta_json,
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

    Ok(Json(BatchImportTrainingPuzzlesResponse {
        imported: req.items.len(),
        latest_version,
    }))
}

#[utoipa::path(
    delete,
    path = "/v1/admin/content/training-puzzles/{item_key}",
    tag = "Admin",
    responses(
        (status = 204, description = "Soft-deleted training puzzle tombstone recorded"),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Item not found", body = ProblemDetails)
    )
)]
pub async fn admin_delete_training_puzzle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(item_key): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_admin_auth(&state, &headers).await?;
    let res = sqlx::query(
        r#"
        UPDATE training_puzzles
        SET is_active = FALSE,
            version = nextval('training_puzzles_version_seq'),
            updated_at = NOW()
        WHERE item_key = $1
        "#,
    )
    .bind(item_key.trim())
    .execute(&state.db)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;

    if res.rows_affected() == 0 {
        return Err(ApiError::not_found(
            "training_puzzle_not_found",
            "未找到指定训练题",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}
