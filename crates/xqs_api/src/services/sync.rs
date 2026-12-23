//! Transactional delta sync push, incremental pull (`full` / `summary`), and on-demand record fetch.

use chrono::Utc;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;
use xq_sync_proto::{
    canonical_json, resolve, validate_entity_id, Decision, EntityType, Mutation, MutationOp,
    MutationResult, MutationStatus, PullMode, PullResponse, PushRequest, PushResponse,
    ResolveContext, StoredState, SyncRecord, DEFAULT_PULL_LIMIT, MAX_MUTATIONS_PER_PUSH,
    MAX_PULL_LIMIT, PROTOCOL_VERSION,
};

use crate::error::ApiError;
use crate::services::entitlements::{count_active_games, load_effective_entitlement};

pub async fn push_mutations(
    pool: &PgPool,
    user_id: Uuid,
    req: PushRequest,
) -> Result<PushResponse, ApiError> {
    let device_id = req.device_id.trim();
    validate_entity_id(device_id).map_err(|msg| ApiError::bad_request("invalid_device_id", msg))?;

    if req.mutations.len() > MAX_MUTATIONS_PER_PUSH {
        return Err(ApiError::bad_request(
            "too_many_mutations",
            format!(
                "push batch has {} mutations, max is {MAX_MUTATIONS_PER_PUSH}",
                req.mutations.len()
            ),
        ));
    }

    let now = Utc::now();
    let now_ms = now.timestamp_millis();

    let mut tx = pool.begin().await?;
    let user_row = sqlx::query("SELECT sync_seq, status FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("user_not_found", "user does not exist"))?;

    let status: String = user_row.get("status");
    if status != "active" {
        return Err(ApiError::forbidden(
            "account_disabled",
            format!("account is in '{status}' state"),
        ));
    }

    let initial_seq: i64 = user_row.get("sync_seq");
    let mut current_seq = initial_seq;

    let entitlement = load_effective_entitlement(&mut tx, user_id, now).await?;
    let mut active_games = count_active_games(&mut *tx, user_id).await?;
    let mut results = Vec::with_capacity(req.mutations.len());

    for mutation in &req.mutations {
        // 1. Idempotency check via sync_mutation_log.
        if let Some(prev_val) = sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT result FROM sync_mutation_log WHERE user_id = $1 AND mutation_id = $2",
        )
        .bind(user_id)
        .bind(mutation.mutation_id)
        .fetch_optional(&mut *tx)
        .await?
        {
            if let Ok(prev_res) = serde_json::from_value::<MutationResult>(prev_val) {
                results.push(prev_res);
                continue;
            }
        }

        // 1b. Do not duplicate shared cloud content packs / built-in catalog items into per-user sync_records.
        // Return Superseded(server_version=0, record=None) so legacy clients clear their local dirty flag
        // without triggering retry loops or consuming per-user game quota.
        if is_system_content_pack_mutation(mutation) {
            results.push(MutationResult {
                mutation_id: mutation.mutation_id,
                entity_type: mutation.entity_type,
                entity_id: mutation.entity_id.clone(),
                status: MutationStatus::Superseded,
                server_version: Some(0),
                record: None,
                conflict_record: None,
                existing_entity_id: None,
                dropped_fields: Vec::new(),
                error_code: None,
                error_detail: None,
            });
            continue;
        }

        // 2. Load current server state for (user_id, entity_type, entity_id).
        let current =
            load_stored_state(&mut tx, user_id, mutation.entity_type, &mutation.entity_id).await?;

        // 3. When creating a new game, check for an existing active game with identical fingerprint.
        let existing_by_fingerprint = if current.is_none()
            && mutation.entity_type == EntityType::Game
            && mutation.op == MutationOp::Upsert
        {
            let fp = mutation
                .payload
                .as_ref()
                .and_then(|p| p.get("fingerprint"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match fp {
                Some(fp_str) => load_by_fingerprint(&mut tx, user_id, fp_str).await?,
                None => None,
            }
        } else {
            None
        };

        let ctx = ResolveContext {
            server_now_ms: now_ms,
            device_id: device_id.to_string(),
            allow_review_sync: entitlement.features.sync_review,
            existing_by_fingerprint,
        };

        let outcome = match resolve(current.as_ref(), mutation, &ctx) {
            Err(policy_err) => MutationResult {
                mutation_id: mutation.mutation_id,
                entity_type: mutation.entity_type,
                entity_id: mutation.entity_id.clone(),
                status: MutationStatus::Rejected,
                server_version: None,
                record: None,
                conflict_record: None,
                existing_entity_id: None,
                dropped_fields: Vec::new(),
                error_code: Some(policy_err.code().to_string()),
                error_detail: Some(policy_err.to_string()),
            },
            Ok(Decision::Apply {
                deleted,
                effective_updated_at,
                payload,
                payload_hash,
                fingerprint,
                dropped_fields,
            }) => {
                let adds_new_active_game = mutation.entity_type == EntityType::Game
                    && !deleted
                    && current.as_ref().is_none_or(|c| c.deleted);
                let removes_active_game = mutation.entity_type == EntityType::Game
                    && deleted
                    && current.as_ref().is_some_and(|c| !c.deleted);

                if adds_new_active_game {
                    if let Err(q_err) =
                        xqs_domain::check_game_quota(active_games, 1, &entitlement.features)
                    {
                        results.push(MutationResult {
                            mutation_id: mutation.mutation_id,
                            entity_type: mutation.entity_type,
                            entity_id: mutation.entity_id.clone(),
                            status: MutationStatus::Rejected,
                            server_version: None,
                            record: None,
                            conflict_record: None,
                            existing_entity_id: None,
                            dropped_fields: Vec::new(),
                            error_code: Some(q_err.code().to_string()),
                            error_detail: Some(q_err.to_string()),
                        });
                        continue;
                    }
                }

                current_seq += 1;
                let rec = upsert_sync_record(
                    &mut tx,
                    user_id,
                    mutation.entity_type,
                    &mutation.entity_id,
                    current_seq,
                    deleted,
                    effective_updated_at,
                    device_id,
                    payload,
                    payload_hash,
                    fingerprint,
                )
                .await?;

                if adds_new_active_game {
                    active_games = active_games.saturating_add(1);
                } else if removes_active_game {
                    active_games = active_games.saturating_sub(1);
                }

                MutationResult {
                    mutation_id: mutation.mutation_id,
                    entity_type: mutation.entity_type,
                    entity_id: mutation.entity_id.clone(),
                    status: MutationStatus::Applied,
                    server_version: Some(current_seq),
                    record: Some(rec),
                    conflict_record: None,
                    existing_entity_id: None,
                    dropped_fields,
                    error_code: None,
                    error_detail: None,
                }
            }
            Ok(Decision::Merge {
                effective_updated_at,
                payload,
                payload_hash,
                dropped_fields,
            }) => {
                current_seq += 1;
                let rec = upsert_sync_record(
                    &mut tx,
                    user_id,
                    mutation.entity_type,
                    &mutation.entity_id,
                    current_seq,
                    false,
                    effective_updated_at,
                    device_id,
                    Some(payload),
                    Some(payload_hash),
                    None,
                )
                .await?;

                MutationResult {
                    mutation_id: mutation.mutation_id,
                    entity_type: mutation.entity_type,
                    entity_id: mutation.entity_id.clone(),
                    status: MutationStatus::Merged,
                    server_version: Some(current_seq),
                    record: Some(rec),
                    conflict_record: None,
                    existing_entity_id: None,
                    dropped_fields,
                    error_code: None,
                    error_detail: None,
                }
            }
            Ok(Decision::ConflictCopy {
                copy_entity_id,
                conflict_of: _,
                effective_updated_at,
                copy_payload,
                copy_payload_hash,
                fingerprint,
                dropped_fields,
            }) => {
                if let Err(q_err) =
                    xqs_domain::check_game_quota(active_games, 1, &entitlement.features)
                {
                    results.push(MutationResult {
                        mutation_id: mutation.mutation_id,
                        entity_type: mutation.entity_type,
                        entity_id: mutation.entity_id.clone(),
                        status: MutationStatus::Rejected,
                        server_version: None,
                        record: None,
                        conflict_record: None,
                        existing_entity_id: None,
                        dropped_fields: Vec::new(),
                        error_code: Some(q_err.code().to_string()),
                        error_detail: Some(q_err.to_string()),
                    });
                    continue;
                }

                current_seq += 1;
                let copy_rec = upsert_sync_record(
                    &mut tx,
                    user_id,
                    EntityType::Game,
                    &copy_entity_id,
                    current_seq,
                    false,
                    effective_updated_at,
                    device_id,
                    Some(copy_payload),
                    Some(copy_payload_hash),
                    fingerprint,
                )
                .await?;
                active_games = active_games.saturating_add(1);

                let orig_rec = current.as_ref().map(stored_to_sync_record);
                MutationResult {
                    mutation_id: mutation.mutation_id,
                    entity_type: mutation.entity_type,
                    entity_id: mutation.entity_id.clone(),
                    status: MutationStatus::ConflictCopied,
                    server_version: Some(current_seq),
                    record: orig_rec,
                    conflict_record: Some(copy_rec),
                    existing_entity_id: None,
                    dropped_fields,
                    error_code: None,
                    error_detail: None,
                }
            }
            Ok(Decision::Duplicate {
                existing_entity_id,
                existing_server_version,
            }) => {
                let rec =
                    load_sync_record(&mut *tx, user_id, mutation.entity_type, &existing_entity_id)
                        .await?;
                MutationResult {
                    mutation_id: mutation.mutation_id,
                    entity_type: mutation.entity_type,
                    entity_id: mutation.entity_id.clone(),
                    status: MutationStatus::Duplicate,
                    server_version: Some(existing_server_version),
                    record: rec,
                    conflict_record: None,
                    existing_entity_id: Some(existing_entity_id),
                    dropped_fields: Vec::new(),
                    error_code: None,
                    error_detail: None,
                }
            }
            Ok(Decision::Superseded {
                current_server_version,
            }) => {
                let rec = current.as_ref().map(stored_to_sync_record);
                MutationResult {
                    mutation_id: mutation.mutation_id,
                    entity_type: mutation.entity_type,
                    entity_id: mutation.entity_id.clone(),
                    status: MutationStatus::Superseded,
                    server_version: Some(current_server_version),
                    record: rec,
                    conflict_record: None,
                    existing_entity_id: None,
                    dropped_fields: Vec::new(),
                    error_code: None,
                    error_detail: None,
                }
            }
        };

        let outcome_json = serde_json::to_value(&outcome)
            .map_err(|e| ApiError::internal(format!("serialize mutation result: {e}")))?;
        sqlx::query(
            r#"
            INSERT INTO sync_mutation_log (user_id, mutation_id, result)
            VALUES ($1, $2, $3)
            ON CONFLICT (user_id, mutation_id) DO NOTHING
            "#,
        )
        .bind(user_id)
        .bind(mutation.mutation_id)
        .bind(outcome_json)
        .execute(&mut *tx)
        .await?;

        results.push(outcome);
    }

    if current_seq != initial_seq {
        sqlx::query("UPDATE users SET sync_seq = $2, updated_at = now() WHERE id = $1")
            .bind(user_id)
            .bind(current_seq)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;

    Ok(PushResponse {
        results,
        server_seq: current_seq,
        server_time_ms: now_ms,
    })
}

pub async fn pull_records(
    pool: &PgPool,
    user_id: Uuid,
    cursor: i64,
    limit: Option<u32>,
    mode: PullMode,
) -> Result<PullResponse, ApiError> {
    let cursor = cursor.max(0);
    let effective_limit = limit.unwrap_or(DEFAULT_PULL_LIMIT).clamp(1, MAX_PULL_LIMIT);
    let query_limit = i64::from(effective_limit) + 1;

    let rows = sqlx::query(
        r#"
        SELECT entity_type, entity_id, server_version, schema_version, deleted,
               client_updated_at, device_id, payload, payload_hash, payload_bytes, fingerprint
        FROM sync_records
        WHERE user_id = $1 AND server_version > $2
        ORDER BY server_version ASC
        LIMIT $3
        "#,
    )
    .bind(user_id)
    .bind(cursor)
    .bind(query_limit)
    .fetch_all(pool)
    .await?;

    let has_more = rows.len() > effective_limit as usize;
    let mut records = Vec::with_capacity(rows.len().min(effective_limit as usize));

    for row in rows.into_iter().take(effective_limit as usize) {
        let mut rec = row_to_sync_record(row)?;
        if mode == PullMode::Summary && rec.entity_type == EntityType::Game && !rec.deleted {
            rec.payload = rec.payload.map(summarize_game_payload);
        }
        records.push(rec);
    }

    let next_cursor = records.last().map(|r| r.server_version).unwrap_or(cursor);

    Ok(PullResponse {
        records,
        next_cursor,
        has_more,
        server_time_ms: Utc::now().timestamp_millis(),
    })
}

pub async fn get_record(
    pool: &PgPool,
    user_id: Uuid,
    entity_type: EntityType,
    entity_id: &str,
) -> Result<SyncRecord, ApiError> {
    validate_entity_id(entity_id).map_err(|msg| ApiError::bad_request("invalid_entity_id", msg))?;

    load_sync_record(pool, user_id, entity_type, entity_id)
        .await?
        .ok_or_else(|| ApiError::not_found("record_not_found", "sync record not found"))
}

/// Returns true when a client attempts to upsert a system-managed cloud content pack
/// folder (`pack:*`) or read-only catalog game (`ext.origin` in `cloud_pack` / `builtin`).
/// Shared catalog content lives once in `content_packs` / `content_pack_games` and must
/// not be copied per user into `sync_records`.
pub(crate) fn is_system_content_pack_mutation(mutation: &Mutation) -> bool {
    if mutation.op != MutationOp::Upsert {
        return false;
    }
    match mutation.entity_type {
        EntityType::Folder => mutation.entity_id.trim().starts_with("pack:"),
        EntityType::Game => mutation
            .payload
            .as_ref()
            .and_then(|p| p.get("ext"))
            .and_then(|e| e.get("origin"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .is_some_and(|origin| matches!(origin, "cloud_pack" | "builtin")),
        _ => false,
    }
}

/// Strips heavy `pgn`, `review`, and `ext` fields from a game payload for WeChat Mini Program `summary` pull.
pub fn summarize_game_payload(payload: serde_json::Value) -> serde_json::Value {
    let Some(mut obj) = payload.as_object().cloned() else {
        return payload;
    };
    let has_review = obj.get("review").is_some_and(|v| !v.is_null());
    obj.remove("pgn");
    obj.remove("review");
    obj.remove("ext");
    obj.insert("hasReview".to_string(), serde_json::Value::Bool(has_review));
    serde_json::Value::Object(obj)
}

async fn load_stored_state(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    entity_type: EntityType,
    entity_id: &str,
) -> Result<Option<StoredState>, ApiError> {
    let row = sqlx::query(
        r#"
        SELECT entity_type, entity_id, server_version, deleted, client_updated_at,
               device_id, payload, payload_hash, fingerprint
        FROM sync_records
        WHERE user_id = $1 AND entity_type = $2 AND entity_id = $3
        FOR UPDATE
        "#,
    )
    .bind(user_id)
    .bind(entity_type.as_str())
    .bind(entity_id)
    .fetch_optional(&mut **tx)
    .await?;

    row.map(row_to_stored_state).transpose()
}

async fn load_by_fingerprint(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    fingerprint: &str,
) -> Result<Option<StoredState>, ApiError> {
    let row = sqlx::query(
        r#"
        SELECT entity_type, entity_id, server_version, deleted, client_updated_at,
               device_id, payload, payload_hash, fingerprint
        FROM sync_records
        WHERE user_id = $1
          AND entity_type = 'game'
          AND fingerprint = $2
          AND NOT deleted
        ORDER BY
          CASE WHEN COALESCE(payload->>'conflictOf', '') = '' THEN 0 ELSE 1 END,
          server_version ASC
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .bind(fingerprint)
    .fetch_optional(&mut **tx)
    .await?;

    row.map(row_to_stored_state).transpose()
}

#[allow(clippy::too_many_arguments)]
async fn upsert_sync_record(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    entity_type: EntityType,
    entity_id: &str,
    server_version: i64,
    deleted: bool,
    client_updated_at: i64,
    device_id: &str,
    payload: Option<serde_json::Value>,
    payload_hash: Option<String>,
    fingerprint: Option<String>,
) -> Result<SyncRecord, ApiError> {
    let payload_bytes_usize = payload
        .as_ref()
        .map(|v| canonical_json(v).len())
        .unwrap_or(0);
    let payload_bytes_i32 = i32::try_from(payload_bytes_usize).unwrap_or(i32::MAX);
    let payload_bytes_u32 = u32::try_from(payload_bytes_usize).unwrap_or(u32::MAX);

    sqlx::query(
        r#"
        INSERT INTO sync_records (
            user_id, entity_type, entity_id, server_version, schema_version, deleted,
            client_updated_at, device_id, payload, payload_hash, payload_bytes, fingerprint
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        ON CONFLICT (user_id, entity_type, entity_id) DO UPDATE SET
            server_version = excluded.server_version,
            schema_version = excluded.schema_version,
            deleted = excluded.deleted,
            client_updated_at = excluded.client_updated_at,
            device_id = excluded.device_id,
            payload = excluded.payload,
            payload_hash = excluded.payload_hash,
            payload_bytes = excluded.payload_bytes,
            fingerprint = excluded.fingerprint,
            updated_at = now()
        "#,
    )
    .bind(user_id)
    .bind(entity_type.as_str())
    .bind(entity_id)
    .bind(server_version)
    .bind(i16::try_from(PROTOCOL_VERSION).unwrap_or(1))
    .bind(deleted)
    .bind(client_updated_at)
    .bind(device_id)
    .bind(&payload)
    .bind(&payload_hash)
    .bind(payload_bytes_i32)
    .bind(&fingerprint)
    .execute(&mut **tx)
    .await?;

    Ok(SyncRecord {
        entity_type,
        entity_id: entity_id.to_string(),
        server_version,
        schema_version: PROTOCOL_VERSION,
        deleted,
        client_updated_at,
        device_id: device_id.to_string(),
        payload,
        payload_hash,
        payload_bytes: payload_bytes_u32,
        fingerprint,
    })
}

async fn load_sync_record<'e, E>(
    executor: E,
    user_id: Uuid,
    entity_type: EntityType,
    entity_id: &str,
) -> Result<Option<SyncRecord>, ApiError>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    let row = sqlx::query(
        r#"
        SELECT entity_type, entity_id, server_version, schema_version, deleted,
               client_updated_at, device_id, payload, payload_hash, payload_bytes, fingerprint
        FROM sync_records
        WHERE user_id = $1 AND entity_type = $2 AND entity_id = $3
        "#,
    )
    .bind(user_id)
    .bind(entity_type.as_str())
    .bind(entity_id)
    .fetch_optional(executor)
    .await?;

    row.map(row_to_sync_record).transpose()
}

fn row_to_stored_state(row: sqlx::postgres::PgRow) -> Result<StoredState, ApiError> {
    let et_str: String = row.get("entity_type");
    let entity_type: EntityType = et_str
        .parse()
        .map_err(|e| ApiError::internal(format!("corrupt entity_type in sync_records: {e}")))?;

    Ok(StoredState {
        entity_type,
        entity_id: row.get("entity_id"),
        server_version: row.get("server_version"),
        deleted: row.get("deleted"),
        client_updated_at: row.get("client_updated_at"),
        device_id: row.get("device_id"),
        payload: row.get("payload"),
        payload_hash: row.get("payload_hash"),
        fingerprint: row.get("fingerprint"),
    })
}

fn row_to_sync_record(row: sqlx::postgres::PgRow) -> Result<SyncRecord, ApiError> {
    let et_str: String = row.get("entity_type");
    let entity_type: EntityType = et_str
        .parse()
        .map_err(|e| ApiError::internal(format!("corrupt entity_type in sync_records: {e}")))?;
    let schema_ver: i16 = row.get("schema_version");
    let payload_bytes_i32: i32 = row.get("payload_bytes");

    Ok(SyncRecord {
        entity_type,
        entity_id: row.get("entity_id"),
        server_version: row.get("server_version"),
        schema_version: u16::try_from(schema_ver.max(1)).unwrap_or(1),
        deleted: row.get("deleted"),
        client_updated_at: row.get("client_updated_at"),
        device_id: row.get("device_id"),
        payload: row.get("payload"),
        payload_hash: row.get("payload_hash"),
        payload_bytes: u32::try_from(payload_bytes_i32.max(0)).unwrap_or(0),
        fingerprint: row.get("fingerprint"),
    })
}

fn stored_to_sync_record(st: &StoredState) -> SyncRecord {
    let payload_bytes = st
        .payload
        .as_ref()
        .map(|v| u32::try_from(canonical_json(v).len()).unwrap_or(u32::MAX))
        .unwrap_or(0);
    SyncRecord {
        entity_type: st.entity_type,
        entity_id: st.entity_id.clone(),
        server_version: st.server_version,
        schema_version: PROTOCOL_VERSION,
        deleted: st.deleted,
        client_updated_at: st.client_updated_at,
        device_id: st.device_id.clone(),
        payload: st.payload.clone(),
        payload_hash: st.payload_hash.clone(),
        payload_bytes,
        fingerprint: st.fingerprint.clone(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn summarize_game_payload_removes_heavy_fields_and_marks_has_review() {
        let full = json!({
            "pgn": "1. h2e2 *",
            "fingerprint": "0123456789abcdef0123456789abcdef",
            "title": "中炮",
            "source": "library",
            "pinned": true,
            "folderIds": ["f1"],
            "tags": ["开局"],
            "createdAt": 1700000000000_i64,
            "review": { "accuracyRed": 95.0 },
            "ext": { "note": "x" }
        });

        let summary = summarize_game_payload(full);
        assert!(summary.get("pgn").is_none());
        assert!(summary.get("review").is_none());
        assert!(summary.get("ext").is_none());
        assert_eq!(summary["hasReview"], json!(true));
        assert_eq!(summary["title"], json!("中炮"));
        assert_eq!(summary["pinned"], json!(true));
    }

    #[test]
    fn system_content_pack_mutations_are_detected() {
        let pack_folder_upsert = Mutation {
            mutation_id: Uuid::new_v4(),
            entity_type: EntityType::Folder,
            entity_id: "pack:ancient-vol1".into(),
            base_version: 0,
            op: MutationOp::Upsert,
            client_updated_at: 1_700_000_000_000,
            payload: Some(json!({ "name": "云谱 · 古谱精编", "createdAt": 1_700_000_000_000_i64 })),
        };
        assert!(is_system_content_pack_mutation(&pack_folder_upsert));

        let pack_folder_delete = Mutation {
            op: MutationOp::Delete,
            payload: None,
            ..pack_folder_upsert.clone()
        };
        assert!(!is_system_content_pack_mutation(&pack_folder_delete));

        let user_folder_upsert = Mutation {
            entity_id: "user-folder-1".into(),
            ..pack_folder_upsert
        };
        assert!(!is_system_content_pack_mutation(&user_folder_upsert));

        let cloud_pack_game = Mutation {
            mutation_id: Uuid::new_v4(),
            entity_type: EntityType::Game,
            entity_id: "game-1".into(),
            base_version: 0,
            op: MutationOp::Upsert,
            client_updated_at: 1_700_000_000_000,
            payload: Some(json!({
                "pgn": "1. h2e2 *",
                "fingerprint": "0123456789abcdef0123456789abcdef",
                "source": "library",
                "ext": { "origin": "cloud_pack" }
            })),
        };
        assert!(is_system_content_pack_mutation(&cloud_pack_game));

        let builtin_game = Mutation {
            payload: Some(json!({
                "pgn": "1. h2e2 *",
                "fingerprint": "0123456789abcdef0123456789abcdef",
                "source": "library",
                "ext": { "origin": "builtin" }
            })),
            ..cloud_pack_game.clone()
        };
        assert!(is_system_content_pack_mutation(&builtin_game));

        let user_game = Mutation {
            payload: Some(json!({
                "pgn": "1. h2e2 *",
                "fingerprint": "0123456789abcdef0123456789abcdef",
                "source": "library",
                "ext": { "origin": "user" }
            })),
            ..cloud_pack_game
        };
        assert!(!is_system_content_pack_mutation(&user_game));
    }
}
