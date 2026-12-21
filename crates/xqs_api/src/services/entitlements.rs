//! Database loaders for effective entitlements and usage counters.

use chrono::{DateTime, Utc};
use sqlx::{Executor, PgConnection, PgPool, Postgres, Row};
use uuid::Uuid;
use xqs_domain::{
    compute_effective_entitlement, EffectiveEntitlement, EntitlementGrant, Plan, PlanFeatures,
};

use crate::error::ApiError;

pub async fn load_effective_entitlement_pool(
    pool: &PgPool,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<EffectiveEntitlement, ApiError> {
    let mut conn = pool.acquire().await?;
    load_effective_entitlement(&mut conn, user_id, now).await
}

pub async fn load_effective_entitlement(
    conn: &mut PgConnection,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<EffectiveEntitlement, ApiError> {
    let plan_rows =
        sqlx::query("SELECT code, name, features, active FROM plans WHERE active = true")
            .fetch_all(&mut *conn)
            .await?;

    let mut plans = Vec::with_capacity(plan_rows.len());
    for row in plan_rows {
        let code: String = row.get("code");
        let name: String = row.get("name");
        let features_val: serde_json::Value = row.get("features");
        let active: bool = row.get("active");
        let features: PlanFeatures = serde_json::from_value(features_val).map_err(|e| {
            ApiError::internal(format!("corrupt plan features JSON for '{code}': {e}"))
        })?;
        plans.push(Plan {
            code,
            name,
            features,
            active,
        });
    }

    let grant_rows = sqlx::query(
        r#"
        SELECT plan_code, starts_at, ends_at
        FROM entitlements
        WHERE user_id = $1 AND (ends_at IS NULL OR ends_at > $2)
        "#,
    )
    .bind(user_id)
    .bind(now)
    .fetch_all(&mut *conn)
    .await?;

    let grants: Vec<EntitlementGrant> = grant_rows
        .into_iter()
        .map(|row| EntitlementGrant {
            plan_code: row.get("plan_code"),
            starts_at: row.get("starts_at"),
            ends_at: row.get("ends_at"),
        })
        .collect();

    Ok(compute_effective_entitlement(&plans, &grants, now))
}

pub async fn count_active_games<'e, E>(executor: E, user_id: Uuid) -> Result<u32, ApiError>
where
    E: Executor<'e, Database = Postgres>,
{
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM sync_records WHERE user_id = $1 AND entity_type = 'game' AND NOT deleted",
    )
    .bind(user_id)
    .fetch_one(executor)
    .await?;
    Ok(u32::try_from(count.max(0)).unwrap_or(u32::MAX))
}

pub async fn count_active_devices<'e, E>(
    executor: E,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<u32, ApiError>
where
    E: Executor<'e, Database = Postgres>,
{
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(DISTINCT device_id)::bigint FROM sessions WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2",
    )
    .bind(user_id)
    .bind(now)
    .fetch_one(executor)
    .await?;
    Ok(u32::try_from(count.max(0)).unwrap_or(u32::MAX))
}
