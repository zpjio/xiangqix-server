//! 增强版管理端下载统计接口：`GET /v1/admin/downloads?days=30&category=installers|weights|all`。
//!
//! 相比旧版实现：
//! - 按北京时间（Asia/Shanghai, UTC+8）完整自然日对齐，避免跨午夜桶错位；
//! - 支持按分类过滤（默认 `installers` 仅统计 `dl/*` 安装包，屏蔽 `version.json` 与权重噪音）；
//! - 补充独立 IP 数（UV）、今日/昨日对比、来源/通道分布（`bySource`）与按版本汇总（`byVersion`）。

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::error::ApiError;
use crate::routes::admin::verify_admin_request;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct AdminDownloadStatsQuery {
    /// 统计窗口天数，1..365，默认 30
    pub days: Option<i64>,
    /// 统计分类：`installers`（默认，仅 dl/* 安装包）| `weights`（xqnn/* 或 models/*）| `all`
    pub category: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadFileStatDto {
    pub file_key: String,
    pub count: i64,
    pub last_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadDayStatDto {
    pub day: String,
    pub count: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadPlatformStatDto {
    pub platform: String,
    pub count: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadSourceStatDto {
    pub source: String,
    pub count: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadVersionStatDto {
    pub version: String,
    pub count: i64,
    pub last_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminDownloadStatsResponse {
    pub days: i64,
    pub category: String,
    pub total: i64,
    pub unique_ips: i64,
    pub today: i64,
    pub yesterday: i64,
    pub by_file: Vec<DownloadFileStatDto>,
    pub by_day: Vec<DownloadDayStatDto>,
    pub by_platform: Vec<DownloadPlatformStatDto>,
    pub by_source: Vec<DownloadSourceStatDto>,
    pub by_version: Vec<DownloadVersionStatDto>,
}

pub async fn admin_download_stats(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminDownloadStatsQuery>,
) -> Result<Json<AdminDownloadStatsResponse>, ApiError> {
    let _ip = verify_admin_request(&state, &headers).await?;
    let days = query.days.unwrap_or(30).clamp(1, 365);
    let category = match query.category.as_deref().map(str::trim) {
        Some("weights") => "weights",
        Some("all") => "all",
        _ => "installers",
    };

    // 统一按北京时间（UTC+8 / Asia/Shanghai）完整自然日对齐。
    let shanghai = chrono::FixedOffset::east_opt(8 * 3600).expect("UTC+8 is valid");
    let today_local = Utc::now().with_timezone(&shanghai).date_naive();
    let window_start = (today_local - chrono::Duration::days(days - 1))
        .and_hms_opt(0, 0, 0)
        .expect("midnight is a valid time")
        .and_local_timezone(shanghai)
        .single()
        .expect("fixed offset is unambiguous")
        .with_timezone(&Utc);
    let today_start = today_local
        .and_hms_opt(0, 0, 0)
        .expect("midnight is a valid time")
        .and_local_timezone(shanghai)
        .single()
        .expect("fixed offset is unambiguous")
        .with_timezone(&Utc);
    let yesterday_start = today_start - chrono::Duration::days(1);

    let cat_cond = match category {
        "installers" => "AND file_key LIKE 'dl/%'",
        "weights" => "AND (file_key LIKE 'xqnn/%' OR file_key LIKE 'models/%')",
        _ => "",
    };

    let summary_sql = format!(
        r#"
        SELECT
            count(*) AS total,
            count(DISTINCT ip_hash) AS unique_ips
        FROM download_events
        WHERE created_at >= $1 {cat_cond}
        "#
    );
    let summary_row = sqlx::query(&summary_sql)
        .bind(window_start)
        .fetch_one(&state.db)
        .await?;
    let total: i64 = summary_row.get("total");
    let unique_ips: i64 = summary_row.get("unique_ips");

    let recent_sql = format!(
        r#"
        SELECT
            count(*) FILTER (WHERE created_at >= $1) AS today_cnt,
            count(*) FILTER (WHERE created_at >= $2 AND created_at < $1) AS yesterday_cnt
        FROM download_events
        WHERE created_at >= $2 {cat_cond}
        "#
    );
    let recent_row = sqlx::query(&recent_sql)
        .bind(today_start)
        .bind(yesterday_start)
        .fetch_one(&state.db)
        .await?;
    let today: i64 = recent_row.get("today_cnt");
    let yesterday: i64 = recent_row.get("yesterday_cnt");

    let file_sql = format!(
        r#"
        SELECT file_key, count(*) AS cnt, max(created_at) AS last_at
        FROM download_events
        WHERE created_at >= $1 {cat_cond}
        GROUP BY file_key
        ORDER BY cnt DESC, file_key ASC
        LIMIT 100
        "#
    );
    let file_rows = sqlx::query(&file_sql)
        .bind(window_start)
        .fetch_all(&state.db)
        .await?;
    let by_file: Vec<DownloadFileStatDto> = file_rows
        .into_iter()
        .map(|r| {
            let last: DateTime<Utc> = r.get("last_at");
            DownloadFileStatDto {
                file_key: r.get("file_key"),
                count: r.get("cnt"),
                last_at: last.timestamp_millis(),
            }
        })
        .collect();

    let day_sql = format!(
        r#"
        SELECT to_char((created_at AT TIME ZONE 'Asia/Shanghai')::date, 'YYYY-MM-DD') AS day,
               count(*) AS cnt
        FROM download_events
        WHERE created_at >= $1 {cat_cond}
        GROUP BY 1
        ORDER BY 1
        "#
    );
    let day_rows = sqlx::query(&day_sql)
        .bind(window_start)
        .fetch_all(&state.db)
        .await?;
    let day_map: std::collections::HashMap<String, i64> = day_rows
        .into_iter()
        .map(|r| (r.get::<String, _>("day"), r.get::<i64, _>("cnt")))
        .collect();
    let mut by_day = Vec::with_capacity(days as usize);
    for i in (0..days).rev() {
        let day = (today_local - chrono::Duration::days(i))
            .format("%Y-%m-%d")
            .to_string();
        by_day.push(DownloadDayStatDto {
            count: day_map.get(&day).copied().unwrap_or(0),
            day,
        });
    }

    let platform_sql = format!(
        r#"
        SELECT platform, count(*) AS cnt
        FROM download_events
        WHERE created_at >= $1 {cat_cond}
        GROUP BY platform
        ORDER BY cnt DESC
        "#
    );
    let platform_rows = sqlx::query(&platform_sql)
        .bind(window_start)
        .fetch_all(&state.db)
        .await?;
    let by_platform: Vec<DownloadPlatformStatDto> = platform_rows
        .into_iter()
        .map(|r| DownloadPlatformStatDto {
            platform: r.get("platform"),
            count: r.get("cnt"),
        })
        .collect();

    let source_sql = format!(
        r#"
        SELECT source, count(*) AS cnt
        FROM download_events
        WHERE created_at >= $1 {cat_cond}
        GROUP BY source
        ORDER BY cnt DESC
        "#
    );
    let source_rows = sqlx::query(&source_sql)
        .bind(window_start)
        .fetch_all(&state.db)
        .await?;
    let by_source: Vec<DownloadSourceStatDto> = source_rows
        .into_iter()
        .map(|r| DownloadSourceStatDto {
            source: r.get("source"),
            count: r.get("cnt"),
        })
        .collect();

    let version_sql = format!(
        r#"
        SELECT
            CASE
                WHEN file_key LIKE 'dl/%/%' THEN split_part(file_key, '/', 2)
                ELSE 'other'
            END AS version,
            count(*) AS cnt,
            max(created_at) AS last_at
        FROM download_events
        WHERE created_at >= $1 {cat_cond}
        GROUP BY 1
        ORDER BY cnt DESC, version DESC
        LIMIT 30
        "#
    );
    let version_rows = sqlx::query(&version_sql)
        .bind(window_start)
        .fetch_all(&state.db)
        .await?;
    let by_version: Vec<DownloadVersionStatDto> = version_rows
        .into_iter()
        .map(|r| {
            let last: DateTime<Utc> = r.get("last_at");
            DownloadVersionStatDto {
                version: r.get("version"),
                count: r.get("cnt"),
                last_at: last.timestamp_millis(),
            }
        })
        .collect();

    Ok(Json(AdminDownloadStatsResponse {
        days,
        category: category.to_string(),
        total,
        unique_ips,
        today,
        yesterday,
        by_file,
        by_day,
        by_platform,
        by_source,
        by_version,
    }))
}
