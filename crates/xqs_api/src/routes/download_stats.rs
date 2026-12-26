//! 增强版管理端下载统计接口：`GET /v1/admin/downloads?days=30&category=installers|weights|all`。
//!
//! 相比旧版实现：
//! - 按北京时间（Asia/Shanghai, UTC+8）完整自然日对齐，避免跨午夜桶错位；
//! - 支持按分类过滤（默认 `installers` 仅统计 `dl/*` 真实安装包，排除 `dl/assets/*` 权重包及 `.sig`/`.json` 等元数据噪音）；
//! - 补充独立 IP 数（UV）、今日/昨日对比、来源/通道分布（`bySource`）与按版本汇总（`byVersion`）。

use std::collections::{BTreeMap, HashMap};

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
    /// 统计分类：`installers`（默认，仅 dl/* 真实安装包）| `weights`（xqnn/*、models/*、assets/*、dl/assets/*）| `all`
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
    pub by_platform: BTreeMap<String, i64>,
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

    let cat_cond = category_filter_sql(category);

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
               platform,
               count(*) AS cnt
        FROM download_events
        WHERE created_at >= $1 {cat_cond}
        GROUP BY 1, 2
        ORDER BY 1, 2
        "#
    );
    let day_rows = sqlx::query(&day_sql)
        .bind(window_start)
        .fetch_all(&state.db)
        .await?;
    let mut day_platform_map: HashMap<String, BTreeMap<String, i64>> = HashMap::new();
    for r in day_rows {
        let day: String = r.get("day");
        let platform: String = r.get("platform");
        let cnt: i64 = r.get("cnt");
        *day_platform_map
            .entry(day)
            .or_default()
            .entry(platform)
            .or_insert(0) += cnt;
    }
    let mut by_day = Vec::with_capacity(days as usize);
    for i in (0..days).rev() {
        let day = (today_local - chrono::Duration::days(i))
            .format("%Y-%m-%d")
            .to_string();
        let by_platform = day_platform_map.remove(&day).unwrap_or_default();
        let count = by_platform.values().sum();
        by_day.push(DownloadDayStatDto {
            day,
            count,
            by_platform,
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
                WHEN file_key ~ '^dl/v?[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?/' THEN split_part(file_key, '/', 2)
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

/// 按统计分类构造 SQL 过滤条件。
///
/// - `installers`：仅统计 `dl/` 下真实安装包（排除 `dl/assets/` 引擎资产包以及 `.sig`/`.json` 等元数据文件）。
/// - `weights`：统计全部引擎/视觉模型与资产包（`xqnn/`、`models/`、`assets/`、`dl/assets/`），排除 `manifest.json` 轮询。
/// - `all`：不限分类。
fn category_filter_sql(category: &str) -> &'static str {
    match category {
        "installers" => {
            r#"AND file_key LIKE 'dl/%' AND file_key NOT LIKE 'dl/assets/%' AND lower(file_key) ~ '\.(dmg|pkg|exe|msi|appimage|deb|rpm|tar\.gz|zip|7z|apk|ipa)$'"#
        }
        "weights" => {
            r#"AND (file_key LIKE 'xqnn/%' OR file_key LIKE 'models/%' OR file_key LIKE 'assets/%' OR file_key LIKE 'dl/assets/%') AND lower(file_key) NOT LIKE '%/manifest.json'"#
        }
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installers_filter_excludes_dl_assets_and_metadata() {
        let sql = category_filter_sql("installers");
        assert!(sql.contains("file_key LIKE 'dl/%'"));
        assert!(sql.contains("file_key NOT LIKE 'dl/assets/%'"));
        assert!(sql.contains(r#"\.(dmg|pkg|exe|msi|appimage|deb|rpm|tar\.gz|zip|7z|apk|ipa)$"#));
    }

    #[test]
    fn weights_filter_includes_dl_assets_and_excludes_manifest() {
        let sql = category_filter_sql("weights");
        assert!(sql.contains("file_key LIKE 'dl/assets/%'"));
        assert!(sql.contains("file_key LIKE 'assets/%'"));
        assert!(sql.contains("NOT LIKE '%/manifest.json'"));
    }

    #[test]
    fn all_filter_is_empty() {
        assert_eq!(category_filter_sql("all"), "");
    }

    #[test]
    fn day_stat_dto_serializes_by_platform_camel_case() {
        let mut by_platform = BTreeMap::new();
        by_platform.insert("macos".to_string(), 3);
        by_platform.insert("windows".to_string(), 2);
        let dto = DownloadDayStatDto {
            day: "2026-12-26".to_string(),
            count: 5,
            by_platform,
        };
        let v = serde_json::to_value(dto).unwrap();
        assert_eq!(v["day"], "2026-12-26");
        assert_eq!(v["count"], 5);
        assert_eq!(v["byPlatform"]["macos"], 3);
        assert_eq!(v["byPlatform"]["windows"], 2);
    }
}
