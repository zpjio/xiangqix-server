//! Client-facing cloud curated content packs & daily puzzles APIs,
//! plus lightweight multi-game Xiangqi PGN batch parser shared with Admin routes.

use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;
use xq_sync_proto::game_fingerprint;

use crate::error::ApiError;
use crate::extractors::OptionalAuthUser;
use crate::services::entitlements::load_effective_entitlement_pool;
use crate::state::AppState;

/// Parsed game metadata & normalized payload produced from single or multi-game PGN text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedPgnGame {
    pub title: String,
    pub red_player: String,
    pub black_player: String,
    pub event: String,
    pub game_date: String,
    pub result: String,
    pub opening_tag: String,
    pub start_fen: String,
    pub moves_uci: String,
    pub pgn: String,
    pub fingerprint: String,
}

fn parse_pgn_header_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return None;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let first_quote = inner.find('"')?;
    let last_quote = inner.rfind('"')?;
    if last_quote <= first_quote {
        return None;
    }
    let key = inner[..first_quote].trim().to_string();
    if key.is_empty() {
        return None;
    }
    let val = inner[first_quote + 1..last_quote]
        .replace("\\\"", "\"")
        .replace("\\\\", "\\")
        .trim()
        .to_string();
    Some((key, val))
}

fn is_iccs_square_token(bytes: &[u8]) -> bool {
    bytes.len() == 2 && (b'a'..=b'i').contains(&bytes[0]) && bytes[1].is_ascii_digit()
}

pub(crate) fn normalize_iccs_move(tok: &str) -> Option<String> {
    let clean: String = tok
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .to_ascii_lowercase()
        .replace('-', "");
    let b = clean.as_bytes();
    if b.len() == 4 && is_iccs_square_token(&b[0..2]) && is_iccs_square_token(&b[2..4]) {
        Some(clean)
    } else {
        None
    }
}

pub(crate) fn puzzle_fingerprint(fen: &str, solution_iccs: &[String]) -> String {
    let norm_fen = fen.split_whitespace().collect::<Vec<_>>().join(" ");
    let norm_sol: Vec<String> = solution_iccs
        .iter()
        .filter_map(|mv| normalize_iccs_move(mv))
        .collect();
    let canonical = format!("xqpuzzle1|{}|{}", norm_fen, norm_sol.join(" "));
    let digest = Sha256::digest(canonical.as_bytes());
    hex::encode(&digest[..16])
}

fn strip_comments_and_variations(movetext: &str) -> String {
    let mut out = String::with_capacity(movetext.len());
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    for ch in movetext.chars() {
        match ch {
            '{' => brace_depth += 1,
            '}' => {
                brace_depth = brace_depth.saturating_sub(1);
                out.push(' ');
            }
            '(' if brace_depth == 0 => paren_depth += 1,
            ')' if brace_depth == 0 => {
                paren_depth = paren_depth.saturating_sub(1);
                out.push(' ');
            }
            _ if brace_depth == 0 && paren_depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

fn extract_mainline_moves(movetext: &str) -> (Vec<String>, String) {
    let stripped = strip_comments_and_variations(movetext);
    let mut iccs_moves = Vec::new();
    let mut fallback_tokens = Vec::new();
    for raw_tok in stripped.split_whitespace() {
        if raw_tok.ends_with('.') || raw_tok.starts_with('$') {
            continue;
        }
        // Handle tokens like `1.h2e2` or `1.炮二平五`
        let tok = raw_tok
            .rsplit_once('.')
            .map(|(_, rest)| rest)
            .unwrap_or(raw_tok)
            .trim();
        if tok.is_empty() || matches!(tok, "1-0" | "0-1" | "1/2-1/2" | "*") {
            continue;
        }
        if let Some(iccs) = normalize_iccs_move(tok) {
            iccs_moves.push(iccs);
        }
        fallback_tokens.push(tok.to_string());
    }
    (iccs_moves, fallback_tokens.join(" "))
}

fn split_pgn_chunks(raw: &str) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    let mut saw_movetext = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        let is_header = trimmed.starts_with('[') && trimmed.ends_with(']');
        if is_header && saw_movetext && !current.is_empty() {
            let block = current.join("\n").trim().to_string();
            if !block.is_empty() {
                chunks.push(block);
            }
            current.clear();
            saw_movetext = false;
        }
        if !trimmed.is_empty() && !is_header {
            saw_movetext = true;
        }
        if !trimmed.is_empty() || !current.is_empty() {
            current.push(line.trim_end().to_string());
        }
    }
    let tail = current.join("\n").trim().to_string();
    if !tail.is_empty() {
        chunks.push(tail);
    }
    chunks
}

pub(crate) fn parse_pgn_batch(raw: &str) -> Vec<ParsedPgnGame> {
    let chunks = split_pgn_chunks(raw);
    let mut games = Vec::with_capacity(chunks.len());

    for chunk in chunks {
        let mut red = String::new();
        let mut black = String::new();
        let mut event = String::new();
        let mut date = String::new();
        let mut result = "*".to_string();
        let mut opening = String::new();
        let mut title = String::new();
        let mut start_fen = String::new();
        let mut movetext_lines = Vec::new();

        for line in chunk.lines() {
            if let Some((k, v)) = parse_pgn_header_line(line) {
                match k.to_ascii_lowercase().as_str() {
                    "red" | "white" => red = v,
                    "black" => black = v,
                    "event" => event = v,
                    "date" => date = v,
                    "result" => {
                        if !v.is_empty() {
                            result = v;
                        }
                    }
                    "opening" => opening = v,
                    "title" => title = v,
                    "fen" => start_fen = v,
                    _ => {}
                }
            } else {
                movetext_lines.push(line);
            }
        }

        let movetext = movetext_lines.join("\n");
        let (iccs_moves, normalized_tokens) = extract_mainline_moves(&movetext);
        if iccs_moves.is_empty() && normalized_tokens.is_empty() {
            continue;
        }

        let fingerprint = if !iccs_moves.is_empty() {
            let refs: Vec<&str> = iccs_moves.iter().map(String::as_str).collect();
            game_fingerprint(&start_fen, &refs)
        } else {
            let canonical = format!("xqpgn1|{}|{}", start_fen.trim(), normalized_tokens);
            let digest = Sha256::digest(canonical.as_bytes());
            hex::encode(&digest[..16])
        };

        let resolved_red = if red.is_empty() {
            "红方".to_string()
        } else {
            red
        };
        let resolved_black = if black.is_empty() {
            "黑方".to_string()
        } else {
            black
        };
        let resolved_title = if !title.is_empty() {
            title
        } else if !event.is_empty() && event != "?" {
            event.clone()
        } else if !opening.is_empty() {
            opening.clone()
        } else {
            format!("{resolved_red} 对 {resolved_black}")
        };

        games.push(ParsedPgnGame {
            title: resolved_title,
            red_player: resolved_red,
            black_player: resolved_black,
            event,
            game_date: date,
            result,
            opening_tag: opening,
            start_fen,
            moves_uci: iccs_moves.join(" "),
            pgn: chunk,
            fingerprint,
        });
    }

    games
}

fn today_utc8_date() -> NaiveDate {
    (Utc::now() + Duration::hours(8)).date_naive()
}

async fn is_user_active_member(state: &AppState, user_id: Uuid) -> Result<bool, ApiError> {
    let eff = load_effective_entitlement_pool(&state.db, user_id, Utc::now()).await?;
    Ok(eff.plan_code == "member")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentPacksQuery {
    pub since_version: Option<i64>,
    pub category: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentPackSummaryDto {
    pub id: Uuid,
    pub slug: String,
    pub title: String,
    pub subtitle: String,
    pub description: String,
    pub category: String,
    pub tier: String,
    pub version: i64,
    pub tags: Vec<String>,
    pub game_count: i32,
    pub published_at: Option<i64>,
    pub updated_at: i64,
    pub entitled: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentPackListResponse {
    pub packs: Vec<ContentPackSummaryDto>,
    pub latest_version: i64,
    pub server_time_ms: i64,
}

fn parse_string_array(val: serde_json::Value) -> Vec<String> {
    val.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub async fn list_content_packs(
    State(state): State<AppState>,
    OptionalAuthUser(auth_user): OptionalAuthUser,
    Query(query): Query<ContentPacksQuery>,
) -> Result<Json<ContentPackListResponse>, ApiError> {
    let is_member = match auth_user {
        Some(u) => is_user_active_member(&state, u.user_id).await?,
        None => false,
    };

    let since_version = query.since_version.unwrap_or(0).max(0);
    let category = query
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let rows = sqlx::query(
        r#"
        SELECT id, slug, title, subtitle, description, category, tier, version, tags, game_count, published_at, updated_at
        FROM content_packs
        WHERE status = 'published'
          AND version > $1
          AND ($2::text IS NULL OR category = $2)
        ORDER BY published_at DESC NULLS LAST, created_at DESC
        "#,
    )
    .bind(since_version)
    .bind(category)
    .fetch_all(&state.db)
    .await?;

    let latest_version: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(version), 0)::bigint FROM content_packs WHERE status = 'published'",
    )
    .fetch_one(&state.db)
    .await?;

    let packs = rows
        .into_iter()
        .map(|r| {
            let tier: String = r.get("tier");
            let published_at: Option<DateTime<Utc>> = r.get("published_at");
            let updated_at: DateTime<Utc> = r.get("updated_at");
            let tags_val: serde_json::Value = r.get("tags");
            ContentPackSummaryDto {
                id: r.get("id"),
                slug: r.get("slug"),
                title: r.get("title"),
                subtitle: r.get("subtitle"),
                description: r.get("description"),
                category: r.get("category"),
                entitled: tier == "free" || is_member,
                tier,
                version: r.get("version"),
                tags: parse_string_array(tags_val),
                game_count: r.get("game_count"),
                published_at: published_at.map(|dt| dt.timestamp_millis()),
                updated_at: updated_at.timestamp_millis(),
            }
        })
        .collect();

    Ok(Json(ContentPackListResponse {
        packs,
        latest_version,
        server_time_ms: Utc::now().timestamp_millis(),
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentPackGameDto {
    pub id: Uuid,
    pub sort_order: i32,
    pub title: String,
    pub red_player: String,
    pub black_player: String,
    pub event: String,
    pub game_date: String,
    pub result: String,
    pub opening_tag: String,
    pub start_fen: String,
    pub moves_uci: String,
    pub pgn: String,
    pub fingerprint: String,
    pub tags: Vec<String>,
    pub notes: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentPackGamesResponse {
    pub pack: ContentPackSummaryDto,
    pub games: Vec<ContentPackGameDto>,
}

pub async fn get_content_pack_games(
    State(state): State<AppState>,
    OptionalAuthUser(auth_user): OptionalAuthUser,
    Path(pack_key): Path<String>,
) -> Result<Json<ContentPackGamesResponse>, ApiError> {
    let key_trimmed = pack_key.trim();
    if key_trimmed.is_empty() {
        return Err(ApiError::not_found(
            "content_pack_not_found",
            "专题谱包不存在",
        ));
    }

    let pack_row = if let Ok(uid) = Uuid::parse_str(key_trimmed) {
        sqlx::query(
            r#"
            SELECT id, slug, title, subtitle, description, category, tier, version, tags, game_count, published_at, updated_at
            FROM content_packs
            WHERE id = $1 AND status = 'published'
            "#,
        )
        .bind(uid)
        .fetch_optional(&state.db)
        .await?
    } else {
        sqlx::query(
            r#"
            SELECT id, slug, title, subtitle, description, category, tier, version, tags, game_count, published_at, updated_at
            FROM content_packs
            WHERE slug = $1 AND status = 'published'
            "#,
        )
        .bind(key_trimmed)
        .fetch_optional(&state.db)
        .await?
    };

    let Some(pack_row) = pack_row else {
        return Err(ApiError::not_found(
            "content_pack_not_found",
            "专题谱包不存在或未发布",
        ));
    };

    let pack_id: Uuid = pack_row.get("id");
    let tier: String = pack_row.get("tier");
    let is_member = match auth_user {
        Some(u) => is_user_active_member(&state, u.user_id).await?,
        None => false,
    };

    if tier == "member" && !is_member {
        return Err(ApiError::forbidden(
            "membership_required",
            "该专题谱包为会员专享，请登录或开通象棋X会员后拉取",
        ));
    }

    let published_at: Option<DateTime<Utc>> = pack_row.get("published_at");
    let updated_at: DateTime<Utc> = pack_row.get("updated_at");
    let pack_tags_val: serde_json::Value = pack_row.get("tags");

    let pack = ContentPackSummaryDto {
        id: pack_id,
        slug: pack_row.get("slug"),
        title: pack_row.get("title"),
        subtitle: pack_row.get("subtitle"),
        description: pack_row.get("description"),
        category: pack_row.get("category"),
        entitled: true,
        tier,
        version: pack_row.get("version"),
        tags: parse_string_array(pack_tags_val),
        game_count: pack_row.get("game_count"),
        published_at: published_at.map(|dt| dt.timestamp_millis()),
        updated_at: updated_at.timestamp_millis(),
    };

    let game_rows = sqlx::query(
        r#"
        SELECT id, sort_order, title, red_player, black_player, event, game_date, result,
               opening_tag, start_fen, moves_uci, pgn, fingerprint, tags, notes
        FROM content_pack_games
        WHERE pack_id = $1
        ORDER BY sort_order ASC, created_at ASC
        "#,
    )
    .bind(pack_id)
    .fetch_all(&state.db)
    .await?;

    let games = game_rows
        .into_iter()
        .map(|r| {
            let tags_val: serde_json::Value = r.get("tags");
            ContentPackGameDto {
                id: r.get("id"),
                sort_order: r.get("sort_order"),
                title: r.get("title"),
                red_player: r.get("red_player"),
                black_player: r.get("black_player"),
                event: r.get("event"),
                game_date: r.get("game_date"),
                result: r.get("result"),
                opening_tag: r.get("opening_tag"),
                start_fen: r.get("start_fen"),
                moves_uci: r.get("moves_uci"),
                pgn: r.get("pgn"),
                fingerprint: r.get("fingerprint"),
                tags: parse_string_array(tags_val),
                notes: r.get("notes"),
            }
        })
        .collect();

    Ok(Json(ContentPackGamesResponse { pack, games }))
}

#[derive(Deserialize)]
pub struct DailyPuzzleQuery {
    pub date: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyPuzzleListQuery {
    pub since_date: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyPuzzleDto {
    pub id: Uuid,
    pub puzzle_date: String,
    pub title: String,
    pub category: String,
    pub difficulty: String,
    pub stars: i16,
    pub fen: String,
    pub side_to_move: String,
    pub solution_iccs: Vec<String>,
    pub hint: String,
    pub source_label: String,
    pub version: i64,
    pub updated_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyPuzzleResponse {
    pub puzzle: DailyPuzzleDto,
    pub date: String,
    pub hit_source: String,
    pub day_index: i64,
    pub pool_slot_index: Option<i64>,
    pub enabled_pool_size: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm_seed: Option<String>,
}

#[derive(Serialize)]
pub struct DailyPuzzleListResponse {
    pub puzzles: Vec<DailyPuzzleDto>,
}

fn row_to_daily_puzzle_dto(r: &sqlx::postgres::PgRow) -> DailyPuzzleDto {
    let d: NaiveDate = r.get("puzzle_date");
    let updated_at: DateTime<Utc> = r.get("updated_at");
    let sol_val: serde_json::Value = r.get("solution_iccs");
    DailyPuzzleDto {
        id: r.get("id"),
        puzzle_date: d.format("%Y-%m-%d").to_string(),
        title: r.get("title"),
        category: r.get("category"),
        difficulty: r.get("difficulty"),
        stars: r.get("stars"),
        fen: r.get("fen"),
        side_to_move: r.get("side_to_move"),
        solution_iccs: parse_string_array(sol_val),
        hint: r.get("hint"),
        source_label: r.get("source_label"),
        version: r.get("version"),
        updated_at: updated_at.timestamp_millis(),
    }
}

async fn enabled_puzzle_pool_size(pool: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*)::bigint FROM puzzle_pool WHERE enabled = true")
        .fetch_one(pool)
        .await
}

pub async fn get_daily_puzzle(
    State(state): State<AppState>,
    Query(query): Query<DailyPuzzleQuery>,
) -> Result<Json<DailyPuzzleResponse>, ApiError> {
    let target_date = match query
        .date
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => NaiveDate::parse_from_str(raw, "%Y-%m-%d")
            .map_err(|_| ApiError::bad_request("invalid_date", "date 参数格式须为 YYYY-MM-DD"))?,
        None => today_utc8_date(),
    };

    let epoch = NaiveDate::from_ymd_opt(2026, 1, 1).expect("valid constant epoch date");
    let day_index = (target_date - epoch).num_days();
    let date_str = target_date.format("%Y-%m-%d").to_string();

    if let Some(row) = sqlx::query(
        r#"
        SELECT id, puzzle_date, title, category, difficulty, stars, fen, side_to_move,
               solution_iccs, hint, source_label, version, updated_at
        FROM daily_puzzles
        WHERE status = 'published' AND puzzle_date = $1
        "#,
    )
    .bind(target_date)
    .fetch_optional(&state.db)
    .await?
    {
        let enabled_pool_size = enabled_puzzle_pool_size(&state.db).await.unwrap_or(0);
        return Ok(Json(DailyPuzzleResponse {
            puzzle: row_to_daily_puzzle_dto(&row),
            date: date_str,
            hit_source: "override".to_string(),
            day_index,
            pool_slot_index: None,
            enabled_pool_size,
            algorithm_seed: None,
        }));
    }

    let pool_row = sqlx::query(
        r#"
        WITH pool AS (
            SELECT id, title, category, difficulty, stars, fen, side_to_move,
                   solution_iccs, hint, source_label, updated_at,
                   row_number() OVER (ORDER BY md5(id::text || ':xqpool1'), id) - 1 AS idx,
                   count(*) OVER () AS total_count
            FROM puzzle_pool
            WHERE enabled = true
        )
        SELECT id, idx, total_count, $1::date AS puzzle_date, title, category, difficulty, stars, fen, side_to_move,
               solution_iccs, hint, source_label, 1::bigint AS version, updated_at
        FROM pool
        WHERE idx = (($2::bigint % NULLIF(total_count, 0)) + total_count) % NULLIF(total_count, 0)
        LIMIT 1
        "#,
    )
    .bind(target_date)
    .bind(day_index)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| {
        ApiError::not_found(
            "daily_puzzle_not_found",
            "该日期暂无已发布的云端每日一局，且自动题库池为空",
        )
    })?;

    let pool_id: Uuid = pool_row.get("id");
    let slot_index: i64 = pool_row.get("idx");
    let enabled_pool_size: i64 = pool_row.get("total_count");

    Ok(Json(DailyPuzzleResponse {
        puzzle: row_to_daily_puzzle_dto(&pool_row),
        date: date_str,
        hit_source: "pool_rotation".to_string(),
        day_index,
        pool_slot_index: Some(slot_index),
        enabled_pool_size,
        algorithm_seed: Some(format!("{pool_id}:xqpool1")),
    }))
}

pub async fn list_daily_puzzles(
    State(state): State<AppState>,
    Query(query): Query<DailyPuzzleListQuery>,
) -> Result<Json<DailyPuzzleListResponse>, ApiError> {
    let since_date = match query
        .since_date
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(NaiveDate::parse_from_str(raw, "%Y-%m-%d").map_err(|_| {
            ApiError::bad_request("invalid_date", "sinceDate 参数格式须为 YYYY-MM-DD")
        })?),
        None => None,
    };
    let limit = query.limit.unwrap_or(30).clamp(1, 90);

    let rows = sqlx::query(
        r#"
        SELECT id, puzzle_date, title, category, difficulty, stars, fen, side_to_move,
               solution_iccs, hint, source_label, version, updated_at
        FROM daily_puzzles
        WHERE status = 'published'
          AND ($1::date IS NULL OR puzzle_date >= $1)
        ORDER BY puzzle_date DESC
        LIMIT $2
        "#,
    )
    .bind(since_date)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;

    let puzzles = rows.iter().map(row_to_daily_puzzle_dto).collect();
    Ok(Json(DailyPuzzleListResponse { puzzles }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pgn_batch_extracts_multiple_games_and_stable_fingerprints() {
        let pgn = r#"[Event "橘中秘顺炮"]
[Red "橘中秘"]
[Black "古谱"]
[Date "1632-01-01"]
[Result "1-0"]
[Opening "顺炮直车对横车"]

1. h2e2 h9g7 {注释} 2. h0g2 (2. b0c2) i0h0 1-0

[Event "梅花谱屏风马"]
[Red "梅花谱"]
[Black "王再越"]
[Result "0-1"]

1. h2-e2 h9-g7 2. h0-g2 g6-g5 0-1
"#;

        let parsed = parse_pgn_batch(pgn);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].red_player, "橘中秘");
        assert_eq!(parsed[0].black_player, "古谱");
        assert_eq!(parsed[0].opening_tag, "顺炮直车对横车");
        assert_eq!(parsed[0].moves_uci, "h2e2 h9g7 h0g2 i0h0");
        assert_eq!(parsed[0].fingerprint.len(), 32);

        assert_eq!(parsed[1].title, "梅花谱屏风马");
        assert_eq!(parsed[1].moves_uci, "h2e2 h9g7 h0g2 g6g5");
        assert_ne!(parsed[0].fingerprint, parsed[1].fingerprint);
    }

    #[test]
    fn parse_pgn_batch_ignores_variations_and_matches_normalized_iccs_fp() {
        let a = parse_pgn_batch("[Event \"G1\"]\n\n1. h2e2 h9g7 *\n");
        let b = parse_pgn_batch("[Event \"G1 copy\"]\n\n1. H2-E2 (1... b9c7) H9-G7 {note} *\n");
        assert_eq!(a[0].fingerprint, b[0].fingerprint);
    }

    #[test]
    fn puzzle_fingerprint_normalizes_fen_spacing_and_iccs_case() {
        let a = puzzle_fingerprint("4k4/9/9/9/9/9/9/4R4/9/4K4 w - - 0 1", &["e2e9".to_string()]);
        let b = puzzle_fingerprint(
            " 4k4/9/9/9/9/9/9/4R4/9/4K4   w  - - 0 1 ",
            &["E2-E9".to_string()],
        );
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
    }
}
