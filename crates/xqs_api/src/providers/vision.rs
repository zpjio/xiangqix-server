//! OpenAI-compatible Multimodal Vision client for Xiangqi board-to-FEN recognition.
//!
//! Default endpoint targets Aliyun Bailian DashScope (`https://dashscope.aliyuncs.com/compatible-mode/v1`)
//! with `qwen-vl-max` for low-latency domestic ECS deployment and compliance. Any OpenAI-compatible
//! multimodal vision endpoint (Zhipu GLM-4V, Volcengine Ark, SiliconFlow, vLLM, etc.) works via env config.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::xiangqi_validate::parse_fen;

pub const DEFAULT_VISION_API_BASE: &str = "https://dashscope.aliyuncs.com/compatible-mode/v1";
pub const DEFAULT_VISION_MODEL: &str = "qwen-vl-max";
pub const DEFAULT_VISION_TIMEOUT_SEC: u64 = 20;

#[derive(Clone, Debug)]
pub struct VisionRecognition {
    pub fen: String,
    pub active_turn: &'static str, // "red" | "black"
    pub was_flipped: bool,
    pub title: String,
    pub summary: String,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
}

#[derive(Debug)]
pub enum VisionError {
    NotConfigured,
    NotXiangqiBoard(String),
    InvalidFen(String),
    UpstreamTimeout,
    UpstreamFailed(String),
}

pub struct VisionClient {
    http: reqwest::Client,
    api_base: String,
    api_key: Option<String>,
    model: String,
}

#[derive(Debug, Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<ChatChoice>,
    #[serde(default)]
    usage: Option<ChatUsage>,
}

#[derive(Debug, Deserialize, Default)]
struct ChatUsage {
    #[serde(default)]
    prompt_tokens: u32,
    #[serde(default)]
    completion_tokens: u32,
    #[serde(default)]
    total_tokens: u32,
}

#[derive(Debug, Deserialize)]
struct ChatChoice {
    message: ChatMessage,
}

#[derive(Debug, Deserialize)]
struct ChatMessage {
    content: serde_json::Value,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct RawVisionPayload {
    #[serde(default)]
    is_xiangqi_board: bool,
    #[serde(default)]
    board_fen: String,
    #[serde(default)]
    active_turn: String,
    #[serde(default)]
    was_flipped: bool,
    #[serde(default)]
    suggested_title: String,
    #[serde(default)]
    piece_summary: String,
}

impl VisionClient {
    pub fn new(api_base: String, api_key: Option<String>, model: String, timeout_sec: u64) -> Self {
        let clamped_timeout = timeout_sec.clamp(5, 45);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(clamped_timeout))
            .connect_timeout(Duration::from_secs(8))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let clean_base = api_base.trim().trim_end_matches('/').to_string();
        let clean_model = if model.trim().is_empty() {
            DEFAULT_VISION_MODEL.to_string()
        } else {
            model.trim().to_string()
        };

        Self {
            http,
            api_base: if clean_base.is_empty() {
                DEFAULT_VISION_API_BASE.to_string()
            } else {
                clean_base
            },
            api_key: api_key
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            model: clean_model,
        }
    }

    pub fn disabled() -> Self {
        Self::new(
            DEFAULT_VISION_API_BASE.to_string(),
            None,
            DEFAULT_VISION_MODEL.to_string(),
            DEFAULT_VISION_TIMEOUT_SEC,
        )
    }

    pub fn is_configured(&self) -> bool {
        self.api_key.is_some()
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub async fn recognize_board_to_fen(
        &self,
        image_data_url: &str,
    ) -> Result<VisionRecognition, VisionError> {
        let Some(api_key) = self.api_key.as_deref() else {
            return Err(VisionError::NotConfigured);
        };
        self.recognize_board_to_fen_with_target(
            image_data_url,
            &self.api_base,
            api_key,
            &self.model,
            None,
        )
        .await
    }

    pub async fn recognize_board_to_fen_with_target(
        &self,
        image_data_url: &str,
        api_base: &str,
        api_key: &str,
        model: &str,
        timeout_sec: Option<u64>,
    ) -> Result<VisionRecognition, VisionError> {
        let clean_key = api_key.trim();
        if clean_key.is_empty() {
            return Err(VisionError::NotConfigured);
        }
        let clean_base = api_base.trim().trim_end_matches('/');
        let clean_model = if model.trim().is_empty() {
            DEFAULT_VISION_MODEL
        } else {
            model.trim()
        };
        let url = format!("{clean_base}/chat/completions");
        let system_prompt = "你是专业的中国象棋视觉排局识别器。请严格输出合法 JSON 对象，不要包含额外解释文本。严禁臆造不存在的棋子，逐行逐列核对每行相加严格等于 9 列，共 10 行。";
        let user_prompt = [
            "请精确识别这张中国象棋棋盘图像，并严格输出如下 JSON 字段：",
            r#"{"isXiangqiBoard": true/false, "boardFen": "10行9列FEN盘面", "activeTurn": "w" 或 "b", "wasFlipped": true/false, "suggestedTitle": "简短标题(<=16字)", "pieceSummary": "简短子力说明(<=50字)"}"#,
            "规则说明：",
            "1. boardFen 从棋盘最上方第 1 横线（黑方底线）到最下方第 10 横线（红方底线），共 10 行，用 '/' 分隔；每行从左到右共 9 个交叉点，连续空位用数字 1-9 表示。",
            "2. 红方棋子大写：帅=K, 仕/士=A, 相/象=B, 马/傌=N, 车/俥=R, 炮/砲=C, 兵=P。",
            "3. 黑方棋子小写：将=k, 士=a, 象=b, 马/馬=n, 车/車=r, 炮/砲=c, 卒=p。",
            "4. 若红方在上方、黑方在下方（翻转视角），请先还原为“黑上红下”的标准方向再输出 boardFen，并将 wasFlipped 设为 true。",
            "5. 若图中无法找到清晰的中国象棋棋盘，将 isXiangqiBoard 设为 false。",
        ]
        .join("\n");

        let body = json!({
            "model": clean_model,
            "temperature": 0.0,
            "max_tokens": 512,
            "response_format": { "type": "json_object" },
            "messages": [
                {
                    "role": "system",
                    "content": system_prompt
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "image_url",
                            "image_url": { "url": image_data_url }
                        },
                        {
                            "type": "text",
                            "text": user_prompt
                        }
                    ]
                }
            ]
        });

        let mut req_builder = self.http.post(&url).bearer_auth(clean_key).json(&body);
        if let Some(secs) = timeout_sec {
            req_builder = req_builder.timeout(Duration::from_secs(secs.clamp(5, 45)));
        }
        let resp = req_builder.send().await.map_err(|e| {
            if e.is_timeout() {
                VisionError::UpstreamTimeout
            } else {
                VisionError::UpstreamFailed(format!("vision request error: {e}"))
            }
        })?;

        let status = resp.status();
        let raw_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let snippet: String = raw_text.chars().take(180).collect();
            tracing::warn!(
                status = %status,
                model = %clean_model,
                body = %snippet,
                "vision upstream returned non-2xx"
            );
            return Err(VisionError::UpstreamFailed(format!(
                "upstream HTTP {status}"
            )));
        }

        let parsed_resp: ChatCompletionResponse = serde_json::from_str(&raw_text).map_err(|e| {
            VisionError::UpstreamFailed(format!("invalid chat completion payload: {e}"))
        })?;

        let Some(first) = parsed_resp.choices.first() else {
            return Err(VisionError::UpstreamFailed(
                "empty choices from vision model".to_string(),
            ));
        };

        let content_text = extract_message_text(&first.message.content);
        let json_slice = extract_json_object(&content_text).ok_or_else(|| {
            VisionError::UpstreamFailed("vision model did not return a JSON object".to_string())
        })?;

        let payload: RawVisionPayload = serde_json::from_str(json_slice).map_err(|e| {
            VisionError::UpstreamFailed(format!("failed to parse vision JSON: {e}"))
        })?;

        if !payload.is_xiangqi_board || payload.board_fen.trim().is_empty() {
            return Err(VisionError::NotXiangqiBoard(
                "未在图片中检测到清晰的中国象棋棋盘，请上传包含完整十横九纵棋盘的截图".to_string(),
            ));
        }

        let turn_lower = payload.active_turn.trim().to_ascii_lowercase();
        let (turn_code, active_turn) = if turn_lower == "b" || turn_lower == "black" {
            ("b", "black")
        } else {
            ("w", "red")
        };

        let full_fen = normalize_and_validate_board_fen(&payload.board_fen, turn_code)?;

        let title: String = {
            let t = payload.suggested_title.trim();
            if t.is_empty() {
                "识谱摆局".to_string()
            } else {
                t.chars().take(20).collect()
            }
        };
        let summary: String = {
            let s = payload.piece_summary.trim();
            if s.is_empty() {
                "已完成 10×9 盘面校验".to_string()
            } else {
                s.chars().take(60).collect()
            }
        };

        let usage = parsed_resp.usage.unwrap_or_default();
        let total_tokens = if usage.total_tokens > 0 {
            usage.total_tokens
        } else {
            usage.prompt_tokens.saturating_add(usage.completion_tokens)
        };
        Ok(VisionRecognition {
            fen: full_fen,
            active_turn,
            was_flipped: payload.was_flipped,
            title,
            summary,
            prompt_tokens: usage.prompt_tokens,
            completion_tokens: usage.completion_tokens,
            total_tokens,
        })
    }
}

fn extract_message_text(content: &serde_json::Value) -> String {
    match content {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(items) => {
            let mut out = String::new();
            for item in items {
                if let Some(t) = item.get("text").and_then(|v| v.as_str()) {
                    out.push_str(t);
                }
            }
            out
        }
        other => other.to_string(),
    }
}

fn extract_json_object(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```JSON"))
        .or_else(|| trimmed.strip_prefix("```"))
        .map(str::trim)
        .map(|s| s.strip_suffix("```").unwrap_or(s).trim())
        .unwrap_or(trimmed);

    let start = stripped.find('{')?;
    let end = stripped.rfind('}')?;
    if end < start {
        return None;
    }
    Some(&stripped[start..=end])
}

fn normalize_and_validate_board_fen(
    raw_board_fen: &str,
    turn_code: &str,
) -> Result<String, VisionError> {
    let board_part = raw_board_fen.split_whitespace().next().unwrap_or("").trim();
    if board_part.is_empty() {
        return Err(VisionError::InvalidFen(
            "识别结果缺少有效盘面，请裁剪棋盘区域后重试".to_string(),
        ));
    }

    let full_fen = format!("{board_part} {turn_code} - - 0 1");
    let (board, _) = parse_fen(&full_fen).map_err(|reason| {
        VisionError::InvalidFen(format!(
            "识别出的盘面行列数不完整（{reason}），请尝试裁剪棋盘区域后重试"
        ))
    })?;

    let mut red_kings = 0usize;
    let mut black_kings = 0usize;
    for row in &board {
        for cell in row {
            match cell {
                Some('K') => red_kings += 1,
                Some('k') => black_kings += 1,
                _ => {}
            }
        }
    }
    if red_kings != 1 || black_kings != 1 {
        return Err(VisionError::InvalidFen(
            "识别出的盘面缺少红帅或黑将，请调整拍摄角度后重试".to_string(),
        ));
    }

    Ok(full_fen)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_plain_and_fenced_json() {
        let plain = r#"{"isXiangqiBoard":true,"boardFen":"4k4/9/9/9/9/9/9/9/9/4K4"}"#;
        assert_eq!(extract_json_object(plain), Some(plain));

        let fenced = "```json\n{\"isXiangqiBoard\":true}\n```";
        assert_eq!(
            extract_json_object(fenced),
            Some("{\"isXiangqiBoard\":true}")
        );

        let noisy = "结果如下：\n{\"ok\":1}\n完毕";
        assert_eq!(extract_json_object(noisy), Some("{\"ok\":1}"));
    }

    #[test]
    fn validates_and_normalizes_xiangqi_fen() {
        let init = "rnbakabnr/9/1c5c1/p1p1p1p1p/9/9/P1P1P1P1P/1C5C1/9/RNBAKABNR";
        assert_eq!(
            normalize_and_validate_board_fen(init, "w").unwrap(),
            format!("{init} w - - 0 1")
        );

        let with_extra = "4k4/9/9/9/9/9/9/9/9/4K4 b - - 0 1";
        assert_eq!(
            normalize_and_validate_board_fen(with_extra, "b").unwrap(),
            "4k4/9/9/9/9/9/9/9/9/4K4 b - - 0 1"
        );

        // Missing black king
        assert!(matches!(
            normalize_and_validate_board_fen("9/9/9/9/9/9/9/9/9/4K4", "w"),
            Err(VisionError::InvalidFen(_))
        ));

        // Wrong row count
        assert!(matches!(
            normalize_and_validate_board_fen("4k4/9/4K4", "w"),
            Err(VisionError::InvalidFen(_))
        ));

        // Wrong column sum
        assert!(matches!(
            normalize_and_validate_board_fen("4k5/9/9/9/9/9/9/9/9/4K4", "w"),
            Err(VisionError::InvalidFen(_))
        ));
    }
}
