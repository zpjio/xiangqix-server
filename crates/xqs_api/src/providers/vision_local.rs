//! Local zero-cost ONNX Xiangqi board recognizer backed by `xq_link_vision`.
//!
//! Compile with `--features local-vision` and mount `board_loc.onnx` + `board_grid.onnx`
//! (configured via `XQS_VISION_MODEL_DIR` or `XQS_VISION_LOCAL_LOC_MODEL` / `XQS_VISION_LOCAL_GRID_MODEL`).
//! Concurrency is bounded by a Tokio `Semaphore` so CPU inference never starves API handlers.

use std::path::PathBuf;
use std::sync::Arc;
#[cfg(feature = "local-vision")]
use std::time::Instant;

use tokio::sync::Semaphore;

pub const DEFAULT_LOCAL_VISION_CONCURRENCY: usize = 2;

#[derive(Clone, Debug)]
pub struct LocalVisionOutcome {
    pub fen: String,
    pub active_turn: &'static str,
    pub was_flipped: bool,
    pub confidence_pct: u8,
    pub piece_count: usize,
    pub latency_ms: i32,
}

#[derive(Clone, Debug)]
pub struct LocalVisionStatus {
    pub compiled: bool,
    pub ready: bool,
    pub concurrency: usize,
    pub loc_model_path: Option<String>,
    pub grid_model_path: Option<String>,
}

#[cfg(feature = "local-vision")]
struct LoadedModels {
    locator: std::sync::Mutex<xq_link_vision::TractBoardCornerLocator>,
    grid: std::sync::Mutex<xq_link_vision::TractBoardGridRecognizer>,
}

pub struct LocalVisionEngine {
    #[allow(dead_code)] // 仅在 local-vision feature 下的 try_recognize 使用
    semaphore: Arc<Semaphore>,
    status: LocalVisionStatus,
    #[cfg(feature = "local-vision")]
    models: Option<Arc<LoadedModels>>,
}

impl LocalVisionEngine {
    pub fn from_paths(
        model_dir: Option<&str>,
        loc_model: Option<&str>,
        grid_model: Option<&str>,
        concurrency: usize,
    ) -> Self {
        let concurrency = concurrency.clamp(1, 8);
        let loc_path = resolve_model_path(loc_model, model_dir, "board_loc.onnx");
        let grid_path = resolve_model_path(grid_model, model_dir, "board_grid.onnx");

        #[cfg(feature = "local-vision")]
        {
            let loaded = match (loc_path.as_ref(), grid_path.as_ref()) {
                (Some(lp), Some(gp)) if lp.is_file() && gp.is_file() => {
                    match (
                        xq_link_vision::TractBoardCornerLocator::load_onnx(lp, "server-loc", 0),
                        xq_link_vision::TractBoardGridRecognizer::load_onnx(gp, "server-grid", 0),
                    ) {
                        (Ok(locator), Ok(grid)) => {
                            tracing::info!(
                                loc = %lp.display(),
                                grid = %gp.display(),
                                concurrency,
                                "本地 ONNX 0 成本识谱引擎已加载"
                            );
                            Some(Arc::new(LoadedModels {
                                locator: std::sync::Mutex::new(locator),
                                grid: std::sync::Mutex::new(grid),
                            }))
                        }
                        (Err(e), _) | (_, Err(e)) => {
                            tracing::warn!(error = %e, "本地 ONNX 识谱模型加载失败，将回退云端 VLM");
                            None
                        }
                    }
                }
                _ => None,
            };

            Self {
                semaphore: Arc::new(Semaphore::new(concurrency)),
                status: LocalVisionStatus {
                    compiled: true,
                    ready: loaded.is_some(),
                    concurrency,
                    loc_model_path: loc_path.map(|p| p.display().to_string()),
                    grid_model_path: grid_path.map(|p| p.display().to_string()),
                },
                models: loaded,
            }
        }

        #[cfg(not(feature = "local-vision"))]
        {
            Self {
                semaphore: Arc::new(Semaphore::new(concurrency)),
                status: LocalVisionStatus {
                    compiled: false,
                    ready: false,
                    concurrency,
                    loc_model_path: loc_path.map(|p| p.display().to_string()),
                    grid_model_path: grid_path.map(|p| p.display().to_string()),
                },
            }
        }
    }

    pub fn disabled() -> Self {
        Self::from_paths(None, None, None, DEFAULT_LOCAL_VISION_CONCURRENCY)
    }

    pub fn status(&self) -> &LocalVisionStatus {
        &self.status
    }

    pub fn is_ready(&self) -> bool {
        self.status.ready
    }

    /// Attempts zero-cost local ONNX recognition. Returns `Some(outcome)` only when
    /// the detected board is structurally valid and meets `min_confidence_pct`.
    pub async fn try_recognize(
        &self,
        image_data_url: &str,
        min_confidence_pct: u8,
    ) -> Option<LocalVisionOutcome> {
        #[cfg(not(feature = "local-vision"))]
        {
            let _ = (image_data_url, min_confidence_pct);
            None
        }

        #[cfg(feature = "local-vision")]
        {
            let models = self.models.as_ref()?.clone();
            let (_, b64) = image_data_url.split_once(";base64,")?;
            let decoded_bytes =
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64.trim())
                    .ok()?;

            let permit = self.semaphore.clone().acquire_owned().await.ok()?;
            let started = Instant::now();

            let res = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let dyn_img = xq_link_vision::RgbaFrame::from_image_bytes(&decoded_bytes).ok()?;
                let mut loc = models.locator.lock().ok()?;
                let mut grid = models.grid.lock().ok()?;
                let rec = xq_link_vision::recognize_static_image_v2(
                    &dyn_img,
                    None,
                    Some(&mut *loc),
                    Some(&mut *grid),
                    xq_rules::Color::Red,
                )
                .ok()?;

                let conf = rec.confidence_pct.unwrap_or(0);
                if !rec.valid_setup || conf < min_confidence_pct {
                    return None;
                }
                let (board, _) = crate::xiangqi_validate::parse_fen(&rec.fen).ok()?;
                let mut rk = 0usize;
                let mut bk = 0usize;
                for row in &board {
                    for cell in row {
                        match cell {
                            Some('K') => rk += 1,
                            Some('k') => bk += 1,
                            _ => {}
                        }
                    }
                }
                if rk != 1 || bk != 1 {
                    return None;
                }
                let was_flipped = rec.orientation == xq_link_vision::Orientation::BlackBottom;
                Some(LocalVisionOutcome {
                    fen: rec.fen,
                    active_turn: "red",
                    was_flipped,
                    confidence_pct: conf,
                    piece_count: rec.piece_count,
                    latency_ms: i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX),
                })
            })
            .await
            .ok()
            .flatten();

            res
        }
    }
}

fn resolve_model_path(
    explicit: Option<&str>,
    dir: Option<&str>,
    default_file: &str,
) -> Option<PathBuf> {
    if let Some(p) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(p));
    }
    dir.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|d| PathBuf::from(d).join(default_file))
}
