//! Static file serving for the Vite-built admin SPA at `/admin`.

use std::path::{Path, PathBuf};

use axum::extract::{Path as AxumPath, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use tokio::fs;

use crate::config::Config;
use crate::error::ApiError;
use crate::routes::admin::enforce_access_mode;
use crate::state::AppState;

const ADMIN_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'";

fn admin_dist_missing() -> ApiError {
    ApiError::service_unavailable(
        "admin_ui_not_packaged",
        "管理端前端未安装。请设置 XQS_ADMIN_DIST 或部署 dist 至 /usr/local/share/xiangqix-admin",
    )
}

fn dist_root(config: &Config) -> Result<&Path, ApiError> {
    let Some(root) = config.admin_dist.as_deref() else {
        return Err(admin_dist_missing());
    };
    if !root.is_dir() {
        return Err(admin_dist_missing());
    }
    Ok(root)
}

fn not_found() -> ApiError {
    ApiError::not_found("not_found", "resource not found")
}

/// Real files (hashed assets, icons) must 404 when missing. Extension-less
/// routes fall back to `index.html` so the SPA can handle them.
fn looks_like_file_request(rel: &str) -> bool {
    let rel = rel.trim_matches('/');
    if rel.is_empty() {
        return false;
    }
    rel.starts_with("assets/")
        || rel
            .rsplit('/')
            .next()
            .is_some_and(|segment| segment.contains('.'))
}

fn canonicalize_inside(root_canon: &Path, candidate: &Path) -> Result<PathBuf, ApiError> {
    let canon = candidate.canonicalize().map_err(|_| not_found())?;
    if !canon.starts_with(root_canon) {
        return Err(not_found());
    }
    Ok(canon)
}

/// Rejects `..` segments and ensures the resolved path stays under `root`.
pub(crate) fn resolve_admin_dist_path(
    root: &Path,
    request_path: &str,
) -> Result<PathBuf, ApiError> {
    let root_canon = root.canonicalize().map_err(|_| admin_dist_missing())?;

    let rel = request_path.trim().trim_start_matches('/');
    if rel.contains('\0') || rel.split('/').any(|p| p == "..") {
        return Err(not_found());
    }

    let candidate = if rel.is_empty() {
        root_canon.join("index.html")
    } else {
        root_canon.join(rel)
    };

    if candidate.is_file() {
        return canonicalize_inside(&root_canon, &candidate);
    }

    if looks_like_file_request(rel) {
        return Err(not_found());
    }

    let index = root_canon.join("index.html");
    if index.is_file() {
        return canonicalize_inside(&root_canon, &index);
    }

    Err(not_found())
}

fn content_type_for(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("ttf") => "font/ttf",
        Some("map") => "application/json",
        _ => "application/octet-stream",
    }
}

fn cache_control_for(rel: &str, served: &Path) -> &'static str {
    let rel = rel.trim_start_matches('/');
    let is_asset = rel.starts_with("assets/");
    let is_index = served.file_name().and_then(|n| n.to_str()) == Some("index.html");
    if is_asset && !is_index {
        "public, max-age=31536000, immutable"
    } else {
        "no-store, no-cache, must-revalidate"
    }
}

async fn serve_admin_file(
    state: &AppState,
    headers: HeaderMap,
    rel: &str,
) -> Result<Response, ApiError> {
    enforce_access_mode(&headers, &state.config)?;
    let root = dist_root(&state.config)?;
    let file_path = resolve_admin_dist_path(root, rel)?;
    let bytes = fs::read(&file_path)
        .await
        .map_err(|e| ApiError::internal(format!("read admin static file: {e}")))?;

    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, content_type_for(&file_path)),
            (CACHE_CONTROL, cache_control_for(rel, &file_path)),
            (X_FRAME_OPTIONS, "DENY"),
            (X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (CONTENT_SECURITY_POLICY, ADMIN_CSP),
        ],
        bytes,
    )
        .into_response())
}

pub async fn admin_ui_index(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    serve_admin_file(&state, headers, "").await
}

pub async fn admin_ui_static(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(path): AxumPath<String>,
) -> Result<Response, ApiError> {
    serve_admin_file(&state, headers, &path).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn resolve_rejects_path_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("index.html"), "<!doctype html>").unwrap();
        let err = resolve_admin_dist_path(root, "../etc/passwd").unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_FOUND);
    }

    #[test]
    fn resolve_serves_index_for_spa_route() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("index.html"), "<!doctype html>").unwrap();
        let p = resolve_admin_dist_path(root, "users/list").unwrap();
        assert_eq!(p.file_name().and_then(|n| n.to_str()), Some("index.html"));
    }

    #[test]
    fn resolve_serves_existing_asset() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let assets = root.join("assets");
        std::fs::create_dir_all(&assets).unwrap();
        let mut f = std::fs::File::create(assets.join("app.js")).unwrap();
        f.write_all(b"console.log(1)").unwrap();
        std::fs::write(root.join("index.html"), "<!doctype html>").unwrap();
        let p = resolve_admin_dist_path(root, "assets/app.js").unwrap();
        assert!(p.ends_with("assets/app.js"));
    }

    #[test]
    fn resolve_missing_asset_does_not_fall_back_to_index() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("index.html"), "<!doctype html>").unwrap();
        let err = resolve_admin_dist_path(root, "assets/missing.js").unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_FOUND);
    }

    #[test]
    fn resolve_rejects_index_symlink_outside_dist() {
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, "secret").unwrap();

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::os::unix::fs::symlink(&secret, root.join("index.html")).unwrap();

        let err = resolve_admin_dist_path(root, "users/list").unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_FOUND);
    }
}
