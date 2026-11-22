use std::net::SocketAddr;

use tracing_subscriber::EnvFilter;
use xqs_api::{build_app, lazy_pg_pool, run_migrations, Config};

#[tokio::main]
async fn main() {
    let config = Config::from_env();
    init_tracing(config.log_json);

    if config.jwt_private_key_hex.is_none() && !config.allow_dev_auth {
        tracing::error!(
            "XQS_JWT_PRIVATE_KEY_HEX (64 hex chars) is required unless XQS_ALLOW_DEV_AUTH=true"
        );
        std::process::exit(1);
    }

    if config.auto_migrate {
        let pool = lazy_pg_pool(&config.database_url).expect("create postgres pool");
        if let Err(err) = run_migrations(&pool).await {
            tracing::error!(error = %err, "failed to run database migrations");
            std::process::exit(1);
        }
        tracing::info!("database migrations up to date");
    }

    let addr: SocketAddr = config
        .bind_addr
        .parse()
        .expect("XQS_BIND must be a valid socket address");
    let app = build_app(config).expect("build xqs_api router");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind TCP listener");
    tracing::info!(%addr, "xiangqix-server listening");

    // Attach the TCP peer as ConnectInfo. OTP limits use it only when
    // XQS_TRUST_PROXY is false; oneshot tests omit the extension and still succeed.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("serve HTTP server");
}

fn init_tracing(json: bool) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,xqs_api=debug"));
    if json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
