//! A server that keeps its users, invites and replay protection across restarts.
//!
//! Usage: `durable_server <data-dir> [bind-address]` (default `127.0.0.1:8787`).
//! `<data-dir>/server.seed` must hold 32 random bytes made out of band, for example
//! `openssl rand -out <data-dir>/server.seed 32`. The first start prints the first
//! administrator's invite code once. Press Enter to stop: the graceful stop closes the nonce
//! store; killing the process leaves it needing recovery.
//!
//! Before exposing this to a network, put a connection and request-rate limit in front of the
//! service (for example tower's `ConcurrencyLimitLayer` and `RateLimitLayer`): `JackLayer`
//! verifies every signature, which costs CPU, and does not limit unauthenticated traffic.
#[cfg(any(target_os = "linux", windows))]
use hyper::{body::Incoming, server::conn::http1};
#[cfg(any(target_os = "linux", windows))]
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
#[cfg(any(target_os = "linux", windows))]
use rmcp_embedding::{durable_server::build_durable_service, Counts};
#[cfg(any(target_os = "linux", windows))]
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[cfg(any(target_os = "linux", windows))]
use tower::ServiceExt;

#[cfg(any(target_os = "linux", windows))]
fn unix_time_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before Unix epoch")
        .as_secs() as i64
}

#[cfg(any(target_os = "linux", windows))]
fn create_data_dir(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(path)
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let dir = std::path::PathBuf::from(
        args.next()
            .ok_or("usage: durable_server <data-dir> [bind-address]")?,
    );
    let bind = args.next().unwrap_or_else(|| "127.0.0.1:8787".to_owned());
    create_data_dir(&dir)?;

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    let authority = listener.local_addr()?.to_string();
    // The audience is the deployment identity: it must stay the same across restarts.
    let audience = format!("http://{authority}/mcp");
    let (service, handle) = build_durable_service(
        &dir,
        authority,
        audience.clone(),
        Counts::default(),
        Arc::new(Mutex::new("example note".to_owned())),
        Arc::new(unix_time_now),
    )?;
    if let Some(code) = &handle.first_invite {
        println!("first administrator invite (shown once): {code}");
    }
    println!("serving {audience}; press Enter to stop");

    let stop = tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    });
    let accept = async {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(connection) => connection,
                Err(error) => break error,
            };
            let service = service.clone();
            tokio::spawn(async move {
                let tower = tower::service_fn(move |request: hyper::Request<Incoming>| {
                    let service = service.clone();
                    async move {
                        tokio::time::timeout(Duration::from_secs(10), service.oneshot(request))
                            .await
                            .expect("request deadline exceeded")
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), TowerToHyperService::new(tower))
                    .await;
            });
        }
    };
    tokio::select! {
        _ = stop => {}
        error = accept => return Err(error.into()),
    }
    handle
        .close()
        .map_err(|e| format!("closing the nonce store: {e:?}"))?;
    println!("stopped cleanly");
    Ok(())
}

#[cfg(not(any(target_os = "linux", windows)))]
fn main() {
    eprintln!("the durable nonce store is available on Linux and Windows only");
}
