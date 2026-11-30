//! A server that keeps its users, invites and replay protection across restarts.
//!
//! ```text
//! durable_server init   <data-dir> <audience>                   # once, new deployment
//! durable_server invite <data-dir>                              # first invite lost or expired
//! durable_server serve  <data-dir> <audience> [bind-address]    # every start
//! ```
//!
//! `<data-dir>/server.seed` must hold 32 random bytes made out of band, for example
//! `openssl rand -out <data-dir>/server.seed 32` (mode 0600 on Unix). `<audience>` is the
//! deployment identity, for example `https://jack.example.org/mcp`: keep it identical across
//! restarts, whatever address is bound. `init` and `invite` print the first administrator's
//! invite code once, to the terminal that ran them; do not capture that output in a service
//! log. `serve` never prints a code, refuses an incomplete directory, and appends native tool
//! events to `<data-dir>/audit.jsonl`. Stop it with Ctrl-C or SIGTERM: the graceful stop closes
//! the nonce store, while a kill leaves it needing recovery.
//!
//! Before exposing `serve` to a network, put a connection and request-rate limit in front of it
//! (for example tower's `ConcurrencyLimitLayer` and `RateLimitLayer`): `JackLayer` verifies every
//! signature, which costs CPU, and does not limit unauthenticated traffic.
#[cfg(any(target_os = "linux", windows))]
use hyper::{body::Incoming, server::conn::http1};
#[cfg(any(target_os = "linux", windows))]
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
#[cfg(any(target_os = "linux", windows))]
use rmcp_embedding::{
    durable_server::{build_durable_service, initialize, issue_first_admin_invite},
    Counts,
};
#[cfg(any(target_os = "linux", windows))]
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[cfg(any(target_os = "linux", windows))]
use tower::ServiceExt;

#[cfg(any(target_os = "linux", windows))]
type BoxError = Box<dyn std::error::Error>;

#[cfg(any(target_os = "linux", windows))]
const USAGE: &str = "usage:\n  durable_server init   <data-dir> <audience>\n  durable_server invite <data-dir>\n  durable_server serve  <data-dir> <audience> [bind-address]";

#[cfg(any(target_os = "linux", windows))]
fn unix_time_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before Unix epoch")
        .as_secs() as i64
}

/// `host[:port]` of the audience URL: the Host header clients send.
#[cfg(any(target_os = "linux", windows))]
fn authority_of(audience: &str) -> Result<String, BoxError> {
    let rest = audience
        .split_once("://")
        .ok_or("audience must be a URL such as https://jack.example.org/mcp")?
        .1;
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return Err("audience has no host".into());
    }
    Ok(authority.to_owned())
}

#[cfg(any(target_os = "linux", windows))]
fn print_invite(code: &str) {
    println!("first administrator invite (shown once, valid 10 minutes): {code}");
}

/// Resolves on Ctrl-C, and on SIGTERM where the platform has it.
#[cfg(any(target_os = "linux", windows))]
async fn stop_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = term.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

#[cfg(any(target_os = "linux", windows))]
async fn serve(dir: PathBuf, audience: String, bind: String) -> Result<(), BoxError> {
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    let (service, handle) = build_durable_service(
        &dir,
        authority_of(&audience)?,
        audience.clone(),
        Counts::default(),
        Arc::new(Mutex::new("example note".to_owned())),
        Arc::new(unix_time_now),
    )?;
    println!("serving {audience} on {bind}; Ctrl-C or SIGTERM stops it cleanly");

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
    let outcome: Result<(), BoxError> = tokio::select! {
        result = stop_signal() => result.map_err(Into::into),
        error = accept => Err(error.into()),
    };
    // Every exit path closes the store: it refuses new admissions, waits for running ones and
    // writes the clean marker.
    let closed = tokio::task::spawn_blocking(move || handle.close()).await?;
    closed.map_err(|e| format!("closing the nonce store: {e:?}"))?;
    println!("stopped cleanly");
    outcome
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["init", dir, audience] => {
            let dir = PathBuf::from(dir);
            create_data_dir(&dir)?;
            let now: mcp_jack::server::verify::Clock = Arc::new(unix_time_now);
            print_invite(&initialize(&dir, audience, &now)?);
            Ok(())
        }
        ["invite", dir] => {
            print_invite(&issue_first_admin_invite(
                &PathBuf::from(dir),
                unix_time_now(),
            )?);
            Ok(())
        }
        ["serve", dir, audience] => {
            serve(
                PathBuf::from(dir),
                (*audience).to_owned(),
                "127.0.0.1:8787".to_owned(),
            )
            .await
        }
        ["serve", dir, audience, bind] => {
            serve(
                PathBuf::from(dir),
                (*audience).to_owned(),
                (*bind).to_owned(),
            )
            .await
        }
        _ => Err(USAGE.into()),
    }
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

#[cfg(not(any(target_os = "linux", windows)))]
fn main() {
    eprintln!("the durable nonce store is available on Linux and Windows only");
}
