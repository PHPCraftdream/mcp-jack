//! Runnable loopback example for the isolated rmcp embedding fixture.
use hyper::{body::Incoming, server::conn::http1};
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use rmcp_embedding::{build_service, Counts};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn unix_time_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before Unix epoch")
        .as_secs() as i64
}
use tower::ServiceExt;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let authority = addr.to_string();
    let service = build_service(
        authority.clone(),
        format!("http://{authority}/mcp"),
        Counts::default(),
        Arc::new(Mutex::new("example note".to_owned())),
        false,
        Arc::new(unix_time_now),
    );
    loop {
        let (stream, _): (tokio::net::TcpStream, SocketAddr) = listener.accept().await?;
        let service = service.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let tower = tower::service_fn(move |request: hyper::Request<Incoming>| {
                let service = service.clone();
                async move {
                    tokio::time::timeout(Duration::from_secs(10), service.oneshot(request))
                        .await
                        .expect("request deadline exceeded")
                }
            });
            let _ = http1::Builder::new()
                .serve_connection(io, TowerToHyperService::new(tower))
                .await;
        });
    }
}
