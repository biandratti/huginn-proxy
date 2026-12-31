//! Fixture capture tests.
//!
//! These tests capture real protocol bytes from reqwest/rustls connections; the
//! fixtures in `benches/fixtures/` feed the micro benchmarks and the parsing tests.
//!
//! `capture_tls_client_hello` runs on every `cargo test`, but only checks that
//! reqwest's ClientHello is captured whole and parses: it never touches the repo.
//! After updating reqwest or rustls, refresh the committed fixture with:
//!
//! ```bash
//! HUGINN_UPDATE_FIXTURES=1 cargo test -p huginn-proxy-lib --test capture_fixtures -- --include-ignored --nocapture
//! ```
//!
//! `--include-ignored` also runs `capture_fingerprint_values` (`#[ignore]`d), which
//! rewrites `fingerprint_values.txt`.
//!
//! Commit the resulting files in `benches/fixtures/` so that
//! `bench_fingerprinting` uses deterministic, real data.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use huginn_net_tls::tls_process::parse_tls_client_hello;
use huginn_proxy_lib::config::{
    Backend, Domain, FingerprintConfig, KeepAliveConfig, ListenConfig, LoggingConfig, Route,
    SecurityConfig, TelemetryConfig, TimeoutConfig,
};
use huginn_proxy_lib::fingerprinting::names;
use huginn_proxy_lib::fingerprinting::tls_extractor::{ClientHelloScan, ClientHelloScanner};
use huginn_proxy_lib::{Config, TlsConfig};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

fn fixtures_dir() -> PathBuf {
    // Resolve relative to the workspace root (two levels up from huginn-proxy-lib/)
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .unwrap_or_else(|| panic!("CARGO_MANIFEST_DIR has no parent"))
        .join("benches")
        .join("fixtures")
}

/// Set to `1` to overwrite the committed fixtures with freshly captured bytes.
const UPDATE_FIXTURES_ENV: &str = "HUGINN_UPDATE_FIXTURES";

fn update_fixtures() -> bool {
    std::env::var(UPDATE_FIXTURES_ENV).is_ok_and(|value| value == "1")
}

// ---------------------------------------------------------------------------
// Strategy: start a raw TCP server, accept one connection, read until the
// whole TLS ClientHello has arrived (it is sent before any handshake), then
// drop the connection. reqwest gets a connection error, but we have the bytes.
//
// The read is driven by the proxy's own `ClientHelloScanner`, so a ClientHello
// of any size, or one split across several records, is captured whole instead
// of being cut at a fixed buffer size.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn capture_tls_client_hello() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut scanner = ClientHelloScanner::default();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match scanner.scan(&buf) {
                ClientHelloScan::Complete(hello) => {
                    return Ok::<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>(hello);
                }
                ClientHelloScan::Unparsable => {
                    return Err("captured bytes are not a TLS ClientHello".into());
                }
                ClientHelloScan::NeedMore => {}
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(format!(
                    "connection closed after {} bytes, before the ClientHello was complete",
                    buf.len()
                )
                .into());
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    });

    // Connect with reqwest - TLS handshake will fail (no TLS on the server side)
    // but the ClientHello bytes have already been sent
    let _ = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_millis(500))
        .build()?
        .get(format!("https://{addr}/"))
        .send()
        .await;

    let bytes = tokio::time::timeout(Duration::from_secs(3), server).await???;

    assert!(
        parse_tls_client_hello(&bytes).is_ok(),
        "captured ClientHello ({} bytes) must parse as a fingerprintable record",
        bytes.len()
    );

    if !update_fixtures() {
        println!(
            "Captured {} bytes; fixture left untouched (set {UPDATE_FIXTURES_ENV}=1 to refresh it)",
            bytes.len()
        );
        return Ok(());
    }

    let dir = fixtures_dir();
    fs::create_dir_all(&dir)?;
    let path = dir.join("clienthello_reqwest.bin");
    fs::write(&path, &bytes)?;

    println!("Captured {} bytes → {}", bytes.len(), path.display());
    println!("Rust const (for embedding):\nconst CLIENT_HELLO_BYTES: &[u8] = &[");
    for chunk in bytes.chunks(16) {
        let hex: Vec<String> = chunk.iter().map(|b| format!("0x{b:02x}")).collect();
        println!("    {},", hex.join(", "));
    }
    println!("];");

    Ok(())
}

// ---------------------------------------------------------------------------
// Strategy: start a mock backend that records the forwarded request headers
// (the proxy injects fingerprints there), start the proxy with TLS, make one
// HTTP/2 request, and capture the Akamai fingerprint string.
//
// For the raw HTTP/2 bytes we use CapturingStream which is already exercised
// by the proxy - the Akamai fingerprint string IS the processed output of those
// bytes, so we capture the output value rather than the raw frames.
// ---------------------------------------------------------------------------
#[ignore]
#[tokio::test]
async fn capture_fingerprint_values() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use std::convert::Infallible;
    use std::sync::Mutex;

    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::Response;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as ConnBuilder;

    let captured_ja4: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let captured_akamai: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let ja4_clone = Arc::clone(&captured_ja4);
    let akamai_clone = Arc::clone(&captured_akamai);

    // Backend: echo fingerprint headers back as response headers and capture them
    let backend_listener = TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = backend_listener.local_addr()?;

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = backend_listener.accept().await else {
                break;
            };
            let ja4 = Arc::clone(&ja4_clone);
            let akamai = Arc::clone(&akamai_clone);
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let ja4 = Arc::clone(&ja4);
                    let akamai = Arc::clone(&akamai);
                    async move {
                        if let Some(v) = req.headers().get(names::TLS_JA4) {
                            *ja4.lock()
                                .unwrap_or_else(|e| panic!("ja4 mutex poisoned: {e}")) =
                                Some(v.to_str().unwrap_or("").to_string());
                        }
                        if let Some(v) = req.headers().get(names::HTTP2_AKAMAI) {
                            *akamai
                                .lock()
                                .unwrap_or_else(|e| panic!("akamai mutex poisoned: {e}")) =
                                Some(v.to_str().unwrap_or("").to_string());
                        }
                        let mut resp = Response::new(Full::new(Bytes::from("ok")));
                        for name in [names::TLS_JA4, names::HTTP2_AKAMAI] {
                            if let Some(value) = req.headers().get(name) {
                                resp.headers_mut().insert(
                                    hyper::header::HeaderName::from_bytes(name.as_bytes())
                                        .unwrap_or_else(|e| {
                                            panic!("invalid header name {name}: {e}")
                                        }),
                                    value.clone(),
                                );
                            }
                        }
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = ConnBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // Generate TLS cert
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_file = tempfile::NamedTempFile::new()?;
    let key_file = tempfile::NamedTempFile::new()?;
    fs::write(cert_file.path(), cert.pem())?;
    fs::write(key_file.path(), signing_key.serialize_pem())?;

    // Start proxy
    let proxy_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };
    let proxy_addr: std::net::SocketAddr = format!("127.0.0.1:{proxy_port}").parse()?;

    let config = Config {
        listen: ListenConfig::localhost_https(proxy_port),
        backends: vec![Backend {
            address: backend_addr.to_string(),
            http_version: None,
            health_check: None,
        }],
        domains: vec![Domain {
            host: None,
            cert_path: Some(cert_file.path().to_string_lossy().into_owned()),
            key_path: Some(key_file.path().to_string_lossy().into_owned()),
            client_ca_path: None,
            headers: None,
            security: None,
            fingerprinting: None,
            routes: vec![Route {
                prefix: "/".to_string(),
                backend: backend_addr.to_string(),
                fingerprinting: Some(true),
                force_new_connection: false,
                replace_path: None,
                security: None,
                headers: None,
            }],
        }],
        tls: Some(TlsConfig {
            alpn: Some(vec!["h2".to_string(), "http/1.1".to_string()]),
            options: Default::default(),
            session_resumption: Default::default(),
        }),
        fingerprint: FingerprintConfig {
            tls_enabled: true,
            http_enabled: true,
            tcp_enabled: false,
            max_capture: 64 * 1024,
        },
        logging: LoggingConfig { level: "warn".to_string(), show_target: false },
        timeout: TimeoutConfig {
            upstream_connect_ms: Some(5000),
            proxy_idle_ms: 30_000,
            drain_delay_secs: 0,
            shutdown_secs: 3,
            tls_handshake_secs: 10,
            connection_handling_secs: 60,
            keep_alive: KeepAliveConfig::default(),
        },
        security: SecurityConfig::default(),
        telemetry: TelemetryConfig {
            metrics_port: None,
            otel_log_level: "warn".to_string(),
            ..Default::default()
        },
        reload: huginn_proxy_lib::config::ReloadConfig::default(),
        headers: None,
        preserve_host: false,
        backend_pool: Default::default(),
    };

    let huginn_proxy_lib::config::ConfigParts { static_cfg, dynamic_cfg } = config.into_parts();
    let static_cfg = Arc::new(static_cfg);
    let dynamic_cfg = Arc::new(ArcSwap::from_pointee(dynamic_cfg));

    let proxy_task = tokio::spawn(async move {
        let (shutdown_tx, _) = huginn_proxy_lib::shutdown_channel();
        let _ = huginn_proxy_lib::run(
            static_cfg,
            dynamic_cfg,
            huginn_proxy_lib::Metrics::new_noop(),
            None,
            huginn_proxy_lib::WatchOptions::default(),
            shutdown_tx,
            huginn_proxy_lib::Readiness::new(),
        )
        .await;
    });

    // Wait for proxy ready
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if tokio::net::TcpStream::connect(proxy_addr).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "proxy did not start");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Make one HTTP/2 request to capture Akamai + JA4
    let resp = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .http2_prior_knowledge()
        .timeout(Duration::from_secs(5))
        .build()?
        .get(format!("https://{proxy_addr}/capture"))
        .send()
        .await?;

    proxy_task.abort();

    let ja4_val = resp
        .headers()
        .get(names::TLS_JA4)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("(not present in response - check backend echo)")
        .to_string();

    let akamai_val = resp
        .headers()
        .get(names::HTTP2_AKAMAI)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("(not present - HTTP/2 capture may need a second request)")
        .to_string();

    println!("\n--- Captured fingerprint values ---");
    println!("JA4:    {ja4_val}");
    println!("Akamai: {akamai_val}");
    println!("\nPaste into bench_proxy.rs as:");
    println!("const EXPECTED_JA4: &str = \"{ja4_val}\";");
    println!("const EXPECTED_AKAMAI: &str = \"{akamai_val}\";");

    // Write to fixtures dir for reference
    let dir = fixtures_dir();
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("fingerprint_values.txt"),
        format!("JA4={ja4_val}\nAKAMAI={akamai_val}\n"),
    )?;

    println!("\nWritten to {}", dir.join("fingerprint_values.txt").display());

    Ok(())
}
