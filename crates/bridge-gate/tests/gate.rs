//! The gate in front of a stand-in node (docs/11 §3): routing, headers it sets and drops, streaming, limits.

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bridge_gate::{Limits, Route, Routes, Site, serve};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::TcpListener;

type TestResult = Result<(), String>;

fn e(error: impl std::fmt::Display) -> String {
    error.to_string()
}

/// A stand-in node: `/echo…` answers method, target, headers and body size as JSON; `/big` streams 3 MiB in pieces;
/// `/slow` answers after 1.5 s.
async fn backend() -> Result<u16, String> {
    backend_on(0).await
}

/// [`backend`] on a given port (0: any).
async fn backend_on(port: u16) -> Result<u16, String> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await.map_err(e)?;
    let port = listener.local_addr().map_err(e)?.port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|request: Request<Incoming>| async move {
                    let target = request.uri().path_and_query().map_or("/", |pq| pq.as_str()).to_owned();
                    let method = request.method().to_string();
                    let headers: serde_json::Map<String, Value> = request
                        .headers()
                        .iter()
                        .map(|(n, v)| (n.as_str().to_owned(), json!(v.to_str().unwrap_or("?"))))
                        .collect();
                    if target == "/big" {
                        return Ok::<_, Infallible>(Response::new(Chunks(48).boxed()));
                    }
                    if target == "/slow" {
                        tokio::time::sleep(Duration::from_millis(1500)).await;
                    }
                    let size = request.into_body().collect().await.map(|c| c.to_bytes().len()).unwrap_or(usize::MAX);
                    let answer = json!({"method": method, "target": target, "headers": headers, "size": size});
                    let mut response = Response::new(Full::new(Bytes::from(answer.to_string())).boxed());
                    response.headers_mut().insert("connection", hyper::header::HeaderValue::from_static("keep-alive"));
                    response.headers_mut().insert("x-node", hyper::header::HeaderValue::from_static("ja"));
                    Ok(response)
                });
                let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
            });
        }
    });
    Ok(port)
}

/// A body of `n` pieces of 64 KiB, produced while it is sent.
struct Chunks(usize);

impl hyper::body::Body for Chunks {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.0 == 0 {
            return Poll::Ready(None);
        }
        self.0 -= 1;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![7u8; 64 * 1024])))))
    }
}

async fn gate(routes: Routes, limits: Limits) -> Result<String, String> {
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(e)?;
    let url = format!("http://{}", listener.local_addr().map_err(e)?);
    tokio::spawn(serve(listener, routes, limits, std::future::pending()));
    Ok(url)
}

async fn get(url: &str, headers: &[(&str, &str)]) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>), String> {
    let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().map_err(e)?;
    let mut request = client.get(url);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = request.send().await.map_err(e)?;
    let (status, headers) = (response.status().as_u16(), response.headers().clone());
    Ok((status, headers, response.bytes().await.map_err(e)?.to_vec()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gate_routes_and_sets_its_own_headers() -> TestResult {
    let port = backend().await?;
    let routes = Routes::new(vec![
        Route { key: "testnetz".into(), port, web: true, bridge3: Vec::new(), sites: Vec::new() },
        Route { key: "zu".into(), port, web: false, bridge3: Vec::new(), sites: Vec::new() },
    ])?;
    let url = gate(routes, Limits::default()).await?;
    // Forwarded with the prefix removed, the caller's forwarding headers dropped, the gate's own set.
    let spoof = [
        ("x-forwarded-for", "6.6.6.6"),
        ("x-forwarded-host", "evil.example"),
        ("forwarded", "for=6.6.6.6"),
        ("x-real-ip", "6.6.6.6"),
        ("x-custom", "bleibt"),
        ("authorization", "Bearer abc"),
    ];
    for prefix in ["", "/bridge4"] {
        let (status, headers, body) = get(&format!("{url}{prefix}/testnetz/v4/info?x=1"), &spoof).await?;
        let echo: Value = serde_json::from_slice(&body).map_err(e)?;
        assert_eq!(status, 200, "{echo}");
        assert_eq!(echo["target"], json!("/v4/info?x=1"));
        let h = &echo["headers"];
        assert_eq!(h["x-forwarded-for"], json!("6.6.6.6"), "from loopback the last entry counts (Tailscale's)");
        assert_eq!(h["x-forwarded-proto"], json!("https"));
        assert_eq!(h["host"], json!(format!("127.0.0.1:{port}")));
        assert!(h.get("x-forwarded-host").is_none() && h.get("forwarded").is_none() && h.get("x-real-ip").is_none());
        assert_eq!((h["x-custom"].clone(), h["authorization"].clone()), (json!("bleibt"), json!("Bearer abc")));
        assert_eq!(headers.get("x-node").and_then(|v| v.to_str().ok()), Some("ja"));
    }
    // The gate's own answers.
    let (status, headers, body) = get(&format!("{url}/bridge4/testnetz"), &[]).await?;
    assert_eq!((status, headers.get("location").and_then(|v| v.to_str().ok())), (308, Some("testnetz/")));
    assert!(String::from_utf8_lossy(&body).contains("Continue"));
    let (status, headers, body) = get(&format!("{url}/bridge4/"), &[]).await?;
    assert!(status == 200 && String::from_utf8_lossy(&body).contains("BridgeNets"));
    assert!(
        headers
            .get("content-security-policy")
            .is_some_and(|v| v.to_str().unwrap_or("").starts_with("default-src 'none'"))
    );
    assert_eq!(get(&format!("{url}/bridge4/nix/v4/info"), &[]).await?.0, 404);
    assert_eq!(get(&format!("{url}/bridge4/zu/web/shop/"), &[]).await?.0, 503, "Not-Aus");
    assert_eq!(get(&format!("{url}/bridge4/zu/v4/info"), &[]).await?.0, 200, "the protocol stays");
    assert_eq!(get(&format!("{url}/bridge4/testnetz/a%2fb"), &[]).await?.0, 400);
    // Other methods: 405 at the gate.
    let client = reqwest::Client::new();
    let put = client.put(format!("{url}/bridge4/testnetz/v4/info")).send().await.map_err(e)?;
    assert_eq!(put.status().as_u16(), 405);
    let post = client.post(format!("{url}/testnetz/v4/send")).body(vec![1u8; 1000]).send().await.map_err(e)?;
    let echo: Value = serde_json::from_slice(&post.bytes().await.map_err(e)?).map_err(e)?;
    assert_eq!((echo["method"].clone(), echo["size"].clone()), (json!("POST"), json!(1000)));
    Ok(())
}

/// Every page the gate makes itself (start page, redirect, Not-Aus, unknown network, bad path, wrong method) has the
/// sandbox: nothing of it is the node's origin, and a node answer (e.g. an app's own `sandbox`) goes through unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gates_own_pages_are_sandboxed() -> TestResult {
    let port = backend().await?;
    let routes = Routes::new(vec![
        Route { key: "testnetz".into(), port, web: true, bridge3: Vec::new(), sites: Vec::new() },
        Route { key: "zu".into(), port, web: false, bridge3: Vec::new(), sites: Vec::new() },
    ])?;
    let url = gate(routes, Limits::default()).await?;
    for (path, status) in [
        ("/bridge4/", 200),
        ("/bridge4/testnetz", 308),
        ("/bridge4/zu/web/shop/", 503),
        ("/bridge4/zu/app/abc/", 503),
        ("/bridge4/nix/v4/info", 404),
        ("/bridge4/testnetz/a%2fb", 400),
    ] {
        let (got, headers, _) = get(&format!("{url}{path}"), &[]).await?;
        assert_eq!(got, status, "{path}");
        let csp = headers.get("content-security-policy").and_then(|v| v.to_str().ok()).unwrap_or_default();
        assert!(csp.split(';').any(|part| part.trim() == "sandbox"), "{path}: {csp}");
        assert!(!csp.contains("allow-same-origin"), "{path}: {csp}");
    }
    let put = reqwest::Client::new().put(format!("{url}/bridge4/testnetz/web/shop/")).send().await.map_err(e)?;
    assert_eq!(put.status().as_u16(), 405);
    let csp = put.headers().get("content-security-policy").and_then(|v| v.to_str().ok()).unwrap_or_default();
    assert!(csp.split(';').any(|part| part.trim() == "sandbox"), "405: {csp}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_stream_and_limits_hold() -> TestResult {
    let port = backend().await?;
    let routes = Routes::new(vec![Route { key: "n".into(), port, web: true, bridge3: Vec::new(), sites: Vec::new() }])?;
    let limits = Limits { per_client: 2, max_body: 1024, ..Limits::default() };
    let url = gate(routes, limits).await?;
    // A large answer streams through whole.
    let (status, _, body) = get(&format!("{url}/n/big"), &[]).await?;
    assert_eq!((status, body.len()), (200, 48 * 64 * 1024));
    // Too large a body: refused at the gate.
    let client = reqwest::Client::new();
    let big = client.post(format!("{url}/n/v4/send")).body(vec![0u8; 2048]).send().await.map_err(e)?;
    assert_eq!(big.status().as_u16(), 413);
    // Two slow requests of one client at once: the third waits for nobody - 429.
    let slow = || {
        let url = format!("{url}/n/slow");
        tokio::spawn(async move { get(&url, &[("x-forwarded-for", "8.8.8.8")]).await.map(|answer| answer.0) })
    };
    let (first, second) = (slow(), slow());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(get(&format!("{url}/n/v4/info"), &[("x-forwarded-for", "8.8.8.8")]).await?.0, 429);
    assert_eq!(get(&format!("{url}/n/v4/info"), &[("x-forwarded-for", "8.8.4.4")]).await?.0, 200, "another client");
    assert_eq!(first.await.map_err(e)??, 200);
    assert_eq!(second.await.map_err(e)??, 200);
    assert_eq!(get(&format!("{url}/n/v4/info"), &[("x-forwarded-for", "8.8.8.8")]).await?.0, 200, "free again");
    // A node that is down: 502 with the gate's page.
    let routes =
        Routes::new(vec![Route { key: "weg".into(), port: 1, web: true, bridge3: Vec::new(), sites: Vec::new() }])
            .map_err(e);
    assert!(routes.is_err(), "ports below 1024 are refused");
    let free = TcpListener::bind("127.0.0.1:0").await.map_err(e)?;
    let gone_port = free.local_addr().map_err(e)?.port();
    drop(free);
    let url = gate(
        Routes::new(vec![Route {
            key: "weg".into(),
            port: gone_port,
            web: true,
            bridge3: Vec::new(),
            sites: Vec::new(),
        }])?,
        Limits::default(),
    )
    .await?;
    assert_eq!(get(&format!("{url}/weg/v4/info"), &[]).await?.0, 502);
    Ok(())
}

/// Writes the route file whole (like BridgeControll: a temporary file, then renamed).
fn write_routes(path: &std::path::Path, routes: &Routes) -> TestResult {
    let temp = path.with_extension("tmp");
    std::fs::write(&temp, routes.to_json()).map_err(e)?;
    std::fs::rename(&temp, path).map_err(e)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gate_takes_new_routes_without_a_restart() -> TestResult {
    let port = backend().await?;
    let dir = tempfile::tempdir().map_err(e)?;
    let file = dir.path().join("routes.json");
    write_routes(
        &file,
        &Routes::new(vec![Route { key: "eins".into(), port, web: true, bridge3: Vec::new(), sites: Vec::new() }])?,
    )?;
    let free = TcpListener::bind("127.0.0.1:0").await.map_err(e)?;
    let addr = free.local_addr().map_err(e)?;
    drop(free);
    let args = vec!["--listen".to_owned(), addr.to_string(), "--routes".to_owned(), file.display().to_string()];
    tokio::spawn(async move { bridge_gate::run(&args, std::future::pending()).await });
    let url = format!("http://{addr}");
    let eventually = |path: String, want: u16| async move {
        for _ in 0..80 {
            if let Ok((status, _, _)) = get(&path, &[]).await {
                if status == want {
                    return Ok(());
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Err(format!("{path}: never {want}"))
    };
    eventually(format!("{url}/bridge4/eins/v4/info"), 200).await?;
    let (status, _, _) = get(&format!("{url}/bridge4/zwei/v4/info"), &[]).await?;
    assert_eq!(status, 404);
    // A second network: the same gate (no restart) routes it within a moment; the first one is gone.
    write_routes(
        &file,
        &Routes::new(vec![Route { key: "zwei".into(), port, web: true, bridge3: Vec::new(), sites: Vec::new() }])?,
    )?;
    eventually(format!("{url}/bridge4/zwei/v4/info"), 200).await?;
    eventually(format!("{url}/bridge4/eins/v4/info"), 404).await?;
    // A broken file changes nothing.
    std::fs::write(&file, b"{kaputt").map_err(e)?;
    tokio::time::sleep(bridge_gate::RELOAD_EVERY * 3).await;
    let (status, _, _) = get(&format!("{url}/bridge4/zwei/v4/info"), &[]).await?;
    assert_eq!(status, 200, "the old routes stay");
    Ok(())
}

/// Teil 47 (docs/11 §22): the network's first node is down - its website still comes, from the other node of the
/// network that hosts it; everything else stays `502` (the protocol, the start page, websites the other node does not
/// host), and another network's host is never asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gate_falls_back_to_the_hosts_of_a_website() -> TestResult {
    let laptop = backend().await?;
    let stranger = backend().await?;
    let free = TcpListener::bind("127.0.0.1:0").await.map_err(e)?;
    let down = free.local_addr().map_err(e)?.port();
    drop(free);
    let site =
        |app: &str, names: &[&str]| Site { app: app.into(), names: names.iter().map(|n| (*n).to_owned()).collect() };
    let routes = Routes::new(vec![
        Route {
            key: "testnetz".into(),
            port: down,
            web: true,
            bridge3: Vec::new(),
            sites: vec![site("appa", &["shop"])],
        },
        Route {
            key: "testnetz/laptop".into(),
            port: laptop,
            web: true,
            bridge3: Vec::new(),
            sites: vec![site("appa", &["shop"])],
        },
        Route {
            key: "fremd".into(),
            port: stranger,
            web: true,
            bridge3: Vec::new(),
            sites: vec![site("appb", &["markt"])],
        },
    ])?;
    let url = gate(routes, Limits::default()).await?;
    for path in ["/web/shop/", "/app/appa/", "/app/appa/style.css?v=2", "/login.js"] {
        let (status, headers, body) = get(&format!("{url}/bridge4/testnetz{path}"), &[]).await?;
        assert_eq!(status, 200, "{path}");
        let answer: Value = serde_json::from_slice(&body).map_err(e)?;
        assert_eq!(answer["target"], json!(path), "the same path at the other node");
        assert_eq!(answer["headers"]["host"], json!(format!("127.0.0.1:{laptop}")), "{path}");
        assert_eq!(headers.get("x-node").and_then(|v| v.to_str().ok()), Some("ja"));
    }
    // A POST to the app's server code goes there too (nothing was sent to the node that is down).
    let client = reqwest::Client::new();
    let answer = client.post(format!("{url}/testnetz/app/appa/api/eintrag")).body("hallo").send().await.map_err(e)?;
    assert_eq!(answer.status().as_u16(), 200);
    let answer: Value = serde_json::from_slice(&answer.bytes().await.map_err(e)?).map_err(e)?;
    assert_eq!((answer["method"].clone(), answer["size"].clone()), (json!("POST"), json!(5)));
    for path in ["/", "/v4/info", "/web/markt/", "/app/appb/", "/status"] {
        assert_eq!(get(&format!("{url}/testnetz{path}"), &[]).await?.0, 502, "{path}");
    }
    // The first node is back: for a short while a website still comes from the host that answered (a refused node is
    // tried last - on Windows a refusal takes seconds), the protocol goes to the first node at once.
    backend_on(down).await?;
    let (_, _, body) = get(&format!("{url}/testnetz/web/shop/"), &[]).await?;
    let answer: Value = serde_json::from_slice(&body).map_err(e)?;
    assert_eq!(answer["headers"]["host"], json!(format!("127.0.0.1:{laptop}")), "the host that answered");
    let (status, _, body) = get(&format!("{url}/testnetz/v4/info"), &[]).await?;
    let answer: Value = serde_json::from_slice(&body).map_err(e)?;
    assert_eq!((status, answer["headers"]["host"].clone()), (200, json!(format!("127.0.0.1:{down}"))));
    Ok(())
}
