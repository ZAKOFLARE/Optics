//! 测试探针：TLS 密钥交换协商、HTTP/3 客户端、gRPC(h2c) mock 服务与客户端。
//! 只用于验证 Optics，不属于主程序。

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body::Body;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskCtx, Poll};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("");
    match cmd {
        "kx" => kx(&args[2..]).await,
        "h3" => h3_get(&args[2..]).await,
        "grpc-mock" => grpc_mock(&args[2..]).await,
        "grpc-client" => grpc_client(&args[2..]).await,
        "http2-check" => http2_check(&args[2..]).await,
        other => {
            eprintln!("usage: probe <kx|h3|grpc-mock|grpc-client> ...  (got {other})");
            std::process::exit(2);
        }
    }
}

fn arg<'a>(args: &'a [String], i: usize) -> &'a str {
    args.get(i).map(|s| s.as_str()).unwrap_or("")
}

// ---------------------------------------------------------------------------
// kx：用指定密钥交换组做一次 TLS 握手，打印协商结果
// ---------------------------------------------------------------------------

async fn kx(args: &[String]) -> Result<()> {
    let addr = arg(args, 0);
    let sni = arg(args, 1);
    let ca = arg(args, 2);
    let group_name = arg(args, 3);
    let alpn_arg = args.get(4).cloned().unwrap_or_else(|| "h2,http/1.1".into());
    use rustls::crypto::aws_lc_rs::kx_group as g;
    let group: &'static dyn rustls::crypto::SupportedKxGroup = match group_name.to_ascii_lowercase().as_str() {
        "x25519mlkem768" => g::X25519MLKEM768,
        "secp256r1mlkem768" => g::SECP256R1MLKEM768,
        "secp384r1mlkem1024" => g::SECP384R1MLKEM1024,
        "mlkem768" => g::MLKEM768,
        "mlkem1024" => g::MLKEM1024,
        "x25519" => g::X25519,
        "secp256r1" => g::SECP256R1,
        "secp384r1" => g::SECP384R1,
        other => bail!("未知组 {other}"),
    };
    let mut roots = rustls::RootCertStore::empty();
    let pem = std::fs::read(ca).with_context(|| format!("读不到 CA {ca}"))?;
    for c in rustls_pemfile::certs(&mut pem.as_slice()) {
        roots.add(c?)?;
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![group];
    static V12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
    static V13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    static BOTH: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];
    let mut versions: &'static [&'static rustls::SupportedProtocolVersion] = BOTH;
    if let Ok(v) = std::env::var("TLS_MAX") {
        if v == "1.2" {
            versions = V12;
        } else if v == "1.3" {
            versions = V13;
        }
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn_arg.split(',').map(|s| s.as_bytes().to_vec()).collect();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(addr).await.with_context(|| format!("连接 {addr} 失败"))?;
    let mut tls = connector.connect(sni.to_string().try_into()?, tcp).await.with_context(|| format!("{group_name} 握手失败"))?;
    let (_, conn) = tls.get_ref();
    println!(
        "status=ok protocol={:?} group={:?} cipher={:?} alpn={:?}",
        conn.protocol_version().map(|v| format!("{v:?}")),
        conn.negotiated_key_exchange_group().map(|k| format!("{:?}", k.name())),
        conn.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite())),
        conn.alpn_protocol().map(|p| String::from_utf8_lossy(p).to_string()),
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// h3：HTTP/3 客户端（quinn + h3）
// ---------------------------------------------------------------------------

async fn h3_get(args: &[String]) -> Result<()> {
    let addr_s = arg(args, 0);
    let sni = arg(args, 1);
    let ca = arg(args, 2);
    let path = args.get(3).cloned().unwrap_or_else(|| "/".into());
    let method = args.get(4).cloned().unwrap_or_else(|| "GET".into());
    let body = args.get(5).cloned().unwrap_or_default();

    let mut roots = rustls::RootCertStore::empty();
    let pem = std::fs::read(ca).with_context(|| format!("读不到 CA {ca}"))?;
    for c in rustls_pemfile::certs(&mut pem.as_slice()) {
        roots.add(c?)?;
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if let Ok(gname) = std::env::var("KX") {
        use rustls::crypto::aws_lc_rs::kx_group as g;
        provider.kx_groups = vec![match gname.as_str() {
            "x25519mlkem768" => g::X25519MLKEM768,
            "x25519" => g::X25519,
            _ => g::X25519MLKEM768,
        }];
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let qcc = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(qcc)));
    let addr: std::net::SocketAddr = addr_s.parse().context("addr 非法")?;
    let conn = endpoint.connect(addr, sni).context("发起 QUIC 连接失败")?.await.context("QUIC 握手失败")?;
    let group = {
        // 客户端侧拿不到协商组名时至少打印 ALPN
        conn.handshake_data()
            .and_then(|any| any.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .and_then(|h| h.protocol.map(|p| String::from_utf8_lossy(&p).to_string()))
    };
    println!("h3_alpn={group:?}");
    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
    let drive = tokio::spawn(async move {
        let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let req = Request::builder().method(method.as_str()).uri(format!("https://{sni}{path}")).header("user-agent", "optics-probe-h3").body(())?;
    let mut stream = send_request.send_request(req).await?;
    if !body.is_empty() {
        stream.send_data(Bytes::from(body)).await?;
    }
    stream.finish().await?;
    let resp = stream.recv_response().await?;
    println!("status={}", resp.status().as_u16());
    for (k, v) in resp.headers() {
        println!("header:{}: {}", k.as_str(), v.to_str().unwrap_or(""));
    }
    let mut out = Vec::new();
    while let Some(chunk) = stream.recv_data().await? {
        use bytes::Buf;
        let mut c = chunk;
        let n = c.remaining();
        out.extend_from_slice(&c.copy_to_bytes(n));
    }
    println!("body_len={}", out.len());
    print!("body={}", String::from_utf8_lossy(&out[..out.len().min(400)]));
    println!();
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_millis(300), drive).await;
    Ok(())
}

// ---------------------------------------------------------------------------
// gRPC mock（h2c）：返回 body + trailers(grpc-status: 0)
// ---------------------------------------------------------------------------

struct TrailersBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl Body for TrailersBody {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(mut self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<Option<Result<http_body::Frame<Bytes>, Infallible>>> {
        if let Some(d) = self.data.take() {
            return Poll::Ready(Some(Ok(http_body::Frame::data(d))));
        }
        if let Some(t) = self.trailers.take() {
            return Poll::Ready(Some(Ok(http_body::Frame::trailers(t))));
        }
        Poll::Ready(None)
    }
}

async fn grpc_mock(args: &[String]) -> Result<()> {
    let listen = arg(args, 0);
    let listener = TcpListener::bind(listen).await?;
    eprintln!("grpc-mock listening on {listen}");
    loop {
        let (stream, _) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        tokio::spawn(async move {
            let svc = service_fn(|req: Request<Incoming>| async move {
                let method = req.method().clone();
                let uri = req.uri().clone();
                let headers = req.headers().clone();
                let authority = uri.authority().map(|a| a.to_string()).unwrap_or_default();
                let body = req.into_body().collect().await.map(|c| c.to_bytes()).unwrap_or_default();
                let msg = format!(
                    "grpc-mock method={} path={} authority={} te={} x_test={} body={}",
                    method,
                    uri.path(),
                    authority,
                    headers.get("te").and_then(|v| v.to_str().ok()).unwrap_or(""),
                    headers.get("x-test").and_then(|v| v.to_str().ok()).unwrap_or(""),
                    String::from_utf8_lossy(&body)
                );
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                trailers.insert("grpc-message", HeaderValue::from_static("OK"));
                trailers.insert("x-trailer-echo", HeaderValue::from_str(&body.len().to_string()).unwrap_or(HeaderValue::from_static("0")));
                let mut resp = Response::builder().status(StatusCode::OK).header("content-type", "application/grpc").header("x-grpc-mock", "1").body(TrailersBody { data: Some(Bytes::from(msg)), trailers: Some(trailers) }).unwrap();
                let _ = &mut resp;
                Ok::<_, Infallible>(resp)
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });
    }
}

async fn grpc_client(args: &[String]) -> Result<()> {
    let addr_s = arg(args, 0);
    let authority = arg(args, 1);
    let path = args.get(2).cloned().unwrap_or_else(|| "/demo.Echo/Ping".into());
    let body = args.get(3).cloned().unwrap_or_else(|| "ping".into());
    let tcp = TcpStream::connect(addr_s).await?;
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new()).handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{authority}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("x-test", "abc")
        .body(Full::new(Bytes::from(body)))?;
    let resp = sender.send_request(req).await?;
    println!("status={}", resp.status().as_u16());
    for (k, v) in resp.headers() {
        println!("header:{}: {}", k.as_str(), v.to_str().unwrap_or(""));
    }
    let collected = resp.into_body().collect().await?;
    let trailers = collected.trailers().cloned();
    let data = collected.to_bytes();
    println!("body={}", String::from_utf8_lossy(&data));
    if let Some(t) = trailers {
        for (k, v) in &t {
            println!("trailer:{}: {}", k.as_str(), v.to_str().unwrap_or(""));
        }
    } else {
        println!("trailer:<none>");
    }
    Ok(())
}

async fn http2_check(args: &[String]) -> Result<()> {
    // 仅确认 h2c 服务端可连（用于调试）
    let addr = arg(args, 0);
    let tcp = TcpStream::connect(addr).await?;
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new()).handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder().uri(format!("http://{addr}/")).body(Full::new(Bytes::new()))?;
    let resp = sender.send_request(req).await?;
    println!("status={}", resp.status().as_u16());
    Ok(())
}
