//! 反向代理：HTTP/1.1（连接池）/ HTTP/1.0（手工请求）/ HTTP/2(h2c, h2) 与 gRPC、
//! 上游 TLS、负载均衡与被动健康检查重试、缓存（含 cache lock / PURGE / slice）、
//! WebSocket 升级隧道、X-Forwarded-* / 自定义请求头。

use crate::cache::CacheEntry;
use crate::resp::*;
use crate::router::{parse_host_port, ConnInfo, Rctx};
use crate::state::*;
use crate::util;
use crate::vars;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue, HOST};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::BodyExt;
use hyper_util::client::legacy::connect::{Connection, Connected};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tower_service::Service;

// ---------------------------------------------------------------------------
// 上游 TLS / 连接器 / 连接池客户端
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct ClientKey {
    pub ssl: bool,
    pub verify: bool,
    pub ca_file: String,
    pub sni: String,
    pub h2: bool,
    pub connect_timeout_ms: u64,
    pub max_idle: usize,
    pub idle_timeout_secs: u64,
}

pub struct PoolClient {
    pub client: Client<Connector, RespBody>,
}

/// (拨号地址, 活跃连接守卫, 所属 upstream, 节点下标)
type UpstreamAttempt = (SocketAddr, Option<UpstreamConnGuard>, Option<Arc<UpstreamRt>>, usize);

pub enum ConnStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl ConnStream {
    pub fn nodelay(&self, on: bool) {
        match self {
            ConnStream::Plain(s) => {
                let _ = s.set_nodelay(on);
            }
            ConnStream::Tls(s) => {
                let _ = s.get_ref().0.set_nodelay(on);
            }
        }
    }
}

impl AsyncRead for ConnStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            ConnStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            ConnStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ConnStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        match self.as_mut().get_mut() {
            ConnStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            ConnStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            ConnStream::Plain(s) => Pin::new(s).poll_flush(cx),
            ConnStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            ConnStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            ConnStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

impl Connection for ConnStream {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

#[derive(Clone)]
pub struct Connector {
    pub ssl: bool,
    pub verify: bool,
    pub ca_file: String,
    pub alpn_h2: bool,
    pub sni: String,
    pub connect_timeout_ms: u64,
}

impl Service<Uri> for Connector {
    type Response = TokioIo<ConnStream>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let this: Connector = Clone::clone(&*self);
        Box::pin(async move {
            let host = uri.host().ok_or_else(|| -> BoxError { "上游 URI 缺少 host".into() })?.to_string();
            let default_port = if this.ssl { 443 } else { 80 };
            let port = uri.port_u16().unwrap_or(default_port);
            let addr = resolve_target(&host, port).await?;
            let stream = dial_stream(addr, this.ssl, this.verify, &this.ca_file, &this.sni, this.alpn_h2, this.connect_timeout_ms).await?;
            stream.nodelay(true);
            Ok(TokioIo::new(stream))
        })
    }
}

pub async fn resolve_target(host: &str, port: u16) -> Result<SocketAddr, BoxError> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    addrs.into_iter().next().ok_or_else(|| -> BoxError { format!("域名解析无结果: {host}").into() })
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn client_tls_config(verify: bool, ca_file: &str, alpn: &[&str]) -> Arc<rustls::ClientConfig> {
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<rustls::ClientConfig>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = format!("{verify}|{ca_file}|{}", alpn.join(","));
    if let Some(c) = cache.lock().unwrap().get(&key) {
        return c.clone();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if !ca_file.is_empty() {
        if let Ok(pem) = std::fs::read_to_string(ca_file) {
            for cert in rustls_pemfile::certs(&mut pem.as_bytes()).flatten() {
                let _ = roots.add(cert);
            }
        }
    }
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("TLS 默认版本");
    let mut cfg = if verify {
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    let cfg = Arc::new(cfg);
    cache.lock().unwrap().insert(key, cfg.clone());
    cfg
}

pub async fn dial_stream(
    addr: SocketAddr,
    ssl: bool,
    verify: bool,
    ca_file: &str,
    sni: &str,
    alpn_h2: bool,
    connect_timeout_ms: u64,
) -> Result<ConnStream, BoxError> {
    let timeout = Duration::from_millis(connect_timeout_ms.max(1));
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| -> BoxError { format!("连接上游 {addr} 超时").into() })?
        .map_err(|e| -> BoxError { format!("连接上游 {addr} 失败: {e}").into() })?;
    let _ = tcp.set_nodelay(true);
    if !ssl {
        return Ok(ConnStream::Plain(tcp));
    }
    let alpn_list: &[&str] = if alpn_h2 { &["h2"] } else { &["http/1.1"] };
    tls_wrap(tcp, verify, ca_file, sni, alpn_list, addr, connect_timeout_ms).await
}

/// 在已建立的 TCP 连接上做 TLS 握手（stream / mail 上游 TLS 也复用）
pub async fn tls_wrap(tcp: TcpStream, verify: bool, ca_file: &str, sni: &str, alpn: &[&str], addr: SocketAddr, connect_timeout_ms: u64) -> Result<ConnStream, BoxError> {
    let timeout = Duration::from_millis(connect_timeout_ms.max(1));
    let cfg = client_tls_config(verify, ca_file, alpn);
    let sni_name = if sni.is_empty() { addr.ip().to_string() } else { sni.to_string() };
    let server_name = rustls::pki_types::ServerName::try_from(sni_name.clone())
        .or_else(|_| rustls::pki_types::ServerName::try_from("localhost".to_string()))
        .map_err(|e| -> BoxError { format!("SNI 非法: {e}").into() })?;
    let tls = tokio::time::timeout(timeout, tokio_rustls::TlsConnector::from(cfg).connect(server_name, tcp))
        .await
        .map_err(|_| -> BoxError { format!("TLS 握手 {addr} 超时").into() })?
        .map_err(|e| -> BoxError { format!("TLS 握手 {addr} 失败: {e}").into() })?;
    Ok(ConnStream::Tls(Box::new(tls)))
}

fn get_pool_client(rt: &Runtime, key: ClientKey) -> Client<Connector, RespBody> {
    let mut map = rt.clients.lock().unwrap();
    if let Some(c) = map.get(&key) {
        return c.client.clone();
    }
    let connector = Connector {
        ssl: key.ssl,
        verify: key.verify,
        ca_file: key.ca_file.clone(),
        alpn_h2: key.h2,
        sni: key.sni.clone(),
        connect_timeout_ms: key.connect_timeout_ms,
    };
    let mut builder = Client::builder(TokioExecutor::new());
    builder
        .pool_max_idle_per_host(key.max_idle)
        .pool_idle_timeout(Duration::from_secs(key.idle_timeout_secs.max(1)));
    if key.h2 {
        builder.http2_only(true);
    }
    let client = builder.build(connector);
    map.insert(
        key,
        PoolClient { client: client.clone() },
    );
    client
}

// ---------------------------------------------------------------------------
// 目标解析与请求构造
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ProxyTarget {
    upstream: Option<Arc<UpstreamRt>>,
    addr_host: String,
    addr_port: u16,
    ssl: bool,
    base_uri: Option<String>,
    logical_host: String,
}

fn is_ws_upgrade(h: &HeaderMap) -> bool {
    let up = h.get(header::UPGRADE).and_then(|v| v.to_str().ok()).map(|s| s.eq_ignore_ascii_case("websocket")).unwrap_or(false);
    let conn = h.get(header::CONNECTION).and_then(|v| v.to_str().ok()).map(|s| s.to_ascii_lowercase().contains("upgrade")).unwrap_or(false);
    up && conn
}

fn parse_target(raw: &str, grpc: bool, opts_ssl: bool, rt: &Runtime) -> Result<ProxyTarget, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("proxy_pass 为空".into());
    }
    let mut ssl = opts_ssl;
    let mut rest = raw;
    if grpc {
        if let Some(r) = rest.strip_prefix("grpcs://") {
            ssl = true;
            rest = r;
        } else if let Some(r) = rest.strip_prefix("grpc://") {
            ssl = false;
            rest = r;
        } else if let Some(r) = rest.strip_prefix("https://") {
            ssl = true;
            rest = r;
        } else if let Some(r) = rest.strip_prefix("http://") {
            ssl = false;
            rest = r;
        }
        let name = rest.split('/').next().unwrap_or(rest);
        if let Some(up) = rt.upstreams.get(name) {
            return Ok(ProxyTarget { upstream: Some(up.clone()), addr_host: String::new(), addr_port: 0, ssl, base_uri: None, logical_host: up.name.clone() });
        }
        let p = rest.split('/').next().unwrap_or(rest);
        let (h, port) = parse_host_port(p, if ssl { 443 } else { 80 });
        return Ok(ProxyTarget { upstream: None, addr_host: h, addr_port: port, ssl, base_uri: None, logical_host: p.to_string() });
    }
    if let Some(r) = rest.strip_prefix("https://") {
        ssl = true;
        rest = r;
        return parse_http_authority(rest, ssl, rt);
    }
    if let Some(r) = rest.strip_prefix("http://") {
        return parse_http_authority(r, opts_ssl || ssl, rt);
    }
    if let Some(up) = rt.upstreams.get(raw) {
        return Ok(ProxyTarget { upstream: Some(up.clone()), addr_host: String::new(), addr_port: 0, ssl, base_uri: None, logical_host: up.name.clone() });
    }
    // host:port 简写
    let (h, port) = parse_host_port(raw.split('/').next().unwrap_or(raw), if ssl { 443 } else { 80 });
    Ok(ProxyTarget { upstream: None, addr_host: h, addr_port: port, ssl, base_uri: None, logical_host: raw.split('/').next().unwrap_or(raw).to_string() })
}

fn parse_http_authority(rest: &str, ssl: bool, rt: &Runtime) -> Result<ProxyTarget, String> {
    let (auth, base) = match rest.find('/') {
        Some(i) => (&rest[..i], Some(rest[i..].to_string())),
        None => (rest, None),
    };
    if !auth.contains(':') {
        if let Some(up) = rt.upstreams.get(auth) {
            return Ok(ProxyTarget { upstream: Some(up.clone()), addr_host: String::new(), addr_port: 0, ssl, base_uri: base, logical_host: up.name.clone() });
        }
    }
    let default_port = if ssl { 443 } else { 80 };
    let (h, port) = parse_host_port(auth, default_port);
    Ok(ProxyTarget { upstream: None, addr_host: h, addr_port: port, ssl, base_uri: base, logical_host: auth.to_string() })
}

fn upstream_path(ctx: &Rctx, base: &Option<String>) -> String {
    if let Some(base) = base {
        let mut path = if !ctx.loc_prefix.is_empty() && ctx.uri_path.starts_with(&ctx.loc_prefix) {
            let suffix = &ctx.uri_path[ctx.loc_prefix.len()..];
            if base.ends_with('/') && suffix.starts_with('/') {
                format!("{}{}", base.trim_end_matches('/'), suffix)
            } else {
                format!("{base}{suffix}")
            }
        } else {
            base.clone()
        };
        if !ctx.args.is_empty() {
            if path.contains('?') {
                path.push('&');
            } else {
                path.push('?');
            }
            path.push_str(&ctx.args);
        }
        path
    } else if ctx.uri_changed {
        let p = util::url_encode(&ctx.uri_path);
        if ctx.args.is_empty() {
            p
        } else {
            format!("{p}?{}", ctx.args)
        }
    } else {
        ctx.raw_target.clone()
    }
}

fn is_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection" | "keep-alive" | "proxy-authenticate" | "proxy-authorization" | "te" | "trailer" | "transfer-encoding" | "upgrade" | "proxy-connection"
    )
}

/// 构造发往上游的请求头；返回 (headers, authority_override)
fn build_out_headers(ctx: &Rctx, opts: &ProxyOptsRt, target: &ProxyTarget, body_len: Option<u64>, grpc: bool) -> (HeaderMap, String) {
    let mut out = HeaderMap::new();
    if opts.pass_request_headers {
        for (k, v) in ctx.headers.iter() {
            let kn = k.as_str().to_ascii_lowercase();
            if kn == "host" {
                continue;
            }
            if is_hop_header(&kn) {
                continue;
            }
            if kn == "content-length" {
                continue;
            }
            out.append(k.clone(), v.clone());
        }
    }
    // 内置真实来源信息（可被 proxy_set_header 覆盖 / 置空删除）
    let mut vctx = ctx.var_ctx();
    vctx.vars.insert("_proxy_host".into(), target.logical_host.clone());
    if !out.contains_key("x-real-ip") {
        if let Ok(v) = HeaderValue::from_str(ctx.real_ip().to_string().as_str()) {
            out.insert("x-real-ip", v);
        }
    }
    if !out.contains_key("x-forwarded-for") {
        if let Ok(v) = HeaderValue::from_str(&ctx.real_ip().to_string()) {
            out.insert("x-forwarded-for", v);
        }
    } else {
        let prev = out.get("x-forwarded-for").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let nv = format!("{prev}, {}", ctx.real_ip());
        if let Ok(v) = HeaderValue::from_str(&nv) {
            out.insert("x-forwarded-for", v);
        }
    }
    if !out.contains_key("x-forwarded-proto") {
        if let Ok(v) = HeaderValue::from_str(ctx.conn.scheme) {
            out.insert("x-forwarded-proto", v);
        }
    }
    if !out.contains_key("x-forwarded-host") {
        if let Ok(v) = HeaderValue::from_str(&ctx.host) {
            out.insert("x-forwarded-host", v);
        }
    }
    // 自定义请求头：phase=request 的 add_headers（追加）
    for h in &ctx.scope.add_headers {
        if !h.phase.eq_ignore_ascii_case("request") {
            continue;
        }
        let value = vars::expand(&h.value, &vctx);
        if let (Ok(n), Ok(v)) = (HeaderName::from_bytes(h.name.as_bytes()), HeaderValue::from_str(&value)) {
            out.append(n, v);
        }
    }
    // proxy_set_header
    let mut host_override: Option<String> = None;
    for line in &opts.set_headers {
        let Some((k, v)) = vars::split_directive_line(line) else { continue };
        if k.is_empty() {
            continue;
        }
        let value = vars::expand(&v, &vctx);
        if k.eq_ignore_ascii_case("Host") {
            if value.is_empty() {
                host_override = Some(String::new());
            } else {
                host_override = Some(value);
            }
            continue;
        }
        if let Ok(hn) = HeaderName::from_bytes(k.as_bytes()) {
            if value.is_empty() {
                out.remove(&hn);
            } else if let Ok(hv) = HeaderValue::from_str(&value) {
                out.insert(hn, hv);
            }
        }
    }
    let host_value = match &host_override {
        Some(h) => h.clone(),
        None => {
            if grpc && !ctx.host.is_empty() {
                ctx.host.clone()
            } else {
                target.logical_host.clone()
            }
        }
    };
    if !grpc && !host_value.is_empty() {
        if let Ok(v) = HeaderValue::from_str(&host_value) {
            out.insert(HOST, v);
        }
    }
    if let Some(len) = body_len {
        if !grpc || true {
            if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
                if !out.contains_key(header::CONTENT_LENGTH) {
                    out.insert(header::CONTENT_LENGTH, v);
                }
            }
        }
    }
    if grpc {
        out.insert(header::TE, HeaderValue::from_static("trailers"));
    }
    (out, host_value)
}

#[derive(Clone)]
enum ReqBody {
    Buffered(Bytes),
    Stream,
}

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------

pub async fn handle_proxy(ctx: &mut Rctx, scope: &ScopeRt, pass: &str, grpc: bool) -> OutResp {
    let opts = scope.proxy.clone();
    let concrete_pass = ctx.expand(pass);

    // PURGE：清缓存
    if ctx.method == Method::from_bytes(b"PURGE").unwrap_or(Method::GET) && opts.cache.cache.is_some() {
        return handle_purge(ctx, &opts);
    }

    let target = match parse_target(&concrete_pass, grpc, opts.ssl, &ctx.rt) {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "proxy_pass 解析失败");
            return OutResp::error(StatusCode::BAD_GATEWAY);
        }
    };

    if !grpc && is_ws_upgrade(&ctx.headers) && opts.cache.cache.is_none() {
        return handle_websocket(ctx, &opts, &target).await;
    }

    // 缓存查找
    let cache_cfg = opts.cache.cache.as_ref().and_then(|n| ctx.rt.cache(n)).cloned();
    let cache_allowed = cache_cfg.is_some()
        && opts.cache.methods.iter().any(|m| m == ctx.method.as_str())
        && !grpc
        && ctx.on_upgrade.is_none();
    let cache_key = opts.cache.key.clone();
    let key = if cache_allowed { Some(ctx.expand(&cache_key)) } else { None };
    if let (Some(cache), Some(k)) = (&cache_cfg, &key) {
        if let Some(e) = cache.get(k) {
            ctx.cache_status = "HIT".into();
            ctx.stats.cache_hit();
            return cached_resp(e);
        }
    }
    if cache_cfg.is_some() && cache_allowed {
        ctx.stats.cache_miss();
        ctx.cache_status = "MISS".into();
    }
    let mut _lock_guard: Option<tokio::sync::OwnedMutexGuard<()>> = None;
    if opts.cache.lock {
        if let (Some(cache), Some(k)) = (&cache_cfg, &key) {
            let m = cache.lock_for(k);
            let timeout = Duration::from_millis(opts.cache.lock_timeout_ms.max(1));
            _lock_guard = tokio::time::timeout(timeout, m.lock_owned()).await.ok();
            // 拿到锁后再查一次：别人可能刚填好
            if let Some(e) = cache.get(k) {
                ctx.cache_status = "HIT".into();
                ctx.stats.cache_hit();
                return cached_resp(e);
            }
        }
    }

    // slice + cache：分片回源并缓存
    if opts.slice > 0 && !grpc && (ctx.method == Method::GET || ctx.method == Method::HEAD) {
        if let Some(cache) = cache_cfg.clone() {
            let base_key = key.clone().unwrap_or_default();
            return handle_slice(ctx, &opts, &target, &cache, &base_key).await;
        }
    }

    // 请求体
    let limit = if scope.client_max_body_size == 0 { u64::MAX } else { scope.client_max_body_size };
    let (body_for_send, _body_len): (ReqBody, Option<u64>) = if !opts.pass_request_body || ctx.method == Method::GET || ctx.method == Method::HEAD {
        ctx.body = None;
        (ReqBody::Buffered(Bytes::new()), Some(0))
    } else if opts.request_buffering || grpc && opts.request_buffering {
        match ctx.take_body(limit).await {
            Ok(b) => {
                let l = b.len() as u64;
                (ReqBody::Buffered(b), Some(l))
            }
            Err(r) => return r,
        }
    } else {
        // 流式透传
        let cl = ctx.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<u64>().ok());
        (ReqBody::Stream, cl)
    };

    // 上游选择 & 重试
    let vctx = ctx.var_ctx();
    let next_ups = opts.next_upstream.clone();
    let mut addr_log: Vec<String> = Vec::new();
    let mut status_log: Vec<String> = Vec::new();
    let mut time_log: Vec<String> = Vec::new();
    let mut last_err: Option<(StatusCode, String)> = None;
    let mut final_resp: Option<(UpResponse, Option<UpstreamConnGuard>)> = None;

    // 候选尝试序列：命名 upstream 把首选节点所有解析地址排前面，其余健康节点依次兜底
    let mut candidates: Vec<UpstreamAttempt> = Vec::new();
    if let Some(up) = &target.upstream {
        for pick in up.pick_attempts(&vctx) {
            candidates.push((pick.addr, Some(UpstreamConnGuard::new(&up.servers[pick.server_idx])), Some(up.clone()), pick.server_idx));
        }
        if candidates.is_empty() {
            last_err = Some((StatusCode::BAD_GATEWAY, "无可用上游节点（域名解析为空或全部 down）".into()));
        }
    } else {
        match resolve_target(&target.addr_host, target.addr_port).await {
            Ok(a) => candidates.push((a, None, None, 0)),
            Err(e) => last_err = Some((StatusCode::BAD_GATEWAY, format!("上游解析失败: {e}"))),
        }
    }
    let max_attempts = candidates.len();
    for (attempt, (addr, guard, up_ref, srv_idx)) in candidates.into_iter().enumerate() {
        let started = Instant::now();
        let res = send_upstream(ctx, &opts, &target, addr, &body_for_send, grpc).await;
        let ms = started.elapsed().as_millis() as u64;
        addr_log.push(addr.to_string());
        time_log.push(format!("{:.3}", ms as f64 / 1000.0));
        match res {
            Ok(resp) => {
                let st = resp.status().as_u16();
                status_log.push(st.to_string());
                let retry_status = up_ref.is_some() && status_in_next_upstream(st, &next_ups);
                if retry_status && attempt + 1 < max_attempts {
                    if let Some(up) = &up_ref {
                        up.report(&vctx, &Pick { server_idx: srv_idx, addr }, false, ms);
                    }
                    drop(guard);
                    continue;
                }
                if let Some(up) = &up_ref {
                    up.report(&vctx, &Pick { server_idx: srv_idx, addr }, true, ms);
                }
                final_resp = Some((resp, guard));
                break;
            }
            Err(e) => {
                status_log.push("502".into());
                let timed_out = e.is_timeout();
                let code = if timed_out { StatusCode::GATEWAY_TIMEOUT } else { StatusCode::BAD_GATEWAY };
                if let Some(up) = &up_ref {
                    up.report(&vctx, &Pick { server_idx: srv_idx, addr }, false, ms);
                }
                drop(guard);
                last_err = Some((code, e.msg()));
                let retry = next_ups.iter().any(|s| matches!(s.as_str(), "error" | "timeout" | "off" | "invalid_header"));
                if !retry || attempt + 1 >= max_attempts {
                    break;
                }
                // 流式 body 已经发出去了，不能重试
                if matches!(body_for_send, ReqBody::Stream) {
                    break;
                }
            }
        }
    }
    ctx.upstream_addr = addr_log.join(", ");
    ctx.upstream_status = status_log.join(", ");
    ctx.upstream_response_time = time_log.join(", ");

    let Some((resp, guard)) = final_resp else {
        let (code, msg) = last_err.unwrap_or((StatusCode::BAD_GATEWAY, "上游不可用".into()));
        tracing::warn!(upstream = ?target.logical_host, error = %msg, "回源失败");
        let mut r = OutResp::error(code);
        r.set_header("X-Proxy-Error", &code.as_u16().to_string());
        return r;
    };

    // 组装响应（HTTP/1.0 手工分支已是完整 OutResp；其余从 hyper 响应转换）
    let mut cache_ttl_for_store: Option<u64> = None;
    let (status, out_headers, payload) = match resp {
        UpResponse::Full(r) => {
            let st = r.status;
            let hdrs = r.headers.clone();
            let body = match r.body {
                Payload::Full(b) => Payload::Full(b),
                Payload::Stream(s) => {
                    let col = s.collect().await.map_err(|_| ()).map(|c| c.to_bytes());
                    match col {
                        Ok(b) => Payload::Full(b),
                        Err(_) => Payload::Full(Bytes::new()),
                    }
                }
            };
            if cache_allowed {
                cache_ttl_for_store = opts.cache.ttl_for(st.as_u16(), 0).filter(|_| cache_storable(ctx, &opts, &hdrs));
            }
            (st, hdrs, body)
        }
        UpResponse::Hyper(resp) => {
            let status = resp.status();
            let mut out_headers = HeaderMap::new();
            let mut up_headers: Vec<(String, String)> = Vec::new();
            for (k, v) in resp.headers().iter() {
                let kn = k.as_str().to_ascii_lowercase();
                let vs = v.to_str().unwrap_or("").to_string();
                if !up_headers.iter().any(|(ek, ev)| ek.eq_ignore_ascii_case(&kn) && ev == &vs) {
                    up_headers.push((kn.clone(), vs));
                }
                if is_hop_header(&kn) {
                    continue;
                }
                if opts.hide_headers.iter().any(|h| h == &kn) {
                    continue;
                }
                out_headers.append(k.clone(), v.clone());
            }
            ctx.upstream_headers = up_headers;

            let head = ctx.method == Method::HEAD;
            if cache_allowed {
                let st = status.as_u16();
                cache_ttl_for_store = opts.cache.ttl_for(st, 0).filter(|_| cache_storable(ctx, &opts, &out_headers));
            }
            let payload: Payload = if opts.buffering && !grpc {
                let timeout = Duration::from_millis(opts.read_timeout_ms.max(1));
                let body = resp.into_body();
                match tokio::time::timeout(timeout, body.collect()).await {
                    Ok(Ok(collected)) => Payload::Full(collected.to_bytes()),
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "读取上游响应体失败");
                        let mut r = OutResp::error(StatusCode::BAD_GATEWAY);
                        r.set_header("X-Proxy-Error", "body");
                        return r;
                    }
                    Err(_) => {
                        let mut r = OutResp::error(StatusCode::GATEWAY_TIMEOUT);
                        r.set_header("X-Proxy-Error", "timeout");
                        return r;
                    }
                }
            } else if head {
                drop(resp);
                Payload::Full(Bytes::new())
            } else {
                let body = resp.into_body();
                let boxed: RespBody = body.map_err(|e| Box::new(e) as BoxError).boxed();
                match guard {
                    Some(g) => Payload::Stream(hold_guard_body(boxed, g)),
                    None => Payload::Stream(boxed),
                }
            };
            (status, out_headers, payload)
        }
    };

    let mut out = OutResp { status, headers: out_headers, body: payload, generated: false };
    if ctx.method == Method::HEAD {
        out.body = Payload::Full(Bytes::new());
    }

    // 写入缓存（仅完整 body）
    if let (Some(cache), Some(k), Some(ttl)) = (&cache_cfg, &key, cache_ttl_for_store) {
        if let Payload::Full(b) = &out.body {
            let mut store_headers = HeaderMap::new();
            for (hn, hv) in out.headers.iter() {
                let n = hn.as_str().to_ascii_lowercase();
                if n == "set-cookie" || n == "age" || n == "x-proxy-cache" || n == "date" {
                    continue;
                }
                store_headers.append(hn.clone(), hv.clone());
            }
            let now = util::now_secs();
            cache.insert(
                k,
                CacheEntry {
                    status: out.status,
                    headers: store_headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                    body: b.clone(),
                    stored_at: now,
                    expires_at: now + ttl,
                    ttl,
                },
            );
        }
    }
    out.set_header("X-Proxy-Cache", if cache_allowed { if ctx.cache_status.is_empty() { "MISS" } else { ctx.cache_status.as_str() } } else { "BYPASS" });
    out
}

fn cached_resp(e: CacheEntry) -> OutResp {
    let age = util::now_secs().saturating_sub(e.stored_at);
    let mut r = OutResp::empty(e.status);
    r.headers = headers_from_vec(&e.headers);
    r.body = Payload::Full(e.body);
    r.generated = false;
    r.set_header("X-Proxy-Cache", "HIT");
    r.set_header("Age", &age.to_string());
    r
}

fn headers_from_vec(v: &[(HeaderName, HeaderValue)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, val) in v {
        h.append(k.clone(), val.clone());
    }
    h
}

fn status_in_next_upstream(status: u16, list: &[String]) -> bool {
    for s in list {
        let s = s.to_ascii_lowercase();
        if let Some(code) = s.strip_prefix("http_") {
            if code.parse::<u16>().ok() == Some(status) {
                return true;
            }
        }
        if s == "off" {
            return false;
        }
    }
    false
}

fn cache_storable(ctx: &Rctx, opts: &ProxyOptsRt, headers: &HeaderMap) -> bool {
    let ignore = |name: &str| opts.cache.ignore_headers.iter().any(|h| h == name);
    if !opts.cache.ignore_cc && !ignore("cache-control") {
        if let Some(cc) = headers.get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()) {
            let low = cc.to_ascii_lowercase();
            if low.contains("no-store") || low.contains("private") || low.contains("no-cache") || low.contains("max-age=0") {
                return false;
            }
        }
    }
    if headers.contains_key(header::SET_COOKIE) && !ignore("set-cookie") {
        return false;
    }
    if headers.contains_key(header::CONTENT_ENCODING) && !ignore("content-encoding") {
        return false;
    }
    if let Some(v) = headers.get(header::VARY).and_then(|v| v.to_str().ok()) {
        let ok = v.split(',').all(|t| {
            let t = t.trim().to_ascii_lowercase();
            t.is_empty() || t == "accept-encoding"
        });
        if !ok {
            return false;
        }
    }
    if ctx.headers.contains_key(header::AUTHORIZATION) && !opts.cache.ignore_headers.iter().any(|h| h == "authorization") {
        return false;
    }
    if ctx.headers.contains_key(header::COOKIE) && !opts.cache.ignore_headers.iter().any(|h| h == "cookie") {
        return false;
    }
    true
}

fn handle_purge(ctx: &Rctx, opts: &ProxyOptsRt) -> OutResp {
    let Some(cache) = opts.cache.cache.as_ref().and_then(|n| ctx.rt.cache(n)).cloned() else {
        return OutResp::text(StatusCode::BAD_REQUEST, "text/plain", "cache not configured");
    };
    let key = ctx.expand(&opts.cache.key);
    let removed = if let Some(prefix) = key.strip_suffix('*') {
        cache.remove_prefix(prefix)
    } else if cache.remove(&key) {
        1
    } else {
        // 也尝试只按 URI 通配
        let uri_key = format!("{}{}", ctx.conn.scheme, ctx.request_uri);
        if cache.remove(&uri_key) { 1 } else { 0 }
    };
    let body = format!("PURGE {key}: removed {removed}\n");
    OutResp::text(if removed > 0 { StatusCode::OK } else { StatusCode::NOT_FOUND }, "text/plain", body)
}

// ---------------------------------------------------------------------------
// 发请求
// ---------------------------------------------------------------------------

pub enum UpResponse {
    Hyper(Response<hyper::body::Incoming>),
    Full(OutResp),
}

impl UpResponse {
    fn status(&self) -> StatusCode {
        match self {
            UpResponse::Hyper(r) => r.status(),
            UpResponse::Full(r) => r.status,
        }
    }
}

enum SuErr {
    Timeout(String),
    Other(String),
}
impl SuErr {
    fn is_timeout(&self) -> bool {
        matches!(self, SuErr::Timeout(_))
    }
    fn msg(&self) -> String {
        match self {
            SuErr::Timeout(s) | SuErr::Other(s) => s.clone(),
        }
    }
}

async fn send_upstream(
    ctx: &mut Rctx,
    opts: &ProxyOptsRt,
    target: &ProxyTarget,
    addr: SocketAddr,
    body: &ReqBody,
    grpc: bool,
) -> Result<UpResponse, SuErr> {
    let path = upstream_path(ctx, &target.base_uri);
    let body_len = match body {
        ReqBody::Buffered(b) => Some(b.len() as u64),
        ReqBody::Stream => ctx.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.parse().ok()),
    };
    let (mut headers, authority) = build_out_headers(ctx, opts, target, body_len, grpc);
    let use_h2 = grpc || opts.http_version == "2" || opts.http_version == "2.0";
    let read_timeout = Duration::from_millis(opts.read_timeout_ms.max(1));

    if use_h2 {
        // 手工 h2：URI authority 可以独立于拨号地址，:authority 按 Host / 原 Host 发送
        let conn_authority = format!("{addr}");
        let auth_for_uri = if authority.is_empty() { conn_authority.clone() } else { authority.clone() };
        let scheme = if target.ssl { "https" } else { "http" };
        let uri_str = format!("{scheme}://{auth_for_uri}{path}");
        let uri = Uri::try_from(uri_str.as_str()).map_err(|e| SuErr::Other(format!("URI 非法 {uri_str}: {e}")))?;
        headers.remove(HOST);
        // h2 不允许 Connection 相关头
        for h in ["connection", "keep-alive", "proxy-connection", "upgrade", "transfer-encoding"] {
            headers.remove(h);
        }
        let stream = dial_stream(addr, target.ssl, opts.ssl_verify, opts.ssl_ca_file.as_ref().map(|p| p.to_string_lossy().to_string()).unwrap_or_default().as_str(), &upstream_sni(opts, target, addr), true, opts.connect_timeout_ms)
            .await
            .map_err(|e| SuErr::Other(e.to_string()))?;
        let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake::<_, RespBody>(TokioIo::new(stream))
            .await
            .map_err(|e| SuErr::Other(format!("h2 握手失败: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let body_boxed: RespBody = match body {
            ReqBody::Buffered(b) => full_body(b.clone()),
            ReqBody::Stream => ctx.body.take().unwrap_or_else(empty_body),
        };
        let mut req = Request::builder().method(ctx.method.clone()).uri(uri).body(body_boxed).map_err(|e| SuErr::Other(e.to_string()))?;
        *req.headers_mut() = headers;
        sender.ready().await.map_err(|e| SuErr::Other(format!("h2 ready: {e}")))?;
        match tokio::time::timeout(read_timeout, sender.send_request(req)).await {
            Ok(Ok(resp)) => return Ok(UpResponse::Hyper(resp)),
            Ok(Err(e)) => return Err(SuErr::Other(format!("h2 上游请求失败: {e}"))),
            Err(_) => return Err(SuErr::Timeout("等待上游响应超时".into())),
        }
    }

    if opts.http_version == "1.0" {
        return send_http10(ctx, opts, target, addr, path, headers, body).await;
    }

    // HTTP/1.1 连接池客户端
    let keep = match &target.upstream {
        Some(up) if up.keepalive_max > 0 => (up.keepalive_max, up.keepalive_timeout_secs),
        _ => (ctx.rt.cfg.server.upstream_keepalive_max.max(1), ctx.rt.cfg.server.upstream_keepalive_secs.max(1)),
    };
    let key = ClientKey {
        ssl: target.ssl,
        verify: opts.ssl_verify,
        ca_file: opts.ssl_ca_file.as_ref().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(),
        sni: upstream_sni(opts, target, addr),
        h2: false,
        connect_timeout_ms: opts.connect_timeout_ms,
        max_idle: keep.0,
        idle_timeout_secs: keep.1,
    };
    let client = get_pool_client(&ctx.rt, key);
    let scheme = if target.ssl { "https" } else { "http" };
    let uri = Uri::try_from(format!("{scheme}://{addr}{path}").as_str()).map_err(|e| SuErr::Other(format!("URI 非法: {e}")))?;
    let body_boxed: RespBody = match body {
        ReqBody::Buffered(b) => full_body(b.clone()),
        ReqBody::Stream => ctx.body.take().unwrap_or_else(empty_body),
    };
    // 流式 body 没有已知长度时去掉 Content-Length（交给 chunked）
    if matches!(body, ReqBody::Stream) && body_len.is_none() {
        headers.remove(header::CONTENT_LENGTH);
    }
    let mut req = Request::builder()
        .method(ctx.method.clone())
        .version(Version::HTTP_11)
        .uri(uri)
        .body(body_boxed)
        .map_err(|e| SuErr::Other(e.to_string()))?;
    *req.headers_mut() = headers;
    match tokio::time::timeout(read_timeout, client.request(req)).await {
        Ok(Ok(resp)) => Ok(UpResponse::Hyper(resp)),
        Ok(Err(e)) => {
            let msg = e.to_string();
            if msg.to_ascii_lowercase().contains("timed out") || msg.to_ascii_lowercase().contains("timeout") {
                Err(SuErr::Timeout(msg))
            } else {
                Err(SuErr::Other(msg))
            }
        }
        Err(_) => Err(SuErr::Timeout("等待上游响应超时".into())),
    }
}

fn upstream_sni(opts: &ProxyOptsRt, target: &ProxyTarget, addr: SocketAddr) -> String {
    if !opts.ssl_name.is_empty() {
        return opts.ssl_name.clone();
    }
    if !opts.ssl_server_name {
        return String::new();
    }
    let h = &target.addr_host;
    if h.parse::<std::net::IpAddr>().is_ok() || h.is_empty() {
        // 用原始 Host（去端口）做 SNI
        let mut vctx_host = target.logical_host.split(':').next().unwrap_or("").to_string();
        if vctx_host.parse::<std::net::IpAddr>().is_ok() || vctx_host.is_empty() {
            vctx_host = addr.ip().to_string();
        }
        vctx_host
    } else {
        h.clone()
    }
}

async fn send_http10(
    ctx: &mut Rctx,
    opts: &ProxyOptsRt,
    target: &ProxyTarget,
    addr: SocketAddr,
    path: String,
    headers: HeaderMap,
    body: &ReqBody,
) -> Result<UpResponse, SuErr> {
    let body_bytes: Bytes = match body {
        ReqBody::Buffered(b) => b.clone(),
        ReqBody::Stream => {
            let limit = if ctx.scope.client_max_body_size == 0 { u64::MAX } else { ctx.scope.client_max_body_size };
            ctx.take_body(limit).await.map_err(|_| SuErr::Other("读取请求体失败".into()))?
        }
    };
    let sni = upstream_sni(opts, target, addr);
    let mut stream = dial_stream(addr, target.ssl, opts.ssl_verify, opts.ca_string().as_str(), &sni, false, opts.connect_timeout_ms)
        .await
        .map_err(|e| SuErr::Other(e.to_string()))?;
    let mut req = Vec::with_capacity(512 + body_bytes.len());
    req.extend_from_slice(format!("{} {} HTTP/1.0\r\n", ctx.method.as_str(), path).as_bytes());
    let mut has_host = false;
    for (k, v) in headers.iter() {
        let kn = k.as_str();
        if kn.eq_ignore_ascii_case("connection") || kn.eq_ignore_ascii_case("transfer-encoding") {
            continue;
        }
        if kn.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        if kn.eq_ignore_ascii_case("content-length") && body_bytes.is_empty() {
            continue;
        }
        req.extend_from_slice(format!("{kn}: {}\r\n", v.to_str().unwrap_or("")).as_bytes());
    }
    if !has_host {
        req.extend_from_slice(format!("Host: {}\r\n", target.logical_host).as_bytes());
    }
    if !body_bytes.is_empty() && !headers.contains_key(header::CONTENT_LENGTH) {
        req.extend_from_slice(format!("Content-Length: {}\r\n", body_bytes.len()).as_bytes());
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(&body_bytes);
    let timeout = Duration::from_millis(opts.read_timeout_ms.max(1));
    let res = tokio::time::timeout(timeout, async {
        stream.write_all(&req).await.map_err(|e| SuErr::Other(format!("写上游失败: {e}")))?;
        stream.flush().await.map_err(|e| SuErr::Other(format!("flush 上游失败: {e}")))?;
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.map_err(|e| SuErr::Other(format!("读上游失败: {e}")))?;
        Ok::<Vec<u8>, SuErr>(resp)
    })
    .await;
    let raw = match res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(SuErr::Timeout("HTTP/1.0 上游超时".into())),
    };
    let (status, hdrs, body) = parse_raw_http_response(&raw).ok_or_else(|| SuErr::Other("上游响应格式非法".into()))?;
    Ok(UpResponse::Full(OutResp { status, headers: hdrs, body: Payload::Full(body), generated: false }))
}

trait OptsCa {
    fn ca_string(&self) -> String;
}
impl OptsCa for ProxyOptsRt {
    fn ca_string(&self) -> String {
        self.ssl_ca_file.as_ref().map(|p| p.to_string_lossy().to_string()).unwrap_or_default()
    }
}

fn parse_raw_http_response(raw: &[u8]) -> Option<(StatusCode, HeaderMap, Bytes)> {
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..sep]).ok()?;
    let mut lines = head.lines();
    let status_line = lines.next()?;
    let mut parts = status_line.split_whitespace();
    let _ver = parts.next()?;
    let code: u16 = parts.next()?.parse().ok()?;
    let status = StatusCode::from_u16(code).ok()?;
    let mut headers = HeaderMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.trim().as_bytes()), HeaderValue::from_str(v.trim())) {
                headers.append(hn, hv);
            }
        }
    }
    let mut body = raw[sep + 4..].to_vec();
    let te = headers.get(header::TRANSFER_ENCODING).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    if te.contains("chunked") {
        body = decode_chunked(&body)?;
    }
    Some((status, headers, Bytes::from(body)))
}

fn decode_chunked(src: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut p = 0usize;
    loop {
        let line_end = src[p..].windows(2).position(|w| w == b"\r\n")? + p;
        let line = std::str::from_utf8(&src[p..line_end]).ok()?;
        let size_str = line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_str, 16).ok()?;
        p = line_end + 2;
        if size == 0 {
            break;
        }
        if p + size > src.len() {
            return None;
        }
        out.extend_from_slice(&src[p..p + size]);
        p += size;
        if src.get(p..p + 2) == Some(b"\r\n") {
            p += 2;
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// WebSocket 升级隧道
// ---------------------------------------------------------------------------

async fn handle_websocket(ctx: &mut Rctx, opts: &ProxyOptsRt, target: &ProxyTarget) -> OutResp {
    let Some(on_upgrade) = ctx.on_upgrade.take() else {
        return OutResp::text(StatusCode::BAD_REQUEST, "text/plain", "not an upgrade request");
    };
    let (addr, guard) = if let Some(up) = &target.upstream {
        let vctx = ctx.var_ctx();
        let Some(pick) = up.pick(&vctx) else { return OutResp::error(StatusCode::BAD_GATEWAY) };
        (pick.addr, Some(UpstreamConnGuard::new(&up.servers[pick.server_idx])))
    } else {
        match resolve_target(&target.addr_host, target.addr_port).await {
            Ok(a) => (a, None),
            Err(_) => return OutResp::error(StatusCode::BAD_GATEWAY),
        }
    };
    let path = upstream_path(ctx, &target.base_uri);
    let (headers, _auth) = build_out_headers(ctx, opts, target, None, false);
    let sni = upstream_sni(opts, target, addr);
    let mut stream = match dial_stream(addr, target.ssl, opts.ssl_verify, opts.ca_string().as_str(), &sni, false, opts.connect_timeout_ms).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "WS 连接上游失败");
            return OutResp::error(StatusCode::BAD_GATEWAY);
        }
    };
    let mut req = Vec::new();
    req.extend_from_slice(format!("GET {path} HTTP/1.1\r\n").as_bytes());
    let mut has_upgrade = false;
    for (k, v) in headers.iter() {
        let kn = k.as_str();
        if kn.eq_ignore_ascii_case("connection") || kn.eq_ignore_ascii_case("upgrade") || kn.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if kn.eq_ignore_ascii_case("upgrade") {
            has_upgrade = true;
        }
        req.extend_from_slice(format!("{kn}: {}\r\n", v.to_str().unwrap_or("")).as_bytes());
    }
    // 保留客户端的 WS 扩展 / 协议头（上面循环已经带上了），确保 Connection/Upgrade 正确
    for (k, v) in ctx.headers.iter() {
        let kn = k.as_str().to_ascii_lowercase();
        if matches!(kn.as_str(), "sec-websocket-key" | "sec-websocket-version" | "sec-websocket-protocol" | "sec-websocket-extensions") && !headers.contains_key(kn.as_str()) {
            req.extend_from_slice(format!("{kn}: {}\r\n", v.to_str().unwrap_or("")).as_bytes());
        }
    }
    let _ = has_upgrade;
    req.extend_from_slice(b"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
    let timeout = Duration::from_millis(opts.read_timeout_ms.max(1));
    let outcome = tokio::time::timeout(timeout, async {
        stream.write_all(&req).await.map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;
        // 读到响应头结束
        let mut buf: Vec<u8> = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        let head_end;
        loop {
            let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("上游在握手阶段关闭连接".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                head_end = pos + 4;
                break;
            }
            if buf.len() > 64 * 1024 {
                return Err("上游握手响应头过大".to_string());
            }
        }
        Ok::<(Vec<u8>, usize), String>((buf, head_end))
    })
    .await;
    let (buf, head_end) = match outcome {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "WS 上游握手失败");
            return OutResp::error(StatusCode::BAD_GATEWAY);
        }
        Err(_) => return OutResp::error(StatusCode::GATEWAY_TIMEOUT),
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let code: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(502);
    if code != 101 {
        let mut r = OutResp::error(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY));
        r.generated = false;
        return r;
    }
    let mut resp_headers = HeaderMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kn = k.trim().to_ascii_lowercase();
            if matches!(kn.as_str(), "upgrade" | "connection" | "sec-websocket-accept" | "sec-websocket-protocol" | "sec-websocket-extensions") {
                if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.trim().as_bytes()), HeaderValue::from_str(v.trim())) {
                    resp_headers.append(hn, hv);
                }
            }
        }
    }
    let leftover = buf[head_end..].to_vec();

    // 双向管道
    tokio::spawn(async move {
        let _guard = guard;
        let Ok(upgraded) = on_upgrade.await else { return };
        let mut client_io = TokioIo::new(upgraded);
        let mut upstream = PrefixedStream::new(Bytes::from(leftover), stream);
        let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream).await;
    });

    let mut out = OutResp::empty(StatusCode::SWITCHING_PROTOCOLS);
    out.headers = resp_headers;
    out.generated = false;
    out
}

/// 先吐出 prefix 再读 inner 的流包装（WS 握手多读的字节要还给客户端）
struct PrefixedStream<IO> {
    prefix: Bytes,
    pos: usize,
    inner: IO,
}

impl<IO> PrefixedStream<IO> {
    fn new(prefix: Bytes, inner: IO) -> Self {
        Self { prefix, pos: 0, inner }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for PrefixedStream<IO> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.pos += n;
            return std::task::Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<IO> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// slice + cache：把大文件按固定分片回源缓存（Range），客户端要哪段拼哪段
// ---------------------------------------------------------------------------

async fn handle_slice(ctx: &mut Rctx, opts: &ProxyOptsRt, target: &ProxyTarget, cache: &Arc<crate::cache::Cache>, base_key: &str) -> OutResp {
    let slice = opts.slice.max(1);
    // 用第一片拿总长
    let first = match fetch_slice_chunk(ctx, opts, target, cache, base_key, 0, slice).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    // 上游不支持 Range（返回 200 整包）：直接透传、不做分片
    if first.status == StatusCode::OK {
        if let Payload::Full(b) = &first.body {
            let ttl = opts.cache.ttl_for(200, 0);
            if let Some(ttl) = ttl {
                let now = util::now_secs();
                let hdrs: Vec<(HeaderName, HeaderValue)> = first.headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                cache.insert(
                    base_key,
                    CacheEntry { status: StatusCode::OK, headers: hdrs, body: b.clone(), stored_at: now, expires_at: now + ttl, ttl },
                );
            }
        }
        return OutResp { status: first.status, headers: first.headers, body: first.body, generated: false };
    }
    let total = match first.total {
        Some(t) => t,
        None => return OutResp::error(StatusCode::BAD_GATEWAY),
    };
    let n_chunks = total.div_ceil(slice);
    // 解析客户端 Range
    let ranges: Vec<(u64, u64)> = if let Some(h) = ctx.headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        match util::parse_ranges(h, total) {
            Some(v) if v.is_empty() => {
                let mut r = OutResp::error(StatusCode::RANGE_NOT_SATISFIABLE);
                r.set_header("Content-Range", &format!("bytes */{total}"));
                return r;
            }
            Some(v) => v,
            None => vec![(0, total - 1)],
        }
    } else {
        vec![(0, total - 1)]
    };
    let partial = ctx.headers.contains_key(header::RANGE);
    // 先把涉及的 chunk 全部取到内存（小片，顺序取缓存）
    let mut needed: Vec<u64> = Vec::new();
    for (s, e) in &ranges {
        for idx in (*s / slice)..=(*e / slice) {
            if !needed.contains(&idx) {
                needed.push(idx);
            }
        }
    }
    let mut chunks: Vec<(u64, Bytes)> = Vec::new();
    for idx in needed {
        if idx >= n_chunks {
            continue;
        }
        match fetch_slice_chunk(ctx, opts, target, cache, base_key, idx, slice).await {
            Ok(c) => {
                let data = match c.body {
                    Payload::Full(b) => b,
                    _ => Bytes::new(),
                };
                chunks.push((idx, data));
            }
            Err(r) => return r,
        }
    }
    let slice_bytes = |start: u64, end: u64| -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity((end - start + 1) as usize);
        let mut pos = start;
        while pos <= end {
            let idx = pos / slice;
            let chunk = chunks.iter().find(|(i, _)| *i == idx).map(|(_, b)| b.clone())?;
            let off = (pos % slice) as usize;
            let take = ((slice - (pos % slice)).min(end - pos + 1)) as usize;
            if off + take > chunk.len() {
                return None;
            }
            out.extend_from_slice(&chunk[off..off + take]);
            pos += take as u64;
        }
        Some(out)
    };
    let base_hdr = |r: &mut OutResp| {
        if let Some(ct) = first.headers.get(header::CONTENT_TYPE) {
            r.headers.insert(header::CONTENT_TYPE, ct.clone());
        }
        r.set_header("Accept-Ranges", "bytes");
        r.set_header("X-Proxy-Cache", "MISS");
    };
    if partial {
        let mut r = OutResp::empty(StatusCode::PARTIAL_CONTENT);
        base_hdr(&mut r);
        if ranges.len() == 1 {
            let (s, e) = ranges[0];
            let Some(data) = slice_bytes(s, e) else { return OutResp::error(StatusCode::BAD_GATEWAY) };
            r.set_header("Content-Range", &format!("bytes {s}-{e}/{total}"));
            r.set_header("Content-Length", &data.len().to_string());
            r.body = Payload::Full(Bytes::from(data));
        } else {
            let boundary = "OPTICS_SLICE_BOUNDARY";
            let ct = first.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("application/octet-stream").to_string();
            let mut body = Vec::new();
            for (s, e) in &ranges {
                let Some(data) = slice_bytes(*s, *e) else { return OutResp::error(StatusCode::BAD_GATEWAY) };
                body.extend_from_slice(format!("\r\n--{boundary}\r\nContent-Type: {ct}\r\nContent-Range: bytes {s}-{e}/{total}\r\n\r\n").as_bytes());
                body.extend_from_slice(&data);
            }
            body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
            r.set_header("Content-Type", &format!("multipart/byteranges; boundary={boundary}"));
            r.body = Payload::Full(Bytes::from(body));
        }
        return r;
    }
    let Some(data) = slice_bytes(0, total - 1) else { return OutResp::error(StatusCode::BAD_GATEWAY) };
    let mut r = OutResp::empty(StatusCode::OK);
    base_hdr(&mut r);
    r.set_header("Content-Length", &data.len().to_string());
    r.body = Payload::Full(Bytes::from(data));
    r
}

struct SliceChunk {
    status: StatusCode,
    headers: HeaderMap,
    body: Payload,
    total: Option<u64>,
}

async fn fetch_slice_chunk(ctx: &mut Rctx, opts: &ProxyOptsRt, target: &ProxyTarget, cache: &Arc<crate::cache::Cache>, base_key: &str, idx: u64, slice: u64) -> Result<SliceChunk, OutResp> {
    let ckey = format!("{base_key}|slice={slice}:{idx}");
    if let Some(e) = cache.get(&ckey) {
        ctx.cache_status = "HIT".into();
        let total = e.headers.iter().find(|(k, _)| k.as_str().eq_ignore_ascii_case("content-range")).and_then(|(_, v)| v.to_str().ok()).and_then(|s| s.rsplit('/').next().and_then(|t| t.parse::<u64>().ok()));
        return Ok(SliceChunk { status: e.status, headers: headers_from_vec(&e.headers), body: Payload::Full(e.body), total });
    }
    // 取上游
    let (addr, guard) = if let Some(up) = &target.upstream {
        let vctx = ctx.var_ctx();
        let Some(pick) = up.pick(&vctx) else { return Err(OutResp::error(StatusCode::BAD_GATEWAY)) };
        (pick.addr, Some(UpstreamConnGuard::new(&up.servers[pick.server_idx])))
    } else {
        match resolve_target(&target.addr_host, target.addr_port).await {
            Ok(a) => (a, None),
            Err(_) => return Err(OutResp::error(StatusCode::BAD_GATEWAY)),
        }
    };
    let start = idx * slice;
    let end = start + slice - 1;
    // 临时把客户端 Range 替换成 chunk range（直接改 headers 会影响日志/后续，用完恢复）
    let saved_range = ctx.headers.get(header::RANGE).cloned();
    if let Ok(v) = HeaderValue::from_str(&format!("bytes={start}-{end}")) {
        ctx.headers.insert(header::RANGE, v);
    }
    // slice 结果不应递归进入 slice：这里直接走普通 send（带上 slice 用的 range）
    let res = send_upstream(ctx, opts, target, addr, &ReqBody::Buffered(Bytes::new()), false).await;
    match saved_range {
        Some(v) => {
            ctx.headers.insert(header::RANGE, v);
        }
        None => {
            ctx.headers.remove(header::RANGE);
        }
    }
    drop(guard);
    let resp = match res {
        Ok(UpResponse::Full(r)) => {
            return Ok(SliceChunk { status: r.status, headers: r.headers, body: r.body, total: None });
        }
        Ok(UpResponse::Hyper(r)) => r,
        Err(e) => return Err(OutResp::text(if e.is_timeout() { StatusCode::GATEWAY_TIMEOUT } else { StatusCode::BAD_GATEWAY }, "text/plain", e.msg())),
    };
    let status = resp.status();
    ctx.upstream_status = status.as_u16().to_string();
    let resp_headers = resp.headers().clone();
    if status == StatusCode::OK {
        // 上游不支持 Range，返回整包
        let body = resp.into_body().collect().await.map_err(|_| OutResp::error(StatusCode::BAD_GATEWAY))?.to_bytes();
        return Ok(SliceChunk { status: StatusCode::OK, headers: resp_headers, body: Payload::Full(body), total: None });
    }
    if !(status == StatusCode::PARTIAL_CONTENT || status == StatusCode::RANGE_NOT_SATISFIABLE) {
        return Err(OutResp::error(StatusCode::BAD_GATEWAY));
    }
    let cr = resp_headers.get(header::CONTENT_RANGE).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
    let total = cr.as_deref().and_then(|s| s.rsplit('/').next()).and_then(|t| t.parse::<u64>().ok());
    let body = resp.into_body().collect().await.map_err(|_| OutResp::error(StatusCode::BAD_GATEWAY))?.to_bytes();
    // 缓存
    let ttl = opts.cache.ttl_for(206, 0).or_else(|| opts.cache.ttl_for(200, 0));
    if let (Some(ttl), Some(_total)) = (ttl, total) {
        if status == StatusCode::PARTIAL_CONTENT {
            let now = util::now_secs();
            let mut hdrs: Vec<(HeaderName, HeaderValue)> = Vec::new();
            if let Some(ct) = resp_headers.get(header::CONTENT_TYPE) {
                hdrs.push((header::CONTENT_TYPE, ct.clone()));
            }
            if let Ok(v) = HeaderValue::from_str(cr.as_deref().unwrap_or("")) {
                hdrs.push((HeaderName::from_static("content-range"), v));
            }
            cache.insert(
                &ckey,
                CacheEntry { status, headers: hdrs, body: body.clone(), stored_at: now, expires_at: now + ttl, ttl },
            );
        }
    }
    Ok(SliceChunk { status, headers: resp_headers, body: Payload::Full(body), total })
}

// ---------------------------------------------------------------------------
// 流式 body 持有上游活跃连接守卫
// ---------------------------------------------------------------------------

pin_project_lite::pin_project! {
    struct HoldGuardBody<G> {
        #[pin]
        inner: RespBody,
        guard: Option<G>,
    }
}

impl<G> http_body::Body for HoldGuardBody<G> {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        this.inner.poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

fn hold_guard_body(inner: RespBody, guard: UpstreamConnGuard) -> RespBody {
    HoldGuardBody { inner, guard: Some(guard) }.boxed()
}

// 供 router 使用的 $proxy_host 与 H2C 调试
pub fn _keep(_: &ConnInfo) {}
