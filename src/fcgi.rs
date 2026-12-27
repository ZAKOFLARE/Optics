//! FastCGI / SCGI / uWSGI 客户端与参数表传递，统一支持缓存（*_cache）与 PURGE。

use crate::cache::CacheEntry;
use crate::resp::*;
use crate::router::Rctx;
use crate::state::{FcgiOptsRt, ScopeRt};
use crate::util;
use crate::vars::{self, VarCtx};
use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode};
use std::pin::Pin;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

pub enum BackStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

impl AsyncRead for BackStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            BackStream::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            BackStream::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}
impl AsyncWrite for BackStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        match self.as_mut().get_mut() {
            BackStream::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            BackStream::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            BackStream::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            BackStream::Unix(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            BackStream::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            BackStream::Unix(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

async fn connect_backend(pass: &str, timeout_ms: u64) -> Result<BackStream, String> {
    let p = pass.trim();
    let timeout = Duration::from_millis(timeout_ms.max(1));
    if let Some(path) = p.strip_prefix("unix:") {
        #[cfg(unix)]
        {
            let s = tokio::time::timeout(timeout, tokio::net::UnixStream::connect(path))
                .await
                .map_err(|_| format!("连接 {path} 超时"))?
                .map_err(|e| format!("连接 {path} 失败: {e}"))?;
            return Ok(BackStream::Unix(s));
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            return Err("当前平台不支持 unix socket".into());
        }
    }
    let p = p.strip_prefix("fastcgi://").or_else(|| p.strip_prefix("scgi://")).or_else(|| p.strip_prefix("uwsgi://")).unwrap_or(p);
    let (host, port) = crate::router::parse_host_port(p, 9000);
    let addr = crate::proxy::resolve_target(&host, port).await.map_err(|e| e.to_string())?;
    let s = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("连接 {addr} 超时"))?
        .map_err(|e| format!("连接 {addr} 失败: {e}"))?;
    let _ = s.set_nodelay(true);
    Ok(BackStream::Tcp(s))
}

/// 组装 CGI 环境变量：内建默认 + 配置的 *_param 行（后者覆盖）
fn build_params(ctx: &mut Rctx, scope: &ScopeRt, opts: &FcgiOptsRt, proto: &str) -> Vec<(String, String)> {
    // fastcgi_split_path_info: 正则第一捕获 = SCRIPT_NAME，第二捕获 = PATH_INFO
    let mut script_name = ctx.uri_path.clone();
    let mut path_info = String::new();
    if let Some(pat) = &opts.split_path_info {
        if let Ok(re) = regex::Regex::new(pat) {
            if let Some(caps) = re.captures(&ctx.uri_path.clone()) {
                if let Some(m) = caps.get(1) {
                    script_name = m.as_str().to_string();
                }
                if let Some(m) = caps.get(2) {
                    path_info = m.as_str().to_string();
                }
                ctx.vars.insert("fastcgi_script_name".into(), script_name.clone());
                ctx.vars.insert("fastcgi_path_info".into(), path_info.clone());
            } else {
                ctx.vars.insert("_fastcgi_split_fail".into(), "1".into());
            }
        }
    }
    // fastcgi_index：URI 以 / 结尾时补默认脚本名
    let mut fs_script = script_name.clone();
    if fs_script.ends_with('/') {
        if let Some(idx) = &opts.index {
            fs_script.push_str(idx);
            if path_info.is_empty() {
                script_name = fs_script.clone();
            }
        }
    }
    let root = scope.root.as_ref().or(scope.alias.as_ref());
    let doc_root = root.map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    let request_filename = format!("{}{}", doc_root.trim_end_matches('/'), fs_script);
    ctx.vars.insert("document_root".into(), doc_root.clone());
    ctx.vars.insert("request_filename".into(), request_filename.clone());
    ctx.vars.insert("fastcgi_script_name".into(), fs_script.clone());
    ctx.vars.insert("script_name".into(), script_name.clone());
    if path_info.is_empty() && !opts.split_path_info.is_some() {
        ctx.vars.insert("fastcgi_path_info".into(), String::new());
    }

    let vctx = ctx.var_ctx();
    let mut params: Vec<(String, String)> = Vec::new();
    let mut set = |k: &str, v: String| {
        if let Some(slot) = params.iter_mut().find(|(ek, _)| ek == k) {
            slot.1 = v;
        } else {
            params.push((k.to_string(), v));
        }
    };
    let cl = ctx.buffered_body.as_ref().map(|b| b.len()).or_else(|| {
        ctx.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<usize>().ok())
    }).unwrap_or(0);
    set("GATEWAY_INTERFACE", "CGI/1.1".into());
    set("SERVER_SOFTWARE", format!("optics/{}", env!("CARGO_PKG_VERSION")));
    set("SERVER_PROTOCOL", format!("{:?}", ctx.version).replace("HTTP/", "HTTP/"));
    set("REQUEST_METHOD", ctx.method.as_str().to_string());
    set("REQUEST_URI", ctx.request_uri.clone());
    set("DOCUMENT_URI", ctx.uri_path.clone());
    set("SCRIPT_NAME", script_name.clone());
    set("SCRIPT_FILENAME", request_filename.clone());
    set("PATH_INFO", path_info.clone());
    set("QUERY_STRING", ctx.args.clone());
    set("CONTENT_TYPE", ctx.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string());
    set("CONTENT_LENGTH", if cl > 0 { cl.to_string() } else { String::new() });
    set("SERVER_NAME", if ctx.host.is_empty() { "localhost".into() } else { ctx.host.clone() });
    set("SERVER_PORT", ctx.port.to_string());
    set("REMOTE_ADDR", ctx.real_ip().to_string());
    set("REMOTE_PORT", ctx.conn.peer.port().to_string());
    set("SERVER_ADDR", ctx.conn.local_addr.ip().to_string());
    set("DOCUMENT_ROOT", doc_root);
    set("HTTPS", if ctx.conn.tls { "on".into() } else { String::new() });
    set("REDIRECT_STATUS", "200".into());
    for (k, v) in ctx.headers.iter() {
        let kn = k.as_str().to_ascii_lowercase();
        if matches!(kn.as_str(), "content-type" | "content-length" | "authorization" | "proxy-authorization") {
            continue;
        }
        let name = format!("HTTP_{}", kn.to_ascii_uppercase().replace('-', "_"));
        set(&name, v.to_str().unwrap_or("").to_string());
    }
    // 配置行：KEY value（KEY 可带前缀，value 支持变量）
    for line in &opts.params {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = match line.split_once(char::is_whitespace) {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (line, ""),
        };
        let value = vars::expand(v, &vctx);
        if k.is_empty() {
            continue;
        }
        set(k, value);
    }
    let _ = proto;
    params
}

fn parse_cgi_headers(raw: &[u8]) -> Option<(StatusCode, HeaderMap, Bytes)> {
    // 找 \r\n\r\n 或 \n\n
    let find_sep = |sep: &[u8]| raw.windows(sep.len()).position(|w| w == sep);
    let (sep_pos, sep_len) = if let Some(p) = find_sep(b"\r\n\r\n") {
        (p, 4)
    } else if let Some(p) = find_sep(b"\n\n") {
        (p, 2)
    } else {
        return Some((StatusCode::OK, HeaderMap::new(), Bytes::copy_from_slice(raw)));
    };
    let head = String::from_utf8_lossy(&raw[..sep_pos]).to_string();
    let mut headers = HeaderMap::new();
    let mut status = StatusCode::OK;
    let mut has_status = false;
    let mut has_location = false;
    for line in head.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("status") {
                if let Some(code) = v.split_whitespace().next().and_then(|c| c.parse::<u16>().ok()) {
                    if let Ok(s) = StatusCode::from_u16(code) {
                        status = s;
                        has_status = true;
                    }
                }
                continue;
            }
            if k.eq_ignore_ascii_case("location") {
                has_location = true;
            }
            if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
                headers.append(hn, hv);
            }
        }
    }
    if has_location && !has_status {
        status = StatusCode::FOUND;
    }
    Some((status, headers, Bytes::copy_from_slice(&raw[sep_pos + sep_len..])))
}

// ---------------------------------------------------------------------------
// FastCGI
// ---------------------------------------------------------------------------

fn fcgi_len(n: usize, out: &mut Vec<u8>) {
    if n < 128 {
        out.push(n as u8);
    } else {
        out.extend_from_slice(&(((n as u32) | 0x8000_0000).to_be_bytes()));
    }
}

fn fcgi_record(out: &mut Vec<u8>, rtype: u8, req_id: u16, content: &[u8]) {
    let len = content.len();
    let pad = (8 - (len % 8)) % 8;
    out.push(1);
    out.push(rtype);
    out.extend_from_slice(&req_id.to_be_bytes());
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.push(pad as u8);
    out.push(0);
    out.extend_from_slice(content);
    out.extend(std::iter::repeat(0u8).take(pad));
}

async fn run_fastcgi(pass: &str, params: &[(String, String)], stdin: &[u8], connect_ms: u64, timeout_ms: u64) -> Result<(StatusCode, HeaderMap, Bytes), (StatusCode, String)> {
    let mut stream = connect_backend(pass, connect_ms).await.map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    let mut req: Vec<u8> = Vec::with_capacity(4096 + stdin.len());
    // BEGIN_REQUEST
    let mut begin = Vec::with_capacity(8);
    begin.extend_from_slice(&1u16.to_be_bytes()); // RESPONDER
    begin.push(0); // flags: close
    begin.extend_from_slice(&[0u8; 5]);
    fcgi_record(&mut req, 1, 1, &begin);
    // PARAMS
    let mut pbuf: Vec<u8> = Vec::new();
    for (k, v) in params {
        fcgi_len(k.len(), &mut pbuf);
        fcgi_len(v.len(), &mut pbuf);
        pbuf.extend_from_slice(k.as_bytes());
        pbuf.extend_from_slice(v.as_bytes());
    }
    for chunk in pbuf.chunks(65535) {
        fcgi_record(&mut req, 4, 1, chunk);
    }
    fcgi_record(&mut req, 4, 1, &[]);
    // STDIN
    if !stdin.is_empty() {
        for chunk in stdin.chunks(65535) {
            fcgi_record(&mut req, 5, 1, chunk);
        }
    }
    fcgi_record(&mut req, 5, 1, &[]);

    let deadline = Duration::from_millis(timeout_ms.max(1));
    let res = tokio::time::timeout(deadline, async {
        stream.write_all(&req).await.map_err(|e| (StatusCode::BAD_GATEWAY, format!("FCGI 写失败: {e}")))?;
        stream.flush().await.map_err(|e| (StatusCode::BAD_GATEWAY, format!("FCGI flush 失败: {e}")))?;
        let mut stdout: Vec<u8> = Vec::new();
        let mut ended = false;
        loop {
            let mut hdr = [0u8; 8];
            match stream.read_exact(&mut hdr).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err((StatusCode::BAD_GATEWAY, format!("FCGI 读失败: {e}"))),
            }
            let rtype = hdr[1];
            let req_id = u16::from_be_bytes([hdr[2], hdr[3]]);
            let clen = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
            let plen = hdr[6] as usize;
            let mut content = vec![0u8; clen];
            if clen > 0 {
                stream.read_exact(&mut content).await.map_err(|e| (StatusCode::BAD_GATEWAY, format!("FCGI 读 body 失败: {e}")))?;
            }
            if plen > 0 {
                let mut pad = vec![0u8; plen];
                let _ = stream.read_exact(&mut pad).await;
            }
            if req_id == 0 {
                if rtype == 2 { /* GET_VALUES 响应，忽略 */ }
                continue;
            }
            match rtype {
                6 => stdout.extend_from_slice(&content),
                7 => {
                    tracing::debug!(stderr = %String::from_utf8_lossy(&content), "FastCGI stderr");
                }
                3 => {
                    ended = true;
                    break;
                }
                _ => {}
            }
        }
        let _ = ended;
        Ok::<Vec<u8>, (StatusCode, String)>(stdout)
    })
    .await;
    let stdout = match res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err((StatusCode::GATEWAY_TIMEOUT, "FastCGI 超时".into())),
    };
    parse_cgi_headers(&stdout).ok_or_else(|| (StatusCode::BAD_GATEWAY, "FastCGI 响应格式非法".into()))
}

// ---------------------------------------------------------------------------
// SCGI
// ---------------------------------------------------------------------------

async fn run_scgi(pass: &str, params: &[(String, String)], body: &[u8], connect_ms: u64, timeout_ms: u64) -> Result<(StatusCode, HeaderMap, Bytes), (StatusCode, String)> {
    let mut stream = connect_backend(pass, connect_ms).await.map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    let mut hdr_block: Vec<u8> = Vec::new();
    for (k, v) in params {
        hdr_block.extend_from_slice(k.as_bytes());
        hdr_block.push(0);
        hdr_block.extend_from_slice(v.as_bytes());
        hdr_block.push(0);
    }
    let mut req: Vec<u8> = Vec::with_capacity(hdr_block.len() + body.len() + 32);
    req.extend_from_slice(format!("{}:", hdr_block.len()).as_bytes());
    req.extend_from_slice(&hdr_block);
    req.extend_from_slice(b",");
    req.extend_from_slice(body);
    let deadline = Duration::from_millis(timeout_ms.max(1));
    let res = tokio::time::timeout(deadline, async {
        stream.write_all(&req).await.map_err(|e| (StatusCode::BAD_GATEWAY, format!("SCGI 写失败: {e}")))?;
        stream.flush().await.map_err(|e| (StatusCode::BAD_GATEWAY, format!("SCGI flush 失败: {e}")))?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.map_err(|e| (StatusCode::BAD_GATEWAY, format!("SCGI 读失败: {e}")))?;
        Ok::<Vec<u8>, (StatusCode, String)>(raw)
    })
    .await;
    let raw = match res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err((StatusCode::GATEWAY_TIMEOUT, "SCGI 超时".into())),
    };
    parse_cgi_headers(&raw).ok_or_else(|| (StatusCode::BAD_GATEWAY, "SCGI 响应格式非法".into()))
}

// ---------------------------------------------------------------------------
// uWSGI
// ---------------------------------------------------------------------------

fn uwsgi_kv(out: &mut Vec<u8>, k: &str, v: &str) {
    out.extend_from_slice(&(k.len() as u16).to_le_bytes());
    out.extend_from_slice(k.as_bytes());
    out.extend_from_slice(&(v.len() as u16).to_le_bytes());
    out.extend_from_slice(v.as_bytes());
}

async fn run_uwsgi(pass: &str, params: &[(String, String)], body: &[u8], connect_ms: u64, timeout_ms: u64) -> Result<(StatusCode, HeaderMap, Bytes), (StatusCode, String)> {
    let p = pass.trim().trim_start_matches("uwsgi://");
    let mut stream = connect_backend(p, connect_ms).await.map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    let mut mods: Vec<u8> = Vec::new();
    for (k, v) in params {
        uwsgi_kv(&mut mods, k, v);
    }
    let mut req: Vec<u8> = Vec::with_capacity(mods.len() + body.len() + 4);
    req.extend_from_slice(&(mods.len() as u16).to_le_bytes());
    req.extend_from_slice(&mods);
    req.extend_from_slice(body);
    let deadline = Duration::from_millis(timeout_ms.max(1));
    let res = tokio::time::timeout(deadline, async {
        stream.write_all(&req).await.map_err(|e| (StatusCode::BAD_GATEWAY, format!("uWSGI 写失败: {e}")))?;
        stream.flush().await.map_err(|e| (StatusCode::BAD_GATEWAY, format!("uWSGI flush 失败: {e}")))?;
        // 响应：2 字节头块长度 + key/value 对 + body
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.map_err(|e| (StatusCode::BAD_GATEWAY, format!("uWSGI 读响应头长度失败: {e}")))?;
        let hlen = u16::from_le_bytes(len_buf) as usize;
        let mut hbuf = vec![0u8; hlen];
        if hlen > 0 {
            stream.read_exact(&mut hbuf).await.map_err(|e| (StatusCode::BAD_GATEWAY, format!("uWSGI 读响应头失败: {e}")))?;
        }
        let mut status = StatusCode::OK;
        let mut headers = HeaderMap::new();
        let mut pos = 0usize;
        while pos + 4 <= hbuf.len() {
            let klen = u16::from_le_bytes([hbuf[pos], hbuf[pos + 1]]) as usize;
            pos += 2;
            if pos + klen + 2 > hbuf.len() {
                break;
            }
            let k = String::from_utf8_lossy(&hbuf[pos..pos + klen]).to_string();
            pos += klen;
            let vlen = u16::from_le_bytes([hbuf[pos], hbuf[pos + 1]]) as usize;
            pos += 2;
            if pos + vlen > hbuf.len() {
                break;
            }
            let v = String::from_utf8_lossy(&hbuf[pos..pos + vlen]).to_string();
            pos += vlen;
            if k.eq_ignore_ascii_case("status") {
                if let Some(c) = v.split_whitespace().next().and_then(|c| c.parse::<u16>().ok()) {
                    if let Ok(st) = StatusCode::from_u16(c) {
                        status = st;
                    }
                }
            } else if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&v)) {
                headers.append(hn, hv);
            }
        }
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.map_err(|e| (StatusCode::BAD_GATEWAY, format!("uWSGI 读 body 失败: {e}")))?;
        Ok::<(StatusCode, HeaderMap, Bytes), (StatusCode, String)>((status, headers, Bytes::from(rest)))
    })
    .await;
    match res {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(e),
        Err(_) => Err((StatusCode::GATEWAY_TIMEOUT, "uWSGI 超时".into())),
    }
}

// ---------------------------------------------------------------------------
// 统一入口（缓存 / 头部处理）
// ---------------------------------------------------------------------------

enum Proto {
    FastCgi,
    Uwsgi,
    Scgi,
}

pub async fn handle_fastcgi(ctx: &mut Rctx, scope: &ScopeRt, pass: &str) -> OutResp {
    let pass = ctx.expand(pass);
    let opts = scope.fastcgi.clone();
    handle_backend(ctx, scope, pass, opts, Proto::FastCgi).await
}

pub async fn handle_uwsgi(ctx: &mut Rctx, scope: &ScopeRt, pass: &str) -> OutResp {
    let pass = ctx.expand(pass);
    let opts = scope.uwsgi.clone();
    handle_backend(ctx, scope, pass, opts, Proto::Uwsgi).await
}

pub async fn handle_scgi(ctx: &mut Rctx, scope: &ScopeRt, pass: &str) -> OutResp {
    let pass = ctx.expand(pass);
    let opts = scope.scgi.clone();
    handle_backend(ctx, scope, pass, opts, Proto::Scgi).await
}

async fn handle_backend(ctx: &mut Rctx, scope: &ScopeRt, pass: String, opts: FcgiOptsRt, proto: Proto) -> OutResp {
    let cache_cfg = opts.cache.cache.as_ref().and_then(|n| ctx.rt.cache(n)).cloned();
    let cache_methods = opts.cache.methods.clone();
    let cache_key_tpl = opts.cache.key.clone();

    // PURGE
    if ctx.method.as_str() == "PURGE" {
        if let Some(cache) = cache_cfg.clone() {
            let key = ctx.expand(&cache_key_tpl);
            let removed = if let Some(prefix) = key.strip_suffix('*') { cache.remove_prefix(prefix) } else if cache.remove(&key) { 1 } else { 0 };
            return OutResp::text(if removed > 0 { StatusCode::OK } else { StatusCode::NOT_FOUND }, "text/plain", format!("PURGE {key}: removed {removed}\n"));
        }
    }

    let cache_allowed = cache_cfg.is_some() && cache_methods.iter().any(|m| m == ctx.method.as_str());
    let key = if cache_allowed { Some(ctx.expand(&cache_key_tpl)) } else { None };
    if let (Some(cache), Some(k)) = (&cache_cfg, &key) {
        if let Some(e) = cache.get(k) {
            ctx.cache_status = "HIT".into();
            ctx.stats.cache_hit();
            let mut h = HeaderMap::new();
            for (hn, hv) in &e.headers {
                h.append(hn.clone(), hv.clone());
            }
            let mut r = OutResp { status: e.status, headers: h, body: Payload::Full(e.body), generated: false };
            r.set_header("X-Backend-Cache", "HIT");
            r.set_header("Age", &util::now_secs().saturating_sub(e.stored_at).to_string());
            return r;
        }
        ctx.stats.cache_miss();
        ctx.cache_status = "MISS".into();
    }

    let mut lock_guard: Option<tokio::sync::OwnedMutexGuard<()>> = None;
    if opts.cache.lock {
        if let (Some(cache), Some(k)) = (&cache_cfg, &key) {
            let m = cache.lock_for(k);
            lock_guard = tokio::time::timeout(Duration::from_millis(opts.cache.lock_timeout_ms.max(1)), m.lock_owned()).await.ok();
            if let Some(e) = cache.get(k) {
                ctx.cache_status = "HIT".into();
                let mut h = HeaderMap::new();
                for (hn, hv) in &e.headers {
                    h.append(hn.clone(), hv.clone());
                }
                let mut r = OutResp { status: e.status, headers: h, body: Payload::Full(e.body), generated: false };
                r.set_header("X-Backend-Cache", "HIT");
                r.set_header("Age", &util::now_secs().saturating_sub(e.stored_at).to_string());
                return r;
            }
        }
    }

    // 参数 & 请求体
    let proto_name = match proto {
        Proto::FastCgi => "fastcgi",
        Proto::Uwsgi => "uwsgi",
        Proto::Scgi => "scgi",
    };
    let mut params = build_params(ctx, scope, &opts, proto_name);
    if ctx.vars.get("_fastcgi_split_fail").map(|v| v == "1").unwrap_or(false) {
        return OutResp::error(StatusCode::NOT_FOUND);
    }
    let limit = if scope.client_max_body_size == 0 { u64::MAX } else { scope.client_max_body_size };
    let body = match ctx.take_body(limit).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    // 参数顺序：SCGI 要求 CONTENT_LENGTH 在首位
    if matches!(proto, Proto::Scgi) {
        if let Some(pos) = params.iter().position(|(k, _)| k == "CONTENT_LENGTH") {
            let kv = params.remove(pos);
            params.insert(0, kv);
        }
    }
    if matches!(proto, Proto::Scgi) {
        if let Some(pos) = params.iter().position(|(k, _)| k == "SCGI") {
            params.remove(pos);
        }
        params.insert(1.min(params.len()), ("SCGI".into(), "1".into()));
    }

    let started = Instant::now();
    let result = match proto {
        Proto::FastCgi => run_fastcgi(&pass, &params, &body, opts.connect_timeout_ms, opts.read_timeout_ms).await,
        Proto::Scgi => run_scgi(&pass, &params, &body, opts.connect_timeout_ms, opts.read_timeout_ms).await,
        Proto::Uwsgi => {
            let p2: Vec<(String, String)> = params.iter().map(|(k, v)| (k.to_ascii_uppercase(), v.clone())).collect();
            run_uwsgi(&pass, &p2, &body, opts.connect_timeout_ms, opts.read_timeout_ms).await
        }
    };
    let ms = started.elapsed().as_millis();
    ctx.upstream_addr = pass.clone();
    ctx.upstream_response_time = format!("{:.3}", ms as f64 / 1000.0);
    let (status, mut headers, resp_body) = match result {
        Ok(v) => v,
        Err((code, msg)) => {
            tracing::warn!(backend = %pass, error = %msg, "后端请求失败");
            ctx.upstream_status = code.as_u16().to_string();
            let mut r = OutResp::error(code);
            r.set_header("X-Backend-Error", &msg.chars().take(80).collect::<String>());
            return r;
        }
    };
    ctx.upstream_status = status.as_u16().to_string();
    // 去掉 CGI 专有头
    headers.remove(header::CONNECTION);
    headers.remove(header::TRANSFER_ENCODING);
    let mut out = OutResp { status, headers, body: Payload::Full(resp_body), generated: false };

    // 缓存
    if let (Some(cache), Some(k), Some(ttl)) = (&cache_cfg, &key, opts.cache.ttl_for(status.as_u16(), 0)) {
        if cache_allowed {
            let now = util::now_secs();
            let hdrs: Vec<(HeaderName, HeaderValue)> = out
                .headers
                .iter()
                .filter(|(hn, _)| {
                    let n = hn.as_str().to_ascii_lowercase();
                    n != "set-cookie" && n != "x-backend-cache" && n != "date"
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            if let Payload::Full(b) = &out.body {
                cache.insert(
                    k,
                    CacheEntry { status: out.status, headers: hdrs, body: b.clone(), stored_at: now, expires_at: now + ttl, ttl },
                );
            }
        }
    }
    drop(lock_guard);
    out.set_header("X-Backend-Cache", if cache_allowed { if ctx.cache_status.is_empty() { "MISS" } else { ctx.cache_status.as_str() } } else { "BYPASS" });
    out
}

// 防 unused 警告：BytesMut / Method / VarCtx 在条件编译路径里可能没用到
#[allow(dead_code)]
fn _unused(_: BytesMut, _: Method, _: VarCtx) {}
