//! HTTP 正向代理（CONNECT 隧道）：nginx tunnel 模块等价物。
//! 带 allow/deny、Basic 认证（Proxy-Authorization）、可选拒绝私网目标（防 SSRF）。

use crate::auth;
use crate::config::TunnelBlock;
use crate::state::Runtime;
use anyhow::{anyhow, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub async fn serve_tunnel(rt: Arc<Runtime>, cfg: TunnelBlock) -> Result<()> {
    let listener = TcpListener::bind(&cfg.listen).await.map_err(|e| anyhow!("绑定 tunnel 监听 {} 失败: {e}", cfg.listen))?;
    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let cfg = cfg.clone();
        let rt2 = rt.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(rt2, cfg, stream, peer).await {
                tracing::debug!(%peer, error = %e, "CONNECT 隧道结束");
            }
        });
    }
}

async fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            buf.truncate(pos);
            break;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    }
    String::from_utf8(buf).ok()
}

async fn reply(stream: &mut TcpStream, status: &str, extra: &[(&str, &str)], body: &str) {
    let mut s = format!("HTTP/1.1 {status}\r\n");
    for (k, v) in extra {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    s.push_str(&format!("Content-Length: {}\r\nProxy-Connection: close\r\nConnection: close\r\n\r\n", body.len()));
    s.push_str(body);
    let _ = stream.write_all(s.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn handle(rt: Arc<Runtime>, cfg: TunnelBlock, mut stream: TcpStream, peer: SocketAddr) -> Result<()> {
    let head = tokio::time::timeout(Duration::from_secs(15), read_head(&mut stream))
        .await
        .map_err(|_| anyhow!("读取 CONNECT 请求头超时"))?
        .ok_or_else(|| anyhow!("CONNECT 请求头非法"))?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method != "CONNECT" {
        reply(&mut stream, "405 Method Not Allowed", &[], "optics tunnel 只支持 CONNECT\n").await;
        return Ok(());
    }
    if target.is_empty() {
        reply(&mut stream, "400 Bad Request", &[], "missing target\n").await;
        return Ok(());
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }

    // 访问控制
    let mut rules: Vec<(bool, crate::util::Cidr, String)> = Vec::new();
    for a in &cfg.allow {
        if let Some(c) = crate::util::parse_cidr(a) {
            rules.push((true, c, a.clone()));
        }
    }
    for d in &cfg.deny {
        if let Some(c) = crate::util::parse_cidr(d) {
            rules.push((false, c, d.clone()));
        }
    }
    for r in &cfg.access {
        if let Some(c) = crate::util::parse_cidr(&r.cidr) {
            rules.push((r.action.eq_ignore_ascii_case("allow"), c, r.cidr.clone()));
        }
    }
    if !auth::ip_allowed(&rules, Some(peer.ip())) {
        reply(&mut stream, "403 Forbidden", &[], "forbidden\n").await;
        return Ok(());
    }

    // 认证
    if !cfg.auth_basic.trim().is_empty() {
        let hdr = headers.iter().find(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.clone());
        let accept = || hdr.clone();
        let _ = accept;
        let file = crate::config::resolve_path(&rt.base_dir, &cfg.auth_basic_user_file);
        if auth::verify_basic(hdr.as_deref(), &file).is_err() {
            reply(&mut stream, "407 Proxy Authentication Required", &[("Proxy-Authenticate", &format!("Basic realm=\"{}\"", cfg.auth_basic.replace('"', "")))], "proxy auth required\n").await;
            return Ok(());
        }
    }

    // 解析目标
    let (host, port) = crate::router::parse_host_port(target, 443);
    let resolved: Vec<SocketAddr> = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        match tokio::net::lookup_host((host.as_str(), port)).await {
            Ok(it) => it.collect(),
            Err(e) => {
                reply(&mut stream, "502 Bad Gateway", &[], &format!("resolve failed: {e}\n")).await;
                return Ok(());
            }
        }
    };
    if resolved.is_empty() {
        reply(&mut stream, "502 Bad Gateway", &[], "resolve empty\n").await;
        return Ok(());
    }
    if cfg.deny_private && resolved.iter().any(|a| crate::util::is_private_ip(a.ip())) {
        reply(&mut stream, "403 Forbidden", &[], "private network target denied\n").await;
        return Ok(());
    }
    let addr = resolved[0];
    let up = match tokio::time::timeout(Duration::from_millis(cfg.connect_timeout_ms.max(1)), TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            reply(&mut stream, "502 Bad Gateway", &[], &format!("connect failed: {e}\n")).await;
            return Ok(());
        }
        Err(_) => {
            reply(&mut stream, "504 Gateway Timeout", &[], "connect timeout\n").await;
            return Ok(());
        }
    };
    let _ = up.set_nodelay(true);
    stream.write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: optics\r\n\r\n").await?;
    stream.flush().await?;
    let mut up = up;
    let _ = tokio::time::timeout(Duration::from_secs(cfg.proxy_timeout_secs.max(1)), tokio::io::copy_bidirectional(&mut stream, &mut up)).await;
    Ok(())
}
