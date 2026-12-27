//! Control API（JSON 只读 + 主动触发 reload）：替代 nginx 1.31 的 Control API。
//! GET /status、GET /config、GET /healthz、POST /reload。

use crate::auth;
use crate::server::Server;
use crate::util;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub async fn serve_control(server: Arc<Server>, listen: String, allow: Vec<String>) -> anyhow::Result<()> {
    let listener = TcpListener::bind(&listen).await.map_err(|e| anyhow::anyhow!("绑定 control 监听 {listen} 失败: {e}"))?;
    loop {
        let (mut stream, peer) = listener.accept().await?;
        let server = server.clone();
        let allow = allow.clone();
        tokio::spawn(async move {
            let _ = handle(server, allow, &mut stream, peer).await;
        });
    }
}

async fn handle(server: Arc<Server>, allow: Vec<String>, stream: &mut TcpStream, peer: std::net::SocketAddr) -> std::io::Result<()> {
    if !allow.is_empty() {
        let rules: Vec<(bool, util::Cidr, String)> = allow.iter().filter_map(|a| util::parse_cidr(a).map(|c| (true, c, a.clone()))).collect();
        if !auth::ip_allowed(&rules, Some(peer.ip())) {
            return respond(stream, 403, "application/json", "{\"error\":\"forbidden\"}").await;
        }
    }
    let mut buf = vec![0u8; 8192];
    let n = match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => return Ok(()),
    };
    let head = String::from_utf8_lossy(&buf[..n]).to_string();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");
    let app = &server.app;
    let rt = app.runtime();
    match (method, path) {
        ("GET", "/healthz") => respond(stream, 200, "application/json", "{\"status\":\"ok\"}").await,
        ("GET", "/status") => {
            let mut upstreams = Vec::new();
            for (name, u) in &rt.upstreams {
                let _ = name;
                upstreams.push(u.status_json());
            }
            let caches: Vec<serde_json::Value> = rt.caches.values().map(|c| c.stats()).collect();
            let limiters: Vec<serde_json::Value> = rt.limit_conn.iter().map(|(n, l)| {
                let mut v = l.stats();
                v["name"] = serde_json::json!(n);
                v
            }).collect();
            let listeners: Vec<serde_json::Value> = rt.cfg.listeners.iter().map(|l| {
                serde_json::json!({
                    "name": l.name,
                    "address": l.address,
                    "protocol": l.protocol,
                    "proxy_protocol": l.proxy_protocol,
                    "quic": l.tls.as_ref().map(|t| t.quic).unwrap_or(false),
                    "tls": l.tls.as_ref().map(|t| serde_json::json!({
                        "min_version": t.min_version,
                        "max_version": t.max_version,
                        "versions": rt.tls.get(&l.address).map(|m| m.versions).unwrap_or(""),
                        "key_exchange": if t.key_exchange.is_empty() { crate::tls::DEFAULT_KX.iter().map(|s| s.to_string()).collect::<Vec<_>>() } else { t.key_exchange.clone() },
                        "self_signed": rt.tls.get(&l.address).map(|m| m.info().self_signed).unwrap_or(false),
                        "sni_domains": rt.tls.get(&l.address).map(|m| m.info().covered).unwrap_or_default(),
                    })),
                })
            }).collect();
            let vhosts: Vec<serde_json::Value> = rt.vhosts.iter().map(|v| serde_json::json!({
                "name": v.name, "hosts": v.hosts, "listen": v.listen, "locations": v.locations.len(),
                "server_header": v.scope.server_header,
            })).collect();
            let body = serde_json::json!({
                "name": "optics",
                "version": env!("CARGO_PKG_VERSION"),
                "pid": std::process::id(),
                "config_path": app.config_path.display().to_string(),
                "config_version": rt.version,
                "reloads": app.reloads.load(std::sync::atomic::Ordering::Relaxed),
                "loaded_at": format!("{:?}", rt.loaded_at),
                "stats": app.stats.json(),
                "open_file_cache": rt.files.stats(),
                "caches": caches,
                "limit_conn": limiters,
                "upstreams": upstreams,
                "listeners": listeners,
                "vhosts": vhosts,
                "streams": rt.cfg.streams.iter().map(|s| serde_json::json!({"name": s.name, "listen": s.listen, "protocol": s.protocol, "ssl_preread": s.ssl_preread})).collect::<Vec<_>>(),
                "mail": rt.cfg.mail.iter().map(|m| serde_json::json!({"name": m.name, "listen": m.listen, "protocol": m.protocol})).collect::<Vec<_>>(),
                "tunnels": rt.cfg.tunnels.iter().map(|t| serde_json::json!({"name": t.name, "listen": t.listen})).collect::<Vec<_>>(),
            });
            respond(stream, 200, "application/json", &serde_json::to_string_pretty(&body).unwrap_or_default()).await
        }
        ("GET", "/config") => {
            let _ = lines;
            let body = format!("# config_version: {}\n{}", rt.version, rt.raw_text);
            respond(stream, 200, "text/plain; charset=utf-8", &body).await
        }
        ("POST", "/reload") => match server.reload_boxed().await {
            Ok(()) => {
                let v = server.app.runtime().version;
                respond(stream, 200, "application/json", &format!("{{\"status\":\"reloaded\",\"config_version\":{v}}}")).await
            }
            Err(e) => respond(stream, 500, "application/json", &format!("{{\"error\":\"{}\"}}", util::json_escape(&format!("{e:#}")))).await,
        },
        _ => respond(stream, 404, "application/json", "{\"error\":\"not found\"}").await,
    }
}

async fn respond(stream: &mut TcpStream, status: u16, ct: &str, body: &str) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\nServer: optics-control\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await
}
