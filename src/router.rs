//! HTTP 请求管线：虚拟主机 → location 匹配 → rewrite/if/set → try_files →
//! 访问控制/限流 → 内容处理器（静态/代理/FCGI/DAV/媒体/状态）→ 错误页 → 响应过滤/压缩 → 日志。

use crate::auth;
use crate::compress::{self, Encoding};
use crate::config::*;
use crate::filters;
use crate::resp::*;
use crate::state::*;
use crate::stats::Stats;
use crate::util;
use crate::vars::{self, VarCtx};
use bytes::{Bytes, BytesMut};
use http::header::{HeaderName, HeaderValue, HOST};
use futures_util::StreamExt;
use http::{HeaderMap, Method, StatusCode, Version};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct ConnInfo {
    pub listener_addr: String,
    pub local_addr: SocketAddr,
    pub peer: SocketAddr,
    pub proxy_protocol_addr: Option<IpAddr>,
    pub proxy_protocol_port: Option<u16>,
    pub scheme: &'static str,
    pub tls: bool,
    pub tls_protocol: String,
    pub tls_cipher: String,
    pub tls_sni: String,
    pub tls_kx: String,
    pub http3: bool,
    pub conn_id: u64,
    pub conn_requests: Arc<std::sync::atomic::AtomicU64>,
}

pub struct Rctx {
    pub app: Arc<App>,
    pub rt: Arc<Runtime>,
    pub conn: ConnInfo,
    pub stats: Arc<Stats>,
    pub method: Method,
    pub version: Version,
    pub headers: HeaderMap,
    pub raw_target: String,
    pub request_uri: String,
    pub raw_path: String,
    pub uri_path: String,
    pub args: String,
    pub uri_changed: bool,
    pub loc_prefix: String,
    pub host: String,
    pub http_host: String,
    pub port: u16,
    pub vhost: Arc<VhostRt>,
    pub scope: Arc<ScopeRt>,
    pub vars: HashMap<String, String>,
    pub captures: Vec<String>,
    pub body: Option<RespBody>,
    pub buffered_body: Option<Bytes>,
    pub request_length: u64,
    pub start: Instant,
    pub error_page_override: Option<(u16, Option<u16>)>,
    pub error_pages_applied: Vec<u16>,
    pub from_internal: bool,
    pub internal_depth: u32,
    pub guards: Vec<ConnGuard>,
    pub upstream_addr: String,
    pub upstream_status: String,
    pub upstream_response_time: String,
    pub cache_status: String,
    pub upstream_headers: Vec<(String, String)>,
    pub sent_headers: Vec<(String, String)>,
    pub proxy_override: Option<String>,
    pub root_override: Option<PathBuf>,
    pub remote_user: String,
    pub is_subrequest: bool,
    pub mirror_done: bool,
    pub on_upgrade: Option<crate::h1::UpgradeHandle>,
    pub json_done: bool,
}

impl Rctx {
    pub fn var_ctx(&self) -> VarCtx {
        VarCtx {
            rt: self.rt.clone(),
            method: self.method.as_str().to_string(),
            scheme: self.conn.scheme.to_string(),
            host: self.host.clone(),
            http_host: self.http_host.clone(),
            server_name: self.vhost.name.clone(),
            server_port: self.port,
            request_uri: self.request_uri.clone(),
            uri: self.uri_path.clone(),
            args: self.args.clone(),
            remote_addr: self.conn.peer.ip().to_string(),
            remote_port: self.conn.proxy_protocol_port.unwrap_or_else(|| self.conn.peer.port()),
            proxy_protocol_addr: self.conn.proxy_protocol_addr.map(|a| a.to_string()).unwrap_or_default(),
            headers: self.headers.clone(),
            vars: self.vars.clone(),
            captures: self.captures.clone(),
            status: 0,
            body_bytes_sent: 0,
            bytes_sent: 0,
            request_length: self.request_length,
            upstream_addr: self.upstream_addr.clone(),
            upstream_status: self.upstream_status.clone(),
            upstream_response_time: self.upstream_response_time.clone(),
            upstream_cache_status: self.cache_status.clone(),
            sent_headers: self.sent_headers.clone(),
            upstream_headers: self.upstream_headers.clone(),
            content_type: String::new(),
            content_length: String::new(),
            request_time_ms: self.start.elapsed().as_secs_f64() * 1000.0,
            connection_id: self.conn.conn_id,
            connection_requests: self.conn.conn_requests.load(Ordering::Relaxed),
            ssl_protocol: self.conn.tls_protocol.clone(),
            ssl_cipher: self.conn.tls_cipher.clone(),
            ssl_sni: self.conn.tls_sni.clone(),
            ssl_kx: self.conn.tls_kx.clone(),
            http3: self.conn.http3,
            remote_user: self.remote_user.clone(),
        }
    }

    pub fn expand(&self, tpl: &str) -> String {
        vars::expand(tpl, &self.var_ctx())
    }

    pub fn set_var(&mut self, name: &str, value: String) {
        self.vars.insert(name.trim_start_matches('$').to_string(), value);
    }

    pub fn real_ip(&self) -> IpAddr {
        self.conn.proxy_protocol_addr.unwrap_or(self.conn.peer.ip())
    }

    /// 读取并缓存整个请求体（超过 limit 返回 413）
    pub async fn take_body(&mut self, limit: u64) -> Result<Bytes, OutResp> {
        if let Some(b) = self.buffered_body.clone() {
            self.body = None;
            return Ok(b);
        }
        let Some(mut body) = self.body.take() else {
            return Ok(Bytes::new());
        };
        let mut buf = BytesMut::new();
        while let Some(item) = body.next().await {
            match item {
                Ok(BodyFrame::Data(d)) => {
                    if buf.len() as u64 + d.len() as u64 > limit {
                        return Err(OutResp::error(StatusCode::PAYLOAD_TOO_LARGE));
                    }
                    buf.extend_from_slice(&d);
                }
                Ok(BodyFrame::Trailers(_)) => {}
                Err(_) => return Err(OutResp::error(StatusCode::BAD_REQUEST)),
            }
        }
        let b = buf.freeze();
        self.buffered_body = Some(b.clone());
        Ok(b)
    }

}

impl Rctx {
    pub fn apply_redirect_target(&mut self, uri: &str) {
        if let Some(nm) = uri.strip_prefix('@') {
            self.vars.insert("_optics_named".into(), nm.to_string());
        } else {
            let (p, q) = util::split_uri(uri);
            let decoded = util::url_decode(p).unwrap_or_else(|| p.to_string());
            let norm = util::normalize_uri_path(&decoded).unwrap_or_else(|| decoded.clone());
            self.uri_path = norm;
            self.args = q.to_string();
            self.uri_changed = true;
        }
    }
}

fn select_location_ctx(vhost: &VhostRt, ctx: &VarCtx, uri: &str) -> Option<usize> {
    for (i, l) in vhost.locations.iter().enumerate() {
        if let LocKind::Exact(p) = &l.kind {
            if p == uri {
                return Some(i);
            }
        }
    }
    for (i, l) in vhost.locations.iter().enumerate() {
        if let LocKind::Predicate(conds) = &l.kind {
            if !conds.is_empty() && conds.iter().all(|c| vars::eval_condition(c, ctx, Some(uri))) {
                return Some(i);
            }
        }
    }
    for (i, l) in vhost.locations.iter().enumerate() {
        if let LocKind::Regex(re) = &l.kind {
            if re.is_match(uri) {
                return Some(i);
            }
        }
    }
    let mut longest: Option<(usize, usize)> = None;
    for (i, l) in vhost.locations.iter().enumerate() {
        if let LocKind::Prefix(p) = &l.kind {
            if uri.starts_with(p.as_str()) {
                let len = p.len();
                if longest.map_or(true, |(_, bl)| len > bl) {
                    longest = Some((i, len));
                }
            }
        }
    }
    longest.map(|(i, _)| i)
}

enum Phase {
    Continue,
    Relocate,
    Respond(OutResp),
}

/// 解析 "301 https://..." / "404" → 响应
pub fn build_return(spec: &ReturnSpec, ctx: &Rctx) -> OutResp {
    let (code, rest) = match spec {
        ReturnSpec::Code(c) => (*c, String::new()),
        ReturnSpec::Text(s) => {
            let s = s.trim();
            let mut it = s.splitn(2, char::is_whitespace);
            let code = it.next().and_then(|c| c.parse::<u16>().ok()).unwrap_or(200);
            let rest = it.next().unwrap_or("").trim().to_string();
            (code, rest)
        }
    };
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::OK);
    if matches!(code, 301 | 302 | 303 | 307 | 308) {
        let loc = ctx.expand(&rest);
        let mut r = OutResp::redirect(status, &loc);
        r.set_header("Content-Type", "text/html");
        return r;
    }
    if code == 444 {
        return OutResp::empty(StatusCode::from_u16(444).unwrap_or(StatusCode::BAD_REQUEST));
    }
    if rest.is_empty() {
        if (200..300).contains(&code) || code == 204 {
            return OutResp::empty(status);
        }
        return OutResp::error(status);
    }
    let body = ctx.expand(&rest);
    let ct = if body.trim_start().starts_with('<') { "text/html; charset=utf-8" } else { "text/plain; charset=utf-8" };
    OutResp::text(status, ct, body)
}

fn apply_sets(sets: &[SetVar], ctx: &mut Rctx) {
    for s in sets {
        let v = ctx.expand(&s.value);
        ctx.set_var(&s.var, v);
    }
}

fn apply_rewrites(rules: &[RewriteRule], ctx: &mut Rctx) -> Phase {
    for rule in rules {
        let Ok(re) = regex::RegexBuilder::new(&rule.regex).case_insensitive(rule.case_insensitive).build() else { continue };
        let cur_path = ctx.uri_path.clone();
        let Some(caps) = re.captures(&cur_path) else { continue };
        let mut new_caps = vec![cur_path.clone()];
        for i in 1..caps.len() {
            new_caps.push(caps.get(i).map(|m| m.as_str().to_string()).unwrap_or_default());
        }
        ctx.captures = new_caps;
        let mut repl = rule.replacement.clone();
        // 先把 $1..$9 替换掉，再展开其余变量
        let vctx = ctx.var_ctx();
        for i in (1..ctx.captures.len()).rev() {
            repl = repl.replace(&format!("${i}"), &ctx.captures[i]);
        }
        let repl = vars::expand(&repl, &vctx);
        let flag = rule.flag.as_str();
        if repl.starts_with("http://") || repl.starts_with("https://") || flag == "redirect" || flag == "permanent" {
            let code = if flag == "permanent" { 301 } else { 302 };
            let mut loc = repl.clone();
            if !loc.starts_with("http://") && !loc.starts_with("https://") {
                // 相对跳转补全
                let q = if ctx.args.is_empty() { String::new() } else { format!("?{}", ctx.args) };
                loc = format!("{}://{}{}{}", ctx.conn.scheme, ctx.host, loc, q);
            }
            return Phase::Respond(OutResp::redirect(StatusCode::from_u16(code).unwrap_or(StatusCode::FOUND), &loc));
        }
        let trailing_q = repl.ends_with('?');
        let repl2 = if trailing_q { &repl[..repl.len() - 1] } else { repl.as_str() };
        let (p, q) = util::split_uri(repl2);
        ctx.uri_path = if p.starts_with('/') { p.to_string() } else { format!("/{p}") };
        if trailing_q {
            ctx.args.clear();
        } else if !q.is_empty() {
            ctx.args = q.to_string();
        }
        ctx.uri_changed = true;
        match flag {
            "last" => return Phase::Relocate,
            "break" => return Phase::Continue,
            _ => {}
        }
    }
    Phase::Continue
}

fn apply_ifs(ifs: &[IfBlock], ctx: &mut Rctx) -> Phase {
    for b in ifs {
        let all = {
            let vctx = ctx.var_ctx();
            b.when.iter().all(|c| vars::eval_condition(c, &vctx, Some(&ctx.uri_path)))
        };
        if !all {
            continue;
        }
        apply_sets(&b.set, ctx);
        match apply_rewrites(&b.rewrite, ctx) {
            Phase::Relocate => return Phase::Relocate,
            Phase::Respond(r) => return Phase::Respond(r),
            Phase::Continue => {}
        }
        if let Some(rs) = &b.return_spec {
            return Phase::Respond(build_return(rs, ctx));
        }
        if let Some(p) = &b.proxy_pass {
            ctx.proxy_override = Some(p.clone());
        }
        if let Some(root) = &b.root {
            ctx.root_override = Some(resolve_path(&ctx.rt.base_dir, root));
        }
    }
    Phase::Continue
}

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------

pub async fn handle_http(app: Arc<App>, rt: Arc<Runtime>, conn: ConnInfo, parts: http::request::Parts, body: RespBody) -> OutResp {
    let stats = app.stats.clone();
    stats.on_request_start();
    conn.conn_requests.fetch_add(1, Ordering::Relaxed);

    // 方法 / URI 解析：直接拆包，避免 HeaderMap / Uri 深拷贝
    let http::request::Parts { method, uri: raw_uri, version, headers, mut extensions, .. } = parts;
    let on_upgrade = extensions.remove::<crate::h1::UpgradeHandle>();
    let (raw_path, args) = match raw_uri.path_and_query() {
        Some(pq) => {
            let s = pq.as_str();
            match s.split_once('?') {
                Some((p, q)) => (p.to_string(), q.to_string()),
                None => (s.to_string(), String::new()),
            }
        }
        None => ("/".to_string(), String::new()),
    };
    let decoded_path = match util::url_decode(&raw_path) {
        Some(p) => p,
        None => {
            let out = OutResp::error(StatusCode::BAD_REQUEST);
            stats.on_request_end(out.status.as_u16());
            return out;
        }
    };
    let uri_path = match util::normalize_uri_path(&decoded_path) {
        Some(p) => p,
        None => {
            let out = OutResp::error(StatusCode::BAD_REQUEST);
            stats.on_request_end(out.status.as_u16());
            return out;
        }
    };
    // listener 级 HTTP→HTTPS 跳转：在选 vhost 之前，按 Host 拼 Location
    if let Some(l) = rt.listener(&conn.listener_addr) {
        if l.redirect_https {
            let host_hdr = headers.get(HOST).and_then(|v| v.to_str().ok()).map(|s| s.to_string()).or_else(|| raw_uri.authority().map(|a| a.to_string())).unwrap_or_else(|| conn.tls_sni.clone());
            let host_only = host_hdr.split(':').next().unwrap_or("localhost").to_string();
            let hostport = if l.https_port == 443 { host_only } else { format!("{host_only}:{}", l.https_port) };
            let target = if args.is_empty() { format!("/{}", uri_path.trim_start_matches('/')) } else { format!("/{}?{}", uri_path.trim_start_matches('/'), args) };
            let loc = format!("https://{hostport}{target}");
            let out = OutResp::redirect(StatusCode::MOVED_PERMANENTLY, &loc);
            stats.on_request_end(301);
            return out;
        }
    }

    // Host：Host 头 > URI authority（h2/h3）> SNI
    let uri_host = raw_uri.authority().map(|a| a.to_string());
    let host_header = headers.get(HOST).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
    let http_host_raw = host_header.clone().or(uri_host.clone()).unwrap_or_default();
    let host_name = {
        let h = if !conn.tls_sni.is_empty() && http_host_raw.is_empty() {
            conn.tls_sni.clone()
        } else {
            http_host_raw.clone()
        };
        let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
        h.split(':').next().unwrap_or("").to_string()
    };
    let host_port: u16 = http_host_raw
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or_else(|| conn.local_addr.port());

    // 选虚拟主机
    let Some(vhost) = rt.select_vhost(&conn.listener_addr, if host_name.is_empty() { &conn.tls_sni } else { &host_name }) else {
        let out = OutResp::error(StatusCode::NOT_FOUND);
        stats.on_request_end(out.status.as_u16());
        let _ = &out;
        return out;
    };

    let request_uri = if args.is_empty() { raw_path.clone() } else { format!("{raw_path}?{args}") };
    // 请求长度估算
    let request_length = (raw_path.len() + args.len() + 12 + headers.iter().map(|(k, v)| k.as_str().len() + v.len() + 4).sum::<usize>()) as u64;

    let scope = vhost.scope.clone();
    let ctx = Rctx {
        app: app.clone(),
        rt: rt.clone(),
        conn: conn.clone(),
        stats: stats.clone(),
        method: method.clone(),
        version,
        headers,
        raw_target: request_uri.clone(),
        request_uri,
        raw_path: raw_path.clone(),
        uri_path,
        args,
        uri_changed: false,
        loc_prefix: String::new(),
        host: if host_name.is_empty() { "localhost".into() } else { host_name },
        http_host: http_host_raw,
        port: host_port,
        vhost: vhost.clone(),
        scope: scope.clone(),
        vars: HashMap::new(),
        captures: Vec::new(),
        body: Some(body),
        buffered_body: None,
        request_length,
        start: Instant::now(),
        error_page_override: None,
        error_pages_applied: Vec::new(),
        from_internal: false,
        internal_depth: 0,
        guards: Vec::new(),
        upstream_addr: String::new(),
        upstream_status: String::new(),
        upstream_response_time: String::new(),
        cache_status: String::new(),
        upstream_headers: Vec::new(),
        sent_headers: Vec::new(),
        proxy_override: None,
        root_override: None,
        remote_user: String::new(),
        is_subrequest: false,
        mirror_done: false,
        on_upgrade,
        json_done: false,
    };
    stats.add_in(request_length);

    execute(ctx).await
}

fn log_result(ctx: &Rctx, resp: &OutResp, body_bytes_sent: u64) {
    let stats = &ctx.stats;
    let status = resp.status.as_u16();
    let g = &ctx.rt.cfg.server;
    let loc_target = if ctx.scope.access_log != g.access_log { Some(ctx.scope.access_log.as_str()) } else { None };
    let loc_fmt = if ctx.scope.access_log_format != g.access_log_format { Some(ctx.scope.access_log_format.as_str()) } else { None };
    let loc_if = if ctx.scope.access_log_if != g.access_log_if { Some(ctx.scope.access_log_if.as_str()) } else { None };
    // 访问日志关闭时不再构造 VarCtx（headers 克隆 + 十几个 String）
    if ctx.rt.log.enabled_for(loc_target) {
        let mut vctx = ctx.var_ctx();
        vctx.status = status;
        vctx.body_bytes_sent = body_bytes_sent;
        vctx.bytes_sent = body_bytes_sent;
        vctx.sent_headers = resp.headers.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect();
        vctx.content_type = resp.headers.get(http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        vctx.content_length = resp.headers.get(http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        vctx.request_time_ms = ctx.start.elapsed().as_secs_f64() * 1000.0;
        ctx.rt.log.access(&vctx, loc_target, loc_fmt, loc_if);
    }
    stats.on_request_end(status);
    stats.add_out(body_bytes_sent);
}

/// 递归 async fn（auth_request / mirror 子请求）必须装箱，否则 Future 大小无限、也无法证明 Send
fn execute(ctx: Rctx) -> std::pin::Pin<Box<dyn std::future::Future<Output = OutResp> + Send>> {
    Box::pin(execute_inner(ctx))
}

async fn execute_inner(mut ctx: Rctx) -> OutResp {
    let rt = ctx.rt.clone();
    let scope0 = ctx.scope.clone();
    let vhost = ctx.vhost.clone();

    let mut out_buf: Option<OutResp> = None;

    // ---- server 级：set / if / rewrite / return ----
    apply_sets(&vhost.server_sets, &mut ctx);
    if let Some(rs) = &vhost.return_spec {
        out_buf = Some(build_return(rs, &ctx));
    }
    if out_buf.is_none() {
        match apply_ifs(&vhost.server_ifs, &mut ctx) {
            Phase::Respond(r) => {
                out_buf = Some(r);
            }
            Phase::Relocate => {
                ctx.from_internal = true;
            }
            Phase::Continue => {
                if out_buf.is_none() {
                    match apply_rewrites(&vhost.server_rewrites, &mut ctx) {
                        Phase::Respond(r) => out_buf = Some(r),
                        Phase::Relocate => ctx.from_internal = true,
                        Phase::Continue => {}
                    }
                }
            }
        }
    }

    let mut rounds = 0u32;
    while out_buf.is_none() {
        rounds += 1;
        if rounds > 14 {
            out_buf = Some(OutResp::error(StatusCode::INTERNAL_SERVER_ERROR));
            break;
        }
        // ---- 选 location ----
        let named = ctx.vars.remove("_optics_named");
        let loc_idx = if let Some(nm) = &named {
            vhost.named.get(nm.trim_start_matches('@')).copied()
        } else {
            let vctx = ctx.var_ctx();
            select_location_ctx(&vhost, &vctx, &ctx.uri_path)
        };
        let (loc_opt, loc_scope, is_named) = match loc_idx {
            Some(i) => {
                let l = &vhost.locations[i];
                (Some(l), l.scope.clone(), named.is_some())
            }
            None => (None, vhost.scope.clone(), false),
        };
        // 应用 if 覆盖的 root（只有 rewrite 改 root 时才深拷贝一份 Scope）
        let scope = match &ctx.root_override {
            Some(r) => {
                let mut s = (*loc_scope).clone();
                s.root = Some(r.clone());
                Arc::new(s)
            }
            None => loc_scope,
        };
        ctx.scope = scope.clone();
        ctx.loc_prefix = match loc_opt {
            Some(l) => match &l.kind {
                LocKind::Prefix(p) => p.clone(),
                LocKind::Exact(p) => p.clone(),
                _ => String::new(),
            },
            None => String::new(),
        };

        // internal 限制：只能内部到达
        let is_internal_access = ctx.from_internal || is_named;
        if let Some(l) = loc_opt {
            if l.internal && !is_internal_access {
                out_buf = Some(OutResp::error(StatusCode::NOT_FOUND));
                break;
            }
        }

        // ---- JSON 模块：解析请求体 JSON，把标量/顶层标量写入变量 ----
        if let Some(l) = loc_opt {
            if !l.cfg.json_fields.is_empty() && !ctx.json_done {
                ctx.json_done = true;
                let limit = scope.client_max_body_size;
                if ctx.body.is_some() || ctx.buffered_body.is_some() {
                    match ctx.take_body(limit).await {
                        Ok(bytes) => {
                            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                                for jf in &l.cfg.json_fields {
                                    if let Some(val) = util::json_path_get(&v, &jf.path) {
                                        ctx.set_var(&jf.var, val);
                                    }
                                }
                            }
                            if ctx.body.is_none() {
                                ctx.body = Some(full_body(bytes));
                            }
                        }
                        Err(r) => {
                            out_buf = Some(r);
                            break;
                        }
                    }
                }
            }
        }

        // ---- location 级 set / if / rewrite / return ----
        if let Some(l) = loc_opt {
            let set_list = l.cfg.set.clone().unwrap_or_default();
            apply_sets(&set_list, &mut ctx);
            let mut relocate = false;
            let mut responded = false;
            if let Some(ifs) = &l.cfg.ifs {
                match apply_ifs(ifs, &mut ctx) {
                    Phase::Respond(r) => {
                        out_buf = Some(r);
                        responded = true;
                    }
                    Phase::Relocate => relocate = true,
                    Phase::Continue => {}
                }
            }
            if !responded && !relocate {
                if let Some(rws) = &l.cfg.r#rewrite {
                    match apply_rewrites(rws, &mut ctx) {
                        Phase::Respond(r) => {
                            out_buf = Some(r);
                            responded = true;
                        }
                        Phase::Relocate => relocate = true,
                        Phase::Continue => {}
                    }
                }
            }
            if responded {
                break;
            }
            if relocate {
                ctx.from_internal = true;
                continue;
            }
            if let Some(rs) = &l.cfg.return_spec {
                out_buf = Some(build_return(rs, &ctx));
                break;
            }
        }

        // ---- try_files ----
        if !scope.try_files.is_empty() {
            let root = scope.root.clone().or_else(|| scope.alias.clone());
            let items = scope.try_files.clone();
            let mut found: Option<String> = None;
            let mut last_redirect: Option<String> = None;
            let n = items.len();
            for (i, item) in items.iter().enumerate() {
                let is_last = i == n - 1;
                let expanded = ctx.expand(item);
                if is_last {
                    if let Some(code) = expanded.strip_prefix('=') {
                        if let Ok(c) = code.trim().parse::<u16>() {
                            last_redirect = Some(format!("={c}"));
                            break;
                        }
                    }
                    if expanded.starts_with('@') {
                        last_redirect = Some(expanded);
                    } else {
                        let (p, q) = util::split_uri(&expanded);
                        let decoded = util::url_decode(p).unwrap_or_else(|| p.to_string());
                        let norm = util::normalize_uri_path(&decoded).unwrap_or_else(|| decoded.clone());
                        last_redirect = Some(if q.is_empty() { norm } else { format!("{norm}?{q}") });
                    }
                    break;
                }
                // 普通候选：查文件 / 目录
                let (p, _q) = util::split_uri(&expanded);
                if p.is_empty() {
                    continue;
                }
                let decoded = util::url_decode(p).unwrap_or_else(|| p.to_string());
                let norm = match util::normalize_uri_path(&decoded) {
                    Some(x) => x,
                    None => continue,
                };
                if let Some(root) = &root {
                    let is_dir_check = norm.ends_with('/');
                    let fs_path = root.join(norm.trim_start_matches('/'));
                    let meta = if is_dir_check {
                        std::fs::metadata(&fs_path).ok().filter(|m| m.is_dir())
                    } else {
                        std::fs::metadata(&fs_path).ok().filter(|m| m.is_file())
                    };
                    if meta.is_some() {
                        found = Some(norm);
                        break;
                    }
                }
            }
            if let Some(f) = found {
                if f != ctx.uri_path {
                    ctx.apply_redirect_target(&f);
                }
            } else if let Some(target) = last_redirect {
                if let Some(code) = target.strip_prefix('=') {
                    let c: u16 = code.parse().unwrap_or(404);
                    out_buf = Some(OutResp::error(StatusCode::from_u16(c).unwrap_or(StatusCode::NOT_FOUND)));
                    break;
                }
                ctx.apply_redirect_target(&target);
                ctx.from_internal = true;
                continue;
            }
        }

        // ---- 请求体大小闸门（Content-Length 预先判定）----
        if let Some(cl) = ctx.headers.get(http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.trim().parse::<u64>().ok()) {
            if cl > scope.client_max_body_size {
                out_buf = Some(OutResp::error(StatusCode::PAYLOAD_TOO_LARGE));
                break;
            }
        }

        // ---- 访问控制 / 认证 ----
        if let Some(resp) = access_phase(&mut ctx, &scope).await {
            out_buf = Some(resp);
            break;
        }

        // ---- 限流 ----
        if let Some(resp) = limit_phase(&mut ctx, &scope).await {
            out_buf = Some(resp);
            break;
        }

        // ---- mirror 子请求（后台，不阻塞）----
        if !scope.mirror.is_empty() && !ctx.is_subrequest && !ctx.mirror_done {
            ctx.mirror_done = true;
            fire_mirrors(&mut ctx, &scope).await;
        }

        // ---- 内容处理器 ----
        let resp: OutResp = if scope.stub_status {
            OutResp::text(StatusCode::OK, "text/plain", ctx.stats.stub_status())
        } else if let Some(rs) = loc_opt.and_then(|l| l.cfg.return_spec.as_ref()) {
            build_return(rs, &ctx)
        } else if let Some(p) = ctx.proxy_override.clone().or_else(|| loc_opt.and_then(|l| l.cfg.proxy_pass.clone())) {
            crate::proxy::handle_proxy(&mut ctx, &scope, p.as_str(), false).await
        } else if let Some(p) = loc_opt.and_then(|l| l.cfg.grpc_pass.clone()) {
            crate::proxy::handle_proxy(&mut ctx, &scope, p.as_str(), true).await
        } else if let Some(p) = loc_opt.and_then(|l| l.cfg.fastcgi_pass.clone()) {
            crate::fcgi::handle_fastcgi(&mut ctx, &scope, p.as_str()).await
        } else if let Some(p) = loc_opt.and_then(|l| l.cfg.uwsgi_pass.clone()) {
            crate::fcgi::handle_uwsgi(&mut ctx, &scope, p.as_str()).await
        } else if let Some(p) = loc_opt.and_then(|l| l.cfg.scgi_pass.clone()) {
            crate::fcgi::handle_scgi(&mut ctx, &scope, p.as_str()).await
        } else if scope.dav && scope.dav_methods.iter().any(|m| m == ctx.method.as_str()) {
            crate::static_serve::handle_dav(&mut ctx, &scope).await
        } else if (scope.mp4 || scope.flv) && (ctx.method == Method::GET || ctx.method == Method::HEAD) {
            match crate::static_serve::serve_media(&mut ctx, &scope).await {
                Some(r) => r,
                None => OutResp::error(StatusCode::NOT_FOUND),
            }
        } else if scope.root.is_some() || scope.alias.is_some() {
            crate::static_serve::serve_static(&mut ctx, &scope).await
        } else {
            OutResp::error(StatusCode::NOT_FOUND)
        };

        // ---- error_page ----
        let status = resp.status.as_u16();
        let generated = resp.generated;
        if ctx.error_page_override.is_none() && !(300..400).contains(&status) {
            if let Some(ep) = scope.error_pages.iter().find(|e| e.codes.contains(&status) && !ctx.error_pages_applied.contains(&status)) {
                let intercept = generated
                    || (scope.proxy.intercept_errors && matches!(status, 400..=599))
                    || status == 413
                    || status == 429;
                if intercept {
                    ctx.error_pages_applied.push(status);
                    // 不缓存/不转发请求体；切 GET（HEAD 保持）
                    if ctx.method != Method::HEAD {
                        ctx.method = Method::GET;
                    }
                    ctx.body = None;
                    let uri = ctx.expand(&ep.uri);
                    if uri.starts_with("http://") || uri.starts_with("https://") {
                        out_buf = Some(OutResp::redirect(StatusCode::FOUND, &uri));
                        break;
                    }
                    ctx.error_page_override = Some((status, ep.status));
                    ctx.apply_redirect_target(&uri);
                    ctx.from_internal = true;
                    continue;
                }
            }
        }
        out_buf = Some(resp);
    }

    let mut resp = out_buf.unwrap_or_else(|| OutResp::error(StatusCode::INTERNAL_SERVER_ERROR));
    // 兜底 error_page：return / try_files =404 / 限流等提前返回的响应也要过错误页
    if ctx.error_page_override.is_none() && ctx.internal_depth < 8 && !(300..400).contains(&resp.status.as_u16()) {
        let st = resp.status.as_u16();
        let pages = ctx.scope.error_pages.clone();
        if let Some(ep) = pages.iter().find(|e| e.codes.contains(&st) && !ctx.error_pages_applied.contains(&st)) {
            let intercept = resp.generated || (ctx.scope.proxy.intercept_errors && (400..=599).contains(&st));
            if intercept {
                let uri = ctx.expand(&ep.uri);
                if uri.starts_with("http://") || uri.starts_with("https://") {
                    resp = OutResp::redirect(StatusCode::FOUND, &uri);
                } else {
                    ctx.error_pages_applied.push(st);
                    let m = if ctx.method == Method::HEAD { Method::HEAD } else { Method::GET };
                    let mut sub = build_sub_ctx(&ctx, &uri, m, ctx.headers.clone(), None);
                    sub.request_uri = ctx.request_uri.clone();
                    sub.error_pages_applied = ctx.error_pages_applied.clone();
                    let page = execute(sub).await;
                    resp = page;
                    match ep.status {
                        None => resp.status = StatusCode::from_u16(st).unwrap_or(resp.status),
                        Some(0) => {}
                        Some(s) => resp.status = StatusCode::from_u16(s).unwrap_or(resp.status),
                    }
                }
            }
        }
    }
    // error_page 状态码裁决
    if let Some((orig, ov)) = ctx.error_page_override {
        match ov {
            None => resp.status = StatusCode::from_u16(orig).unwrap_or(resp.status),
            Some(0) => {} // 用页面自身状态码
            Some(s) => resp.status = StatusCode::from_u16(s).unwrap_or(resp.status),
        }
    }

    finalize(&mut ctx, &mut resp).await;
    let _ = scope0;
    let _ = rt;
    resp
}

async fn access_phase(ctx: &mut Rctx, scope: &ScopeRt) -> Option<OutResp> {
    let has_access = !scope.access.is_empty();
    let has_basic = !scope.auth_basic.is_empty();
    let has_authreq = scope.auth_request.is_some();
    if !has_access && !has_basic && !has_authreq {
        return None;
    }
    // 1) IP 访问控制
    let access_ok = if has_access {
        auth::ip_allowed(&scope.access, Some(ctx.real_ip()))
    } else {
        true
    };
    // 2) basic auth
    let mut auth_fail: Option<OutResp> = None;
    let mut basic_ok = true;
    if has_basic {
        let hdr = ctx.headers.get(http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
        let file = match &scope.auth_file {
            Some(f) => f.clone(),
            None => PathBuf::new(),
        };
        match auth::verify_basic(hdr.as_deref(), &file) {
            Ok(user) => {
                ctx.remote_user = user;
            }
            Err(()) => {
                basic_ok = false;
                let realm = ctx.expand(&scope.auth_basic);
                let mut r = OutResp::error(StatusCode::UNAUTHORIZED);
                r.set_header("WWW-Authenticate", &format!("Basic realm=\"{}\", charset=\"UTF-8\"", realm.replace('"', "")));
                auth_fail = Some(r);
            }
        }
    }
    // 3) auth_request 子请求
    let mut authreq_ok = true;
    if has_authreq && auth_fail.is_none() {
        let uri = ctx.expand(scope.auth_request.as_deref().unwrap_or(""));
        let mut hdrs = ctx.headers.clone();
        hdrs.remove(http::header::CONTENT_LENGTH);
        hdrs.remove(http::header::TRANSFER_ENCODING);
        hdrs.insert("X-Original-URI", HeaderValue::from_str(&ctx.request_uri).unwrap_or_else(|_| HeaderValue::from_static("/")));
        hdrs.insert("X-Original-Method", HeaderValue::from_str(ctx.method.as_str()).unwrap_or_else(|_| HeaderValue::from_static("GET")));
        hdrs.remove(HOST);
        let sub = run_subrequest(ctx, &uri, Method::GET, hdrs, None).await;
        let st = sub.status.as_u16();
        if (200..300).contains(&st) {
            authreq_ok = true;
        } else {
            authreq_ok = false;
            let mut code = if st == 403 { 403 } else if st == 401 { 401 } else if st == 429 { 429 } else { 500 };
            if st == 404 {
                code = 404;
            }
            let mut r = OutResp::error(StatusCode::from_u16(code).unwrap_or(StatusCode::FORBIDDEN));
            if let Some(wa) = sub.headers.get("www-authenticate") {
                r.headers.insert("WWW-Authenticate", wa.clone());
            }
            auth_fail = Some(r);
        }
    }

    let auth_all_ok = basic_ok && authreq_ok;
    let any_configured_auth = has_basic || has_authreq;
    let satisfy_any = scope.satisfy == "any";
    let passed = if satisfy_any {
        // 任一配置项通过即放行
        (has_access && access_ok) || (any_configured_auth && auth_all_ok) || (!has_access && !any_configured_auth)
    } else {
        access_ok && auth_all_ok
    };
    if passed {
        return None;
    }
    if !access_ok && !satisfy_any {
        ctx.stats.lim_reject();
        return Some(OutResp::error(StatusCode::FORBIDDEN));
    }
    if !access_ok && satisfy_any {
        ctx.stats.lim_reject();
        // any 模式下如果 auth 配置了但失败，优先返回 auth 的 401
        if let Some(f) = auth_fail {
            return Some(f);
        }
        return Some(OutResp::error(StatusCode::FORBIDDEN));
    }
    if let Some(f) = auth_fail {
        return Some(f);
    }
    Some(OutResp::error(StatusCode::FORBIDDEN))
}

async fn limit_phase(ctx: &mut Rctx, scope: &ScopeRt) -> Option<OutResp> {
    // limit_conn
    for use_c in &scope.limit_conn {
        let Some(zone_def) = ctx.rt.cfg.limit_conn_zones.get(&use_c.zone) else { continue };
        let limiter = ctx.rt.limit_conn.get(&use_c.zone)?.clone();
        let key_tpl = if zone_def.key.is_empty() { "$remote_addr" } else { zone_def.key.as_str() };
        let key = ctx.expand(key_tpl);
        match limiter.acquire(&key, use_c.limit.max(1)) {
            Some(g) => ctx.guards.push(g),
            None => {
                ctx.stats.lim_reject();
                let code = use_c.status.unwrap_or(503);
                let mut r = OutResp::error(StatusCode::from_u16(code).unwrap_or(StatusCode::SERVICE_UNAVAILABLE));
                r.set_header("Retry-After", "1");
                return Some(r);
            }
        }
    }
    // limit_req
    for use_r in &scope.limit_req {
        let Some(zone_def) = ctx.rt.cfg.limit_req_zones.get(&use_r.zone) else { continue };
        let limiter = ctx.rt.limit_req.get(&use_r.zone)?.clone();
        let key_tpl = if zone_def.key.is_empty() { "$remote_addr" } else { zone_def.key.as_str() };
        let key = ctx.expand(key_tpl);
        let burst = use_r.burst.unwrap_or(0);
        match limiter.check(&key, burst, use_r.nodelay) {
            Ok(()) => {}
            Err(0) => {
                ctx.stats.lim_reject();
                let code = use_r.status.unwrap_or(503);
                return Some(OutResp::error(StatusCode::from_u16(code).unwrap_or(StatusCode::SERVICE_UNAVAILABLE)));
            }
            Err(wait_ms) => {
                // 排队：等令牌，最长 30 秒
                if wait_ms > 30_000 {
                    ctx.stats.lim_reject();
                    let code = use_r.status.unwrap_or(503);
                    return Some(OutResp::error(StatusCode::from_u16(code).unwrap_or(StatusCode::SERVICE_UNAVAILABLE)));
                }
                tokio::time::sleep(Duration::from_millis(wait_ms)).await;
            }
        }
    }
    None
}

async fn fire_mirrors(ctx: &mut Rctx, scope: &ScopeRt) {
    // mirror 需要请求体副本：先把 body 缓冲下来
    let limit = scope.client_max_body_size;
    let body_bytes = if ctx.method == Method::GET || ctx.method == Method::HEAD {
        Bytes::new()
    } else {
        match ctx.take_body(limit).await {
            Ok(b) => b,
            Err(_) => return,
        }
    };
    if ctx.body.is_none() {
        ctx.body = Some(full_body(body_bytes.clone()));
    }
    for m in &scope.mirror {
        let uri = ctx.expand(m);
        let mut hdrs = ctx.headers.clone();
        hdrs.remove(http::header::CONTENT_LENGTH);
        hdrs.remove(HOST);
        let b = body_bytes.clone();
        let method = ctx.method.clone();
        let rctx = build_sub_ctx(ctx, &uri, method, hdrs, Some(b));
        tokio::spawn(async move {
            let _ = execute(rctx).await;
        });
    }
}

fn build_sub_ctx(parent: &Rctx, uri: &str, method: Method, headers: HeaderMap, body: Option<Bytes>) -> Rctx {
    let named_target = uri.strip_prefix('@').map(|s| s.to_string());
    let (p, q) = if named_target.is_some() { ("/", "") } else { util::split_uri(uri) };
    let decoded = util::url_decode(p).unwrap_or_else(|| p.to_string());
    let norm = util::normalize_uri_path(&decoded).unwrap_or_else(|| decoded.clone());
    // 从 vars 里清掉控制字段
    let mut vars = parent.vars.clone();
    vars.remove("_optics_named");
    if let Some(nm) = &named_target {
        vars.insert("_optics_named".into(), nm.clone());
    }
    Rctx {
        app: parent.app.clone(),
        rt: parent.rt.clone(),
        conn: parent.conn.clone(),
        stats: parent.stats.clone(),
        method: method.clone(),
        version: Version::HTTP_11,
        headers,
        raw_target: uri.to_string(),
        request_uri: uri.to_string(),
        raw_path: p.to_string(),
        uri_path: norm,
        args: q.to_string(),
        uri_changed: true,
        loc_prefix: String::new(),
        host: parent.host.clone(),
        http_host: parent.http_host.clone(),
        port: parent.port,
        vhost: parent.vhost.clone(),
        scope: parent.vhost.scope.clone(),
        vars,
        captures: Vec::new(),
        body: body.map(|b| full_body(b) as RespBody),
        buffered_body: None,
        request_length: 0,
        start: Instant::now(),
        error_page_override: None,
        error_pages_applied: Vec::new(),
        from_internal: true,
        internal_depth: parent.internal_depth + 1,
        guards: Vec::new(),
        upstream_addr: String::new(),
        upstream_status: String::new(),
        upstream_response_time: String::new(),
        cache_status: String::new(),
        upstream_headers: Vec::new(),
        sent_headers: Vec::new(),
        proxy_override: None,
        root_override: None,
        remote_user: parent.remote_user.clone(),
        is_subrequest: true,
        mirror_done: true,
        on_upgrade: None,
        json_done: false,
    }
}

pub fn run_subrequest(parent: &Rctx, uri: &str, method: Method, headers: HeaderMap, body: Option<Bytes>) -> std::pin::Pin<Box<dyn std::future::Future<Output = OutResp> + Send + 'static>> {
    if parent.internal_depth >= 8 {
        return Box::pin(async { OutResp::error(StatusCode::INTERNAL_SERVER_ERROR) });
    }
    let sub = build_sub_ctx(parent, uri, method, headers, body);
    // 记一次内部子请求计数（不计入请求统计的 end 以免影响 reading）
    let stats = sub.stats.clone();
    stats.requests.fetch_add(1, Ordering::Relaxed);
    Box::pin(async move { execute_no_stats(sub).await })
}

/// 子请求复用 execute，但跳过访问日志（execute 里只在 finalize 写日志；子请求用 is_subrequest 判断）
async fn execute_no_stats(ctx: Rctx) -> OutResp {
    execute(ctx).await
}

// ---------------------------------------------------------------------------
// finalize：server 头、add_header、过滤器、压缩、限速、日志
// ---------------------------------------------------------------------------

async fn finalize(ctx: &mut Rctx, resp: &mut OutResp) {
    let scope = ctx.scope.clone();
    let status = resp.status.as_u16();

    // 1) 自定义 Server: 字段（空串 = 删除，不泄露上游 Server）
    if scope.server_header.is_empty() {
        resp.headers.remove(http::header::SERVER);
    } else if let Ok(v) = HeaderValue::from_str(&scope.server_header) {
        resp.headers.insert(http::header::SERVER, v);
    }

    // 1b) Alt-Svc：HTTPS 监听开了 QUIC 时，TCP 响应里通告 h3；UDP 上的响应不再重复通告
    if !ctx.conn.http3 && resp.status != StatusCode::SWITCHING_PROTOCOLS {
        if let Some(l) = ctx.rt.listener(&ctx.conn.listener_addr) {
            if let Some(t) = &l.tls {
                if t.quic && t.alt_svc_max_age > 0 {
                    let udp_addr = if t.quic_listen.trim().is_empty() { l.address.as_str() } else { t.quic_listen.trim() };
                    let port = udp_addr.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()).unwrap_or(443);
                    if let Ok(v) = HeaderValue::from_str(&format!("h3=\":{port}\"; ma={}", t.alt_svc_max_age)) {
                        resp.headers.insert(http::header::ALT_SVC, v);
                    }
                }
            }
        }
    }

    // 2) add_header（响应阶段）/ 3) 响应体过滤器：只有真用到才构造 VarCtx
    let need_vctx = !scope.add_headers.is_empty()
        || !scope.sub_filter.is_empty()
        || scope.ssi
        || !scope.addition_before.is_empty()
        || !scope.addition_after.is_empty()
        || scope.image_filter.is_some();
    let vctx_opt: Option<VarCtx> = if need_vctx {
        let mut v = ctx.var_ctx();
        v.status = status;
        Some(v)
    } else {
        None
    };
    if let Some(vctx) = &vctx_opt {
        for h in &scope.add_headers {
            if !h.phase.is_empty() && !h.phase.eq_ignore_ascii_case("response") {
                continue;
            }
            if status >= 400 && !h.always {
                continue;
            }
            let value = vars::expand(&h.value, vctx);
            if h.name.eq_ignore_ascii_case("server") {
                continue; // Server 头由上面的 server_header 独占
            }
            if let (Ok(n), Ok(v)) = (HeaderName::from_bytes(h.name.as_bytes()), HeaderValue::from_str(&value)) {
                resp.headers.append(n, v);
            }
        }
    }
    if let Some(vctx) = &vctx_opt {
        filters::apply_body_filters(resp, vctx, &scope, &ctx.rt.base_dir);
    }

    // 4) 压缩
    let cc = &scope.compress;
    if cc.enabled {
        if let Payload::Full(b) = &resp.body {
            let has_ce = resp.headers.contains_key(http::header::CONTENT_ENCODING);
            let ct = resp.headers.get(http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let len = b.len();
            if !has_ce
                && resp.status == StatusCode::OK
                && len >= cc.min_length
                && len <= cc.max_length
                && compress::type_matches(&ct, &cc.types)
            {
                let accept = ctx.headers.get(http::header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                let enabled = [(Encoding::Brotli, cc.brotli), (Encoding::Zstd, cc.zstd), (Encoding::Gzip, cc.gzip)];
                let pref = [Encoding::Brotli, Encoding::Zstd, Encoding::Gzip];
                if let Some(enc) = compress::choose_encoding(&accept, &enabled, &pref) {
                    if let Ok(compressed) = compress::compress(enc, b, cc.level) {
                        // 压缩后更大就不折腾了
                        if compressed.len() < len {
                            resp.body = Payload::Full(Bytes::from(compressed));
                            resp.headers.insert(http::header::CONTENT_ENCODING, HeaderValue::from_static(enc.token()));
                            resp.headers.remove(http::header::CONTENT_LENGTH);
                            if cc.vary {
                                let existing = resp.headers.get(http::header::VARY).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                                if !existing.to_ascii_lowercase().contains("accept-encoding") {
                                    let newv = if existing.is_empty() { "Accept-Encoding".to_string() } else { format!("{existing}, Accept-Encoding") };
                                    if let Ok(v) = HeaderValue::from_str(&newv) {
                                        resp.headers.insert(http::header::VARY, v);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 5) HEAD：保留 Content-Length，丢掉 body
    let head = ctx.method == Method::HEAD;
    let mut body_bytes_sent: u64 = 0;
    match &resp.body {
        Payload::Full(b) => {
            body_bytes_sent = b.len() as u64;
            let no_body_status = resp.status == StatusCode::NO_CONTENT || resp.status == StatusCode::NOT_MODIFIED || resp.status == StatusCode::SWITCHING_PROTOCOLS || resp.status.as_u16() < 200;
            if !no_body_status {
                // 非 HEAD：按最终 body 重算（过滤器/压缩可能改了长度）；HEAD：仅在缺失时补
                if !head || !resp.headers.contains_key(http::header::CONTENT_LENGTH) {
                    if let Ok(v) = HeaderValue::from_str(&b.len().to_string()) {
                        resp.headers.insert(http::header::CONTENT_LENGTH, v);
                    }
                }
            }
            if head {
                resp.body = Payload::Full(Bytes::new());
            }
        }
        Payload::Stream(_) => {
            if let Some(cl) = resp.headers.get(http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<u64>().ok()) {
                body_bytes_sent = cl;
            }
        }
    }

    // 6) limit_rate：给流式 body 套令牌桶（Full 也走同一条路，小 body 不受影响）
    if scope.limit_rate > 0 && !head {
        if matches!(resp.body, Payload::Stream(_)) {
            let old = std::mem::replace(&mut resp.body, Payload::Full(Bytes::new()));
            if let Payload::Stream(body) = old {
                resp.body = Payload::Stream(throttle_body(body, scope.limit_rate, scope.limit_rate_after));
            }
        }
    } else if head {
        if let Payload::Stream(_) = resp.body {
            resp.body = Payload::Full(Bytes::new());
        }
    }

    // 7) 日志 & 统计
    if !ctx.is_subrequest {
        log_result(ctx, resp, body_bytes_sent);
    }
}

/// 限速 body：按字节令牌桶节流，分块 16 KiB
fn throttle_body(body: RespBody, rate: u64, after: u64) -> RespBody {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<BodyFrame, BoxError>>(2);
    tokio::spawn(async move {
        let mut body = body;
        let mut sent_total: u64 = 0;
        let start = Instant::now();
        while let Some(item) = body.next().await {
            match item {
                Ok(BodyFrame::Data(data)) => {
                    let mut off = 0usize;
                    while off < data.len() {
                        let chunk = data.slice(off..(off + 16384).min(data.len()));
                        off += chunk.len();
                        sent_total += chunk.len() as u64;
                        if sent_total > after {
                            let counted = sent_total - after;
                            let expect = Duration::from_secs_f64(counted as f64 / rate as f64);
                            let elapsed = start.elapsed();
                            if expect > elapsed {
                                tokio::time::sleep(expect - elapsed).await;
                            }
                        }
                        if tx.send(Ok(BodyFrame::Data(chunk))).await.is_err() {
                            return;
                        }
                    }
                }
                Ok(BodyFrame::Trailers(t)) => {
                    let _ = tx.send(Ok(BodyFrame::Trailers(t))).await;
                }
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    return;
                }
            }
        }
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
    frame_stream(stream)
}

/// 供 static/proxy 等模块复用的小工具：解析目标 host:port
pub fn parse_host_port(s: &str, default_port: u16) -> (String, u16) {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix('[') {
        if let Some((h, p)) = rest.split_once("]:") {
            return (h.to_string(), p.parse().unwrap_or(default_port));
        }
        return (rest.trim_end_matches(']').to_string(), default_port);
    }
    match t.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (h.to_string(), p.parse().unwrap_or(default_port)),
        _ => (t.to_string(), default_port),
    }
}
