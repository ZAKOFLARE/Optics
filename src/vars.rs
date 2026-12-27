//! 变量引擎：nginx 风格的 $var 模板展开、map/geo/split_clients、条件求值。
//!
//! 不做 nginx 那种全量内建变量；只提供网关/日志/路由真正会用到的一套，
//! 并且每个变量都能在 README 的变量表里查到。

use crate::config::*;
use crate::state::Runtime;
use crate::util;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone)]
pub struct VarCtx {
    pub rt: Arc<Runtime>,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub http_host: String,
    pub server_name: String,
    pub server_port: u16,
    pub request_uri: String,
    pub uri: String,
    pub args: String,
    pub remote_addr: String,
    pub remote_port: u16,
    pub proxy_protocol_addr: String,
    pub headers: http::HeaderMap,
    pub vars: HashMap<String, String>,
    pub captures: Vec<String>,
    pub status: u16,
    pub body_bytes_sent: u64,
    pub bytes_sent: u64,
    pub request_length: u64,
    pub upstream_addr: String,
    pub upstream_status: String,
    pub upstream_response_time: String,
    pub upstream_cache_status: String,
    pub sent_headers: Vec<(String, String)>,
    pub upstream_headers: Vec<(String, String)>,
    pub content_type: String,
    pub content_length: String,
    pub request_time_ms: f64,
    pub connection_id: u64,
    pub connection_requests: u64,
    pub ssl_protocol: String,
    pub ssl_cipher: String,
    pub ssl_sni: String,
    pub ssl_kx: String,
    pub http3: bool,
    pub remote_user: String,
}

impl VarCtx {
    pub fn real_ip(&self) -> &str {
        if self.proxy_protocol_addr.is_empty() {
            &self.remote_addr
        } else {
            &self.proxy_protocol_addr
        }
    }

    /// 取单个变量名（不带 $）
    pub fn get(&self, name: &str) -> String {
        self.get_depth(name, 0)
    }

    fn get_depth(&self, name: &str, depth: usize) -> String {
        if depth > 8 {
            return String::new();
        }
        if let Some(rest) = name.strip_prefix("http_") {
            let hname = rest.replace('_', "-");
            if let Some(v) = self.headers.get(&hname) {
                return v.to_str().unwrap_or("").to_string();
            }
            return String::new();
        }
        if let Some(rest) = name.strip_prefix("cookie_") {
            return cookie_value(&self.headers, rest).unwrap_or_default();
        }
        if let Some(rest) = name.strip_prefix("arg_") {
            return query_param(&self.args, rest).unwrap_or_default();
        }
        if let Some(rest) = name.strip_prefix("sent_http_") {
            let hname = rest.replace('_', "-").to_ascii_lowercase();
            for (k, v) in &self.sent_headers {
                if k.eq_ignore_ascii_case(&hname) {
                    return v.clone();
                }
            }
            return String::new();
        }
        if let Some(rest) = name.strip_prefix("upstream_http_") {
            let hname = rest.replace('_', "-").to_ascii_lowercase();
            for (k, v) in &self.upstream_headers {
                if k.eq_ignore_ascii_case(&hname) {
                    return v.clone();
                }
            }
            return String::new();
        }
        // 数字捕获 $1..$9
        if name.len() == 1 && name.as_bytes()[0].is_ascii_digit() {
            let idx = (name.as_bytes()[0] - b'0') as usize;
            if idx == 0 {
                return self.uri.clone();
            }
            return self.captures.get(idx).cloned().unwrap_or_default();
        }
        let v = match name {
            "method" | "request_method" => self.method.clone(),
            "scheme" => self.scheme.clone(),
            "host" => self.host.clone(),
            "http_host" => self.http_host.clone(),
            "server_name" => self.server_name.clone(),
            "server_port" => self.server_port.to_string(),
            "request_uri" => self.request_uri.clone(),
            "uri" | "document_uri" => self.uri.clone(),
            "args" | "query_string" => self.args.clone(),
            "is_args" => if self.args.is_empty() { String::new() } else { "?".into() },
            "request" => {
                let q = if self.args.is_empty() { String::new() } else { format!("?{}", self.args) };
                format!("{} {}{} HTTP/1.1", self.method, self.uri, q)
            }
            // 与 nginx realip 行为一致：PROXY protocol 存在时 $remote_addr/$remote_port 取真实客户端
            "remote_addr" => self.real_ip().to_string(),
            "remote_port" => self.remote_port.to_string(),
            "realip_remote_addr" => self.remote_addr.clone(),
            "proxy_protocol_addr" => self.proxy_protocol_addr.clone(),
            "status" => self.status.to_string(),
            "body_bytes_sent" => self.body_bytes_sent.to_string(),
            "bytes_sent" => self.bytes_sent.to_string(),
            "request_length" => self.request_length.to_string(),
            "request_time" => format!("{:.3}", self.request_time_ms / 1000.0),
            "request_time_ms" => format!("{:.0}", self.request_time_ms),
            "msec" => format!("{:.3}", util::now_millis() as f64 / 1000.0),
            "time_local" => util::time_local(),
            "time_iso8601" => util::time_iso8601(),
            "connection" => self.connection_id.to_string(),
            "connection_requests" => self.connection_requests.to_string(),
            "upstream_addr" => self.upstream_addr.clone(),
            "upstream_status" => self.upstream_status.clone(),
            "upstream_response_time" => self.upstream_response_time.clone(),
            "upstream_cache_status" => self.upstream_cache_status.clone(),
            "content_type" => self.content_type.clone(),
            "content_length" => self.content_length.clone(),
            "http_user_agent" | "http_referer" | "http_x_forwarded_for" => {
                let hname = name.strip_prefix("http_").unwrap().replace('_', "-");
                self.headers.get(&hname).and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
            }
            "ssl_protocol" => self.ssl_protocol.clone(),
            "ssl_cipher" => self.ssl_cipher.clone(),
            "ssl_server_name" | "ssl_sni" => self.ssl_sni.clone(),
            "ssl_curve" | "ssl_kx" => self.ssl_kx.clone(),
            "http3" => if self.http3 { "h3".into() } else { String::new() },
            "remote_user" => self.remote_user.clone(),
            "proxy_add_x_forwarded_for" => {
                let prev = self.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).unwrap_or("");
                if prev.is_empty() { self.real_ip().to_string() } else { format!("{prev}, {}", self.real_ip()) }
            }
            "proxy_host" => self.vars.get("_proxy_host").cloned().unwrap_or_default(),
            "hostname" => hostname(),
            "pid" => std::process::id().to_string(),
            "nginx_version" | "optics_version" => env!("CARGO_PKG_VERSION").to_string(),
            other => {
                if let Some(v) = self.vars.get(other) {
                    return v.clone();
                }
                // 动态表：map / geo / split_clients
                if let Some(m) = self.rt.cfg.maps.get(other) {
                    return eval_map(&self.rt, m, self, depth + 1);
                }
                if let Some(g) = self.rt.cfg.geos.get(other) {
                    return eval_geo(self, g);
                }
                if let Some(s) = self.rt.cfg.split_clients.get(other) {
                    return eval_split(self.rt.as_ref(), s, self, depth + 1);
                }
                return String::new();
            }
        };
        v
    }
}

fn hostname() -> String {
    std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "localhost".into())
}

pub fn cookie_value(headers: &http::HeaderMap, name: &str) -> Option<String> {
    for v in headers.get_all("cookie") {
        if let Ok(s) = v.to_str() {
            for part in s.split(';') {
                if let Some((k, val)) = part.trim().split_once('=') {
                    if k == name {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }
    None
}

pub fn query_param(args: &str, name: &str) -> Option<String> {
    for pair in args.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        if k == name {
            return Some(v.to_string());
        }
    }
    None
}

/// 模板展开：$name、${name}
pub fn expand(tpl: &str, ctx: &VarCtx) -> String {
    expand_depth(tpl, ctx, 0)
}

fn expand_depth(tpl: &str, ctx: &VarCtx, depth: usize) -> String {
    if !tpl.contains('$') {
        return tpl.to_string();
    }
    let bytes = tpl.as_bytes();
    let mut out = String::with_capacity(tpl.len() + 16);
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'$' {
            let ch_len = utf8_len(bytes[i]);
            out.push_str(&tpl[i..i + ch_len]);
            i += ch_len;
            continue;
        }
        if i + 1 >= bytes.len() {
            out.push('$');
            break;
        }
        if bytes[i + 1] == b'{' {
            if let Some(end) = tpl[i + 2..].find('}') {
                let name = &tpl[i + 2..i + 2 + end];
                out.push_str(&ctx.get_depth(name, depth));
                i = i + 2 + end + 1;
                continue;
            }
        }
        let mut j = i + 1;
        while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
            j += 1;
        }
        if j == i + 1 {
            out.push('$');
            i += 1;
            continue;
        }
        let name = &tpl[i + 1..j];
        out.push_str(&ctx.get_depth(name, depth));
        i = j;
    }
    out
}

fn utf8_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if b >> 5 == 0b110 {
        2
    } else if b >> 4 == 0b1110 {
        3
    } else if b >> 3 == 0b11110 {
        4
    } else {
        1
    }
}

pub fn eval_map(_rt: &Runtime, m: &MapDef, ctx: &VarCtx, depth: usize) -> String {
    let src = expand_depth(&m.source, ctx, depth);
    for r in &m.rules {
        let hit = match r.r#match.as_str() {
            "exact" => {
                if r.case_insensitive {
                    src.eq_ignore_ascii_case(&r.pattern)
                } else {
                    src == r.pattern
                }
            }
            "prefix" => {
                if r.case_insensitive {
                    src.to_ascii_lowercase().starts_with(&r.pattern.to_ascii_lowercase())
                } else {
                    src.starts_with(&r.pattern)
                }
            }
            "wildcard" => wildcard_match(&r.pattern, &src, r.case_insensitive),
            "regex" => match regex::RegexBuilder::new(&r.pattern).case_insensitive(r.case_insensitive).build() {
                Ok(re) => re.is_match(&src),
                Err(_) => false,
            },
            _ => false,
        };
        if hit {
            return expand_depth(&r.value, ctx, depth + 1);
        }
    }
    expand_depth(&m.default, ctx, depth + 1)
}

/// 通配匹配：* 匹配任意串（含空）。模式 "*.example.com" 与 "api.example.com" 匹配。
pub fn wildcard_match(pattern: &str, s: &str, ci: bool) -> bool {
    let (p, s) = if ci {
        (pattern.to_ascii_lowercase(), s.to_ascii_lowercase())
    } else {
        (pattern.to_string(), s.to_string())
    };
    let (pb, sb) = (p.as_bytes(), s.as_bytes());
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while si < sb.len() {
        if pi < pb.len() && pb[pi] == sb[si] {
            pi += 1;
            si += 1;
        } else if pi < pb.len() && pb[pi] == b'*' {
            star = pi;
            mark = si;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < pb.len() && pb[pi] == b'*' {
        pi += 1;
    }
    pi == pb.len()
}

pub fn eval_geo(ctx: &VarCtx, g: &GeoDef) -> String {
    let src = if g.source.is_empty() { ctx.real_ip().to_string() } else { ctx.get(g.source.trim_start_matches('$')) };
    let ip: Option<IpAddr> = src.trim().parse().ok();
    if let Some(ip) = ip {
        for r in &g.rules {
            if util::cidr_matches(&r.cidr, ip) {
                return r.value.clone();
            }
        }
    }
    g.default.clone()
}

pub fn eval_split(_rt: &Runtime, s: &SplitClientsDef, ctx: &VarCtx, depth: usize) -> String {
    let src = expand_depth(&s.source, ctx, depth);
    let total: f64 = s.buckets.iter().map(|b| b.weight.max(0.0)).sum();
    if total <= 0.0 {
        return String::new();
    }
    let h = murmur2_32(src.as_bytes()) as f64 / (u32::MAX as f64 + 1.0);
    let mut acc = 0.0;
    for b in &s.buckets {
        acc += b.weight.max(0.0) / total;
        if h < acc {
            return b.value.clone();
        }
    }
    s.buckets.last().map(|b| b.value.clone()).unwrap_or_default()
}

/// nginx/ngx_murmur_hash2 同款 32 位哈希
pub fn murmur2_32(data: &[u8]) -> u32 {
    const M: u32 = 0x5bd1e995;
    let mut h: u32 = data.len() as u32;
    let mut i = 0;
    while i + 4 <= data.len() {
        let mut k = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        k = k.wrapping_mul(M);
        k ^= k >> 24;
        k = k.wrapping_mul(M);
        h = h.wrapping_mul(M);
        h ^= k;
        i += 4;
    }
    match data.len() - i {
        3 => {
            h ^= (data[i + 2] as u32) << 16;
            h ^= (data[i + 1] as u32) << 8;
            h ^= data[i] as u32;
            h = h.wrapping_mul(M);
        }
        2 => {
            h ^= (data[i + 1] as u32) << 8;
            h ^= data[i] as u32;
            h = h.wrapping_mul(M);
        }
        1 => {
            h ^= data[i] as u32;
            h = h.wrapping_mul(M);
        }
        _ => {}
    }
    h ^= h >> 13;
    h = h.wrapping_mul(M);
    h ^= h >> 15;
    h
}

// ---------------------------------------------------------------------------
// 条件求值（when / if / 谓词 location）
// ---------------------------------------------------------------------------

pub fn eval_condition(c: &Condition, ctx: &VarCtx, uri_override: Option<&str>) -> bool {
    let field = if c.field.is_empty() { "var" } else { c.field.as_str() };
    let actual: String = match field {
        "method" => ctx.method.clone(),
        "host" => ctx.host.clone(),
        "uri" => uri_override.map(|s| s.to_string()).unwrap_or_else(|| ctx.uri.clone()),
        "request_uri" => ctx.request_uri.clone(),
        "query" => ctx.args.clone(),
        "remote_addr" => ctx.real_ip().to_string(),
        "scheme" => ctx.scheme.clone(),
        "status" => ctx.status.to_string(),
        "header" => {
            let n = c.name.to_ascii_lowercase();
            let mut joined = String::new();
            for v in ctx.headers.get_all(&n) {
                if !joined.is_empty() {
                    joined.push_str(", ");
                }
                joined.push_str(v.to_str().unwrap_or(""));
            }
            joined
        }
        "cookie" => cookie_value(&ctx.headers, &c.name).unwrap_or_default(),
        "arg" => query_param(&ctx.args, &c.name).unwrap_or_default(),
        "var" => {
            let n = c.name.trim_start_matches('$');
            ctx.get(n)
        }
        _ => String::new(),
    };
    let (a, b) = if c.case_insensitive {
        (actual.to_ascii_lowercase(), c.value.to_ascii_lowercase())
    } else {
        (actual.clone(), c.value.clone())
    };
    let op = if c.op.is_empty() { "eq" } else { c.op.as_str() };
    match op {
        "eq" => {
            if field == "status" || field == "var" {
                // 数值能比就按数值比，否则按字符串
                if let (Ok(x), Ok(y)) = (a.trim().parse::<f64>(), b.trim().parse::<f64>()) {
                    return (x - y).abs() < f64::EPSILON;
                }
            }
            a == b
        }
        "ne" => {
            if field == "status" || field == "var" {
                if let (Ok(x), Ok(y)) = (a.trim().parse::<f64>(), b.trim().parse::<f64>()) {
                    return (x - y).abs() >= f64::EPSILON;
                }
            }
            a != b
        }
        "contains" => a.contains(&b),
        "not_contains" => !a.contains(&b),
        "prefix" => a.starts_with(&b),
        "suffix" => a.ends_with(&b),
        "exists" => !a.is_empty(),
        "regex" => regex::RegexBuilder::new(&c.value)
            .case_insensitive(c.case_insensitive)
            .build()
            .map(|re| re.is_match(&actual))
            .unwrap_or(false),
        "not_regex" => regex::RegexBuilder::new(&c.value)
            .case_insensitive(c.case_insensitive)
            .build()
            .map(|re| !re.is_match(&actual))
            .unwrap_or(true),
        "in_cidr" => match actual.trim().parse::<IpAddr>() {
            Ok(ip) => util::cidr_matches(&c.value, ip),
            Err(_) => false,
        },
        "gt" | "lt" | "ge" | "le" => {
            let (x, y) = match (a.trim().parse::<f64>(), b.trim().parse::<f64>()) {
                (Ok(x), Ok(y)) => (x, y),
                _ => return false,
            };
            match op {
                "gt" => x > y,
                "lt" => x < y,
                "ge" => x >= y,
                "le" => x <= y,
                _ => false,
            }
        }
        _ => false,
    }
}

/// 简单表达式求值（access_log_if / SSI if）：
/// 支持 `&&`、`||`、`!`、括号；原子：`$var op value` / `$var` / 字面量。
pub fn eval_expr(expr: &str, ctx: &VarCtx) -> bool {
    let e = expr.trim();
    if e.is_empty() {
        return true;
    }
    // 处理顶层 ||
    if let Some(pos) = find_top(e, "||") {
        return eval_expr(&e[..pos], ctx) || eval_expr(&e[pos + 2..], ctx);
    }
    if let Some(pos) = find_top(e, "&&") {
        return eval_expr(&e[..pos], ctx) && eval_expr(&e[pos + 2..], ctx);
    }
    let e = e.trim();
    if let Some(rest) = e.strip_prefix('!') {
        if !rest.trim_start().starts_with('=') {
            return !eval_expr(rest, ctx);
        }
    }
    if e.starts_with('(') && e.ends_with(')') && matching_paren(e) {
        return eval_expr(&e[1..e.len() - 1], ctx);
    }
    // 原子：按最长运算符切分
    for op in [">=", "<=", "!=", "==", "~*", "!~", "=", ">", "<", "~"] {
        if let Some(pos) = e.find(op) {
            let lhs = e[..pos].trim();
            let rhs = e[pos + op.len()..].trim();
            let lv = if lhs.starts_with('$') { ctx.get(lhs.trim_start_matches('$')) } else { lhs.trim_matches('"').to_string() };
            let rv = if rhs.starts_with('$') { ctx.get(rhs.trim_start_matches('$')) } else { rhs.trim_matches('"').to_string() };
            let (ln, rn) = (lv.trim().parse::<f64>(), rv.trim().parse::<f64>());
            return match op {
                "=" | "==" => {
                    if let (Ok(a), Ok(b)) = (ln, rn) { (a - b).abs() < f64::EPSILON } else { lv == rv }
                }
                "!=" => {
                    if let (Ok(a), Ok(b)) = (ln, rn) { (a - b).abs() >= f64::EPSILON } else { lv != rv }
                }
                ">" => matches!((ln, rn), (Ok(a), Ok(b)) if a > b),
                "<" => matches!((ln, rn), (Ok(a), Ok(b)) if a < b),
                ">=" => matches!((ln, rn), (Ok(a), Ok(b)) if a >= b),
                "<=" => matches!((ln, rn), (Ok(a), Ok(b)) if a <= b),
                "~" => regex::Regex::new(&rv).map(|re| re.is_match(&lv)).unwrap_or(false),
                "~*" => regex::RegexBuilder::new(&rv).case_insensitive(true).build().map(|re| re.is_match(&lv)).unwrap_or(false),
                "!~" => regex::Regex::new(&rv).map(|re| !re.is_match(&lv)).unwrap_or(true),
                _ => false,
            };
        }
    }
    if e.starts_with('$') {
        let v = ctx.get(e.trim_start_matches('$'));
        return !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false");
    }
    !e.is_empty() && e != "0" && !e.eq_ignore_ascii_case("false")
}

fn find_top(s: &str, needle: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut in_q = false;
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        let c = bytes[i] as char;
        if c == '"' {
            in_q = !in_q;
        } else if !in_q {
            if c == '(' {
                depth += 1;
            } else if c == ')' {
                depth -= 1;
            } else if depth == 0 && s[i..].starts_with(needle) {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn matching_paren(s: &str) -> bool {
    let mut depth = 0;
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 && i != bytes.len() - 1 {
                return false;
            }
        }
    }
    depth == 0
}

/// 展开 nginx 风格的 `Name: value` 行（proxy_set_header / *_param）
pub fn split_directive_line(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    match line.split_once(':') {
        Some((k, v)) => Some((k.trim().to_string(), v.trim().to_string())),
        None => {
            let mut it = line.splitn(2, char::is_whitespace);
            let k = it.next()?.trim().to_string();
            let v = it.next().unwrap_or("").trim().to_string();
            if k.is_empty() {
                None
            } else {
                Some((k, v))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard() {
        assert!(wildcard_match("*.example.com", "api.example.com", true));
        assert!(wildcard_match("*.example.com", "a.b.example.com", true));
        assert!(!wildcard_match("*.example.com", "notexample.com", true));
        assert!(wildcard_match("api.*", "api.example.com", true));
    }

    #[test]
    fn murmur_known() {
        // nginx ngx_murmur_hash2("hello") 的参考值（独立实现核对）
        assert_eq!(murmur2_32(b"hello"), 3848350155);
        assert_eq!(murmur2_32(b""), 0);
    }
}
