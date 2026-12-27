//! 小工具：CIDR、MIME、URL 编解码、字符串转义、时间格式。

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cidr {
    V4(u32, u8),
    V6(u128, u8),
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Cidr::V4(net, bits), IpAddr::V4(v4)) => {
                let n = u32::from(v4);
                if *bits == 0 {
                    true
                } else {
                    let mask = u32::MAX << (32 - *bits);
                    (n & mask) == (*net & mask)
                }
            }
            (Cidr::V6(net, bits), IpAddr::V6(v6)) => {
                let n = u128::from(v6);
                if *bits == 0 {
                    true
                } else {
                    let mask = u128::MAX << (128 - *bits);
                    (n & mask) == (*net & mask)
                }
            }
            // IPv4-mapped IPv6 按 v4 处理
            (Cidr::V4(net, bits), IpAddr::V6(v6)) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    let n = u32::from(v4);
                    if *bits == 0 {
                        true
                    } else {
                        let mask = u32::MAX << (32 - *bits);
                        (n & mask) == (*net & mask)
                    }
                } else {
                    let _ = net;
                    false
                }
            }
            _ => false,
        }
    }
}

/// 解析 "all" / IPv4 / CIDR / IPv6 / IPv6 CIDR
pub fn parse_cidr(s: &str) -> Option<Cidr> {
    let s = s.trim();
    if s == "all" || s == "*" {
        return Some(Cidr::V4(0, 0));
    }
    if let Some((ip, bits)) = s.split_once('/') {
        let bits: u8 = bits.parse().ok()?;
        let ip: IpAddr = ip.parse().ok()?;
        match ip {
            IpAddr::V4(v4) => {
                if bits > 32 {
                    return None;
                }
                Some(Cidr::V4(u32::from(v4), bits))
            }
            IpAddr::V6(v6) => {
                if bits > 128 {
                    return None;
                }
                Some(Cidr::V6(u128::from(v6), bits))
            }
        }
    } else {
        let ip: IpAddr = s.parse().ok()?;
        match ip {
            IpAddr::V4(v4) => Some(Cidr::V4(u32::from(v4), 32)),
            IpAddr::V6(v6) => Some(Cidr::V6(u128::from(v6), 128)),
        }
    }
}

pub fn cidr_matches(cidr: &str, ip: IpAddr) -> bool {
    match parse_cidr(cidr) {
        Some(c) => c.contains(ip),
        None => false,
    }
}

/// 判断 IP 是否属于私网/回环/链路本地/未指定/组播/文档保留段（用于 CONNECT 防 SSRF）
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.octets()[0] == 0
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64) // CGNAT 100.64/10
                || (v4.octets()[0] == 169 && v4.octets()[1] == 254) // 元数据
                || (v4.octets()[0] == 192 && v4.octets()[1] == 0 && v4.octets()[2] == 0) // IETF protocol
                || (v4.octets()[0] == 192 && v4.octets()[1] == 0 && v4.octets()[2] == 2) // TEST-NET-1
                || (v4.octets()[0] == 198 && (v4.octets()[1] & 0xFE) == 18) // benchmarking
                || v4.octets()[0] >= 240
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xFE00) == 0xFC00 // ULA fc00::/7
                || (v6.segments()[0] & 0xFFC0) == 0xFE80 // link-local
                || (v6.segments()[0] & 0xFFC0) == 0xFEC0 // site-local
                || v6.to_ipv4_mapped().map(|v4| is_private_ip(IpAddr::V4(v4))).unwrap_or(false)
        }
    }
}

/// 常见扩展名 → Content-Type
pub fn mime_for_path(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" | "shtml" | "xhtml" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" => "application/json",
        "map" => "application/json",
        "xml" => "application/xml",
        "txt" | "log" | "md" | "csv" | "ini" | "conf" | "toml" | "yml" | "yaml" => "text/plain; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "bmp" => "image/bmp",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "eot" => "application/vnd.ms-fontobject",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "br" => "application/octet-stream",
        "tar" => "application/x-tar",
        "7z" => "application/x-7z-compressed",
        "wasm" => "application/wasm",
        "mp4" | "m4v" => "video/mp4",
        "flv" => "video/x-flv",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        "webmanifest" => "application/manifest+json",
        "rss" | "atom" => "application/atom+xml",
        "php" | "py" | "rs" | "c" | "h" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// 取顶层主类型：text/html; charset=utf-8 → text/html
pub fn mime_base(ct: &str) -> &str {
    ct.split(';').next().unwrap_or(ct).trim()
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

pub fn xml_escape(s: &str) -> String {
    html_escape(s)
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/');
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn url_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let h = hex_val(bytes[i + 1])?;
                let l = hex_val(bytes[i + 2])?;
                out.push(h * 16 + l);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 规范化 URI 路径：折叠 //、处理 . 与 ..，保持前导 /；越界返 None
pub fn normalize_uri_path(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let mut segs: Vec<&str> = Vec::new();
    let trailing_slash = path.ends_with('/');
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop()?;
            }
            s => segs.push(s),
        }
    }
    let mut out = String::from("/");
    out.push_str(&segs.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    Some(out)
}

/// 拆成 (path, query)。query 不包含 '?'
pub fn split_uri(uri: &str) -> (&str, &str) {
    match uri.split_once('?') {
        Some((p, q)) => (p, q),
        None => (uri, ""),
    }
}

pub fn http_date(t: SystemTime) -> String {
    httpdate::fmt_http_date(t)
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn now_millis() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}

/// 生成 nginx 风格的 [$time_local]：27/Dec/2026:02:55:42 +0800
pub fn time_local() -> String {
    let secs = now_secs() as i64;
    let local = secs + local_tz_offset_secs();
    let days = local.div_euclid(86400);
    let rem = local.rem_euclid(86400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days);
    const MON: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let off = local_tz_offset_secs();
    let sign = if off < 0 { '-' } else { '+' };
    let aoff = off.abs();
    format!(
        "{:02}/{}/{:04}:{:02}:{:02}:{:02} {}{:02}{:02}",
        d, MON[(mo - 1) as usize], y, h, m, s, sign, aoff / 3600, (aoff % 3600) / 60
    )
}

pub fn time_iso8601() -> String {
    let secs = now_secs() as i64;
    let local = secs + local_tz_offset_secs();
    let days = local.div_euclid(86400);
    let rem = local.rem_euclid(86400);
    let (y, mo, d) = civil_from_days(days);
    let off = local_tz_offset_secs();
    let sign = if off < 0 { '-' } else { '+' };
    let aoff = off.abs();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{:02}:{:02}",
        y, mo, d, rem / 3600, (rem % 3600) / 60, rem % 60, sign, aoff / 3600, (aoff % 3600) / 60
    )
}

/// 本地时区偏移（秒）。Unix 用 libc::localtime_r 读 tm_gmtoff，其它平台按 UTC。
fn local_tz_offset_secs() -> i64 {
    #[cfg(unix)]
    {
        use std::mem::MaybeUninit;
        let t = now_secs() as i64;
        unsafe {
            let mut tm = MaybeUninit::<libc::tm>::uninit();
            if !libc::localtime_r(&t, tm.as_mut_ptr()).is_null() {
                let tm = tm.assume_init();
                return tm.tm_gmtoff;
            }
        }
        0
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// 本地时区 "YYYY-MM-DD HH:MM:SS"（autoindex_localtime 用）
pub fn format_local_datetime(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0) + local_tz_offset_secs();
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, mo, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, mo, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}

/// 从 1970-01-01 起的天数 → (年, 月, 日)。Howard Hinnant 的算法。
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// 解析 HTTP Range 头（支持 bytes=a-b, -n, a- 多段）。
/// 返回 None 表示语法不合法（应忽略 Range 返回 200）。
/// 返回 Some(vec![]) 表示不可满足（416）。
pub fn parse_ranges(header: &str, len: u64) -> Option<Vec<(u64, u64)>> {
    let h = header.trim();
    let rest = h.strip_prefix("bytes=")?;
    let mut out = Vec::new();
    let mut any_valid = false;
    if len == 0 {
        return Some(vec![]);
    }
    for part in rest.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let (a, b) = p.split_once('-')?;
        let (start, end) = if a.is_empty() {
            // 后缀：最后 N 字节
            let n: u64 = b.parse().ok()?;
            if n == 0 {
                continue;
            }
            (len.saturating_sub(n), len - 1)
        } else {
            let s: u64 = a.parse().ok()?;
            if s >= len {
                continue;
            }
            let e = if b.is_empty() { len - 1 } else { b.parse::<u64>().ok()?.min(len - 1) };
            if e < s {
                continue;
            }
            (s, e)
        };
        any_valid = true;
        out.push((start, end));
    }
    if !any_valid {
        Some(vec![])
    } else {
        Some(out)
    }
}

/// 轻量 JSON 路径取值：a.b[0].c，返回 JSON 值的紧凑字符串（标量不加引号）
pub fn json_path_get(v: &serde_json::Value, path: &str) -> Option<String> {
    let mut cur = v;
    for seg in path.split('.') {
        if seg.is_empty() {
            continue;
        }
        let (name, idxs) = match seg.find('[') {
            Some(i) => (&seg[..i], &seg[i..]),
            None => (seg, ""),
        };
        if !name.is_empty() {
            cur = cur.get(name)?;
        }
        if !idxs.is_empty() {
            let mut rest = idxs;
            while let Some(stripped) = rest.strip_prefix('[') {
                let end = stripped.find(']')?;
                let n: usize = stripped[..end].parse().ok()?;
                rest = &stripped[end + 1..];
                cur = cur.get(n)?;
            }
        }
    }
    Some(match cur {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    })
}

/// 非常朴素的 HTML 实体反转义（SSI echo 用）
pub fn html_unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_basics() {
        assert!(cidr_matches("10.0.0.0/8", "10.1.2.3".parse().unwrap()));
        assert!(!cidr_matches("10.0.0.0/8", "11.1.2.3".parse().unwrap()));
        assert!(cidr_matches("::1", "::1".parse::<IpAddr>().unwrap()));
        assert!(cidr_matches("all", "8.8.8.8".parse().unwrap()));
        assert!(cidr_matches("10.0.0.0/8", "::ffff:10.9.9.9".parse().unwrap()));
    }

    #[test]
    fn path_norm() {
        assert_eq!(normalize_uri_path("/a//b/./c"), Some("/a/b/c".into()));
        assert_eq!(normalize_uri_path("/a/../b"), Some("/b".into()));
        assert_eq!(normalize_uri_path("/a/../../b"), None);
        assert_eq!(normalize_uri_path("/a/b/"), Some("/a/b/".into()));
    }

    #[test]
    fn ranges() {
        assert_eq!(parse_ranges("bytes=0-9", 100), Some(vec![(0, 9)]));
        assert_eq!(parse_ranges("bytes=-10", 100), Some(vec![(90, 99)]));
        assert_eq!(parse_ranges("bytes=90-", 100), Some(vec![(90, 99)]));
        assert_eq!(parse_ranges("bytes=0-1,5-6", 100), Some(vec![(0, 1), (5, 6)]));
        assert_eq!(parse_ranges("bytes=200-300", 100), Some(vec![]));
        assert_eq!(parse_ranges("nope", 100), None);
    }

    #[test]
    fn jsonpath() {
        let v: serde_json::Value = serde_json::from_str(r#"{"user":{"id":42,"name":"bob"},"list":[1,2]}"#).unwrap();
        assert_eq!(json_path_get(&v, "user.id").as_deref(), Some("42"));
        assert_eq!(json_path_get(&v, "user.name").as_deref(), Some("bob"));
        assert_eq!(json_path_get(&v, "list[1]").as_deref(), Some("2"));
        assert_eq!(json_path_get(&v, "list[9]"), None);
    }
}
