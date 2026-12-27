//! 响应 body 过滤器：SSI、sub_filter、addition、image_filter。
//! 只作用于已完整缓冲的响应（静态文件、proxy_buffering 缓冲后的上游响应）。

use crate::compress::type_matches;
use crate::resp::{OutResp, Payload};
use crate::state::ScopeRt;
use crate::util;
use crate::vars::{self, VarCtx};
use bytes::Bytes;
use std::collections::HashMap;
use std::io::Cursor;
use std::path::Path;

pub fn apply_body_filters(resp: &mut OutResp, ctx: &VarCtx, scope: &ScopeRt, base_dir: &Path) {
    let ct = resp
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    // 只处理 200 的完整 body
    if resp.status != http::StatusCode::OK {
        return;
    }
    let applies = |types: &[String]| type_matches(&ct, types);

    if scope.ssi && applies(&["text/html".to_string(), "text/plain".to_string()]) {
        if let Payload::Full(b) = &resp.body {
            let text = String::from_utf8_lossy(b).to_string();
            let out = process_ssi(&text, ctx, scope.root.as_deref(), 0);
            resp.body = Payload::Full(Bytes::from(out));
        }
    }

    if !scope.sub_filter.is_empty() && applies(&scope.sub_filter_types) {
        if let Payload::Full(b) = &resp.body {
            let mut text = String::from_utf8_lossy(b).to_string();
            for f in &scope.sub_filter {
                if f.search.is_empty() {
                    continue;
                }
                let replacement = vars::expand(&f.replacement, ctx);
                let only_once = scope.sub_filter_once || f.once;
                text = if f.case_insensitive {
                    replace_ci(&text, &f.search, &replacement, only_once)
                } else if only_once {
                    text.replacen(&f.search, &replacement, 1)
                } else {
                    text.replace(&f.search, &replacement)
                };
            }
            resp.body = Payload::Full(Bytes::from(text));
        }
    }

    if (!scope.addition_before.is_empty() || !scope.addition_after.is_empty()) && applies(&scope.addition_types) {
        if let Payload::Full(b) = &resp.body {
            let before = vars::expand(&scope.addition_before, ctx);
            let after = vars::expand(&scope.addition_after, ctx);
            let mut out = Vec::with_capacity(b.len() + before.len() + after.len());
            out.extend_from_slice(before.as_bytes());
            out.extend_from_slice(b);
            out.extend_from_slice(after.as_bytes());
            resp.body = Payload::Full(Bytes::from(out));
        }
    }

    if let Some(directive) = &scope.image_filter {
        let d = directive.trim();
        if !d.is_empty() && d != "off" && applies(&["image/jpeg".into(), "image/png".into(), "image/gif".into(), "image/webp".into(), "image/bmp".into()]) {
            apply_image_filter(resp, d, scope.image_filter_buffer, scope.image_filter_quality, &ct);
        }
    }
    let _ = base_dir;
}

fn replace_ci(haystack: &str, needle: &str, replacement: &str, once: bool) -> String {
    let hay_low = haystack.to_ascii_lowercase();
    let needle_low = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut pos = 0;
    while let Some(found) = hay_low[pos..].find(&needle_low) {
        let start = pos + found;
        out.push_str(&haystack[pos..start]);
        out.push_str(replacement);
        pos = start + needle.len();
        if once {
            break;
        }
    }
    out.push_str(&haystack[pos..]);
    out
}

// ---------------------------------------------------------------------------
// SSI：include virtual/file、echo var、set、if/else/endif
// ---------------------------------------------------------------------------

pub fn process_ssi(input: &str, ctx: &VarCtx, root: Option<&Path>, depth: usize) -> String {
    if depth > 8 || !input.contains("<!--#") {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut local: HashMap<String, String> = HashMap::new();
    // if 栈：(父级是否激活, 条件是否成立, 是否已进入过分支)
    let mut stack: Vec<(bool, bool, bool)> = Vec::new();
    let active = |stack: &Vec<(bool, bool, bool)>| stack.iter().all(|(p, c, _)| *p && *c);
    while let Some(start) = rest.find("<!--#") {
        if active(&stack) {
            out.push_str(&rest[..start]);
        }
        let after = &rest[start + 5..];
        let Some(end) = after.find("-->") else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let inner = after[..end].trim();
        rest = &after[end + 3..];
        let (cmd, args) = split_cmd(inner);
        let a = parse_args(args);
        let is_active = active(&stack);
        match cmd.as_str() {
            "include" => {
                if is_active {
                    if let Some(virtual_path) = a.get("virtual").or_else(|| a.get("file")) {
                        let (inc, next_root) = if a.contains_key("virtual") || virtual_path.starts_with('/') {
                            (resolve_include(virtual_path, root), root.map(|p| p.to_path_buf()))
                        } else {
                            // file= 相对当前文件；没有当前文件路径信息，按 root 解析
                            (resolve_include(virtual_path, root), root.map(|p| p.to_path_buf()))
                        };
                        let _ = next_root;
                        if let Some(text) = inc {
                            out.push_str(&process_ssi(&text, ctx, root, depth + 1));
                        }
                    }
                }
            }
            "echo" => {
                if is_active {
                    let name = a.get("var").cloned().unwrap_or_default();
                    let val = if let Some(v) = local.get(&name) {
                        v.clone()
                    } else {
                        let mut c2 = ctx.clone();
                        for (k, v) in &local {
                            c2.vars.insert(k.clone(), v.clone());
                        }
                        c2.get(name.trim_start_matches('$'))
                    };
                    if val.is_empty() {
                        if let Some(d) = a.get("default") {
                            out.push_str(&vars::expand(d, ctx));
                        }
                    } else {
                        out.push_str(&val);
                    }
                }
            }
            "set" => {
                if is_active {
                    let name = a.get("var").cloned().unwrap_or_default();
                    let value = a.get("value").cloned().unwrap_or_default();
                    let mut c2 = ctx.clone();
                    for (k, v) in &local {
                        c2.vars.insert(k.clone(), v.clone());
                    }
                    let expanded = vars::expand(&value, &c2);
                    local.insert(name, expanded);
                }
            }
            "if" => {
                let parent = is_active;
                let cond = if parent {
                    let expr = a.get("expr").cloned().unwrap_or_default();
                    let mut c2 = ctx.clone();
                    for (k, v) in &local {
                        c2.vars.insert(k.clone(), v.clone());
                    }
                    vars::eval_expr(&expr, &c2)
                } else {
                    false
                };
                stack.push((parent, cond, cond));
            }
            "elif" => {
                if let Some((parent, cond, taken)) = stack.last_mut() {
                    if *parent && !*taken {
                        let expr = a.get("expr").cloned().unwrap_or_default();
                        let mut c2 = ctx.clone();
                        for (k, v) in &local {
                            c2.vars.insert(k.clone(), v.clone());
                        }
                        let c = vars::eval_expr(&expr, &c2);
                        *cond = c;
                        if c {
                            *taken = true;
                        }
                    } else {
                        *cond = false;
                    }
                }
            }
            "else" => {
                if let Some((parent, cond, taken)) = stack.last_mut() {
                    if *parent && !*taken {
                        *cond = true;
                        *taken = true;
                    } else {
                        *cond = false;
                    }
                }
            }
            "endif" => {
                stack.pop();
            }
            _ => {}
        }
    }
    if active(&stack) {
        out.push_str(rest);
    }
    out
}

fn split_cmd(s: &str) -> (String, &str) {
    let s = s.trim();
    match s.find(char::is_whitespace) {
        Some(i) => (s[..i].to_ascii_lowercase(), s[i..].trim()),
        None => (s.to_ascii_lowercase(), ""),
    }
}

fn parse_args(s: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = s[start..i].to_string();
        if i >= bytes.len() || bytes[i] != b'=' {
            if !key.is_empty() {
                map.insert(key, String::new());
            }
            continue;
        }
        i += 1; // skip '='
        let val: String;
        if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
            let q = bytes[i];
            i += 1;
            let vstart = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            val = s[vstart..i].to_string();
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let vstart = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            val = s[vstart..i].to_string();
        }
        map.insert(key, util::html_unescape(&val));
    }
    map
}

fn resolve_include(uri: &str, root: Option<&Path>) -> Option<String> {
    let root = root?;
    let path = uri.split('?').next().unwrap_or(uri);
    let decoded = util::url_decode(path)?;
    let norm = util::normalize_uri_path(&decoded)?;
    let full = root.join(norm.trim_start_matches('/'));
    // 防穿越：canonicalize 后必须仍在 root 内
    let canon_root = root.canonicalize().ok()?;
    let canon = full.canonicalize().ok()?;
    if !canon.starts_with(&canon_root) {
        return None;
    }
    std::fs::read_to_string(canon).ok()
}

// ---------------------------------------------------------------------------
// image_filter：resize / scale / crop / rotate / quality / webp
// ---------------------------------------------------------------------------

fn apply_image_filter(resp: &mut OutResp, directive: &str, buffer_limit: usize, quality: u8, src_ct: &str) {
    let Payload::Full(bytes) = &resp.body else { return };
    if bytes.len() > buffer_limit {
        return;
    }
    let tokens: Vec<&str> = directive.split_whitespace().collect();
    if tokens.is_empty() {
        return;
    }
    let mut img = match image::load_from_memory(bytes) {
        Ok(i) => i,
        Err(_) => {
            *resp = OutResp::text(http::StatusCode::UNSUPPORTED_MEDIA_TYPE, "text/plain; charset=utf-8", "image_filter: unsupported image");
            return;
        }
    };
    let mut want_webp = false;
    let mut out_quality = quality;
    let mut i = 0;
    while i < tokens.len() {
        let op = tokens[i].to_ascii_lowercase();
        match op.as_str() {
            "resize" | "scale" => {
                let w = tokens.get(i + 1).and_then(|s| s.parse::<u32>().ok());
                let h = tokens.get(i + 2).and_then(|s| s.parse::<u32>().ok());
                if let (Some(w), Some(h)) = (w, h) {
                    img = if op == "resize" {
                        img.resize(w, h, image::imageops::FilterType::Lanczos3)
                    } else {
                        img.resize_exact(w, h, image::imageops::FilterType::Lanczos3)
                    };
                }
                i += 3;
                continue;
            }
            "crop" => {
                let w = tokens.get(i + 1).and_then(|s| s.parse::<u32>().ok());
                let h = tokens.get(i + 2).and_then(|s| s.parse::<u32>().ok());
                if let (Some(w), Some(h)) = (w, h) {
                    let cw = w.min(img.width());
                    let ch = h.min(img.height());
                    img = img.crop_imm(0, 0, cw, ch);
                }
                i += 3;
                continue;
            }
            "rotate" => {
                let deg = tokens.get(i + 1).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
                img = match deg {
                    90 => img.rotate90(),
                    180 => img.rotate180(),
                    270 => img.rotate270(),
                    _ => img,
                };
                i += 2;
                continue;
            }
            "quality" => {
                if let Some(q) = tokens.get(i + 1).and_then(|s| s.parse::<u8>().ok()) {
                    out_quality = q.clamp(1, 100);
                }
                i += 2;
                continue;
            }
            "webp" => {
                want_webp = true;
                i += 1;
            }
            "transparency" | "interlace" | "buffer" => {
                i += if op == "buffer" { 2 } else { 1 };
            }
            _ => {
                i += 1;
            }
        }
    }
    let mut out: Vec<u8> = Vec::new();
    let (ok, ct): (bool, &'static str) = if want_webp {
        let enc = image::codecs::webp::WebPEncoder::new_lossless(&mut out);
        (img.write_with_encoder(enc).is_ok(), "image/webp")
    } else if src_ct.contains("png") {
        (img.write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png).is_ok(), "image/png")
    } else if src_ct.contains("gif") {
        // gif 编码只支持单帧，静态图可用
        (img.write_to(&mut Cursor::new(&mut out), image::ImageFormat::Gif).is_ok(), "image/gif")
    } else if src_ct.contains("webp") {
        let enc = image::codecs::webp::WebPEncoder::new_lossless(&mut out);
        (img.write_with_encoder(enc).is_ok(), "image/webp")
    } else if src_ct.contains("bmp") {
        (img.write_to(&mut Cursor::new(&mut out), image::ImageFormat::Bmp).is_ok(), "image/bmp")
    } else {
        let enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, out_quality);
        (img.write_with_encoder(enc).is_ok(), "image/jpeg")
    };
    if ok {
        resp.body = Payload::Full(Bytes::from(out));
        resp.set_header("Content-Type", ct);
        resp.headers.remove(http::header::CONTENT_LENGTH);
        resp.headers.remove(http::header::ETAG);
        resp.headers.remove(http::header::LAST_MODIFIED);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ci_replace() {
        assert_eq!(replace_ci("Hello hello HELLO", "hello", "x", false), "x x x");
        assert_eq!(replace_ci("Hello hello", "hello", "x", true), "x hello");
    }

    #[test]
    fn args() {
        let a = parse_args(r#"virtual="/a/b.html" foo='bar baz'"#);
        assert_eq!(a.get("virtual").unwrap(), "/a/b.html");
        assert_eq!(a.get("foo").unwrap(), "bar baz");
    }
}
