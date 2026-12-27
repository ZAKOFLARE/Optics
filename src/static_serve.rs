//! 静态文件服务：root/alias、index、autoindex(html/json/xml)、ETag/Last-Modified/304、
//! Range（单段/多段）、gzip_static、open_file_cache、directio/aio/sendfile 路径、
//! 目录安全校验；另外附带 WebDAV 与 mp4/flv 伪流。

use crate::resp::*;
use crate::router::Rctx;
use crate::state::{FileCacheEntry, ScopeRt};
use crate::util;
use bytes::Bytes;
use http::header;
use http::{Method, StatusCode};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const FULL_READ_LIMIT: u64 = 16 * 1024 * 1024;

fn is_filtering(scope: &ScopeRt) -> bool {
    !scope.sub_filter.is_empty()
        || scope.ssi
        || !scope.addition_before.is_empty()
        || !scope.addition_after.is_empty()
        || scope.image_filter.as_deref().map(|s| s.trim() != "off" && !s.trim().is_empty()).unwrap_or(false)
}

fn fs_path_for(ctx: &Rctx, scope: &ScopeRt) -> Option<(PathBuf, PathBuf)> {
    if ctx.uri_path.contains('\0') {
        return None;
    }
    if let Some(alias) = &scope.alias {
        let rel = if !ctx.loc_prefix.is_empty() && ctx.uri_path.starts_with(&ctx.loc_prefix) {
            &ctx.uri_path[ctx.loc_prefix.len()..]
        } else {
            ctx.uri_path.as_str()
        };
        let rel2 = rel.trim_start_matches('/');
        return Some((alias.clone(), if rel2.is_empty() { alias.clone() } else { alias.join(rel2) }));
    }
    let root = scope.root.as_ref()?;
    Some((root.clone(), root.join(ctx.uri_path.trim_start_matches('/'))))
}

/// 确保存在的路径 canonicalize 之后仍在 base 之内（防符号链接逃逸）
fn safe_existing(base: &Path, p: &Path) -> Option<PathBuf> {
    let canon_base = base.canonicalize().unwrap_or_else(|_| base.to_path_buf());
    let canon = p.canonicalize().ok()?;
    if canon.starts_with(&canon_base) {
        Some(canon)
    } else {
        None
    }
}

struct FileInfo {
    bytes: Option<Bytes>,
    size: u64,
    mtime: SystemTime,
    etag: Option<Arc<str>>,
    last_modified: Option<Arc<str>>,
}

fn mtime_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn make_etag(mtime: SystemTime, size: u64) -> String {
    format!("\"{:x}-{:x}\"", mtime_secs(mtime), size)
}

fn read_file_bytes(path: &Path, size: u64, directio: u64, _aio: bool, offset: u64, want: usize) -> std::io::Result<Vec<u8>> {
    if directio > 0 && size >= directio {
        #[cfg(target_os = "linux")]
        {
            if let Ok(v) = direct_read(path, offset, want) {
                return Ok(v);
            }
        }
    }
    let mut f = std::fs::File::open(path)?;
    if offset > 0 {
        f.seek(SeekFrom::Start(offset))?;
    }
    let mut buf = vec![0u8; want];
    let mut filled = 0;
    while filled < want {
        let n = f.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

#[cfg(target_os = "linux")]
fn direct_read(path: &Path, offset: u64, want: usize) -> std::io::Result<Vec<u8>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    const ALIGN: usize = 4096;
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul"))?;
    unsafe {
        let fd = libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECT);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let aligned_off = offset & !((ALIGN as u64) - 1);
        let lead = (offset - aligned_off) as usize;
        let need = (lead + want).div_ceil(ALIGN) * ALIGN;
        let layout = std::alloc::Layout::from_size_align(need, ALIGN).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "layout"))?;
        let ptr = std::alloc::alloc(layout);
        if ptr.is_null() {
            libc::close(fd);
            return Err(std::io::Error::new(std::io::ErrorKind::OutOfMemory, "alloc"));
        }
        let mut total = 0usize;
        while total < need {
            let n = libc::pread(fd, ptr.add(total) as *mut libc::c_void, need - total, (aligned_off as i64) + total as i64);
            if n < 0 {
                let err = std::io::Error::last_os_error();
                std::alloc::dealloc(ptr, layout);
                libc::close(fd);
                return Err(err);
            }
            if n == 0 {
                break;
            }
            total += n as usize;
        }
        let end = (lead + want).min(total);
        let out = if end > lead { std::slice::from_raw_parts(ptr.add(lead), end - lead).to_vec() } else { Vec::new() };
        std::alloc::dealloc(ptr, layout);
        libc::close(fd);
        Ok(out)
    }
}

fn need_full_read(ctx: &Rctx, scope: &ScopeRt, size: u64, has_range: bool, ct: &str) -> bool {
    if size > FULL_READ_LIMIT {
        return false;
    }
    if has_range || is_filtering(scope) {
        return true;
    }
    if scope.mp4 || scope.flv {
        return true;
    }
    let cc = &scope.compress;
    if cc.enabled && size >= cc.min_length as u64 && size <= cc.max_length as u64 && crate::compress::type_matches(ct, &cc.types) {
        let accept = ctx.headers.get(header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok()).unwrap_or("");
        let enabled = [(crate::compress::Encoding::Brotli, cc.brotli), (crate::compress::Encoding::Zstd, cc.zstd), (crate::compress::Encoding::Gzip, cc.gzip)];
        if crate::compress::choose_encoding(accept, &enabled, &[crate::compress::Encoding::Brotli, crate::compress::Encoding::Zstd, crate::compress::Encoding::Gzip]).is_some() {
            return true;
        }
    }
    // 小文件直接进内存，省一次流式 reader 的开销
    size <= 256 * 1024
}

/// 取文件/目录信息；open_file_cache 生效时元数据和小文件内容都走缓存。
/// `key` 是词法路径（缓存键），`canon` 是校验后的规范路径（实际读盘用）。
fn load_file(ctx: &Rctx, scope: &ScopeRt, key: &Path, canon: &Path, need_data: bool, pre: Option<Arc<FileCacheEntry>>) -> Option<FileInfo> {
    if let Some(e) = pre {
        return file_info_from_entry(canon, scope, e, need_data);
    }
    if scope.open_file_cache {
        if let Some(e) = ctx.rt.files.get(key) {
            return file_info_from_entry(canon, scope, e, need_data);
        }
    }
    let md = std::fs::metadata(canon).ok()?;
    let mtime = md.modified().unwrap_or(UNIX_EPOCH);
    if md.is_dir() {
        if scope.open_file_cache {
            ctx.rt.files.put(
                key.to_path_buf(),
                FileCacheEntry {
                    path: canon.to_path_buf(),
                    mtime,
                    size: 0,
                    data: None,
                    etag: Arc::from(""),
                    last_modified: Arc::from(util::http_date(mtime)),
                    is_dir: true,
                },
                false,
            );
        }
        return Some(FileInfo { bytes: None, size: 0, mtime, etag: None, last_modified: None });
    }
    if !md.is_file() {
        return None;
    }
    let size = md.len();
    let etag: Arc<str> = Arc::from(make_etag(mtime, size));
    let last_modified: Arc<str> = Arc::from(util::http_date(mtime));
    let mut bytes = None;
    if need_data && size <= FULL_READ_LIMIT {
        let data = read_file_bytes(canon, size, scope.directio, false, 0, size as usize).ok();
        if let Some(d) = data {
            let b = Bytes::from(d);
            if scope.open_file_cache && b.len() <= ctx.rt.files.max_file_bytes {
                ctx.rt.files.put(
                    key.to_path_buf(),
                    FileCacheEntry {
                        path: canon.to_path_buf(),
                        mtime,
                        size,
                        data: Some(b.clone()),
                        etag: etag.clone(),
                        last_modified: last_modified.clone(),
                        is_dir: false,
                    },
                    true,
                );
            }
            bytes = Some(b);
        }
    } else if scope.open_file_cache {
        ctx.rt.files.put(
            key.to_path_buf(),
            FileCacheEntry {
                path: canon.to_path_buf(),
                mtime,
                size,
                data: None,
                etag: etag.clone(),
                last_modified: last_modified.clone(),
                is_dir: false,
            },
            false,
        );
    }
    Some(FileInfo { bytes, size, mtime, etag: Some(etag), last_modified: Some(last_modified) })
}

fn file_info_from_entry(canon: &Path, scope: &ScopeRt, e: Arc<FileCacheEntry>, need_data: bool) -> Option<FileInfo> {
    if e.is_dir {
        return Some(FileInfo { bytes: None, size: 0, mtime: e.mtime, etag: None, last_modified: None });
    }
    let bytes = if need_data {
        match &e.data {
            Some(d) => Some(d.clone()),
            None => read_file_bytes(canon, e.size, scope.directio, false, 0, e.size as usize).ok().map(Bytes::from),
        }
    } else {
        None
    };
    Some(FileInfo { bytes, size: e.size, mtime: e.mtime, etag: Some(e.etag.clone()), last_modified: Some(e.last_modified.clone()) })
}

fn file_stream(path: &Path, offset: u64, len: u64) -> RespBody {
    let path = path.to_path_buf();
    let st = futures_util::stream::unfold(Some((path, offset, len)), |state| async move {
        let (p, off, remaining) = state?;
        if remaining == 0 {
            return None;
        }
        let os = p.clone();
        let chunk = (remaining.min(64 * 1024)) as usize;
        let res = tokio::task::spawn_blocking(move || -> std::io::Result<(Vec<u8>, u64)> {
            let mut f = std::fs::File::open(&os)?;
            if off > 0 {
                f.seek(SeekFrom::Start(off))?;
            }
            let mut buf = vec![0u8; chunk];
            let mut filled = 0;
            while filled < chunk {
                let n = f.read(&mut buf[filled..])?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            buf.truncate(filled);
            Ok((buf, filled as u64))
        })
        .await;
        match res {
            Ok(Ok((buf, n))) => {
                if n == 0 {
                    Some((Err(Box::new(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "文件提前结束")) as BoxError), None))
                } else {
                    let rem = remaining.saturating_sub(n);
                    let next = if rem == 0 { None } else { Some((p, off + n, rem)) };
                    Some((Ok(BodyFrame::Data(Bytes::from(buf))), next))
                }
            }
            Ok(Err(e)) => Some((Err(Box::new(e) as BoxError), None)),
            Err(e) => Some((Err(Box::new(std::io::Error::other(e.to_string())) as BoxError), None)),
        }
    });
    frame_stream(st)
}

fn redirect_slash(ctx: &Rctx) -> OutResp {
    let q = if ctx.args.is_empty() { String::new() } else { format!("?{}", ctx.args) };
    let loc = format!("{}/{}{}", ctx.raw_path.trim_end_matches('/'), "", q);
    OutResp::redirect(StatusCode::MOVED_PERMANENTLY, &loc)
}

pub async fn serve_static(ctx: &mut Rctx, scope: &ScopeRt) -> OutResp {
    let Some((base, fs_path)) = fs_path_for(ctx, scope) else {
        return OutResp::error(StatusCode::NOT_FOUND);
    };
    let pre = if scope.open_file_cache { ctx.rt.files.get(&fs_path) } else { None };
    let is_dir = match &pre {
        Some(e) => e.is_dir,
        None => match std::fs::metadata(&fs_path) {
            Ok(m) => m.is_dir(),
            Err(_) => return OutResp::error(StatusCode::NOT_FOUND),
        },
    };
    let target: PathBuf;
    let mut cache_key: PathBuf = fs_path.clone();
    let mut pre_target: Option<Arc<FileCacheEntry>> = None;
    let mut mime_from = ctx.uri_path.clone();

    if is_dir {
        if !ctx.uri_path.ends_with('/') && !ctx.uri_path.is_empty() {
            return redirect_slash(ctx);
        }
        // index：缓存里先找，没有再落盘 stat
        let mut found_index: Option<(PathBuf, String, Option<Arc<FileCacheEntry>>)> = None;
        for name in &scope.index {
            let cand = fs_path.join(name);
            let cpre = if scope.open_file_cache { ctx.rt.files.get(&cand).filter(|e| !e.is_dir) } else { None };
            if let Some(e) = cpre {
                found_index = Some((cand, name.clone(), Some(e)));
                break;
            }
            if let Ok(m) = std::fs::metadata(&cand) {
                if m.is_file() {
                    found_index = Some((cand, name.clone(), None));
                    break;
                }
            }
        }
        match found_index {
            Some((cand, name, cpre)) => {
                cache_key = cand;
                match cpre {
                    Some(e) => {
                        target = e.path.clone();
                        pre_target = Some(e);
                    }
                    None => match safe_existing(&base, &cache_key) {
                        Some(c) => target = c,
                        None => return OutResp::error(StatusCode::FORBIDDEN),
                    },
                }
                mime_from = format!("/{name}");
            }
            None => {
                if scope.autoindex {
                    return autoindex_response(ctx, scope, &fs_path);
                }
                return OutResp::error(StatusCode::FORBIDDEN);
            }
        }
    } else if let Some(e) = pre {
        target = e.path.clone();
        pre_target = Some(e);
    } else if let Some(c) = safe_existing(&base, &fs_path) {
        target = c;
    } else {
        return OutResp::error(StatusCode::FORBIDDEN);
    }

    let ct = util::mime_for_path(&mime_from);

    // gzip_static：预压缩文件优先于动态压缩（需要存在原文件）
    let gz_static = scope.gzip_static.as_str();
    let has_range = ctx.headers.contains_key(header::RANGE);
    if gz_static != "off" && !has_range && (ctx.method == Method::GET || ctx.method == Method::HEAD) {
        let accept_enc = ctx.headers.get(header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let mut try_files: Vec<(PathBuf, &'static str)> = Vec::new();
        let p = target.to_string_lossy().to_string();
        if gz_static == "always" {
            try_files.push((PathBuf::from(format!("{p}.gz")), "gzip"));
        } else {
            if accept_enc.to_ascii_lowercase().contains("br") {
                try_files.push((PathBuf::from(format!("{p}.br")), "br"));
            }
            if accept_enc.to_ascii_lowercase().contains("gzip") {
                try_files.push((PathBuf::from(format!("{p}.gz")), "gzip"));
            }
        }
        for (cand, enc) in try_files {
            if let Ok(m) = std::fs::metadata(&cand) {
                if m.is_file() {
                    let mtime = m.modified().unwrap_or(UNIX_EPOCH);
                    let size = m.len();
                    let mut r = OutResp::empty(StatusCode::OK);
                    r.set_header("Content-Type", ct);
                    r.set_header("Content-Encoding", enc);
                    r.set_header("Vary", "Accept-Encoding");
                    if scope.etag {
                        r.set_header("ETag", &make_etag(mtime, size));
                    }
                    r.set_header("Last-Modified", &util::http_date(mtime));
                    r.set_header("Content-Length", &size.to_string());
                    if ctx.method == Method::HEAD {
                        r.body = Payload::Full(Bytes::new());
                    } else if size <= FULL_READ_LIMIT {
                        match std::fs::read(&cand) {
                            Ok(d) => r.body = Payload::Full(Bytes::from(d)),
                            Err(_) => return OutResp::error(StatusCode::INTERNAL_SERVER_ERROR),
                        }
                    } else {
                        r.body = Payload::Stream(file_stream(&cand, 0, size));
                    }
                    return r;
                }
            }
        }
    }

    let size_now = match &pre_target {
        Some(e) => e.size,
        None => match std::fs::metadata(&target) {
            Ok(m) => m.len(),
            Err(_) => return OutResp::error(StatusCode::NOT_FOUND),
        },
    };
    let need_data = need_full_read(ctx, scope, size_now, has_range, ct);
    let Some(info) = load_file(ctx, scope, &cache_key, &target, need_data, pre_target) else {
        return OutResp::error(StatusCode::NOT_FOUND);
    };
    let size = info.size;
    let etag: Arc<str> = match &info.etag {
        Some(e) => e.clone(),
        None => Arc::from(make_etag(info.mtime, size)),
    };
    let last_modified: Arc<str> = match &info.last_modified {
        Some(l) => l.clone(),
        None => Arc::from(util::http_date(info.mtime)),
    };

    let mut resp = OutResp::empty(StatusCode::OK);
    resp.set_header("Content-Type", ct);
    resp.set_header("Last-Modified", &last_modified);
    if scope.etag {
        resp.set_header("ETag", &etag);
    }
    resp.set_header("Accept-Ranges", "bytes");

    // 条件请求：If-None-Match > If-Modified-Since
    let inm = ctx.headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok());
    if let Some(inm) = inm {
        let matched = inm.trim() == "*" || inm.split(',').any(|t| t.trim().trim_start_matches("W/") == &*etag);
        if matched && (ctx.method == Method::GET || ctx.method == Method::HEAD) {
            resp.status = StatusCode::NOT_MODIFIED;
            resp.headers.remove(header::CONTENT_TYPE);
            resp.headers.remove(header::CONTENT_LENGTH);
            resp.body = Payload::Full(Bytes::new());
            return resp;
        }
    } else if let Some(ims) = ctx.headers.get(header::IF_MODIFIED_SINCE).and_then(|v| v.to_str().ok()) {
        if let Ok(t) = httpdate::parse_http_date(ims) {
            if mtime_secs(info.mtime) <= mtime_secs(t) && (ctx.method == Method::GET || ctx.method == Method::HEAD) {
                resp.status = StatusCode::NOT_MODIFIED;
                resp.headers.remove(header::CONTENT_TYPE);
                resp.headers.remove(header::CONTENT_LENGTH);
                resp.body = Payload::Full(Bytes::new());
                return resp;
            }
        }
    }

    // Range
    if ctx.method == Method::GET {
        if let Some(range_hdr) = ctx.headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
            let mut apply_range = true;
            if let Some(ir) = ctx.headers.get(header::IF_RANGE).and_then(|v| v.to_str().ok()) {
                let ir = ir.trim();
                let etag_ok = ir.starts_with('"') || ir.starts_with("W/");
                if etag_ok {
                    apply_range = ir.trim_start_matches("W/") == &*etag;
                } else if let Ok(t) = httpdate::parse_http_date(ir) {
                    apply_range = mtime_secs(info.mtime) <= mtime_secs(t);
                } else {
                    apply_range = false;
                }
            }
            if apply_range {
                match util::parse_ranges(range_hdr, size) {
                    Some(ranges) if ranges.is_empty() => {
                        let mut r = OutResp::empty(StatusCode::RANGE_NOT_SATISFIABLE);
                        r.set_header("Content-Range", &format!("bytes */{size}"));
                        return r;
                    }
                    Some(ranges) if ranges.len() == 1 => {
                        let (s, e) = ranges[0];
                        let len = (e - s + 1) as usize;
                        let data = match &info.bytes {
                            Some(b) => Some(b.slice(s as usize..=(e as usize)).to_vec()),
                            None => read_file_bytes(&target, size, scope.directio, false, s, len).ok(),
                        };
                        let Some(data) = data else {
                            return OutResp::error(StatusCode::INTERNAL_SERVER_ERROR);
                        };
                        resp.status = StatusCode::PARTIAL_CONTENT;
                        resp.set_header("Content-Range", &format!("bytes {s}-{e}/{size}"));
                        resp.set_header("Content-Length", &data.len().to_string());
                        resp.body = Payload::Full(Bytes::from(data));
                        return resp;
                    }
                    Some(ranges) => {
                        // 多段：multipart/byteranges
                        let boundary = "OPTICS_BYTERANGES_BOUNDARY";
                        let mut body: Vec<u8> = Vec::new();
                        for (s, e) in &ranges {
                            let len = (*e - *s + 1) as usize;
                            let data = match &info.bytes {
                                Some(b) => Some(b.slice(*s as usize..=(*e as usize)).to_vec()),
                                None => read_file_bytes(&target, size, scope.directio, false, *s, len).ok(),
                            };
                            let Some(data) = data else {
                                return OutResp::error(StatusCode::INTERNAL_SERVER_ERROR);
                            };
                            body.extend_from_slice(format!("\r\n--{boundary}\r\nContent-Type: {ct}\r\nContent-Range: bytes {s}-{e}/{size}\r\n\r\n").as_bytes());
                            body.extend_from_slice(&data);
                        }
                        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
                        resp.status = StatusCode::PARTIAL_CONTENT;
                        resp.set_header("Content-Type", &format!("multipart/byteranges; boundary={boundary}"));
                        resp.headers.remove(header::CONTENT_LENGTH);
                        resp.body = Payload::Full(Bytes::from(body));
                        return resp;
                    }
                    None => {} // 语法非法：忽略 Range 返回 200
                }
            }
        }
    }

    // 整体响应
    if ctx.method == Method::HEAD {
        resp.set_header("Content-Length", &size.to_string());
        resp.body = Payload::Full(Bytes::new());
        return resp;
    }
    match info.bytes {
        Some(b) => {
            resp.set_header("Content-Length", &b.len().to_string());
            resp.body = Payload::Full(b);
        }
        None => {
            resp.set_header("Content-Length", &size.to_string());
            resp.body = Payload::Stream(file_stream(&target, 0, size));
        }
    }
    resp
}

fn autoindex_response(ctx: &Rctx, scope: &ScopeRt, dir: &Path) -> OutResp {
    let mut entries: Vec<(String, bool, u64, SystemTime)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let md = e.metadata().ok();
            let is_dir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
            let size = md.as_ref().map(|m| m.len()).unwrap_or(0);
            let mtime = md.as_ref().and_then(|m| m.modified().ok()).unwrap_or(UNIX_EPOCH);
            entries.push((name, is_dir, size, mtime));
        }
    }
    entries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let path = util::html_escape(&ctx.uri_path);
    let format = scope.autoindex_format.as_str();
    let out = if format == "json" {
        let items: Vec<serde_json::Value> = entries
            .iter()
            .map(|(name, is_dir, size, mtime)| {
                serde_json::json!({
                    "name": name,
                    "type": if *is_dir { "directory" } else { "file" },
                    "size": size,
                    "mtime": util::http_date(*mtime),
                })
            })
            .collect();
        let v = serde_json::json!({ "path": ctx.uri_path, "entries": items });
        OutResp::text(StatusCode::OK, "application/json", serde_json::to_string_pretty(&v).unwrap_or_default())
    } else if format == "xml" {
        let mut s = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<listing>\n");
        for (name, is_dir, size, mtime) in &entries {
            s.push_str(&format!(
                "  <entry type=\"{}\" mtime=\"{}\" size=\"{}\">{}</entry>\n",
                if *is_dir { "directory" } else { "file" },
                util::http_date(*mtime),
                if *is_dir { 0 } else { *size },
                util::xml_escape(name)
            ));
        }
        s.push_str("</listing>\n");
        OutResp::text(StatusCode::OK, "application/xml; charset=utf-8", s)
    } else {
        let mut s = format!(
            "<!DOCTYPE html>\n<html>\n<head><meta charset=\"utf-8\"><title>Index of {path}</title></head>\n<body>\n<h1>Index of {path}</h1><hr><pre>"
        );
        s.push_str(&format!("<a href=\"{}\">..</a>\n", util::url_encode(&parent_path(&ctx.uri_path))));
        for (name, is_dir, size, mtime) in &entries {
            let mut href = util::url_encode(name);
            if *is_dir {
                href.push('/');
            }
            let ts = if scope.autoindex_localtime {
                util::format_local_datetime(*mtime)
            } else {
                util::http_date(*mtime)
            };
            let size_txt = if *is_dir {
                "-".to_string()
            } else if scope.autoindex_exact_size {
                format!("{size:>12}")
            } else {
                human_size(*size)
            };
            let link = format!("<a href=\"{href}\">{}</a>", util::html_escape(name));
            s.push_str(&format!(
                "{} {:<30} {} {:<16} {}\n",
                ts,
                if *is_dir { "[DIR]" } else { "[FILE]" },
                size_txt,
                "",
                link
            ));
        }
        s.push_str("</pre><hr>\n</body>\n</html>\n");
        OutResp::html(StatusCode::OK, s)
    };
    out
}

fn parent_path(uri: &str) -> String {
    let trimmed = uri.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => format!("{}/", &trimmed[..i]),
    }
}

fn human_size(n: u64) -> String {
    if n < 1024 {
        format!("{n:>12}")
    } else if n < 1024 * 1024 {
        format!("{:>11}K", n / 1024)
    } else if n < 1024 * 1024 * 1024 {
        format!("{:>11}M", n / (1024 * 1024))
    } else {
        format!("{:>11}G", n / (1024 * 1024 * 1024))
    }
}

// ---------------------------------------------------------------------------
// mp4 / flv 伪流：start/end 秒（flv 毫秒）定位到最近关键帧字节偏移
// ---------------------------------------------------------------------------

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}
fn fourcc(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}

fn mp4_children(data: &[u8], start: usize, end: usize) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    let mut p = start;
    while p + 8 <= end {
        let mut size = be32(&data[p..]) as u64;
        let name = fourcc(&data[p + 4..p + 8]);
        let mut hdr = 8usize;
        if size == 1 {
            if p + 16 > end {
                break;
            }
            size = be64(&data[p + 8..]);
            hdr = 16;
        } else if size == 0 {
            size = (end - p) as u64;
        }
        if size < hdr as u64 || p + size as usize > end {
            break;
        }
        out.push((name, p + hdr, p + size as usize));
        p += size as usize;
    }
    out
}

fn mp4_find_keframe(data: &[u8], start_secs: f64) -> Option<u64> {
    let top = mp4_children(data, 0, data.len());
    let moov = top.iter().find(|(n, _, _)| n == "moov")?;
    // 遍历每条轨道，取能对上 start 的 sync sample
    let mut best: Option<(f64, u64)> = None;
    for trak in mp4_children(data, moov.1, moov.2).iter().filter(|(n, _, _)| n == "trak") {
        let mdia = match mp4_children(data, trak.1, trak.2).into_iter().find(|(n, _, _)| n == "mdia") {
            Some(x) => x,
            None => continue,
        };
        let mdia_kids = mp4_children(data, mdia.1, mdia.2);
        let mdhd = match mdia_kids.iter().find(|(n, _, _)| n == "mdhd") {
            Some(x) => x,
            None => continue,
        };
        let timescale: u32 = if data[mdhd.1] == 1 { be32(&data[mdhd.1 + 20..]) } else { be32(&data[mdhd.1 + 12..]) };
        if timescale == 0 {
            continue;
        }
        let minf = match mdia_kids.iter().find(|(n, _, _)| n == "minf") {
            Some(x) => x,
            None => continue,
        };
        let stbl = match mp4_children(data, minf.1, minf.2).into_iter().find(|(n, _, _)| n == "stbl") {
            Some(x) => x,
            None => continue,
        };
        let kids = mp4_children(data, stbl.1, stbl.2);
        let find = |nm: &str| kids.iter().find(|(n, _, _)| n == nm);
        let (Some(stts), Some(stsc), Some(stco)) = (find("stts"), find("stsc"), find("stco").or_else(|| find("co64"))) else { continue };
        let is_co64 = find("stco").is_none();
        let stsz = find("stsz");
        let stss = find("stss");

        // sizes
        let mut fixed_size: u32 = 0;
        let mut sizes: Vec<u32> = Vec::new();
        let mut sample_count: usize = 0;
        if let Some(sz) = stsz {
            fixed_size = be32(&data[sz.1 + 4..]);
            sample_count = be32(&data[sz.1 + 8..]) as usize;
            if fixed_size == 0 {
                for i in 0..sample_count {
                    if sz.1 + 12 + i * 4 + 4 > sz.2 {
                        break;
                    }
                    sizes.push(be32(&data[sz.1 + 12 + i * 4..]));
                }
            }
        }
        // sync samples（1-based；无 stss 则全部同步）
        let sync_set: Option<std::collections::HashSet<usize>> = stss.map(|s| {
            let n = be32(&data[s.1 + 4..]) as usize;
            let mut set = std::collections::HashSet::new();
            for i in 0..n {
                if s.1 + 8 + i * 4 + 4 <= s.2 {
                    set.insert(be32(&data[s.1 + 8 + i * 4..]) as usize);
                }
            }
            set
        });
        // stsc
        let stsc_n = be32(&data[stsc.1 + 4..]) as usize;
        let mut stsc_entries = Vec::new();
        for i in 0..stsc_n {
            let o = stsc.1 + 8 + i * 12;
            if o + 12 > stsc.2 {
                break;
            }
            stsc_entries.push((be32(&data[o..]) as usize, be32(&data[o + 4..]) as usize));
        }
        // chunk offsets
        let chunks_n = be32(&data[stco.1 + 4..]) as usize;
        let mut chunk_offsets = Vec::with_capacity(chunks_n);
        for i in 0..chunks_n {
            if is_co64 {
                let o = stco.1 + 8 + i * 8;
                if o + 8 > stco.2 { break; }
                chunk_offsets.push(be64(&data[o..]));
            } else {
                let o = stco.1 + 8 + i * 4;
                if o + 4 > stco.2 { break; }
                chunk_offsets.push(be32(&data[o..]) as u64);
            }
        }
        // stts duration per sample
        let stts_n = be32(&data[stts.1 + 4..]) as usize;
        let mut deltas: Vec<u32> = Vec::new();
        for i in 0..stts_n {
            let o = stts.1 + 8 + i * 8;
            if o + 8 > stts.2 { break; }
            let cnt = be32(&data[o..]) as usize;
            let delta = be32(&data[o + 4..]);
            for _ in 0..cnt {
                if deltas.len() >= sample_count && sample_count > 0 {
                    break;
                }
                deltas.push(delta);
            }
        }
        // walk samples
        let mut sample_idx = 0usize; // 0-based
        let mut t = 0f64;
        for (ci, &chunk_off) in chunk_offsets.iter().enumerate() {
            let chunk_no = ci + 1;
            // 找到当前 chunk 对应的 stsc 条目
            let mut spc = 1usize;
            for (first, n) in &stsc_entries {
                if *first <= chunk_no {
                    spc = *n;
                }
            }
            let mut off = chunk_off;
            for _ in 0..spc {
                if sample_count > 0 && sample_idx >= sample_count {
                    break;
                }
                let size = if fixed_size != 0 { fixed_size } else { *sizes.get(sample_idx).unwrap_or(&0) } as u64;
                let delta = *deltas.get(sample_idx).unwrap_or(&0) as f64;
                let is_sync = sync_set.as_ref().map(|s| s.contains(&(sample_idx + 1))).unwrap_or(true);
                if is_sync {
                    let secs = t / timescale as f64;
                    if secs + 1e-6 >= start_secs {
                        match best {
                            Some((bt, _)) if bt <= secs => {}
                            _ => best = Some((secs, off)),
                        }
                        // 找到第一个 >= start 的关键帧就够用了（按轨道顺序递增）
                        if best.is_some() {
                            break;
                        }
                    }
                }
                off += size;
                t += delta;
                sample_idx += 1;
            }
            if best.is_some() {
                break;
            }
        }
    }
    best.map(|(_, off)| off)
}

fn flv_find_keframe(data: &[u8], start_ms: f64) -> Option<u64> {
    if data.len() < 13 || &data[0..3] != b"FLV" {
        return None;
    }
    let data_offset = be32(&data[5..9]) as usize;
    let mut p = data_offset + 4; // 跳过 PreviousTagSize0
    while p + 11 <= data.len() {
        let tag_type = data[p];
        let size = ((data[p + 1] as usize) << 16) | ((data[p + 2] as usize) << 8) | data[p + 3] as usize;
        let ts = ((data[p + 4] as f64) * 65536.0) + ((data[p + 5] as f64) * 256.0 + data[p + 6] as f64) + ((data[p + 7] as f64) * 16777216.0);
        if tag_type == 9 && p + 11 < data.len() {
            let frame_type = data[p + 11] >> 4;
            if frame_type == 1 && ts + 0.5 >= start_ms {
                return Some(p as u64);
            }
        }
        p += 11 + size + 4;
    }
    None
}

pub async fn serve_media(ctx: &mut Rctx, scope: &ScopeRt) -> Option<OutResp> {
    let (base, fs_path) = fs_path_for(ctx, scope)?;
    let md = std::fs::metadata(&fs_path).ok()?;
    if !md.is_file() {
        return None;
    }
    let path = safe_existing(&base, &fs_path)?;
    let size = md.len();
    if size > 512 * 1024 * 1024 {
        return None;
    }
    let data = std::fs::read(&path).ok()?;
    let start: f64 = crate::vars::query_param(&ctx.args, "start").and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let end: Option<f64> = crate::vars::query_param(&ctx.args, "end").and_then(|s| s.parse().ok());
    let mtime = md.modified().unwrap_or(UNIX_EPOCH);

    if scope.mp4 && !scope.flv {
        let off = if start > 0.0 { mp4_find_keframe(&data, start).unwrap_or(0) } else { 0 };
        let total = data.len() as u64;
        let is_ranged = start > 0.0 || end.is_some();
        let mut r = OutResp::empty(if is_ranged { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK });
        r.set_header("Content-Type", "video/mp4");
        r.set_header("Accept-Ranges", "bytes");
        r.set_header("Last-Modified", &util::http_date(mtime));
        if scope.etag {
            r.set_header("ETag", &make_etag(mtime, total));
        }
        if is_ranged && off > 0 {
            let end_c = (end.unwrap_or(total as f64 / 1.0)).ceil() as u64;
            let e = end_c.clamp(off + 1, total);
            r.set_header("Content-Range", &format!("bytes {}-{}/{}", off, e - 1, total));
            r.set_header("Content-Length", &(e - off).to_string());
            r.body = Payload::Full(Bytes::copy_from_slice(&data[off as usize..e as usize]));
        } else {
            r.set_header("Content-Length", &total.to_string());
            r.body = Payload::Full(Bytes::from(data));
        }
        return Some(r);
    }

    if scope.flv {
        let off = if start > 0.0 { flv_find_keframe(&data, start).unwrap_or(0) } else { 0 };
        let total = data.len() as u64;
        let mut r = OutResp::empty(StatusCode::OK);
        r.set_header("Content-Type", "video/x-flv");
        r.set_header("Accept-Ranges", "bytes");
        r.set_header("Last-Modified", &util::http_date(mtime));
        if start > 0.0 && off > 0 {
            r.status = StatusCode::PARTIAL_CONTENT;
            r.set_header("Content-Range", &format!("bytes {}-{}/{}", off, total - 1, total));
            r.set_header("Content-Length", &(total - off).to_string());
            r.body = Payload::Full(Bytes::copy_from_slice(&data[off as usize..]));
        } else {
            r.set_header("Content-Length", &total.to_string());
            r.body = Payload::Full(Bytes::from(data));
        }
        return Some(r);
    }
    None
}

// ---------------------------------------------------------------------------
// WebDAV：PUT / DELETE / MKCOL / COPY / MOVE / PROPFIND / OPTIONS
// ---------------------------------------------------------------------------

fn dav_fs_path(ctx: &Rctx, scope: &ScopeRt) -> Option<(PathBuf, PathBuf)> {
    fs_path_for(ctx, scope)
}

fn uri_to_fs(base: &Path, uri_path: &str) -> Option<PathBuf> {
    let norm = util::normalize_uri_path(uri_path)?;
    Some(base.join(norm.trim_start_matches('/')))
}

fn parse_destination(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let path = if let Some(rest) = s.strip_prefix("http://").or_else(|| s.strip_prefix("https://")) {
        match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        }
    } else if s.starts_with('/') {
        s
    } else {
        return None;
    };
    let path = path.split('?').next().unwrap_or(path);
    util::url_decode(path)
}

fn copy_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    let md = std::fs::metadata(src)?;
    if md.is_dir() {
        std::fs::create_dir_all(dst)?;
        for e in std::fs::read_dir(src)? {
            let e = e?;
            copy_recursive(&e.path(), &dst.join(e.file_name()))?;
        }
    } else {
        if let Some(p) = dst.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::copy(src, dst)?;
    }
    Ok(())
}

fn remove_any(p: &Path) -> std::io::Result<()> {
    let md = std::fs::symlink_metadata(p)?;
    if md.is_dir() {
        std::fs::remove_dir_all(p)
    } else {
        std::fs::remove_file(p)
    }
}

pub async fn handle_dav(ctx: &mut Rctx, scope: &ScopeRt) -> OutResp {
    let method = ctx.method.as_str().to_string();
    if method == "OPTIONS" {
        let mut r = OutResp::empty(StatusCode::OK);
        let mut allow: Vec<String> = vec!["OPTIONS".into(), "GET".into(), "HEAD".into()];
        allow.extend(scope.dav_methods.iter().cloned());
        if scope.dav_methods.iter().any(|m| m == "PROPFIND") {
            allow.push("PROPFIND".into());
        }
        r.set_header("DAV", "1,2");
        r.set_header("Allow", &allow.join(", "));
        return r;
    }
    if matches!(method.as_str(), "PUT" | "DELETE" | "MKCOL" | "MOVE" | "COPY") {
        ctx.rt.files.clear();
    }
    let Some((base, fs_path)) = dav_fs_path(ctx, scope) else {
        return OutResp::error(StatusCode::NOT_FOUND);
    };
    // 目标必须落在 base 内（对不存在的路径用最近存在的父目录校验）
    let check_base = |p: &Path| -> bool {
        let canon_base = base.canonicalize().unwrap_or_else(|_| base.to_path_buf());
        let mut probe = p.to_path_buf();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        while !probe.exists() {
            match probe.file_name() {
                Some(n) => {
                    tail.push(n.to_os_string());
                    if !probe.pop() {
                        return false;
                    }
                }
                None => return false,
            }
        }
        match probe.canonicalize() {
            Ok(c) => {
                if !c.starts_with(&canon_base) {
                    return false;
                }
                let _ = tail;
                true
            }
            Err(_) => false,
        }
    };
    if !check_base(&fs_path) {
        return OutResp::error(StatusCode::FORBIDDEN);
    }

    match method.as_str() {
        "PUT" => {
            let limit = if scope.client_max_body_size == 0 { u64::MAX } else { scope.client_max_body_size };
            let body = match ctx.take_body(limit).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let existed = fs_path.is_file();
            if !scope.create_full_put_path {
                if let Some(parent) = fs_path.parent() {
                    if !parent.exists() {
                        return OutResp::error(StatusCode::CONFLICT);
                    }
                }
            } else {
                let parent = fs_path.parent().unwrap_or(&base);
                if !parent.starts_with(&base) && !parent.canonicalize().map(|c| c.starts_with(base.canonicalize().unwrap_or_else(|_| base.clone()))).unwrap_or(false) {
                    return OutResp::error(StatusCode::FORBIDDEN);
                }
                if let Err(e) = std::fs::create_dir_all(parent) {
                    return OutResp::text(StatusCode::INTERNAL_SERVER_ERROR, "text/plain", format!("mkcol failed: {e}"));
                }
            }
            if fs_path.is_dir() {
                return OutResp::error(StatusCode::METHOD_NOT_ALLOWED);
            }
            match std::fs::write(&fs_path, &body) {
                Ok(()) => {
                    let mut r = OutResp::empty(if existed { StatusCode::NO_CONTENT } else { StatusCode::CREATED });
                    if !existed {
                        r.set_header("Location", &ctx.raw_path);
                    }
                    r
                }
                Err(e) => OutResp::text(StatusCode::INTERNAL_SERVER_ERROR, "text/plain", format!("write failed: {e}")),
            }
        }
        "DELETE" => {
            if fs_path == base || !fs_path.exists() {
                return OutResp::error(StatusCode::NOT_FOUND);
            }
            match remove_any(&fs_path) {
                Ok(()) => OutResp::empty(StatusCode::NO_CONTENT),
                Err(e) => OutResp::text(StatusCode::INTERNAL_SERVER_ERROR, "text/plain", format!("delete failed: {e}")),
            }
        }
        "MKCOL" => {
            // 请求体必须为空
            let body = match ctx.take_body(1024).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            if !body.is_empty() {
                return OutResp::error(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            if fs_path.exists() {
                return OutResp::error(StatusCode::METHOD_NOT_ALLOWED);
            }
            if let Some(parent) = fs_path.parent() {
                if !parent.is_dir() {
                    return OutResp::error(StatusCode::CONFLICT);
                }
            }
            match std::fs::create_dir(&fs_path) {
                Ok(()) => OutResp::empty(StatusCode::CREATED),
                Err(_) => OutResp::error(StatusCode::CONFLICT),
            }
        }
        "COPY" | "MOVE" => {
            let Some(dest_raw) = ctx.headers.get("destination").and_then(|v| v.to_str().ok()).map(|s| s.to_string()) else {
                return OutResp::error(StatusCode::BAD_REQUEST);
            };
            let Some(dest_uri) = parse_destination(&dest_raw) else {
                return OutResp::error(StatusCode::BAD_REQUEST);
            };
            let Some(dest_path) = uri_to_fs(&base, &dest_uri) else {
                return OutResp::error(StatusCode::BAD_REQUEST);
            };
            if !check_base(&dest_path) {
                return OutResp::error(StatusCode::FORBIDDEN);
            }
            if !fs_path.exists() {
                return OutResp::error(StatusCode::NOT_FOUND);
            }
            let dest_canon = {
                let canon_base = base.canonicalize().unwrap_or_else(|_| base.clone());
                // 同路径检测：源存在已 canonicalize
                fs_path.canonicalize().ok().map(|s| (s, canon_base))
            };
            if let Some((src_c, _)) = &dest_canon {
                let dest_c = if dest_path.exists() {
                    dest_path.canonicalize().ok()
                } else {
                    dest_path.parent().and_then(|p| p.canonicalize().ok()).map(|p| p.join(dest_path.file_name().unwrap_or_default()))
                };
                if dest_c.as_ref() == Some(src_c) {
                    return OutResp::error(StatusCode::FORBIDDEN);
                }
            }
            let overwrite = !ctx.headers.get("overwrite").and_then(|v| v.to_str().ok()).map(|v| v.eq_ignore_ascii_case("F")).unwrap_or(false);
            let existed = dest_path.exists();
            if existed && !overwrite {
                return OutResp::error(StatusCode::PRECONDITION_FAILED);
            }
            if existed && remove_any(&dest_path).is_err() {
                return OutResp::error(StatusCode::INTERNAL_SERVER_ERROR);
            }
            // Depth: 对集合 COPY/MOVE，Depth: 0 只复制/移动目录本身（MOVE 直接 rename 相当于整棵树）
            let depth_zero = ctx.headers.get("depth").and_then(|v| v.to_str().ok()).map(|v| v.trim() == "0").unwrap_or(false);
            let res: std::io::Result<()> = if method == "MOVE" {
                let same_fs = {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        match (std::fs::metadata(&fs_path), std::fs::metadata(fs_path.parent().unwrap_or(&base))) {
                            (Ok(a), Ok(b)) => a.dev() == b.dev(),
                            _ => true,
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        true
                    }
                };
                if depth_zero && fs_path.is_dir() {
                    // 只搬空壳
                    std::fs::create_dir_all(&dest_path).and_then(|_| std::fs::remove_dir(&fs_path))
                } else if same_fs {
                    if let Some(parent) = dest_path.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    std::fs::rename(&fs_path, &dest_path)
                } else {
                    copy_recursive(&fs_path, &dest_path).and_then(|_| remove_any(&fs_path))
                }
            } else if depth_zero && fs_path.is_dir() {
                std::fs::create_dir_all(&dest_path)
            } else {
                copy_recursive(&fs_path, &dest_path)
            };
            match res {
                Ok(()) => {
                    let mut r = OutResp::empty(if existed { StatusCode::NO_CONTENT } else { StatusCode::CREATED });
                    if !existed {
                        r.set_header("Location", &dest_uri);
                    }
                    r
                }
                Err(e) => OutResp::text(StatusCode::INTERNAL_SERVER_ERROR, "text/plain", format!("dav failed: {e}")),
            }
        }
        "PROPFIND" => {
            if !fs_path.exists() {
                return OutResp::error(StatusCode::NOT_FOUND);
            }
            let depth = ctx.headers.get("depth").and_then(|v| v.to_str().ok()).unwrap_or("1").trim().to_string();
            let href_base = if ctx.uri_path.ends_with('/') { ctx.uri_path.clone() } else { format!("{}/", ctx.uri_path) };
            let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n");
            let mut add = |fs: &Path, href: &str| {
                if let Ok(md) = std::fs::metadata(fs) {
                    let is_dir = md.is_dir();
                    let mtime = md.modified().ok().map(util::http_date).unwrap_or_default();
                    xml.push_str("  <D:response>\n");
                    xml.push_str(&format!("    <D:href>{}</D:href>\n", util::xml_escape(href)));
                    xml.push_str("    <D:propstat>\n      <D:prop>\n");
                    xml.push_str(if is_dir { "        <D:resourcetype><D:collection/></D:resourcetype>\n" } else { "        <D:resourcetype/>\n" });
                    if !is_dir {
                        xml.push_str(&format!("        <D:getcontentlength>{}</D:getcontentlength>\n", md.len()));
                    }
                    xml.push_str(&format!("        <D:getlastmodified>{mtime}</D:getlastmodified>\n"));
                    xml.push_str("      </D:prop>\n      <D:status>HTTP/1.1 200 OK</D:status>\n    </D:propstat>\n  </D:response>\n");
                }
            };
            add(&fs_path, &href_base);
            if depth != "0" && fs_path.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&fs_path) {
                    for e in rd.flatten() {
                        let name = e.file_name().to_string_lossy().to_string();
                        let child_fs = e.path();
                        let is_dir = e.metadata().map(|m| m.is_dir()).unwrap_or(false);
                        let href = format!("{}{}{}", href_base, util::url_encode(&name), if is_dir { "/" } else { "" });
                        add(&child_fs, &href);
                    }
                }
            }
            xml.push_str("</D:multistatus>\n");
            OutResp::text(StatusCode::MULTI_STATUS, "application/xml; charset=utf-8", xml)
        }
        _ => OutResp::error(StatusCode::METHOD_NOT_ALLOWED),
    }
}
