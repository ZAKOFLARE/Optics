//! 自研 HTTP/1.x 服务端：直接基于 tokio AsyncRead/AsyncWrite 读写，不经过 hyper。
//! 支持 keep-alive、Content-Length / chunked 请求体流、Expect: 100-continue、
//! 响应 Full/Stream(chunked) 输出、WebSocket 101 升级交接。

use crate::resp::{BodyFrame, BoxError, OutResp, Payload, RespBody};
use crate::router::{self, ConnInfo};
use crate::state::App;
use crate::util;
use bytes::{Buf, Bytes, BytesMut};
use futures_util::StreamExt;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::request::Parts;
use http::{Method, StatusCode, Uri, Version};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{oneshot, Mutex};

/// 升级交接：连接循环写完 101 后，把底层流 + 已读缓冲交给等待方（WebSocket 用）
pub struct Upgraded {
    pub io: Box<dyn AsyncReadWrite>,
    pub leftover: Bytes,
}

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

#[derive(Clone)]
pub struct UpgradeHandle {
    rx: Arc<std::sync::Mutex<Option<oneshot::Receiver<Upgraded>>>>,
}

impl UpgradeHandle {
    pub fn new(rx: oneshot::Receiver<Upgraded>) -> Self {
        Self { rx: Arc::new(std::sync::Mutex::new(Some(rx))) }
    }
    pub async fn wait(self) -> Result<Upgraded, ()> {
        let rx = self.rx.lock().ok().and_then(|mut g| g.take()).ok_or(())?;
        rx.await.map_err(|_| ())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyMode {
    None,
    Length(u64),
    Chunked,
}

struct H1Read<Io> {
    rd: ReadHalf<Io>,
    buf: BytesMut,
    eof: bool,
}

impl<Io: AsyncRead + Unpin> H1Read<Io> {
    fn new(rd: ReadHalf<Io>) -> Self {
        Self { rd, buf: BytesMut::with_capacity(8 * 1024), eof: false }
    }

    async fn read_more(&mut self) -> io::Result<usize> {
        let n = self.rd.read_buf(&mut self.buf).await?;
        if n == 0 {
            self.eof = true;
        }
        Ok(n)
    }

    /// 读一个完整请求头（不含 \r\n\r\n）。返回 None 表示连接开始处干净 EOF。
    async fn read_head(&mut self, max: usize) -> Result<Option<BytesMut>, ParseErr> {
        loop {
            if let Some(pos) = find_crlf2(&self.buf) {
                let mut head = self.buf.split_to(pos);
                self.buf.advance(4);
                // 归还多余容量避免长期占用
                if head.capacity() > 64 * 1024 {
                    head = BytesMut::from(&head[..]);
                }
                return Ok(Some(head));
            }
            if self.buf.len() > max {
                return Err(ParseErr::TooLarge);
            }
            if self.eof {
                return if self.buf.is_empty() { Ok(None) } else { Err(ParseErr::Incomplete) };
            }
            match self.read_more().await {
                Ok(0) => continue,
                Ok(_) => {}
                Err(_) => return Err(ParseErr::Io),
            }
        }
    }

    fn take_buf(&mut self, max: usize) -> Option<Bytes> {
        if self.buf.is_empty() {
            return None;
        }
        let n = self.buf.len().min(max);
        Some(self.buf.split_to(n).freeze())
    }

    async fn read_chunk(&mut self, max: usize) -> io::Result<Option<Bytes>> {
        loop {
            if let Some(b) = self.take_buf(max) {
                return Ok(Some(b));
            }
            if self.eof {
                return Ok(None);
            }
            let _ = self.read_more().await?;
        }
    }

    async fn read_line(&mut self, max: usize) -> io::Result<Option<Bytes>> {
        loop {
            if let Some(pos) = find_crlf(&self.buf) {
                let mut line = self.buf.split_to(pos).freeze();
                self.buf.advance(2);
                // 避免 capacity 长期异常
                if line.len() > max {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
                }
                if line.is_empty() {
                    line = Bytes::new();
                }
                return Ok(Some(line));
            }
            if self.buf.len() > max {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
            }
            if self.eof {
                return Ok(None);
            }
            if self.read_more().await? == 0 {
                return Ok(None);
            }
        }
    }
}

enum ParseErr {
    Io,
    TooLarge,
    Incomplete,
    Bad,
}

fn find_crlf2(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(b: &[u8]) -> Option<usize> {
    b.windows(2).position(|w| w == b"\r\n")
}

struct ReqMeta {
    method_is_head: bool,
    version: Version,
    keep_alive: bool,
    upgrade: bool,
}

fn resp_has_close(h: &HeaderMap) -> bool {
    let mut it = h.get_all(header::CONNECTION).iter();
    it.any(|v| {
        v.to_str()
            .map(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")))
            .unwrap_or(false)
    })
}

fn parse_head(head: &[u8]) -> Result<(Parts, ReqMeta, BodyMode, bool), ParseErr> {
    let text = std::str::from_utf8(head).map_err(|_| ParseErr::Bad)?;
    let mut lines = text.split("\r\n");
    let first = lines.next().ok_or(ParseErr::Bad)?;
    let mut it = first.split(' ');
    let m = it.next().ok_or(ParseErr::Bad)?;
    let target = it.next().ok_or(ParseErr::Bad)?;
    let ver = it.next().ok_or(ParseErr::Bad)?;
    if it.next().is_some() {
        return Err(ParseErr::Bad);
    }
    let method = Method::from_bytes(m.as_bytes()).map_err(|_| ParseErr::Bad)?;
    let version = match ver {
        "HTTP/1.1" => Version::HTTP_11,
        "HTTP/1.0" => Version::HTTP_10,
        _ => return Err(ParseErr::Bad),
    };
    let uri: Uri = target.parse().map_err(|_| ParseErr::Bad)?;

    let mut headers = HeaderMap::with_capacity(24);
    let mut conn_close = false;
    let mut conn_keep_alive = false;
    let mut conn_upgrade = false;
    let mut te_chunked = false;
    let mut te_other = false;
    let mut expect_continue = false;
    let mut content_length: Option<u64> = None;
    let mut cl_conflict = false;
    let mut hdr_count = 0usize;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        hdr_count += 1;
        if hdr_count > 128 {
            return Err(ParseErr::Bad);
        }
        let (k, v) = line.split_once(':').ok_or(ParseErr::Bad)?;
        let kn = HeaderName::from_bytes(k.as_bytes()).map_err(|_| ParseErr::Bad)?;
        let v = v.trim();
        let hv = HeaderValue::from_str(v).map_err(|_| ParseErr::Bad)?;
        match kn.as_str() {
            "connection" => {
                for t in v.split(',') {
                    let t = t.trim();
                    if t.eq_ignore_ascii_case("close") {
                        conn_close = true;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        conn_keep_alive = true;
                    } else if t.eq_ignore_ascii_case("upgrade") {
                        conn_upgrade = true;
                    }
                }
            }
            "transfer-encoding" => {
                for t in v.split(',') {
                    let t = t.trim();
                    if t.eq_ignore_ascii_case("chunked") {
                        te_chunked = true;
                    } else if !t.is_empty() && !t.eq_ignore_ascii_case("identity") {
                        te_other = true;
                    }
                }
            }
            "content-length" => {
                if let Ok(n) = v.parse::<u64>() {
                    match content_length {
                        Some(prev) if prev != n => cl_conflict = true,
                        _ => content_length = Some(n),
                    }
                } else {
                    return Err(ParseErr::Bad);
                }
            }
            "expect" if v.eq_ignore_ascii_case("100-continue") => expect_continue = true,
            _ => {}
        }
        headers.append(kn, hv);
    }
    if cl_conflict || te_other {
        return Err(ParseErr::Bad);
    }
    let body_mode = if te_chunked {
        BodyMode::Chunked
    } else {
        match content_length {
            Some(n) if n > 0 => BodyMode::Length(n),
            _ => BodyMode::None,
        }
    };
    // 同时带 TE 和 CL 属于走私特征：按 TE 处理并强制关闭连接
    let smuggled = te_chunked && content_length.is_some();
    let keep_alive = match version {
        Version::HTTP_11 => !conn_close && !smuggled,
        Version::HTTP_10 => conn_keep_alive && !conn_close,
        _ => false,
    };
    let upgrade = conn_upgrade && headers.contains_key(header::UPGRADE);

    let mut req = http::Request::builder()
        .method(method)
        .uri(uri)
        .version(version)
        .body(())
        .map_err(|_| ParseErr::Bad)?;
    *req.headers_mut() = headers;
    let (parts, _) = req.into_parts();

    let meta = ReqMeta { method_is_head: parts.method == Method::HEAD, version: parts.version, keep_alive, upgrade };
    Ok((parts, meta, body_mode, expect_continue))
}

/// 从共享读端构造请求体流（按 Content-Length / chunked 解码）
enum BodySt {
    Length(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers,
    Done,
}

struct BodySharedIo<Io> {
    shared: Arc<Mutex<Option<H1Read<Io>>>>,
    st: BodySt,
    done: Arc<AtomicBool>,
}

fn make_body_stream<Io>(shared: Arc<Mutex<Option<H1Read<Io>>>>, mode: BodyMode, done: Arc<AtomicBool>) -> RespBody
where
    Io: AsyncRead + Unpin + Send + 'static,
{
    let s = BodySharedIo {
        shared,
        st: match mode {
            BodyMode::Length(n) => BodySt::Length(n),
            BodyMode::Chunked => BodySt::ChunkSize,
            BodyMode::None => BodySt::Done,
        },
        done,
    };
    let st = futures_util::stream::unfold(s, |mut s| async move {
        loop {
            match s.st {
                BodySt::Done => {
                    s.done.store(true, Ordering::Relaxed);
                    return None;
                }
                BodySt::Length(rem) => {
                    if rem == 0 {
                        s.st = BodySt::Done;
                        continue;
                    }
                    let take = rem.min(16 * 1024) as usize;
                    let res = {
                        let mut g = s.shared.lock().await;
                        match g.as_mut() {
                            Some(r) => r.read_chunk(take).await,
                            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader gone")),
                        }
                    };
                    match res {
                        Ok(Some(b)) => {
                            let n = b.len() as u64;
                            s.st = BodySt::Length(rem - n);
                            return Some((Ok(BodyFrame::Data(b)), s));
                        }
                        Ok(None) => {
                            s.st = BodySt::Done;
                            s.done.store(true, Ordering::Relaxed);
                            return Some((Err(err_box("请求体提前结束")), s));
                        }
                        Err(e) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box(e.to_string())), s));
                        }
                    }
                }
                BodySt::ChunkSize => {
                    let res = {
                        let mut g = s.shared.lock().await;
                        match g.as_mut() {
                            Some(r) => r.read_line(1024).await,
                            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader gone")),
                        }
                    };
                    match res {
                        Ok(Some(line)) => {
                            let ls = String::from_utf8_lossy(&line);
                            let szs = ls.split(';').next().unwrap_or("").trim();
                            match u64::from_str_radix(szs, 16) {
                                Ok(0) => s.st = BodySt::Trailers,
                                Ok(n) => s.st = BodySt::ChunkData(n),
                                Err(_) => {
                                    s.st = BodySt::Done;
                                    return Some((Err(err_box("chunked 长度非法")), s));
                                }
                            }
                        }
                        Ok(None) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box("chunked 请求体提前结束")), s));
                        }
                        Err(e) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box(e.to_string())), s));
                        }
                    }
                }
                BodySt::ChunkData(rem) => {
                    if rem == 0 {
                        s.st = BodySt::ChunkEnd;
                        continue;
                    }
                    let take = rem.min(16 * 1024) as usize;
                    let res = {
                        let mut g = s.shared.lock().await;
                        match g.as_mut() {
                            Some(r) => r.read_chunk(take).await,
                            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader gone")),
                        }
                    };
                    match res {
                        Ok(Some(b)) => {
                            let n = b.len() as u64;
                            s.st = BodySt::ChunkData(rem - n);
                            return Some((Ok(BodyFrame::Data(b)), s));
                        }
                        Ok(None) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box("chunked 数据不完整")), s));
                        }
                        Err(e) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box(e.to_string())), s));
                        }
                    }
                }
                BodySt::ChunkEnd => {
                    let res = {
                        let mut g = s.shared.lock().await;
                        match g.as_mut() {
                            Some(r) => r.read_line(2).await,
                            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader gone")),
                        }
                    };
                    match res {
                        Ok(Some(l)) if l.is_empty() => s.st = BodySt::ChunkSize,
                        Ok(Some(_)) | Ok(None) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box("chunked 结尾 CRLF 缺失")), s));
                        }
                        Err(e) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box(e.to_string())), s));
                        }
                    }
                }
                BodySt::Trailers => {
                    let res = {
                        let mut g = s.shared.lock().await;
                        match g.as_mut() {
                            Some(r) => r.read_line(8 * 1024).await,
                            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader gone")),
                        }
                    };
                    match res {
                        Ok(Some(l)) if l.is_empty() => s.st = BodySt::Done,
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => {
                            s.st = BodySt::Done;
                            return Some((Err(err_box("chunked trailer 不完整")), s));
                        }
                    }
                }
            }
        }
    });
    Box::pin(st)
}

fn err_box(msg: impl Into<String>) -> BoxError {
    Box::new(io::Error::new(io::ErrorKind::InvalidData, msg.into()))
}

/// 缓存的 Date 头（每线程每秒格式化一次，无锁争用）
fn cached_date() -> String {
    thread_local! {
        static CACHE: std::cell::RefCell<(u64, String)> = const { std::cell::RefCell::new((0, String::new())) };
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    CACHE.with(|c| {
        let mut c = c.borrow_mut();
        if c.0 != now {
            c.0 = now;
            c.1 = util::http_date(SystemTime::now());
        }
        c.1.clone()
    })
}

fn write_head(buf: &mut Vec<u8>, status: StatusCode, headers: &HeaderMap, extra: &[(&str, &str)]) {
    buf.clear();
    let reason = status.canonical_reason().unwrap_or("Unknown");
    buf.extend_from_slice(b"HTTP/1.1 ");
    buf.extend_from_slice(status.as_str().as_bytes());
    buf.push(b' ');
    buf.extend_from_slice(reason.as_bytes());
    buf.extend_from_slice(b"\r\n");
    let mut has_date = false;
    for (k, v) in headers.iter() {
        let kn = k.as_str();
        if kn == "date" {
            has_date = true;
        }
        buf.extend_from_slice(kn.as_bytes());
        buf.extend_from_slice(b": ");
        for chunk in v.as_bytes().split(|b| *b == b'\r' || *b == b'\n') {
            if !chunk.is_empty() {
                buf.extend_from_slice(chunk);
            }
        }
        buf.extend_from_slice(b"\r\n");
    }
    if !has_date {
        buf.extend_from_slice(b"Date: ");
        buf.extend_from_slice(cached_date().as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    for (k, v) in extra {
        buf.extend_from_slice(k.as_bytes());
        buf.extend_from_slice(b": ");
        buf.extend_from_slice(v.as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    buf.extend_from_slice(b"\r\n");
}

fn no_body_status(st: u16) -> bool {
    st == 204 || st == 304 || (100..200).contains(&st)
}

/// 写完整响应；返回是否保持连接
async fn write_response<Io>(
    wr: &mut WriteHalf<Io>,
    version: Version,
    req_keep_alive: bool,
    method_is_head: bool,
    resp: OutResp,
    scratch: &mut Vec<u8>,
) -> io::Result<bool>
where
    Io: AsyncWrite + Unpin + Send,
{
    let status = resp.status;
    let st = status.as_u16();
    let head = method_is_head;
    let no_body = no_body_status(st);
    let mut headers = resp.headers;
    let close_by_resp = resp_has_close(&headers);
    let upgrade_resp = st == 101;

    // 决定连接去留
    let mut keep = req_keep_alive && !close_by_resp;
    if upgrade_resp {
        keep = false;
    }

    // 逐跳头由连接层重写
    headers.remove(header::CONNECTION);
    headers.remove(header::TRANSFER_ENCODING);

    let mut chunked = false;

    match &resp.body {
        Payload::Full(b) => {
            if !no_body {
                if !head || !headers.contains_key(header::CONTENT_LENGTH) {
                    if let Ok(v) = HeaderValue::from_str(&b.len().to_string()) {
                        headers.insert(header::CONTENT_LENGTH, v);
                    }
                }
            } else {
                headers.remove(header::CONTENT_LENGTH);
            }
        }
        Payload::Stream(_) => {
            if no_body || head {
                headers.remove(header::CONTENT_LENGTH);
            } else {
                if headers.get(header::CONTENT_LENGTH).is_none() && version == Version::HTTP_11 {
                    chunked = true;
                    headers.insert(header::TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
                } else if headers.get(header::CONTENT_LENGTH).is_none() {
                    // HTTP/1.0 且长度未知：以关闭连接界定 body
                    keep = false;
                }
            }
        }
    }

    let mut extra: Vec<(&str, &str)> = Vec::with_capacity(2);
    if !upgrade_resp {
        if keep {
            if version == Version::HTTP_10 {
                extra.push(("Connection", "keep-alive"));
            }
        } else {
            extra.push(("Connection", "close"));
        }
    }
    if upgrade_resp {
        // 升级响应保留上游给的 Connection/Upgrade，缺失时补默认
    }

    let send_body = !no_body && !head;
    match resp.body {
        Payload::Full(b) => {
            write_head(scratch, status, &headers, &extra);
            if send_body && !b.is_empty() {
                if scratch.len() + b.len() <= 64 * 1024 {
                    scratch.extend_from_slice(&b);
                    wr.write_all(scratch).await?;
                } else {
                    wr.write_all(scratch).await?;
                    wr.write_all(&b).await?;
                }
            } else {
                wr.write_all(scratch).await?;
            }
            wr.flush().await?;
        }
        Payload::Stream(mut body) => {
            write_head(scratch, status, &headers, &extra);
            wr.write_all(scratch).await?;
            if send_body {
                if chunked {
                    while let Some(item) = body.next().await {
                        match item {
                            Ok(BodyFrame::Data(d)) => {
                                if d.is_empty() {
                                    continue;
                                }
                                scratch.clear();
                                scratch.extend_from_slice(format!("{:x}\r\n", d.len()).as_bytes());
                                if d.len() <= 32 * 1024 {
                                    scratch.extend_from_slice(&d);
                                    scratch.extend_from_slice(b"\r\n");
                                    wr.write_all(scratch).await?;
                                } else {
                                    wr.write_all(scratch).await?;
                                    wr.write_all(&d).await?;
                                    wr.write_all(b"\r\n").await?;
                                }
                            }
                            Ok(BodyFrame::Trailers(t)) => {
                                scratch.clear();
                                scratch.extend_from_slice(b"0\r\n");
                                for (k, v) in t.iter() {
                                    scratch.extend_from_slice(k.as_str().as_bytes());
                                    scratch.extend_from_slice(b": ");
                                    scratch.extend_from_slice(v.as_bytes());
                                    scratch.extend_from_slice(b"\r\n");
                                }
                                scratch.extend_from_slice(b"\r\n");
                                wr.write_all(scratch).await?;
                                wr.flush().await?;
                                return Ok(false);
                            }
                            Err(_) => {
                                // body 中途出错：不能继续复用连接
                                return Ok(false);
                            }
                        }
                    }
                    wr.write_all(b"0\r\n\r\n").await?;
                } else {
                    while let Some(item) = body.next().await {
                        match item {
                            Ok(BodyFrame::Data(d)) => {
                                if !d.is_empty() {
                                    wr.write_all(&d).await?;
                                }
                            }
                            Ok(BodyFrame::Trailers(_)) => {}
                            Err(_) => {
                                wr.flush().await.ok();
                                return Ok(false);
                            }
                        }
                    }
                }
            }
            wr.flush().await?;
        }
    }
    Ok(keep)
}

async fn simple_error<W: AsyncWrite + Unpin>(wr: &mut W, status: u16, reason: &str) {
    let s = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    let _ = wr.write_all(s.as_bytes()).await;
    let _ = wr.flush().await;
}

/// HTTP/1.x 连接主循环
pub async fn serve_h1<Io>(app: Arc<App>, conn: ConnInfo, io: Io)
where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (rd, mut wr) = tokio::io::split(io);
    let mut reader_opt: Option<H1Read<Io>> = Some(H1Read::new(rd));
    let mut scratch: Vec<u8> = Vec::with_capacity(8192);

    loop {
        let hdr_timeout = Duration::from_secs(app.runtime().cfg.server.client_header_timeout_secs.max(1));
        let head_res = {
            let r = reader_opt.as_mut().expect("reader present");
            match tokio::time::timeout(hdr_timeout, r.read_head(64 * 1024)).await {
                Ok(v) => v,
                Err(_) => break,
            }
        };
        let head = match head_res {
            Ok(Some(h)) => h,
            Ok(None) => break,
            Err(ParseErr::TooLarge) => {
                simple_error(&mut wr, 431, "Request Header Fields Too Large").await;
                break;
            }
            Err(ParseErr::Incomplete) => break,
            Err(ParseErr::Bad) => {
                simple_error(&mut wr, 400, "Bad Request").await;
                break;
            }
            Err(ParseErr::Io) => break,
        };

        let (mut parts, meta, body_mode, expect_continue) = match parse_head(&head) {
            Ok(v) => v,
            Err(_) => {
                simple_error(&mut wr, 400, "Bad Request").await;
                break;
            }
        };

        // 升级句柄（WebSocket）
        let mut upgrade_tx: Option<oneshot::Sender<Upgraded>> = None;
        if meta.upgrade {
            let (tx, rx) = oneshot::channel();
            parts.extensions.insert(UpgradeHandle::new(rx));
            upgrade_tx = Some(tx);
        }

        if expect_continue
            && body_mode != BodyMode::None
            && (wr.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err() || wr.flush().await.is_err())
        {
            break;
        }

        // 请求体：无体请求走零共享快速路径；有体请求把读端放进共享槽交给流
        let mut body_shared: Option<Arc<Mutex<Option<H1Read<Io>>>>> = None;
        let mut body_done: Option<Arc<AtomicBool>> = None;
        let body: RespBody = match body_mode {
            BodyMode::None => crate::resp::empty_body(),
            _ => {
                let r = reader_opt.take().expect("reader present");
                let slot = Arc::new(Mutex::new(Some(r)));
                let done = Arc::new(AtomicBool::new(false));
                let b = make_body_stream(slot.clone(), body_mode, done.clone());
                body_shared = Some(slot);
                body_done = Some(done);
                b
            }
        };

        let rt = app.runtime();
        let resp = router::handle_http(app.clone(), rt, conn.clone(), parts, body).await;

        // 收回读端
        let mut body_consumed = true;
        if let Some(slot) = &body_shared {
            let mut g = slot.lock().await;
            if let Some(r) = g.take() {
                reader_opt = Some(r);
            }
            body_consumed = body_done.as_ref().map(|d| d.load(Ordering::Relaxed)).unwrap_or(false);
        }

        // 101 升级：写完响应头后把底层流交接出去
        if resp.status == StatusCode::SWITCHING_PROTOCOLS {
            let mut headers = resp.headers.clone();
            let extra_conn = if headers.contains_key(header::CONNECTION) { None } else { Some(("Connection", "Upgrade")) };
            let extra: Vec<(&str, &str)> = extra_conn.into_iter().collect();
            write_head(&mut scratch, resp.status, &headers, &extra);
            let _ = headers.remove(header::TRANSFER_ENCODING);
            if wr.write_all(&scratch).await.is_err() || wr.flush().await.is_err() {
                return;
            }
            if let (Some(tx), Some(r)) = (upgrade_tx.take(), reader_opt.take()) {
                let H1Read { rd, buf, .. } = r;
                let leftover = buf.freeze();
                let io = rd.unsplit(wr);
                let _ = tx.send(Upgraded { io: Box::new(io), leftover });
            }
            return;
        }

        let req_keep = meta.keep_alive && body_consumed;
        match write_response(&mut wr, meta.version, req_keep, meta.method_is_head, resp, &mut scratch).await {
            Ok(true) => continue,
            Ok(false) => break,
            Err(_) => break,
        }
    }
}
