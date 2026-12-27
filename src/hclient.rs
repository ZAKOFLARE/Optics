//! 上游 HTTP 客户端：自研 HTTP/1.1 连接池 + h2 crate 的 HTTP/2(h2c/h2/gRPC)。
//! 不依赖 hyper；响应体以自定义帧流（Data/Trailers）返回，可流式透传。

use crate::proxy::{dial_stream, ClientKey, ConnStream};
use crate::resp::{frame_stream, BodyFrame, BoxError, Payload, RespBody};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::{StreamExt};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode, Uri, Version};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub enum ReqBody {
    Buffered(Bytes),
    Stream,
}

pub struct UpResp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Payload,
}

pub enum UpErr {
    Timeout(String),
    Other(String),
}

impl UpErr {
    pub fn is_timeout(&self) -> bool {
        matches!(self, UpErr::Timeout(_))
    }
    pub fn msg(&self) -> String {
        match self {
            UpErr::Timeout(s) | UpErr::Other(s) => s.clone(),
        }
    }
}

fn other(msg: impl Into<String>) -> UpErr {
    UpErr::Other(msg.into())
}

// ---------------------------------------------------------------------------
// HTTP/1.1 连接池
// ---------------------------------------------------------------------------

pub struct BufConn {
    pub io: ConnStream,
    pub buf: BytesMut,
}

impl BufConn {
    fn new(io: ConnStream) -> Self {
        Self { io, buf: BytesMut::with_capacity(8 * 1024) }
    }

    async fn fill(&mut self) -> io::Result<usize> {
        self.io.read_buf(&mut self.buf).await
    }

    async fn read_line(&mut self, max: usize) -> io::Result<Option<Bytes>> {
        loop {
            if let Some(pos) = find_crlf(&self.buf) {
                let line = self.buf.split_to(pos).freeze();
                self.buf.advance(2);
                return Ok(Some(line));
            }
            if self.buf.len() > max {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "上游响应行过长"));
            }
            if self.fill().await? == 0 {
                return Ok(None);
            }
        }
    }

    async fn read_chunk(&mut self, max: usize) -> io::Result<Option<Bytes>> {
        loop {
            if !self.buf.is_empty() {
                let n = self.buf.len().min(max);
                return Ok(Some(self.buf.split_to(n).freeze()));
            }
            if self.fill().await? == 0 {
                return Ok(None);
            }
        }
    }
}

fn find_crlf(b: &[u8]) -> Option<usize> {
    b.windows(2).position(|w| w == b"\r\n")
}

struct IdleH1 {
    conn: BufConn,
    last_used: Instant,
}

#[derive(Clone)]
pub struct PoolClient {
    idle: Arc<Mutex<Vec<IdleH1>>>,
    idle_timeout: Duration,
}

impl PoolClient {
    fn new(idle_timeout_secs: u64) -> Self {
        Self {
            idle: Arc::new(Mutex::new(Vec::new())),
            idle_timeout: Duration::from_secs(idle_timeout_secs.max(1)),
        }
    }

    fn pop(&self) -> Option<BufConn> {
        let mut g = self.idle.lock().unwrap();
        while let Some(e) = g.pop() {
            if e.last_used.elapsed() <= self.idle_timeout {
                return Some(e.conn);
            }
        }
        None
    }

}

pub fn get_pool_client(rt: &crate::state::Runtime, key: &ClientKey) -> PoolClient {
    let mut map = rt.clients.lock().unwrap();
    if let Some(c) = map.get(key) {
        return c.clone();
    }
    let c = PoolClient::new(key.idle_timeout_secs);
    map.insert(key.clone(), c.clone());
    c
}

// ---------------------------------------------------------------------------
// 响应头解析
// ---------------------------------------------------------------------------

enum Framing {
    None,
    Length(u64),
    Chunked,
    Eof,
}

struct RespHead {
    status: StatusCode,
    headers: HeaderMap,
    framing: Framing,
    keep_alive: bool,
}

fn conn_tokens(h: &HeaderMap) -> (bool, bool) {
    let mut close = false;
    let mut ka = false;
    for v in h.get_all(header::CONNECTION).iter() {
        if let Ok(s) = v.to_str() {
            for t in s.split(',') {
                let t = t.trim();
                if t.eq_ignore_ascii_case("close") {
                    close = true;
                } else if t.eq_ignore_ascii_case("keep-alive") {
                    ka = true;
                }
            }
        }
    }
    (close, ka)
}

fn parse_response_head(raw_line: &Bytes) -> Result<(StatusCode, Version), String> {
    let line = std::str::from_utf8(raw_line).map_err(|_| "上游状态行非法".to_string())?;
    let mut it = line.splitn(3, ' ');
    let ver = it.next().unwrap_or("");
    let code = it.next().unwrap_or("");
    let version = match ver {
        "HTTP/1.1" => Version::HTTP_11,
        "HTTP/1.0" => Version::HTTP_10,
        _ => return Err(format!("上游版本非法: {ver}")),
    };
    let code: u16 = code.parse().map_err(|_| format!("上游状态码非法: {line}"))?;
    let status = StatusCode::from_u16(code).map_err(|_| format!("上游状态码越界: {code}"))?;
    Ok((status, version))
}

async fn read_head(conn: &mut BufConn, head_only: bool) -> Result<RespHead, UpErr> {
    loop {
        let line = match conn.read_line(16 * 1024).await {
            Ok(Some(l)) => l,
            Ok(None) => return Err(other("上游在返回响应前关闭连接")),
            Err(e) => return Err(other(format!("读上游状态行失败: {e}"))),
        };
        if line.is_empty() {
            continue;
        }
        let mut headers = HeaderMap::with_capacity(16);
        let (status, version) = parse_response_head(&line).map_err(other)?;
        let mut count = 0usize;
        loop {
            count += 1;
            if count > 256 {
                return Err(other("上游响应头过多"));
            }
            let hl = match conn.read_line(64 * 1024).await {
                Ok(Some(l)) => l,
                Ok(None) => return Err(other("上游响应头不完整")),
                Err(e) => return Err(other(format!("读上游响应头失败: {e}"))),
            };
            if hl.is_empty() {
                break;
            }
            let colon = hl.iter().position(|b| *b == b':').ok_or_else(|| other("上游响应头缺冒号"))?;
            let name = HeaderName::from_bytes(&hl[..colon]).map_err(|_| other("上游响应头名非法"))?;
            let mut val = &hl[colon + 1..];
            while let Some(b) = val.first() {
                if *b == b' ' || *b == b'\t' {
                    val = &val[1..];
                } else {
                    break;
                }
            }
            while let Some(b) = val.last() {
                if *b == b' ' || *b == b'\t' {
                    val = &val[..val.len() - 1];
                } else {
                    break;
                }
            }
            let hv = HeaderValue::from_bytes(val).map_err(|_| other("上游响应头值非法"))?;
            headers.append(name, hv);
        }
        // 跳过 1xx（101 需原样返回，不在这里处理；普通代理不会遇到 101）
        if (100..200).contains(&status.as_u16()) && status.as_u16() != 101 {
            continue;
        }
        let (conn_close, conn_ka) = conn_tokens(&headers);
        let no_body = head_only || status.as_u16() == 204 || status.as_u16() == 304 || status.as_u16() < 200;
        let te_chunked = headers
            .get(header::TRANSFER_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);
        let cl = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.trim().parse::<u64>().ok());
        let framing = if no_body {
            Framing::None
        } else if te_chunked {
            Framing::Chunked
        } else if let Some(n) = cl {
            Framing::Length(n)
        } else {
            Framing::Eof
        };
        let keep_alive = match version {
            Version::HTTP_11 => !conn_close && !matches!(framing, Framing::Eof),
            Version::HTTP_10 => conn_ka && !conn_close && !matches!(framing, Framing::Eof),
            _ => false,
        };
        return Ok(RespHead { status, headers, framing, keep_alive });
    }
}

// ---------------------------------------------------------------------------
// 响应体读取状态机
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum RState {
    Length(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers,
    Eof,
    Done,
}

fn body_next_state(framing: &Framing) -> RState {
    match framing {
        Framing::None => RState::Done,
        Framing::Length(n) => RState::Length(*n),
        Framing::Chunked => RState::ChunkSize,
        Framing::Eof => RState::Eof,
    }
}

fn finish_conn(conn: BufConn, reusable: bool, pool: &Arc<Mutex<Vec<IdleH1>>>) {
    if reusable && conn.buf.is_empty() {
        let mut g = pool.lock().unwrap();
        if g.len() < 64 {
            g.push(IdleH1 { conn, last_used: Instant::now() });
        }
    }
}

async fn read_body_chunk(conn: &mut BufConn, st: &mut RState, timeout: Duration) -> Result<Option<Bytes>, UpErr> {
    loop {
        match *st {
            RState::Done => return Ok(None),
            RState::Length(rem) => {
                if rem == 0 {
                    *st = RState::Done;
                    return Ok(None);
                }
                let take = rem.min(16 * 1024) as usize;
                let r = tokio::time::timeout(timeout, conn.read_chunk(take)).await;
                match r {
                    Ok(Ok(Some(b))) => {
                        *st = RState::Length(rem - b.len() as u64);
                        return Ok(Some(b));
                    }
                    Ok(Ok(None)) => return Err(other("上游响应体提前结束")),
                    Ok(Err(e)) => return Err(other(format!("读上游响应体失败: {e}"))),
                    Err(_) => return Err(UpErr::Timeout("读上游响应体超时".into())),
                }
            }
            RState::ChunkSize => {
                let r = tokio::time::timeout(timeout, conn.read_line(1024)).await;
                let line = match r {
                    Ok(Ok(Some(l))) => l,
                    Ok(Ok(None)) => return Err(other("上游 chunked 提前结束")),
                    Ok(Err(e)) => return Err(other(format!("读上游 chunk 行失败: {e}"))),
                    Err(_) => return Err(UpErr::Timeout("读上游响应体超时".into())),
                };
                let ls = String::from_utf8_lossy(&line);
                let szs = ls.split(';').next().unwrap_or("").trim();
                let n = u64::from_str_radix(szs, 16).map_err(|_| other("上游 chunk 长度非法"))?;
                if n == 0 {
                    *st = RState::Trailers;
                } else {
                    *st = RState::ChunkData(n);
                }
            }
            RState::ChunkData(rem) => {
                if rem == 0 {
                    *st = RState::ChunkEnd;
                    continue;
                }
                let take = rem.min(16 * 1024) as usize;
                let r = tokio::time::timeout(timeout, conn.read_chunk(take)).await;
                match r {
                    Ok(Ok(Some(b))) => {
                        *st = RState::ChunkData(rem - b.len() as u64);
                        return Ok(Some(b));
                    }
                    Ok(Ok(None)) => return Err(other("上游 chunked 数据不完整")),
                    Ok(Err(e)) => return Err(other(format!("读上游 chunk 数据失败: {e}"))),
                    Err(_) => return Err(UpErr::Timeout("读上游响应体超时".into())),
                }
            }
            RState::ChunkEnd => {
                let r = tokio::time::timeout(timeout, conn.read_line(4)).await;
                match r {
                    Ok(Ok(Some(l))) if l.is_empty() => *st = RState::ChunkSize,
                    Ok(Ok(None)) => return Err(other("上游 chunked 提前结束")),
                    Ok(Ok(_)) | Ok(Err(_)) => return Err(other("上游 chunked 结尾非法")),
                    Err(_) => return Err(UpErr::Timeout("读上游响应体超时".into())),
                }
            }
            RState::Trailers => {
                let r = tokio::time::timeout(timeout, conn.read_line(8 * 1024)).await;
                match r {
                    Ok(Ok(Some(l))) if l.is_empty() => *st = RState::Done,
                    Ok(Ok(Some(_))) => {}
                    Ok(Ok(None)) => {
                        *st = RState::Done;
                    }
                    Ok(Err(e)) => return Err(other(format!("读上游 trailer 失败: {e}"))),
                    Err(_) => return Err(UpErr::Timeout("读上游响应体超时".into())),
                }
            }
            RState::Eof => {
                let r = tokio::time::timeout(timeout, conn.read_chunk(16 * 1024)).await;
                match r {
                    Ok(Ok(Some(b))) => return Ok(Some(b)),
                    Ok(Ok(None)) => {
                        *st = RState::Done;
                        return Ok(None);
                    }
                    Ok(Err(e)) => return Err(other(format!("读上游响应体失败: {e}"))),
                    Err(_) => return Err(UpErr::Timeout("读上游响应体超时".into())),
                }
            }
        }
    }
}

fn stream_body(conn: BufConn, st: RState, reusable: bool, pool: Arc<Mutex<Vec<IdleH1>>>, timeout: Duration) -> RespBody {
    struct S {
        conn: Option<BufConn>,
        st: RState,
        reusable: bool,
        pool: Arc<Mutex<Vec<IdleH1>>>,
        timeout: Duration,
    }
    let init = S { conn: Some(conn), st, reusable, pool, timeout };
    let stream = futures_util::stream::unfold(init, |mut s| async move {
        loop {
            if matches!(s.st, RState::Done) {
                if let Some(c) = s.conn.take() {
                    finish_conn(c, s.reusable, &s.pool);
                }
                return None;
            }
            let c = s.conn.as_mut()?;
            match read_body_chunk(c, &mut s.st, s.timeout).await {
                Ok(Some(b)) => return Some((Ok(BodyFrame::Data(b)), s)),
                Ok(None) => continue,
                Err(e) => {
                    s.conn.take();
                    return Some((Err(Box::new(io::Error::other(e.msg())) as BoxError), s));
                }
            }
        }
    });
    frame_stream(stream)
}

async fn collect_body(conn: &mut BufConn, mut st: RState, timeout: Duration) -> Result<Bytes, UpErr> {
    let mut out = BytesMut::new();
    while let Some(b) = read_body_chunk(conn, &mut st, timeout).await? {
        out.extend_from_slice(&b);
    }
    Ok(out.freeze())
}

// ---------------------------------------------------------------------------
// HTTP/1.1 请求
// ---------------------------------------------------------------------------

pub struct H1Request<'a> {
    pub method: &'a Method,
    pub path: &'a str,
    pub headers: HeaderMap,
    pub body: &'a ReqBody,
    pub body_stream: Option<RespBody>,
    pub head_only: bool,
}

fn write_req_head(buf: &mut Vec<u8>, method: &str, path: &str, headers: &HeaderMap) {
    buf.extend_from_slice(method.as_bytes());
    buf.push(b' ');
    buf.extend_from_slice(path.as_bytes());
    buf.extend_from_slice(b" HTTP/1.1\r\n");
    for (k, v) in headers.iter() {
        buf.extend_from_slice(k.as_str().as_bytes());
        buf.extend_from_slice(b": ");
        buf.extend_from_slice(v.as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    buf.extend_from_slice(b"\r\n");
}

async fn send_request_body(conn: &mut BufConn, req: &mut H1Request<'_>, chunked: bool) -> Result<(), UpErr> {
    match req.body {
        ReqBody::Buffered(b) => {
            if !b.is_empty() {
                conn.io.write_all(b).await.map_err(|e| other(format!("写上游失败: {e}")))?;
            }
        }
        ReqBody::Stream => {
            let mut stream = req.body_stream.take().unwrap_or_else(crate::resp::empty_body);
            if chunked {
                while let Some(item) = stream.next().await {
                    match item {
                        Ok(BodyFrame::Data(d)) => {
                            if d.is_empty() {
                                continue;
                            }
                            let head = format!("{:x}\r\n", d.len());
                            conn.io.write_all(head.as_bytes()).await.map_err(|e| other(format!("写上游失败: {e}")))?;
                            conn.io.write_all(&d).await.map_err(|e| other(format!("写上游失败: {e}")))?;
                            conn.io.write_all(b"\r\n").await.map_err(|e| other(format!("写上游失败: {e}")))?;
                        }
                        Ok(BodyFrame::Trailers(_)) => {}
                        Err(e) => return Err(other(format!("读请求体失败: {e}"))),
                    }
                }
                conn.io.write_all(b"0\r\n\r\n").await.map_err(|e| other(format!("写上游失败: {e}")))?;
            } else {
                while let Some(item) = stream.next().await {
                    match item {
                        Ok(BodyFrame::Data(d)) => {
                            if !d.is_empty() {
                                conn.io.write_all(&d).await.map_err(|e| other(format!("写上游失败: {e}")))?;
                            }
                        }
                        Ok(BodyFrame::Trailers(_)) => {}
                        Err(e) => return Err(other(format!("读请求体失败: {e}"))),
                    }
                }
            }
        }
    }
    conn.io.flush().await.map_err(|e| other(format!("flush 上游失败: {e}")))?;
    Ok(())
}

async fn exchange_h1(conn: &mut BufConn, req: &mut H1Request<'_>, read_timeout: Duration, buffer_resp: bool) -> Result<(RespHead, Option<Payload>, bool), UpErr> {
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut headers = req.headers.clone();
    let chunked_req;
    match req.body {
        ReqBody::Buffered(b) => {
            if !headers.contains_key(header::CONTENT_LENGTH) {
                headers.insert(header::CONTENT_LENGTH, HeaderValue::from(b.len() as u64));
            }
            chunked_req = false;
        }
        ReqBody::Stream => {
            let has_cl = headers.contains_key(header::CONTENT_LENGTH);
            if !has_cl {
                headers.remove(header::CONTENT_LENGTH);
                headers.insert(header::TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
                chunked_req = true;
            } else {
                chunked_req = false;
            }
        }
    }
    write_req_head(&mut buf, req.method.as_str(), req.path, &headers);
    conn.io.write_all(&buf).await.map_err(|e| other(format!("写上游失败: {e}")))?;
    send_request_body(conn, req, chunked_req).await?;

    let head = match tokio::time::timeout(read_timeout, read_head(conn, req.head_only)).await {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(UpErr::Timeout("等待上游响应超时".into())),
    };
    let reusable = head.keep_alive;
    let st = body_next_state(&head.framing);
    if buffer_resp || req.head_only {
        match collect_body(conn, st, read_timeout).await {
            Ok(b) => Ok((head, Some(Payload::Full(b)), reusable)),
            Err(e) => Err(e),
        }
    } else if matches!(st, RState::Done) {
        Ok((head, Some(Payload::Full(Bytes::new())), reusable))
    } else {
        Ok((head, None, reusable))
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn h1_request(
    rt: &crate::state::Runtime,
    key: &ClientKey,
    addr: SocketAddr,
    mut req: H1Request<'_>,
    read_timeout: Duration,
    buffer_resp: bool,
) -> Result<UpResp, UpErr> {
    let pool = get_pool_client(rt, key);
    let replayable = matches!(req.body, ReqBody::Buffered(_));
    let mut attempt = 0u8;
    loop {
        let (mut conn, reused) = match pool.pop() {
            Some(c) => (c, true),
            None => {
                let s = dial_stream(addr, key.ssl, key.verify, &key.ca_file, &key.sni, false, key.connect_timeout_ms)
                    .await
                    .map_err(|e| other(e.to_string()))?;
                (BufConn::new(s), false)
            }
        };
        match exchange_h1(&mut conn, &mut req, read_timeout, buffer_resp).await {
            Ok((head, payload, reusable)) => {
                let RespHead { status, headers, framing, .. } = head;
                let body = match payload {
                    Some(p) => {
                        finish_conn(conn, reusable, &pool.idle);
                        p
                    }
                    None => {
                        let st = body_next_state(&framing);
                        Payload::Stream(stream_body(conn, st, reusable, pool.idle.clone(), read_timeout))
                    }
                };
                return Ok(UpResp { status, headers, body });
            }
            Err(e) => {
                if reused && replayable && attempt == 0 {
                    attempt += 1;
                    continue;
                }
                return Err(e);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP/2 上游（h2 crate）
// ---------------------------------------------------------------------------

fn h2_stream_body(recv: h2::RecvStream, timeout: Duration) -> RespBody {
    struct St {
        r: h2::RecvStream,
        data_done: bool,
        trailers_done: bool,
        timeout: Duration,
    }
    let init = St { r: recv, data_done: false, trailers_done: false, timeout };
    let st = futures_util::stream::unfold(init, |mut s| async move {
        if !s.data_done {
            let d = tokio::time::timeout(s.timeout, s.r.data()).await;
            match d {
                Ok(Some(Ok(chunk))) => {
                    let n = chunk.len();
                    let _ = s.r.flow_control().release_capacity(n);
                    return Some((Ok(BodyFrame::Data(chunk)), s));
                }
                Ok(Some(Err(e))) => {
                    s.data_done = true;
                    return Some((Err(Box::new(io::Error::other(e.to_string())) as BoxError), s));
                }
                Ok(None) => s.data_done = true,
                Err(_) => {
                    s.data_done = true;
                    return Some((Err(Box::new(io::Error::new(io::ErrorKind::TimedOut, "读上游响应体超时")) as BoxError), s));
                }
            }
        }
        if !s.trailers_done {
            s.trailers_done = true;
            match tokio::time::timeout(s.timeout, s.r.trailers()).await {
                Ok(Ok(Some(t))) if !t.is_empty() => return Some((Ok(BodyFrame::Trailers(t)), s)),
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Some((Err(Box::new(io::Error::other(e.to_string())) as BoxError), s)),
                Err(_) => return Some((Err(Box::new(io::Error::new(io::ErrorKind::TimedOut, "读上游 trailer 超时")) as BoxError), s)),
            }
        }
        None
    });
    frame_stream(st)
}

#[allow(clippy::too_many_arguments)]
pub async fn h2_request(
    addr: SocketAddr,
    ssl: bool,
    verify: bool,
    ca_file: &str,
    sni: &str,
    connect_timeout_ms: u64,
    read_timeout: Duration,
    method: &Method,
    uri: Uri,
    headers: HeaderMap,
    body: &ReqBody,
    body_stream: Option<RespBody>,
    buffer_resp: bool,
    head_only: bool,
) -> Result<UpResp, UpErr> {
    let stream = dial_stream(addr, ssl, verify, ca_file, sni, true, connect_timeout_ms)
        .await
        .map_err(|e| other(e.to_string()))?;
    let (mut send_req, h2conn) = h2::client::handshake(stream)
        .await
        .map_err(|e| other(format!("h2 握手失败: {e}")))?;
    tokio::spawn(async move {
        let _ = h2conn.await;
    });
    let mut builder = http::Request::builder().method(method.clone()).uri(uri);
    if let Some(h) = builder.headers_mut() {
        *h = headers;
    }
    let req = builder.body(()).map_err(|e| other(e.to_string()))?;
    let end_empty = match body {
        ReqBody::Buffered(b) => b.is_empty(),
        ReqBody::Stream => false,
    };
    let (resp_fut, mut send) = send_req
        .send_request(req, end_empty)
        .map_err(|e| other(format!("h2 上游请求失败: {e}")))?;

    match body {
        ReqBody::Buffered(b) => {
            if !end_empty {
                send.send_data(b.clone(), true).map_err(|e| other(format!("h2 发送请求体失败: {e}")))?;
            }
        }
        ReqBody::Stream => {
            let mut s = body_stream.unwrap_or_else(crate::resp::empty_body);
            tokio::spawn(async move {
                while let Some(item) = s.next().await {
                    match item {
                        Ok(BodyFrame::Data(d)) => {
                            if !d.is_empty() && send.send_data(d, false).is_err() {
                                return;
                            }
                        }
                        Ok(BodyFrame::Trailers(t)) => {
                            let _ = send.send_trailers(t);
                            return;
                        }
                        Err(_) => {
                            send.send_reset(h2::Reason::INTERNAL_ERROR);
                            return;
                        }
                    }
                }
                let _ = send.send_data(Bytes::new(), true);
            });
        }
    }

    let resp = match tokio::time::timeout(read_timeout, resp_fut).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return Err(other(format!("h2 上游响应失败: {e}"))),
        Err(_) => return Err(UpErr::Timeout("等待上游响应超时".into())),
    };
    let status = resp.status();
    let mut rh = HeaderMap::new();
    for (k, v) in resp.headers().iter() {
        rh.append(k.clone(), v.clone());
    }
    let (_, recv) = resp.into_parts();
    let no_body = head_only || status.as_u16() == 204 || status.as_u16() == 304 || status.as_u16() < 200;
    if no_body {
        return Ok(UpResp { status, headers: rh, body: Payload::Full(Bytes::new()) });
    }
    if buffer_resp {
        let mut out = BytesMut::new();
        let mut r = recv;
        loop {
            match tokio::time::timeout(read_timeout, r.data()).await {
                Ok(Some(Ok(chunk))) => {
                    let n = chunk.len();
                    let _ = r.flow_control().release_capacity(n);
                    out.extend_from_slice(&chunk);
                }
                Ok(Some(Err(e))) => return Err(other(format!("读上游响应体失败: {e}"))),
                Ok(None) => break,
                Err(_) => return Err(UpErr::Timeout("读上游响应体超时".into())),
            }
        }
        Ok(UpResp { status, headers: rh, body: Payload::Full(out.freeze()) })
    } else {
        Ok(UpResp { status, headers: rh, body: Payload::Stream(h2_stream_body(recv, read_timeout)) })
    }
}
