//! 接入层：SO_REUSEPORT 监听、PROXY protocol v1/v2、TLS 握手、h2c 嗅探、
//! HTTP/1.1 与 HTTP/2 服务循环；每条连接共用同一套 router 管线。

use crate::resp::{BodyFrame, BoxError, OutResp, Payload};
use crate::router::{self, ConnInfo};
use crate::state::App;
use crate::tls::TlsMaterial;
use futures_util::StreamExt;
use http::Response;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

/// 先吐出已读缓冲、再读底层连接；同时提供 ensure/consume 给 PROXY protocol 与协议嗅探用
pub struct PrefixIo {
    buf: Vec<u8>,
    pos: usize,
    inner: TcpStream,
}

impl PrefixIo {
    fn new(inner: TcpStream) -> Self {
        Self { buf: Vec::with_capacity(4096), pos: 0, inner }
    }

    fn remaining(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    /// 保证缓冲区里至少还有 n 字节（除非对端关闭）。返回实际可用字节数。
    async fn ensure(&mut self, n: usize) -> io::Result<usize> {
        while self.remaining().len() < n {
            if self.pos > 0 && self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            } else if self.pos > 8192 {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
            let mut tmp = [0u8; 4096];
            let read = self.inner.read(&mut tmp).await?;
            if read == 0 {
                break;
            }
            self.buf.extend_from_slice(&tmp[..read]);
        }
        Ok(self.remaining().len())
    }

    fn consume(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.buf.len());
    }
}

impl AsyncRead for PrefixIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.pos < self.buf.len() {
            let rem = &self.buf[self.pos..];
            let n = rem.len().min(out.remaining());
            out.put_slice(&rem[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        if !self.buf.is_empty() && self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        Pin::new(&mut self.inner).poll_read(cx, out)
    }
}

impl AsyncWrite for PrefixIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy)]
struct AcceptCtx {
    conn_id: u64,
    local: SocketAddr,
    peer: SocketAddr,
}

/// 绑定监听地址（按 worker_threads 开多份 SO_REUSEPORT 套接字），返回供重载对比用的句柄
pub fn bind_listeners(addr: &str, workers: usize, reuseport: bool) -> io::Result<Vec<TcpListener>> {
    let sock_addr: SocketAddr = addr.parse().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e}")))?;
    let n = if reuseport { workers.max(1) } else { 1 };
    let mut out = Vec::new();
    for _ in 0..n {
        let domain = if sock_addr.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
        let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        socket.set_reuse_address(true)?;
        #[cfg(unix)]
        if reuseport && n > 1 {
            socket.set_reuse_port(true)?;
        }
        if sock_addr.is_ipv6() {
            let _ = socket.set_only_v6(true);
        }
        socket.set_nonblocking(true)?;
        socket.bind(&sock_addr.into())?;
        socket.listen(2048)?;
        out.push(TcpListener::from_std(socket.into())?);
    }
    Ok(out)
}

pub fn spawn_accept_loop(app: Arc<App>, addr: String, listener: TcpListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let _ = stream.set_nodelay(true);
                    let app2 = app.clone();
                    let addr2 = addr.clone();
                    let local = stream.local_addr().unwrap_or(peer);
                    let conn_id = app.next_conn_id();
                    let stats = app.stats.clone();
                    stats.on_accept();
                    tokio::spawn(async move {
                        let ctx = AcceptCtx { conn_id, local, peer };
                        handle_conn(app2, addr2, stream, ctx).await;
                        stats.on_conn_close();
                    });
                }
                Err(e) => {
                    if matches!(e.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted) {
                        continue;
                    }
                    tracing::warn!(addr = %addr, error = %e, "accept 失败");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    })
}

fn proto_version_str(v: tokio_rustls::rustls::ProtocolVersion) -> &'static str {
    use tokio_rustls::rustls::ProtocolVersion as P;
    match v {
        P::TLSv1_2 => "TLSv1.2",
        P::TLSv1_3 => "TLSv1.3",
        _ => "TLS",
    }
}

async fn handle_conn(app: Arc<App>, listener_addr: String, stream: TcpStream, a: AcceptCtx) {
    let rt = app.runtime();
    let Some(listener_cfg) = rt.listener(&listener_addr).cloned() else {
        return;
    };
    let mut io = PrefixIo::new(stream);
    let mut pp_addr: Option<IpAddr> = None;
    let mut pp_port: Option<u16> = None;

    if listener_cfg.proxy_protocol {
        match tokio::time::timeout(Duration::from_secs(5), parse_proxy_protocol(&mut io)).await {
            Ok(Ok(Some((ip, port)))) => {
                pp_addr = Some(ip);
                pp_port = port;
            }
            Ok(Ok(None)) => {}
            _ => {
                tracing::debug!("PROXY protocol 解析失败，关闭连接");
                return;
            }
        }
    }

    let is_tls = listener_cfg.protocol == "https";
    if is_tls {
        let Some(mat) = rt.tls.get(&listener_addr).cloned() else {
            return;
        };
        match tokio::time::timeout(Duration::from_secs(15), accept_tls(mat, io)).await {
            Ok(Ok((tls_stream, info))) => {
                app.stats.on_handled();
                let conn = ConnInfo {
                    listener_addr: listener_addr.clone(),
                    local_addr: a.local,
                    peer: a.peer,
                    proxy_protocol_addr: pp_addr,
                    proxy_protocol_port: pp_port,
                    scheme: "https",
                    tls: true,
                    tls_protocol: info.protocol,
                    tls_cipher: info.cipher,
                    tls_sni: info.sni.clone(),
                    tls_kx: info.kx,
                    http3: false,
                    conn_id: a.conn_id,
                    conn_requests: Arc::new(AtomicU64::new(0)),
                };
                let alpn_h2 = info.alpn.as_deref() == Some(b"h2");
                if alpn_h2 {
                    serve_h2(app, conn, tls_stream).await;
                } else {
                    serve_h1(app, conn, tls_stream).await;
                }
            }
            Ok(Err(e)) => tracing::debug!(error = %e, "TLS 握手失败"),
            Err(_) => tracing::debug!("TLS 握手超时"),
        }
        return;
    }

    // 明文：嗅探 h2c 前导
    let h2_enabled = rt.cfg.server.http2 && listener_cfg.protocol == "http";
    let mut is_h2c = false;
    if h2_enabled {
        let _ = tokio::time::timeout(Duration::from_millis(1500), io.ensure(24)).await;
        is_h2c = io.remaining().starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    }
    app.stats.on_handled();
    let conn = ConnInfo {
        listener_addr: listener_addr.clone(),
        local_addr: a.local,
        peer: a.peer,
        proxy_protocol_addr: pp_addr,
        proxy_protocol_port: pp_port,
        scheme: "http",
        tls: false,
        tls_protocol: String::new(),
        tls_cipher: String::new(),
        tls_sni: String::new(),
        tls_kx: String::new(),
        http3: false,
        conn_id: a.conn_id,
        conn_requests: Arc::new(AtomicU64::new(0)),
    };
    if is_h2c {
        serve_h2(app, conn, io).await;
    } else {
        serve_h1(app, conn, io).await;
    }
}

struct TlsHandshakeInfo {
    protocol: String,
    cipher: String,
    sni: String,
    kx: String,
    alpn: Option<Vec<u8>>,
}

async fn accept_tls<Io: AsyncRead + AsyncWrite + Unpin>(mat: Arc<TlsMaterial>, io: Io) -> Result<(tokio_rustls::server::TlsStream<Io>, TlsHandshakeInfo), String> {
    let acceptor = mat.acceptor();
    let stream = acceptor.accept(io).await.map_err(|e| e.to_string())?;
    let (_, conn) = stream.get_ref();
    let protocol = conn.protocol_version().map(proto_version_str).unwrap_or("TLS").to_string();
    let cipher = conn.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite())).unwrap_or_default();
    let sni = conn.server_name().unwrap_or("").to_string();
    let kx = conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or_default();
    let alpn = conn.alpn_protocol().map(|p| p.to_vec());
    Ok((stream, TlsHandshakeInfo { protocol, cipher, sni, kx, alpn }))
}

async fn serve_h1<Io>(app: Arc<App>, conn: ConnInfo, io: Io)
where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    crate::h1::serve_h1(app, conn, io).await;
}

fn h2_body(recv: h2::RecvStream) -> crate::resp::RespBody {
    struct St {
        r: h2::RecvStream,
        data_done: bool,
        trailers_done: bool,
    }
    let st = futures_util::stream::unfold(St { r: recv, data_done: false, trailers_done: false }, |mut st| async move {
        if !st.data_done {
            match st.r.data().await {
                Some(Ok(chunk)) => {
                    let n = chunk.len();
                    if let Err(e) = st.r.flow_control().release_capacity(n) {
                        st.data_done = true;
                        return Some((Err(Box::new(e) as BoxError), st));
                    }
                    return Some((Ok(BodyFrame::Data(chunk)), st));
                }
                Some(Err(e)) => {
                    st.data_done = true;
                    return Some((Err(Box::new(e) as BoxError), st));
                }
                None => st.data_done = true,
            }
        }
        if !st.trailers_done {
            st.trailers_done = true;
            match st.r.trailers().await {
                Ok(Some(t)) if !t.is_empty() => return Some((Ok(BodyFrame::Trailers(t)), st)),
                Ok(_) => {}
                Err(e) => return Some((Err(Box::new(e) as BoxError), st)),
            }
        }
        None
    });
    crate::resp::frame_stream(st)
}

async fn send_h2_response(out: OutResp, mut respond: h2::server::SendResponse<bytes::Bytes>) {
    let OutResp { status, headers, body, .. } = out;
    let mut builder = Response::builder().status(status);
    if let Some(h) = builder.headers_mut() {
        for (k, v) in headers.iter() {
            if matches!(k.as_str(), "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade") {
                continue;
            }
            h.append(k.clone(), v.clone());
        }
    }
    let head = match builder.body(()) {
        Ok(h) => h,
        Err(_) => return,
    };
    match body {
        Payload::Full(b) => {
            let end = b.is_empty();
            let mut send = match respond.send_response(head, end) {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!(error = %e, "h2 发送响应头失败");
                    return;
                }
            };
            if !end {
                let _ = send.send_data(b, true);
            }
        }
        Payload::Stream(mut s) => {
            let mut send = match respond.send_response(head, false) {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!(error = %e, "h2 发送响应头失败");
                    return;
                }
            };
            let mut ended = false;
            while let Some(item) = s.next().await {
                match item {
                    Ok(BodyFrame::Data(d)) => {
                        if !d.is_empty() && send.send_data(d, false).is_err() {
                            return;
                        }
                    }
                    Ok(BodyFrame::Trailers(t)) => {
                        let _ = send.send_trailers(t);
                        ended = true;
                        break;
                    }
                    Err(_) => {
                        send.send_reset(h2::Reason::INTERNAL_ERROR);
                        return;
                    }
                }
            }
            if !ended {
                let _ = send.send_data(bytes::Bytes::new(), true);
            }
        }
    }
}

async fn serve_h2<Io>(app: Arc<App>, conn: ConnInfo, io: Io)
where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut h2conn = match h2::server::handshake(io).await {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!(conn = conn.conn_id, error = %e, "HTTP/2 握手失败");
            return;
        }
    };
    loop {
        match h2conn.accept().await {
            Some(Ok((req, respond))) => {
                let app2 = app.clone();
                let conn2 = conn.clone();
                tokio::spawn(async move {
                    let (parts, recv) = req.into_parts();
                    let body = h2_body(recv);
                    let rt = app2.runtime();
                    let out = router::handle_http(app2.clone(), rt, conn2, parts, body).await;
                    send_h2_response(out, respond).await;
                });
            }
            Some(Err(e)) => {
                tracing::debug!(conn = conn.conn_id, error = %e, "HTTP/2 连接结束");
                break;
            }
            None => break,
        }
    }
}

// ---------------------------------------------------------------------------
// PROXY protocol v1 / v2
// ---------------------------------------------------------------------------

async fn parse_proxy_protocol(io: &mut PrefixIo) -> io::Result<Option<(IpAddr, Option<u16>)>> {
    let avail = io.ensure(6).await?;
    if avail < 6 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "close"));
    }
    let rem = io.remaining().to_vec();
    if rem.starts_with(b"PROXY ") {
        // v1：读到 \r\n（最长 107 字节）
        loop {
            let l = io.ensure(1).await?;
            if l == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "close"));
            }
            let r = io.remaining();
            if r.windows(2).any(|w| w == b"\r\n") || r.len() > 108 {
                break;
            }
            let target = io.remaining().len() + 1;
            if io.ensure(target).await? < target {
                break;
            }
        }
        let r = io.remaining().to_vec();
        let Some(end) = r.windows(2).position(|w| w == b"\r\n") else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "PROXY v1 行过长"));
        };
        let line = String::from_utf8_lossy(&r[..end]).to_string();
        io.consume(end + 2);
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 6 && (parts[1] == "TCP4" || parts[1] == "TCP6") {
            let ip: IpAddr = parts[2].parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "PROXY v1 src IP 非法"))?;
            let port: u16 = parts[4].parse().unwrap_or(0);
            return Ok(Some((ip, Some(port))));
        }
        return Ok(None); // UNKNOWN
    }
    const V2_SIG: [u8; 12] = [0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A];
    if io.ensure(12).await? >= 12 && io.remaining().starts_with(&V2_SIG) {
        if io.ensure(16).await? < 16 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "PROXY v2 头不完整"));
        }
        let hdr = io.remaining()[..16].to_vec();
        let ver_cmd = hdr[12];
        let fam = hdr[13];
        let len = u16::from_be_bytes([hdr[14], hdr[15]]) as usize;
        if ver_cmd >> 4 != 2 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "PROXY v2 版本非法"));
        }
        let total = 16 + len;
        if io.ensure(total).await? < total {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "PROXY v2 地址块不完整"));
        }
        let block = io.remaining()[16..total].to_vec();
        io.consume(total);
        if ver_cmd & 0x0f == 0 {
            // LOCAL
            return Ok(None);
        }
        let ip = match fam >> 4 {
            1 => {
                // AF_INET
                if block.len() < 12 {
                    return Ok(None);
                }
                IpAddr::from([block[0], block[1], block[2], block[3]])
            }
            2 => {
                if block.len() < 36 {
                    return Ok(None);
                }
                let mut o = [0u8; 16];
                o.copy_from_slice(&block[0..16]);
                IpAddr::from(o)
            }
            _ => return Ok(None),
        };
        let port = if fam >> 4 == 1 && block.len() >= 10 {
            Some(u16::from_be_bytes([block[8], block[9]]))
        } else if fam >> 4 == 2 && block.len() >= 34 {
            Some(u16::from_be_bytes([block[32], block[33]]))
        } else {
            None
        };
        return Ok(Some((ip, port)));
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "既不是 PROXY v1 也不是 v2"))
}
