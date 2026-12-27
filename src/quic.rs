//! HTTP/3 over QUIC（UDP）：quinn 传输 + h3 帧层，与 TCP/HTTPS 共用证书与同一套 router 管线。
//! QPACK、连接迁移由 quinn/h3 提供；Alt-Svc 由 TCP 响应带出（见 router::finalize）。

use crate::resp::*;
use crate::router::{self, ConnInfo};
use crate::state::{App, Runtime};
use anyhow::{Context, Result};
use bytes::Bytes;
use futures_util::StreamExt;
use http::{Request, Response, StatusCode};
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

fn tune_udp_buffers(sock: &std::net::UdpSocket) {
    const WANT: usize = 4 * 1024 * 1024;
    let sref = socket2::SockRef::from(sock);
    if let Err(e) = sref.set_recv_buffer_size(WANT) {
        tracing::warn!(error = %e, "QUIC 接收缓冲设置失败（继续用系统默认）");
    }
    if let Err(e) = sref.set_send_buffer_size(WANT) {
        tracing::warn!(error = %e, "QUIC 发送缓冲设置失败（继续用系统默认）");
    }
}

/// 启动一个 QUIC 监听（对应某个 https listener）
pub async fn serve_quic(app: Arc<App>, listener_addr: String, udp_addr: String, server_cfg: quinn::ServerConfig) -> Result<()> {
    let sock_addr: SocketAddr = udp_addr.parse().context("QUIC 监听地址非法")?;
    let domain = if sock_addr.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    if sock_addr.is_ipv6() {
        let _ = socket.set_only_v6(true);
    }
    socket.bind(&sock_addr.into())?;
    socket.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = socket.into();
    tune_udp_buffers(&std_sock);
    let local_addr = std_sock.local_addr().unwrap_or(sock_addr);

    let endpoint = quinn::Endpoint::new(quinn::EndpointConfig::default(), Some(server_cfg), std_sock, Arc::new(quinn::TokioRuntime))
        .context("QUIC endpoint 创建失败")?;

    loop {
        let Some(incoming) = endpoint.accept().await else {
            return Ok(());
        };
        let app2 = app.clone();
        let laddr = listener_addr.clone();
        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => {
                    let peer = conn.remote_address();
                    let conn_id = app2.next_conn_id();
                    app2.stats.on_accept();
                    app2.stats.on_handled();
                    let h3conn = h3_quinn::Connection::new(conn);
                    let mut h3 = match h3::server::Connection::<_, Bytes>::new(h3conn).await {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::debug!(%peer, error = %e, "h3 连接建立失败");
                            app2.stats.on_conn_close();
                            return;
                        }
                    };
                    let conn_requests = Arc::new(AtomicU64::new(0));
                    loop {
                        match h3.accept().await {
                            Ok(Some(resolver)) => {
                                let app3 = app2.clone();
                                let la = laddr.clone();
                                let cr = conn_requests.clone();
                                tokio::spawn(async move {
                                    match resolver.resolve_request().await {
                                        Ok((req, stream)) => {
                                            if let Err(e) = serve_one(app3, la, local_addr, peer, conn_id, cr, req, stream).await {
                                                tracing::debug!(%peer, error = %e, "h3 请求处理失败");
                                            }
                                        }
                                        Err(e) => tracing::debug!(%peer, error = %e, "h3 请求头解析失败"),
                                    }
                                });
                            }
                            Ok(None) => break,
                            Err(e) => {
                                tracing::debug!(%peer, error = %e, "h3 accept 结束");
                                break;
                            }
                        }
                    }
                    app2.stats.on_conn_close();
                }
                Err(e) => {
                    tracing::debug!(error = %e, "QUIC 握手失败");
                }
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_one<S>(
    app: Arc<App>,
    listener_addr: String,
    local_addr: SocketAddr,
    peer: SocketAddr,
    conn_id: u64,
    conn_requests: Arc<AtomicU64>,
    req: Request<()>,
    stream: h3::server::RequestStream<S, Bytes>,
) -> Result<()>
where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
    <S as h3::quic::BidiStream<Bytes>>::RecvStream: Send + 'static,
    <S as h3::quic::BidiStream<Bytes>>::SendStream: Send + 'static,
{
    let (mut send, mut recv) = stream.split();

    // 先把请求体收完（h3 请求通常不大；上限跟随全局 client_max_body_size，由 router 再精确卡）
    let rt: Arc<Runtime> = app.runtime();
    let hard_cap = rt.cfg.server.client_max_body_size.max(16 * 1024 * 1024);
    let mut body_buf: Vec<u8> = Vec::new();
    let mut too_big = false;
    loop {
        match recv.recv_data().await {
            Ok(Some(mut chunk)) => {
                use bytes::Buf;
                let n = chunk.remaining();
                if body_buf.len() as u64 + n as u64 > hard_cap {
                    too_big = true;
                    break;
                }
                body_buf.extend_from_slice(&chunk.copy_to_bytes(n));
            }
            Ok(None) => break,
            Err(e) => {
                tracing::debug!(%peer, error = %e, "h3 读取请求体失败");
                break;
            }
        }
    }
    let (parts, _) = req.into_parts();
    let conn = ConnInfo {
        listener_addr,
        local_addr,
        peer,
        proxy_protocol_addr: None,
        proxy_protocol_port: None,
        scheme: "https",
        tls: true,
        tls_protocol: "TLSv1.3".into(),
        tls_cipher: String::new(),
        tls_sni: String::new(),
        tls_kx: String::new(),
        http3: true,
        conn_id,
        conn_requests,
    };
    let body: RespBody = if too_big {
        full_body(Bytes::new())
    } else {
        full_body(Bytes::from(body_buf))
    };
    let out = if too_big {
        OutResp::error(StatusCode::PAYLOAD_TOO_LARGE)
    } else {
        router::handle_http(app.clone(), rt, conn, parts, body).await
    };
    let OutResp { status, headers, body, .. } = out;

    // 写回 h3：过滤逐跳头
    let mut builder = Response::builder().status(status);
    if let Some(h) = builder.headers_mut() {
        for (k, v) in headers.iter() {
            if matches!(k.as_str(), "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade") {
                continue;
            }
            h.append(k, v.clone());
        }
    }
    let head = builder.body(()).context("响应头构造失败")?;
    if let Err(e) = send.send_response(head).await {
        // 客户端可能已经取消请求
        tracing::debug!(error = %e, "h3 发送响应头失败");
        return Ok(());
    }
    match body {
        Payload::Full(b) => {
            if !b.is_empty() {
                if let Err(e) = send.send_data(b).await {
                    tracing::debug!(error = %e, "h3 发送响应体失败");
                    return Ok(());
                }
            }
        }
        Payload::Stream(mut s) => {
            while let Some(item) = s.next().await {
                match item {
                    Ok(BodyFrame::Data(d)) => {
                        if !d.is_empty() {
                            if let Err(e) = send.send_data(d).await {
                                tracing::debug!(error = %e, "h3 发送响应体失败");
                                return Ok(());
                            }
                        }
                    }
                    Ok(BodyFrame::Trailers(t)) => {
                        let _ = send.send_trailers(t).await;
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
    }
    let _ = send.finish().await;
    Ok(())
}
