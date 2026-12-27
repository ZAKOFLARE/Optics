//! 邮件代理（POP3 / IMAP / SMTP）：透明转发 + 隐式 TLS + STARTTLS/STLS 卸载（客户端侧 TLS 终止）
//! + 向 upstream 发送 PROXY protocol v1/v2 + 可选 upstream TLS。

use crate::config::MailBlock;
use crate::proxy::{self, ConnStream};
use crate::state::Runtime;
use crate::tls::TlsMaterial;
use anyhow::{anyhow, Context, Result};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskCtx, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

enum ClientIo {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl AsyncRead for ClientIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            ClientIo::Plain(s) => Pin::new(s).poll_read(cx, buf),
            ClientIo::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}
impl AsyncWrite for ClientIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match self.as_mut().get_mut() {
            ClientIo::Plain(s) => Pin::new(s).poll_write(cx, buf),
            ClientIo::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            ClientIo::Plain(s) => Pin::new(s).poll_flush(cx),
            ClientIo::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            ClientIo::Plain(s) => Pin::new(s).poll_shutdown(cx),
            ClientIo::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub async fn serve_mail(rt: Arc<Runtime>, cfg: MailBlock) -> Result<()> {
    let listener = TcpListener::bind(&cfg.listen).await.with_context(|| format!("绑定 mail 监听 {} 失败", cfg.listen))?;
    let tls_mat: Option<Arc<TlsMaterial>> = match &cfg.tls {
        Some(t) => Some(TlsMaterial::build(t.clone(), &rt.base_dir, &format!("mail-{}", cfg.listen), &[], &cfg.listen)?),
        None => None,
    };
    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let cfg = cfg.clone();
        let mat = tls_mat.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_mail(cfg, mat, stream, peer).await {
                tracing::debug!(%peer, error = %e, "mail 连接结束");
            }
        });
    }
}

async fn handle_mail(cfg: MailBlock, tls_mat: Option<Arc<TlsMaterial>>, stream: TcpStream, peer: SocketAddr) -> Result<()> {
    let local = stream.local_addr().unwrap_or(peer);
    let protocol = cfg.protocol.to_ascii_lowercase();
    // 隐式 TLS 端口（SMTPS 465 / IMAPS 993 / POP3S 995）与 STARTTLS 端口（25/143/110）的区别由配置决定：
    // starttls_terminate = false 且配了 tls → 视为隐式 TLS 端口；starttls_terminate = true → 先明文再 STARTTLS 升级。
    let implicit_tls = tls_mat.is_some() && !cfg.starttls_terminate;

    // 连接上游
    let target_s = cfg.proxy_pass.trim().trim_start_matches("tcp://");
    let (host, port) = crate::router::parse_host_port(target_s, if cfg.upstream_tls { 465 } else { 25 });
    let addr: SocketAddr = if let Ok(ip) = host.parse() {
        SocketAddr::new(ip, port)
    } else {
        tokio::net::lookup_host((host.as_str(), port)).await?.next().ok_or_else(|| anyhow!("上游解析失败: {host}"))?
    };
    let timeout = Duration::from_millis(cfg.connect_timeout_ms.max(1));
    let mut tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| anyhow!("连接上游 {addr} 超时"))?
        .with_context(|| format!("连接上游 {addr} 失败"))?;
    let _ = tcp.set_nodelay(true);
    let pp = crate::stream::proxy_header(&cfg.proxy_protocol, peer, local);
    if !pp.is_empty() {
        tcp.write_all(&pp).await?;
    }
    let upstream: ConnStream = if cfg.upstream_tls {
        proxy::tls_wrap(tcp, cfg.upstream_tls_verify, "", &host, &[], addr, cfg.connect_timeout_ms)
            .await
            .map_err(|e| anyhow!("上游 TLS 失败: {e}"))?
    } else {
        ConnStream::Plain(tcp)
    };

    if implicit_tls {
        let mat = tls_mat.unwrap();
        let acceptor = mat.acceptor();
        let t = acceptor.accept(stream).await.map_err(|e| anyhow!("mail TLS 握手失败: {e}"))?;
        let mut c = ClientIo::Tls(Box::new(t));
        let mut up = upstream;
        let _ = tokio::time::timeout(Duration::from_secs(cfg.proxy_timeout_secs.max(1)), tokio::io::copy_bidirectional(&mut c, &mut up)).await;
        return Ok(());
    }

    if cfg.starttls_terminate {
        if let Some(mat) = tls_mat {
            match starttls_phase(&protocol, stream, upstream, cfg.proxy_timeout_secs).await? {
                Phase1::Closed => return Ok(()),
                Phase1::Upgraded(plain_client, mut up) => {
                    let acceptor = mat.acceptor();
                    let tls = match tokio::time::timeout(Duration::from_secs(15), acceptor.accept(plain_client)).await {
                        Ok(Ok(t)) => t,
                        _ => return Ok(()),
                    };
                    let mut c = ClientIo::Tls(Box::new(tls));
                    let _ = tokio::time::timeout(Duration::from_secs(cfg.proxy_timeout_secs.max(1)), tokio::io::copy_bidirectional(&mut c, &mut up)).await;
                    return Ok(());
                }
            }
        }
    }

    // 纯透传
    let mut client = ClientIo::Plain(stream);
    let mut upstream = upstream;
    let _ = tokio::time::timeout(Duration::from_secs(cfg.proxy_timeout_secs.max(1)), tokio::io::copy_bidirectional(&mut client, &mut upstream)).await;
    Ok(())
}

enum Phase1 {
    Closed,
    Upgraded(TcpStream, ConnStream),
}

/// STARTTLS 卸载第一阶段：明文双向转发，客户端发 STARTTLS/STLS 且上游同意后，把两侧连接原样交回。
async fn starttls_phase(protocol: &str, mut client: TcpStream, mut upstream: ConnStream, timeout_secs: u64) -> Result<Phase1> {
    let mut cbuf = [0u8; 8192];
    let mut ubuf = [0u8; 8192];
    let mut awaiting: Option<String> = None; // IMAP tag 或空串（SMTP/POP3）
    let mut up_line_buf: Vec<u8> = Vec::new();
    let _ = timeout_secs;

    loop {
        tokio::select! {
            r = client.read(&mut cbuf) => {
                let n = match r { Ok(n) => n, Err(_) => return Ok(Phase1::Closed) };
                if n == 0 { return Ok(Phase1::Closed); }
                let data = &cbuf[..n];
                if awaiting.is_none() {
                    if let Some(tag) = detect_starttls(protocol, data) {
                        awaiting = Some(tag);
                    }
                }
                if upstream.write_all(data).await.is_err() { return Ok(Phase1::Closed); }
                if upstream.flush().await.is_err() { return Ok(Phase1::Closed); }
            }
            r = upstream.read(&mut ubuf) => {
                let n = match r { Ok(n) => n, Err(_) => return Ok(Phase1::Closed) };
                if n == 0 { return Ok(Phase1::Closed); }
                let data = &ubuf[..n];
                if client.write_all(data).await.is_err() || client.flush().await.is_err() {
                    return Ok(Phase1::Closed);
                }
                if let Some(tag) = awaiting.clone() {
                    up_line_buf.extend_from_slice(data);
                    let mut ok = false;
                    let mut failed = false;
                    while let Some(pos) = up_line_buf.iter().position(|b| *b == b'\n') {
                        let line: Vec<u8> = up_line_buf.drain(..=pos).collect();
                        let line_s = String::from_utf8_lossy(&line);
                        let l = line_s.trim_end_matches(['\r', '\n']);
                        let lu = l.to_ascii_uppercase();
                        let is_ok = match protocol {
                            "smtp" => l.starts_with("220"),
                            "pop3" => lu.starts_with("+OK"),
                            "imap" => lu.starts_with(&format!("{} OK", tag.to_ascii_uppercase())),
                            _ => false,
                        };
                        let is_fail = match protocol {
                            "smtp" => l.len() >= 3 && l.as_bytes()[0].is_ascii_digit() && !l.starts_with('2'),
                            "pop3" => lu.starts_with("-ERR"),
                            "imap" => lu.starts_with(&format!("{} NO", tag.to_ascii_uppercase())) || lu.starts_with(&format!("{} BAD", tag.to_ascii_uppercase())),
                            _ => false,
                        };
                        if is_ok {
                            ok = true;
                            break;
                        }
                        if is_fail {
                            failed = true;
                            break;
                        }
                    }
                    if ok {
                        return Ok(Phase1::Upgraded(client, upstream));
                    }
                    if failed {
                        awaiting = None;
                        up_line_buf.clear();
                    }
                }
            }
        }
    }
}

/// 识别客户端数据里的 STARTTLS 命令；返回 IMAP tag（SMTP/POP3 返回空串）
fn detect_starttls(protocol: &str, data: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(data);
    for line in s.split(['\r', '\n']) {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let upper = l.to_ascii_uppercase();
        match protocol {
            "smtp" => {
                if upper == "STARTTLS" {
                    return Some(String::new());
                }
            }
            "pop3" => {
                if upper == "STLS" {
                    return Some(String::new());
                }
            }
            "imap" => {
                let mut it = l.split_whitespace();
                if let (Some(tag), Some(cmd)) = (it.next(), it.next()) {
                    if cmd.eq_ignore_ascii_case("STARTTLS") {
                        return Some(tag.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    None
}
