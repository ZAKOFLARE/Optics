//! L4（stream）代理：TCP / UDP 转发、UDP 会话回收、向 upstream 发送 PROXY protocol v1/v2、
//! TLS 预读（SNI / ALPN 路由）、stream 层 TLS 终止、连上游 TLS + ALPN、具名 upstream 负载均衡。

use crate::config::StreamBlock;
use crate::proxy::{self, ConnStream};
use crate::state::Runtime;
use crate::tls::{self, TlsMaterial};
use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;

// ---------------------------------------------------------------------------
// PROXY protocol 头生成
// ---------------------------------------------------------------------------

pub fn proxy_header(version: &str, src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let v = version.trim().to_ascii_lowercase();
    if v == "v1" {
        let fam = if src.is_ipv4() && dst.is_ipv4() { "TCP4" } else { "TCP6" };
        format!("PROXY {fam} {} {} {} {}\r\n", src.ip(), dst.ip(), src.port(), dst.port()).into_bytes()
    } else if v == "v2" {
        let mut out: Vec<u8> = vec![0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A];
        out.push(0x21); // v2 PROXY
        match (src.ip(), dst.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                out.push(0x11); // TCP over IPv4
                out.extend_from_slice(&12u16.to_be_bytes());
                out.extend_from_slice(&s.octets());
                out.extend_from_slice(&d.octets());
                out.extend_from_slice(&src.port().to_be_bytes());
                out.extend_from_slice(&dst.port().to_be_bytes());
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                out.push(0x21); // TCP over IPv6
                out.extend_from_slice(&36u16.to_be_bytes());
                out.extend_from_slice(&s.octets());
                out.extend_from_slice(&d.octets());
                out.extend_from_slice(&src.port().to_be_bytes());
                out.extend_from_slice(&dst.port().to_be_bytes());
            }
            _ => {
                out.push(0x00);
                out.extend_from_slice(&0u16.to_be_bytes());
            }
        }
        out
    } else {
        Vec::new()
    }
}

// ---------------------------------------------------------------------------
// TLS ClientHello 预读（SNI + ALPN）
// ---------------------------------------------------------------------------

pub fn parse_client_hello(buf: &[u8]) -> Option<(Option<String>, Vec<String>)> {
    if buf.len() < 5 + 4 || buf[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let end = (5 + rec_len).min(buf.len());
    let mut p = 5usize;
    if buf.get(p)? != &0x01 {
        return None;
    }
    p += 4; // handshake type + length
    if p + 2 + 32 + 1 > end {
        return None;
    }
    p += 2 + 32; // version + random
    // session id
    let sid_len = *buf.get(p)? as usize;
    p += 1 + sid_len;
    if p + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
    p += 2 + cs_len;
    if p + 1 > end {
        return None;
    }
    let comp_len = *buf.get(p)? as usize;
    p += 1 + comp_len;
    if p + 2 > end {
        return None;
    }
    let ext_len = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
    p += 2;
    let ext_end = (p + ext_len).min(end);
    let mut sni: Option<String> = None;
    let mut alpn: Vec<String> = Vec::new();
    while p + 4 <= ext_end {
        let etype = u16::from_be_bytes([buf[p], buf[p + 1]]);
        let elen = u16::from_be_bytes([buf[p + 2], buf[p + 3]]) as usize;
        p += 4;
        if p + elen > ext_end {
            break;
        }
        let e = &buf[p..p + elen];
        match etype {
            0x0000 => {
                // server_name
                if e.len() >= 5 {
                    let list_len = u16::from_be_bytes([e[0], e[1]]) as usize;
                    let mut q = 2;
                    let lend = (2 + list_len).min(e.len());
                    while q + 3 <= lend {
                        let ntype = e[q];
                        let nlen = u16::from_be_bytes([e[q + 1], e[q + 2]]) as usize;
                        q += 3;
                        if q + nlen > lend {
                            break;
                        }
                        if ntype == 0 {
                            sni = Some(String::from_utf8_lossy(&e[q..q + nlen]).to_string());
                            break;
                        }
                        q += nlen;
                    }
                }
            }
            0x0010 => {
                // ALPN
                if e.len() >= 2 {
                    let list_len = u16::from_be_bytes([e[0], e[1]]) as usize;
                    let mut q = 2;
                    let lend = (2 + list_len).min(e.len());
                    while q < lend {
                        let l = e[q] as usize;
                        q += 1;
                        if q + l > lend {
                            break;
                        }
                        alpn.push(String::from_utf8_lossy(&e[q..q + l]).to_string());
                        q += l;
                    }
                }
            }
            _ => {}
        }
        p += elen;
    }
    Some((sni, alpn))
}

fn sni_matches(pattern: &str, sni: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let s = sni.to_ascii_lowercase();
    if p == s {
        return true;
    }
    if let Some(suf) = p.strip_prefix("*.") {
        return s.ends_with(&format!(".{suf}")) && s.len() > suf.len() + 1;
    }
    false
}

fn select_route(cfg: &StreamBlock, sni: Option<&str>, alpn: &[String]) -> Option<String> {
    // 先 SNI 精确 → SNI 泛域名 → ALPN → default
    if let Some(sni) = sni {
        for r in &cfg.routes {
            if !r.sni.is_empty() && !r.sni.contains('*') && r.sni.eq_ignore_ascii_case(sni) {
                return Some(r.proxy_pass.clone());
            }
        }
        for r in &cfg.routes {
            if r.sni.contains('*') && sni_matches(&r.sni, sni) {
                return Some(r.proxy_pass.clone());
            }
        }
    }
    for r in &cfg.routes {
        if !r.alpn.is_empty() && alpn.iter().any(|a| a == &r.alpn) {
            return Some(r.proxy_pass.clone());
        }
    }
    for r in &cfg.routes {
        if r.default {
            return Some(r.proxy_pass.clone());
        }
    }
    if !cfg.proxy_pass.is_empty() {
        return Some(cfg.proxy_pass.clone());
    }
    None
}

/// 选一个上游 SocketAddr：支持具名 upstream（轮询）或 host:port
async fn pick_target(rt: &Runtime, cfg: &StreamBlock, target: &str) -> Option<SocketAddr> {
    let t = target.trim();
    if !cfg.upstream.is_empty() && (t.is_empty() || t == cfg.upstream) {
        if let Some(up) = rt.upstreams.get(&cfg.upstream) {
            let n = up.servers.len();
            if n == 0 {
                return None;
            }
            let idx = (up.rr.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as usize) % n;
            let addrs = up.servers[idx].socket_addrs();
            if addrs.is_empty() {
                return None;
            }
            let a_idx = (up.incr.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as usize) % addrs.len();
            return Some(addrs[a_idx]);
        }
    }
    let t = t.trim_start_matches("tcp://").trim_start_matches("udp://");
    let (host, port) = crate::router::parse_host_port(t, 0);
    if port == 0 {
        return None;
    }
    let addr = if let Ok(ip) = host.parse::<IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        tokio::net::lookup_host((host.as_str(), port)).await.ok()?.next()?
    };
    Some(addr)
}

/// 连上游：TCP → 可选 PROXY protocol（先发明文头）→ 可选 TLS（ALPN 可配）
async fn connect_upstream(
    cfg: &StreamBlock,
    target: SocketAddr,
    client: SocketAddr,
    local: SocketAddr,
    timeout_ms: u64,
) -> Result<ConnStream, anyhow::Error> {
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let mut tcp = tokio::time::timeout(timeout, TcpStream::connect(target))
        .await
        .map_err(|_| anyhow!("连接上游 {target} 超时"))?
        .map_err(|e| anyhow!("连接上游 {target} 失败: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let pp = proxy_header(&cfg.proxy_protocol, client, local);
    if !pp.is_empty() {
        tcp.write_all(&pp).await.map_err(|e| anyhow!("写 PROXY protocol 失败: {e}"))?;
    }
    if !cfg.proxy_ssl {
        return Ok(ConnStream::Plain(tcp));
    }
    let alpn_vec: Vec<String> = cfg.proxy_ssl_alpn.clone();
    let alpn_refs: Vec<&str> = alpn_vec.iter().map(|s| s.as_str()).collect();
    let sni = if !cfg.proxy_ssl_name.is_empty() {
        cfg.proxy_ssl_name.clone()
    } else {
        // 用上游地址做 SNI（IP 也行），或上游原始主机名
        target.ip().to_string()
    };
    proxy::tls_wrap(tcp, cfg.proxy_ssl_verify, "", &sni, &alpn_refs, target, timeout_ms)
        .await
        .map_err(|e| anyhow!("上游 TLS 失败: {e}"))
}

pub async fn serve_stream(rt: Arc<Runtime>, cfg: StreamBlock) -> Result<()> {
    let proto = cfg.protocol.clone();
    if proto == "tcp" || proto == "both" {
        let rt2 = rt.clone();
        let cfg2 = cfg.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_stream_tcp(rt2, cfg2).await {
                tracing::error!(error = %e, "TCP stream 监听失败");
            }
        });
    }
    if proto == "udp" || proto == "both" {
        serve_stream_udp(rt, cfg).await?;
    }
    Ok(())
}

async fn serve_stream_tcp(rt: Arc<Runtime>, cfg: StreamBlock) -> Result<()> {
    let listener = TcpListener::bind(&cfg.listen).await.with_context(|| format!("绑定 stream 监听 {} 失败", cfg.listen))?;
    let tls_mat: Option<Arc<TlsMaterial>> = match &cfg.tls {
        Some(t) => Some(TlsMaterial::build(t.clone(), &rt.base_dir, &format!("stream-{}", cfg.listen), &[], &cfg.listen)?),
        None => None,
    };
    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let rt = rt.clone();
        let cfg = cfg.clone();
        let tls_mat = tls_mat.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_stream_tcp(rt, cfg, tls_mat, stream, peer).await {
                tracing::debug!(%peer, error = %e, "stream 连接结束");
            }
        });
    }
}

async fn handle_stream_tcp(rt: Arc<Runtime>, cfg: StreamBlock, tls_mat: Option<Arc<TlsMaterial>>, stream: TcpStream, peer: SocketAddr) -> Result<()> {
    let local = stream.local_addr().unwrap_or(peer);
    // 预读 ClientHello（ssl_preread 或 stream TLS 终止都需要知道 SNI/ALPN）
    let mut sni: Option<String> = None;
    let mut alpn_list: Vec<String> = Vec::new();
    if cfg.ssl_preread {
        let mut buf = [0u8; 4096];
        let n = match tokio::time::timeout(Duration::from_secs(5), stream.peek(&mut buf)).await {
            Ok(Ok(n)) => n,
            _ => 0,
        };
        if n > 0 {
            if let Some((s, a)) = parse_client_hello(&buf[..n]) {
                sni = s;
                alpn_list = a;
            }
        }
    }
    let has_pre_tls = sni.is_some() || !alpn_list.is_empty();

    let target_str = select_route(&cfg, sni.as_deref(), &alpn_list).ok_or_else(|| anyhow!("没有匹配的 stream 路由"))?;
    let target = pick_target(&rt, &cfg, &target_str).await.ok_or_else(|| anyhow!("stream 上游无法解析: {target_str}"))?;

    if let Some(mat) = &tls_mat {
        // stream 层 TLS 终止：客户端侧加密，网关解密后转发（上游可再 TLS）
        let acceptor = mat.acceptor();
        let tls_client = acceptor.accept(stream).await.map_err(|e| anyhow!("stream TLS 握手失败: {e}"))?;
        let (_, conn) = tls_client.get_ref();
        let c_sni = conn.server_name().unwrap_or("").to_string();
        let c_alpn: Vec<String> = conn.alpn_protocol().map(|p| vec![String::from_utf8_lossy(p).to_string()]).unwrap_or_default();
        // 终止后按真实 SNI/ALPN 重新选路
        let c_sni_ref: Option<&str> = if c_sni.is_empty() { sni.as_deref() } else { Some(c_sni.as_str()) };
        let t2 = select_route(&cfg, c_sni_ref, &c_alpn).unwrap_or(target_str);
        let target = pick_target(&rt, &cfg, &t2).await.unwrap_or(target);
        let mut upstream = connect_upstream(&cfg, target, peer, local, cfg.connect_timeout_ms).await?;
        let mut client = tls_client;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // 透传模式：
    // 1) 若连上游要走 TLS 且需要把客户端的 ClientHello 透传给上游（不终止），保持明文 COPY
    // 2) 普通 TCP：可选先写 PROXY protocol
    if cfg.proxy_ssl {
        // 先把客户端侧当成“待 TLS 上游”的流：目标已选，但源字节原样转发不合适（PROXY protocol 需明文前置）
        // 简化正确处理：连接上游 TCP → 写 PROXY header → 在同一个 TCP 上完成到上游的 TLS 握手 → 再双向拷贝
        let mut upstream = connect_upstream(&cfg, target, peer, local, cfg.connect_timeout_ms).await?;
        let mut client = stream;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }
    let _ = has_pre_tls;
    let mut upstream = TcpStream::connect(target).await.with_context(|| format!("连接上游 {target} 失败"))?;
    let _ = upstream.set_nodelay(true);
    let pp = proxy_header(&cfg.proxy_protocol, peer, local);
    if !pp.is_empty() {
        upstream.write_all(&pp).await?;
    }
    let mut client = stream;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

// ---------------------------------------------------------------------------
// UDP：按客户端地址建会话，每个会话绑定一个上游 UdpSocket；空闲超时回收
// ---------------------------------------------------------------------------

struct UdpSession {
    upstream: Arc<UdpSocket>,
    last: Instant,
}

async fn serve_stream_udp(rt: Arc<Runtime>, cfg: StreamBlock) -> Result<()> {
    let sock = UdpSocket::bind(&cfg.listen).await.with_context(|| format!("绑定 UDP stream 监听 {} 失败", cfg.listen))?;
    let sock = Arc::new(sock);
    let sessions: Arc<Mutex<HashMap<SocketAddr, UdpSession>>> = Arc::new(Mutex::new(HashMap::new()));
    let timeout = Duration::from_secs(cfg.udp_session_timeout_secs.max(1));
    let mut buf = vec![0u8; 65535];

    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(error = %e, "UDP 接收失败");
                continue;
            }
        };
        let data = buf[..n].to_vec();
        // 找/建会话
        let upstream_opt = {
            let mut map = sessions.lock().await;
            if let Some(s) = map.get_mut(&peer) {
                s.last = Instant::now();
                Some((s.upstream.clone(), false))
            } else {
                None
            }
        };
        let (up_sock, created) = match upstream_opt {
            Some((u, _)) => (u, false),
            None => {
                let Some(target) = pick_target(&rt, &cfg, &cfg.proxy_pass).await else {
                    continue;
                };
                let bind_addr = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                let Ok(u) = UdpSocket::bind(bind_addr).await else { continue };
                if u.connect(target).await.is_err() {
                    continue;
                }
                let u = Arc::new(u);
                sessions.lock().await.insert(peer, UdpSession { upstream: u.clone(), last: Instant::now() });
                (u, true)
            }
        };
        let _ = up_sock.send(&data).await;
        if created {
            let sock2 = sock.clone();
            let sessions2 = sessions.clone();
            let up2 = up_sock.clone();
            tokio::spawn(async move {
                let mut rbuf = vec![0u8; 65535];
                while let Ok(Ok(m)) = tokio::time::timeout(timeout, up2.recv(&mut rbuf)).await {
                    let _ = sock2.send_to(&rbuf[..m], peer).await;
                    if let Some(s) = sessions2.lock().await.get_mut(&peer) {
                        s.last = Instant::now();
                    }
                }
                sessions2.lock().await.remove(&peer);
            });
        }
    }
}

#[allow(dead_code)]
fn _u(_: &[u8]) {
    let _ = tls::DEFAULT_KX;
}
