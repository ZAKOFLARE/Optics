//! TLS 1.2/1.3 终止：SNI 多证书、ALPN(h2/http1.1)、会话缓存与票据、
//! 后量子混合密钥交换（X25519MLKEM768 等，由 aws-lc-rs 提供）、自签兜底。
//!
//! 说明（也是刻意的取舍，不提供假开关）：
//! - OCSP stapling / 0-RTT：rustls 服务端不提供 OCSP stapling 接口；0-RTT 有重放风险，
//!   与 Optical 一样统一关闭。所以配置里不出现这两个开关。
//! - `ssl_conf_command` 这类 OpenSSL 原始命令没有对应物，用 min/max_version、
//!   cipher_suites、key_exchange 三个结构化开关表达同等意图。

use crate::config::{resolve_path, TlsSection};
use anyhow::{anyhow, Context, Result};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::sign::CertifiedKey;
use tokio_rustls::rustls::ServerConfig as RustlsConfig;
use tokio_rustls::TlsAcceptor;

pub const DEFAULT_KX: [&str; 4] = ["x25519mlkem768", "x25519", "secp256r1", "secp384r1"];

pub fn install_crypto_provider() {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
}

pub fn lookup_kx_group(name: &str) -> Option<&'static dyn tokio_rustls::rustls::crypto::SupportedKxGroup> {
    use tokio_rustls::rustls::crypto::aws_lc_rs::kx_group as g;
    let key = name.trim().to_ascii_lowercase().replace(['-', '_'], "");
    Some(match key.as_str() {
        "x25519mlkem768" | "x25519kyber768" => g::X25519MLKEM768,
        "secp256r1mlkem768" | "p256mlkem768" => g::SECP256R1MLKEM768,
        "secp384r1mlkem1024" | "p384mlkem1024" => g::SECP384R1MLKEM1024,
        "mlkem768" => g::MLKEM768,
        "mlkem1024" => g::MLKEM1024,
        "x25519" => g::X25519,
        "secp256r1" | "p256" => g::SECP256R1,
        "secp384r1" | "p384" => g::SECP384R1,
        _ => return None,
    })
}

pub fn kx_groups(cfg: &TlsSection) -> Vec<&'static dyn tokio_rustls::rustls::crypto::SupportedKxGroup> {
    let names: Vec<&str> = if cfg.key_exchange.is_empty() {
        DEFAULT_KX.to_vec()
    } else {
        cfg.key_exchange.iter().map(|s| s.as_str()).collect()
    };
    let mut out = Vec::new();
    for n in names {
        if let Some(g) = lookup_kx_group(n) {
            if !out.iter().any(|x: &&'static dyn tokio_rustls::rustls::crypto::SupportedKxGroup| x.name() == g.name()) {
                out.push(g);
            }
        }
    }
    out
}

pub fn provider_for(cfg: &TlsSection) -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    let mut p = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
    let groups = kx_groups(cfg);
    if !groups.is_empty() {
        p.kx_groups = groups;
    }
    if !cfg.cipher_suites.is_empty() {
        let want: Vec<String> = cfg.cipher_suites.iter().map(|s| s.trim().to_ascii_uppercase()).collect();
        let filtered: Vec<_> = p
            .cipher_suites
            .iter()
            .filter(|cs| {
                let dbg = format!("{:?}", cs.suite()).to_ascii_uppercase();
                want.iter().any(|w| w == &dbg || dbg.ends_with(w))
            })
            .cloned()
            .collect();
        if !filtered.is_empty() {
            p.cipher_suites = filtered;
        }
    }
    Arc::new(p)
}

/// 密钥交换组的可读名字（诊断 / $ssl_kx 用）
pub fn kx_names(cfg: &TlsSection) -> Vec<String> {
    kx_groups(cfg).iter().map(|g| format!("{:?}", g.name())).collect()
}

#[derive(Debug)]
pub struct SniResolver {
    by_name: std::collections::HashMap<String, Arc<CertifiedKey>>,
    wildcard: Vec<(String, Arc<CertifiedKey>)>,
    default: Arc<CertifiedKey>,
}

impl tokio_rustls::rustls::server::ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: tokio_rustls::rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let Some(sni) = hello.server_name() else {
            return Some(self.default.clone());
        };
        let name = sni.to_ascii_lowercase();
        if let Some(ck) = self.by_name.get(&name) {
            return Some(ck.clone());
        }
        for (suffix, ck) in &self.wildcard {
            if let Some(rest) = name.strip_suffix(suffix.as_str()) {
                if !rest.is_empty() && !rest.contains('.') {
                    return Some(ck.clone());
                }
            }
        }
        Some(self.default.clone())
    }
}

fn parse_material(cert_pem: &str, key_pem: &str) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .context("解析证书 PEM 失败")?;
    if certs.is_empty() {
        return Err(anyhow!("证书文件里没有 CERTIFICATE 块"));
    }
    let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .context("解析私钥 PEM 失败")?
        .ok_or_else(|| anyhow!("私钥文件里没有 PKCS#8/PKCS#1/SEC1 私钥"))?;
    Ok((certs, key))
}

fn load_certified(cert_pem: &str, key_pem: &str) -> Result<Arc<CertifiedKey>> {
    let (certs, key) = parse_material(cert_pem, key_pem)?;
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let ck = CertifiedKey::from_der(certs, key, &provider).context("证书与私钥不匹配或算法不支持")?;
    Ok(Arc::new(ck))
}

pub struct TlsLoaded {
    pub cert_pem: String,
    pub key_pem: String,
    pub extras: Vec<(String, String, Vec<String>)>,
    pub self_signed: bool,
    pub cert_path: Option<PathBuf>,
}

fn read_pair(cert_path: &Path, key_path: &Path) -> Result<(String, String)> {
    let cert = std::fs::read_to_string(cert_path).with_context(|| format!("读取证书失败: {}", cert_path.display()))?;
    let key = std::fs::read_to_string(key_path).with_context(|| format!("读取私钥失败: {}", key_path.display()))?;
    Ok((cert, key))
}

fn san_list(cfg: &TlsSection, hosts: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in cfg.san.iter().chain(hosts.iter()) {
        let s = s.trim().trim_start_matches("*.").to_string();
        if !s.is_empty() && !out.iter().any(|x| x == &s) {
            out.push(s);
        }
    }
    for d in ["localhost", "127.0.0.1", "::1"] {
        if !out.iter().any(|x| x == d) {
            out.push(d.to_string());
        }
    }
    out
}

fn generate_self_signed(dir: &Path, name: &str, sans: &[String], days: u32) -> Result<(String, String, PathBuf)> {
    std::fs::create_dir_all(dir).ok();
    let cert_path = dir.join(format!("{name}.crt.pem"));
    let key_path = dir.join(format!("{name}.key.pem"));
    let mut params = rcgen::CertificateParams::new(sans.to_vec()).context("自签证书 SAN 无效")?;
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    let not_after = time::OffsetDateTime::now_utc() + time::Duration::days(days as i64);
    params.not_after = rcgen::date_time_ymd(not_after.year(), not_after.month() as u8, not_after.day());
    let key_pair = rcgen::KeyPair::generate().context("生成自签私钥失败")?;
    let cert = params.self_signed(&key_pair).context("生成自签证书失败")?;
    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();
    let _ = std::fs::write(&cert_path, &cert_pem);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    let _ = std::fs::write(&key_path, &key_pem);
    Ok((cert_pem, key_pem, cert_path))
}

/// 装载证书材料：配置的 cert/key → 失败按 `self_signed` 决定降级还是报错；
/// 没配 cert/key 直接自签。
pub fn load_material(cfg: &TlsSection, base_dir: &Path, cache_name: &str, hosts: &[String]) -> Result<TlsLoaded> {
    let configured = !cfg.cert.trim().is_empty() && !cfg.key.trim().is_empty();
    let san = san_list(cfg, hosts);
    if configured {
        let cp = resolve_path(base_dir, &cfg.cert);
        let kp = resolve_path(base_dir, &cfg.key);
        let attempt = read_pair(&cp, &kp).and_then(|(c, k)| {
            // 先真正装一遍，确保启动期就暴露不配对问题
            load_certified(&c, &k).map(|_| (c, k))
        });
        match attempt {
            Ok((cert_pem, key_pem)) => {
                let mut extras = Vec::new();
                for e in &cfg.certs {
                    if e.cert.trim().is_empty() || e.key.trim().is_empty() {
                        continue;
                    }
                    let ep = resolve_path(base_dir, &e.cert);
                    let ek = resolve_path(base_dir, &e.key);
                    match read_pair(&ep, &ek) {
                        Ok((c, k)) => match load_certified(&c, &k) {
                            Ok(_) => extras.push((c, k, e.domains.clone())),
                            Err(err) => tracing::warn!(cert = %ep.display(), error = %err, "SNI 附加证书装载失败，已跳过"),
                        },
                        Err(err) => tracing::warn!(error = %err, "SNI 附加证书读取失败，已跳过"),
                    }
                }
                return Ok(TlsLoaded { cert_pem, key_pem, extras, self_signed: false, cert_path: None });
            }
            Err(e) => {
                if !cfg.self_signed {
                    return Err(e.context("TLS 证书不可用且 self_signed = false"));
                }
                tracing::error!(error = %format!("{e:#}"), "配置的 TLS 证书不可用，退回自签证书继续服务");
            }
        }
    }
    let dir = base_dir.join(".optics-tls");
    let safe: String = cache_name.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    let (cert_pem, key_pem, cert_path) = generate_self_signed(&dir, &safe, &san, cfg.self_signed_days.max(1))?;
    Ok(TlsLoaded { cert_pem, key_pem, extras: Vec::new(), self_signed: true, cert_path: Some(cert_path) })
}

fn build_resolver(loaded: &TlsLoaded) -> Result<(Arc<SniResolver>, Vec<String>)> {
    let default = load_certified(&loaded.cert_pem, &loaded.key_pem)?;
    let mut by_name = std::collections::HashMap::new();
    let mut wildcard: Vec<(String, Arc<CertifiedKey>)> = Vec::new();
    let mut covered: Vec<String> = Vec::new();
    for (c, k, domains) in &loaded.extras {
        let ck = match load_certified(c, k) {
            Ok(ck) => ck,
            Err(e) => {
                tracing::warn!(error = %e, "SNI 附加证书不可用");
                continue;
            }
        };
        for d in domains {
            let d = d.trim().to_ascii_lowercase();
            if d.is_empty() {
                continue;
            }
            if let Some(suffix) = d.strip_prefix("*.") {
                wildcard.push((format!(".{suffix}"), ck.clone()));
                covered.push(d);
            } else {
                by_name.insert(d.clone(), ck.clone());
                covered.push(d);
            }
        }
    }
    Ok((Arc::new(SniResolver { by_name, wildcard, default }), covered))
}

fn protocol_versions(cfg: &TlsSection) -> &'static [&'static tokio_rustls::rustls::SupportedProtocolVersion] {
    use tokio_rustls::rustls::version;
    static V13: &[&tokio_rustls::rustls::SupportedProtocolVersion] = &[&version::TLS13];
    static V12: &[&tokio_rustls::rustls::SupportedProtocolVersion] = &[&version::TLS12];
    static V1213: &[&tokio_rustls::rustls::SupportedProtocolVersion] = &[&version::TLS13, &version::TLS12];
    match (cfg.min_version.as_str(), cfg.max_version.as_str()) {
        ("1.3", _) => V13,
        (_, "1.2") => V12,
        _ => V1213,
    }
}

pub fn build_server_config(cfg: &TlsSection, loaded: &TlsLoaded) -> Result<RustlsConfig> {
    let (resolver, _covered) = build_resolver(loaded)?;
    let mut server = RustlsConfig::builder_with_provider(provider_for(cfg))
        .with_protocol_versions(protocol_versions(cfg))
        .context("TLS 协议版本配置失败")?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    let alpn: Vec<Vec<u8>> = if cfg.alpn.is_empty() {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        cfg.alpn.iter().filter(|a| a.as_str() != "h3").map(|a| a.as_bytes().to_vec()).collect()
    };
    server.alpn_protocols = alpn;
    server.session_storage = tokio_rustls::rustls::server::ServerSessionMemoryCache::new(cfg.session_cache_size.max(1));
    server.send_tls13_tickets = if cfg.session_tickets { 2 } else { 0 };
    Ok(server)
}

/// TLS 传输层材料（带证书热载）。
pub struct TlsMaterial {
    pub cfg: TlsSection,
    pub base_dir: PathBuf,
    pub cache_name: String,
    pub hosts: Vec<String>,
    pub listener_addr: String,
    state: RwLock<TlsState>,
    pub kx: Vec<String>,
    pub versions: &'static str,
}

struct TlsState {
    acceptor: Arc<TlsAcceptor>,
    cert_pem: String,
    key_pem: String,
    covered: Vec<String>,
    self_signed: bool,
    cert_path: Option<PathBuf>,
    fingerprint: Vec<(PathBuf, Option<SystemTime>, u64)>,
    last_check: Instant,
}

impl TlsMaterial {
    pub fn build(
        cfg: TlsSection,
        base_dir: &Path,
        cache_name: &str,
        hosts: &[String],
        listener_addr: &str,
    ) -> Result<Arc<Self>> {
        install_crypto_provider();
        let loaded = load_material(&cfg, base_dir, cache_name, hosts)?;
        let server_cfg = build_server_config(&cfg, &loaded)?;
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let (_, covered) = build_resolver(&loaded)?;
        let fingerprint = fingerprint_paths(&cfg, base_dir);
        let versions: &'static str = match (cfg.min_version.as_str(), cfg.max_version.as_str()) {
            ("1.3", _) => "TLSv1.3",
            (_, "1.2") => "TLSv1.2",
            _ => "TLSv1.2/TLSv1.3",
        };
        let kx = kx_names(&cfg);
        Ok(Arc::new(Self {
            state: RwLock::new(TlsState {
                acceptor: Arc::new(acceptor),
                cert_pem: loaded.cert_pem,
                key_pem: loaded.key_pem,
                covered,
                self_signed: loaded.self_signed,
                cert_path: loaded.cert_path,
                fingerprint,
                last_check: Instant::now(),
            }),
            cfg,
            base_dir: base_dir.to_path_buf(),
            cache_name: cache_name.to_string(),
            hosts: hosts.to_vec(),
            listener_addr: listener_addr.to_string(),
            kx,
            versions,
        }))
    }

    /// 取当前 acceptor；按 cert_reload_secs 轮询证书文件指纹并在变化时原子替换。
    pub fn acceptor(&self) -> Arc<TlsAcceptor> {
        let interval = Duration::from_secs(self.cfg.cert_reload_secs.max(1));
        let due = {
            match self.state.read() {
                Ok(s) => s.last_check.elapsed() >= interval,
                Err(_) => false,
            }
        };
        if due {
            self.maybe_reload();
        }
        match self.state.read() {
            Ok(s) => s.acceptor.clone(),
            Err(p) => p.into_inner().acceptor.clone(),
        }
    }

    fn maybe_reload(&self) {
        let fp = fingerprint_paths(&self.cfg, &self.base_dir);
        {
            let Ok(mut s) = self.state.write() else { return };
            s.last_check = Instant::now();
            if s.fingerprint == fp {
                return;
            }
        }
        // 只在配置了外部证书时热载；自签不轮询
        if self.cfg.cert.trim().is_empty() {
            return;
        }
        match load_material_owned(&self.cfg, &self.base_dir, &self.cache_name, &self.hosts) {
            Ok(loaded) => match build_server_config(&self.cfg, &loaded) {
                Ok(sc) => {
                    let covered = build_resolver(&loaded).map(|(_, c)| c).unwrap_or_default();
                    let mut s = self.state.write().unwrap();
                    s.acceptor = Arc::new(TlsAcceptor::from(Arc::new(sc)));
                    s.cert_pem = loaded.cert_pem;
                    s.key_pem = loaded.key_pem;
                    s.covered = covered;
                    s.self_signed = loaded.self_signed;
                    s.fingerprint = fp;
                    tracing::info!(listener = %self.listener_addr, "TLS 证书已热加载");
                }
                Err(e) => tracing::warn!(error = %e, "证书热加载失败，继续使用旧证书"),
            },
            Err(e) => tracing::warn!(error = %format!("{e:#}"), "证书热加载失败，继续使用旧证书"),
        }
    }

    pub fn info(&self) -> TlsInfo {
        let s = self.state.read().unwrap();
        TlsInfo {
            cert_pem: s.cert_pem.clone(),
            key_pem: s.key_pem.clone(),
            covered: s.covered.clone(),
            self_signed: s.self_signed,
            cert_path: s.cert_path.clone(),
        }
    }
}

#[derive(Clone)]
pub struct TlsInfo {
    pub cert_pem: String,
    pub key_pem: String,
    pub covered: Vec<String>,
    pub self_signed: bool,
    pub cert_path: Option<PathBuf>,
}

fn load_material_owned(cfg: &TlsSection, base_dir: &Path, name: &str, hosts: &[String]) -> Result<TlsLoaded> {
    let mut cloned = cfg.clone();
    // 热加载失败时不允许悄悄换成自签：失败就保留旧证书
    cloned.self_signed = false;
    load_material(&cloned, base_dir, name, hosts)
}

fn fingerprint_paths(cfg: &TlsSection, base_dir: &Path) -> Vec<(PathBuf, Option<SystemTime>, u64)> {
    let mut paths: Vec<PathBuf> = Vec::new();
    if !cfg.cert.trim().is_empty() {
        paths.push(resolve_path(base_dir, &cfg.cert));
    }
    if !cfg.key.trim().is_empty() {
        paths.push(resolve_path(base_dir, &cfg.key));
    }
    for e in &cfg.certs {
        if !e.cert.trim().is_empty() {
            paths.push(resolve_path(base_dir, &e.cert));
        }
        if !e.key.trim().is_empty() {
            paths.push(resolve_path(base_dir, &e.key));
        }
    }
    paths
        .into_iter()
        .map(|p| {
            let md = std::fs::metadata(&p).ok();
            let mtime = md.as_ref().and_then(|m| m.modified().ok());
            let len = md.as_ref().map(|m| m.len()).unwrap_or(0);
            (p, mtime, len)
        })
        .collect()
}

/// 用同一对证书/同一份 provider 装出 QUIC 服务端配置（TLS1.3 + ALPN h3）。
pub fn build_quic_server_config(tls: &TlsSection, loaded: &TlsLoaded) -> Result<quinn::ServerConfig> {
    use tokio_rustls::rustls;
    const TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    let (certs, key) = parse_material(&loaded.cert_pem, &loaded.key_pem)?;
    let mut rcfg = rustls::ServerConfig::builder_with_provider(provider_for(tls))
        .with_protocol_versions(TLS13_ONLY)
        .context("QUIC 协议版本配置失败")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("QUIC 装载证书失败")?;
    rcfg.alpn_protocols = vec![b"h3".to_vec()];
    rcfg.max_early_data_size = 0;
    rcfg.session_storage = rustls::server::ServerSessionMemoryCache::new(tls.session_cache_size.max(1));
    rcfg.send_tls13_tickets = if tls.session_tickets { 2 } else { 0 };
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rcfg).context("QUIC 加密配置构建失败")?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(30).try_into().map_err(|e| anyhow!("idle timeout 非法: {e}"))?,
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    transport.max_concurrent_bidi_streams(256u32.into());
    // 连接迁移：默认即允许客户端换地址（NAT rebinding / 切网），这里不额外限制
    server.transport = Arc::new(transport);
    Ok(server)
}

