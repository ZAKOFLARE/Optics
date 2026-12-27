//! 服务生命周期管理：监听器增删、QUIC / stream / mail / tunnel / control 任务重启、SIGHUP 热重载。

use crate::http;
use crate::state::{App, Runtime};
use crate::tls;
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::task::JoinHandle;

#[derive(Default)]
struct Manager {
    http: HashMap<String, Vec<JoinHandle<()>>>,
    extras: Vec<JoinHandle<()>>,
    control: Option<JoinHandle<()>>,
    control_addr: String,
}

pub struct Server {
    pub app: Arc<App>,
    pub config_path: PathBuf,
    pub base_dir: PathBuf,
    manager: tokio::sync::Mutex<Manager>,
}

impl Server {
    pub async fn start(app: Arc<App>, config_path: PathBuf, base_dir: PathBuf) -> Arc<Self> {
        let s = Arc::new(Self {
            app,
            config_path,
            base_dir,
            manager: tokio::sync::Mutex::new(Manager::default()),
        });
        s.sync().await;
        s
    }

    pub async fn sync(self: &Arc<Self>) {
        let mut mgr = self.manager.lock().await;
        let app = self.app.clone();
        let rt = app.runtime();
        let cfg_workers = rt.cfg.server.worker_threads;
        let workers = if cfg_workers == 0 {
            std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(64)
        } else {
            cfg_workers.min(1024)
        };

        // ---- HTTP 监听器：保留未变地址的 accept 循环，增删差异 ----
        let wanted: HashSet<String> = rt.cfg.listeners.iter().map(|l| l.address.clone()).collect();
        let stale: Vec<String> = mgr.http.keys().filter(|a| !wanted.contains(*a)).cloned().collect();
        for addr in stale {
            if let Some(hs) = mgr.http.remove(&addr) {
                for h in hs {
                    h.abort();
                }
                tracing::info!(addr = %addr, "监听器已移除");
            }
        }
        for l in &rt.cfg.listeners {
            if mgr.http.contains_key(&l.address) {
                continue;
            }
            match http::bind_listeners(&l.address, workers, rt.cfg.server.reuseport) {
                Ok(listeners) => {
                    let n = listeners.len();
                    let mut handles = Vec::with_capacity(n);
                    for sock in listeners {
                        handles.push(http::spawn_accept_loop(app.clone(), l.address.clone(), sock));
                    }
                    mgr.http.insert(l.address.clone(), handles);
                    tracing::info!(addr = %l.address, sockets = n, protocol = %l.protocol, "监听已启动");
                }
                Err(e) => {
                    app.listen_failed.store(true, Ordering::Relaxed);
                    tracing::error!(addr = %l.address, error = %e, "监听绑定失败");
                }
            }
        }

        // ---- QUIC / stream / mail / tunnel / control：整体按新配置重启 ----
        for h in mgr.extras.drain(..) {
            h.abort();
        }
        for l in &rt.cfg.listeners {
            let Some(t) = &l.tls else { continue };
            if !t.quic {
                continue;
            }
            let Some(mat) = rt.tls.get(&l.address) else { continue };
            let info = mat.info();
            let loaded = tls::TlsLoaded { cert_pem: info.cert_pem, key_pem: info.key_pem, extras: Vec::new(), self_signed: info.self_signed, cert_path: info.cert_path };
            match tls::build_quic_server_config(t, &loaded) {
                Ok(qcfg) => {
                    let udp = if t.quic_listen.trim().is_empty() { l.address.clone() } else { t.quic_listen.clone() };
                    let a = app.clone();
                    let la = l.address.clone();
                    let udp2 = udp.clone();
                    let h = tokio::spawn(async move {
                        if let Err(e) = crate::quic::serve_quic(a, la, udp2.clone(), qcfg).await {
                            tracing::error!(error = %format!("{e:#}"), udp = %udp2, "QUIC 监听退出");
                        }
                    });
                    mgr.extras.push(h);
                    tracing::info!(tcp = %l.address, udp = %udp, "HTTP/3 (QUIC) 监听已启动");
                }
                Err(e) => tracing::error!(addr = %l.address, error = %format!("{e:#}"), "QUIC 配置失败，跳过 HTTP/3"),
            }
        }
        for st in &rt.cfg.streams {
            let rt2 = rt.clone();
            let c = st.clone();
            let name = st.name.clone();
            let listen = st.listen.clone();
            mgr.extras.push(tokio::spawn(async move {
                if let Err(e) = crate::stream::serve_stream(rt2, c).await {
                    tracing::error!(stream = %name, listen = %listen, error = %format!("{e:#}"), "stream 服务退出");
                }
            }));
        }
        for m in &rt.cfg.mail {
            let rt2 = rt.clone();
            let c = m.clone();
            let name = m.name.clone();
            let listen = m.listen.clone();
            mgr.extras.push(tokio::spawn(async move {
                if let Err(e) = crate::mail::serve_mail(rt2, c).await {
                    tracing::error!(mail = %name, listen = %listen, error = %format!("{e:#}"), "mail 服务退出");
                }
            }));
        }
        for t in &rt.cfg.tunnels {
            let rt2 = rt.clone();
            let c = t.clone();
            let name = t.name.clone();
            let listen = t.listen.clone();
            mgr.extras.push(tokio::spawn(async move {
                if let Err(e) = crate::tunnel::serve_tunnel(rt2, c).await {
                    tracing::error!(tunnel = %name, listen = %listen, error = %format!("{e:#}"), "tunnel 服务退出");
                }
            }));
        }
        let ctl = rt.cfg.control.listen.trim().to_string();
        // 地址没变就保留原 control 任务（handler 每请求读最新 runtime，不需要跟着 reload 重启）
        if mgr.control_addr != ctl || (ctl.is_empty() && mgr.control.is_some()) {
            if let Some(h) = mgr.control.take() {
                h.abort();
            }
            mgr.control_addr.clear();
        }
        if !ctl.is_empty() && mgr.control.is_none() {
            let srv = self.clone();
            let allow = rt.cfg.control.allow.clone();
            let ctl2 = ctl.clone();
            let fut: std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> =
                Box::pin(crate::control::serve_control(srv, ctl2.clone(), allow));
            mgr.control = Some(tokio::spawn(async move {
                if let Err(e) = fut.await {
                    tracing::error!(listen = %ctl2, error = %format!("{e:#}"), "control API 退出");
                }
            }));
            mgr.control_addr = ctl.clone();
            tracing::info!(listen = %ctl, "Control API 已启动");
        }
    }

    /// 重新读取配置文件 → 校验 → 构建 Runtime → 原子替换 → 同步监听器
    #[cfg_attr(not(unix), allow(dead_code))]
    pub async fn reload(self: &Arc<Self>) -> Result<()> {
        self.reload_boxed().await
    }

    /// 装箱版本：避免 control API → reload → sync → 重建 control 的 async opaque 类型环
    pub fn reload_boxed(self: &Arc<Self>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>> {
        let this = self.clone();
        Box::pin(async move {
            let _g = this.app.reload_lock.lock().await;
            let text = tokio::fs::read_to_string(&this.config_path)
                .await
                .with_context(|| format!("读取配置 {} 失败", this.config_path.display()))?;
            let cfg = crate::config::parse_config(&text).map_err(|e| anyhow::anyhow!("配置无效: {e:#}"))?;
            let ver = this.app.runtime().version + 1;
            let rt = Runtime::build(cfg, text, &this.base_dir, ver).map_err(|e| anyhow::anyhow!("构建运行时失败: {e:#}"))?;
            this.app.rt.store(rt);
            this.app.reloads.fetch_add(1, Ordering::Relaxed);
            this.sync().await;
            tracing::info!(config_version = ver, "配置已热重载");
            Ok(())
        })
    }

    pub async fn shutdown(self: &Arc<Self>) {
        let mut mgr = self.manager.lock().await;
        for (_, hs) in mgr.http.drain() {
            for h in hs {
                h.abort();
            }
        }
        for h in mgr.extras.drain(..) {
            h.abort();
        }
        if let Some(h) = mgr.control.take() {
            h.abort();
        }
    }
}
