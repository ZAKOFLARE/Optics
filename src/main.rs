//! Optics：配置驱动的极简网关（nginx 能力矩阵的 Rust 实现）
//! 保留：自定义 `Server:` 字段、QUIC/HTTP3、后量子混合密钥交换（默认 X25519MLKEM768）。

mod auth;
mod cache;
mod compress;
mod config;
mod control;
mod fcgi;
mod filters;
mod h1;
mod hclient;
mod http;
mod log;
mod mail;
mod proxy;
mod quic;
mod resp;
mod router;
mod server;
mod static_serve;
mod state;
mod stats;
mod stream;
mod tls;
mod tunnel;
mod util;
mod vars;

use clap::Parser;
use config::Config;
use server::Server;
use state::{App, Runtime};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Parser, Debug)]
#[command(name = "optics", version, about = "Optics - 配置驱动的极简网关（nginx 能力矩阵的 Rust 实现）")]
struct Cli {
    /// 配置文件路径
    #[arg(short = 'c', long = "config", env = "OPTICS_CONFIG")]
    config: Option<PathBuf>,
    /// 只校验配置（相当于 nginx -t）
    #[arg(short = 't', long = "test")]
    test: bool,
    /// 校验并打印配置（相当于 nginx -T）
    #[arg(short = 'T', long = "dump")]
    dump: bool,
    /// 向运行中的实例发信号：reload | reopen | stop | quit（相当于 nginx -s）
    #[arg(short = 's', long = "signal")]
    signal: Option<String>,
}

fn find_config(arg: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = arg {
        return Ok(p);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join("optics.toml");
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?.join("optics.toml");
    if cwd.is_file() {
        return Ok(cwd);
    }
    Err("找不到配置文件：请用 -c/--config 指定，或设置 OPTICS_CONFIG，或在当前目录放置 optics.toml".into())
}

fn pid_path(cfg: &Config, base_dir: &Path) -> PathBuf {
    if cfg.server.pid_file.trim().is_empty() {
        base_dir.join("optics.pid")
    } else {
        config::resolve_path(base_dir, &cfg.server.pid_file)
    }
}

fn init_tracing(level: &str, error_log: &str, base_dir: &Path) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(format!("optics={level},warn")));
    let el = error_log.trim();
    if el == "off" {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(std::io::sink)
            .try_init();
        return;
    }
    if el.is_empty() || el == "stderr" || el == "stdout" {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).with_ansi(false).try_init();
        return;
    }
    let p = config::resolve_path(base_dir, el);
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match std::fs::OpenOptions::new().create(true).append(true).open(&p) {
        Ok(f) => {
            let shared = Arc::new(f);
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_writer(shared)
                .try_init();
        }
        Err(e) => {
            eprintln!("打开 error_log {} 失败（{e}），回退 stderr", p.display());
            let _ = tracing_subscriber::fmt().with_env_filter(filter).with_ansi(false).try_init();
        }
    }
}

#[cfg(unix)]
fn send_signal(pid: i32, sig: i32) -> Result<(), String> {
    let rc = unsafe { libc::kill(pid, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

fn do_signal(name: &str, cfg: &Config, base_dir: &Path) -> Result<(), String> {
    let pf = pid_path(cfg, base_dir);
    let txt = std::fs::read_to_string(&pf).map_err(|e| format!("读取 pid 文件 {} 失败: {e}（实例没在运行？）", pf.display()))?;
    let pid: i32 = txt.trim().parse().map_err(|_| format!("pid 文件 {} 内容非法: {txt:?}", pf.display()))?;
    #[cfg(unix)]
    {
        use std::process::Command;
        let sig = match name {
            "reload" => libc::SIGHUP,
            "reopen" => libc::SIGUSR1,
            "stop" => libc::SIGTERM,
            "quit" => libc::SIGQUIT,
            other => return Err(format!("未知信号: {other}（支持 reload | reopen | stop | quit）")),
        };
        match send_signal(pid, sig) {
            Ok(()) => {
                println!("optics: 已向 pid {pid} 发送 {name} 信号");
                let _ = Command::new("true").status();
                Ok(())
            }
            Err(e) => Err(format!("向 pid {pid} 发送信号失败: {e}")),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        Err(format!("当前平台不支持 -s {name}，请在服务管理器中重启进程"))
    }
}

fn main() {
    let cli = Cli::parse();
    let config_path = match find_config(cli.config.clone()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("optics: {e}");
            exit(1);
        }
    };
    let config_path = std::fs::canonicalize(&config_path).unwrap_or(config_path);
    let base_dir = config_path.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
    let text = match std::fs::read_to_string(&config_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("optics: 读取配置 {} 失败: {e}", config_path.display());
            exit(1);
        }
    };

    // -t / -T：语法 + 引用校验（不绑定端口、不生成自签证书）
    if cli.test || cli.dump {
        match config::parse_config(&text).and_then(|cfg| {
            state::validate_refs(&cfg, &base_dir)?;
            Ok(cfg)
        }) {
            Ok(_cfg) => {
                if cli.dump {
                    println!("{text}");
                }
                println!("optics: configuration file {} syntax is ok", config_path.display());
                println!("optics: configuration file {} test is successful", config_path.display());
                exit(0);
            }
            Err(e) => {
                eprintln!("optics: configuration file {} test failed", config_path.display());
                eprintln!("{e:#}");
                exit(1);
            }
        }
    }

    let cfg = match config::parse_config(&text) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("optics: 配置 {} 无效:\n{e:#}", config_path.display());
            exit(1);
        }
    };
    if let Some(sig) = &cli.signal {
        match do_signal(sig, &cfg, &base_dir) {
            Ok(()) => exit(0),
            Err(e) => {
                eprintln!("optics: {e}");
                exit(1);
            }
        }
    }

    // ---- run ----
    tls::install_crypto_provider();
    init_tracing(&cfg.server.log_level, &cfg.server.error_log, &base_dir);

    let workers = if cfg.server.worker_threads == 0 {
        std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(64)
    } else {
        cfg.server.worker_threads.min(1024)
    };
    let tokio_rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(workers).enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("optics: 创建 tokio 运行时失败: {e}");
            exit(1);
        }
    };

    let runtime = {
        let _guard = tokio_rt.enter();
        match Runtime::build(cfg.clone(), text.clone(), &base_dir, 1) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("optics: 构建运行时失败:\n{e:#}");
                exit(1);
            }
        }
    };
    let app = App::new(runtime, config_path.clone(), base_dir.clone());
    let pidfile = pid_path(&cfg, &base_dir);

    let code = tokio_rt.block_on(async move {
        let srv = Server::start(app.clone(), config_path.clone(), base_dir.clone()).await;
        if app.listen_failed.load(Ordering::Relaxed) {
            eprintln!("optics: 至少一个监听地址绑定失败，退出");
            let _ = std::fs::remove_file(&pidfile);
            return 1;
        }
        let _ = std::fs::write(&pidfile, format!("{}\n", std::process::id()));
        print_banner(&app, &config_path);

        // 信号循环
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut hup = signal(SignalKind::hangup()).expect("SIGHUP");
            let mut usr1 = signal(SignalKind::user_defined1()).expect("SIGUSR1");
            let mut term = signal(SignalKind::terminate()).expect("SIGTERM");
            let mut quit = signal(SignalKind::quit()).expect("SIGQUIT");
            let mut int = signal(SignalKind::interrupt()).expect("SIGINT");
            loop {
                tokio::select! {
                    _ = hup.recv() => {
                        match srv.reload().await {
                            Ok(()) => tracing::info!("SIGHUP：配置热重载完成"),
                            Err(e) => tracing::error!(error = %format!("{e:#}"), "SIGHUP：重载失败，继续使用旧配置"),
                        }
                    }
                    _ = usr1.recv() => {
                        srv.app.runtime().log.flush();
                        tracing::info!("SIGUSR1：访问日志已 flush");
                    }
                    _ = term.recv() => { tracing::info!("SIGTERM：开始优雅退出"); break; }
                    _ = quit.recv() => { tracing::info!("SIGQUIT：开始优雅退出"); break; }
                    _ = int.recv() => { tracing::info!("SIGINT：开始优雅退出"); break; }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }

        // 优雅退出：停止接入 → 等在途连接（有上限）→ flush 日志
        app.shutdown.store(true, Ordering::Relaxed);
        srv.shutdown().await;
        let deadline = Instant::now() + Duration::from_millis(app.runtime().cfg.server.graceful_shutdown_ms);
        while Instant::now() < deadline {
            if app.stats.active_conns.load(Ordering::Relaxed) <= 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        app.runtime().log.flush();
        if let Ok(cur) = std::fs::read_to_string(&pidfile) {
            if cur.trim() == std::process::id().to_string() {
                let _ = std::fs::remove_file(&pidfile);
            }
        }
        0
    });
    std::process::exit(code);
}

fn print_banner(app: &Arc<App>, config_path: &Path) {
    let rt = app.runtime();
    println!("optics {} (pid {})", env!("CARGO_PKG_VERSION"), std::process::id());
    println!("config: {}", config_path.display());
    for l in &rt.cfg.listeners {
        match &l.tls {
            Some(t) => {
                let mut extra = String::new();
                if let Some(m) = rt.tls.get(&l.address) {
                    let kx = m.kx.join(" > ");
                    extra = format!("  key_exchange: {kx}");
                    if m.info().self_signed {
                        extra.push_str("  (self-signed)");
                    }
                }
                if t.quic {
                    let udp = if t.quic_listen.trim().is_empty() { l.address.clone() } else { t.quic_listen.clone() };
                    println!("listen https://{}  +  h3/quic udp://{}{}", l.address, udp, extra);
                } else {
                    println!("listen https://{}{}", l.address, extra);
                }
            }
            None => println!("listen http://{}{}", l.address, if l.proxy_protocol { "  (proxy_protocol)" } else { "" }),
        }
    }
    for s in &rt.cfg.streams {
        println!("stream {}://{} -> {} ({})", s.protocol, s.listen, if s.proxy_pass.is_empty() { &s.upstream } else { &s.proxy_pass }, s.name);
    }
    for m in &rt.cfg.mail {
        println!("mail {}://{} -> {} ({})", m.protocol, m.listen, m.proxy_pass, m.name);
    }
    for t in &rt.cfg.tunnels {
        println!("tunnel connect://{} ({})", t.listen, t.name);
    }
    if !rt.cfg.control.listen.is_empty() {
        println!("control: http://{}", rt.cfg.control.listen);
    }
    println!(
        "vhosts: {}  upstreams: {}  caches: {}  server_header: {}",
        rt.vhosts.len(),
        rt.upstreams.len(),
        rt.caches.len(),
        if rt.cfg.server.server_header.is_empty() { "(removed)" } else { rt.cfg.server.server_header.as_str() }
    );
}
