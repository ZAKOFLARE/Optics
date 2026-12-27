//! 访问日志：combined / json / 自定义变量模板，支持条件与独立缓冲。

use crate::config::Config;
use crate::util;
use crate::vars::{self, VarCtx};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const COMBINED: &str = r#"$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent""#;
pub const COMMON: &str = r#"$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent"#;

pub struct AccessFile {
    writer: BufWriter<File>,
}

impl AccessFile {
    fn open(path: &str, buffer: usize, base_dir: &Path) -> std::io::Result<Self> {
        let p = crate::config::resolve_path(base_dir, path);
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let f = OpenOptions::new().create(true).append(true).open(&p)?;
        Ok(Self { writer: BufWriter::with_capacity(buffer.max(1024), f) })
    }
}

pub struct LogSink {
    pub base_dir: PathBuf,
    pub global_path: Option<String>,
    pub global_format: String,
    pub global_if: String,
    pub buffer: usize,
    pub formats: HashMap<String, String>,
    file: Mutex<Option<AccessFile>>,
    extras: Mutex<HashMap<String, Arc<Mutex<AccessFile>>>>,
}

fn normalize_target(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() || t == "off" {
        None
    } else {
        Some(t.to_string())
    }
}

fn is_file_target(t: &str) -> bool {
    t != "stdout" && t != "stderr"
}

impl LogSink {
    /// 这个请求有没有可能写访问日志（关闭时跳过 VarCtx 构造，热路径省一大截）
    pub fn enabled_for(&self, loc_target: Option<&str>) -> bool {
        match loc_target {
            Some(t) => normalize_target(t).is_some(),
            None => self.global_path.is_some(),
        }
    }

    pub fn new(cfg: &Config, base_dir: &Path) -> Arc<Self> {
        let s = &cfg.server;
        let global_path = normalize_target(&s.access_log);
        let mut formats: HashMap<String, String> = cfg.log_formats.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        formats.entry("combined".into()).or_insert_with(|| COMBINED.into());
        formats.entry("common".into()).or_insert_with(|| COMMON.into());
        let global_format = resolve_format(&s.access_log_format, &formats);
        let file = match &global_path {
            Some(p) if is_file_target(p) => AccessFile::open(p, s.access_log_buffer, base_dir).ok(),
            _ => None,
        };
        Arc::new(Self {
            base_dir: base_dir.to_path_buf(),
            global_path,
            global_format,
            global_if: s.access_log_if.clone(),
            buffer: s.access_log_buffer,
            formats,
            file: Mutex::new(file),
            extras: Mutex::new(HashMap::new()),
        })
    }

    pub fn flush(&self) {
        if let Ok(mut g) = self.file.lock() {
            if let Some(f) = g.as_mut() {
                let _ = f.writer.flush();
            }
        }
        if let Ok(m) = self.extras.lock() {
            for w in m.values() {
                if let Ok(mut f) = w.lock() {
                    let _ = f.writer.flush();
                }
            }
        }
    }

    /// 写一条访问日志。loc_* 是 location 级覆盖（None = 用全局）。
    pub fn access(&self, ctx: &VarCtx, loc_target: Option<&str>, loc_format: Option<&str>, loc_if: Option<&str>) {
        let target = match loc_target {
            Some(t) => normalize_target(t),
            None => self.global_path.clone(),
        };
        let Some(target) = target else { return };
        let cond = loc_if.map(|s| s.to_string()).unwrap_or_else(|| self.global_if.clone());
        if !cond.trim().is_empty() && !vars::eval_expr(&cond, ctx) {
            return;
        }
        let fmt_raw = loc_format.map(|s| s.to_string()).unwrap_or_else(|| self.global_format.clone());
        let line_body = if fmt_raw == "json" {
            format_json(ctx)
        } else {
            let tpl = self.formats.get(&fmt_raw).cloned().unwrap_or(fmt_raw);
            vars::expand(&tpl, ctx)
        };
        let line = format!("{line_body}\n");
        if !is_file_target(&target) {
            match target.as_str() {
                "stdout" => {
                    let mut o = std::io::stdout();
                    let _ = o.write_all(line.as_bytes());
                    let _ = o.flush();
                }
                "stderr" => {
                    let _ = std::io::stderr().write_all(line.as_bytes());
                }
                _ => {}
            }
            return;
        }
        let is_global = self.global_path.as_deref() == Some(target.as_str());
        if is_global {
            let mut guard = self.file.lock().unwrap();
            if guard.is_none() {
                *guard = AccessFile::open(&target, self.buffer, &self.base_dir).ok();
            }
            if let Some(f) = guard.as_mut() {
                if f.writer.write_all(line.as_bytes()).is_ok() && self.buffer == 0 {
                    let _ = f.writer.flush();
                }
            }
            return;
        }
        let w = {
            let mut extras = self.extras.lock().unwrap();
            extras
                .entry(target.clone())
                .or_insert_with(|| {
                    Arc::new(Mutex::new(
                        AccessFile::open(&target, self.buffer, &self.base_dir).unwrap_or(AccessFile { writer: BufWriter::new(dev_null()) }),
                    ))
                })
                .clone()
        };
        let mut f = match w.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if f.writer.write_all(line.as_bytes()).is_ok() && self.buffer == 0 {
            let _ = f.writer.flush();
        }
    }
}

fn resolve_format(f: &str, formats: &HashMap<String, String>) -> String {
    if let Some(t) = formats.get(f) {
        t.clone()
    } else {
        f.to_string()
    }
}

fn dev_null() -> File {
    #[cfg(unix)]
    {
        OpenOptions::new().write(true).open("/dev/null").unwrap_or_else(|_| temp_fallback())
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new().write(true).open("NUL").unwrap_or_else(|_| temp_fallback())
    }
}

fn temp_fallback() -> File {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(std::env::temp_dir().join("optics-access-fallback.log"))
        .expect("无法打开兜底日志文件")
}

pub fn format_json(ctx: &VarCtx) -> String {
    let mut s = String::with_capacity(512);
    let mut first = true;
    let kv = |s: &mut String, first: &mut bool, k: &str, v: &str| {
        if !*first {
            s.push(',');
        }
        *first = false;
        s.push('"');
        s.push_str(k);
        s.push_str("\":\"");
        s.push_str(&util::json_escape(v));
        s.push('"');
    };
    s.push('{');
    kv(&mut s, &mut first, "time", &util::time_iso8601());
    kv(&mut s, &mut first, "msec", &format!("{:.3}", util::now_millis() as f64 / 1000.0));
    kv(&mut s, &mut first, "remote_addr", ctx.real_ip());
    kv(&mut s, &mut first, "remote_user", &ctx.remote_user);
    kv(&mut s, &mut first, "method", &ctx.method);
    kv(&mut s, &mut first, "scheme", &ctx.scheme);
    kv(&mut s, &mut first, "host", &ctx.host);
    kv(&mut s, &mut first, "server_name", &ctx.server_name);
    kv(&mut s, &mut first, "uri", &ctx.uri);
    kv(&mut s, &mut first, "args", &ctx.args);
    kv(&mut s, &mut first, "request_uri", &ctx.request_uri);
    kv(&mut s, &mut first, "status", &ctx.status.to_string());
    kv(&mut s, &mut first, "body_bytes_sent", &ctx.body_bytes_sent.to_string());
    kv(&mut s, &mut first, "bytes_sent", &ctx.bytes_sent.to_string());
    kv(&mut s, &mut first, "request_length", &ctx.request_length.to_string());
    kv(&mut s, &mut first, "request_time", &format!("{:.3}", ctx.request_time_ms / 1000.0));
    kv(&mut s, &mut first, "http_user_agent", ctx.headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or(""));
    kv(&mut s, &mut first, "http_referer", ctx.headers.get("referer").and_then(|v| v.to_str().ok()).unwrap_or(""));
    kv(&mut s, &mut first, "upstream_addr", &ctx.upstream_addr);
    kv(&mut s, &mut first, "upstream_status", &ctx.upstream_status);
    kv(&mut s, &mut first, "upstream_response_time", &ctx.upstream_response_time);
    kv(&mut s, &mut first, "upstream_cache_status", &ctx.upstream_cache_status);
    kv(&mut s, &mut first, "content_type", &ctx.content_type);
    kv(&mut s, &mut first, "ssl_protocol", &ctx.ssl_protocol);
    kv(&mut s, &mut first, "ssl_cipher", &ctx.ssl_cipher);
    kv(&mut s, &mut first, "ssl_server_name", &ctx.ssl_sni);
    kv(&mut s, &mut first, "ssl_curve", &ctx.ssl_kx);
    kv(&mut s, &mut first, "http3", if ctx.http3 { "h3" } else { "" });
    kv(&mut s, &mut first, "connection", &ctx.connection_id.to_string());
    kv(&mut s, &mut first, "connection_requests", &ctx.connection_requests.to_string());
    for (k, v) in &ctx.vars {
        if k.starts_with('_') || k.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            continue;
        }
        kv(&mut s, &mut first, &format!("var_{k}"), v);
    }
    s.push('}');
    s
}
