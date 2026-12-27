//! 运行时状态：配置编译为 Runtime（虚拟主机、解析好的继承作用域、上游池、缓存、限流器），
//! 热重载用 ArcSwap 整体替换；连接级统计放在 App 里跨重载保留。

use crate::cache::Cache;
use crate::config::*;
use crate::log::LogSink;
use crate::stats::Stats;
use crate::tls::TlsMaterial;
use crate::util::{self, Cidr};
use arc_swap::ArcSwap;
use std::collections::{HashMap, HashSet};
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---------------------------------------------------------------------------
// 解析后的作用域（server / location 继承合并 + 默认值落地）
// ---------------------------------------------------------------------------

pub const DEFAULT_COMPRESS_TYPES: &[&str] = &[
    "text/html",
    "text/plain",
    "text/css",
    "text/javascript",
    "application/javascript",
    "application/json",
    "application/xml",
    "text/xml",
    "image/svg+xml",
    "application/wasm",
    "application/manifest+json",
    "font/ttf",
    "font/otf",
    "application/vnd.ms-fontobject",
];

#[derive(Clone, Debug)]
pub struct CompressRt {
    pub enabled: bool,
    pub gzip: bool,
    pub brotli: bool,
    pub zstd: bool,
    pub level: u32,
    pub min_length: usize,
    pub max_length: usize,
    pub types: Vec<String>,
    pub vary: bool,
}

#[derive(Clone, Debug)]
pub struct ErrorPageRt {
    pub codes: Vec<u16>,
    pub uri: String,
    pub status: Option<u16>,
}

#[derive(Clone, Debug, Default)]
pub struct CacheUseRt {
    pub cache: Option<String>,
    pub key: String,
    pub valid: Vec<(Vec<u16>, u64)>,
    pub methods: Vec<String>,
    pub lock: bool,
    pub lock_timeout_ms: u64,
    pub ignore_headers: Vec<String>,
    pub ignore_cc: bool,
}

impl CacheUseRt {
    pub fn ttl_for(&self, status: u16, default_ttl: u64) -> Option<u64> {
        let mut best: Option<(usize, u64)> = None;
        for (codes, ttl) in &self.valid {
            for c in codes {
                if *c == 0 || *c == status {
                    let spec = if *c == 0 { 0 } else { 1 };
                    let better = match best {
                        None => true,
                        Some((s, _)) => spec > s,
                    };
                    if better {
                        best = Some((spec, *ttl));
                    }
                }
            }
        }
        if let Some((_, ttl)) = best {
            return Some(ttl);
        }
        if self.valid.is_empty() && default_ttl > 0 {
            return Some(default_ttl);
        }
        None
    }
}

#[derive(Clone, Debug)]
pub struct ProxyOptsRt {
    pub set_headers: Vec<String>,
    pub hide_headers: Vec<String>,
    pub http_version: String,
    pub ssl: bool,
    pub ssl_verify: bool,
    pub ssl_name: String,
    pub ssl_server_name: bool,
    pub ssl_ca_file: Option<PathBuf>,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
    pub buffering: bool,
    pub request_buffering: bool,
    pub intercept_errors: bool,
    pub next_upstream: Vec<String>,
    pub cache: CacheUseRt,
    pub slice: u64,
    pub pass_request_headers: bool,
    pub pass_request_body: bool,
}

#[derive(Clone, Debug)]
pub struct FcgiOptsRt {
    pub params: Vec<String>,
    pub index: Option<String>,
    pub split_path_info: Option<String>,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
    pub cache: CacheUseRt,
}

#[derive(Clone, Debug)]
pub struct ScopeRt {
    pub root: Option<PathBuf>,
    pub alias: Option<PathBuf>,
    pub index: Vec<String>,
    pub autoindex: bool,
    pub autoindex_format: String,
    pub autoindex_exact_size: bool,
    pub autoindex_localtime: bool,
    pub etag: bool,
    pub gzip_static: String,
    pub try_files: Vec<String>,
    pub error_pages: Vec<ErrorPageRt>,
    pub add_headers: Vec<HeaderEntry>,
    pub client_max_body_size: u64,
    pub server_header: String,
    pub open_file_cache: bool,
    pub directio: u64,
    pub sub_filter: Vec<SubFilter>,
    pub sub_filter_types: Vec<String>,
    pub sub_filter_once: bool,
    pub addition_before: String,
    pub addition_after: String,
    pub addition_types: Vec<String>,
    pub ssi: bool,
    pub image_filter: Option<String>,
    pub image_filter_buffer: usize,
    pub image_filter_quality: u8,
    pub compress: CompressRt,
    pub access: Vec<(bool, Cidr, String)>,
    pub auth_basic: String,
    pub auth_file: Option<PathBuf>,
    pub satisfy: String,
    pub auth_request: Option<String>,
    pub limit_req: Vec<LimitReqUse>,
    pub limit_conn: Vec<LimitConnUse>,
    pub limit_rate: u64,
    pub limit_rate_after: u64,
    pub proxy: ProxyOptsRt,
    pub fastcgi: FcgiOptsRt,
    pub uwsgi: FcgiOptsRt,
    pub scgi: FcgiOptsRt,
    pub dav: bool,
    pub dav_methods: Vec<String>,
    pub create_full_put_path: bool,
    pub mp4: bool,
    pub flv: bool,
    pub stub_status: bool,
    pub mirror: Vec<String>,
    pub access_log: String,
    pub access_log_format: String,
    pub access_log_if: String,
}

fn opt_or<T: Clone>(loc: &Option<T>, srv: &Option<T>, def: T) -> T {
    loc.clone().or_else(|| srv.clone()).unwrap_or(def)
}

fn build_compress(base: &CompressRt, srv: Option<&CompressOpts>, loc: Option<&CompressOpts>) -> CompressRt {
    let mut c = base.clone();
    for o in [srv, loc].into_iter().flatten() {
        {
            if let Some(v) = o.enabled { c.enabled = v; }
            if let Some(v) = o.gzip { c.gzip = v; }
            if let Some(v) = o.brotli { c.brotli = v; }
            if let Some(v) = o.zstd { c.zstd = v; }
            if let Some(v) = o.level { c.level = v.clamp(1, 9); }
            if let Some(v) = o.min_length { c.min_length = v; }
            if let Some(v) = o.max_length { c.max_length = v; }
            if let Some(v) = &o.types { c.types = v.clone(); }
            if let Some(v) = o.vary { c.vary = v; }
        }
    }
    c
}

fn build_access(loc: &Option<Vec<AccessRule>>, allow: &Option<Vec<String>>, deny: &Option<Vec<String>>) -> Option<Vec<(bool, Cidr)>> {
    if loc.is_some() || allow.is_some() || deny.is_some() {
        let mut out = Vec::new();
        if let Some(list) = loc {
            if !list.is_empty() {
                for r in list {
                    if let Some(c) = util::parse_cidr(&r.cidr) {
                        out.push((r.action.eq_ignore_ascii_case("allow"), c));
                    }
                }
                return Some(out);
            }
        }
        for a in allow.iter().flatten() {
            if let Some(c) = util::parse_cidr(a) {
                out.push((true, c));
            }
        }
        for d in deny.iter().flatten() {
            if let Some(c) = util::parse_cidr(d) {
                out.push((false, c));
            }
        }
        return Some(out);
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn build_cache_use(
    cache: &Option<String>,
    key: &Option<String>,
    valid: &Option<Vec<String>>,
    methods: &Option<Vec<String>>,
    lock: &Option<bool>,
    ignore_headers: &Option<Vec<String>>,
    ignore_cc: &Option<bool>,
    default_key: &str,
    base: &CacheUseRt,
) -> CacheUseRt {
    let mut c = base.clone();
    if let Some(v) = cache { c.cache = if v.is_empty() { None } else { Some(v.clone()) }; }
    if let Some(v) = key { c.key = v.clone(); }
    if let Some(v) = valid {
        let mut parsed = Vec::new();
        for s in v {
            if let Ok(p) = parse_cache_valid(s) {
                parsed.push(p);
            }
        }
        c.valid = parsed;
    }
    if let Some(v) = methods { c.methods = v.iter().map(|s| s.to_uppercase()).collect(); }
    if let Some(v) = lock { c.lock = *v; }
    if let Some(v) = ignore_headers { c.ignore_headers = v.iter().map(|s| s.to_ascii_lowercase()).collect(); }
    if let Some(v) = ignore_cc { c.ignore_cc = *v; }
    if c.key.is_empty() {
        c.key = default_key.to_string();
    }
    c
}

pub fn resolve_scope(cfg: &Config, srv: &ServerBlock, loc: Option<&Location>, base_dir: &Path) -> ScopeRt {
    let g = &cfg.server;
    let l = loc;
    // 便捷取值：location 字段 / server 字段
    macro_rules! pick {
        ($field:ident, $def:expr) => {
            opt_or(
                &l.and_then(|x| x.$field.clone()),
                &srv.$field,
                $def,
            )
        };
    }

    let compress_base = CompressRt {
        enabled: false,
        gzip: true,
        brotli: true,
        zstd: false,
        level: 5,
        min_length: 256,
        max_length: 16 * 1024 * 1024,
        types: DEFAULT_COMPRESS_TYPES.iter().map(|s| s.to_string()).collect(),
        vary: true,
    };
    let compress = build_compress(&compress_base, Some(&g.compress), srv.compress.as_ref());
    let compress = build_compress(&compress, None, l.and_then(|x| x.compress.as_ref()));

    let mut error_pages: Vec<ErrorPageRt> = Vec::new();
    let raw_ep = l.and_then(|x| x.error_page.as_ref()).or(srv.error_page.as_ref());
    if let Some(list) = raw_ep {
        for p in list {
            error_pages.push(ErrorPageRt { codes: p.all_codes(), uri: p.uri.clone(), status: p.status });
        }
    } else {
        for p in &g.error_page {
            error_pages.push(ErrorPageRt { codes: p.all_codes(), uri: p.uri.clone(), status: p.status });
        }
    }

    let add_headers: Vec<HeaderEntry>;
    let loc_headers = l.and_then(|x| {
        let mut v = x.add_header.clone().unwrap_or_default();
        if let Some(a) = &x.add_headers {
            v.extend(a.iter().cloned());
        }
        if v.is_empty() { None } else { Some(v) }
    });
    if let Some(v) = loc_headers {
        add_headers = v;
    } else {
        let mut v = srv.add_header.clone().unwrap_or_default();
        if let Some(a) = &srv.add_headers {
            v.extend(a.iter().cloned());
        }
        add_headers = if v.is_empty() { g.add_headers.clone() } else { v };
    }

    let server_header = match (l.and_then(|x| x.server_header.clone()), srv.server_header.clone()) {
        (Some(v), _) => v,
        (None, Some(v)) => v,
        (None, None) => g.server_header.clone(),
    };

    // 访问控制：location 覆盖 > server 覆盖 > 全局（全局没有）
    let access_raw = match (
        l.map(|x| build_access(&x.access, &x.allow, &x.deny)),
        build_access(&srv.access, &srv.allow, &srv.deny),
    ) {
        (Some(Some(a)), _) => Some(a),
        (_, Some(a)) => Some(a),
        _ => None,
    };
    let access: Vec<(bool, Cidr, String)> = access_raw
        .unwrap_or_default()
        .into_iter()
        .map(|(allow, cidr)| {
            let label = match cidr {
                Cidr::V4(n, b) => format!("{}/{}", std::net::Ipv4Addr::from(n), b),
                Cidr::V6(n, b) => format!("{}/{}", std::net::Ipv6Addr::from(n), b),
            };
            (allow, cidr, label)
        })
        .collect();

    let root = match (&l.and_then(|x| x.root.clone()), &srv.root) {
        (Some(r), _) => Some(resolve_path(base_dir, r)),
        (None, Some(r)) => Some(resolve_path(base_dir, r)),
        _ => None,
    };
    let alias = l.and_then(|x| x.alias.clone()).filter(|s| !s.is_empty()).map(|s| resolve_path(base_dir, &s));

    let auth_file = match (&l.and_then(|x| x.auth_basic_user_file.clone()), &srv.auth_basic_user_file) {
        (Some(p), _) => Some(resolve_path(base_dir, p)),
        (None, Some(p)) => Some(resolve_path(base_dir, p)),
        _ => None,
    };

    let proxy_cache_base = CacheUseRt {
        cache: None,
        key: String::new(),
        valid: Vec::new(),
        methods: vec!["GET".into(), "HEAD".into()],
        lock: false,
        lock_timeout_ms: 5000,
        ignore_headers: Vec::new(),
        ignore_cc: false,
    };
    // server 级缓存默认
    let srv_proxy_cache = build_cache_use(
        &None,
        &None,
        &srv.proxy_cache_valid,
        &None,
        &srv.proxy_cache_lock,
        &srv.proxy_ignore_headers,
        &srv.proxy_ignore_cache_control,
        "$scheme://$host$request_uri",
        &proxy_cache_base,
    );
    let proxy_cache = match l {
        Some(x) => build_cache_use(
            &x.proxy_cache,
            &x.proxy_cache_key,
            &x.proxy_cache_valid,
            &x.proxy_cache_methods,
            &x.proxy_cache_lock,
            &x.proxy_ignore_headers,
            &x.proxy_ignore_cache_control,
            "$scheme://$host$request_uri",
            &srv_proxy_cache,
        ),
        None => srv_proxy_cache,
    };

    let proxy = ProxyOptsRt {
        set_headers: opt_or(
            &l.and_then(|x| x.proxy_set_header.clone()),
            &srv.proxy_set_header,
            Vec::new(),
        ),
        hide_headers: opt_or(
            &l.and_then(|x| x.proxy_hide_header.clone()),
            &srv.proxy_hide_header,
            Vec::new(),
        )
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect(),
        http_version: opt_or(
            &l.and_then(|x| x.proxy_http_version.clone()),
            &srv.proxy_http_version,
            "1.1".into(),
        ),
        ssl: opt_or(&l.and_then(|x| x.proxy_ssl), &srv.proxy_ssl, false),
        ssl_verify: opt_or(&l.and_then(|x| x.proxy_ssl_verify), &srv.proxy_ssl_verify, false),
        ssl_name: l.and_then(|x| x.proxy_ssl_name.clone()).unwrap_or_default(),
        ssl_server_name: l.and_then(|x| x.proxy_ssl_server_name).unwrap_or(true),
        ssl_ca_file: l.and_then(|x| x.proxy_ssl_ca_file.clone()).filter(|s| !s.is_empty()).map(|s| resolve_path(base_dir, &s)),
        connect_timeout_ms: opt_or(&l.and_then(|x| x.proxy_connect_timeout_ms), &srv.proxy_connect_timeout_ms, g.proxy_connect_timeout_ms),
        read_timeout_ms: opt_or(&l.and_then(|x| x.proxy_read_timeout_ms), &srv.proxy_read_timeout_ms, g.proxy_read_timeout_ms),
        buffering: opt_or(&l.and_then(|x| x.proxy_buffering), &srv.proxy_buffering, true),
        request_buffering: l.and_then(|x| x.proxy_request_buffering).unwrap_or(true),
        intercept_errors: opt_or(&l.and_then(|x| x.proxy_intercept_errors), &srv.proxy_intercept_errors, false),
        next_upstream: opt_or(&l.and_then(|x| x.proxy_next_upstream.clone()), &srv.proxy_next_upstream, vec!["error".into(), "timeout".into()]),
        cache: proxy_cache,
        slice: l.and_then(|x| x.slice).unwrap_or(0),
        pass_request_headers: l.and_then(|x| x.proxy_pass_request_headers).unwrap_or(true),
        pass_request_body: l.and_then(|x| x.proxy_pass_request_body).unwrap_or(true),
    };

    let fcgi_base = CacheUseRt {
        cache: None,
        key: String::new(),
        valid: Vec::new(),
        methods: vec!["GET".into(), "HEAD".into(), "POST".into()],
        lock: false,
        lock_timeout_ms: 5000,
        ignore_headers: Vec::new(),
        ignore_cc: false,
    };
    #[allow(clippy::too_many_arguments)]
    let build_fcgi = |params_loc: &Option<Vec<String>>,
                      params_srv: &Option<Vec<String>>,
                      index_loc: &Option<String>,
                      index_srv: &Option<String>,
                      split: &Option<String>,
                      ct_loc: &Option<u64>,
                      ct_srv: &Option<u64>,
                      rt_loc: &Option<u64>,
                      rt_srv: &Option<u64>,
                      cache: &Option<String>,
                      key: &Option<String>,
                      valid: &Option<Vec<String>>,
                      lock: &Option<bool>,
                      methods: &Option<Vec<String>>,
                      ignore_headers: &Option<Vec<String>>,
                      ignore_cc: &Option<bool>| -> FcgiOptsRt {
        let srv_cache = build_cache_use(&None, &None, valid, &None, lock, ignore_headers, ignore_cc, "$scheme://$host$request_uri", &fcgi_base);
        let c = build_cache_use(cache, key, valid, methods, lock, ignore_headers, ignore_cc, "$scheme://$host$request_uri", &srv_cache);
        FcgiOptsRt {
            params: opt_or(params_loc, params_srv, Vec::new()),
            index: opt_or(index_loc, index_srv, String::new()).pipe_opt(),
            split_path_info: split.clone(),
            connect_timeout_ms: opt_or(ct_loc, ct_srv, g.proxy_connect_timeout_ms),
            read_timeout_ms: opt_or(rt_loc, rt_srv, g.proxy_read_timeout_ms),
            cache: c,
        }
    };
    let fastcgi = build_fcgi(
        &l.and_then(|x| x.fastcgi_param.clone()),
        &srv.fastcgi_param,
        &l.and_then(|x| x.fastcgi_index.clone()),
        &srv.fastcgi_index,
        &l.and_then(|x| x.fastcgi_split_path_info.clone()),
        &l.and_then(|x| x.fastcgi_connect_timeout_ms),
        &None,
        &l.and_then(|x| x.fastcgi_read_timeout_ms),
        &None,
        &l.and_then(|x| x.fastcgi_cache.clone()),
        &l.and_then(|x| x.fastcgi_cache_key.clone()),
        &l.and_then(|x| x.fastcgi_cache_valid.clone()).or_else(|| srv.fastcgi_cache_valid.clone()),
        &l.and_then(|x| x.fastcgi_cache_lock),
        &l.and_then(|x| x.fastcgi_cache_methods.clone()),
        &None,
        &None,
    );
    let uwsgi = build_fcgi(
        &l.and_then(|x| x.uwsgi_param.clone()),
        &srv.uwsgi_param,
        &None,
        &None,
        &None,
        &l.and_then(|x| x.uwsgi_connect_timeout_ms),
        &None,
        &l.and_then(|x| x.uwsgi_read_timeout_ms),
        &None,
        &l.and_then(|x| x.uwsgi_cache.clone()),
        &l.and_then(|x| x.uwsgi_cache_key.clone()),
        &l.and_then(|x| x.uwsgi_cache_valid.clone()),
        &l.and_then(|x| x.uwsgi_cache_lock),
        &l.and_then(|x| x.uwsgi_cache_methods.clone()),
        &None,
        &None,
    );
    let scgi = build_fcgi(
        &l.and_then(|x| x.scgi_param.clone()),
        &srv.scgi_param,
        &None,
        &None,
        &None,
        &l.and_then(|x| x.scgi_connect_timeout_ms),
        &None,
        &l.and_then(|x| x.scgi_read_timeout_ms),
        &None,
        &l.and_then(|x| x.scgi_cache.clone()),
        &l.and_then(|x| x.scgi_cache_key.clone()),
        &l.and_then(|x| x.scgi_cache_valid.clone()),
        &l.and_then(|x| x.scgi_cache_lock),
        &l.and_then(|x| x.scgi_cache_methods.clone()),
        &None,
        &None,
    );

    let dav = l.and_then(|x| x.dav).unwrap_or(false);
    let dav_methods: Vec<String> = if dav {
        l.and_then(|x| x.dav_methods.clone())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["PUT".into(), "DELETE".into(), "MKCOL".into(), "COPY".into(), "MOVE".into()])
            .into_iter()
            .map(|m| m.to_uppercase())
            .collect()
    } else {
        Vec::new()
    };

    let access_log = l
        .and_then(|x| x.access_log.clone())
        .or_else(|| srv.access_log.clone())
        .unwrap_or_else(|| g.access_log.clone());
    let access_log_format = l
        .and_then(|x| x.access_log_format.clone())
        .or_else(|| srv.access_log_format.clone())
        .unwrap_or_else(|| g.access_log_format.clone());
    let access_log_if = l
        .and_then(|x| x.access_log_if.clone())
        .or_else(|| srv.access_log_if.clone())
        .unwrap_or_else(|| g.access_log_if.clone());

    let sub_filter = pick!(sub_filter, Vec::new());
    let sub_filter_types = pick!(sub_filter_types, vec!["text/html".to_string()]);
    let sub_filter_once = l.and_then(|x| x.sub_filter_once).or(srv.sub_filter_once).unwrap_or(true);
    let addition_types = pick!(addition_types, vec!["text/html".to_string()]);

    let index = match (&l.and_then(|x| x.index.clone()), &srv.index) {
        (Some(v), _) if !v.is_empty() => v.clone(),
        (_, Some(v)) if !v.is_empty() => v.clone(),
        _ => vec!["index.html".to_string()],
    };

    ScopeRt {
        root,
        alias,
        index,
        autoindex: pick!(autoindex, false),
        autoindex_format: pick!(autoindex_format, "html".to_string()),
        autoindex_exact_size: l.and_then(|x| x.autoindex_exact_size).or(srv.autoindex_exact_size).unwrap_or(true),
        autoindex_localtime: l.and_then(|x| x.autoindex_localtime).or(srv.autoindex_localtime).unwrap_or(false),
        etag: l.and_then(|x| x.etag).or(srv.etag).unwrap_or(true),
        gzip_static: pick!(gzip_static, "off".to_string()),
        try_files: pick!(try_files, Vec::new()),
        error_pages,
        add_headers,
        client_max_body_size: l.and_then(|x| x.client_max_body_size).or(srv.client_max_body_size).unwrap_or(g.client_max_body_size),
        server_header,
        open_file_cache: l.and_then(|x| x.open_file_cache).unwrap_or(cfg.open_file_cache.max > 0),
        directio: pick!(directio, 0u64),
        sub_filter,
        sub_filter_types,
        sub_filter_once,
        addition_before: pick!(addition_before, String::new()),
        addition_after: pick!(addition_after, String::new()),
        addition_types,
        ssi: l.and_then(|x| x.ssi).or(srv.ssi).unwrap_or(false),
        image_filter: l.and_then(|x| x.image_filter.clone()).or_else(|| srv.image_filter.clone()),
        image_filter_buffer: l.and_then(|x| x.image_filter_buffer).unwrap_or(10 * 1024 * 1024),
        image_filter_quality: l.and_then(|x| x.image_filter_quality).unwrap_or(85),
        compress,
        access,
        auth_basic: pick!(auth_basic, String::new()),
        auth_file,
        satisfy: pick!(satisfy, "all".to_string()),
        auth_request: pick!(auth_request, String::new()).pipe_opt(),
        limit_req: pick!(limit_req, Vec::new()),
        limit_conn: pick!(limit_conn, Vec::new()),
        limit_rate: l.and_then(|x| x.limit_rate).or(srv.limit_rate).unwrap_or(0),
        limit_rate_after: l.and_then(|x| x.limit_rate_after).or(srv.limit_rate_after).unwrap_or(0),
        proxy,
        fastcgi,
        uwsgi,
        scgi,
        dav,
        dav_methods,
        create_full_put_path: l.and_then(|x| x.create_full_put_path).unwrap_or(false),
        mp4: l.and_then(|x| x.mp4).unwrap_or(false),
        flv: l.and_then(|x| x.flv).unwrap_or(false),
        stub_status: l.and_then(|x| x.stub_status).unwrap_or(false),
        mirror: l.and_then(|x| x.mirror.clone()).unwrap_or_default(),
        access_log,
        access_log_format,
        access_log_if,
    }
}

trait PipeOpt: Sized {
    fn pipe_opt(self) -> Option<Self>;
}
impl PipeOpt for String {
    fn pipe_opt(self) -> Option<String> {
        if self.is_empty() { None } else { Some(self) }
    }
}

// ---------------------------------------------------------------------------
// 编译后的虚拟主机 / location
// ---------------------------------------------------------------------------

pub enum LocKind {
    Exact(String),
    Prefix(String),
    Regex(regex::Regex),
    Predicate(Vec<Condition>),
    Named(String),
}

pub struct LocationRt {
    pub cfg: Location,
    pub kind: LocKind,
    pub scope: Arc<ScopeRt>,
    pub internal: bool,
}

pub struct VhostRt {
    pub name: String,
    pub listen: Vec<String>,
    pub hosts: Vec<String>,
    pub default: bool,
    pub scope: Arc<ScopeRt>,
    pub server_rewrites: Vec<RewriteRule>,
    pub server_ifs: Vec<IfBlock>,
    pub server_sets: Vec<SetVar>,
    pub return_spec: Option<ReturnSpec>,
    pub locations: Vec<LocationRt>,
    pub named: HashMap<String, usize>,
}

impl VhostRt {
    /// Host 精确 > 泛域名最长后缀 > 默认标记 > 兜底
    fn host_score(&self, host: &str) -> Option<(u8, usize)> {
        let mut best: Option<(u8, usize)> = None;
        for h in &self.hosts {
            if h == "_" || h == "*" {
                best = Some(best.map_or((1, 0), |b| b.max((1, 0))));
                continue;
            }
            if let Some(suffix) = h.strip_prefix("*.") {
                let full = format!(".{}", suffix.to_ascii_lowercase());
                if host.ends_with(&full) && host.len() > full.len() {
                    let c = (2, h.len());
                    best = Some(best.map_or(c, |b| b.max(c)));
                }
            } else if h.eq_ignore_ascii_case(host) {
                let c = (3, h.len());
                best = Some(best.map_or(c, |b| b.max(c)));
            }
        }
        best
    }
}

// ---------------------------------------------------------------------------
// 上游 / 负载均衡 / 被动健康检查 / DNS
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lb {
    Rr,
    Wrr,
    IpHash,
    Hash,
    LeastConn,
    Random,
    LeastTime,
}

impl Lb {
    pub fn parse(s: &str) -> Lb {
        match s {
            "rr" => Lb::Rr,
            "wrr" => Lb::Wrr,
            "iphash" => Lb::IpHash,
            "hash" => Lb::Hash,
            "least_conn" => Lb::LeastConn,
            "random" => Lb::Random,
            "least_time" => Lb::LeastTime,
            _ => Lb::Wrr,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Lb::Rr => "rr",
            Lb::Wrr => "wrr",
            Lb::IpHash => "iphash",
            Lb::Hash => "hash",
            Lb::LeastConn => "least_conn",
            Lb::Random => "random",
            Lb::LeastTime => "least_time",
        }
    }
}

pub struct ServerState {
    pub fails: AtomicU32,
    pub fail_until_ms: AtomicU64,
    pub conns: AtomicUsize,
    pub avg_ms: AtomicU64,
    pub requests: AtomicU64,
    pub errors: AtomicU64,
}

impl ServerState {
    fn new() -> Self {
        Self {
            fails: AtomicU32::new(0),
            fail_until_ms: AtomicU64::new(0),
            conns: AtomicUsize::new(0),
            avg_ms: AtomicU64::new(0),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }
    pub fn healthy(&self, now_ms: u64) -> bool {
        let until = self.fail_until_ms.load(Ordering::Relaxed);
        until == 0 || now_ms >= until
    }
}

pub struct UpstreamServerRt {
    pub address: String,
    pub host: String,
    pub port: u16,
    pub weight: u32,
    pub max_fails: u32,
    pub fail_timeout_secs: u64,
    pub backup: bool,
    pub down: bool,
    pub resolve: bool,
    pub addrs: Mutex<Vec<SocketAddr>>,
    pub state: ServerState,
}

impl UpstreamServerRt {
    pub fn socket_addrs(&self) -> Vec<SocketAddr> {
        self.addrs.lock().unwrap().clone()
    }
}

pub struct UpstreamRt {
    pub name: String,
    pub lb: Lb,
    pub hash_key: String,
    pub keepalive_max: usize,
    pub keepalive_timeout_secs: u64,
    pub servers: Vec<Arc<UpstreamServerRt>>,
    pub rr: AtomicU64,
    pub smooth: Mutex<Vec<i64>>,
    /// 一致性哈希环：(hash, server_idx)，构建时按权重生成
    pub ring: Vec<(u32, usize)>,
    pub incr: AtomicU64,
}

pub struct Pick {
    pub server_idx: usize,
    pub addr: SocketAddr,
}

fn split_host_port(addr: &str, default_port: u16) -> (String, u16) {
    let addr = addr.trim().trim_start_matches("http://").trim_start_matches("https://").trim_start_matches("tcp://").trim_start_matches("udp://");
    let addr = addr.split('/').next().unwrap_or(addr);
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((h, p)) = rest.split_once("]:") {
            return (h.to_string(), p.parse().unwrap_or(default_port));
        }
        return (rest.trim_end_matches(']').to_string(), default_port);
    }
    match addr.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => (h.to_string(), p.parse().unwrap_or(default_port)),
        _ => (addr.to_string(), default_port),
    }
}

fn resolve_blocking(host: &str, port: u16) -> Vec<SocketAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return vec![SocketAddr::new(ip, port)];
    }
    match (host, port).to_socket_addrs() {
        Ok(it) => {
            let mut v: Vec<SocketAddr> = it.collect();
            v.dedup();
            v
        }
        Err(_) => Vec::new(),
    }
}

impl UpstreamRt {
    pub fn build(name: &str, def: &Upstream) -> Arc<Self> {
        let mut servers = Vec::new();
        for s in &def.servers {
            let (host, port) = split_host_port(&s.address, 80);
            let addrs = resolve_blocking(&host, port);
            if addrs.is_empty() {
                tracing::warn!(upstream = name, server = %s.address, "上游域名初始解析失败，稍后重试");
            }
            servers.push(Arc::new(UpstreamServerRt {
                address: s.address.clone(),
                host,
                port,
                weight: s.weight.max(1),
                max_fails: s.max_fails,
                fail_timeout_secs: s.fail_timeout_secs,
                backup: s.backup,
                down: s.down,
                resolve: s.resolve,
                addrs: Mutex::new(addrs),
                state: ServerState::new(),
            }));
        }
        // 一致性哈希环：每节点 40 个虚拟点 * weight 缩放（nginx ketama 风格）
        let mut ring: Vec<(u32, usize)> = Vec::new();
        for (idx, s) in servers.iter().enumerate() {
            let vnodes = 40 * s.weight.max(1);
            for v in 0..vnodes {
                let key = format!("{}-{}#{}", name, s.address, v);
                ring.push((crate::vars::murmur2_32(key.as_bytes()), idx));
            }
        }
        ring.sort_by_key(|(h, _)| *h);
        let n = servers.len();
        Arc::new(Self {
            name: name.to_string(),
            lb: Lb::parse(&def.strategy),
            hash_key: def.hash_key.clone(),
            keepalive_max: def.keepalive as usize,
            keepalive_timeout_secs: def.keepalive_timeout_secs,
            servers,
            rr: AtomicU64::new(0),
            smooth: Mutex::new(vec![0; n]),
            ring,
            incr: AtomicU64::new(0),
        })
    }

    /// 选出可用的节点组：健康的主节点 → 健康的备节点 → 降级到全部主节点 → 全部备节点
    fn candidates(&self, now_ms: u64) -> (Vec<usize>, bool) {
        let mut primary = Vec::new();
        let mut backup = Vec::new();
        let mut primary_down = Vec::new();
        let mut backup_down = Vec::new();
        for (i, s) in self.servers.iter().enumerate() {
            if s.down {
                continue;
            }
            let healthy = s.state.healthy(now_ms);
            if s.backup {
                if healthy { backup.push(i) } else { backup_down.push(i) }
            } else if healthy {
                primary.push(i)
            } else {
                primary_down.push(i)
            }
        }
        if !primary.is_empty() {
            return (primary, false);
        }
        if !backup.is_empty() {
            tracing::debug!(upstream = %self.name, "主节点全部不可用，使用备节点");
            return (backup, true);
        }
        if !primary_down.is_empty() {
            tracing::warn!(upstream = %self.name, "全部节点处于失败窗口，降级重试");
            return (primary_down, true);
        }
        if !backup_down.is_empty() {
            return (backup_down, true);
        }
        (Vec::new(), true)
    }

    fn weighted_pick(&self, cands: &[usize], key_hash: Option<u32>) -> usize {
        // key_hash 给出时按 hash % total_weight 落点（iphash / hash 用）
        let total: u64 = cands.iter().map(|&i| self.servers[i].weight as u64).sum();
        if total == 0 {
            return cands[0];
        }
        let h = key_hash.unwrap_or_else(|| self.rr.fetch_add(1, Ordering::Relaxed) as u32);
        let mut x = (h as u64) % total;
        for &i in cands {
            let w = self.servers[i].weight as u64;
            if x < w {
                return i;
            }
            x -= w;
        }
        *cands.last().unwrap()
    }

    fn smooth_wrr(&self, cands: &[usize]) -> usize {
        let mut smooth = self.smooth.lock().unwrap();
        let mut total = 0i64;
        let mut best: Option<(i64, usize)> = None;
        for &i in cands {
            let w = self.servers[i].weight as i64;
            total += w;
            smooth[i] += w;
            match best {
                None => best = Some((smooth[i], i)),
                Some((bv, _)) if smooth[i] > bv => best = Some((smooth[i], i)),
                _ => {}
            }
        }
        let chosen = best.map(|(_, i)| i).unwrap_or(cands[0]);
        smooth[chosen] -= total;
        chosen
    }

    fn hash_ring_pick(&self, cands: &[usize], key_hash: u32) -> usize {
        if self.ring.is_empty() {
            return *cands.first().unwrap();
        }
        let pos = self.ring.partition_point(|(h, _)| *h < key_hash);
        let n = self.ring.len();
        for step in 0..n {
            let (_, idx) = self.ring[(pos + step) % n];
            if cands.contains(&idx) {
                return idx;
            }
        }
        *cands.first().unwrap()
    }

    fn choose_idx(&self, cands: &[usize], ctx: &crate::vars::VarCtx) -> usize {
        match self.lb {
            Lb::Rr => {
                let n = cands.len() as u64;
                cands[(self.rr.fetch_add(1, Ordering::Relaxed) % n) as usize]
            }
            Lb::Wrr => self.smooth_wrr(cands),
            Lb::IpHash => {
                let ip = ctx.real_ip().to_string();
                let h = crate::vars::murmur2_32(ip.as_bytes());
                self.weighted_pick(cands, Some(h))
            }
            Lb::Hash => {
                let key = crate::vars::expand(&self.hash_key, ctx);
                let h = crate::vars::murmur2_32(key.as_bytes());
                self.hash_ring_pick(cands, h)
            }
            Lb::LeastConn => {
                let mut best: Option<(u128, usize)> = None;
                let start = self.rr.fetch_add(1, Ordering::Relaxed) as usize;
                for k in 0..cands.len() {
                    let i = cands[(start + k) % cands.len()];
                    let s = &self.servers[i];
                    let conns = s.state.conns.load(Ordering::Relaxed) as u128;
                    let w = s.weight.max(1) as u128;
                    // 按 连接数/权重 比较；同分保留先见到的（轮询起点打散）
                    let score = conns * 1_000_000 / w;
                    if best.map_or(true, |(b, _)| score < b) {
                        best = Some((score, i));
                    }
                }
                best.unwrap().1
            }
            Lb::Random => {
                let n = cands.len();
                if n == 1 {
                    cands[0]
                } else {
                    // two-choice：随机抽两个，选活跃连接少的
                    let c = self.incr.fetch_add(0x9E3779B97F4A7C15, Ordering::Relaxed);
                    let x = (c ^ (c >> 29)).wrapping_mul(0xBF58476D1CE4E5B9);
                    let a = cands[(x as usize) % n];
                    let mut b = cands[((x >> 32) as usize) % n];
                    if b == a {
                        b = cands[(cands.iter().position(|&v| v == a).unwrap() + 1) % n];
                    }
                    let ca = self.servers[a].state.conns.load(Ordering::Relaxed) as u128 * 1_000_000 / self.servers[a].weight.max(1) as u128;
                    let cb = self.servers[b].state.conns.load(Ordering::Relaxed) as u128 * 1_000_000 / self.servers[b].weight.max(1) as u128;
                    if cb < ca { b } else { a }
                }
            }
            Lb::LeastTime => {
                let mut best: Option<(u128, usize)> = None;
                let start = self.rr.fetch_add(1, Ordering::Relaxed) as usize;
                for k in 0..cands.len() {
                    let i = cands[(start + k) % cands.len()];
                    let s = &self.servers[i];
                    let conns = s.state.conns.load(Ordering::Relaxed) as u128;
                    let avg = s.state.avg_ms.load(Ordering::Relaxed) as u128;
                    let w = s.weight.max(1) as u128;
                    // 平均响应时延(ms) + 连接数惩罚（每连接折算 50ms），再按权重归一
                    let score = (avg + conns * 50) * 1_000_000 / w;
                    if best.map_or(true, |(b, _)| score < b) {
                        best = Some((score, i));
                    }
                }
                best.unwrap().1
            }
        }
    }

    pub fn pick(&self, ctx: &crate::vars::VarCtx) -> Option<Pick> {
        let now_ms = util::now_millis() as u64;
        let (cands, _) = self.candidates(now_ms);
        if cands.is_empty() {
            return None;
        }
        let idx = self.choose_idx(&cands, ctx);
        let addrs = self.servers[idx].socket_addrs();
        if addrs.is_empty() {
            return None;
        }
        let a = addrs[(self.incr.fetch_add(1, Ordering::Relaxed) as usize) % addrs.len()];
        Some(Pick { server_idx: idx, addr: a })
    }

    /// 重试用的完整候选序列：首选节点（按 LB）的每个解析地址排在前面，其余健康节点依次兜底。
    /// 双栈域名（localhost → ::1 / 127.0.0.1）只有一端可达时也能自动换地址重试。
    pub fn pick_attempts(&self, ctx: &crate::vars::VarCtx) -> Vec<Pick> {
        let now_ms = util::now_millis() as u64;
        let (cands, _) = self.candidates(now_ms);
        if cands.is_empty() {
            return Vec::new();
        }
        let first = self.choose_idx(&cands, ctx);
        let mut order = vec![first];
        for &i in &cands {
            if i != first {
                order.push(i);
            }
        }
        let mut out = Vec::new();
        for idx in order {
            let addrs = self.servers[idx].socket_addrs();
            if addrs.is_empty() {
                continue;
            }
            let start = (self.incr.fetch_add(1, Ordering::Relaxed) as usize) % addrs.len();
            for k in 0..addrs.len() {
                out.push(Pick { server_idx: idx, addr: addrs[(start + k) % addrs.len()] });
            }
        }
        out
    }

    pub fn report(&self, ctx: &crate::vars::VarCtx, pick: &Pick, ok: bool, ms: u64) {
        let s = &self.servers[pick.server_idx];
        s.state.requests.fetch_add(1, Ordering::Relaxed);
        // EWMA 平均响应时间
        let old = s.state.avg_ms.load(Ordering::Relaxed);
        let new = if old == 0 { ms } else { (old * 7 + ms) / 8 };
        s.state.avg_ms.store(new, Ordering::Relaxed);
        if ok {
            s.state.fails.store(0, Ordering::Relaxed);
            s.state.fail_until_ms.store(0, Ordering::Relaxed);
        } else {
            s.state.errors.fetch_add(1, Ordering::Relaxed);
            if s.max_fails > 0 {
                let f = s.state.fails.fetch_add(1, Ordering::Relaxed) + 1;
                if f >= s.max_fails {
                    let until = util::now_millis() as u64 + s.fail_timeout_secs * 1000;
                    s.state.fail_until_ms.store(until, Ordering::Relaxed);
                    s.state.fails.store(0, Ordering::Relaxed);
                    tracing::warn!(upstream = %self.name, server = %pick.addr, fails = f, "被动健康检查：节点进入失败冷却");
                }
            }
        }
        let _ = ctx;
    }

    pub fn status_json(&self) -> serde_json::Value {
        let now = util::now_millis() as u64;
        let servers: Vec<serde_json::Value> = self
            .servers
            .iter()
            .map(|s| {
                serde_json::json!({
                    "address": s.address,
                    "weight": s.weight,
                    "backup": s.backup,
                    "down": s.down,
                    "healthy": s.state.healthy(now),
                    "conns": s.state.conns.load(Ordering::Relaxed),
                    "avg_ms": s.state.avg_ms.load(Ordering::Relaxed),
                    "requests": s.state.requests.load(Ordering::Relaxed),
                    "errors": s.state.errors.load(Ordering::Relaxed),
                    "resolved": s.socket_addrs().iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                })
            })
            .collect();
        serde_json::json!({
            "name": self.name,
            "strategy": self.lb.name(),
            "keepalive": self.keepalive_max,
            "servers": servers,
        })
    }
}

/// 选中节点的活跃连接守卫：Drop 时 conns -= 1
pub struct UpstreamConnGuard {
    pub server: Arc<UpstreamServerRt>,
}
impl UpstreamConnGuard {
    pub fn new(server: &Arc<UpstreamServerRt>) -> Self {
        server.state.conns.fetch_add(1, Ordering::Relaxed);
        Self { server: server.clone() }
    }
}
impl Drop for UpstreamConnGuard {
    fn drop(&mut self) {
        self.server.state.conns.fetch_sub(1, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// 限流器
// ---------------------------------------------------------------------------

pub struct ReqLimiter {
    pub rate: f64,
    state: Mutex<HashMap<String, (u64, f64)>>, // key -> (last_ms, tokens)
}

impl ReqLimiter {
    pub fn new(rate: f64) -> Arc<Self> {
        Arc::new(Self { rate, state: Mutex::new(HashMap::new()) })
    }

    /// 返回 Ok(()) 或 Err(建议重试等待的毫秒数)。burst = 允许的突发令牌数。
    pub fn check(&self, key: &str, burst: u32, nodelay: bool) -> Result<(), u64> {
        let now = util::now_millis() as u64;
        let capacity = burst as f64 + 1.0;
        let mut map = self.state.lock().unwrap();
        if map.len() > 200_000 {
            let cutoff = now.saturating_sub(60_000);
            map.retain(|_, (t, _)| *t > cutoff);
        }
        let e = map.entry(key.to_string()).or_insert((now, capacity));
        let elapsed = now.saturating_sub(e.0) as f64 / 1000.0;
        e.1 = (e.1 + elapsed * self.rate).min(capacity);
        e.0 = now;
        if e.1 >= 1.0 {
            e.1 -= 1.0;
            Ok(())
        } else if nodelay {
            Err(0)
        } else {
            let wait_ms = ((1.0 - e.1) / self.rate * 1000.0).ceil() as u64;
            e.1 -= 1.0; // 预支：排队后放行
            Err(wait_ms.max(1))
        }
    }
}

pub struct ConnLimiter {
    state: Mutex<HashMap<String, usize>>,
}

impl ConnLimiter {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { state: Mutex::new(HashMap::new()) })
    }
    pub fn acquire(self: &Arc<Self>, key: &str, limit: usize) -> Option<ConnGuard> {
        let mut map = self.state.lock().unwrap();
        let c = map.entry(key.to_string()).or_insert(0);
        if *c >= limit {
            return None;
        }
        *c += 1;
        Some(ConnGuard { limiter: self.clone(), key: key.to_string() })
    }
    pub fn stats(&self) -> serde_json::Value {
        let map = self.state.lock().unwrap();
        let total: usize = map.values().sum();
        serde_json::json!({ "keys": map.len(), "active": total })
    }
}

pub struct ConnGuard {
    limiter: Arc<ConnLimiter>,
    key: String,
}
impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut map = self.limiter.state.lock().unwrap();
        if let Some(c) = map.get_mut(&self.key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                map.remove(&self.key);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// open_file_cache：文件元数据 + 小文件内容的 LRU 缓存（带 mtime+size 失效）
// ---------------------------------------------------------------------------

pub struct FileCacheEntry {
    /// 校验过的规范路径（canonicalize 结果，缓存命中时免再次解析）
    pub path: PathBuf,
    pub mtime: std::time::SystemTime,
    pub size: u64,
    pub data: Option<bytes::Bytes>,
    pub etag: Arc<str>,
    pub last_modified: Arc<str>,
    pub is_dir: bool,
}

const FILE_CACHE_SHARDS: usize = 64;

struct CachedFile {
    entry: Arc<FileCacheEntry>,
    last_used_ms: std::sync::atomic::AtomicU64,
    expires_at_ms: u64,
}

struct FileShard {
    map: HashMap<PathBuf, Arc<CachedFile>>,
    seen: HashMap<PathBuf, u32>,
    bytes: usize,
    hits: u64,
    misses: u64,
}

pub struct OpenFileCache {
    pub max: usize,
    pub max_file_bytes: usize,
    pub max_bytes: usize,
    pub valid_secs: u64,
    pub inactive_secs: u64,
    pub min_uses: u32,
    shards: Vec<Mutex<FileShard>>,
}

impl OpenFileCache {
    pub fn new(cfg: &OpenFileCacheSection) -> Arc<Self> {
        let mut shards = Vec::with_capacity(FILE_CACHE_SHARDS);
        for _ in 0..FILE_CACHE_SHARDS {
            shards.push(Mutex::new(FileShard { map: HashMap::new(), seen: HashMap::new(), bytes: 0, hits: 0, misses: 0 }));
        }
        Arc::new(Self {
            max: cfg.max,
            max_file_bytes: cfg.max_file_bytes,
            max_bytes: cfg.max_bytes,
            valid_secs: cfg.valid_secs.max(1),
            inactive_secs: cfg.inactive_secs.max(1),
            min_uses: cfg.min_uses.max(1),
            shards,
        })
    }

    #[inline]
    fn shard_idx(&self, p: &Path) -> usize {
        let mut h: u64 = 0xcbf29ce484222325;
        for b in p.as_os_str().as_encoded_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        (h as usize) & (FILE_CACHE_SHARDS - 1)
    }

    /// 命中返回共享条目（Arc 克隆，无字符串/字节分配）
    pub fn get(&self, path: &Path) -> Option<Arc<FileCacheEntry>> {
        if self.max == 0 {
            return None;
        }
        let now = crate::util::now_millis() as u64;
        let mut sh = self.shards[self.shard_idx(path)].lock().unwrap();
        let expired = match sh.map.get(path) {
            Some(cf) => now >= cf.expires_at_ms || now.saturating_sub(cf.last_used_ms.load(Ordering::Relaxed)) > self.inactive_secs * 1000,
            None => {
                sh.misses += 1;
                return None;
            }
        };
        if expired {
            if let Some(cf) = sh.map.remove(path) {
                sh.bytes = sh.bytes.saturating_sub(cf.entry.data.as_ref().map(|d| d.len()).unwrap_or(0));
            }
            sh.misses += 1;
            return None;
        }
        let entry = {
            let cf = sh.map.get(path)?;
            cf.last_used_ms.store(now, Ordering::Relaxed);
            cf.entry.clone()
        };
        sh.hits += 1;
        Some(entry)
    }

    pub fn put(&self, path: PathBuf, mut entry: FileCacheEntry, cache_data: bool) {
        if self.max == 0 {
            return;
        }
        if cache_data && entry.data.as_ref().map(|d| d.len()).unwrap_or(0) > self.max_file_bytes {
            entry.data = None;
        }
        let idx = self.shard_idx(&path);
        let now = crate::util::now_millis() as u64;
        let mut sh = self.shards[idx].lock().unwrap();
        // min_uses：同一路径未达到最少使用次数前只计数、不建缓存
        let seen = sh.seen.entry(path.clone()).or_insert(0);
        *seen += 1;
        if *seen < self.min_uses {
            return;
        }
        sh.seen.remove(&path);
        if let Some(old) = sh.map.remove(&path) {
            sh.bytes = sh.bytes.saturating_sub(old.entry.data.as_ref().map(|d| d.len()).unwrap_or(0));
        }
        sh.bytes += entry.data.as_ref().map(|d| d.len()).unwrap_or(0);
        let expires_at_ms = now + self.valid_secs * 1000;
        sh.map.insert(
            path,
            Arc::new(CachedFile { entry: Arc::new(entry), last_used_ms: std::sync::atomic::AtomicU64::new(now), expires_at_ms }),
        );
        // 分片级淘汰：每片配额约 总数/64，避免全局锁竞争又控制内存
        let max_per = (self.max / FILE_CACHE_SHARDS).max(1) + 1;
        let bytes_per = (self.max_bytes / FILE_CACHE_SHARDS).max(64 * 1024);
        while sh.map.len() > max_per || sh.bytes > bytes_per {
            let oldest = sh.map.iter().min_by_key(|(_, cf)| cf.last_used_ms.load(Ordering::Relaxed)).map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    if let Some(cf) = sh.map.remove(&k) {
                        sh.bytes = sh.bytes.saturating_sub(cf.entry.data.as_ref().map(|d| d.len()).unwrap_or(0));
                    }
                }
                None => break,
            }
        }
    }

    /// 写操作（WebDAV PUT/DELETE/MOVE/COPY/MKCOL）后清空：避免命中已删除/已改名的旧条目
    pub fn clear(&self) {
        for sh in &self.shards {
            let mut g = sh.lock().unwrap();
            g.map.clear();
            g.seen.clear();
            g.bytes = 0;
        }
    }

    pub fn stats(&self) -> serde_json::Value {
        let (mut entries, mut bytes, mut hits, mut misses) = (0usize, 0usize, 0u64, 0u64);
        for sh in &self.shards {
            let g = sh.lock().unwrap();
            entries += g.map.len();
            bytes += g.bytes;
            hits += g.hits;
            misses += g.misses;
        }
        serde_json::json!({ "entries": entries, "bytes": bytes, "hits": hits, "misses": misses })
    }
}

// ---------------------------------------------------------------------------
// Runtime
// ---------------------------------------------------------------------------

pub struct Runtime {
    pub cfg: Config,
    pub raw_text: String,
    pub base_dir: PathBuf,
    pub version: u64,
    pub loaded_at: std::time::SystemTime,
    pub vhosts: Vec<Arc<VhostRt>>,
    pub vhosts_by_listener: HashMap<String, Vec<Arc<VhostRt>>>,
    pub tls: HashMap<String, Arc<TlsMaterial>>,
    pub upstreams: HashMap<String, Arc<UpstreamRt>>,
    pub caches: HashMap<String, Arc<Cache>>,
    pub limit_req: HashMap<String, Arc<ReqLimiter>>,
    pub limit_conn: HashMap<String, Arc<ConnLimiter>>,
    pub log: Arc<LogSink>,
    pub files: Arc<OpenFileCache>,
    pub clients: Mutex<HashMap<crate::proxy::ClientKey, crate::proxy::PoolClient>>,
}

impl Runtime {
    pub fn build(cfg: Config, raw_text: String, base_dir: &Path, version: u64) -> anyhow::Result<Arc<Self>> {
        validate_refs(&cfg, base_dir)?;
        let mut tls_map: HashMap<String, Arc<TlsMaterial>> = HashMap::new();

        // 先收集每个监听器的 hosts（自签 SAN / SNI 兜底用）
        for l in &cfg.listeners {
            let mut hosts = Vec::new();
            for s in &cfg.servers {
                let bound = if s.listen.is_empty() {
                    cfg.listeners.first().map(|x| x.address.clone()).unwrap_or_default()
                } else {
                    s.listen.iter().find(|a| **a == l.address).cloned().unwrap_or_default()
                };
                if bound == l.address {
                    for h in &s.hosts {
                        if h != "_" && h != "*" && !h.is_empty() && !hosts.contains(h) {
                            hosts.push(h.clone());
                        }
                    }
                }
            }
            if let Some(t) = &l.tls {
                let mat = TlsMaterial::build(t.clone(), base_dir, &l.address, &hosts, &l.address)?;
                tls_map.insert(l.address.clone(), mat);
            }
        }

        let mut vhosts: Vec<Arc<VhostRt>> = Vec::new();
        for (idx, s) in cfg.servers.iter().enumerate() {
            let listen: Vec<String> = if s.listen.is_empty() {
                cfg.listeners.first().map(|l| vec![l.address.clone()]).unwrap_or_default()
            } else {
                s.listen.clone()
            };
            let hosts: Vec<String> = if s.hosts.is_empty() { vec!["_".into()] } else { s.hosts.iter().map(|h| h.to_ascii_lowercase()).collect() };
            let scope = resolve_scope(&cfg, s, None, base_dir);
            let mut locations = Vec::new();
            let mut named = HashMap::new();
            for (li, loc) in s.locations.iter().enumerate() {
                let kind = if loc.match_kind.is_empty() {
                    if let Some(rest) = loc.path.strip_prefix('=') {
                        LocKind::Exact(rest.trim().to_string())
                    } else if !loc.regex.is_empty() {
                        let re = regex::RegexBuilder::new(&loc.regex).case_insensitive(loc.regex_ci).build()?;
                        LocKind::Regex(re)
                    } else if !loc.named.is_empty() {
                        LocKind::Named(loc.named.trim_start_matches('@').to_string())
                    } else if !loc.when.is_empty() && loc.path.is_empty() {
                        LocKind::Predicate(loc.when.clone())
                    } else {
                        LocKind::Prefix(loc.path.clone())
                    }
                } else {
                    match loc.match_kind.as_str() {
                        "exact" => LocKind::Exact(loc.path.trim_start_matches('=').trim().to_string()),
                        "regex" => {
                            let pat = if !loc.regex.is_empty() { loc.regex.as_str() } else { loc.path.as_str() };
                            LocKind::Regex(regex::RegexBuilder::new(pat).case_insensitive(loc.regex_ci).build()?)
                        }
                        "predicate" => LocKind::Predicate(loc.when.clone()),
                        "named" => LocKind::Named(loc.named.trim_start_matches('@').to_string()),
                        _ => LocKind::Prefix(loc.path.clone()),
                    }
                };
                if let LocKind::Named(ref nm) = kind {
                    named.insert(nm.clone(), li);
                }
                let lscope = resolve_scope(&cfg, s, Some(loc), base_dir);
                locations.push(LocationRt { scope: Arc::new(lscope), kind, cfg: loc.clone(), internal: loc.internal });
            }
            let _ = idx;
            vhosts.push(Arc::new(VhostRt {
                name: s.name.clone(),
                listen,
                hosts,
                default: s.default,
                scope: Arc::new(scope),
                server_rewrites: s.r#rewrite.clone().unwrap_or_default(),
                server_ifs: s.ifs.clone().unwrap_or_default(),
                server_sets: s.set.clone().unwrap_or_default(),
                return_spec: s.return_spec.clone(),
                locations,
                named,
            }));
        }
        let mut by_listener: HashMap<String, Vec<Arc<VhostRt>>> = HashMap::new();
        for l in &cfg.listeners {
            let mut list: Vec<Arc<VhostRt>> = vhosts.iter().filter(|v| v.listen.contains(&l.address)).cloned().collect();
            // 默认 server 排前面，便于兜底
            list.sort_by_key(|v| if v.default { 0 } else { 1 });
            by_listener.insert(l.address.clone(), list);
        }

        let mut upstreams = HashMap::new();
        for (name, u) in &cfg.upstreams {
            let rt = UpstreamRt::build(name, u);
            upstreams.insert(name.clone(), rt);
        }

        let mut caches = HashMap::new();
        for (name, c) in &cfg.caches {
            caches.insert(name.clone(), Cache::new(name, c.max_bytes, c.max_entries, c.inactive_secs));
        }
        let mut limit_req = HashMap::new();
        for (name, z) in &cfg.limit_req_zones {
            limit_req.insert(name.clone(), ReqLimiter::new(z.rate));
        }
        let mut limit_conn = HashMap::new();
        for name in cfg.limit_conn_zones.keys() {
            limit_conn.insert(name.clone(), ConnLimiter::new());
        }

        let rt = Arc::new(Self {
            log: LogSink::new(&cfg, base_dir),
            files: OpenFileCache::new(&cfg.open_file_cache),
            cfg,
            raw_text,
            base_dir: base_dir.to_path_buf(),
            version,
            loaded_at: std::time::SystemTime::now(),
            vhosts,
            vhosts_by_listener: by_listener,
            tls: tls_map,
            upstreams,
            caches,
            limit_req,
            limit_conn,
            clients: Mutex::new(HashMap::new()),
        });
        rt.spawn_dns_tasks();
        Ok(rt)
    }

    fn spawn_dns_tasks(self: &Arc<Self>) {
        let ttl = self.cfg.server.resolver_ttl_secs.max(1);
        for up in self.upstreams.values() {
            for srv in &up.servers {
                let is_ip = srv.host.parse::<std::net::IpAddr>().is_ok();
                if is_ip {
                    continue;
                }
                if !srv.resolve && ttl == 0 {
                    continue;
                }
                let srv = srv.clone();
                let up_name = up.name.clone();
                let period = if srv.resolve { ttl } else { ttl.max(30) };
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(Duration::from_secs(period.max(1)));
                    tick.tick().await;
                    loop {
                        tick.tick().await;
                        let host = srv.host.clone();
                        let port = srv.port;
                        let addrs = tokio::task::spawn_blocking(move || resolve_blocking(&host, port)).await.unwrap_or_default();
                        if !addrs.is_empty() {
                            let changed = {
                                let mut cur = srv.addrs.lock().unwrap();
                                if *cur != addrs {
                                    *cur = addrs;
                                    true
                                } else {
                                    false
                                }
                            };
                            if changed {
                                tracing::info!(upstream = %up_name, server = %srv.address, "上游 DNS 解析更新");
                            }
                        }
                    }
                });
            }
        }
    }

    pub fn listener(&self, addr: &str) -> Option<&Listener> {
        self.cfg.listeners.iter().find(|l| l.address == addr)
    }

    /// 按 listener + Host / SNI 选虚拟主机
    pub fn select_vhost(&self, listener_addr: &str, host: &str) -> Option<Arc<VhostRt>> {
        let list = self.vhosts_by_listener.get(listener_addr)?;
        if list.is_empty() {
            return None;
        }
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let host = host.split(':').next().unwrap_or(&host);
        let mut best: Option<(u8, usize, &Arc<VhostRt>)> = None;
        for v in list {
            if let Some((score, len)) = v.host_score(host) {
                let better = match best {
                    None => true,
                    Some((bs, bl, _)) => (score, len) > (bs, bl),
                };
                if better {
                    best = Some((score, len, v));
                }
            }
        }
        if let Some((_, _, v)) = best {
            return Some(v.clone());
        }
        if let Some(v) = list.iter().find(|v| v.default) {
            return Some(v.clone());
        }
        Some(list[0].clone())
    }

    pub fn cache(&self, name: &str) -> Option<&Arc<Cache>> {
        self.caches.get(name)
    }
}

/// 解析阶段引用校验（不解析网络、不需要 tokio 运行时，`optics -t` 直接可用）
pub fn validate_refs(cfg: &Config, base_dir: &Path) -> anyhow::Result<()> {
    let mut errs: Vec<String> = Vec::new();
    let cache_names: HashSet<&String> = cfg.caches.keys().collect();
    let upstream_names: HashSet<&String> = cfg.upstreams.keys().collect();
    let req_zones: HashSet<&String> = cfg.limit_req_zones.keys().collect();
    let conn_zones: HashSet<&String> = cfg.limit_conn_zones.keys().collect();
    fn check_pass(p: &str, tag: &str, kind: &str, upstream_names: &HashSet<&String>, errs: &mut Vec<String>) {
        let p = p.trim();
        if p.is_empty() {
            return;
        }
        let ok = match kind {
            "proxy" => {
                let low = p.to_ascii_lowercase();
                low.starts_with("http://") || low.starts_with("https://") || upstream_names.contains(&p.to_string())
            }
            "grpc" => {
                let low = p.to_ascii_lowercase();
                low.starts_with("grpc://") || low.starts_with("http://") || low.starts_with("https://") || upstream_names.contains(&p.to_string())
            }
            "fcgi" | "scgi" => p.starts_with("unix:") || p.parse::<SocketAddr>().is_ok() || p.contains(':') || p.starts_with("http://"),
            "uwsgi" => p.contains(':') || p.starts_with("uwsgi://"),
            _ => true,
        };
        if !ok {
            errs.push(format!("{tag} 引用了不存在的上游/地址: {p}"));
        }
    }
    for (i, s) in cfg.servers.iter().enumerate() {
        for (j, loc) in s.locations.iter().enumerate() {
            let tag = format!("servers[{i}].locations[{j}]");
            if let Some(p) = &loc.proxy_pass { check_pass(p, &tag, "proxy", &upstream_names, &mut errs); }
            if let Some(p) = &loc.grpc_pass { check_pass(p, &tag, "grpc", &upstream_names, &mut errs); }
            if let Some(p) = &loc.fastcgi_pass { check_pass(p, &tag, "fcgi", &upstream_names, &mut errs); }
            if let Some(p) = &loc.uwsgi_pass { check_pass(p, &tag, "uwsgi", &upstream_names, &mut errs); }
            if let Some(p) = &loc.scgi_pass { check_pass(p, &tag, "scgi", &upstream_names, &mut errs); }
            for (key, cache) in [
                ("proxy_cache", &loc.proxy_cache),
                ("fastcgi_cache", &loc.fastcgi_cache),
                ("uwsgi_cache", &loc.uwsgi_cache),
                ("scgi_cache", &loc.scgi_cache),
            ] {
                if let Some(c) = cache {
                    if !c.is_empty() && !cache_names.contains(c) {
                        errs.push(format!("{tag}.{key} 引用了未定义的缓存: {c}"));
                    }
                }
            }
            for r in loc.limit_req.iter().flatten() {
                if !req_zones.contains(&r.zone) {
                    errs.push(format!("{tag}.limit_req 引用了未定义的 zone: {}", r.zone));
                }
            }
            for c in loc.limit_conn.iter().flatten() {
                if !conn_zones.contains(&c.zone) {
                    errs.push(format!("{tag}.limit_conn 引用了未定义的 zone: {}", c.zone));
                }
            }
            if let Some(af) = &loc.auth_basic_user_file {
                let p = resolve_path(base_dir, af);
                if !p.exists() {
                    errs.push(format!("{tag}.auth_basic_user_file 不存在: {}", p.display()));
                }
            }
        }
        if let Some(af) = &s.auth_basic_user_file {
            let p = resolve_path(base_dir, af);
            if !p.exists() {
                errs.push(format!("servers[{i}].auth_basic_user_file 不存在: {}", p.display()));
            }
        }
        for l in &s.listen {
            if !cfg.listeners.iter().any(|x| &x.address == l) {
                errs.push(format!("servers[{i}].listen 引用了不存在的监听器: {l}"));
            }
        }
    }
    for (i, st) in cfg.streams.iter().enumerate() {
        if st.proxy_ssl && st.tls.is_none() && st.proxy_ssl_name.is_empty() {
            // 允许：SNI 用上游主机名
        }
        if !st.upstream.is_empty() && !upstream_names.contains(&st.upstream) {
            errs.push(format!("streams[{i}].upstream 引用未定义: {}", st.upstream));
        }
        let _ = i;
    }
    for (name, m) in &cfg.maps {
        let _ = name;
        let _ = m;
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!(errs.join("\n")))
    }
}

// ---------------------------------------------------------------------------
// App：跨重载的进程级状态
// ---------------------------------------------------------------------------

pub struct App {
    pub rt: ArcSwap<Runtime>,
    pub config_path: PathBuf,
    pub stats: Arc<Stats>,
    pub conn_seq: AtomicU64,
    pub reload_lock: tokio::sync::Mutex<()>,
    pub reloads: AtomicU64,
    pub shutdown: AtomicBool,
    pub listen_failed: AtomicBool,
}

impl App {
    pub fn new(rt: Arc<Runtime>, config_path: PathBuf, _base_dir: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            rt: ArcSwap::from(rt),
            config_path,
            stats: Arc::new(Stats::new()),
            conn_seq: AtomicU64::new(1),
            reload_lock: tokio::sync::Mutex::new(()),
            reloads: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
            listen_failed: AtomicBool::new(false),
        })
    }
    pub fn runtime(&self) -> Arc<Runtime> {
        self.rt.load_full()
    }
    pub fn next_conn_id(&self) -> u64 {
        self.conn_seq.fetch_add(1, Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port_split() {
        assert_eq!(split_host_port("127.0.0.1:8081", 80), ("127.0.0.1".into(), 8081));
        assert_eq!(split_host_port("http://example.com", 80), ("example.com".into(), 80));
        assert_eq!(split_host_port("https://example.com:8443/x", 443), ("example.com".into(), 8443));
        assert_eq!(split_host_port("[::1]:9000", 80), ("::1".into(), 9000));
    }

    #[test]
    fn smooth_wrr_ratio() {
        let def = Upstream {
            strategy: "wrr".into(),
            hash_key: String::new(),
            keepalive: 0,
            keepalive_timeout_secs: 30,
            servers: vec![
                UpstreamServer { address: "127.0.0.1:1".into(), weight: 3, ..Default::default() },
                UpstreamServer { address: "127.0.0.1:2".into(), weight: 1, ..Default::default() },
                UpstreamServer { address: "127.0.0.1:3".into(), weight: 2, ..Default::default() },
            ],
        };
        let up = UpstreamRt::build("t", &def);
        let mut counts = [0usize; 3];
        for _ in 0..60 {
            let cands: Vec<usize> = (0..3).collect();
            let i = up.smooth_wrr(&cands);
            counts[i] += 1;
        }
        assert_eq!(counts, [30, 10, 20]);
    }
}
