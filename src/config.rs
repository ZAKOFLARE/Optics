//! Optics 配置模型（TOML 单一真相源）。
//!
//! 设计原则和 Optical 一致：**配置里出现的开关必须真的生效**。
//! 所以所有结构体都开了 `deny_unknown_fields` —— 拼错的键在 `optics -t` 就会被拦下，
//! 而不是悄悄被忽略、让人对着一个"改了没反应"的配置怀疑人生。

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn d<T: Default>() -> T {
    T::default()
}
fn t() -> bool {
    true
}
fn one() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: ServerSection,
    pub listeners: Vec<Listener>,
    pub servers: Vec<ServerBlock>,
    pub upstreams: BTreeMap<String, Upstream>,
    pub caches: BTreeMap<String, CacheDef>,
    pub maps: BTreeMap<String, MapDef>,
    pub geos: BTreeMap<String, GeoDef>,
    pub split_clients: BTreeMap<String, SplitClientsDef>,
    pub limit_req_zones: BTreeMap<String, LimitReqZone>,
    pub limit_conn_zones: BTreeMap<String, LimitConnZone>,
    pub streams: Vec<StreamBlock>,
    pub mail: Vec<MailBlock>,
    pub tunnels: Vec<TunnelBlock>,
    pub control: ControlSection,
    pub open_file_cache: OpenFileCacheSection,
    pub log_formats: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerSection {
    /// 数据面 worker 线程数；0 = CPU 核数
    pub worker_threads: usize,
    /// 多监听器 + SO_REUSEPORT（每 worker 一份监听）；不支持平台自动退回单监听
    pub reuseport: bool,
    pub pid_file: String,
    /// 自定义 `Server:` 响应头（含转发响应）；空串 = 完全不发这个头
    pub server_header: String,
    pub log_level: String,
    /// 错误日志路径；空 = stderr；"off" = 关闭
    pub error_log: String,
    /// 访问日志路径；空 = 关闭；"stdout"/"stderr" 也可；"off" = 关闭
    pub access_log: String,
    /// "combined" | "json" | log_formats 里自定义的名字 | 直接写变量模板
    pub access_log_format: String,
    pub access_log_buffer: usize,
    /// 访问日志条件（变量表达式，如 "$status >= 400"）；空 = 总是记录
    pub access_log_if: String,
    pub client_header_timeout_secs: u64,
    /// 请求体上限（字节）；超限 413
    pub client_max_body_size: u64,
    /// h2c / ALPN h2 总开关
    pub http2: bool,
    /// 全局默认错误页（被 server / location 的 error_page 覆盖）
    pub error_page: Vec<ErrorPage>,
    /// 全局默认响应头
    pub add_headers: Vec<HeaderEntry>,
    /// 全局默认压缩（[server.compress] 子表）
    pub compress: CompressOpts,
    /// 上游连接池默认参数
    pub upstream_keepalive_secs: u64,
    pub upstream_keepalive_max: usize,
    pub proxy_connect_timeout_ms: u64,
    pub proxy_read_timeout_ms: u64,
    /// DNS 解析缓存（上游域名 / proxy_pass 里的域名）
    pub resolver_ttl_secs: u64,
    /// 优雅退出等待在途连接的最长毫秒数
    pub graceful_shutdown_ms: u64,
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            worker_threads: 0,
            reuseport: true,
            pid_file: String::new(),
            server_header: "optics".into(),
            log_level: "info".into(),
            error_log: String::new(),
            access_log: String::new(),
            access_log_format: "combined".into(),
            access_log_buffer: 0,
            access_log_if: String::new(),
            client_header_timeout_secs: 15,
            client_max_body_size: 16 * 1024 * 1024,
            http2: true,
            error_page: Vec::new(),
            add_headers: Vec::new(),
            compress: CompressOpts::default(),
            upstream_keepalive_secs: 30,
            upstream_keepalive_max: 64,
            proxy_connect_timeout_ms: 5000,
            proxy_read_timeout_ms: 60000,
            resolver_ttl_secs: 30,
            graceful_shutdown_ms: 10000,
        }
    }
}

// ---------------------------------------------------------------------------
// 监听器 / TLS
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Listener {
    pub name: String,
    /// "ip:port" 或 "[v6]:port"
    pub address: String,
    /// "http" | "https"
    pub protocol: String,
    /// 接受 PROXY protocol v1/v2（放在 TLS 握手之前）
    pub proxy_protocol: bool,
    /// 明文 HTTP 一律跳 HTTPS；配合 https_port 拼 Location
    pub redirect_https: bool,
    pub https_port: u16,
    pub tls: Option<TlsSection>,
}

impl Default for Listener {
    fn default() -> Self {
        Self {
            name: String::new(),
            address: "0.0.0.0:8080".into(),
            protocol: "http".into(),
            proxy_protocol: false,
            redirect_https: false,
            https_port: 443,
            tls: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsSection {
    pub cert: String,
    pub key: String,
    /// 额外 SNI 证书：一张证书可以覆盖多个域名，支持 *.example.com
    pub certs: Vec<TlsCertEntry>,
    /// "1.2" | "1.3"
    pub min_version: String,
    pub max_version: String,
    /// 密钥交换组优先级。默认 ["x25519mlkem768", "x25519", "secp256r1", "secp384r1"]
    /// —— 默认就开后量子混合（量子加密）
    pub key_exchange: Vec<String>,
    /// 显式密码套件（TLS1.3 套件名为 TLS13_*，TLS1.2 为 TLS_ECDHE_*）
    pub cipher_suites: Vec<String>,
    /// ALPN 列表，默认 ["h2", "http/1.1"]
    pub alpn: Vec<String>,
    /// TLS1.2 会话缓存条数；0 = 关闭
    pub session_cache_size: usize,
    pub session_tickets: bool,
    /// 证书缺失/损坏时是否退回自签
    pub self_signed: bool,
    pub self_signed_days: u32,
    pub san: Vec<String>,
    /// HTTP/3 over QUIC（UDP）
    pub quic: bool,
    /// QUIC 监听地址，空 = 与 TCP 相同地址
    pub quic_listen: String,
    /// Alt-Svc: h3=":port"; ma=N 的 ma；0 = 不下发
    pub alt_svc_max_age: u64,
    /// 每次握手前检查证书文件 mtime 并热加载（秒）；0 = 关闭
    pub cert_reload_secs: u64,
}

impl Default for TlsSection {
    fn default() -> Self {
        Self {
            cert: String::new(),
            key: String::new(),
            certs: Vec::new(),
            min_version: "1.2".into(),
            max_version: "1.3".into(),
            key_exchange: Vec::new(),
            cipher_suites: Vec::new(),
            alpn: Vec::new(),
            session_cache_size: 1024,
            session_tickets: true,
            self_signed: true,
            self_signed_days: 365,
            san: Vec::new(),
            quic: false,
            quic_listen: String::new(),
            alt_svc_max_age: 86400,
            cert_reload_secs: 2,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct TlsCertEntry {
    pub cert: String,
    pub key: String,
    pub domains: Vec<String>,
}

// ---------------------------------------------------------------------------
// HTTP 虚拟主机 / location 的公共选项
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct CompressOpts {
    pub enabled: Option<bool>,
    pub gzip: Option<bool>,
    pub brotli: Option<bool>,
    pub zstd: Option<bool>,
    /// 1..9
    pub level: Option<u32>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub types: Option<Vec<String>>,
    pub vary: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HeaderEntry {
    pub name: String,
    pub value: String,
    /// always = 4xx/5xx 也加（nginx add_header 默认只对 2xx/3xx 生效）
    pub always: bool,
    /// "response"（默认）| "request"（转发前加请求头）
    pub phase: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ErrorPage {
    pub code: Option<u16>,
    pub codes: Vec<u16>,
    /// 内部 URI 或 @named
    pub uri: String,
    /// 覆盖最终状态码
    pub status: Option<u16>,
}

impl ErrorPage {
    pub fn all_codes(&self) -> Vec<u16> {
        let mut v = self.codes.clone();
        if let Some(c) = self.code {
            if !v.contains(&c) {
                v.push(c);
            }
        }
        v
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SubFilter {
    pub search: String,
    pub replacement: String,
    pub once: bool,
    pub case_insensitive: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Condition {
    /// method | host | uri | request_uri | query | remote_addr | scheme | header | cookie | arg | var | status
    pub field: String,
    /// header / cookie / arg / var 的名字
    pub name: String,
    /// eq | ne | contains | not_contains | prefix | suffix | regex | not_regex | exists | in_cidr | gt | lt | ge | le
    pub op: String,
    pub value: String,
    pub case_insensitive: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct RewriteRule {
    pub regex: String,
    pub replacement: String,
    /// last | break | redirect | permanent | (空 = 继续处理后续 rewrite)
    pub flag: String,
    pub case_insensitive: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SetVar {
    pub var: String,
    pub value: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ReturnSpec {
    Code(u16),
    Text(String),
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct IfBlock {
    /// 全部条件都成立才执行（AND）
    pub when: Vec<Condition>,
    pub set: Vec<SetVar>,
    pub rewrite: Vec<RewriteRule>,
    #[serde(rename = "return")]
    pub return_spec: Option<ReturnSpec>,
    pub proxy_pass: Option<String>,
    pub root: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct JsonField {
    /// 存入的变量名（不带 $）
    pub var: String,
    /// JSON 路径：a.b[0].c；空串 = 顶层值；顶层标量直接写字段名
    pub path: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AccessRule {
    /// allow | deny
    pub action: String,
    /// "all" | CIDR | 单个 IP
    pub cidr: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct LimitReqUse {
    pub zone: String,
    /// 覆盖 zone 的 burst；-1 = 用 zone 定义的（这里默认 0）
    pub burst: Option<u32>,
    pub nodelay: bool,
    pub status: Option<u16>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct LimitConnUse {
    pub zone: String,
    pub limit: usize,
    pub status: Option<u16>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Location {
    pub name: String,
    /// 前缀路径（默认匹配方式）；"= /exact" 也可
    pub path: String,
    /// prefix | exact | regex | predicate | named
    #[serde(rename = "match")]
    pub match_kind: String,
    pub regex: String,
    pub regex_ci: bool,
    /// match = "named" 时的名字（不含 @）
    pub named: String,
    /// match = "predicate" 时的条件列表（AND）
    pub when: Vec<Condition>,
    /// 只能内部重定向 / 子请求到达
    pub internal: bool,

    // ---- 静态 / 通用 ----
    pub root: Option<String>,
    pub alias: Option<String>,
    pub index: Option<Vec<String>>,
    pub autoindex: Option<bool>,
    pub autoindex_format: Option<String>,
    pub autoindex_exact_size: Option<bool>,
    pub autoindex_localtime: Option<bool>,
    pub etag: Option<bool>,
    pub gzip_static: Option<String>,
    pub try_files: Option<Vec<String>>,
    pub error_page: Option<Vec<ErrorPage>>,
    pub add_header: Option<Vec<HeaderEntry>>,
    pub add_headers: Option<Vec<HeaderEntry>>,
    pub client_max_body_size: Option<u64>,
    pub server_header: Option<String>,
    pub open_file_cache: Option<bool>,
    pub directio: Option<u64>,
    /// JSON 模块：解析请求体 JSON，把标量/顶层标量按路径写入变量
    pub json_fields: Vec<JsonField>,

    // ---- 响应过滤 ----
    pub sub_filter: Option<Vec<SubFilter>>,
    pub sub_filter_types: Option<Vec<String>>,
    pub sub_filter_once: Option<bool>,
    pub addition_before: Option<String>,
    pub addition_after: Option<String>,
    pub addition_types: Option<Vec<String>>,
    pub ssi: Option<bool>,
    pub image_filter: Option<String>,
    pub image_filter_buffer: Option<usize>,
    pub image_filter_quality: Option<u8>,
    pub compress: Option<CompressOpts>,

    // ---- 访问控制 / 限流 ----
    pub access: Option<Vec<AccessRule>>,
    pub allow: Option<Vec<String>>,
    pub deny: Option<Vec<String>>,
    pub auth_basic: Option<String>,
    pub auth_basic_user_file: Option<String>,
    pub satisfy: Option<String>,
    pub auth_request: Option<String>,
    pub limit_req: Option<Vec<LimitReqUse>>,
    pub limit_conn: Option<Vec<LimitConnUse>>,
    pub limit_rate: Option<u64>,
    pub limit_rate_after: Option<u64>,

    // ---- 重写 / 条件 ----
    pub r#rewrite: Option<Vec<RewriteRule>>,
    #[serde(rename = "if")]
    pub ifs: Option<Vec<IfBlock>>,
    pub set: Option<Vec<SetVar>>,
    #[serde(rename = "return")]
    pub return_spec: Option<ReturnSpec>,

    // ---- 内容处理器 ----
    pub proxy_pass: Option<String>,
    pub grpc_pass: Option<String>,
    pub fastcgi_pass: Option<String>,
    pub uwsgi_pass: Option<String>,
    pub scgi_pass: Option<String>,
    pub dav: Option<bool>,
    pub dav_methods: Option<Vec<String>>,
    pub create_full_put_path: Option<bool>,
    pub mp4: Option<bool>,
    pub flv: Option<bool>,
    pub stub_status: Option<bool>,
    pub mirror: Option<Vec<String>>,

    // ---- 代理通用 ----
    pub proxy_set_header: Option<Vec<String>>,
    pub proxy_hide_header: Option<Vec<String>>,
    pub proxy_http_version: Option<String>,
    pub proxy_ssl: Option<bool>,
    pub proxy_ssl_verify: Option<bool>,
    pub proxy_ssl_name: Option<String>,
    pub proxy_ssl_server_name: Option<bool>,
    pub proxy_ssl_ca_file: Option<String>,
    pub proxy_connect_timeout_ms: Option<u64>,
    pub proxy_read_timeout_ms: Option<u64>,
    pub proxy_buffering: Option<bool>,
    pub proxy_request_buffering: Option<bool>,
    pub proxy_intercept_errors: Option<bool>,
    pub proxy_next_upstream: Option<Vec<String>>,
    pub proxy_cache: Option<String>,
    pub proxy_cache_key: Option<String>,
    /// 形如 ["200 302 10m", "404 1m", "any 1m"]
    pub proxy_cache_valid: Option<Vec<String>>,
    pub proxy_cache_methods: Option<Vec<String>>,
    pub proxy_cache_lock: Option<bool>,
    pub proxy_cache_lock_timeout_ms: Option<u64>,
    pub proxy_ignore_headers: Option<Vec<String>>,
    pub proxy_ignore_cache_control: Option<bool>,
    pub slice: Option<u64>,
    pub proxy_pass_request_headers: Option<bool>,
    pub proxy_pass_request_body: Option<bool>,

    // ---- FastCGI / uWSGI / SCGI ----
    pub fastcgi_param: Option<Vec<String>>,
    pub fastcgi_index: Option<String>,
    pub fastcgi_split_path_info: Option<String>,
    pub fastcgi_connect_timeout_ms: Option<u64>,
    pub fastcgi_read_timeout_ms: Option<u64>,
    pub fastcgi_cache: Option<String>,
    pub fastcgi_cache_key: Option<String>,
    pub fastcgi_cache_valid: Option<Vec<String>>,
    pub fastcgi_cache_lock: Option<bool>,
    pub fastcgi_cache_methods: Option<Vec<String>>,
    pub uwsgi_param: Option<Vec<String>>,
    pub uwsgi_connect_timeout_ms: Option<u64>,
    pub uwsgi_read_timeout_ms: Option<u64>,
    pub uwsgi_cache: Option<String>,
    pub uwsgi_cache_key: Option<String>,
    pub uwsgi_cache_valid: Option<Vec<String>>,
    pub uwsgi_cache_lock: Option<bool>,
    pub uwsgi_cache_methods: Option<Vec<String>>,
    pub scgi_param: Option<Vec<String>>,
    pub scgi_connect_timeout_ms: Option<u64>,
    pub scgi_read_timeout_ms: Option<u64>,
    pub scgi_cache: Option<String>,
    pub scgi_cache_key: Option<String>,
    pub scgi_cache_valid: Option<Vec<String>>,
    pub scgi_cache_lock: Option<bool>,
    pub scgi_cache_methods: Option<Vec<String>>,

    // ---- 日志 / 其它 ----
    pub access_log: Option<String>,
    pub access_log_format: Option<String>,
    pub access_log_if: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ServerBlock {
    pub name: String,
    /// 绑定到哪些 listener（写 listener 的 address）。留空 = 绑定到第一个 listener
    pub listen: Vec<String>,
    /// Host 匹配：精确、*.example.com 泛域名、"_" 或 "*" 表示兜底
    pub hosts: Vec<String>,
    /// 作为该 listener 的默认 server
    pub default: bool,
    /// 该 host 下的所有请求直接返回 / 重定向（如 https）
    #[serde(rename = "return")]
    pub return_spec: Option<ReturnSpec>,

    pub root: Option<String>,
    pub index: Option<Vec<String>>,
    pub autoindex: Option<bool>,
    pub autoindex_format: Option<String>,
    pub autoindex_exact_size: Option<bool>,
    pub autoindex_localtime: Option<bool>,
    pub etag: Option<bool>,
    pub gzip_static: Option<String>,
    pub try_files: Option<Vec<String>>,
    pub error_page: Option<Vec<ErrorPage>>,
    pub add_header: Option<Vec<HeaderEntry>>,
    pub add_headers: Option<Vec<HeaderEntry>>,
    pub client_max_body_size: Option<u64>,
    /// 站点级自定义 `Server:` 字段；空串 = 不发；不写 = 跟随全局
    pub server_header: Option<String>,
    pub directio: Option<u64>,

    pub sub_filter: Option<Vec<SubFilter>>,
    pub sub_filter_types: Option<Vec<String>>,
    pub sub_filter_once: Option<bool>,
    pub addition_before: Option<String>,
    pub addition_after: Option<String>,
    pub addition_types: Option<Vec<String>>,
    pub ssi: Option<bool>,
    pub image_filter: Option<String>,
    pub compress: Option<CompressOpts>,

    pub access: Option<Vec<AccessRule>>,
    pub allow: Option<Vec<String>>,
    pub deny: Option<Vec<String>>,
    pub auth_basic: Option<String>,
    pub auth_basic_user_file: Option<String>,
    pub satisfy: Option<String>,
    pub auth_request: Option<String>,
    pub limit_req: Option<Vec<LimitReqUse>>,
    pub limit_conn: Option<Vec<LimitConnUse>>,
    pub limit_rate: Option<u64>,
    pub limit_rate_after: Option<u64>,

    pub r#rewrite: Option<Vec<RewriteRule>>,
    #[serde(rename = "if")]
    pub ifs: Option<Vec<IfBlock>>,
    pub set: Option<Vec<SetVar>>,

    pub proxy_set_header: Option<Vec<String>>,
    pub proxy_hide_header: Option<Vec<String>>,
    pub proxy_http_version: Option<String>,
    pub proxy_ssl: Option<bool>,
    pub proxy_ssl_verify: Option<bool>,
    pub proxy_connect_timeout_ms: Option<u64>,
    pub proxy_read_timeout_ms: Option<u64>,
    pub proxy_buffering: Option<bool>,
    pub proxy_intercept_errors: Option<bool>,
    pub proxy_next_upstream: Option<Vec<String>>,
    pub proxy_cache_valid: Option<Vec<String>>,
    pub proxy_cache_lock: Option<bool>,
    pub proxy_ignore_headers: Option<Vec<String>>,
    pub proxy_ignore_cache_control: Option<bool>,

    pub fastcgi_param: Option<Vec<String>>,
    pub fastcgi_index: Option<String>,
    pub fastcgi_cache_valid: Option<Vec<String>>,
    pub uwsgi_param: Option<Vec<String>>,
    pub scgi_param: Option<Vec<String>>,

    pub access_log: Option<String>,
    pub access_log_format: Option<String>,
    pub access_log_if: Option<String>,

    pub locations: Vec<Location>,
}

// ---------------------------------------------------------------------------
// 上游 / 缓存 / 变量表 / 限流区
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Upstream {
    /// rr | wrr | iphash | hash | least_conn | random | least_time
    pub strategy: String,
    /// hash / split 策略的键模板，默认 $request_uri
    pub hash_key: String,
    pub servers: Vec<UpstreamServer>,
    /// 每个上游节点的空闲 keepalive 连接上限（0 = 该 upstream 不池化）
    pub keepalive: u64,
    pub keepalive_timeout_secs: u64,
}

impl Default for Upstream {
    fn default() -> Self {
        Self {
            strategy: "wrr".into(),
            hash_key: "$request_uri".into(),
            servers: Vec::new(),
            keepalive: 0,
            keepalive_timeout_secs: 30,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamServer {
    /// host:port
    pub address: String,
    pub weight: u32,
    /// 被动健康检查：窗口内失败达到次数即冷却
    pub max_fails: u32,
    pub fail_timeout_secs: u64,
    pub backup: bool,
    pub down: bool,
    /// 每次选节点时按 TTL 重新解析域名（动态 DNS）
    pub resolve: bool,
}

impl Default for UpstreamServer {
    fn default() -> Self {
        Self {
            address: String::new(),
            weight: 1,
            max_fails: 1,
            fail_timeout_secs: 10,
            backup: false,
            down: false,
            resolve: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheDef {
    pub max_bytes: usize,
    pub max_entries: usize,
    pub inactive_secs: u64,
}

impl Default for CacheDef {
    fn default() -> Self {
        Self { max_bytes: 64 * 1024 * 1024, max_entries: 8192, inactive_secs: 600 }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct MapRule {
    /// exact | prefix | wildcard | regex
    pub r#match: String,
    pub pattern: String,
    pub value: String,
    pub case_insensitive: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct MapDef {
    /// 源变量或模板，如 "$host" / "$http_x_env"
    pub source: String,
    pub default: String,
    pub rules: Vec<MapRule>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct GeoRule {
    pub cidr: String,
    pub value: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct GeoDef {
    pub source: String,
    pub default: String,
    pub rules: Vec<GeoRule>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Bucket {
    pub weight: f64,
    pub value: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SplitClientsDef {
    pub source: String,
    pub buckets: Vec<Bucket>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct LimitReqZone {
    /// 限流键模板，默认 $remote_addr
    pub key: String,
    /// 每秒请求数（支持小数）
    pub rate: f64,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct LimitConnZone {
    pub key: String,
}

// ---------------------------------------------------------------------------
// L4 流代理 / 邮件代理 / CONNECT 正向代理 / Control API
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct StreamRoute {
    /// SNI 精确或 *.wildcard
    pub sni: String,
    /// ALPN 协议名
    pub alpn: String,
    pub default: bool,
    pub proxy_pass: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StreamBlock {
    pub name: String,
    /// tcp | udp | both
    pub protocol: String,
    pub listen: String,
    /// 默认上游（target: host:port 或 upstream 名字；udp 时可为 udp://host:port）
    pub proxy_pass: String,
    pub connect_timeout_ms: u64,
    pub proxy_timeout_secs: u64,
    /// 向 upstream 发送 PROXY protocol：off | v1 | v2
    pub proxy_protocol: String,
    /// UDP 会话空闲回收
    pub udp_session_timeout_secs: u64,
    /// 预读 ClientHello 按 SNI / ALPN 分流
    pub ssl_preread: bool,
    pub routes: Vec<StreamRoute>,
    /// 可选：在 stream 层终止 TLS
    pub tls: Option<TlsSection>,
    /// 连 upstream 走 TLS
    pub proxy_ssl: bool,
    pub proxy_ssl_verify: bool,
    pub proxy_ssl_name: String,
    pub proxy_ssl_alpn: Vec<String>,
    /// 引用具名 upstream（TCP 负载均衡）
    pub upstream: String,
}
impl Default for StreamBlock {
    fn default() -> Self {
        Self {
            name: String::new(),
            protocol: "tcp".into(),
            listen: String::new(),
            proxy_pass: String::new(),
            connect_timeout_ms: 5000,
            proxy_timeout_secs: 600,
            proxy_protocol: "off".into(),
            udp_session_timeout_secs: 30,
            ssl_preread: false,
            routes: Vec::new(),
            tls: None,
            proxy_ssl: false,
            proxy_ssl_verify: false,
            proxy_ssl_name: String::new(),
            proxy_ssl_alpn: Vec::new(),
            upstream: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MailBlock {
    pub name: String,
    /// pop3 | imap | smtp
    pub protocol: String,
    pub listen: String,
    pub proxy_pass: String,
    /// 向 upstream 发送 PROXY protocol：off | v1 | v2
    pub proxy_protocol: String,
    pub connect_timeout_ms: u64,
    pub proxy_timeout_secs: u64,
    /// 隐式 TLS（如 SMTPS 465 / IMAPS 993 / POP3S 995）
    pub tls: Option<TlsSection>,
    /// 对 STARTTLS/STLS 做 TLS 卸载：客户端→本机 TLS 终止，本机→上游明文（nginx mail 模型）
    pub starttls_terminate: bool,
    /// 连 upstream 走 TLS
    pub upstream_tls: bool,
    pub upstream_tls_verify: bool,
}
impl Default for MailBlock {
    fn default() -> Self {
        Self {
            name: String::new(),
            protocol: "smtp".into(),
            listen: String::new(),
            proxy_pass: String::new(),
            proxy_protocol: "off".into(),
            connect_timeout_ms: 5000,
            proxy_timeout_secs: 600,
            tls: None,
            starttls_terminate: false,
            upstream_tls: false,
            upstream_tls_verify: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TunnelBlock {
    pub name: String,
    pub listen: String,
    /// Basic 认证域；空 = 不需要认证
    pub auth_basic: String,
    pub auth_basic_user_file: String,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub access: Vec<AccessRule>,
    pub connect_timeout_ms: u64,
    pub proxy_timeout_secs: u64,
    /// 拒绝连接到回环/私网/链路本地地址（防 SSRF）
    pub deny_private: bool,
}
impl Default for TunnelBlock {
    fn default() -> Self {
        Self {
            name: String::new(),
            listen: "0.0.0.0:3128".into(),
            auth_basic: String::new(),
            auth_basic_user_file: String::new(),
            allow: Vec::new(),
            deny: Vec::new(),
            access: Vec::new(),
            connect_timeout_ms: 10000,
            proxy_timeout_secs: 600,
            deny_private: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ControlSection {
    /// 控制面 JSON API 监听地址；空 = 关闭
    pub listen: String,
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OpenFileCacheSection {
    /// 最多缓存多少条文件元数据/小文件；0 = 关闭
    pub max: usize,
    pub inactive_secs: u64,
    pub valid_secs: u64,
    /// 同一文件至少被请求几次才进缓存
    pub min_uses: u32,
    /// 单文件内容缓存上限
    pub max_file_bytes: usize,
    /// 内容缓存总字节预算
    pub max_bytes: usize,
}
impl Default for OpenFileCacheSection {
    fn default() -> Self {
        Self { max: 4096, inactive_secs: 30, valid_secs: 30, min_uses: 1, max_file_bytes: 1024 * 1024, max_bytes: 64 * 1024 * 1024 }
    }
}

// ---------------------------------------------------------------------------
// 解析 / 校验
// ---------------------------------------------------------------------------

pub fn parse_config(text: &str) -> anyhow::Result<Config> {
    let cfg: Config = toml::from_str(text)?;
    validate(&cfg)?;
    Ok(cfg)
}


pub fn parse_duration_secs(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (num, unit) = match s.char_indices().find(|(_, c)| c.is_ascii_alphabetic()) {
        Some((i, _)) => (&s[..i], &s[i..]),
        None => (s, "s"),
    };
    let n: f64 = num.parse().ok()?;
    let mult = match unit {
        "ms" => 0.001,
        "s" => 1.0,
        "m" => 60.0,
        "h" => 3600.0,
        "d" => 86400.0,
        _ => return None,
    };
    Some((n * mult).max(0.0) as u64)
}

fn validate(cfg: &Config) -> anyhow::Result<()> {
    let mut errs: Vec<String> = Vec::new();
    if cfg.server.worker_threads > 1024 {
        errs.push("server.worker_threads 过大".into());
    }
    if !matches!(cfg.server.log_level.as_str(), "error" | "warn" | "info" | "debug" | "trace") {
        errs.push(format!("server.log_level 非法: {}", cfg.server.log_level));
    }
    if cfg.listeners.is_empty() {
        errs.push("至少需要一个 [[listeners]]".into());
    }
    let mut addrs = std::collections::HashSet::new();
    for (i, l) in cfg.listeners.iter().enumerate() {
        if l.address.parse::<std::net::SocketAddr>().is_err() {
            errs.push(format!("listeners[{i}].address 不是合法的 ip:port: {}", l.address));
        }
        if !addrs.insert(l.address.clone()) {
            errs.push(format!("listeners[{i}] 重复的监听地址: {}", l.address));
        }
        if !matches!(l.protocol.as_str(), "http" | "https") {
            errs.push(format!("listeners[{i}].protocol 只能是 http 或 https"));
        }
        if l.protocol == "https" && l.tls.is_none() {
            errs.push(format!("listeners[{i}] 是 https 但缺少 [listeners.tls]"));
        }
        if let Some(t) = &l.tls {
            validate_tls(t, &format!("listeners[{i}].tls"), &mut errs);
        }
        if l.redirect_https && l.protocol == "https" {
            errs.push(format!("listeners[{i}] https 监听器不需要 redirect_https"));
        }
    }
    if cfg.servers.is_empty() {
        errs.push("至少需要一个 [[servers]]".into());
    }
    for (i, s) in cfg.servers.iter().enumerate() {
        let tag = if s.name.is_empty() { format!("servers[{i}]") } else { format!("servers[{i}]({})", s.name) };
        let has_locations = !s.locations.is_empty();
        let has_root = s.root.is_some();
        let _ = has_locations;
        let _ = has_root;
        for l in &s.listen {
            if !addrs.contains(l) {
                errs.push(format!("{tag}.listen 引用了不存在的监听器: {l}"));
            }
        }
        validate_error_pages(s.error_page.as_deref(), &format!("{tag}.error_page"), &mut errs);
        if let Some(r) = &s.return_spec {
            validate_return(r, &tag, &mut errs);
        }
        for (j, loc) in s.locations.iter().enumerate() {
            validate_location(loc, &format!("{tag}.locations[{j}]"), &mut errs);
        }
    }
    for (name, u) in &cfg.upstreams {
        if u.servers.is_empty() {
            errs.push(format!("upstreams.{name} 没有任何 servers"));
        }
        if !matches!(u.strategy.as_str(), "rr" | "wrr" | "iphash" | "hash" | "least_conn" | "random" | "least_time") {
            errs.push(format!("upstreams.{name}.strategy 非法: {}", u.strategy));
        }
        for (i, sv) in u.servers.iter().enumerate() {
            if sv.address.parse::<std::net::SocketAddr>().is_err() && !sv.address.contains(':') {
                errs.push(format!("upstreams.{name}.servers[{i}].address 需要 host:port"));
            }
            if sv.weight == 0 {
                errs.push(format!("upstreams.{name}.servers[{i}].weight 必须 >= 1"));
            }
        }
    }
    for (name, z) in &cfg.limit_req_zones {
        if z.rate <= 0.0 {
            errs.push(format!("limit_req_zones.{name}.rate 必须 > 0"));
        }
    }
    for (name, m) in &cfg.maps {
        for (i, r) in m.rules.iter().enumerate() {
            if !matches!(r.r#match.as_str(), "exact" | "prefix" | "wildcard" | "regex") {
                errs.push(format!("maps.{name}.rules[{i}].match 非法: {}", r.r#match));
            }
            if r.r#match == "regex" {
                if let Err(e) = regex::RegexBuilder::new(&r.pattern).case_insensitive(r.case_insensitive).build() {
                    errs.push(format!("maps.{name}.rules[{i}].pattern 正则无效: {e}"));
                }
            }
            if r.pattern.is_empty() && r.r#match != "exact" {
                errs.push(format!("maps.{name}.rules[{i}].pattern 为空"));
            }
        }
    }
    for (name, g) in &cfg.geos {
        for (i, r) in g.rules.iter().enumerate() {
            if crate::util::parse_cidr(&r.cidr).is_none() {
                errs.push(format!("geos.{name}.rules[{i}].cidr 非法: {}", r.cidr));
            }
        }
    }
    for (i, st) in cfg.streams.iter().enumerate() {
        if !matches!(st.protocol.as_str(), "tcp" | "udp" | "both") {
            errs.push(format!("streams[{i}].protocol 只能是 tcp/udp/both"));
        }
        if st.listen.parse::<std::net::SocketAddr>().is_err() {
            errs.push(format!("streams[{i}].listen 必须是 ip:port: {}", st.listen));
        }
        if !matches!(st.proxy_protocol.as_str(), "off" | "v1" | "v2") {
            errs.push(format!("streams[{i}].proxy_protocol 只能是 off/v1/v2"));
        }
        if st.proxy_pass.is_empty() && st.upstream.is_empty() && st.routes.is_empty() {
            errs.push(format!("streams[{i}] 缺少 proxy_pass / upstream / routes"));
        }
        if st.ssl_preread && st.routes.is_empty() {
            errs.push(format!("streams[{i}] 开了 ssl_preread 但没有 routes"));
        }
        if let Some(t) = &st.tls {
            validate_tls(t, &format!("streams[{i}].tls"), &mut errs);
        }
    }
    for (i, m) in cfg.mail.iter().enumerate() {
        if !matches!(m.protocol.as_str(), "pop3" | "imap" | "smtp") {
            errs.push(format!("mail[{i}].protocol 只能是 pop3/imap/smtp"));
        }
        if m.listen.parse::<std::net::SocketAddr>().is_err() {
            errs.push(format!("mail[{i}].listen 必须是 ip:port: {}", m.listen));
        }
        if !matches!(m.proxy_protocol.as_str(), "off" | "v1" | "v2") {
            errs.push(format!("mail[{i}].proxy_protocol 只能是 off/v1/v2"));
        }
        if m.starttls_terminate && m.tls.is_none() {
            errs.push(format!("mail[{i}] starttls_terminate 需要 [mail.tls] 证书配置"));
        }
        if let Some(t) = &m.tls {
            validate_tls(t, &format!("mail[{i}].tls"), &mut errs);
        }
    }
    for (i, t) in cfg.tunnels.iter().enumerate() {
        if t.listen.parse::<std::net::SocketAddr>().is_err() {
            errs.push(format!("tunnels[{i}].listen 必须是 ip:port: {}", t.listen));
        }
        if !t.auth_basic.trim().is_empty() && t.auth_basic_user_file.trim().is_empty() {
            errs.push(format!("tunnels[{i}] 配了 auth_basic 但缺少 auth_basic_user_file"));
        }
    }
    if !cfg.control.listen.is_empty() && cfg.control.listen.parse::<std::net::SocketAddr>().is_err() {
        errs.push(format!("control.listen 不是合法的 ip:port: {}", cfg.control.listen));
    }
    let _ = d::<u8>;
    let _ = t;
    let _ = one;
    if errs.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!(errs.join("\n")))
    }
}

fn validate_tls(t: &TlsSection, tag: &str, errs: &mut Vec<String>) {
    if !matches!(t.min_version.as_str(), "1.2" | "1.3") {
        errs.push(format!("{tag}.min_version 只能是 1.2 / 1.3"));
    }
    if !matches!(t.max_version.as_str(), "1.2" | "1.3") {
        errs.push(format!("{tag}.max_version 只能是 1.2 / 1.3"));
    }
    if t.min_version == "1.3" && t.max_version == "1.2" {
        errs.push(format!("{tag} min_version(1.3) > max_version(1.2)"));
    }
    for g in &t.key_exchange {
        if crate::tls::lookup_kx_group(g).is_none() && !matches!(g.as_str(), "x25519" | "x25519mlkem768" | "x25519kyber768" | "secp256r1" | "secp384r1" | "secp256r1mlkem768" | "secp384r1mlkem1024" | "mlkem768" | "mlkem1024" | "p256mlkem768" | "p384mlkem1024" | "X25519") {
            errs.push(format!("{tag}.key_exchange 不认识的密钥交换组: {g}"));
        }
    }
    for a in &t.alpn {
        if !matches!(a.as_str(), "h2" | "http/1.1" | "h3") {
            errs.push(format!("{tag}.alpn 不支持: {a}"));
        }
    }
    if t.quic && !t.quic_listen.is_empty() && t.quic_listen.parse::<std::net::SocketAddr>().is_err() {
        errs.push(format!("{tag}.quic_listen 非法: {}", t.quic_listen));
    }
    if !t.cert.trim().is_empty() != !t.key.trim().is_empty() {
        errs.push(format!("{tag}.cert 与 {tag}.key 必须同时提供"));
    }
}

fn validate_error_pages(pages: Option<&[ErrorPage]>, tag: &str, errs: &mut Vec<String>) {
    for (i, p) in pages.unwrap_or(&[]).iter().enumerate() {
        if p.code.is_none() && p.codes.is_empty() {
            errs.push(format!("{tag}[{i}] 缺少 code/codes"));
        }
        if p.uri.trim().is_empty() {
            errs.push(format!("{tag}[{i}].uri 为空"));
        }
        for c in p.all_codes() {
            if !(300..=599).contains(&c) {
                errs.push(format!("{tag}[{i}] 状态码非法: {c}"));
            }
        }
    }
}

fn validate_return(r: &ReturnSpec, tag: &str, errs: &mut Vec<String>) {
    match r {
        ReturnSpec::Code(c) => {
            if !(100..=999).contains(c) {
                errs.push(format!("{tag}.return 状态码非法: {c}"));
            }
        }
        ReturnSpec::Text(s) => {
            let s = s.trim();
            if s.is_empty() {
                errs.push(format!("{tag}.return 不能为空"));
                return;
            }
            let first = s.split_whitespace().next().unwrap_or("");
            if first.parse::<u16>().is_err() {
                errs.push(format!("{tag}.return 需要以状态码开头: {s}"));
            }
        }
    }
}

fn validate_conditions(conds: &[Condition], tag: &str, errs: &mut Vec<String>) {
    for (i, c) in conds.iter().enumerate() {
        let f = c.field.as_str();
        if !matches!(f, "method" | "host" | "uri" | "request_uri" | "query" | "remote_addr" | "scheme" | "header" | "cookie" | "arg" | "var" | "status") {
            errs.push(format!("{tag}.when[{i}].field 非法: {f}"));
        }
        if matches!(f, "header" | "cookie" | "arg" | "var") && c.name.is_empty() {
            errs.push(format!("{tag}.when[{i}].name 不能为空"));
        }
        if !matches!(c.op.as_str(), "eq" | "ne" | "contains" | "not_contains" | "prefix" | "suffix" | "regex" | "not_regex" | "exists" | "in_cidr" | "gt" | "lt" | "ge" | "le") {
            errs.push(format!("{tag}.when[{i}].op 非法: {}", c.op));
        }
        if matches!(c.op.as_str(), "regex" | "not_regex") {
            if let Err(e) = regex::RegexBuilder::new(&c.value).case_insensitive(c.case_insensitive).build() {
                errs.push(format!("{tag}.when[{i}].value 正则无效: {e}"));
            }
        }
        if c.op == "in_cidr" && crate::util::parse_cidr(&c.value).is_none() {
            errs.push(format!("{tag}.when[{i}].value CIDR 非法: {}", c.value));
        }
    }
}

fn validate_location(loc: &Location, tag: &str, errs: &mut Vec<String>) {
    let kind = if loc.match_kind.is_empty() {
        if loc.path.starts_with('=') { "exact" } else if !loc.regex.is_empty() { "regex" } else if !loc.named.is_empty() { "named" } else if !loc.when.is_empty() { "predicate" } else { "prefix" }
    } else {
        loc.match_kind.as_str()
    };
    if !matches!(kind, "prefix" | "exact" | "regex" | "predicate" | "named") {
        errs.push(format!("{tag}.match 非法: {kind}"));
    }
    if kind == "regex" {
        let pat = if !loc.regex.is_empty() { loc.regex.as_str() } else { loc.path.as_str() };
        if pat.is_empty() {
            errs.push(format!("{tag}.regex 为空"));
        } else if let Err(e) = regex::RegexBuilder::new(pat).case_insensitive(loc.regex_ci).build() {
            errs.push(format!("{tag}.regex 无效: {e}"));
        }
    }
    if kind == "named" && loc.named.is_empty() && loc.path.is_empty() {
        errs.push(format!("{tag}.named 为空"));
    }
    validate_conditions(&loc.when, tag, errs);
    validate_error_pages(loc.error_page.as_deref(), &format!("{tag}.error_page"), errs);
    if let Some(r) = &loc.return_spec {
        validate_return(r, tag, errs);
    }
    if let Some(rw) = &loc.r#rewrite {
        for (i, r) in rw.iter().enumerate() {
            if let Err(e) = regex::RegexBuilder::new(&r.regex).case_insensitive(r.case_insensitive).build() {
                errs.push(format!("{tag}.rewrite[{i}].regex 无效: {e}"));
            }
            if !matches!(r.flag.as_str(), "" | "last" | "break" | "redirect" | "permanent") {
                errs.push(format!("{tag}.rewrite[{i}].flag 非法: {}", r.flag));
            }
        }
    }
    if let Some(ifs) = &loc.ifs {
        for (i, b) in ifs.iter().enumerate() {
            validate_conditions(&b.when, &format!("{tag}.if[{i}]"), errs);
            if let Some(r) = &b.return_spec {
                validate_return(r, &format!("{tag}.if[{i}]"), errs);
            }
            for (j, r) in b.rewrite.iter().enumerate() {
                if let Err(e) = regex::RegexBuilder::new(&r.regex).case_insensitive(r.case_insensitive).build() {
                    errs.push(format!("{tag}.if[{i}].rewrite[{j}].regex 无效: {e}"));
                }
            }
        }
    }
    for (nm, list) in [("proxy_cache_valid", &loc.proxy_cache_valid), ("fastcgi_cache_valid", &loc.fastcgi_cache_valid), ("uwsgi_cache_valid", &loc.uwsgi_cache_valid), ("scgi_cache_valid", &loc.scgi_cache_valid)] {
        if let Some(v) = list {
            for (i, s) in v.iter().enumerate() {
                if parse_cache_valid(s).is_err() {
                    errs.push(format!("{tag}.{nm}[{i}] 非法: {s}（示例 \"200 302 10m\"）"));
                }
            }
        }
    }
    if let Some(g) = &loc.gzip_static {
        if !matches!(g.as_str(), "off" | "on" | "always") {
            errs.push(format!("{tag}.gzip_static 只能是 off/on/always"));
        }
    }
    if let Some(sat) = &loc.satisfy {
        if !matches!(sat.as_str(), "all" | "any") {
            errs.push(format!("{tag}.satisfy 只能是 all/any"));
        }
    }
    if let Some(m) = &loc.proxy_cache {
        if m.is_empty() {
            errs.push(format!("{tag}.proxy_cache 为空（不想缓存请删掉该键）"));
        }
    }
}

/// 解析 "200 302 10m" / "any 1m" / "404 30s" / "10m"
pub fn parse_cache_valid(s: &str) -> Result<(Vec<u16>, u64), String> {
    let toks: Vec<&str> = s.split_whitespace().collect();
    if toks.is_empty() {
        return Err("空".into());
    }
    let ttl_s = toks[toks.len() - 1];
    let ttl = parse_duration_secs(ttl_s).ok_or_else(|| format!("时长非法: {ttl_s}"))?;
    let mut codes = Vec::new();
    for tok in &toks[..toks.len() - 1] {
        if *tok == "any" {
            codes.push(0); // 0 = 任意
        } else {
            let c: u16 = tok.parse().map_err(|_| format!("状态码非法: {tok}"))?;
            codes.push(c);
        }
    }
    if codes.is_empty() && ttl_s != "any" {
        // 只有时长 → 任意状态
        codes.push(0);
    }
    if codes.is_empty() {
        return Err("缺少状态码".into());
    }
    Ok((codes, ttl))
}

/// 相对路径按 base 解析，~ 展开
pub fn resolve_path(base: &Path, p: &str) -> PathBuf {
    let p = p.trim();
    if p.is_empty() {
        return base.to_path_buf();
    }
    if p == "~" {
        if let Ok(h) = std::env::var("HOME") {
            return PathBuf::from(h);
        }
    }
    if let Some(rest) = p.strip_prefix("~/") {
        if let Ok(h) = std::env::var("HOME") {
            return PathBuf::from(h).join(rest);
        }
    }
    let path = PathBuf::from(p);
    if path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_minimal() {
        let cfg = parse_config(
            r#"
[[listeners]]
address = "127.0.0.1:8080"

[[servers]]
hosts = ["_"]
root = "/tmp"
"#,
        )
        .unwrap();
        assert_eq!(cfg.listeners.len(), 1);
        assert_eq!(cfg.servers[0].root.as_deref(), Some("/tmp"));
    }

    #[test]
    fn reject_unknown_key() {
        let e = parse_config(
            r#"
[[listeners]]
address = "127.0.0.1:8080"
[[servers]]
hots = ["x"]
"#,
        );
        assert!(e.is_err());
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration_secs("10m"), Some(600));
        assert_eq!(parse_duration_secs("500ms"), Some(0));
        assert_eq!(parse_duration_secs("2h"), Some(7200));
        assert_eq!(parse_duration_secs("30"), Some(30));
    }

    #[test]
    fn cache_valid() {
        assert_eq!(parse_cache_valid("200 302 10m").unwrap(), (vec![200, 302], 600));
        assert_eq!(parse_cache_valid("any 1m").unwrap(), (vec![0], 60));
        assert_eq!(parse_cache_valid("404 5s").unwrap(), (vec![404], 5));
    }
}
