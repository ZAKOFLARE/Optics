# Optics —— 配置驱动的极简网关（nginx 能力矩阵的 Rust 实现）

[![CI](https://github.com/ZAKOFLARE/Optics/actions/workflows/ci.yml/badge.svg)](https://github.com/ZAKOFLARE/Optics/actions/workflows/ci.yml)
[![Release](https://github.com/ZAKOFLARE/Optics/actions/workflows/release.yml/badge.svg)](https://github.com/ZAKOFLARE/Optics/actions/workflows/release.yml)

Optics 是 [Optical](https://github.com/ZAKOFLARE/Optical) 的简化版：像 nginx / caddy 一样**只靠一份配置文件就能跑**，
没有 WebUI、没有管理面账号体系、没有 WAF/应用守护/防火墙联动。它只做一件事：
用 Rust 把 nginx 现有的能力矩阵（静态服务、反代、负载均衡、缓存、FastCGI/uWSGI/SCGI、TLS、QUIC/HTTP3、L4、邮件代理、WebDAV、重写/变量、限流、日志……）**按配置真实地实现出来**。

同时保留了 Optical 最硬核的三件事：

| 保留项 | 说明 |
| --- | --- |
| **自定义 `Server:` 字段** | `server.server_header` / `servers[].server_header` / `locations[].server_header` 三级覆盖；空串 = 完全不发该头（含转发响应，不泄露上游 Server） |
| **QUIC / HTTP3** | `[listeners.tls] quic = true`：quinn + h3，TLS1.3 + ALPN h3，QPACK、连接迁移、会话票据；TCP 响应自动带 `Alt-Svc: h3=":port"; ma=…` |
| **量子加密（后量子混合密钥交换）** | 默认密钥交换顺序 `X25519MLKEM768 → X25519 → secp256r1 → secp384r1`（aws-lc-rs），TCP 与 QUIC 共用同一份 provider；可配 `SecP256r1MLKEM768` / `SecP384r1MLKEM1024` / 纯 `MLKEM768/1024` |

---

## 砍掉了什么

Optical 里这些**整块移除**：WebUI / REST 管理面 / 登录与 TOTP / WAF 九族规则 / 自定义规则编辑器 / 动态项目 `[[apps]]` / 进程守护 `[[daemons]]` / Cloudflare Turnstile / 防火墙联动 / 配置快照与审计 / 外观与品牌 / 自助更新 / 多语言界面 / 双操作面。

保留下来的是**纯数据面 + 配置文件 + CLI + 一个可选的只读 Control API**：
`optics -c optics.toml`、`optics -t`、`optics -s reload|reopen|stop|quit`、`SIGHUP` 热重载。

---

## 构建

```bash
cargo build --release                         # 产物 target/release/optics（~15.8 MB，含全部依赖）
cargo test                                    # 18 个单元测试
cargo build --release --target x86_64-unknown-linux-musl   # 静态单文件，任意 Linux 发行版可跑
cargo check --target x86_64-pc-windows-gnu    # Windows 目标通过（reuseport 自动退回单监听）
```

依赖全部来自 crates.io（国内可用 rsproxy 镜像）：tokio / h2 / rustls(aws-lc-rs) / quinn / h3 / image / zstd / brotli / flate2 / regex / toml / clap …
HTTP/1.x 服务端（`src/h1.rs`）与上游客户端（`src/hclient.rs`）均为自研，**不再依赖 hyper / hyper-util / http-body / tower-service**；HTTP/2 直接用 `h2`，HTTP/3 用 `h3` + `quinn`。

## 运行

```bash
./target/release/optics -c optics.toml          # 前台运行
./target/release/optics -c optics.toml -t       # 校验配置（语法 + 未知键 + 引用完整性）
./target/release/optics -c optics.toml -T       # 校验并打印生效配置
./target/release/optics -c optics.toml -s reload    # 热重载（SIGHUP）
./target/release/optics -c optics.toml -s reopen    # flush 访问日志（SIGUSR1）
./target/release/optics -c optics.toml -s stop      # 优雅退出（SIGTERM）
./target/release/optics -c optics.toml -s quit      # 优雅退出（SIGQUIT）
```

- 配置查找顺序：`-c/--config` > `OPTICS_CONFIG` > 可执行文件同目录 `optics.toml` > 当前目录 `optics.toml`。
- 所有配置结构体都开了 `deny_unknown_fields`：**拼错的键在 `-t` 就被拒绝**，不会静默无效。
- 首次启动在配置目录生成 `optics.pid`（可用 `server.pid_file` 改）；退出时只删自己的 pid。
- 启动横幅会打印每个监听地址、TLS 密钥交换顺序、是否自签、vhost/upstream/cache 数量。
- 热重载：重新读取配置 → 校验 → 构建新 `Runtime`（ArcSwap 原子替换）→ 监听器增删同步、QUIC/stream/mail/tunnel 任务按新配置重启；HTTP 监听与 Control API 地址不变则保留原任务。重载失败保留旧配置继续服务。
- 完整配置样例见 [`config.example.toml`](config.example.toml)（每项带注释）。

---

## 能力矩阵对照（对应 nginx 1.31.11 能力表）

状态说明：✅ 完整实现并纳入 E2E 测试；🟡 实现核心语义但有明确取舍（见备注）；❌ 未实现（不提供假开关）。

### 1. 静态文件 / Web 服务
| 能力 | 状态 | Optics 配置 / 说明 |
| --- | --- | --- |
| sendfile | 🟡 | 小文件（open_file_cache 命中）单次 write_all 直出；大文件 64 KiB 分块流式读；**暂未接 `sendfile(2)`，也不提供无效的 `sendfile` 开关** |
| AIO | ✅ | 文件读/流式发送走阻塞线程池（tokio `spawn_blocking`），不阻塞 reactor；流式读由后台任务分块完成 |
| directio | ✅ | `directio = <阈值字节>`：文件 ≥ 阈值时尝试 Linux `O_DIRECT` 4096 对齐 `pread`，失败自动回退普通读 |
| open_file_cache | ✅ | `[open_file_cache]`：元数据 + 小文件内容 LRU，`valid_secs` / `inactive_secs` 失效、`min_uses` 最小使用次数；`Control /status` 可见 hits/misses/entries/bytes |
| etag / Last-Modified / 304 | ✅ | `etag = true`；`If-None-Match`（含 `*`、`W/`）、`If-Modified-Since` |
| gzip_static | ✅ | `gzip_static = "on" | "always" | "off"`：优先 `.br` / `.gz` 预压缩文件，带 `Content-Encoding` + `Vary` |
| autoindex | ✅ | `autoindex = true`，`autoindex_format = html/json/xml`，`autoindex_exact_size`，`autoindex_localtime`（真实本地时区格式化） |
| try_files | ✅ | `try_files = ["$uri", "$uri/", "/fallback.html"]`；末项支持回退 URI、`=404`、`@named` |
| error_page | ✅ | `error_page = [{ code, uri, status }]`，支持多状态码 `codes`、命名 location `@name`、HTTP 跳转、`status = 0` 用页面自身状态码；对 `return` / `try_files =404` / 限流 / 上游（`proxy_intercept_errors`）都生效；防循环 |
| 目录安全 | ✅ | 路径解码 + 逐段规范化 + canonicalize 后必须仍在 root/alias 内（防符号链接逃逸）；目录 301 补斜杠；支持 HEAD、Range 单段/多段/后缀/`If-Range`/416 |
| alias / 精确 location | ✅ | `match = "exact"` + `alias = "/path/file"`；前缀 location 的 alias 按前缀剥离映射 |

### 2. 反向代理（HTTP）
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| proxy_pass | ✅ | 命名 upstream、`http://host:port[/base]`、`https://…`、`host:port` 简写；带 URI 时按 location 前缀替换（等价 nginx 语义）；支持 `$var` 展开 |
| HTTP/1.0 / 1.1 / 2 上游 | ✅ | `proxy_http_version = "1.0" | "1.1" | "2"`；1.1 使用自研 keep-alive 连接池；1.0 手工序列化请求并按 EOF/chunked 解析；2 = h2c（明文）或 TLS ALPN h2（h2 crate） |
| proxy_ssl_* | ✅ | `proxy_ssl`、`proxy_ssl_verify`、`proxy_ssl_name`（SNI）、`proxy_ssl_server_name`、`proxy_ssl_ca_file`（自签/私有 CA）；默认不校验证书（同 nginx），开启后按 webpki + 指定 CA 校验 |
| keepalive 连接池 | ✅ | `[upstreams.X] keepalive = N` + `keepalive_timeout_secs`（自研 HTTP/1.1 池，按 上游地址+SNI+CA 分池；陈旧连接自动重拨） |
| 缓存（proxy_cache） | ✅ | `proxy_cache` / `proxy_cache_key` / `proxy_cache_valid`（`"200 302 10m"`/`"any 1m"`）/ `proxy_cache_methods` / `proxy_cache_lock` + `lock_timeout` / `proxy_ignore_cache_control` / `proxy_ignore_headers`；默认尊重 `Cache-Control: no-store/private/no-cache/max-age=0`、`Set-Cookie`、`Content-Encoding`、非 `Accept-Encoding` 的 `Vary`、带 `Authorization`/`Cookie` 的请求；命中带 `Age` 头；`X-Proxy-Cache: HIT/MISS/BYPASS` |
| 缓存清除 | ✅ | `PURGE` 方法清单条；URI 以 `*` 结尾做前缀通配清除（无需第三方模块） |
| slice 切片 | ✅ | `slice = <字节>` + `proxy_cache`：按固定分片 Range 回源并缓存，`206` 单段/多段拼装，无 Range 时拼完整 200 |
| range 多段 | ✅ | 客户端侧（静态/代理透传/slice 拼装）均支持多段 Range |
| 子请求 | ✅ | `auth_request`、`mirror`（后台异步镜像，不阻塞主响应）、SSI `include` 三类内部子请求，带递归深度保护 |
| 头改写 | ✅ | `proxy_set_header`（支持变量、空值删除）、`proxy_hide_header`、`add_header` 的 `phase = "request"` 追加到上游请求；自动注入 `X-Real-IP` / `X-Forwarded-For`（`$proxy_add_x_forwarded_for` 追加语义）/ `X-Forwarded-Proto` / `X-Forwarded-Host`，可被 `proxy_set_header` 覆盖或置空删除 |
| 超时 / 重试 | ✅ | `proxy_connect_timeout_ms`、`proxy_read_timeout_ms`、`proxy_next_upstream = ["error","timeout","http_502",…]`；`proxy_buffering` / `proxy_request_buffering`（false = 流式透传，保留 chunked/trailers） |
| WebSocket | ✅ | HTTP/1.1 Upgrade 手工握手 + 双向字节隧道（含上游提前发送的帧回放） |
| gRPC 透传 | ✅ | `grpc_pass = "grpc://host:port"` 或 `"grpcs://…"`：h2 入站 → 手工 h2 出站，`:authority` 独立于拨号地址，保留 `te: trailers` 与响应 trailers |

### 3. 负载均衡算法
| 算法 | 状态 | 说明 |
| --- | --- | --- |
| round-robin | ✅ | `strategy = "rr"` |
| 加权轮询 | ✅ | `strategy = "wrr"`（nginx 同款平滑加权轮询，`weight`） |
| ip_hash | ✅ | `strategy = "iphash"`（客户端真实 IP 哈希后按权重落点，同 IP 固定节点） |
| 通用 hash | ✅ | `strategy = "hash"` + `hash_key = "$request_uri"`；一致性哈希环（40×权重 虚拟节点，过滤不健康节点） |
| least_conn | ✅ | `strategy = "least_conn"`（按 `活跃连接/权重` 取最小，平票轮询打散） |
| random (+two choice) | ✅ | `strategy = "random"`：抽两个节点选活跃连接少者 |
| least_time（1.31） | ✅ | `strategy = "least_time"`：EWMA 平均响应时延(ms) + 连接数×50ms 惩罚，按权重归一 |
| 异常隔离 | ✅ | `backup = true` 备节点仅在主节点全不可用时启用；全部失败窗口内降级重试并告警；单后端路由绝不跨组 |

### 4. 上游健康检查
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| 被动检查 | ✅ | 每节点 `max_fails` / `fail_timeout_secs`；连接失败/超时/`next_upstream` 列出的状态码计失败；成功清零；冷却期内跳过，主节点全挂降级 |
| resolver 动态 DNS | ✅ | 服务器地址写域名即自动周期解析（`resolver_ttl_secs`），`resolve = true` 显式开启；多 IP 结果轮询使用，改变时日志记录；解析失败保留旧地址 |
| 主动健康检查 | ❌ | 同 nginx OSS（属于 Plus 能力），不做 |

### 5. gRPC / HTTP2 上游
`grpc_pass`（h2c / h2+TLS）、`proxy_http_version = "2"` 的 h2 上游、入站 h2c 前导嗅探（`PRI * HTTP/2.0`）与 TLS ALPN h2 均已实现并测试（含 trailers 透传、`:authority` 语义）。

### 6. HTTP/3 / QUIC
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| listen quic / http3 | ✅ | `[listeners.tls] quic = true`（UDP 同端口或 `quic_listen`），TLS1.3 + ALPN h3；与 TCP 共用证书与同一套 router 管线 |
| 0-RTT | ❌ | 与 Optical 一致：0-RTT 有重放风险，服务端统一关闭（不提供假开关） |
| QPACK / 连接迁移 | ✅ | 由 quinn / h3 提供；传输层允许客户端地址迁移（NAT rebinding / 切网） |
| Alt-Svc | ✅ | `alt_svc_max_age > 0` 时 TCP 侧 HTTPS 响应自动带 `Alt-Svc: h3=":port"; ma=N`；h3 响应不重复通告 |
| reload | ✅ | SIGHUP 重载时 QUIC 端点按新证书/配置重建并重新绑定 UDP；证书文件变更（`cert_reload_secs`）对 TCP/QUIC 同时生效 |
| quic_bpf | ❌ | 需要内核 eBPF + 多进程 reuseport；单进程多监听下内核按四元组分发到同一进程的多个 UDP socket 已足够（Optical 同样的取舍） |

### 7. TLS / 证书
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| TLS 1.2 / 1.3 | ✅ | `min_version` / `max_version`；`cipher_suites` 可按套件名过滤 |
| SNI 多证书 | ✅ | `cert/key` 默认证书 + `[[listeners.tls.certs]]`（`domains`，支持 `*.example.com` 泛域名）；未命中回落默认证书；TCP 与 QUIC 共用同一选择器 |
| OCSP stapling | ❌ | rustls 服务端不提供 OCSP stapling 接口；不提供空开关 |
| 会话复用 / 票据 | ✅ | `session_cache_size`（TLS1.2 会话缓存，0=关）、`session_tickets`（TLS1.3 票据张数 0/2） |
| ALPN | ✅ | `alpn = ["h2","http/1.1"]`；h2 / h1 按协商结果分发 |
| ssl_conf_command | 🟡 | 无 OpenSSL 原始命令透传；等价能力用 `min/max_version`、`cipher_suites`、`key_exchange` 三个结构化开关表达 |
| 后量子密钥交换 | ✅ | `key_exchange`（默认 `X25519MLKEM768` 优先）；实际协商组写入 `$ssl_kx` / JSON 日志 `ssl_curve`；支持混合与纯 MLKEM 组 |
| 证书热载 | ✅ | `cert_reload_secs` 轮询证书指纹，变化后原子替换；新证书装载失败保留旧证书（ACME 半截文件不会把线上证书换成自签） |
| 自签兜底 | ✅ | 未配置 cert/key 或配置损坏且 `self_signed = true` 时自动生成带 SAN 的自签证书（`<配置目录>/.optics-tls/`） |

### 8. L4 代理（stream）
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| TCP / UDP 代理 | ✅ | `[[streams]] protocol = "tcp" | "udp" | "both"`；具名 upstream 轮询负载 |
| UDP 会话 | ✅ | 按客户端地址建会话并绑定上游 socket，`udp_session_timeout_secs` 空闲回收 |
| PROXY protocol v1/v2 | ✅ | 入口：`[[listeners]] proxy_protocol = true`（HTTP 监听，TLS 之前解析，写入 `$remote_addr/$remote_port` 与 `$proxy_protocol_addr`）；出口：`[[streams]] proxy_protocol = "v1" | "v2"` 在连上游（TLS 握手前）发送 |
| ssl_preread | ✅ | `ssl_preread = true` + `routes`：解析 ClientHello 的 SNI（精确/泛域名）与 ALPN，按序路由，`default = true` 兜底 |
| proxy_ssl_alpn | ✅ | `proxy_ssl = true` + `proxy_ssl_alpn = ["h2"]` + `proxy_ssl_name` + `proxy_ssl_verify` |
| stream 层 TLS 终止 | ✅ | `[streams.tls]`（同样支持 PQ 密钥交换与会话票据），终止后可按 SNI 再选路 |

### 9. 邮件代理（mail）
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| POP3 / IMAP / SMTP | ✅ | `[[mail]] protocol = "smtp" | "pop3" | "imap"` 透明代理 |
| STARTTLS / STLS | ✅ | `starttls_terminate = true`：协议状态机识别 `STARTTLS`/`STLS`/`tag STARTTLS`，上游同意后**在客户端侧完成 TLS 终止**、明文转发给上游；也支持隐式 TLS 端口（SMTPS/IMAPS/POP3S：配 `[mail.tls]` 且 `starttls_terminate = false`） |
| PROXY protocol | ✅ | 向 upstream 发送 v1/v2（同样支持 `upstream_tls`） |

### 10. FastCGI / uWSGI / SCGI
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| FastCGI | ✅ | `fastcgi_pass = "host:port"` 或 `"unix:/path.sock"`；BEGIN_REQUEST/PARAMS/STDIN 分块记录、STDOUT/STDERR/END_REQUEST 解析；`fastcgi_index`、`fastcgi_split_path_info`（正则两捕获）、`fastcgi_param` 参数表（支持 `$document_root`/`$fastcgi_script_name`/`$fastcgi_path_info`/`$request_filename` 等）；CGI `Status:` 头 → HTTP 状态码，`Location` 无状态 → 302 |
| uWSGI | 🟡 | `uwsgi_pass` + `uwsgi_param`：uWSGI 二进制协议（2 字节小端 modifiers 块 + 键值对 + body）；响应按「2 字节头块长度 + 键值对 + body」解析。参数键统一转大写 |
| SCGI | ✅ | `scgi_pass` + `scgi_param`：netstring（`len:key\0value\0,.`）、`CONTENT_LENGTH` 置首、`SCGI=1`；CGI 响应解析 |
| 缓存 | ✅ | `fastcgi_cache` / `uwsgi_cache` / `scgi_cache` + `*_cache_key` / `*_cache_valid` / `*_cache_methods` / `*_cache_lock`；`PURGE` 支持；命中带 `Age` 与 `X-Backend-Cache` |

### 11. 缓存
`[caches.NAME]`（内存共享缓存，`max_bytes` + `max_entries` 双限额 LRU + `inactive_secs`）供 proxy / FastCGI / uSCGI / SCGI 四类 `*_cache` 共用；`*_cache_lock` 单飞回源；`PURGE` 单条/通配清除；`slice` + cache 分片。无磁盘持久化（内存缓存，重启即空）。

### 12. 压缩
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| gzip（动态/静态） | ✅ | `[server.compress]` 或 location 级 `compress = { … }`：`enabled`、`gzip`、`brotli`、`zstd`、`level`、`min_length`、`max_length`、`types`、`vary`；`Accept-Encoding` 解析支持 q 值与显式 `q=0` 排除、`*`；同 q 时服务端偏好 `br > zstd > gzip` |
| Brotli / Zstd | ✅ | 原生内置（brotli 9 / zstd 0.13），无需动态模块 |
| gzip_types 按 location | ✅ | `compress.types` 可为 text/* 通配或精确 MIME 列表 |

### 13. 重写与路由
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| rewrite | ✅ | `rewrite = [{ regex, replacement, flag }]`：`last` / `break` / `redirect` / `permanent` / 空；替换串支持 `$1..$9` 与变量；无 `?` 保留原 query，`?` 结尾清空，携带新 query 覆盖。**正则引擎是 Rust `regex`（RE2 风格），不是 PCRE2**：不支持环视/反向引用等 PCRE 特性 |
| map | ✅ | `[maps.NAME]`：`source`、`default`、`rules`（`exact` / `prefix` / `wildcard` / `regex`，`case_insensitive`），值可再含变量；按配置顺序短路 |
| geo | ✅ | `[geos.NAME]`：`source`（默认 `$remote_addr`）、CIDR/IPv4/IPv6 规则、`default` |
| split_clients | ✅ | `[split_clients.NAME]`：`source` + 加权 `buckets`；哈希用 nginx 同款 murmur2 32 位 |
| if | ✅ | `[[…locations.if]]` 或 `[[…servers.if]]`：`when` 条件全 AND，动作支持 `set` / `rewrite` / `return` / `proxy_pass` 覆盖 / `root` 覆盖 |
| try_files | ✅ | 见静态文件 |
| 谓词 location（1.31.5） | ✅ | `match = "predicate"` + `when`（header/cookie/arg/var/method/host/uri/remote_addr/status × eq/ne/contains/prefix/suffix/regex/exists/in_cidr/gt/lt/ge/le） |
| 匹配顺序 | — | 精确 `exact` → 谓词 `predicate`（配置顺序）→ 正则 `regex`（配置顺序，首个命中）→ 最长前缀 `prefix`；`named` 仅内部跳转可达；`internal = true` 外部 404 |
| 条件变量 | ✅ | `when` / `if` 条件同样用于谓词 location / map / access_log_if / SSI `if expr` |
| Control API（1.31.5） | ✅ | `[control] listen`：`GET /status`（版本、统计、监听/TLS 密钥交换、vhost、upstream 健康与延迟、缓存、限流、open_file_cache、stream/mail/tunnel）、`GET /config`、`POST /reload`、`GET /healthz`；`allow` 白名单 |

### 14. JSON / 结构化数据
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| JSON 解析 / 顶层标量（1.31.5） | ✅ | `json_fields = [{ var = "j_id", path = "user.id" }]`：在 location 内解析请求体 JSON，把嵌套路径与顶层标量（含 `path = ""` 或顶层字段）写入变量，供 `if`/`return`/`proxy_set_header`/日志/限流键使用；解析失败变量为空不报错；请求体原样保留供下游转发；支持 `a.b[0].c` 数组下标；JSON 字符串自动反转义（`json unescape` 语义） |
| JSON 日志 | ✅ | `access_log_format = "json"`：一行一个 JSON，字段含 method/uri/status/时间/上游/TLS/HTTP3/自定义变量（`var_*`） |

### 15. 访问控制 / 限流
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| allow / deny | ✅ | `allow` / `deny` 便捷写法或有序 `access = [{ action, cidr }]`（`all`、IPv4/IPv6、CIDR、IPv4-mapped v6）；先命中先算，未命中默认放行 |
| satisfy | ✅ | `satisfy = "all" | "any"`：组合 IP 名单、`auth_basic`、`auth_request` |
| auth_basic | ✅ | `auth_basic` 域 + `auth_basic_user_file`：支持明文、`{PLAIN}`、`{SHA}`、`$apr1$`（Apache MD5-crypt）；`htpasswd` 按 mtime+size 缓存 |
| auth_request | ✅ | 内部子请求鉴权：复制原请求头并附加 `X-Original-URI` / `X-Original-Method`；2xx 放行；401/403 透传状态与 `WWW-Authenticate`；其他 500；递归深度限制 |
| limit_req | ✅ | `[limit_req_zones.X]`（`key`、`rate` 每秒请求数）+ location `limit_req = [{ zone, burst, nodelay, status }]`；令牌桶；`nodelay = false` 时按令牌等待排队（上限 30s）；默认 503 可改 429 |
| limit_conn | ✅ | `[limit_conn_zones.X]`（`key`）+ `limit_conn = [{ zone, limit, status }]`；并发守卫 RAII 释放 |
| limit_rate | ✅ | `limit_rate` 字节/秒 + `limit_rate_after`：流式 body 令牌桶分块节流（16 KiB 块） |

### 16. 日志 / 可观测
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| access_log | ✅ | 全局 + location 覆盖（`access_log` / `access_log_format` / `access_log_if`）；`combined` / `common` / `json` / `[log_formats]` 自定义 / 直接变量模板；`access_log_buffer` 缓冲（0 = 每条 flush；`SIGUSR1` / `-s reopen` 手动 flush）；`off` 关闭 |
| 条件日志 | ✅ | `access_log_if = "$status >= 400"` 等表达式（支持 `&&`/`||`/`!`/括号/比较/正则匹配 `~ ~* !~`） |
| error_log | ✅ | `error_log` 路径 / `stderr` / `off`；`log_level`（也接受 `RUST_LOG`） |
| stub_status | ✅ | `stub_status = true`：`Active connections / accepts handled requests / Reading Writing Waiting` |
| 变量丰富 | ✅ | 见下方变量表（请求、连接、上游、缓存、TLS、HTTP3、map/geo/split/set/捕获组、JSON 字段、SSI 变量） |
| 指标输出 | 🟡 | 无 Prometheus 文本输出（nginx OSS 也没有）；`Control /status` 提供 JSON 计数器与上游/缓存/限流/文件缓存状态 |

### 17. 向上游传递真实信息
`X-Real-IP`、`X-Forwarded-For`（`$proxy_add_x_forwarded_for` 为现有值 + `, 客户端IP`）、`X-Forwarded-Proto`、`X-Forwarded-Host` 默认注入；`proxy_set_header` 任意自定义；PROXY protocol 场景 `$remote_addr` 即真实客户端地址。

### 18. 脚本扩展（njs / Lua / Perl / XSLT / image_filter）
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| njs / Lua / Perl | ❌ | 不内置脚本引擎；路由/改写/条件/JSON 变量基本覆盖常见用法 |
| image_filter | 🟡 | 内置 `image_filter`：`resize W H`、`scale W H`、`crop W H`、`rotate 90/180/270`、`quality N`（JPEG）、`webp`（无损输出）、`image_filter_buffer`、`image_filter_quality`；仅静态/缓冲后的图片响应，输出 PNG/JPEG/GIF/BMP/WebP；不支持 GIF 动图与全部 nginx 子选项（如 `transparency` 忽略） |
| xslt | ❌ | 不引入 libxslt；不提供空开关 |

### 19. HTTP 正向代理 / CONNECT（1.31 tunnel 模块）
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| CONNECT 隧道 | ✅ | `[[tunnels]]`：`listen`、`auth_basic` + `auth_basic_user_file`（校验 `Proxy-Authorization`，失败 407 + 挑战）、`allow`/`deny`/`access` IP 名单、`deny_private`（拒绝回环/私网/CGNAT/链路本地/元数据/保留段防 SSRF）、连接与空闲超时 |

### 20. 媒体
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| mp4 伪流 | ✅ | `mp4 = true`：解析 `ftyp/moov/trak/mdia/mdhd/minf/stbl/(stts,stss,stsc,stsz,stco/co64)` 建立采样表，`?start=秒&end=秒` 定位到首个 ≥start 的关键帧字节偏移，返回 `206` + `Content-Range` |
| flv | ✅ | `flv = true`：扫描 FLV tag，`?start=秒` 定位到首个 ≥start 的视频关键帧 tag 偏移，返回 `206` |

### 21. WebDAV
`dav = true` + `dav_methods = ["PUT","DELETE","MKCOL","COPY","MOVE","PROPFIND"]`（`OPTIONS` 始终支持）+ `create_full_put_path`：PUT 新建 201/覆盖 204、DELETE、MKCOL（非空 body 415、父目录缺失 409、已存在 405）、COPY/MOVE（解析 `Destination` 绝对/相对 URL、`Overwrite: F` → 412、目录递归、`Depth: 0` 空壳、跨设备回退 copy+delete、源=目标 403）、PROPFIND `Depth: 0/1` 返回 `207 multistatus`；全路径 canonicalize 校验防逃逸。

### 22. Other filters
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| sub_filter | ✅ | `sub_filter = [{ search, replacement, once, case_insensitive }]`、`sub_filter_types`、`sub_filter_once`；替换串支持变量 |
| addition | ✅ | `addition_before` / `addition_after` + `addition_types`，支持变量 |
| ssi | ✅ | `ssi = true`：`include virtual/file`（递归 + 路径校验）、`echo var/default`、`set var`、`if expr / elif / else / endif`（表达式复用条件求值器） |
| xslt / image_filter | 🟡 / 🟡 | 见上（xslt ❌，image_filter 子集） |
| autoindex | ✅ | 见静态文件 |

### 23. 平台 / 运行时
| 能力 | 状态 | 说明 |
| --- | --- | --- |
| epoll/kqueue/select | ✅ | tokio 多线程运行时（Linux epoll / macOS kqueue / Windows IOCP） |
| reuseport | ✅ | `reuseport = true` + `worker_threads = N`：每 worker 一份 `SO_REUSEPORT` 监听套接字；Windows 自动退回单监听 |
| 多线程 AIO | ✅ | tokio 阻塞线程池（文件读写、流式分块） |
| SO_REUSEPORT | ✅ | 同上（Linux/macOS/BSD） |
| quic_bpf | ❌ | 见 QUIC 行 |
| Windows / 跨平台构建 | ✅ | `x86_64-pc-windows-gnu` cargo check 通过；`x86_64-unknown-linux-musl` 静态构建通过；unix-only 路径（pid/信号/`kill`/unix socket）均有 `cfg` 隔离 |

---

## 变量表（`$name` / `${name}` 均可）

| 类别 | 变量 |
| --- | --- |
| 请求 | `$request_method`/`$method`、`$request_uri`、`$uri`/`$document_uri`、`$args`/`$query_string`、`$is_args`、`$request`、`$scheme`、`$host`、`$http_host`、`$server_name`、`$server_port` |
| 连接 | `$remote_addr`（PROXY protocol 时为真实客户端）、`$remote_port`、`$realip_remote_addr`、`$proxy_protocol_addr`、`$connection`、`$connection_requests`、`$request_length` |
| 头/参数 | `$http_<name>`（`-` 写成 `_`）、`$cookie_<name>`、`$arg_<name>`、`$sent_http_<name>`、`$upstream_http_<name>` |
| 上游 | `$upstream_addr`、`$upstream_status`、`$upstream_response_time`、`$upstream_cache_status`、`$proxy_host`、`$proxy_add_x_forwarded_for` |
| 响应/日志 | `$status`、`$body_bytes_sent`、`$bytes_sent`、`$request_time`、`$request_time_ms`、`$msec`、`$time_local`、`$time_iso8601`、`$content_type`、`$content_length`、`$remote_user` |
| TLS / H3 | `$ssl_protocol`、`$ssl_cipher`、`$ssl_server_name`/`$ssl_sni`、`$ssl_kx`/`$ssl_curve`（实际协商的密钥交换组，如 `X25519MLKEM768`）、`$http3`（h3 请求为 `h3`，否则空） |
| 进程 | `$hostname`、`$pid`、`$optics_version` |
| 自定义 | `[maps.*]`/`[geos.*]`/`[split_clients.*]` 表名即变量名；`set = [{ var, value }]` 定义的变量；rewrite 捕获 `$1..$9`；`json_fields` 写入的变量；FastCGI 预置 `$document_root`、`$request_filename`、`$fastcgi_script_name`、`$fastcgi_path_info`、`$script_name` |

条件字段（`when`）：`method`、`host`、`uri`、`request_uri`、`query`、`remote_addr`、`scheme`、`header`(+`name`)、`cookie`(+`name`)、`arg`(+`name`)、`var`(+`name`)、`status`；操作符：`eq`、`ne`、`contains`、`not_contains`、`prefix`、`suffix`、`regex`、`not_regex`、`exists`、`in_cidr`、`gt`、`lt`、`ge`、`le`。

---

## 处理管线（每个请求）

```
accept(SO_REUSEPORT) → PROXY protocol v1/v2 → TLS(SNI 选证书 / PQ 组 / ALPN) 或 h2c 嗅探 或 QUIC(h3)
→ 选虚拟主机(Host/SNI) → server: set/if/rewrite/return
→ [内部重定向循环 ≤14 次]
   location 匹配(exact → predicate → regex → prefix / named)
   → json_fields 解析请求体
   → set / if / rewrite / return
   → try_files
   → Content-Length 体积闸门
   → 访问控制/认证(satisfy: IP / auth_basic / auth_request)
   → 限流(limit_conn / limit_req)
   → mirror 子请求(后台)
   → 内容处理器: stub_status | proxy/grpc | fastcgi/uwsgi/scgi | dav | mp4/flv | static/autoindex
   → error_page(生成错误 & 可拦截上游错误)
→ 响应: 自定义 Server 头 → Alt-Svc → add_header → SSI/sub_filter/addition/image_filter
   → gzip/br/zstd 协商压缩 → Content-Length → limit_rate 节流 → 访问日志/统计
```

---

## 测试

### 单元测试：18 个（`cargo test`）
配置解析/未知键拒绝、CIDR、路径规范化、Range 解析、JSON 路径、gzip 协商、APR1 与 OpenSSL 向量比对、murmur2（nginx 参考值 3848350155）、平滑加权轮询比例（3:1:2 → 30/10/20）、host:port 解析等。

### 端到端：306 项断言（`python3 tests/run_tests.py`）
真二进制 + 真后端（`tests/mock_services.py` 提供 HTTP/HTTPS/WS/TCP/UDP/FastCGI/SCGI/uWSGI/SMTP/POP3/IMAP mock；`tools/probe` 提供 TLS 密钥交换探针、QUIC/h3 客户端、gRPC(h2c) mock 与客户端），全部经 loopback 真实 socket 访问，不 mock 内部函数。覆盖：

- 静态：ETag/304、HEAD、Range 单段/后缀/多段/416/If-Range、gzip_static、bf/zstd/gzip 动态压缩与 q=0、autoindex html/json/xml、try_files（文件/回退/=404）、error_page（404/410 命名/自定义状态码）、目录跳转、exact alias、open_file_cache 命中、directio 读
- 代理：路径改写、query、Host 与自定义头、X-Forwarded-*、POST/PUT body、HTTP/1.0 上游、h2c 上游、gRPC（`:authority`/TE/trailers/响应体）、WebSocket（`tools/probe` 外另有独立 WS mock 与 Python 客户端握手回显）、上游 TLS（校验开/关 + CA）、超时 504、`proxy_intercept_errors`、流式透传、mirror 子请求真实到达 sink
- 负载均衡 7 种策略分布断言、dead node 被动健康摘除（二次请求不等待）、域名上游动态解析
- 缓存：MISS→HIT→PURGE→重新回源、Set-Cookie/private 不缓存、通配 PURGE、5 并发 cache lock 只回源一次、slice 分片 Range 拼装（跨片 + 超出 EOF + 完整 200）
- FastCGI（split_path_info/自定义参数/query/body）、SCGI、uWSGI 状态码与参数表、stdin
- 重写/if/map(4 种规则)/geo/split_clients/set/谓词 location、JSON 字段注入（嵌套/顶层标量/非法 JSON/透传 body）
- 访问控制/认证：deny/all、allow+deny all、401 挑战、{SHA}/明文口令、satisfy any/all、auth_request 无 token 401 / 有 token 代理 200
- 限流：limit_req 突发 429、limit_conn 并发 503、limit_rate 300KB@80KB/s 实测 >2s
- 静态过滤：sub_filter + 变量 + once、addition 前后、SSI include/echo/set/if-else、image_filter resize 2×2（PNG IHDR 校验）与 webp（RIFF/WEBP 魔数）
- WebDAV：MKCOL/PUT（含自动建目录）/GET/COPY/Overwrite F 412/MOVE/PROPFIND 207/DELETE
- mp4/flv：`start` 参数命中的关键帧偏移与 `Content-Range` 断言
- 跳转监听、PROXY protocol v1/v2 真实 IP/端口、非 PROXY 请求被拒
- TLS：1.2/1.3、1.1 拒绝、SNI 双证书（CA 校验 + 未知 SNI 回落失败）、ALPN h2、`--http2-prior-knowledge` h2c、证书热重载（重签证书后新连接用新证书）
- 后量子：探针限定 `x25519mlkem768` 协商出 `X25519MLKEM768` 且 ALPN h2；经典组回落；TLS1.2+x25519；仅 PQ 组监听器拒绝经典客户端
- HTTP/3：探针 h3 握手（ALPN h3）、GET/POST 代理/错误页、Alt-Svc 通告、QUIC 上的后量子密钥交换
- L4：TCP+PROXY v1/v2、UDP 会话、ssl_preread SNI/ALPN/default 三路分流（分别落到 SMTP/IMAP/TCP 三个不同 mock）、stream TLS 终止 + PROXY 上游、流式上游 TLS + ALPN
- 邮件：SMTP STARTTLS 卸载（明文问候带 PROXY 头 → STARTTLS → 客户端 TLS → 明文上游回显）、POP3 STLS、IMAP STARTTLS、SMTPS 隐式 TLS
- CONNECT：Basic 认证 200、无认证/错密码 407、deny_private 403
- 日志：combined 格式行、location JSON 日志、location 独立日志 + 条件 `$status >= 400`
- Control API：status/config/reload/healthz、缓存/上游/open_file_cache 指标、`-s reload` 计数、改配置热重载生效

**实测结果（2026-12-27）**

> 构建机与公网测试机在每次测试前都先做了 SSH 连通性探测；另在一台公网测试机上用 80/443 做了一轮实机验证（验证完已停实例并清理临时目录）。

| 环境 | 结果 |
| --- | --- |
| GitHub Actions `ci.yml`（ubuntu-latest） | 18 单测通过；E2E **306 passed, 0 failed**（clippy `-D warnings` 0 告警） |
| GitHub Actions `release.yml`（workflow_dispatch 演练） | 5 个目标全部构建成功：linux gnu / linux musl / windows gnu / macOS x86_64 / macOS aarch64 |
| Ubuntu 26.04 / 28c / rustc 1.100.1（局域网构建机）debug | 18 单测通过；E2E **306 passed, 0 failed** |
| 同上 release（fat LTO，15.8 MB） | E2E **306 passed, 0 failed** |
| Debian 13 / 2c（公网测试机，`x86_64-unknown-linux-musl` 静态二进制） | 18 单测；E2E **306 passed, 0 failed** |
| 公网实测：测试机实例监听 80/443（自签证书，TCP+QUIC），从另一台机器经公网访问 | HTTP/1.1 200；HTTP/2 200 + `Alt-Svc: h3=":443"; ma=3600`；TLS 探针协商 **TLSv1.3 + X25519MLKEM768 + ALPN h2**；HTTP/3 探针经 UDP 443 握手（ALPN h3）并取回 200 响应 |
| `cargo clippy`（默认 lint） | 0 warning |
| `cargo build --release --target x86_64-pc-windows-gnu` | 通过（产物见 `dist/`） |

运行方式（Linux 测试机）：

```bash
python3 tests/mock_services.py &   # 一般由 run_tests.py 自动拉起
OPTICS_BIN=target/release/optics PROBE_BIN=tools/probe/target/debug/probe python3 tests/run_tests.py
```

---

## 性能基准（Optics 0.1.0 vs nginx 1.31.11）

> **一句话：吞吐和多核扩展输给 nginx，稳定性（零错误率、抗 OOM、常驻内存）赢。**
> 完整方法、脱敏汇总与逐档对比见 [`benchmarks/README.md`](benchmarks/README.md) / [`benchmarks/summary.csv`](benchmarks/summary.csv)。

**环境**：两台同规格 ECS 分机（8 vCPU = 4 物理核 × 2 SMT AMD EPYC Zen 4 / 16 GiB / Debian 13 / 内核 6.12），同 VPC 内网直连（RTT ≈ 0.12 ms）；systemd cgroup v2 限制 `2c2g` 到 `8c16g` 五档；wrk 4.1.0 `-t8 -d20s --latency`，3 场景 × 5 档资源 × 9 并发档（10–32000）= 270 组，外加 8c16g 极限阶梯（16000–64000，30 组）。
**配置**：nginx 1.31.11 源码编译（`worker_processes auto`=8、默认 `sendfile on`、`gzip level 5`、TLS 1.2/1.3）；Optics 0.1.0 官方 linux-gnu 预编译二进制（`worker_threads=0`→8、`reuseport=true`、`gzip level 5`、TLS 1.2/1.3、`alpn=["http/1.1"]`）。

| 场景 | 2c2g | 4c4g | 8c16g | 结论 |
| --- | ---: | ---: | ---: | --- |
| plain（148 B keep-alive） | 103.6k vs **66.8k**（0.65x） | 203.3k vs **121.6k**（0.60x） | 414.5k vs **184.2k**（0.44x） | nginx 4.0x 线性扩展，Optics 仅 2.76x；单核 52k vs 24k req/s/core |
| gzip（16,973 B 逐请求压 level 5） | 9.1k vs **7.0k**（0.77x） | 18.2k vs **15.2k**（0.84x） | 35.7k vs **18.1k**（0.51x） | 2c/4c 差 16%–28%，8 核被拉到约一半 |
| tls（每请求完整握手） | 4.5k vs **10.3k**（**2.28x**） | 9.1k vs **15.0k**（**1.65x**） | 15.3k vs 14.9k（0.98x，客户端封顶） | 2c/4c 反超；8 核同速率下服务端 CPU 6.7 vs 4.4 核，单次握手更省 |

**稳定性（这轮 Optics 明显更硬）**
- 135 组矩阵出现错误/超时的组数：**nginx 45 组 vs Optics 7 组**（plain 10 vs 0、gzip 12 vs 4、tls 23 vs 3）。
- 极限阶梯首次报错并发：nginx 三场景全部 **c=16000**；Optics plain **c=56000** / gzip **c=64000** / tls **c=48000**。
- `tls 2c2g c=32000`：nginx 进程被 2G cgroup **OOM 杀死**（8.56 req/s，connect 错误 27 万）；同档 Optics 存活（4,163 req/s、598 MB、0 socket 错误）。
- 常驻内存（c ≤ 500）：nginx 224–267 MB，Optics **7–47 MB**。

**边界与原因（不藏）**
- 极限高并发下 Optics 并不完美：c ≥ 32000 时每个连接缓冲让内存涨到 0.6–1.8 GB（高于 nginx 的 0.35–0.67 GB），plain c=64000 掉到 0.1k req/s；gzip 小资源档 c=32000 也有 read/timeout；TLS 的 8 核成绩受 wrk 客户端 8 核封顶（~15k/s）限制。
- 0.1.0 吞吐吃亏主因：hyper 解析/body 抽象 + 每请求 HeaderMap/ScopeRt 深拷贝 + `open_file_cache` 全局 Mutex + 静态路径每请求 metadata/canonicalize 系统调用（已在 0.1.1 修复，见下方「0.1.1 热路径优化」）。
- TLS 反超来自 aws-lc-rs 更快的握手实现与会话缓存/票据；"稳定性更好"与 Rust 内存安全、无 GC、低常驻内存一致，但基准只能证明"这轮没出错、没被 OOM 杀"，无法单独量化语言安全的贡献。

### 0.1.1 热路径优化（2026-12-27）

针对上面的根因做了热路径重构：

- **踹掉 hyper**：HTTP/1.x 服务端（`src/h1.rs`，支持 keep-alive、Content-Length/chunked 请求体流、Expect: 100-continue、chunked/流式响应、101 升级交接）与上游客户端（`src/hclient.rs`，HTTP/1.1 连接池 + HTTP/1.0 + h2 crate 的 h2c/h2/gRPC + 流式响应/请求体）全部自研；HTTP/2 服务端也直接用 `h2` crate。`Cargo.toml` / `Cargo.lock` 中已无 hyper、hyper-util、http-body、http-body-util、tower-service。
- **静态热路径零系统调用**：`open_file_cache` 改为 64 分片 + `Arc` 条目（命中不再克隆字符串/Bytes）；静态服务先查缓存，命中后不再每请求 `metadata` / `canonicalize`（缓存条目保存规范路径；DAV 写操作后清缓存）。
- **少拷贝/少分配**：`VhostRt`/`LocationRt` 的 `ScopeRt` 改 `Arc`（不再每请求深拷贝几十个字段）；`handle_http` 拆包 `Parts` 复用 HeaderMap/Uri；访问日志关闭时不构造 `VarCtx`；无 `add_header`/过滤器时跳过 `VarCtx`；缓存条目复用 `ETag`/`Last-Modified`（`Arc<str>`）；vhost 匹配不再每请求 `to_ascii_lowercase()` 分配。
- **响应写出**：自研 h1 把响应头 + 小 body 合并成一次 `write_all`（≤64 KiB）；缓存 Date 每线程每秒格式化一次；chunked 流式按帧写出。

**同机 loopback 微基准（不是上面的双机 ECS 环境，只看相对变化）**：8 核服务端（taskset 0-7）+ 8 核 wrk（taskset 8-15），165 B 静态文件 keep-alive，`wrk -t8 -d6s -c100`，3 轮交替：

| 版本 | plain req/s | 2 / 4 / 8 worker 扩展 |
| --- | ---: | --- |
| 0.1.0 release（hyper） | 81.8k–82.9k | 20.0k / 42.6k / 83.5k |
| 0.1.1（自研栈 + 上述优化） | **222.4k–225.7k（约 2.7x）** | **51.8k / 108.7k / 231.4k（4.47x）** |

- 新栈单核效率 25.9k → 28.9k req/s/core 随核数略升（旧的掉速基本消失）。
- gzip（132 KB 语料逐请求 level 5）：2.43k → 2.50k req/s（+3%，瓶颈在压缩本身）。
- 双机 ECS 上的 nginx 对照尚未用 0.1.1 重跑，上面 nginx 对比表仍为 0.1.0 基线；发新 tag 后可重测。

---

## 与 nginx 的已知差异 & 取舍（不藏）

1. **正则引擎**：Rust `regex` 而非 PCRE2 —— RE2 语法，无环视/反向引用/递归；`rewrite` 内的 `$1..$9`、命名无关的捕获替换正常。
2. **TLS 栈**：rustls（aws-lc-rs）而非 OpenSSL —— 换来了后量子混合 KEM 与内存安全；代价是没有 OCSP stapling、没有 `ssl_conf_command` 原始透传、不做 TLS 0-RTT（重放风险）。
3. **sendfile**：暂未接 `sendfile(2)`：小文件缓存命中后一次 `write_all` 直出，大文件分块流式读取（64 KiB/块、阻塞线程池 + 后台任务）；自研 h1 之后已不受 body 抽象限制，后续可按需接零拷贝。`directio` 真实走 `O_DIRECT`（失败回退普通读）；不提供无效的 `sendfile` 开关。
4. **缓存是内存态**：无磁盘缓存目录，重启即空；单机多进程不在范围内。
5. **uWSGI 响应格式**按「2 字节头块长度 + uWSGI 键值对 + body」实现，已与内置 mock 对齐；接真实 uWSGI 应用前建议用 `uwsgi_pass` 先冒烟一次。
6. **http2/h2c 长连接**：gRPC 上游每次请求手工建一条 h2 连接（流式双向可用，未做 h2 连接池）；h1 上游有 keepalive 连接池。
7. **主动健康检查 / quic_bpf / 脚本引擎 / XSLT / OCSP / 0-RTT**：明确不做，不提供假开关。
8. **mail 代理**只做连接级转发 + STARTTLS/隐式 TLS 卸载，不含 nginx mail 的 `auth_http` 鉴权回调与 XCLIENT 改写。
9. **Control API** 仅绑定显式 `[control] listen`，无鉴权（建议只监听回环 + `allow` 白名单），热重载不会重启它。
10. 配置里**删除了一批没有真实实现的开关**（如 `sendfile`/`aio`/`*_send_timeout_ms`/`keepalive_timeout_secs`/`connection_limit`/`fastcgi_ignore_headers` 等），遵循「配置里出现的开关必须真的生效」。

---

## 代码结构

```
src/
├── main.rs          CLI / 信号 / 启动横幅 / pid / 信号循环
├── config.rs        TOML 配置模型（deny_unknown_fields）+ 校验
├── state.rs         Runtime 编译（继承作用域、vhost/location、upstream/LB/健康检查、限流器、open_file_cache、缓存）
├── server.rs        监听器/QUIC/stream/mail/tunnel/control 生命周期 + 热重载
├── http.rs          accept 循环、SO_REUSEPORT、PROXY protocol v1/v2、TLS 握手、h2c 嗅探、HTTP/1.1 & HTTP/2 服务
├── tls.rs           rustls 配置（SNI 多证书、PQ kx、ALPN、会话缓存/票据、自签、证书热载）、QUIC 服务端配置
├── quic.rs          HTTP/3 服务（quinn + h3）
├── router.rs        请求管线（rewrite/if/try_files/access/limit/error_page/过滤/压缩/日志）与变量上下文
├── proxy.rs         反向代理（h1 连接池 / h1.0 / h2 / gRPC / WS / TLS / 缓存 / slice / 重试）
├── fcgi.rs          FastCGI / SCGI / uWSGI 客户端与缓存
├── cache.rs         内存 LRU 缓存 + single-flight 锁
├── static_serve.rs  静态文件、Range、autoindex、gzip_static、open_file_cache、directio、WebDAV、mp4/flv
├── filters.rs       SSI / sub_filter / addition / image_filter
├── compress.rs      Accept-Encoding 协商 + gzip/brotli/zstd
├── auth.rs          htpasswd（明文/{SHA}/apr1）+ IP 名单
├── vars.rs          变量引擎、map/geo/split_clients、条件与表达式求值
├── stream.rs        L4 TCP/UDP、ssl_preread、PROXY protocol、stream TLS
├── mail.rs          邮件代理（STARTTLS 卸载 / 隐式 TLS）
├── tunnel.rs        CONNECT 正向代理
├── control.rs       Control API
├── log.rs           访问日志（combined/common/json/自定义/条件）
├── resp.rs / stats.rs / util.rs  响应模型、计数器、工具
tests/
├── mock_services.py 全协议 mock 后端集合（仅标准库）
└── run_tests.py     306 项端到端断言
tools/probe/         测试探针（TLS kx 协商、HTTP/3 客户端、gRPC mock/客户端）
config.example.toml  全量注释样例
```
