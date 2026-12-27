# 性能基准：Optics 0.1.0 vs nginx 1.31.11

> 说明：本文是 **0.1.0 发布版** 的基线数据。0.1.1 已移除 hyper 并重做静态热路径（详见根 README 的「0.1.1 热路径优化」），尚未重跑双机基准。

> 一句话结论：**吞吐和多核扩展输给 nginx，稳定性（零错误率、抗 OOM、内存占用）明显更好。**
> 数据来源为 2026-12-27 的双机压测；公开仓库只保留脱敏汇总（`summary.csv`），主机名、IP、实例 ID 等已移除。

## 测试环境

| 项 | 配置 |
| --- | --- |
| 服务端 / 客户端 | 两台同规格 ECS 分机部署，同 VPC 同子网内网直连（RTT ≈ 0.12 ms，0 丢包） |
| 规格 | 8 vCPU（4 物理核 × 2 SMT，AMD EPYC Zen 4）/ 16 GiB / Debian 13 / 内核 6.12 / KVM |
| 资源限制 | systemd cgroup v2 硬限制：`2c2g`、`2c4g`、`4c4g`、`8c8g`、`8c16g`（800% + 15.4 GiB） |
| 压测工具 | wrk 4.1.0，`-t8 -d20s --timeout 10s --latency`，按线程均分连接（c=10 实际 8 连接） |
| 矩阵 | 3 场景 × 5 资源档 × 2 服务 × 9 并发档（10/100/500/1000/2000/4000/8000/16000/32000）= 270 组 |
| 极限阶梯 | 8c16g 档下并发 16000 → 32000 → 48000 → 56000 → 64000（30 组，每服务只启停一次） |
| 采集 | 服务 cgroup v2 `cpu.stat` / `memory.peak`，客户端整机 `/proc/stat`；每组独立重启服务隔离内存峰值 |

**nginx 1.31.11**：官方源码编译（`--with-threads --with-http_ssl_module`，OpenSSL 3.5.10，gcc 14.2），`worker_processes auto`（8），`worker_connections 65535`，`access_log off`，默认 `sendfile on`；`gzip on`、`gzip_comp_level 5`；HTTPS 8443 使用自签 RSA 2048 证书，TLS 1.2/1.3。

**Optics 0.1.0**：官方 `optics-x86_64-unknown-linux-gnu` release 二进制，最小等价配置：`worker_threads = 0`（= 8）、`reuseport = true`、`server_header = "optics"`、`log_level = "warn"`、`access_log off`；压缩 `gzip = true, level = 5, min_length = 512`；HTTPS 8443 同一张证书，TLS 1.2/1.3，`alpn = ["http/1.1"]`，`session_cache_size = 1024`，`session_tickets = true`。

## 三个业务场景

| 场景 | 请求 | 说明 |
| --- | --- | --- |
| `plain` | `http://<server>:8802|8801/index.html` | 148 B 静态小文件，HTTP/1.1 keep-alive，无压缩/无加密 |
| `gzip` | `http://<server>:8802|8801/gzip.html` + `Accept-Encoding: gzip` | 16,973 B HTML 语料，**逐请求**实时 gzip（level 5）；压缩后 nginx 4,729 B（chunked）/ Optics 4,739 B（Content-Length） |
| `tls` | `https://<server>:8443/index.html` + `Connection: close` | 每次迭代 = 新建 TCP + TLS 1.3 握手 + 单请求 + 关闭；`req/s` 即握手建立速率，**客户端 8 核封顶约 15k/s** |

## 稳态峰值（c ≥ 100 的干净组，脱敏汇总）

完整数据见 [summary.csv](summary.csv)。"干净组"= 该组 `non2xx = 0` 且 `sock_*` 全为 0。

### plain（148 B 静态文件，keep-alive）

| 资源档 | nginx req/s | Optics req/s | Optics/nginx | nginx 内存 | Optics 内存 | 有错组数 (nginx / Optics) |
| --- | ---: | ---: | ---: | ---: | ---: | :---: |
| 2c2g | 103,572 | 66,804 | 0.65x | 224 MB | 6.6 MB | 3 / 0 |
| 2c4g | 102,687 | 66,168 | 0.64x | 224 MB | 6.3 MB | 3 / 0 |
| 4c4g | 203,309 | 121,649 | 0.60x | 224 MB | 7.7 MB | 1 / 0 |
| 8c8g | 413,043 | 184,239 | 0.45x | 224 MB | 24.9 MB | 1 / 0 |
| 8c16g | 414,452 | 184,186 | 0.44x | 224 MB | 24.5 MB | 2 / 0 |

- nginx **4.0x** 线性扩展（2c → 8c：103.6k → 414.5k），单核效率稳定在 ~52k req/s/core。
- Optics **2.76x**（66.8k → 184.2k），单核效率从 33.7k 掉到 23.7k req/s/core。**吞吐与多核分配双输。**

### gzip（16,973 B 逐请求压缩）

| 资源档 | nginx req/s | Optics req/s | Optics/nginx | nginx 内存 | Optics 内存 | 有错组数 (nginx / Optics) |
| --- | ---: | ---: | ---: | ---: | ---: | :---: |
| 2c2g | 9,080 | 7,032 | 0.77x | 226 MB | 25.5 MB | 3 / 1 |
| 2c4g | 9,891 | 7,099 | 0.72x | 226 MB | 25.4 MB | 3 / 1 |
| 4c4g | 18,168 | 15,221 | 0.84x | 226 MB | 47.4 MB | 2 / 1 |
| 8c8g | 35,716 | 17,969 | 0.50x | 226 MB | 11.0 MB | 2 / 0 |
| 8c16g | 35,654 | 18,062 | 0.51x | 226 MB | 27.3 MB | 2 / 1 |

- 2c/4c 差距 16%–28%，到 8 核被拉到约一半（压缩路径扩展性更差）。

### tls（每请求完整握手）

| 资源档 | nginx req/s | Optics req/s | Optics/nginx | nginx CPU | Optics CPU | 有错组数 (nginx / Optics) |
| --- | ---: | ---: | ---: | ---: | ---: | :---: |
| 2c2g | 4,538 | 10,334 | **2.28x** | 1.99 | 1.97 | 5 / 1 |
| 2c4g | 4,568 | 10,500 | **2.30x** | 2.00 | 1.98 | 6 / 2 |
| 4c4g | 9,052 | 14,969 | **1.65x** | 3.98 | 3.70 | 5 / 0 |
| 8c8g | 15,294 | 14,860 | 0.97x | 6.69 | 4.37 | 4 / 0 |
| 8c16g | 15,306 | 14,938 | 0.98x | 6.68 | 4.41 | 3 / 0 |

- 2c/4c 时 Optics 握手吞吐是 nginx 的 **1.65–2.30 倍**（aws-lc-rs 的握手性能 + TLS 会话缓存/票据）。
- 8 核时两边都被 8 核 wrk 客户端封顶在 ~15k/s，**不能用来判断服务端极限**；但同样速率下 Optics 服务端只用 4.4 核，nginx 要 6.7 核 —— 单次握手 CPU 开销 Optics 更低。

## 稳定性：这轮 Optics 确实更硬

### 1) 错误率

- 135 组矩阵（3 场景 × 5 档 × 9 并发 / 服务）中出现 `non2xx` 或 `sock_*` 错误的组数：**nginx 45 组，Optics 7 组**。
  - plain：nginx 10 组，Optics **0 组**（45 组全零错误）
  - gzip：nginx 12 组，Optics 4 组（都发生在 `c=32000` 的超高并发，2c/4c 档）
  - tls：nginx 23 组，Optics 3 组（2c 档 `c=32000`、2c4g 档 `c=16000/32000`）

### 2) 极限阶梯首次出错并发（8c16g）

| 场景 | nginx 首次报错 | Optics 首次报错 |
| --- | ---: | ---: |
| plain | c=16000（read 233 / timeout 656） | **c=56000**（read 2379） |
| gzip | c=16000（read 475 / timeout 314） | **c=64000** |
| tls | c=16000（connect 12244） | **c=48000** |

### 3) OOM 实测

tls 场景 **2c2g + c=32000**：nginx 进程被 cgroup `MemoryMax=2G` **直接 OOM 杀死**（`systemctl is-active=failed`，内核日志 `Memory cgroup out of memory: Killed process ... (nginx)`；该组只完成 8.56 req/s，connect 错误 271,850）。同档位 Optics 存活：4,163 req/s、峰值内存 598 MB、0 个 socket 错误。

### 4) 常驻内存（c ≤ 500）

| 服务 | 常规并发峰值内存 |
| --- | ---: |
| nginx | 224–267 MB |
| Optics | 7–47 MB（大多数档位 ≤ 27 MB） |

## 但"稳"有边界（别神化）

- **极限高并发（c ≥ 32000）Optics 内存也会涨**：plain/gzip 到 622 MB–1.29 GB（每连接缓冲未设上限），比 nginx 的 350–670 MB 高；plain 在 c=64000 时掉到 0.1k req/s，断崖比 nginx（7.9k）更陡。
- gzip 在小资源档（2c2g/2c4g/4c4g）的 c=32000 出现 read / timeout 错误，并非全矩阵无错。
- TLS 的"赢"在 8 核时被 wrk 客户端封顶掩盖，服务端真正的上限需要更高配客户端才能测出来。

## 为什么会输：目前看到的原因（尚未优化）

1. **没有 sendfile(2) 零拷贝**：nginx 用 `sendfile` 把文件页直接送进 socket；Optics 受 hyper body 抽象限制，走 `std::fs` 读入用户态再拷进响应流（即使 open_file_cache 命中也要拷贝/组帧），plain 小文件每个请求的固定开销被放大。
2. **请求路径更长**：每请求经过 hyper h1 解析 → HeaderMap 克隆 → 中间件/作用域链 → 路由匹配，再构造响应；nginx 是 C + 静态数组 + 自研状态机。
3. **多核扩展差的具体来源待定位**：Optics 8 核时单核效率从 33.7k 掉到 23.7k req/s/core，而 nginx 稳定在 52k。候选嫌疑：`open_file_cache` 的全局 `Mutex` 争用、8 个 accept 任务共享一个 tokio runtime 的调度、每请求堆分配与 `ArcSwap` 读取。这些只是代码层嫌疑，尚未做 perf/flamegraph 验证，**不当作定论**。
4. **TLS 反超的原因**：aws-lc-rs（AES-NI/VAES/AVX-512 + 更快的握手实现）与 session cache/tickets；而 nginx 默认 `ssl_session_cache none`。8 核同速率下服务端 CPU 4.4 vs 6.7 核印证了单次握手更省。

## 解读注意

- wrk 的 `stats_correct()` 在高延迟样本存在时会修正直方图，高并发档的 avg/p50/p99 可能失真；判读以 `req_per_sec`、`cpu_cores`、`sock_*` 为准。
- `wrk_cpu_cores` 接近 8 表示客户端已饱和（TLS 全档约 7.8–7.9）。
- c=10 时 wrk 实际只有 8 条连接，低并发峰值偏高；跨档对比只看 c ≥ 100 的稳态平台。
- 本目录只提供脱敏后的汇总；原始 270 + 30 组明细与 wrk 原始输出保留在测试执行机的本地归档中。
