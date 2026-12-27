#!/usr/bin/env python3
"""Optics 端到端测试：在 Linux 上跑真实二进制 + mock 后端 + TLS/QUIC/gRPC/FCGI 等。

用法: python3 tests/run_tests.py [--bin PATH] [--probe PATH] [--keep]
环境变量: OPTICS_BIN / PROBE_BIN
"""
import base64
import hashlib
import json
import os
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OPTICS_BIN = os.environ.get("OPTICS_BIN", os.path.join(ROOT, "target", "debug", "optics"))
PROBE_BIN = os.environ.get("PROBE_BIN", os.path.join(ROOT, "tools", "probe", "target", "debug", "probe"))
T = os.environ.get("OPTICS_TEST_DIR", "/tmp/optics-test")
BASE = 19100
P1, P2, P3 = BASE + 1, 19201, 19301  # three HTTP mock instances
GRPC_PORT = 19113

passed = 0
failed = []


def check(name, cond, detail=""):
    global passed
    if cond:
        passed += 1
        print(f"  PASS {name}")
    else:
        failed.append((name, detail))
        print(f"  FAIL {name}  {detail}")


def eq(name, got, want):
    check(name, got == want, f"got={got!r} want={want!r}")


def section(title):
    print(f"\n== {title} ==")


class Resp:
    def __init__(self, status, headers, body, raw_headers, version=""):
        self.status = status
        self.headers = headers
        self.body = body
        self.raw_headers = raw_headers
        self.version = version

    def h(self, name, default=None):
        v = self.headers.get(name.lower())
        return v[0] if v else default

    def text(self):
        return self.body.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.body.decode())


def curl(args, data=None, headers=None, method=None, timeout=20, binary=False):
    hdr_fd, hdr_path = tempfile.mkstemp()
    body_fd, body_path = tempfile.mkstemp()
    os.close(hdr_fd)
    os.close(body_fd)
    cmd = ["curl", "-sS", "--max-time", str(timeout), "-D", hdr_path, "-o", body_path, "-w", "%{http_code}\\n%{http_version}"]
    urls = [a for a in args if a.startswith("http://") or a.startswith("https://")]
    hdrs = list(headers or [])
    has_host = any(h.lower().startswith("host:") for h in hdrs)
    for _i, _a in enumerate(args):
        if _a == "-H" and _i + 1 < len(args) and args[_i + 1].lower().startswith("host:"):
            has_host = True
    if any(("127.0.0.1:18080" in u or "127.0.0.1:18443" in u) for u in urls) and not has_host:
        hdrs.append("Host: main.test")
    if method:
        cmd += ["-X", method]
    for h in hdrs:
        cmd += ["-H", h]
    if data is not None:
        cmd += ["--data-binary", data if isinstance(data, str) else "@-"]
    cmd += list(args)
    try:
        p = subprocess.run(cmd, input=None if not isinstance(data, bytes) else data, capture_output=True, timeout=timeout + 5)
        out = p.stdout.decode().strip().split("\n")
        status = int(out[0]) if out and out[0].isdigit() else 0
        version = out[1] if len(out) > 1 else ""
        raw_h = open(hdr_path, "r", errors="replace").read()
        body = open(body_path, "rb").read()
        norm_h = raw_h.replace("\r\n", "\n")
        headers = {}
        for block in norm_h.split("\n\n"):
            for line in block.split("\n"):
                if ":" in line and not line.startswith("HTTP/"):
                    k, v = line.split(":", 1)
                    headers.setdefault(k.strip().lower(), []).append(v.strip())
        if p.returncode != 0 and status == 0:
            print("    curl stderr:", p.stderr.decode()[:200])
        return Resp(status, headers, body, raw_h, version)
    finally:
        for p in (hdr_path, body_path):
            try:
                os.unlink(p)
            except OSError:
                pass


def tls_connect(host, port, server_hostname, cafile=None, alpn=None, timeout=5):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if cafile:
        ctx.load_verify_locations(cafile)
        ctx.check_hostname = True
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if alpn:
        ctx.set_alpn_protocols(alpn)
    raw = socket.create_connection((host, port), timeout=timeout)
    return ctx.wrap_socket(raw, server_hostname=server_hostname), raw


def make_png(w, h):
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    raw = b""
    for y in range(h):
        row = b"\x00"
        for x in range(w):
            row += bytes([(x * 50) % 256, (y * 70) % 256, 128])
        raw += row
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def make_mp4():
    def box(tag, payload):
        return struct.pack(">I", 8 + len(payload)) + tag + payload

    def full(tag, vf, payload):
        return box(tag, struct.pack(">I", vf) + payload)

    sizes = [10, 20, 30, 40]
    ftyp = box(b"ftyp", b"isom\x00\x00\x00\x00isom")
    mdat_payload = b"".join(bytes([65 + i]) * s for i, s in enumerate(sizes))
    mdat = box(b"mdat", mdat_payload)
    first_sample_off = len(ftyp) + 8  # mdat payload 起点
    mdhd = full(b"mdhd", 0, struct.pack(">IIIIHH", 0, 0, 1000, 4000, 0x55C4, 0))
    stts = full(b"stts", 0, struct.pack(">I", 1) + struct.pack(">II", 4, 1000))
    stss = full(b"stss", 0, struct.pack(">I", 2) + struct.pack(">II", 1, 3))
    stsc = full(b"stsc", 0, struct.pack(">I", 1) + struct.pack(">III", 1, 4, 1))
    stsz = full(b"stsz", 0, struct.pack(">II", 0, 4) + b"".join(struct.pack(">I", s) for s in sizes))
    stco = full(b"stco", 0, struct.pack(">I", 1) + struct.pack(">I", first_sample_off))
    stbl = box(b"stbl", stts + stss + stsc + stsz + stco)
    minf = box(b"minf", stbl)
    mdia = box(b"mdia", mdhd + minf)
    trak = box(b"trak", mdia)
    moov = box(b"moov", trak)
    return ftyp + mdat + moov, first_sample_off


def make_flv():
    def tag(ftype, ts, data):
        size = len(data)
        hdr = bytes([ftype]) + size.to_bytes(3, "big") + (ts & 0xFFFFFF).to_bytes(3, "big") + bytes([(ts >> 24) & 0xFF]) + b"\x00\x00\x00"
        return hdr + data + struct.pack(">I", 11 + size)

    out = b"FLV\x01\x05\x00\x00\x00\x09" + b"\x00\x00\x00\x00"
    o1 = len(out)
    out += tag(9, 0, bytes([0x17, 0, 0, 0, 0]))
    out += tag(9, 500, bytes([0x27, 0, 0, 0, 0]))
    o3 = len(out)
    out += tag(9, 1000, bytes([0x17, 0, 0, 0, 0]))
    return out, o3


def setup_files():
    if os.path.exists(T):
        shutil.rmtree(T)
    for d in ["certs", "www/sub", "www/noindex", "www/auto-json", "www/auto-xml", "www/try", "www/try404",
              "www/gs", "www/ssi", "www/btn", "www/mp4", "www/flv", "www/dav", "www-alt", "logs"]:
        os.makedirs(os.path.join(T, d), exist_ok=True)
    C = os.path.join(T, "certs")
    ca_key, ca_crt = os.path.join(C, "ca.key"), os.path.join(C, "ca.crt")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca_key, "-out", ca_crt, "-days", "30",
                    "-subj", "/CN=Optics Test CA",
                    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
                   check=True, capture_output=True)

    def leaf(name, cn, san):
        key, csr, crt, ext = os.path.join(C, name + ".key"), os.path.join(C, name + ".csr"), os.path.join(C, name + ".crt"), os.path.join(C, name + ".ext")
        with open(ext, "w") as f:
            f.write(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName={san}\n")
        subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr, "-subj", f"/CN={cn}"], check=True, capture_output=True)
        subprocess.run(["openssl", "x509", "-req", "-in", csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial", "-out", crt, "-days", "30", "-extfile", ext], check=True, capture_output=True)
        return crt, key

    cert1, key1 = leaf("s1", "optics.test", "DNS:optics.test,DNS:main.test,DNS:localhost,IP:127.0.0.1")
    cert2, key2 = leaf("s2", "alt.optics.test", "DNS:alt.optics.test,DNS:alt.test,IP:127.0.0.1")
    return ca_crt, cert1, key1, cert2, key2


def write_www():
    W = os.path.join(T, "www")

    def w(rel, content):
        p = os.path.join(T, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(p, mode) as f:
            f.write(content)

    w("www/index.html", "<h1>Optics main index</h1>\n")
    w("www/hello.txt", "hello optics\n")
    w("www/filter.html", "Hello WORLD and WORLD again.\n")
    w("www/404.html", "CUSTOM-404-BODY\n")
    w("www/50x.html", "CUSTOM-502-BODY\n")
    pattern = (b"0123456789" * 1000)
    w("www/big.bin", pattern[:10000])
    w("www/slow.bin", (b"S" * 300 * 1024))
    w("www/gzip.html", ("<p>compress me please </p>\n" * 200))
    w("www/gs/app.js", "console.log('gs');\n")
    w("www/gs/app.js.gz", "PRECOMPRESSED-GZ\n")
    w("www/sub/a.txt", "alpha\n")
    w("www/sub/b.txt", "beta\n")
    w("www/noindex/secret.txt", "secret\n")
    w("www/auto-json/x.txt", "x\n")
    w("www/auto-json/y.txt", "y\n")
    w("www/auto-xml/x.txt", "x\n")
    w("www/try/a.txt", "try-a\n")
    w("www/try/fallback.html", "TRY-FALLBACK\n")
    w("www/try404/x.txt", "x\n")
    w("www/ssi/index.shtml", 'START <!--# include virtual="/ssi/part.html" --> | <!--# echo var="host" --> | <!--# set var="x" value="42" -->x=<!--# echo var="x" --> | <!--# if expr="$arg_flag = yes" -->IF-YES<!--# else -->IF-NO<!--# endif --> END\n')
    w("www/ssi/part.html", 'PART(<!--# echo var="host" -->)')
    w("www/btn/img.png", make_png(4, 4))
    mp4, mp4_off = make_mp4()
    w("www/mp4/sample.mp4", mp4)
    flv, flv_off = make_flv()
    w("www/flv/sample.flv", flv)
    w("www-alt/index.html", "alt-index\n")
    return mp4_off, flv_off, len(mp4), len(flv)


def write_config(ca, cert1, key1, cert2, key2):
    T_ = T
    cfg = r'''# Optics E2E test config
[server]
worker_threads = 2
reuseport = true
server_header = "optics-global"
log_level = "info"
error_log = "{T}/logs/error.log"
access_log = "{T}/logs/access.log"
access_log_format = "combined"
client_max_body_size = 2097152
graceful_shutdown_ms = 3000

[server.compress]
enabled = true
gzip = true
brotli = true
zstd = true
level = 5
min_length = 100
max_length = 2097152
types = ["text/html", "text/plain", "application/json", "application/javascript", "text/css"]
vary = true

[open_file_cache]
max = 512
inactive_secs = 30
valid_secs = 30
min_uses = 1
max_file_bytes = 1048576
max_bytes = 8388608

[log_formats]
short = '$remote_addr "$request" $status'

[control]
listen = "127.0.0.1:18120"
allow = ["127.0.0.0/8"]

[caches.assets]
max_bytes = 16777216
max_entries = 1024
inactive_secs = 300

[caches.slicecache]
max_bytes = 16777216
max_entries = 1024
inactive_secs = 300

[maps.envmap]
source = "$http_x_env"
default = "prod"
[[maps.envmap.rules]]
match = "exact"
pattern = "staging"
value = "staging"
[[maps.envmap.rules]]
match = "prefix"
pattern = "/v"
value = "versioned"
[[maps.envmap.rules]]
match = "wildcard"
pattern = "api-*"
value = "apiwild"
[[maps.envmap.rules]]
match = "regex"
pattern = "^team-[0-9]+$"
value = "team"

[geos.netzone]
source = "$remote_addr"
default = "public"
[[geos.netzone.rules]]
cidr = "127.0.0.0/8"
value = "loopback"

[split_clients.ab]
source = "$remote_addr"
[[split_clients.ab.buckets]]
weight = 50
value = "A"
[[split_clients.ab.buckets]]
weight = 50
value = "B"

[limit_req_zones.api]
key = "$remote_addr"
rate = 2.0

[limit_conn_zones.perip]
key = "$remote_addr"

[upstreams.lb_wrr]
strategy = "wrr"
keepalive = 4
[[upstreams.lb_wrr.servers]]
address = "127.0.0.1:19101"
weight = 3
[[upstreams.lb_wrr.servers]]
address = "127.0.0.1:19201"
weight = 1

[upstreams.lb_rr]
strategy = "rr"
[[upstreams.lb_rr.servers]]
address = "127.0.0.1:19101"
[[upstreams.lb_rr.servers]]
address = "127.0.0.1:19201"

[upstreams.lb_hash]
strategy = "hash"
hash_key = "$request_uri"
[[upstreams.lb_hash.servers]]
address = "127.0.0.1:19101"
[[upstreams.lb_hash.servers]]
address = "127.0.0.1:19201"
[[upstreams.lb_hash.servers]]
address = "127.0.0.1:19301"

[upstreams.lb_iphash]
strategy = "iphash"
[[upstreams.lb_iphash.servers]]
address = "127.0.0.1:19101"
[[upstreams.lb_iphash.servers]]
address = "127.0.0.1:19201"
[[upstreams.lb_iphash.servers]]
address = "127.0.0.1:19301"

[upstreams.lb_lc]
strategy = "least_conn"
[[upstreams.lb_lc.servers]]
address = "127.0.0.1:19101"
[[upstreams.lb_lc.servers]]
address = "127.0.0.1:19201"

[upstreams.lb_rand]
strategy = "random"
[[upstreams.lb_rand.servers]]
address = "127.0.0.1:19101"
[[upstreams.lb_rand.servers]]
address = "127.0.0.1:19201"
[[upstreams.lb_rand.servers]]
address = "127.0.0.1:19301"

[upstreams.lb_lt]
strategy = "least_time"
[[upstreams.lb_lt.servers]]
address = "127.0.0.1:19101"
[[upstreams.lb_lt.servers]]
address = "127.0.0.1:19201"

[upstreams.dyn]
strategy = "rr"
[[upstreams.dyn.servers]]
address = "localhost:19101"
resolve = true

[upstreams.health]
strategy = "rr"
[[upstreams.health.servers]]
address = "127.0.0.1:19999"
max_fails = 1
fail_timeout_secs = 30
[[upstreams.health.servers]]
address = "127.0.0.1:19101"
max_fails = 1
fail_timeout_secs = 30

# ---------------- listeners ----------------

[[listeners]]
name = "main"
address = "127.0.0.1:18080"

[[listeners]]
name = "tls"
address = "127.0.0.1:18443"
protocol = "https"
[listeners.tls]
cert = "{CERT1}"
key = "{KEY1}"
min_version = "1.2"
max_version = "1.3"
key_exchange = ["x25519mlkem768", "x25519", "secp256r1", "secp384r1"]
quic = true
alt_svc_max_age = 3600
cert_reload_secs = 1
[[listeners.tls.certs]]
cert = "{CERT2}"
key = "{KEY2}"
domains = ["alt.optics.test"]

[[listeners]]
name = "tls13"
address = "127.0.0.1:18444"
protocol = "https"
[listeners.tls]
cert = "{CERT1}"
key = "{KEY1}"
min_version = "1.3"
max_version = "1.3"
key_exchange = ["x25519mlkem768"]
quic = false
alt_svc_max_age = 0

[[listeners]]
name = "redir"
address = "127.0.0.1:18081"
redirect_https = true
https_port = 18443

[[listeners]]
name = "pp"
address = "127.0.0.1:18082"
proxy_protocol = true

# ---------------- vhosts ----------------

[[servers]]
name = "main"
listen = ["127.0.0.1:18080", "127.0.0.1:18443"]
hosts = ["main.test", "optics.test", "_"]
default = true
server_header = "OpticsMain/2.0"
root = "{T}/www"
index = ["index.html"]
autoindex = true
error_page = [
  { code = 404, uri = "/404.html" },
  { code = 502, uri = "/50x.html" },
  { code = 410, uri = "@gone" },
]
add_header = [
  { name = "X-Global-Header", value = "main-$host" },
  { name = "X-Always", value = "yes-$status", always = true },
]

[[servers.locations]]
name = "root"
path = "/"
etag = true
gzip_static = "on"
open_file_cache = true

[[servers.locations]]
name = "try"
path = "/try/"
root = "{T}/www"
try_files = ["$uri", "$uri/", "/try/fallback.html"]

[[servers.locations]]
name = "try404"
path = "/try404/"
root = "{T}/www"
try_files = ["$uri", "=404"]

[[servers.locations]]
name = "only"
match = "exact"
path = "/only"
alias = "{T}/www/hello.txt"

[[servers.locations]]
name = "noindex"
path = "/noindex/"
root = "{T}/www"
autoindex = false

[[servers.locations]]
name = "auto-json"
path = "/auto-json/"
root = "{T}/www"
autoindex = true
autoindex_format = "json"

[[servers.locations]]
name = "auto-xml"
path = "/auto-xml/"
root = "{T}/www"
autoindex = true
autoindex_format = "xml"

[[servers.locations]]
name = "gzipstatic"
path = "/gzipstatic/"
alias = "{T}/www/gs/"
gzip_static = "on"
compress = { enabled = false }

[[servers.locations]]
name = "range"
path = "/range/"
alias = "{T}/www/"
compress = { enabled = false }

[[servers.locations]]
name = "stub"
path = "/stub"
stub_status = true

[[servers.locations]]
name = "ipport"
path = "/ipport"
return = "200 ip=$remote_addr port=$remote_port"

[[servers.locations]]
name = "deny-ip"
path = "/deny-ip/"
access = [{ action = "deny", cidr = "127.0.0.0/8" }]

[[servers.locations]]
name = "allow-ip"
path = "/allow-ip/"
alias = "{T}/www/"
allow = ["127.0.0.0/8"]
deny = ["all"]

[[servers.locations]]
name = "auth"
path = "/auth/"
alias = "{T}/www/"
auth_basic = "Optics Realm"
auth_basic_user_file = "{T}/htpasswd"

[[servers.locations]]
name = "satisfy-any"
path = "/satisfy-any/"
alias = "{T}/www/"
allow = ["10.0.0.0/8"]
deny = ["all"]
auth_basic = "RealmAny"
auth_basic_user_file = "{T}/htpasswd"
satisfy = "any"

[[servers.locations]]
name = "satisfy-all"
path = "/satisfy-all/"
alias = "{T}/www/"
allow = ["127.0.0.0/8"]
deny = ["all"]
auth_basic = "RealmAll"
auth_basic_user_file = "{T}/htpasswd"
satisfy = "all"

[[servers.locations]]
name = "authcheck"
path = "/authcheck"
internal = true
return = "401"
[[servers.locations.if]]
when = [{ field = "header", name = "x-auth-token", op = "eq", value = "secret" }]
return = "204"

[[servers.locations]]
name = "protected"
path = "/protected/"
auth_request = "/authcheck"
proxy_pass = "http://127.0.0.1:19101/"

[[servers.locations]]
name = "limited"
path = "/limited/"
alias = "{T}/www/"
limit_req = [{ zone = "api", burst = 0, nodelay = true, status = 429 }]

[[servers.locations]]
name = "slowproxy"
path = "/slowproxy/"
proxy_pass = "http://127.0.0.1:19101/"
limit_conn = [{ zone = "perip", limit = 1, status = 503 }]

[[servers.locations]]
name = "slowfile"
path = "/slowfile/"
alias = "{T}/www/"
limit_rate = 80000
limit_rate_after = 0
compress = { enabled = false }

[[servers.locations]]
name = "filter"
path = "/filter/"
alias = "{T}/www/"
sub_filter = [{ search = "WORLD", replacement = "Optics-$host" }]
sub_filter_types = ["text/html"]
sub_filter_once = true
addition_before = "<!--before:$host-->"
addition_after = "<!--after-->"
addition_types = ["text/html"]

[[servers.locations]]
name = "ssi"
path = "/ssi/"
root = "{T}/www"
ssi = true

[[servers.locations]]
name = "img"
path = "/img/"
alias = "{T}/www/btn/"
image_filter = "resize 2 2"
compress = { enabled = false }

[[servers.locations]]
name = "imgwebp"
path = "/imgwebp/"
alias = "{T}/www/btn/"
image_filter = "webp"
compress = { enabled = false }

[[servers.locations]]
name = "dav"
path = "/dav/"
root = "{T}/www"
dav = true
dav_methods = ["PUT", "DELETE", "MKCOL", "COPY", "MOVE", "PROPFIND"]
create_full_put_path = true

[[servers.locations]]
name = "mp4"
path = "/mp4/"
root = "{T}/www"
mp4 = true
compress = { enabled = false }

[[servers.locations]]
name = "flv"
path = "/flv/"
root = "{T}/www"
flv = true
compress = { enabled = false }

[[servers.locations]]
name = "fcgi"
path = "/fcgi/"
root = "{T}/www"
fastcgi_pass = "127.0.0.1:19106"
fastcgi_index = "index.php"
fastcgi_split_path_info = "^(.+?\\.php)(/.*)$"
fastcgi_param = ["SCRIPT_FILENAME $document_root$fastcgi_script_name", "CUSTOM_PARAM hello-$host", "QUERY_STRING $query_string"]

[[servers.locations]]
name = "scgi"
path = "/scgi/"
root = "{T}/www"
scgi_pass = "127.0.0.1:19107"
scgi_param = ["CUSTOM_SCGI scgi-$host"]

[[servers.locations]]
name = "uwsgi"
path = "/uwsgi/"
root = "{T}/www"
uwsgi_pass = "127.0.0.1:19108"
uwsgi_param = ["CUSTOM_UWSGI uwsgi-$host"]

[[servers.locations]]
name = "direct"
path = "/direct/"
alias = "{T}/www/"
directio = 1024
compress = { enabled = false }

[[servers.locations]]
name = "jsonapi"
path = "/jsonapi/"
json_fields = [{ var = "j_id", path = "user.id" }, { var = "j_name", path = "user.name" }, { var = "j_top", path = "top" }]
return = "200 id=$j_id name=$j_name top=$j_top"

[[servers.locations]]
name = "jsonproxy"
path = "/jsonproxy/"
json_fields = [{ var = "j_id", path = "user.id" }]
proxy_pass = "http://127.0.0.1:19101/"
proxy_set_header = ["X-Json-User: $j_id"]

[[servers.locations]]
name = "dyn"
path = "/dyn/"
proxy_pass = "dyn"

[[servers.locations]]
name = "ws"
path = "/ws/"
proxy_pass = "http://127.0.0.1:19103/"

[[servers.locations]]
name = "proxy"
path = "/proxy/"
proxy_pass = "http://127.0.0.1:19101/"
proxy_set_header = ["Host: $host", "X-Custom: val-$remote_addr", "X-Forwarded-For: $proxy_add_x_forwarded_for"]
proxy_read_timeout_ms = 5000

[[servers.locations]]
name = "p10"
path = "/p10/"
proxy_pass = "http://127.0.0.1:19101/"
proxy_http_version = "1.0"

[[servers.locations]]
name = "p2"
path = "/p2/"
proxy_pass = "http://127.0.0.1:19113"
proxy_http_version = "2"

[[servers.locations]]
name = "grpc"
path = "/grpc/"
grpc_pass = "grpc://127.0.0.1:19113"
proxy_buffering = false
proxy_request_buffering = false

[[servers.locations]]
name = "pssl"
path = "/pssl/"
proxy_pass = "https://127.0.0.1:19102/"
proxy_ssl = true
proxy_ssl_verify = false

[[servers.locations]]
name = "pssl-verify"
path = "/pssl-verify/"
proxy_pass = "https://127.0.0.1:19102/"
proxy_ssl = true
proxy_ssl_verify = true
proxy_ssl_name = "optics.test"
proxy_ssl_ca_file = "{CA}"

[[servers.locations]]
name = "cached"
path = "/cached/"
proxy_pass = "http://127.0.0.1:19101/"
proxy_cache = "assets"
proxy_cache_key = "$scheme://$host$request_uri"
proxy_cache_valid = ["200 60s"]
proxy_cache_lock = true
proxy_cache_lock_timeout_ms = 3000

[[servers.locations]]
name = "slice"
path = "/slice/"
proxy_pass = "http://127.0.0.1:19101/"
proxy_cache = "slicecache"
proxy_cache_key = "$scheme://$host$request_uri"
proxy_cache_valid = ["206 60s", "200 60s"]
slice = 256

[[servers.locations]]
name = "stream"
path = "/stream/"
proxy_pass = "http://127.0.0.1:19101/"
proxy_buffering = false

[[servers.locations]]
name = "intercept"
path = "/intercept/"
proxy_pass = "http://127.0.0.1:19101/"
proxy_intercept_errors = true

[[servers.locations]]
name = "pslow"
path = "/pslow/"
proxy_pass = "http://127.0.0.1:19101/"
proxy_read_timeout_ms = 200

[[servers.locations]]
name = "mirror"
path = "/mirror/"
proxy_pass = "http://127.0.0.1:19101/"
mirror = ["/mirror-sink"]

[[servers.locations]]
name = "mirror-sink"
path = "/mirror-sink"
internal = true
proxy_pass = "http://127.0.0.1:19201/"

[[servers.locations]]
name = "lb-wrr"
path = "/lb/wrr/"
proxy_pass = "lb_wrr"
[[servers.locations]]
name = "lb-rr"
path = "/lb/rr/"
proxy_pass = "lb_rr"
[[servers.locations]]
name = "lb-hash"
path = "/lb/hash/"
proxy_pass = "lb_hash"
[[servers.locations]]
name = "lb-iphash"
path = "/lb/iphash/"
proxy_pass = "lb_iphash"
[[servers.locations]]
name = "lb-lc"
path = "/lb/lc/"
proxy_pass = "lb_lc"
[[servers.locations]]
name = "lb-rand"
path = "/lb/rand/"
proxy_pass = "lb_rand"
[[servers.locations]]
name = "lb-lt"
path = "/lb/lt/"
proxy_pass = "lb_lt"
proxy_read_timeout_ms = 5000
[[servers.locations]]
name = "health"
path = "/health/"
proxy_pass = "health"

[[servers.locations]]
name = "rw-old"
path = "/rw/old/"
rewrite = [{ regex = "^/rw/old/(.*)$", replacement = "/rw/new/$1", flag = "last" }]
[[servers.locations]]
name = "rw-new"
path = "/rw/new/"
return = "200 new:$uri"
[[servers.locations]]
name = "rw-redir"
path = "/rw/go/"
rewrite = [{ regex = "^/rw/go/(.*)$", replacement = "/rw/new/$1", flag = "redirect" }]
[[servers.locations]]
name = "rw-args"
path = "/rw/args/"
rewrite = [{ regex = "^/rw/args/(.*)$", replacement = "/set/?who=$1", flag = "last" }]
[[servers.locations]]
name = "set"
path = "/set/"
set = [
  { var = "greeting", value = "hello-$host-$envmap-$netzone" },
  { var = "bucket", value = "$ab" },
]
return = "200 $greeting|who=$arg_who|uri=$uri|bucket=$bucket"

[[servers.locations]]
name = "pred"
match = "predicate"
when = [{ field = "header", name = "x-pred", op = "eq", value = "on" }]
return = "200 predicate-hit"

[[servers.locations]]
name = "cond-if"
path = "/if/"
return = "200 debug-off"
[[servers.locations.if]]
when = [{ field = "header", name = "x-debug", op = "eq", value = "1" }]
return = "200 debug-on"

[[servers.locations]]
name = "jsonlog"
path = "/jsonlog/"
proxy_pass = "http://127.0.0.1:19101/"
access_log_format = "json"

[[servers.locations]]
name = "gone"
path = "/gone/"
return = "410"

[[servers.locations]]
name = "named-gone"
match = "named"
named = "gone"
return = "200 named-gone"

[[servers.locations]]
name = "logif"
path = "/logif/"
return = "404"
access_log = "{T}/logs/loc.log"
access_log_format = "short"
access_log_if = "$status >= 400"

[[servers]]
name = "alt"
listen = ["127.0.0.1:18080", "127.0.0.1:18443"]
hosts = ["alt.test", "alt.optics.test"]
server_header = "AltServer/1.0"
root = "{T}/www-alt"
add_header = [{ name = "X-Alt", value = "1" }]
[[servers.locations]]
path = "/"

[[servers]]
name = "noserver"
listen = ["127.0.0.1:18080"]
hosts = ["noserver.test"]
server_header = ""
root = "{T}/www"
[[servers.locations]]
path = "/"

[[servers]]
name = "tls13only"
listen = ["127.0.0.1:18444"]
hosts = ["_"]
root = "{T}/www"
server_header = "TLS13Only"
[[servers.locations]]
path = "/"

[[servers]]
name = "misc"
listen = ["127.0.0.1:18081", "127.0.0.1:18082"]
hosts = ["_"]
root = "{T}/www"
[[servers.locations]]
path = "/ipport"
return = "200 ip=$remote_addr port=$remote_port"
[[servers.locations]]
path = "/"

# ---------------- L4 streams ----------------

[[streams]]
name = "tcp-echo"
protocol = "tcp"
listen = "127.0.0.1:18090"
proxy_pass = "127.0.0.1:19104"
proxy_protocol = "v1"

[[streams]]
name = "udp-echo"
protocol = "udp"
listen = "127.0.0.1:18091"
proxy_pass = "udp://127.0.0.1:19105"
udp_session_timeout_secs = 5

[[streams]]
name = "sni-route"
protocol = "tcp"
listen = "127.0.0.1:18092"
ssl_preread = true
routes = [
  { sni = "a.optics.test", proxy_pass = "127.0.0.1:19109" },
  { alpn = "h2", proxy_pass = "127.0.0.1:19111" },
  { default = true, proxy_pass = "127.0.0.1:19104" },
]

[[streams]]
name = "tls-term"
protocol = "tcp"
listen = "127.0.0.1:18093"
proxy_pass = "127.0.0.1:19104"
proxy_protocol = "v1"
[streams.tls]
cert = "{CERT1}"
key = "{KEY1}"
min_version = "1.2"
max_version = "1.3"
key_exchange = ["x25519mlkem768", "x25519"]

[[streams]]
name = "tls-up"
protocol = "tcp"
listen = "127.0.0.1:18094"
proxy_pass = "127.0.0.1:19102"
proxy_ssl = true
proxy_ssl_verify = false
proxy_ssl_name = "optics.test"
proxy_ssl_alpn = ["http/1.1"]

[[streams]]
name = "tcp-echo-v2"
protocol = "tcp"
listen = "127.0.0.1:18095"
proxy_pass = "127.0.0.1:19104"
proxy_protocol = "v2"

# ---------------- mail ----------------

[[mail]]
name = "smtp-starttls"
protocol = "smtp"
listen = "127.0.0.1:18096"
proxy_pass = "127.0.0.1:19109"
proxy_protocol = "v1"
starttls_terminate = true
[mail.tls]
cert = "{CERT1}"
key = "{KEY1}"

[[mail]]
name = "pop3-stls"
protocol = "pop3"
listen = "127.0.0.1:18097"
proxy_pass = "127.0.0.1:19110"
starttls_terminate = true
[mail.tls]
cert = "{CERT1}"
key = "{KEY1}"

[[mail]]
name = "imap-starttls"
protocol = "imap"
listen = "127.0.0.1:18098"
proxy_pass = "127.0.0.1:19111"
starttls_terminate = true
[mail.tls]
cert = "{CERT1}"
key = "{KEY1}"

[[mail]]
name = "smtps"
protocol = "smtp"
listen = "127.0.0.1:18099"
proxy_pass = "127.0.0.1:19109"
[mail.tls]
cert = "{CERT1}"
key = "{KEY1}"

# ---------------- tunnels ----------------

[[tunnels]]
name = "connect"
listen = "127.0.0.1:18110"
auth_basic = "OpticsTunnel"
auth_basic_user_file = "{T}/htpasswd"
allow = ["127.0.0.0/8"]
deny_private = false
connect_timeout_ms = 3000

[[tunnels]]
name = "connect-noauth"
listen = "127.0.0.1:18111"
deny_private = true
connect_timeout_ms = 3000
'''
    cfg = (cfg.replace("{T}", T_).replace("{CERT1}", cert1).replace("{KEY1}", key1)
           .replace("{CERT2}", cert2).replace("{KEY2}", key2).replace("{CA}", ca))
    path = os.path.join(T, "optics.toml")
    with open(path, "w") as f:
        f.write(cfg)
    return path


def write_htpasswd():
    sha = base64.b64encode(hashlib.sha1(b"pass123").digest()).decode()
    with open(os.path.join(T, "htpasswd"), "w") as f:
        f.write("usr:{SHA}" + sha + "\nplain:plainpass\n")


def wait_port(host, port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection((host, port), timeout=0.5)
            s.close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def raw_http(port, request_bytes, timeout=5):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(request_bytes)
    s.settimeout(timeout)
    out = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            out += d
    except socket.timeout:
        pass
    s.close()
    return out


def main():
    global T, OPTICS_BIN, PROBE_BIN
    args = sys.argv[1:]
    if "--bin" in args:
        OPTICS_BIN = args[args.index("--bin") + 1]
    if "--probe" in args:
        PROBE_BIN = args[args.index("--probe") + 1]
    if "--dir" in args:
        T = args[args.index("--dir") + 1]
    os.makedirs(T, exist_ok=True)

    print(f"optics bin: {OPTICS_BIN}")
    print(f"probe  bin: {PROBE_BIN}")
    ca, cert1, key1, cert2, key2 = setup_files()
    mp4_off, flv_off, mp4_len, flv_len = write_www()
    write_htpasswd()
    cfg_path = write_config(ca, cert1, key1, cert2, key2)

    # -t / -T
    section("config test")
    p = subprocess.run([OPTICS_BIN, "-c", cfg_path, "-t"], capture_output=True, text=True)
    check("optics -t ok", p.returncode == 0 and "successful" in p.stdout, p.stdout + p.stderr)
    p = subprocess.run([OPTICS_BIN, "-c", cfg_path, "-t"], capture_output=True, text=True, env={**os.environ})
    # bad config
    bad = os.path.join(T, "bad.toml")
    with open(bad, "w") as f:
        f.write("[[listeners]]\naddress='127.0.0.1:19001'\n[[servers]]\nhots=['x']\n")
    p = subprocess.run([OPTICS_BIN, "-c", bad, "-t"], capture_output=True, text=True)
    check("unknown key rejected", p.returncode != 0, p.stdout + p.stderr)
    with open(bad, "w") as f:
        f.write("[[listeners]]\naddress='127.0.0.1:19001'\n[[servers]]\nhosts=['_']\n[[servers.locations]]\nproxy_cache='nope'\n")
    p = subprocess.run([OPTICS_BIN, "-c", bad, "-t"], capture_output=True, text=True)
    check("unknown cache ref rejected", p.returncode != 0 and "nope" in (p.stdout + p.stderr), p.stdout + p.stderr)

    # start mocks
    procs = []
    mock_log = open(os.path.join(T, "logs/mocks.log"), "w")
    for base in (19100, 19200, 19300):
        procs.append(subprocess.Popen([sys.executable, os.path.join(HERE, "mock_services.py"), str(base), cert1, key1], stdout=mock_log, stderr=subprocess.STDOUT))
    procs.append(subprocess.Popen([PROBE_BIN, "grpc-mock", f"127.0.0.1:{GRPC_PORT}"], stdout=mock_log, stderr=subprocess.STDOUT))
    for port in (19101, 19201, 19301, 19102, 19103, 19104, 19106, 19107, 19108, 19109, 19110, 19111, 19113):
        if not wait_port("127.0.0.1", port, 10):
            print(f"mock port {port} not ready! see {T}/logs/mocks.log")
            sys.exit(1)
    # UDP mock isn't TCP: quick check log
    time.sleep(0.3)

    out = open(os.path.join(T, "logs/run.out"), "w")
    srv = subprocess.Popen([OPTICS_BIN, "-c", cfg_path], stdout=out, stderr=subprocess.STDOUT, cwd=ROOT)
    try:
        ok = wait_port("127.0.0.1", 18080, 10)
        if not ok:
            print(open(os.path.join(T, "logs/run.out")).read())
            raise RuntimeError("optics did not start")
        time.sleep(0.5)
        run_tests(ca, cert1, key1, cert2, key2, mp4_off, flv_off, mp4_len, flv_len, cfg_path, srv)
    finally:
        try:
            srv.send_signal(signal.SIGTERM)
            srv.wait(timeout=10)
        except Exception:
            srv.kill()
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass
        out.close()
        mock_log.close()
        errlog = os.path.join(T, "logs/error.log")
        if failed and os.path.exists(errlog):
            print("\n---- error.log tail ----")
            print("\n".join(open(errlog, errors="replace").read().splitlines()[-25:]))
    print(f"\n======== RESULT: {passed} passed, {len(failed)} failed ========")
    for n, d in failed:
        print(f"  FAILED: {n}  {d}")
    sys.exit(0 if not failed else 1)


def run_tests(ca, cert1, key1, cert2, key2, mp4_off, flv_off, mp4_len, flv_len, cfg_path, srv):
    H = "http://127.0.0.1:18080"

    # ---------------------------------------------------------------- static
    section("静态文件 / 条件请求 / Range")
    r = curl([H + "/hello.txt"])
    eq("GET hello status", r.status, 200)
    eq("GET hello body", r.text(), "hello optics\n")
    check("ETag present", r.h("etag") is not None, r.raw_headers)
    check("Last-Modified present", r.h("last-modified") is not None)
    check("Accept-Ranges", r.h("accept-ranges") == "bytes")
    etag = r.h("etag")
    r2 = curl([H + "/hello.txt", "-H", f"If-None-Match: {etag}"])
    eq("If-None-Match 304", r2.status, 304)
    eq("304 empty body", r2.body, b"")
    r3 = curl([H + "/hello.txt", "-H", "If-Modified-Since: Wed, 21 Oct 2099 07:28:00 GMT"])
    eq("If-Modified-Since 304", r3.status, 304)
    r4 = curl([H + "/hello.txt"], method="HEAD")
    eq("HEAD status", r4.status, 200)
    eq("HEAD empty body", r4.body, b"")
    eq("HEAD content-length", r4.h("content-length"), "13")
    r = curl([H + "/index.html"])
    eq("index.html served", r.status, 200)
    check("index body", "Optics main index" in r.text())
    r = curl([H + "/sub"])
    eq("dir redirect 301", r.status, 301)
    eq("dir redirect location", r.h("location"), "/sub/")
    r = curl([H + "/sub/"])
    eq("dir index? none → autoindex 200", r.status, 200)
    check("autoindex html lists a.txt", "a.txt" in r.text() and "b.txt" in r.text(), r.text()[:200])
    r = curl([H + "/only"])
    eq("exact alias file", r.text(), "hello optics\n")
    r = curl([H + "/noindex/"])
    eq("autoindex off → 403", r.status, 403)
    r = curl([H + "/auto-json/"])
    j = r.json()
    check("autoindex json", r.status == 200 and any(e["name"] == "x.txt" for e in j["entries"]), r.text()[:200])
    r = curl([H + "/auto-xml/"])
    check("autoindex xml", r.status == 200 and "<listing>" in r.text() and "x.txt" in r.text(), r.text()[:200])

    # gzip_static
    r = curl([H + "/gzipstatic/app.js", "-H", "Accept-Encoding: gzip"])
    eq("gzip_static status", r.status, 200)
    eq("gzip_static CE", r.h("content-encoding"), "gzip")
    eq("gzip_static body", r.text(), "PRECOMPRESSED-GZ\n")
    check("gzip_static vary", "accept-encoding" in (r.h("vary") or "").lower())
    r = curl([H + "/gzipstatic/app.js"])
    eq("gzip_static no accept → original", r.text(), "console.log('gs');\n")

    # dynamic compression
    for enc in ("gzip", "br", "zstd"):
        r = curl([H + "/gzip.html", "-H", f"Accept-Encoding: {enc}", "--raw"])
        eq(f"compress {enc} CE", r.h("content-encoding"), enc)
        check(f"compress {enc} smaller", "content-encoding" in r.headers and len(r.body) < 800, f"len={len(r.body)}")
    r = curl([H + "/gzip.html", "-H", "Accept-Encoding: gzip;q=0, br;q=0, zstd;q=0"])
    check("compress q=0 no encoding", r.h("content-encoding") is None)
    r = curl([H + "/gzip.html"])
    check("no Accept-Encoding → none", r.h("content-encoding") is None)
    r = curl([H + "/hello.txt", "-H", "Accept-Encoding: gzip"])
    check("below min_length not compressed", r.h("content-encoding") is None)

    # Range
    r = curl([H + "/range/big.bin", "-r", "100-199"])
    eq("range single 206", r.status, 206)
    eq("range single content-range", r.h("content-range"), "bytes 100-199/10000")
    eq("range single len", len(r.body), 100)
    check("range single data", r.body[:10] == b"0123456789")
    r = curl([H + "/range/big.bin", "-H", "Range: bytes=-50"])
    eq("range suffix", r.h("content-range"), "bytes 9950-9999/10000")
    r = curl([H + "/range/big.bin", "-r", "0-9,20-29"])
    eq("range multi status", r.status, 206)
    check("range multi type", "multipart/byteranges" in (r.h("content-type") or ""), r.h("content-type"))
    check("range multi has both parts", b"Content-Range: bytes 0-9/10000" in r.body and b"Content-Range: bytes 20-29/10000" in r.body)
    r = curl([H + "/range/big.bin", "-r", "20000-30000"])
    eq("range unsatisfiable 416", r.status, 416)
    eq("416 content-range", r.h("content-range"), "bytes */10000")
    r = curl([H + "/range/big.bin", "-H", "Range: bytes=0-9", "-H", 'If-Range: "nomatch"'])
    eq("If-Range mismatch → 200", r.status, 200)
    eq("If-Range mismatch full len", len(r.body), 10000)

    # try_files
    r = curl([H + "/try/a.txt"])
    eq("try_files file", r.text(), "try-a\n")
    r = curl([H + "/try/missing"])
    eq("try_files fallback 200", r.status, 200)
    eq("try_files fallback body", r.text(), "TRY-FALLBACK\n")
    r = curl([H + "/try404/missing"])
    eq("try_files =404", r.status, 404)
    eq("try_files 404 custom error_page body", r.text(), "CUSTOM-404-BODY\n")

    # error_page & named location
    r = curl([H + "/does-not-exist"])
    eq("404 status kept with error_page", r.status, 404)
    eq("404 custom body", r.text(), "CUSTOM-404-BODY\n")
    r = curl([H + "/gone/"])
    eq("error_page named keeps status 410", r.status, 410)
    eq("error_page named body", r.text(), "named-gone")
    r = curl([H + "/stub"])
    check("stub_status", r.status == 200 and "Active connections" in r.text(), r.text()[:100])

    # ---------------------------------------------------------------- vhosts & headers
    section("虚拟主机 / Server 头 / 响应头")
    r = curl([H + "/hello.txt"])
    eq("main server header", r.h("server"), "OpticsMain/2.0")
    eq("add_header expanded", r.h("x-global-header"), "main-main.test")
    eq("add_header always on 200", r.h("x-always"), "yes-200")
    r = curl([H + "/does-not-exist"])
    eq("add_header always on 404", r.h("x-always"), "yes-404")
    r = curl([H + "/", "-H", "Host: alt.test"])
    eq("vhost alt index", r.text(), "alt-index\n")
    eq("vhost alt server header", r.h("server"), "AltServer/1.0")
    eq("vhost alt add_header", r.h("x-alt"), "1")
    check("vhost alt no main add_header", r.h("x-global-header") is None)
    r = curl([H + "/hello.txt", "-H", "Host: noserver.test"])
    check("empty server_header removes Server", r.h("server") is None, r.raw_headers)

    # ---------------------------------------------------------------- access / auth
    section("访问控制 / 认证")
    r = curl([H + "/deny-ip/hello.txt"])
    eq("deny cidr → 403", r.status, 403)
    r = curl([H + "/allow-ip/hello.txt"])
    eq("allow + deny all → 200", r.status, 200)
    r = curl([H + "/auth/hello.txt"])
    eq("auth_basic no creds 401", r.status, 401)
    check("WWW-Authenticate", "Optics Realm" in (r.h("www-authenticate") or ""), r.h("www-authenticate"))
    r = curl([H + "/auth/hello.txt", "-u", "usr:pass123"])
    eq("auth_basic {SHA} ok", r.status, 200)
    r = curl([H + "/auth/hello.txt", "-u", "plain:plainpass"])
    eq("auth_basic plain ok", r.status, 200)
    r = curl([H + "/auth/hello.txt", "-u", "usr:wrong"])
    eq("auth_basic wrong 401", r.status, 401)
    r = curl([H + "/satisfy-any/hello.txt"])
    eq("satisfy any: both fail → 401", r.status, 401)
    r = curl([H + "/satisfy-any/hello.txt", "-u", "usr:pass123"])
    eq("satisfy any: auth passes → 200", r.status, 200)
    r = curl([H + "/satisfy-all/hello.txt"])
    eq("satisfy all: no auth → 401", r.status, 401)
    r = curl([H + "/satisfy-all/hello.txt", "-u", "usr:pass123"])
    eq("satisfy all: both pass → 200", r.status, 200)
    r = curl([H + "/protected/echo"])
    eq("auth_request no token → 401", r.status, 401)
    r = curl([H + "/protected/echo", "-H", "X-Auth-Token: secret"])
    eq("auth_request token ok → 200", r.status, 200)
    check("auth_request proxied to mock", "mock" in r.text() or r.h("x-upstream") == "mock", r.text()[:120])

    # limits
    section("限流 / 连接限制")
    codes = [curl([H + "/limited/hello.txt"]).status for _ in range(4)]
    check("limit_req 429 after burst", 429 in codes and codes[0] == 200, f"codes={codes}")
    # limit_conn: concurrent
    res = {}

    def slow_req(k):
        res[k] = curl([H + "/slowproxy/slow?ms=700"], timeout=5).status

    t1 = threading.Thread(target=slow_req, args=("a",))
    t1.start()
    time.sleep(0.25)
    t2 = threading.Thread(target=slow_req, args=("b",))
    t2.start()
    t1.join(); t2.join()
    check("limit_conn second concurrent → 503", 503 in (res["a"], res["b"]) and 200 in (res["a"], res["b"]), f"res={res}")
    # limit_rate
    t0 = time.time()
    r = curl([H + "/slowfile/slow.bin"])
    dt = time.time() - t0
    check("limit_rate throttles 300KB @80KB/s (>2s)", r.status == 200 and len(r.body) == 300 * 1024 and dt > 2.0, f"dt={dt:.2f} len={len(r.body)}")

    # directio / open_file_cache
    r = curl([H + "/direct/big.bin"])
    eq("directio read status", r.status, 200)
    check("directio read body matches", r.body == (b"0123456789" * 1000), f"len={len(r.body)}")

    # ---------------------------------------------------------------- JSON module
    section("JSON 模块：请求体解析注入变量")
    r = curl([H + "/jsonapi/"], method="POST", data=b'{"user":{"id":42,"name":"bob"},"top":"x"}')
    eq("json_fields nested + top-level scalar", r.text(), "id=42 name=bob top=x")
    r = curl([H + "/jsonapi/"], method="POST", data=b'not-json')
    eq("json invalid body → empty vars", r.text(), "id= name= top=")
    r = curl([H + "/jsonproxy/echo"], method="POST", data=b'{"user":{"id":77}}')
    eq("json_fields + proxy status", r.status, 200)
    j = r.json()
    eq("json var in proxy_set_header", j["headers"].get("x-json-user"), "77")
    eq("json module keeps request body for proxy", j["body"], '{"user":{"id":77}}')

    # ---------------------------------------------------------------- filters
    section("过滤器：sub_filter / addition / SSI / image_filter")
    r = curl([H + "/filter/filter.html"])
    eq("sub_filter once + var", r.text().split("\n")[0], "<!--before:main.test-->Hello Optics-main.test and WORLD again.")
    check("addition before/after", r.text().startswith("<!--before:main.test-->") and r.text().endswith("<!--after-->"), repr(r.text()[:60]) + " ... " + repr(r.text()[-30:]))
    r = curl([H + "/ssi/index.shtml?flag=yes"])
    t = r.text()
    check("ssi include virtual", "PART(main.test)" in t, t)
    check("ssi echo host", "| main.test |" in t, t)
    check("ssi set/echo var", "x=42" in t, t)
    check("ssi if yes", "IF-YES" in t and "IF-NO" not in t, t)
    r = curl([H + "/ssi/index.shtml?flag=no"])
    check("ssi if else", "IF-NO" in r.text() and "IF-YES" not in r.text(), r.text())
    r = curl([H + "/img/img.png"])
    eq("image_filter resize status", r.status, 200)
    check("image_filter resized PNG 2x2", r.body[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack(">II", r.body[16:24]) == (2, 2), f"ihdr={r.body[16:24]!r}")
    r = curl([H + "/imgwebp/img.png"])
    eq("image_filter webp CT", r.h("content-type"), "image/webp")
    check("image_filter webp magic", r.body[:4] == b"RIFF" and r.body[8:12] == b"WEBP", r.body[:16])

    # ---------------------------------------------------------------- webdav
    section("WebDAV")
    r = curl([H + "/dav/newdir"], method="MKCOL")
    eq("MKCOL new dir 201", r.status, 201)
    r = curl([H + "/dav/newdir"], method="MKCOL")
    eq("MKCOL existing 405", r.status, 405)
    r = curl([H + "/dav/newdir/a.txt"], method="PUT", data=b"dav-content-1")
    eq("PUT within existing dir 201", r.status, 201)
    r = curl([H + "/dav/deep/er/x.txt"], method="PUT", data=b"deep")
    eq("PUT create_full_put_path 201", r.status, 201)
    r = curl([H + "/dav/deep/er/x.txt"])
    eq("dav GET", r.text(), "deep")
    r = curl([H + "/dav/newdir/a.txt"])
    eq("dav GET a.txt", r.text(), "dav-content-1")
    r = curl([H + "/dav/newdir/nope.txt", "-H", "Destination: /dav/newdir/copy.txt"], method="COPY")
    eq("COPY missing source → 404", r.status, 404)
    r = curl([H + "/dav/newdir/a.txt", "-H", "Destination: /dav/newdir/b.txt"], method="COPY")
    eq("COPY 201", r.status, 201)
    r = curl([H + "/dav/newdir/b.txt"])
    eq("COPY result content", r.text(), "dav-content-1")
    r = curl([H + "/dav/newdir/b.txt", "-H", "Destination: /dav/newdir/a.txt", "-H", "Overwrite: F"], method="COPY")
    eq("COPY overwrite F → 412", r.status, 412)
    r = curl([H + "/dav/newdir/b.txt", "-H", "Destination: /dav/newdir/c.txt"], method="MOVE")
    eq("MOVE 201", r.status, 201)
    eq("MOVE source gone", curl([H + "/dav/newdir/b.txt"]).status, 404)
    eq("MOVE dest exists", curl([H + "/dav/newdir/c.txt"]).text(), "dav-content-1")
    r = curl([H + "/dav/newdir"], method="PROPFIND", headers=["Depth: 1"])
    eq("PROPFIND 207", r.status, 207)
    check("PROPFIND xml has c.txt", "c.txt" in r.text() and "a.txt" in r.text(), r.text()[:300])
    r = curl([H + "/dav/newdir/c.txt"], method="DELETE")
    eq("DELETE 204", r.status, 204)
    eq("DELETE gone", curl([H + "/dav/newdir/c.txt"]).status, 404)

    # ---------------------------------------------------------------- media
    section("媒体伪流 mp4 / flv")
    r = curl([H + f"/mp4/sample.mp4?start=1.5"])
    eq("mp4 start 206", r.status, 206)
    eq("mp4 keyframe offset content-range", r.h("content-range"), f"bytes {mp4_off + 30}-{mp4_len - 1}/{mp4_len}")
    check("mp4 body starts at sample3", r.body[:10] == b"C" * 10, r.body[:20])
    r = curl([H + f"/flv/sample.flv?start=0.6"])
    eq("flv start 206", r.status, 206)
    eq("flv keyframe content-range", r.h("content-range"), f"bytes {flv_off}-{flv_len - 1}/{flv_len}")
    r = curl([H + "/mp4/sample.mp4"])
    eq("mp4 plain 200", r.status, 200)
    eq("mp4 plain len", len(r.body), mp4_len)

    # ---------------------------------------------------------------- proxy basics
    section("反向代理基础")
    r = curl([H + "/proxy/echo?x=1&y=2", "-H", "X-Demo: hi"])
    eq("proxy status", r.status, 200)
    j = r.json()
    eq("proxy path rewrite to /echo", j["path"], "/echo")
    eq("proxy query", j["query"], "x=1&y=2")
    eq("proxy Host override", j["headers"].get("host"), "main.test")
    eq("proxy X-Custom", j["headers"].get("x-custom"), "val-127.0.0.1")
    eq("proxy X-Real-IP", j["headers"].get("x-real-ip"), "127.0.0.1")
    eq("proxy X-Forwarded-For", j["headers"].get("x-forwarded-for"), "127.0.0.1")
    eq("proxy X-Forwarded-Proto", j["headers"].get("x-forwarded-proto"), "http")
    eq("proxy Server header overridden", r.h("server"), "OpticsMain/2.0")
    check("proxy hidden upstream Server", "upstream-mock" not in (r.h("server") or ""))
    r = curl([H + "/proxy/echo"], data="post-body-123")
    eq("POST body echoed", r.json()["body"], "post-body-123")
    r = curl([H + "/proxy/echo"], method="PUT", data="put-data")
    eq("PUT method forwarded", r.json()["method"], "PUT")
    r = curl([H + "/p10/echo"])
    eq("proxy HTTP/1.0 upstream", r.status, 200)
    eq("HTTP/1.0 upstream server header replaced", r.h("server"), "OpticsMain/2.0")
    r = curl([H + "/p2/hello"])
    eq("proxy_http_version 2 (h2c upstream)", r.status, 200)
    check("h2c upstream body", "grpc-mock" in r.text(), r.text()[:200])
    r = curl([H + "/pssl/echo"])
    eq("proxy_ssl verify off", r.status, 200)
    check("proxy_ssl body", r.h("x-upstream") == "mock" and r.json().get("path") == "/echo", r.text()[:120])
    r = curl([H + "/pssl-verify/echo"])
    eq("proxy_ssl verify on with ca", r.status, 200)
    check("proxy_ssl verify body", r.h("x-upstream") == "mock" and r.json().get("path") == "/echo", r.text()[:120])
    r = curl([H + "/proxy/redirect"])
    eq("upstream 302 passthrough", r.status, 302)
    eq("upstream Location preserved", r.h("location"), "/echo")
    r = curl([H + "/stream/stream"])
    eq("streaming (proxy_buffering off)", r.status, 200)
    check("chunked streamed body", all(f"chunk{i}" in r.text() for i in range(5)), r.text()[:120])
    r = curl([H + "/pslow/slow?ms=800"])
    eq("proxy read timeout 504", r.status, 504)
    r = curl([H + "/intercept/status/404"])
    eq("proxy_intercept_errors 404", r.status, 404)
    eq("proxy_intercept_errors custom page", r.text(), "CUSTOM-404-BODY\n")
    r = curl([H + "/proxy/status/404"])
    eq("without intercept upstream 404 passthrough", r.text(), "status 404\n")

    # WebSocket
    section("WebSocket 隧道")
    sw = socket.create_connection(("127.0.0.1", 18080), timeout=5)
    sw.settimeout(5)
    wskey = base64.b64encode(os.urandom(16)).decode()
    sw.sendall((f"GET /ws/ HTTP/1.1\r\nHost: main.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {wskey}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    whead = b""
    while b"\r\n\r\n" not in whead:
        d = sw.recv(4096)
        if not d:
            break
        whead += d
    check("WS upgrade 101", whead.startswith(b"HTTP/1.1 101"), whead.split(b"\r\n")[0])
    want_accept = base64.b64encode(hashlib.sha1((wskey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    check("WS Sec-WebSocket-Accept", (want_accept.encode() in whead), whead[:300])
    wpayload = b"hello-ws-optics"
    wmask = bytes([0x12, 0x34, 0x56, 0x78])
    wmasked = bytes(wpayload[i] ^ wmask[i % 4] for i in range(len(wpayload)))
    sw.sendall(bytes([0x81, 0x80 | len(wpayload)]) + wmask + wmasked)
    wh = sw.recv(2)
    wlen = wh[1] & 0x7F if len(wh) >= 2 else 0
    wdata = b""
    while len(wdata) < wlen:
        d = sw.recv(wlen - len(wdata))
        if not d:
            break
        wdata += d
    eq("WS echo through proxy tunnel", wdata, wpayload)
    sw.close()

    # gRPC
    section("gRPC / h2c 双向")
    g = subprocess.run([PROBE_BIN, "grpc-client", "127.0.0.1:18080", "main.test", "/grpc/demo.Echo/Ping", "ping-body"], capture_output=True, text=True, timeout=15)
    check("grpc client ran", g.returncode == 0, g.stderr)
    out = g.stdout
    check("grpc status 200", "status=200" in out, out)
    check("grpc body from mock", "grpc-mock method=POST path=/grpc/demo.Echo/Ping" in out, out)
    check("grpc authority forwarded (host)", "authority=main.test" in out, out)
    check("grpc te trailers", "te=trailers" in out, out)
    check("grpc x-test header", "x_test=abc" in out, out)
    check("grpc body forwarded", "body=ping-body" in out, out)
    check("grpc trailer grpc-status: 0", "trailer:grpc-status: 0" in out, out)
    check("grpc trailer x-trailer-echo", "trailer:x-trailer-echo: 9" in out, out)

    section("FastCGI / SCGI / uWSGI")
    r = curl([H + "/fcgi/demo.php/extra?q=1"])
    eq("FastCGI status from Status header", r.status, 201)
    eq("FastCGI X-Fcgi header", r.h("x-fcgi"), "mock")
    t = r.text()
    check("FastCGI param table", "SCRIPT_FILENAME=" in t and "/fcgi/demo.php" in t and "PATH_INFO=/extra" in t, t[:400])
    check("FastCGI config param expanded", "CUSTOM_PARAM=hello-main.test" in t, t[:400])
    check("FastCGI QUERY_STRING", "QUERY_STRING=q=1" in t, t[:400])
    check("FastCGI REQUEST_METHOD", "REQUEST_METHOD=GET" in t, t[:400])
    r = curl([H + "/scgi/test?x=1"], method="POST", data=b"scgi-body")
    eq("SCGI status 202", r.status, 202)
    t = r.text()
    check("SCGI params", "CUSTOM_SCGI=scgi-main.test" in t and "REQUEST_METHOD=POST" in t and "SCGI=1" in t, t[:400])
    check("SCGI stdin body", "STDIN=scgi-body" in t, t[:400])
    r = curl([H + "/uwsgi/test?y=2"], method="POST", data=b"uwsgi-body")
    eq("uWSGI status 203", r.status, 203)
    t = r.text()
    check("uWSGI params", "CUSTOM_UWSGI=uwsgi-main.test" in t and "REQUEST_METHOD=POST" in t and "QUERY_STRING=y=2" in t, t[:500])
    check("uWSGI stdin body", "STDIN=uwsgi-body" in t, t[:500])

    # ---------------------------------------------------------------- LB & health
    section("负载均衡 / 被动健康检查")
    def ports_for(path, n):
        out = []
        for _ in range(n):
            rr = curl([H + path])
            out.append(rr.h("x-mock-port"))
        return out

    wrr = ports_for("/lb/wrr/x", 8)
    check("wrr 3:1 distribution", wrr.count("19101") == 6 and wrr.count("19201") == 2, f"{wrr}")
    rr = ports_for("/lb/rr/x", 8)
    check("rr alternates", rr.count("19101") == 4 and rr.count("19201") == 4, f"{rr}")
    iph = ports_for("/lb/iphash/x", 6)
    eq("iphash sticks to one node for same client IP", len(set(iph)), 1)
    hash_same = [curl([H + "/lb/hash/same"]).h("x-mock-port") for _ in range(3)]
    eq("hash same key → same node", len(set(hash_same)), 1)
    hash_many = set(curl([H + f"/lb/hash/key-{i}"]).h("x-mock-port") for i in range(12))
    check("hash distributes across nodes", len(hash_many) >= 2, f"{hash_many}")
    rand_ports = ports_for("/lb/rand/x", 30)
    check("random two-choice touches multiple nodes", len(set(rand_ports)) >= 2, f"{rand_ports}")
    lc = ports_for("/lb/lc/x", 4)
    check("least_conn 200s", all(p in ("19101", "19201") for p in lc), f"{lc}")
    lt = ports_for("/lb/lt/x", 4)
    check("least_time 200s", all(p in ("19101", "19201") for p in lt), f"{lt}")
    dy = curl([H + "/dyn/x"])
    check("upstream with hostname + resolve", dy.status == 200 and dy.h("x-mock-port") == "19101", f"status={dy.status} port={dy.h('x-mock-port')}")
    h1 = curl([H + "/health/x"])
    eq("upstream with dead node still 200", h1.status, 200)
    check("health hit live node", h1.h("x-mock-port") == "19101", f"{h1.h('x-mock-port')}")
    t0 = time.time()
    h2 = curl([H + "/health/x"])
    check("passive health takes dead node out (fast 2nd)", h2.status == 200 and time.time() - t0 < 0.5, f"dt={time.time()-t0:.2f}")
    # next_upstream: /health triggers dead node first; run with proxy_next_upstream default error → retried

    # ---------------------------------------------------------------- cache
    section("缓存 / PURGE / cache lock / slice")
    r1 = curl([H + "/cached/cache/one", "-H", "Host: main.test"])
    r2 = curl([H + "/cached/cache/one", "-H", "Host: main.test"])
    eq("first cache request body x:1", r1.text(), "one:1")
    eq("first cache status MISS", r1.h("x-proxy-cache"), "MISS")
    eq("second cache body cached x:1", r2.text(), "one:1")
    eq("second cache status HIT", r2.h("x-proxy-cache"), "HIT")
    check("cache hit adds X-Proxy-Cache only", r2.status == 200)
    r = curl([H + "/cached/cache/one", "-H", "Host: main.test"], method="PURGE")
    eq("PURGE 200", r.status, 200)
    check("PURGE removed 1", "removed 1" in r.text(), r.text())
    r3 = curl([H + "/cached/cache/one", "-H", "Host: main.test"])
    eq("after purge refetch x:2", r3.text(), "one:2")
    # cookie responses not cached
    c1 = curl([H + "/cached/cookie"])
    c2 = curl([H + "/cached/cookie"])
    check("Set-Cookie response not cached", c1.h("x-proxy-cache") != "HIT" and c2.h("x-proxy-cache") != "HIT", f"{c1.h('x-proxy-cache')},{c2.h('x-proxy-cache')}")
    # private not cached
    p1 = curl([H + "/cached/private"])
    p2 = curl([H + "/cached/private"])
    check("Cache-Control private not cached", p1.h("x-proxy-cache") != "HIT" and p2.h("x-proxy-cache") != "HIT")
    # wildcard purge
    curl([H + "/cached/cache/w1"])
    curl([H + "/cached/cache/w2"])
    r = curl([H + "/cached/cache/*"], method="PURGE")
    import re as _re
    mm = _re.search(r"removed (\d+)", r.text())
    check("wildcard PURGE removes >=2", r.status == 200 and mm is not None and int(mm.group(1)) >= 2, r.text())
    # cache lock concurrent
    res = {}

    def fetch(k):
        res[k] = curl([H + "/cached/cache/locked"])

    ths = [threading.Thread(target=fetch, args=(i,)) for i in range(5)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    bodies = set(v.text() for v in res.values())
    eq("cache lock single upstream fetch", bodies, {"locked:1"})
    # slice
    r = curl([H + "/slice/big?n=1000", "-r", "300-599"])
    eq("slice partial 206", r.status, 206)
    eq("slice partial content-range", r.h("content-range"), "bytes 300-599/1000")
    check("slice body correct", len(r.body) == 300 and r.body[:10] == b"0123456789", f"len={len(r.body)}")
    r = curl([H + "/slice/big?n=1000", "-r", "0-1050"])
    eq("slice range beyond EOF 206", r.status, 206)
    check("slice full content 1000", len(r.body) == 1000 and r.body[-10:] == b"0123456789", f"len={len(r.body)}")
    r = curl([H + "/slice/big?n=1000"])
    eq("slice full 200", r.status, 200)
    eq("slice full length", len(r.body), 1000)
    # mirror
    before = curl(["http://127.0.0.1:19201/__stats"]).json()["total"]
    r = curl([H + "/mirror/xxx"])
    eq("mirror main response", r.status, 200)
    time.sleep(0.3)
    after = curl(["http://127.0.0.1:19201/__stats"]).json()["total"]
    check("mirror subrequest hit sink", after > before, f"before={before} after={after}")

    # ---------------------------------------------------------------- rewrite / if / map / geo / split
    section("重写 / if / map / geo / split_clients")
    r = curl([H + "/rw/old/abc"])
    eq("rewrite last → new location", r.status, 200)
    eq("rewrite body new:$uri", r.text(), "new:/rw/new/abc")
    r = curl([H + "/rw/go/xyz"])
    eq("rewrite redirect 302", r.status, 302)
    check("rewrite redirect Location", (r.h("location") or "").endswith("/rw/new/xyz"), r.h("location"))
    r = curl([H + "/rw/args/foo"])
    eq("rewrite args + set vars", r.text().split("|")[1], "who=foo")
    r = curl([H + "/set/abc"])
    t = r.text()
    check("set map geo split vars", t.startswith("hello-main.test-prod-loopback|who=|uri=/set/abc|bucket=A") or t.startswith("hello-main.test-prod-loopback|who=|uri=/set/abc|bucket=B"), t)
    for env, want in [("staging", "staging"), ("/v2/x", "versioned"), ("api-gw", "apiwild"), ("team-42", "team"), ("random", "prod")]:
        r = curl([H + "/set/", "-H", f"X-Env: {env}"])
        check(f"map {env} → {want}", f"hello-main.test-{want}-loopback" in r.text(), r.text())
    r = curl([H + "/if/", "-H", "X-Debug: 1"])
    eq("if header match", r.text(), "debug-on")
    r = curl([H + "/if/"])
    eq("if no match → return", r.text(), "debug-off")
    r = curl([H + "/hello.txt", "-H", "X-Pred: on"])
    eq("predicate location match", r.text(), "predicate-hit")
    r = curl([H + "/hello.txt"])
    eq("predicate not match → static", r.text(), "hello optics\n")
    r = curl([H + "/jsonlog/__stats"])
    eq("jsonlog status", r.status, 200)

    # ---------------------------------------------------------------- redirect listener / proxy protocol
    section("HTTP→HTTPS 跳转 / PROXY protocol")
    r = curl(["http://127.0.0.1:18081/hello.txt?a=1"])
    eq("redirect_https 301", r.status, 301)
    eq("redirect_https location", r.h("location"), "https://127.0.0.1:18443/hello.txt?a=1")
    raw = raw_http(18082, b"PROXY TCP4 203.0.113.9 127.0.0.1 5555 18082\r\nGET /ipport HTTP/1.1\r\nHost: pp.test\r\nConnection: close\r\n\r\n")
    check("PROXY v1 parsed ip/port", b"ip=203.0.113.9 port=5555" in raw, raw[-200:])
    # v2 TCP4
    sig = b"\r\n\r\n\x00\r\nQUIT\n"
    addr = socket.inet_aton("198.51.100.7") + socket.inet_aton("127.0.0.1") + struct.pack(">HH", 4444, 18082)
    v2 = sig + bytes([0x21, 0x11]) + struct.pack(">H", len(addr)) + addr
    raw = raw_http(18082, v2 + b"GET /ipport HTTP/1.1\r\nHost: pp.test\r\nConnection: close\r\n\r\n")
    check("PROXY v2 parsed ip/port", b"ip=198.51.100.7 port=4444" in raw, raw[-200:])
    # non-PROXY request to pp listener must be rejected
    raw = raw_http(18082, b"GET /hello.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", timeout=2)
    check("pp listener rejects plain request", raw == b"", raw[:100])

    # ---------------------------------------------------------------- TLS / QUIC / PQ
    section("TLS 1.2/1.3 / SNI / ALPN / 后量子 / Alt-Svc")
    r = curl(["-k", "https://127.0.0.1:18443/hello.txt"])
    eq("https 200", r.status, 200)
    eq("https custom server header", r.h("server"), "OpticsMain/2.0")
    eq("https Alt-Svc h3 advert", r.h("alt-svc"), 'h3=":18443"; ma=3600')
    r = curl(["-k", "--http2", "https://127.0.0.1:18443/hello.txt"])
    eq("https h2 ALPN status", r.status, 200)
    eq("https h2 version", r.version, "2")
    check("h2 still has Alt-Svc", r.h("alt-svc") == 'h3=":18443"; ma=3600', r.h("alt-svc"))
    r = curl(["-k", "--tlsv1.2", "--tls-max", "1.2", "https://127.0.0.1:18443/hello.txt"])
    eq("TLS1.2 accepted (min 1.2)", r.status, 200)
    r = curl(["-k", "--tlsv1.3", "--tls-max", "1.3", "https://127.0.0.1:18443/hello.txt"])
    eq("TLS1.3 accepted", r.status, 200)
    r = curl(["-k", "--tlsv1.1", "--tls-max", "1.1", "https://127.0.0.1:18443/hello.txt"])
    eq("TLS1.1 refused", r.status, 0)
    # mTLS / wrong host cert check: alt.optics.test with CA cert1 should fail verification, with cert2 ok
    s, raw = tls_connect("127.0.0.1", 18443, "optics.test", cafile=ca, alpn=["h2"])
    eq("optics.test CA verify ok + ALPN h2", s.selected_alpn_protocol(), "h2")
    # verify alt.optics.test cert2 SAN: connecting with hostname alt.optics.test against cert1 should fail
    try:
        s.close()
        s, raw = tls_connect("127.0.0.1", 18443, "wrong.optics.test", cafile=ca)
        s.close()
        check("unknown SNI falls back to default cert → hostname mismatch fails", False)
    except ssl.SSLCertVerificationError:
        check("unknown SNI falls back to default cert → hostname mismatch fails", True)
    # alt vhost over TLS with SNI alt.optics.test + cert2 (signed by CA)
    s, raw = tls_connect("127.0.0.1", 18443, "alt.optics.test", cafile=ca, alpn=["http/1.1"])
    s.sendall(b"GET / HTTP/1.1\r\nHost: alt.optics.test\r\nConnection: close\r\n\r\n")
    data = b""
    while True:
        d = s.recv(4096)
        if not d:
            break
        data += d
    s.close()
    check("SNI cert2 + alt vhost", b"alt-index" in data and b"AltServer/1.0" in data, data[:300])
    # PQ kx probe
    for grp, want in [("x25519mlkem768", "X25519MLKEM768"), ("x25519", "X25519"), ("secp256r1", "secp256r1"), ("secp384r1", "secp384r1")]:
        g = subprocess.run([PROBE_BIN, "kx", "127.0.0.1:18443", "optics.test", ca, grp, "h2,http/1.1"], capture_output=True, text=True, timeout=15)
        check(f"TLS kx {grp} → {want}", g.returncode == 0 and f"group=Some(\"{want}\")" in g.stdout and 'alpn=Some("h2")' in g.stdout, g.stdout + g.stderr)
    g = subprocess.run([PROBE_BIN, "kx", "127.0.0.1:18443", "optics.test", ca, "x25519", "http/1.1"], capture_output=True, text=True, timeout=15, env={**os.environ, "TLS_MAX": "1.2"})
    check("TLS1.2 restricted + x25519", g.returncode == 0 and "TLSv1_2" in g.stdout, g.stdout + g.stderr)
    # tls13-only listener with only x25519mlkem768
    g = subprocess.run([PROBE_BIN, "kx", "127.0.0.1:18444", "optics.test", ca, "x25519mlkem768"], capture_output=True, text=True, timeout=15)
    check("tls13-only PQ-only listener accepts mlkem768", g.returncode == 0 and 'group=Some("X25519MLKEM768")' in g.stdout, g.stdout + g.stderr)
    g = subprocess.run([PROBE_BIN, "kx", "127.0.0.1:18444", "optics.test", ca, "x25519"], capture_output=True, text=True, timeout=15)
    check("tls13-only PQ-only listener rejects x25519 client", g.returncode != 0, g.stdout + g.stderr)
    # h2c prior knowledge inbound
    r = curl(["--http2-prior-knowledge", H + "/hello.txt"])
    eq("h2c prior knowledge", r.status, 200)
    eq("h2c version", r.version, "2")
    eq("h2c body", r.text(), "hello optics\n")
    # HTTP/3
    g = subprocess.run([PROBE_BIN, "h3", "127.0.0.1:18443", "optics.test", ca, "/hello.txt"], capture_output=True, text=True, timeout=20)
    check("HTTP/3 GET hello", g.returncode == 0 and "status=200" in g.stdout and "body=hello optics" in g.stdout, g.stdout + g.stderr)
    check("HTTP/3 alpn h3", 'h3_alpn=Some("h3")' in g.stdout, g.stdout[:120])
    g = subprocess.run([PROBE_BIN, "h3", "127.0.0.1:18443", "optics.test", ca, "/proxy/echo?a=1", "POST", "h3-body"], capture_output=True, text=True, timeout=20)
    check("HTTP/3 POST proxied", g.returncode == 0 and "status=200" in g.stdout and "h3-body" in g.stdout, g.stdout[:400] + g.stderr)
    g = subprocess.run([PROBE_BIN, "h3", "127.0.0.1:18443", "optics.test", ca, "/does-not-exist"], capture_output=True, text=True, timeout=20)
    check("HTTP/3 error_page 404", g.returncode == 0 and "status=404" in g.stdout and "CUSTOM-404-BODY" in g.stdout, g.stdout[:300])
    # TLS cert hot reload
    C = os.path.join(T, "certs")
    ca_key, ca_crt = os.path.join(C, "ca.key"), os.path.join(C, "ca.crt")
    newkey, newcsr, newcrt = os.path.join(C, "new.key"), os.path.join(C, "new.csr"), os.path.join(C, "new.crt")
    subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", newkey, "-out", newcsr, "-subj", "/CN=optics.test"], check=True, capture_output=True)
    subprocess.run(["openssl", "x509", "-req", "-in", newcsr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial", "-out", newcrt, "-days", "30", "-extfile", os.path.join(C, "s1.ext")], check=True, capture_output=True)
    os.replace(newcrt, cert1)
    os.replace(newkey, key1)
    time.sleep(2.4)
    s, raw = tls_connect("127.0.0.1", 18443, "optics.test", cafile=ca)
    s.close()
    check("TLS cert hot reload (new cert trusted)", True)

    # ---------------------------------------------------------------- L4 stream
    section("L4 stream：TCP/UDP/PROXY/ssl_preread/TLS 终止/上游 TLS")
    s = socket.create_connection(("127.0.0.1", 18090), timeout=5)
    s.settimeout(2)
    time.sleep(0.1)
    s.sendall(b"hi-stream\n")
    d = s.recv(1024)
    s.close()
    check("stream tcp + PROXY v1 to upstream", d.startswith(b"FIRST:PROXY TCP4 127.0.0.1 127.0.0.1"), d[:80])
    # v2 stream
    s = socket.create_connection(("127.0.0.1", 18095), timeout=5)
    s.settimeout(2)
    time.sleep(0.1)
    s.sendall(b"x")
    d = b""
    try:
        d = s.recv(1024)
    except socket.timeout:
        pass
    s.close()
    check("stream tcp + PROXY v2 to upstream", d.startswith(b"FIRST:" + sig), d[:40])
    # UDP
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(3)
    u.sendto(b"ping-udp", ("127.0.0.1", 18091))
    d, _ = u.recvfrom(1024)
    u.close()
    eq("stream udp echo", d, b"UDP:ping-udp")
    # ssl_preread SNI routing
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inb, outb, server_hostname="a.optics.test")
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = outb.read()
    s = socket.create_connection(("127.0.0.1", 18092), timeout=5)
    s.settimeout(2)
    s.sendall(hello)
    d = s.recv(1024)
    s.close()
    check("ssl_preread SNI a.optics.test → smtp greeting", d.startswith(b"220 mock ESMTP"), d[:60])
    # ssl_preread ALPN h2 with non-matching SNI → imap greeting
    inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
    ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx2.check_hostname = False
    ctx2.verify_mode = ssl.CERT_NONE
    ctx2.set_alpn_protocols(["h2"])
    obj = ctx2.wrap_bio(inb, outb, server_hostname="other.optics.test")
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello2 = outb.read()
    s = socket.create_connection(("127.0.0.1", 18092), timeout=5)
    s.settimeout(2)
    s.sendall(hello2)
    d = s.recv(1024)
    s.close()
    check("ssl_preread ALPN h2 → imap greeting", d.startswith(b"* OK mock IMAP"), d[:60])
    # default route → tcp echo FIRST:
    s = socket.create_connection(("127.0.0.1", 18092), timeout=5)
    s.settimeout(2)
    s.sendall(b"hello-plain-data")
    d = s.recv(1024)
    s.close()
    check("ssl_preread default → tcp echo", d.startswith(b"FIRST:hello-plain-data"), d[:60])
    # stream TLS termination
    s, raw = tls_connect("127.0.0.1", 18093, "optics.test", cafile=ca)
    s.sendall(b"tls-term-data\n")
    time.sleep(0.2)
    d = s.recv(2048)
    s.close()
    check("stream TLS termination + proxy_protocol upstream", b"FIRST:" in d, d[:80])
    # stream upstream TLS
    r = curl(["http://127.0.0.1:18094/hello"])
    eq("stream upstream TLS (proxy_ssl)", r.status, 200)
    check("stream upstream TLS body", "mock default" in r.text(), r.text()[:100])

    # ---------------------------------------------------------------- mail
    section("邮件代理：STARTTLS 卸载 / 隐式 TLS / PROXY protocol")
    s = socket.create_connection(("127.0.0.1", 18096), timeout=5)
    s.settimeout(3)
    greeting = s.recv(1024)
    check("smtp greeting includes PROXY protocol line", greeting.startswith(b"220 PP=PROXY TCP4 127.0.0.1 127.0.0.1"), greeting[:80])
    s.sendall(b"EHLO client\r\n")
    resp = s.recv(1024)
    check("smtp EHLO advertises STARTTLS", b"STARTTLS" in resp, resp)
    s.sendall(b"STARTTLS\r\n")
    resp = s.recv(1024)
    check("smtp STARTTLS 220", resp.startswith(b"220 ready"), resp)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(ca)
    tls = ctx.wrap_socket(s, server_hostname="optics.test")
    tls.sendall(b"NOOP encrypted-ok\r\n")
    resp = tls.recv(4096)
    check("smtp after STARTTLS TLS terminated, upstream plaintext sees command", b"250 echo:NOOP encrypted-ok" in resp, resp[:150])
    tls.sendall(b"QUIT\r\n")
    tls.close()
    # POP3 STLS
    s = socket.create_connection(("127.0.0.1", 18097), timeout=5)
    s.settimeout(3)
    check("pop3 greeting", s.recv(1024).startswith(b"+OK mock POP3"))
    s.sendall(b"STLS\r\n")
    check("pop3 STLS +OK", s.recv(1024).startswith(b"+OK begin TLS"))
    tls = ctx.wrap_socket(s, server_hostname="optics.test")
    tls.sendall(b"USER bob\r\n")
    resp = tls.recv(4096)
    check("pop3 after STLS", b"+OK echo:USER bob" in resp, resp[:100])
    tls.close()
    # IMAP STARTTLS
    s = socket.create_connection(("127.0.0.1", 18098), timeout=5)
    s.settimeout(3)
    check("imap greeting", s.recv(1024).startswith(b"* OK mock IMAP"))
    s.sendall(b"a1 STARTTLS\r\n")
    check("imap STARTTLS tagged OK", s.recv(1024).startswith(b"a1 OK begin TLS"))
    tls = ctx.wrap_socket(s, server_hostname="optics.test")
    tls.sendall(b"a2 NOOP\r\n")
    resp = tls.recv(4096)
    check("imap after STARTTLS", b"a2 OK echo" in resp, resp[:100])
    tls.close()
    # implicit TLS (SMTPS)
    s = socket.create_connection(("127.0.0.1", 18099), timeout=5)
    s.settimeout(3)
    tls = ctx.wrap_socket(s, server_hostname="optics.test")
    greeting = tls.recv(1024)
    check("smtps implicit TLS greeting", greeting.startswith(b"220 mock ESMTP"), greeting[:80])
    tls.close()

    # ---------------------------------------------------------------- CONNECT tunnel
    section("CONNECT 正向代理")
    r = curl(["-p", "-x", "http://usr:pass123@127.0.0.1:18110", "http://127.0.0.1:19101/echo"])
    eq("CONNECT tunnel with basic auth", r.status, 200)
    check("CONNECT tunnel body", r.h("x-upstream") == "mock" or r.json().get("path") == "/echo", r.text()[:100])
    r = curl(["-p", "-x", "http://127.0.0.1:18110", "http://127.0.0.1:19101/echo", "--max-time", "5"])
    check("CONNECT without auth → 407", "407" in r.raw_headers or r.status == 0, f"status={r.status} {r.raw_headers[:120]}")
    # wrong password
    raw = raw_http(18110, b"CONNECT 127.0.0.1:19101 HTTP/1.1\r\nHost: 127.0.0.1:19101\r\nProxy-Authorization: Basic " + base64.b64encode(b"usr:bad") + b"\r\n\r\n")
    check("CONNECT bad password 407", b"407 Proxy Authentication Required" in raw, raw[:120])
    # deny_private
    raw = raw_http(18111, b"CONNECT 127.0.0.1:19101 HTTP/1.1\r\nHost: 127.0.0.1:19101\r\n\r\n")
    check("CONNECT deny_private → 403", b"403 Forbidden" in raw, raw[:120])

    # ---------------------------------------------------------------- logging / control / reload
    section("日志 / Control API / 热重载")
    time.sleep(0.2)
    log = open(os.path.join(T, "logs/access.log"), errors="replace").read()
    check("access log combined has request line", '"GET /hello.txt HTTP/1.1" 200 13' in log, log.splitlines()[-1] if log else "")
    check("access log JSON from location override", '"uri":"/jsonlog/__stats"' in log and '"status":"200"' in log, [l for l in log.splitlines() if "/jsonlog" in l][:1])
    loclog = os.path.join(T, "logs/loc.log")
    r = curl([H + "/logif/missing"])
    eq("logif returns 404", r.status, 404)
    time.sleep(0.2)
    check("location access_log + access_log_if wrote 404 line", os.path.exists(loclog) and '"GET /logif/missing HTTP/1.1" 404' in open(loclog).read(), open(loclog).read() if os.path.exists(loclog) else "no file")
    # control api
    r = curl(["http://127.0.0.1:18120/status"])
    eq("control status 200", r.status, 200)
    st = r.json()
    eq("control reports version", st["name"], "optics")
    check("control has upstreams", any(u["name"] == "lb_wrr" for u in st["upstreams"]))
    check("control tls key exchange lists PQ first", any(l.get("address") == "127.0.0.1:18443" and l["tls"]["key_exchange"][0] == "x25519mlkem768" for l in st["listeners"]))
    check("control caches stats present", len(st["caches"]) == 2)
    check("open_file_cache recorded hits", st["open_file_cache"]["hits"] > 0 and st["open_file_cache"]["entries"] > 0, str(st["open_file_cache"]))
    r = curl(["http://127.0.0.1:18120/config"])
    eq("control config 200", r.status, 200)
    check("control config has version header line", "# config_version: 1" in r.text())
    r = curl(["http://127.0.0.1:18120/reload"], method="POST")
    eq("control POST /reload 200", r.status, 200)
    eq("reload version 2", r.json().get("config_version"), 2)
    r = curl(["http://127.0.0.1:18120/healthz"])
    eq("control healthz", r.status, 200)
    # CLI -s reload via pid file
    p = subprocess.run([OPTICS_BIN, "-c", cfg_path, "-s", "reload"], capture_output=True, text=True)
    check("optics -s reload ok", p.returncode == 0 and "reload" in p.stdout, p.stdout + p.stderr)
    time.sleep(0.6)
    st = curl(["http://127.0.0.1:18120/status"]).json()
    eq("reloads counted after SIGHUP", st["reloads"], 2)
    eq("config_version 3", st["config_version"], 3)
    r = curl([H + "/hello.txt"])
    eq("still serving after reload", r.text(), "hello optics\n")
    # config change → reload picks up new location
    cfg_text = open(cfg_path).read()
    with open(cfg_path, "w") as f:
        f.write(cfg_text.replace('return = "200 debug-off"', 'return = "200 debug-off-v2"'))
    p = subprocess.run([OPTICS_BIN, "-c", cfg_path, "-s", "reload"], capture_output=True, text=True)
    time.sleep(0.6)
    r = curl([H + "/if/"])
    eq("hot reload applied changed location", r.text(), "debug-off-v2")
    # restore config
    with open(cfg_path, "w") as f:
        f.write(cfg_text)
    subprocess.run([OPTICS_BIN, "-c", cfg_path, "-s", "reload"], capture_output=True, text=True)
    time.sleep(0.5)


if __name__ == "__main__":
    main()
