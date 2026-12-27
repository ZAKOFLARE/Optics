#!/usr/bin/env python3
"""Optics 测试用 mock 后端集合（仅标准库）。
用法: python3 mock_services.py <base_port> <cert> <key>
端口偏移:
  +1 HTTP 回显/缓存/范围/流式     +2 HTTPS 后端
  +3 WebSocket 回显               +4 TCP 回显（含 PROXY protocol 感知）
  +5 UDP 回显                     +6 FastCGI
  +7 SCGI                         +8 uWSGI
  +9 SMTP(STARTTLS 透传明文)      +10 POP3
  +11 IMAP
"""
import hashlib
import json
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = int(sys.argv[1]) if len(sys.argv) > 1 else 19100
CERT = sys.argv[2] if len(sys.argv) > 2 else ""
KEY = sys.argv[3] if len(sys.argv) > 3 else ""

cache_counts = {}
cache_lock = threading.Lock()
stats_lock = threading.Lock()
stats_data = {"total": 0, "paths": {}}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "upstream-mock/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body=b"", ctype="text/plain; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Upstream", "mock")
        self.send_header("X-Mock-Port", str(self.server.server_address[1]))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj, extra=None):
        self._send(code, json.dumps(obj).encode(), "application/json", extra)

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionResetError, BrokenPipeError):
            self.close_connection = True

    def do_GET(self):
        self.route()

    def do_POST(self):
        self.route()

    def do_PUT(self):
        self.route()

    def do_DELETE(self):
        self.route()

    def do_PATCH(self):
        self.route()

    def do_HEAD(self):
        self.route()

    def do_OPTIONS(self):
        self.route()

    def route(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        clen = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(clen) if clen > 0 else b""
        with stats_lock:
            stats_data["total"] += 1
            stats_data["paths"][path] = stats_data["paths"].get(path, 0) + 1
        if path == "/__stats":
            with stats_lock:
                snapshot = {"total": stats_data["total"], "paths": dict(stats_data["paths"]), "port": self.server.server_address[1]}
            self._json(200, snapshot)
            return
        if path == "/echo":
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            self._json(200, {
                "method": self.command,
                "path": path,
                "query": parsed.query,
                "headers": hdrs,
                "body": body.decode("utf-8", "replace"),
                "body_len": len(body),
                "port": self.server.server_address[1],
            })
            return
        if path == "/big":
            n = int(qs.get("n", ["1000"])[0])
            pattern = b"0123456789"
            data = (pattern * (n // 10 + 1))[:n]
            rng = self.headers.get("Range")
            etag = '"big-etag"'
            if rng and rng.startswith("bytes="):
                spec = rng[6:].split(",")[0].strip()
                a, b = spec.split("-")
                s = int(a) if a else max(0, n - int(b))
                e = int(b) if (b and a) else n - 1
                e = min(e, n - 1)
                part = data[s:e + 1]
                self.send_response(206)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {s}-{e}/{n}")
                self.send_header("Content-Length", str(len(part)))
                self.send_header("ETag", etag)
                self.end_headers()
                self.wfile.write(part)
                return
            self._send(200, data, "application/octet-stream", {"Accept-Ranges": "bytes", "ETag": etag})
            return
        if path == "/text":
            n = int(qs.get("n", ["4000"])[0])
            unit = b"optics-compress-me "
            data = (unit * (n // len(unit) + 1))[:n]
            self._send(200, data, "text/plain; charset=utf-8")
            return
        if path.startswith("/cache/"):
            name = path[len("/cache/"):]
            with cache_lock:
                cache_counts[name] = cache_counts.get(name, 0) + 1
                c = cache_counts[name]
            self._send(200, f"{name}:{c}", "text/plain", {"X-Count": str(c), "Cache-Control": "public, max-age=60"})
            return
        if path.startswith("/status/"):
            code = int(path[len("/status/"):])
            self._send(code, f"status {code}\n")
            return
        if path == "/slow":
            ms = int(qs.get("ms", ["2000"])[0])
            time.sleep(ms / 1000.0)
            self._send(200, "slow done\n")
            return
        if path == "/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(5):
                chunk = f"chunk{i}\n".encode()
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                self.wfile.flush()
                time.sleep(0.05)
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            return
        if path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/echo")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/cookie":
            self._send(200, "cookie\n", "text/plain", {"Set-Cookie": "sid=abc; Path=/"})
            return
        if path == "/private":
            self._send(200, "private\n", "text/plain", {"Cache-Control": "private, max-age=0"})
            return
        if path == "/nolength":
            # 无 Content-Length（chunked）响应，测试流式
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in [b"part1-", b"part2-", b"part3"]:
                self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            return
        self._send(200, f"mock default {self.command} {self.path} port={self.server.server_address[1]}\n")


class ReuseThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_http(port, use_tls=False):
    srv = ReuseThreadingHTTPServer(("127.0.0.1", port), Handler)
    if use_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT, KEY)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


# ------------------------------ WebSocket ---------------------------------

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class WsHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data = b""
        self.request.settimeout(5)
        while b"\r\n\r\n" not in data:
            chunk = self.request.recv(4096)
            if not chunk:
                return
            data += chunk
        head = data.split(b"\r\n\r\n")[0].decode("latin1")
        key = ""
        for line in head.split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() == "sec-websocket-key":
                    key = v.strip()
        accept = hashlib.sha1((key + WS_GUID).encode()).digest()
        import base64
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {base64.b64encode(accept).decode()}\r\n\r\n"
        )
        self.request.sendall(resp.encode())
        self.request.settimeout(30)
        buf = b""
        while True:
            try:
                chunk = self.request.recv(4096)
            except socket.timeout:
                return
            if not chunk:
                return
            buf += chunk
            while len(buf) >= 2:
                b0, b1 = buf[0], buf[1]
                opcode = b0 & 0x0F
                masked = b1 & 0x80
                ln = b1 & 0x7F
                off = 2
                if ln == 126:
                    if len(buf) < 4:
                        break
                    ln = struct.unpack(">H", buf[2:4])[0]
                    off = 4
                elif ln == 127:
                    if len(buf) < 10:
                        break
                    ln = struct.unpack(">Q", buf[2:10])[0]
                    off = 10
                mask = b""
                if masked:
                    if len(buf) < off + 4:
                        break
                    mask = buf[off:off + 4]
                    off += 4
                if len(buf) < off + ln:
                    break
                payload = bytearray(buf[off:off + ln])
                buf = buf[off + ln:]
                if masked:
                    for i in range(len(payload)):
                        payload[i] ^= mask[i % 4]
                if opcode == 8:  # close
                    self.request.sendall(bytes([0x88, 0]))
                    return
                if opcode == 9:  # ping
                    self.request.sendall(bytes([0x8A, len(payload)]) + bytes(payload))
                    continue
                # echo text(1)/binary(2)
                out = bytes([0x80 | opcode])
                n = len(payload)
                if n < 126:
                    out += bytes([n])
                elif n < 65536:
                    out += bytes([126]) + struct.pack(">H", n)
                else:
                    out += bytes([127]) + struct.pack(">Q", n)
                self.request.sendall(out + bytes(payload))


class ReuseTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_ws(port):
    srv = ReuseTCPServer(("127.0.0.1", port), WsHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


# ------------------------------ TCP / UDP echo ----------------------------

def start_tcp_echo(port, udp=False):
    if udp:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", port))
        def loop():
            while True:
                d, a = s.recvfrom(65535)
                s.sendto(b"UDP:" + d, a)
        threading.Thread(target=loop, daemon=True).start()
        return
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    def loop():
        while True:
            c, _ = s.accept()
            def handle(c=c):
                try:
                    c.settimeout(0.3)
                    try:
                        first = c.recv(256)
                    except socket.timeout:
                        first = b""
                    if first:
                        c.sendall(b"FIRST:" + first)
                    c.settimeout(30)
                    while True:
                        d = c.recv(4096)
                        if not d:
                            break
                        c.sendall(d)
                except Exception:
                    pass
                finally:
                    try: c.close()
                    except Exception: pass
            threading.Thread(target=handle, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


# ------------------------------ FastCGI / SCGI / uWSGI ---------------------

def parse_kv(params_bytes):
    out = []
    i = 0
    while i < len(params_bytes):
        if params_bytes[i] >> 7:
            nl = int.from_bytes(params_bytes[i:i+4], "big") & 0x7FFFFFFF
            i += 4
        else:
            nl = params_bytes[i]
            i += 1
        if params_bytes[i] >> 7:
            vl = int.from_bytes(params_bytes[i:i+4], "big") & 0x7FFFFFFF
            i += 4
        else:
            vl = params_bytes[i]
            i += 1
        k = params_bytes[i:i+nl].decode("utf-8", "replace")
        i += nl
        v = params_bytes[i:i+vl].decode("utf-8", "replace")
        i += vl
        out.append((k, v))
    return out


def start_fcgi(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    def recv_exact(c, n):
        buf = b""
        while len(buf) < n:
            d = c.recv(n - len(buf))
            if not d:
                return None
            buf += d
        return buf
    def handle(c):
        try:
            params = b""
            stdin = b""
            while True:
                hdr = recv_exact(c, 8)
                if not hdr:
                    break
                rtype = hdr[1]
                clen = int.from_bytes(hdr[4:6], "big")
                plen = hdr[6]
                content = recv_exact(c, clen) if clen else b""
                if plen:
                    recv_exact(c, plen)
                if rtype == 4:
                    if clen == 0:
                        continue
                    params += content
                elif rtype == 5:
                    if clen == 0:
                        break
                    stdin += content
            kv = parse_kv(params)
            lines = "\n".join(f"{k}={v}" for k, v in kv)
            body = f"FCGI-OK\n{lines}\nSTDIN={stdin.decode('utf-8','replace')}\n".encode()
            out = b"Status: 201 Created\r\nX-Fcgi: mock\r\nContent-Type: text/plain\r\n\r\n" + body
            c.sendall(bytes([1, 6, 0, 1]) + len(out).to_bytes(2, "big") + b"\x00\x00" + out)
            end = b"\x00" * 8
            c.sendall(bytes([1, 3, 0, 1]) + len(end).to_bytes(2, "big") + b"\x00\x00" + end)
        except Exception:
            pass
        finally:
            try: c.close()
            except Exception: pass
    def loop():
        while True:
            c, _ = s.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def start_scgi(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    def handle(c):
        try:
            buf = b""
            while b":" not in buf:
                buf += c.recv(1)
            n = int(buf[:-1])
            hdr = b""
            while len(hdr) < n + 1:
                hdr += c.recv(n + 1 - len(hdr))
            parts = hdr[:n].split(b"\x00")
            kv = {}
            for i in range(0, len(parts) - 1, 2):
                kv[parts[i].decode()] = parts[i+1].decode("utf-8", "replace")
            clen = int(kv.get("CONTENT_LENGTH") or 0)
            body_in = b""
            while len(body_in) < clen:
                d = c.recv(clen - len(body_in))
                if not d: break
                body_in += d
            lines = "\n".join(f"{k}={v}" for k, v in kv.items())
            body = f"SCGI-OK\n{lines}\nSTDIN={body_in.decode('utf-8','replace')}\n".encode()
            out = b"Status: 202 Accepted\r\nX-Scgi: mock\r\nContent-Type: text/plain\r\n\r\n" + body
            c.sendall(out)
        except Exception:
            pass
        finally:
            try: c.close()
            except Exception: pass
    def loop():
        while True:
            c, _ = s.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def start_uwsgi(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    def handle(c):
        try:
            hdr = b""
            while len(hdr) < 2:
                hdr += c.recv(2 - len(hdr))
            mlen = int.from_bytes(hdr, "little")
            mods = b""
            while len(mods) < mlen:
                d = c.recv(mlen - len(mods))
                if not d: break
                mods += d
            kv = {}
            i = 0
            while i + 4 <= len(mods):
                kl = int.from_bytes(mods[i:i+2], "little"); i += 2
                k = mods[i:i+kl].decode(); i += kl
                vl = int.from_bytes(mods[i:i+2], "little"); i += 2
                v = mods[i:i+vl].decode("utf-8", "replace"); i += vl
                kv[k] = v
            clen = int(kv.get("CONTENT_LENGTH") or 0)
            body_in = b""
            while len(body_in) < clen:
                d = c.recv(clen - len(body_in))
                if not d: break
                body_in += d
            hdrs = [("Status", "203 Non-Authoritative Information"), ("Content-Type", "text/plain"), ("X-Uwsgi", "mock")]
            hb = b""
            for k, v in hdrs:
                hb += len(k).to_bytes(2, "little") + k.encode() + len(v).to_bytes(2, "little") + v.encode()
            lines = "\n".join(f"{k}={v}" for k, v in sorted(kv.items()))
            body = f"UWSGI-OK\n{lines}\nSTDIN={body_in.decode('utf-8','replace')}\n".encode()
            c.sendall(len(hb).to_bytes(2, "little") + hb + body)
        except Exception:
            pass
        finally:
            try: c.close()
            except Exception: pass
    def loop():
        while True:
            c, _ = s.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


# ------------------------------ Mail mocks --------------------------------

def start_smtp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    def handle(c):
        try:
            # 先给 0.25s 窗口看有没有 PROXY protocol 头（没有就正常发问候，避免和隐式 TLS 死等）
            c.settimeout(0.25)
            pp = b""
            try:
                first = c.recv(512)
            except socket.timeout:
                first = b""
            c.settimeout(20)
            greeting = b"220 mock ESMTP\r\n"
            if first.startswith(b"PROXY "):
                line = first.split(b"\r\n")[0]
                pp = line
                greeting = b"220 PP=" + line + b"\r\n"
                first = b""
            c.sendall(greeting)
            buf = first
            while True:
                while b"\n" not in buf:
                    d = c.recv(4096)
                    if not d:
                        return
                    buf += d
                line, buf = buf.split(b"\n", 1)
                cmd = line.strip().decode("utf-8", "replace")
                if cmd.upper().startswith("EHLO") or cmd.upper().startswith("HELO"):
                    c.sendall(b"250-mock\r\n250 STARTTLS\r\n")
                elif cmd.upper() == "STARTTLS":
                    c.sendall(b"220 ready for TLS\r\n")
                elif cmd.upper() == "QUIT":
                    c.sendall(b"221 bye\r\n")
                    return
                else:
                    c.sendall(b"250 echo:" + cmd.encode() + b" pp=" + pp + b"\r\n")
        except Exception:
            pass
        finally:
            try: c.close()
            except Exception: pass
    def loop():
        while True:
            c, _ = s.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def start_pop3(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    def handle(c):
        try:
            c.sendall(b"+OK mock POP3\r\n")
            buf = b""
            while True:
                while b"\n" not in buf:
                    d = c.recv(4096)
                    if not d:
                        return
                    buf += d
                line, buf = buf.split(b"\n", 1)
                cmd = line.strip().decode()
                if cmd.upper() == "STLS":
                    c.sendall(b"+OK begin TLS\r\n")
                elif cmd.upper() == "QUIT":
                    c.sendall(b"+OK bye\r\n")
                    return
                else:
                    c.sendall(b"+OK echo:" + cmd.encode() + b"\r\n")
        except Exception:
            pass
        finally:
            try: c.close()
            except Exception: pass
    def loop():
        while True:
            c, _ = s.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def start_imap(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    def handle(c):
        try:
            c.sendall(b"* OK mock IMAP\r\n")
            buf = b""
            while True:
                while b"\n" not in buf:
                    d = c.recv(4096)
                    if not d:
                        return
                    buf += d
                line, buf = buf.split(b"\n", 1)
                parts = line.strip().decode().split()
                if len(parts) >= 2 and parts[1].upper() == "STARTTLS":
                    c.sendall((parts[0] + " OK begin TLS\r\n").encode())
                elif len(parts) >= 2 and parts[1].upper() == "LOGOUT":
                    c.sendall((parts[0] + " OK bye\r\n").encode())
                    return
                else:
                    tag = parts[0] if parts else "*"
                    c.sendall((f"{tag} OK echo\n").encode())
        except Exception:
            pass
        finally:
            try: c.close()
            except Exception: pass
    def loop():
        while True:
            c, _ = s.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def main():
    p = BASE
    start_http(p + 1, use_tls=False)
    if CERT and KEY:
        start_http(p + 2, use_tls=True)
    start_ws(p + 3)
    start_tcp_echo(p + 4, udp=False)
    start_tcp_echo(p + 5, udp=True)
    start_fcgi(p + 6)
    start_scgi(p + 7)
    start_uwsgi(p + 8)
    start_smtp(p + 9)
    start_pop3(p + 10)
    start_imap(p + 11)
    print("MOCKS_READY", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
