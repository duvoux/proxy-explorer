#!/usr/bin/env python3
"""Local HTTP(S) debugging proxy for https://duvoux.net/proxy: see, pause, edit, replay and export the HTTP
exchanges of your own applications, from the page.

    python3 proxy-bridge.py [--port 8888] [--api-port 8798] [--capture] [--passthrough HOST]...
                            [--dir ~/.config/proxy-explorer] [--origin URL] [--no-default-origin]
                            [--max-flows 1000] [--max-body 2097152] [--upstream-ca FILE] [--insecure-upstream]
    python3 proxy-bridge.py --remove-ca      # deletes the local certificate authority (then remove it from your trust store)

Two listeners, both on 127.0.0.1 only:
  - the proxy (--port, 8888): an explicit HTTP proxy. Point an application at it (curl --proxy
    http://127.0.0.1:8888, HTTPS_PROXY=…, a browser profile). It refuses anything that is not a proxy request
    (a plain "GET /" from a web page rebound to 127.0.0.1 gets a 400), and never relays to its own ports;
  - the control API (--api-port, 8798) for the /proxy page only: Host 127.0.0.1/localhost only (no DNS
    rebinding), CORS for https://duvoux.net only (--origin adds another page, --no-default-origin drops it),
    and the random token printed at start on every request (Authorization: Bearer).
Capture is OFF at start (unless --capture): the proxy then relays HTTP and tunnels HTTPS without looking and
records nothing. Once you turn it on in the page it records every exchange, in memory only (--max-flows,
oldest dropped first, bodies cut at --max-body), and decrypts HTTPS with a certificate authority made on this
machine, except the hosts in the passthrough list (certificate pinning, banks…), which stay end-to-end tunnels.
The certificate authority:
  - is generated on first start in --dir (~/.config/proxy-explorer): ca.pem (the certificate, public) and
    ca-key.pem (its private key, mode 600, in a mode 700 folder). The key never leaves this machine and never
    reaches the page; the bridge refuses to start if someone else can read it;
  - is never installed by the bridge: trust it yourself, per application (curl --cacert, NODE_EXTRA_CA_CERTS,
    REQUESTS_CA_BUNDLE…) or in your trust store, following the page. Remove it from your trust store when you
    are done, and delete it with --remove-ca;
  - signs one certificate per host on the fly (valid 1 year, in memory and a private temporary folder deleted at
    exit). Upstream servers are verified as usual (--upstream-ca to add your own CA, --insecure-upstream to skip).
From the page: breakpoints (pause a request or a response, edit it, then send or abort), replay with changes,
map local (answer with your own content) and map remote (send to another server), bandwidth and latency limits,
HAR export (with or without cookies and Authorization) and curl commands. Map-local files are read only from
<dir>/map/, nowhere else.
Nothing goes through duvoux.net: the page talks to this bridge from your browser.
Stop it with Ctrl+C. Python 3.8+; the `cryptography` package (pip3 install cryptography) is needed to decrypt
HTTPS. Without it, HTTP is captured and HTTPS is only tunneled.
"""

import argparse
import base64
import datetime
import fnmatch
import gzip
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import select
import shutil
import signal
import socket
import ssl
import sys
import tempfile
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import ThreadingTCPServer, StreamRequestHandler
from urllib.parse import parse_qsl, urlsplit

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False
try:
    import brotli  # optional: to show br-encoded bodies
except ImportError:
    brotli = None

VERSION = "1"
PAGE = "https://duvoux.net/proxy"
MAX_API_BODY = 32 * 1024 * 1024
MAX_HEAD = 65536
HOP = {"connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
       "transfer-encoding", "upgrade"}
SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
                  "x-amz-security-token", "x-csrf-token", "x-xsrf-token"}
BREAK_TIMEOUT = 600


def now_ms():
    return int(time.time() * 1000)


def log(msg):
    print(time.strftime("%H:%M:%S ") + msg, flush=True)


# ── Certificate authority ──

class CA:
    """The local CA: ca.pem + ca-key.pem (600) in a 700 folder. Leaf certificates are made per host on the fly."""

    def __init__(self, folder):
        self.dir = folder
        self.cert_path = os.path.join(folder, "ca.pem")
        self.key_path = os.path.join(folder, "ca-key.pem")
        self.tmp = tempfile.mkdtemp(prefix="proxy-explorer-")  # mode 700
        self.lock = threading.Lock()
        self.ctx = {}
        os.makedirs(folder, mode=0o700, exist_ok=True)
        os.chmod(folder, 0o700)
        if not os.path.exists(self.key_path):
            self._create()
        st = os.stat(self.key_path)
        # POSIX only: Windows has no mode bits or uid (os.stat reports 0o666 and there is no os.getuid);
        # there the key sits in the user's profile, which Windows already keeps private to that user
        if os.name != "nt" and st.st_mode & 0o077:
            sys.exit(f"{self.key_path} can be read by other users (mode {oct(st.st_mode & 0o777)}): "
                     f"chmod 600 it, or delete the CA with --remove-ca")
        if os.name != "nt" and st.st_uid != os.getuid():
            sys.exit(f"{self.key_path} belongs to another user: refusing to use it")
        with open(self.cert_path, "rb") as f:
            self.pem = f.read()
        with open(self.key_path, "rb") as f:
            self.key = serialization.load_pem_private_key(f.read(), None)
        self.cert = x509.load_pem_x509_certificate(self.pem)
        der = self.cert.public_bytes(serialization.Encoding.DER)
        self.sha256 = hashlib.sha256(der).hexdigest().upper()
        self.sha1 = hashlib.sha1(der).hexdigest().upper()
        self.name = self.cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        na = getattr(self.cert, "not_valid_after_utc", None) or self.cert.not_valid_after
        self.not_after = na.strftime("%Y-%m-%d")
        # one key for every leaf certificate, in memory and in the private temporary folder only
        self.leaf_key = ec.generate_private_key(ec.SECP256R1())
        self.leaf_key_path = os.path.join(self.tmp, "leaf-key.pem")
        fd = os.open(self.leaf_key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(self.leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))

    def _create(self):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, f"Proxy Explorer local CA {secrets.token_hex(3)}"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Proxy Explorer (this machine only)"),
        ])
        now = datetime.datetime.utcnow()
        ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=730))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                             content_commitment=False, key_encipherment=False, data_encipherment=False,
                                             key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
                .add_extension(ski, critical=False)
                .sign(key, hashes.SHA256()))
        fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        with open(self.cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        os.chmod(self.cert_path, 0o644)
        log(f"new certificate authority in {self.dir} (key mode 600)")

    def context(self, host):
        """Server-side TLS context presenting a certificate for host, signed by the CA."""
        host = host.lower().rstrip(".")
        with self.lock:
            ctx = self.ctx.get(host)
            if ctx:
                return ctx
            try:
                san = x509.IPAddress(ipaddress.ip_address(host))
            except ValueError:
                san = x509.DNSName(host)
            now = datetime.datetime.utcnow()
            cert = (x509.CertificateBuilder()
                    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
                    .issuer_name(self.cert.subject).public_key(self.leaf_key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=365))
                    .add_extension(x509.SubjectAlternativeName([san]), critical=False)
                    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False)
                    .sign(self.key, hashes.SHA256()))
            path = os.path.join(self.tmp, hashlib.sha1(host.encode()).hexdigest() + ".pem")
            with open(path, "wb") as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM) + self.pem)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(path, self.leaf_key_path)
            ctx.set_alpn_protocols(["http/1.1"])
            ctx.sni_callback = self._sni
            self.ctx[host] = ctx
            return ctx

    def _sni(self, sock, name, _ctx):
        """The client names another host than the CONNECT target (an IP, an alias): answer for that name."""
        if name:
            sock.sni_name = name
            try:
                sock.context = self.context(name)
            except ValueError:
                pass

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def remove_ca(folder):
    paths = [os.path.join(folder, n) for n in ("ca.pem", "ca-key.pem")]
    found = [p for p in paths if os.path.exists(p)]
    if not found:
        print(f"no certificate authority in {folder}")
        return
    for p in found:
        os.remove(p)
        print(f"deleted {p}")
    print("If you trusted it, remove it from your trust store too: see https://duvoux.net/proxy/securite")


# ── Rules (set by the page) ──

def match_url(pattern, url):
    """'*' globs on the whole URL; otherwise a prefix of the URL, or of the host when the pattern has no scheme."""
    pattern = (pattern or "").strip()
    if not pattern:
        return False
    if "*" in pattern or "?" in pattern:
        return fnmatch.fnmatchcase(url, pattern) or fnmatch.fnmatchcase(url.split("://", 1)[-1], pattern)
    if "://" in pattern:
        return url.startswith(pattern)
    return url.split("://", 1)[-1].startswith(pattern)


def host_in(host, patterns):
    host = host.lower()
    return any(fnmatch.fnmatchcase(host, p.lower()) or host == p.lower() for p in patterns)


class Settings:
    def __init__(self, passthrough):
        self.lock = threading.Lock()
        self.capture = False
        self.passthrough = list(passthrough)
        self.breakpoints = []  # {id, on, match, method, phase: request|response}
        self.maps = []  # {id, on, match, type: local|remote, status, contentType, body, file, target}
        self.throttle = {"on": False, "downKbps": 0, "upKbps": 0, "latencyMs": 0}

    def snapshot(self):
        with self.lock:
            return {"capture": self.capture, "passthrough": list(self.passthrough), "breakpoints": list(self.breakpoints),
                    "maps": list(self.maps), "throttle": dict(self.throttle)}

    def update(self, d, map_dir):
        def s(v, n=2048):
            return str(v or "")[:n]
        with self.lock:
            if "passthrough" in d:
                self.passthrough = [s(p, 255).strip() for p in d["passthrough"][:500] if s(p).strip()]
            if "breakpoints" in d:
                self.breakpoints = [{"id": s(b.get("id"), 40), "on": bool(b.get("on", True)), "match": s(b.get("match")),
                                     "method": s(b.get("method"), 16).upper(),
                                     "phase": "response" if b.get("phase") == "response" else "request"}
                                    for b in d["breakpoints"][:100]]
            if "maps" in d:
                maps = []
                for m in d["maps"][:200]:
                    r = {"id": s(m.get("id"), 40), "on": bool(m.get("on", True)), "match": s(m.get("match")),
                         "type": "remote" if m.get("type") == "remote" else "local"}
                    if r["type"] == "remote":
                        t = s(m.get("target")).strip()
                        if not re.match(r"^https?://[^/\s]+", t):
                            raise ValueError(f"map remote target must be an http(s) URL: {t!r}")
                        r["target"] = t
                    else:
                        r["status"] = int(m.get("status") or 200)
                        if not 100 <= r["status"] <= 599:
                            raise ValueError("status must be 100..599")
                        r["contentType"] = s(m.get("contentType"), 200) or "text/plain; charset=utf-8"
                        r["body"] = s(m.get("body"), 4 * 1024 * 1024)
                        f = s(m.get("file"), 255).strip()
                        if f:
                            if "/" in f or "\\" in f or f.startswith("."):
                                raise ValueError(f"map local file: a plain file name in {map_dir}, not a path: {f!r}")
                            r["file"] = f
                    maps.append(r)
                self.maps = maps
            if "throttle" in d:
                t = d["throttle"]
                self.throttle = {"on": bool(t.get("on")), "downKbps": max(0, int(t.get("downKbps") or 0)),
                                 "upKbps": max(0, int(t.get("upKbps") or 0)),
                                 "latencyMs": max(0, min(60000, int(t.get("latencyMs") or 0)))}

    def breakpoint(self, url, method, phase):
        with self.lock:
            for b in self.breakpoints:
                if b["on"] and b["phase"] == phase and (not b["method"] or b["method"] == method) and match_url(b["match"], url):
                    return b
        return None

    def mapping(self, url):
        with self.lock:
            for m in self.maps:
                if m["on"] and match_url(m["match"], url):
                    return dict(m)
        return None


# ── Captured exchanges ──

class Flow:
    __slots__ = ("id", "seq", "start", "method", "url", "scheme", "host", "port", "path", "version", "req_headers",
                 "req_body", "req_size", "status", "reason", "resp_version", "resp_headers", "resp_body", "resp_size",
                 "state", "error", "tags", "timings", "end", "client", "tls", "event", "decision", "server_ip")

    def __init__(self, fid):
        self.id = fid
        self.seq = 0
        self.start = now_ms()
        self.method = self.url = self.scheme = self.host = self.path = ""
        self.port = 0
        self.version = "HTTP/1.1"
        self.req_headers = []
        self.req_body = b""
        self.req_size = 0
        self.status = 0
        self.reason = ""
        self.resp_version = "HTTP/1.1"
        self.resp_headers = []
        self.resp_body = b""
        self.resp_size = 0
        self.state = "pending"
        self.error = ""
        self.tags = []
        self.timings = {}
        self.end = 0
        self.client = ""
        self.tls = ""
        self.event = None
        self.decision = None
        self.server_ip = ""


def header(headers, name, default=""):
    name = name.lower()
    for k, v in headers:
        if k.lower() == name:
            return v
    return default


class Store:
    def __init__(self, max_flows, max_body):
        self.lock = threading.Lock()
        self.flows = {}
        self.order = []
        self.next_id = 1
        self.seq = 0
        self.epoch = secrets.token_hex(4)
        self.max_flows = max_flows
        self.max_body = max_body

    def new(self):
        with self.lock:
            f = Flow(self.next_id)
            self.next_id += 1
            self.seq += 1
            f.seq = self.seq
            self.flows[f.id] = f
            self.order.append(f.id)
            while len(self.order) > self.max_flows:
                old = self.flows.get(self.order[0])
                if old and old.state.startswith("paused"):
                    break
                self.flows.pop(self.order.pop(0), None)
            return f

    def touch(self, f):
        with self.lock:
            self.seq += 1
            f.seq = self.seq

    def clip(self, data):
        return data[:self.max_body]

    def get(self, fid):
        with self.lock:
            return self.flows.get(fid)

    def all(self):
        with self.lock:
            return [self.flows[i] for i in self.order if i in self.flows]

    def clear(self):
        with self.lock:
            keep = [i for i in self.order if self.flows[i].state.startswith("paused")]
            self.flows = {i: self.flows[i] for i in keep}
            self.order = keep
            self.epoch = secrets.token_hex(4)
            self.seq += 1


def summary(f):
    return {"id": f.id, "seq": f.seq, "start": f.start, "method": f.method, "url": f.url, "scheme": f.scheme,
            "host": f.host, "port": f.port, "path": f.path, "status": f.status, "reason": f.reason,
            "type": header(f.resp_headers, "content-type").split(";")[0].strip(), "reqSize": f.req_size,
            "respSize": f.resp_size, "time": (f.end - f.start) if f.end else None, "state": f.state,
            "error": f.error, "tags": list(f.tags), "client": f.client}


def decode_body(data, headers):
    """(bytes, decoded?) with the Content-Encoding removed when the bridge can."""
    enc = header(headers, "content-encoding").lower().strip()
    if not data or not enc or enc == "identity":
        return data, False
    try:
        if enc in ("gzip", "x-gzip"):
            return gzip.decompress(data), True
        if enc == "deflate":
            try:
                return zlib.decompress(data), True
            except zlib.error:
                return zlib.decompress(data, -zlib.MAX_WBITS), True
        if enc == "br" and brotli:
            return brotli.decompress(data), True
    except Exception:
        pass
    return data, False


def body_json(data, headers, size, limit):
    dec, decoded = decode_body(data, headers)
    out = {"size": size, "stored": len(data), "truncated": size > len(data), "decoded": decoded,
           "encoding": header(headers, "content-encoding")}
    try:
        out["text"] = dec.decode("utf-8")
    except UnicodeDecodeError:
        out["base64"] = base64.b64encode(dec).decode()
    return out


def detail(f, store):
    d = summary(f)
    d.update({"version": f.version, "requestHeaders": f.req_headers, "responseHeaders": f.resp_headers,
              "respVersion": f.resp_version, "timings": f.timings, "tls": f.tls, "serverIp": f.server_ip,
              "requestBody": body_json(f.req_body, f.req_headers, f.req_size, store.max_body),
              "responseBody": body_json(f.resp_body, f.resp_headers, f.resp_size, store.max_body)})
    return d


def har(flows, redact):
    def hdrs(h):
        return [{"name": k, "value": "<redacted>" if redact and k.lower() in SECRET_HEADERS else v} for k, v in h]

    def cookies(h, name):
        if redact:
            return []
        out = []
        for k, v in h:
            if k.lower() != name:
                continue
            parts = v.split(";") if name == "set-cookie" else v.split(";")
            if name == "set-cookie":
                parts = parts[:1]
            for p in parts:
                if "=" in p:
                    n, _, val = p.strip().partition("=")
                    out.append({"name": n, "value": val})
        return out

    entries = []
    for f in flows:
        if f.state == "tunnel" or not f.method:
            continue
        u = urlsplit(f.url)
        req_body, _ = decode_body(f.req_body, f.req_headers)
        resp_body, _ = decode_body(f.resp_body, f.resp_headers)
        content = {"size": len(resp_body), "mimeType": header(f.resp_headers, "content-type") or "x-unknown"}
        if resp_body:
            try:
                content["text"] = resp_body.decode("utf-8")
            except UnicodeDecodeError:
                content["text"] = base64.b64encode(resp_body).decode()
                content["encoding"] = "base64"
        t = f.timings
        entry = {
            "startedDateTime": datetime.datetime.fromtimestamp(f.start / 1000, datetime.timezone.utc).isoformat()
                                .replace("+00:00", "Z"),
            "time": (f.end - f.start) if f.end else 0,
            "request": {"method": f.method, "url": f.url, "httpVersion": f.version,
                        "cookies": cookies(f.req_headers, "cookie"), "headers": hdrs(f.req_headers),
                        "queryString": [{"name": k, "value": v} for k, v in parse_qsl(u.query, keep_blank_values=True)],
                        "headersSize": -1, "bodySize": f.req_size},
            "response": {"status": f.status, "statusText": f.reason, "httpVersion": f.resp_version,
                         "cookies": cookies(f.resp_headers, "set-cookie"), "headers": hdrs(f.resp_headers),
                         "content": content, "redirectURL": header(f.resp_headers, "location"),
                         "headersSize": -1, "bodySize": f.resp_size},
            "cache": {},
            "timings": {"blocked": -1, "dns": -1, "connect": t.get("connect", -1), "ssl": t.get("ssl", -1),
                        "send": t.get("send", 0), "wait": t.get("wait", 0), "receive": t.get("receive", 0)},
            "comment": " ".join(f.tags + ([f.error] if f.error else [])),
        }
        if f.server_ip:
            entry["serverIPAddress"] = f.server_ip
        if f.req_size or f.method in ("POST", "PUT", "PATCH"):
            try:
                text = req_body.decode("utf-8")
            except UnicodeDecodeError:
                text = base64.b64encode(req_body).decode()
            pd = {"mimeType": header(f.req_headers, "content-type"), "text": text}
            if "x-www-form-urlencoded" in pd["mimeType"]:
                pd["params"] = [{"name": k, "value": v} for k, v in parse_qsl(text, keep_blank_values=True)]
            entry["request"]["postData"] = pd
        entries.append(entry)
    return {"log": {"version": "1.2", "creator": {"name": "proxy-explorer", "version": VERSION},
                    "pages": [], "entries": entries}}


# ── Throttled I/O ──

class Pace:
    """Bandwidth limit for one direction (KiB/s, 0 = none)."""

    def __init__(self, kbps):
        self.rate = kbps * 1024
        self.t0 = time.monotonic()
        self.sent = 0

    def wait(self, n):
        if not self.rate:
            return
        self.sent += n
        ahead = self.sent / self.rate - (time.monotonic() - self.t0)
        if ahead > 0:
            time.sleep(ahead)


def write_paced(wfile, data, pace):
    if not pace or not pace.rate:
        wfile.write(data)
        return
    step = max(512, int(pace.rate / 20))
    for i in range(0, len(data), step):
        chunk = data[i:i + step]
        wfile.write(chunk)
        wfile.flush()
        pace.wait(len(chunk))


# ── The proxy ──

class Abort(Exception):
    pass


def read_head(rfile):
    """Request or status line + headers; None at EOF."""
    line = rfile.readline(MAX_HEAD + 1)
    while line in (b"\r\n", b"\n"):
        line = rfile.readline(MAX_HEAD + 1)
    if not line:
        return None
    if len(line) > MAX_HEAD:
        raise Abort("request line too long")
    headers, total = [], 0
    while True:
        h = rfile.readline(MAX_HEAD + 1)
        total += len(h)
        if total > MAX_HEAD or len(headers) > 200:
            raise Abort("headers too long")
        if h in (b"\r\n", b"\n", b""):
            break
        if h[:1] in (b" ", b"\t") and headers:
            headers[-1][1] += " " + h.decode("latin-1").strip()
            continue
        k, _, v = h.decode("latin-1").partition(":")
        headers.append([k.strip(), v.strip()])
    return line.decode("latin-1").rstrip("\r\n"), headers


def read_body(rfile, headers, limit=512 * 1024 * 1024):
    te = header(headers, "transfer-encoding").lower()
    if "chunked" in te:
        out = bytearray()
        while True:
            size_line = rfile.readline(1024)
            if not size_line:
                raise Abort("chunked body cut")
            size = int(size_line.split(b";")[0].strip() or b"0", 16)
            if size == 0:
                while rfile.readline(MAX_HEAD) not in (b"\r\n", b"\n", b""):
                    pass
                return bytes(out)
            out += rfile.read(size)
            rfile.readline(4)
            if len(out) > limit:
                raise Abort("body too large")
    n = header(headers, "content-length")
    if n:
        n = int(n)
        if n > limit:
            raise Abort("body too large")
        data = rfile.read(n)
        if len(data) < n:
            raise Abort("body cut")
        return data
    return b""


def clean_headers(headers):
    drop = set(HOP)
    for k, v in headers:
        if k.lower() == "connection":
            drop |= {t.strip().lower() for t in v.split(",")}
    return [[k, v] for k, v in headers if k.lower() not in drop]


def set_header(headers, name, value):
    out = [[k, v] for k, v in headers if k.lower() != name.lower()]
    if value is not None:
        out.append([name, value])
    return out


def split_target(target, default_scheme, default_host, default_port):
    """absolute-form or origin-form → scheme, host, port, path."""
    if "://" in target:
        u = urlsplit(target)
        scheme = u.scheme.lower()
        if scheme not in ("http", "https") or not u.hostname:
            raise Abort(f"unsupported URL: {target[:200]}")
        port = u.port or (443 if scheme == "https" else 80)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        return scheme, u.hostname, port, path
    if default_host is None:
        raise Abort("not a proxy request")
    return default_scheme, default_host, default_port, target or "/"


def host_port(scheme, host, port):
    h = f"[{host}]" if ":" in host else host
    return h if port == (443 if scheme == "https" else 80) else f"{h}:{port}"


class Proxy:
    def __init__(self, cfg, settings, store, ca):
        self.cfg = cfg
        self.settings = settings
        self.store = store
        self.ca = ca
        self.upstream_ctx = ssl.create_default_context(cafile=cfg["upstream_ca"]) if cfg["upstream_ca"] else ssl.create_default_context()
        if cfg["upstream_ca"]:
            self.upstream_ctx.load_default_certs()
        if self.upstream_ctx.cert_store_stats().get("x509_ca", 0) == 0:
            try:
                import certifi
                self.upstream_ctx.load_verify_locations(certifi.where())
            except ImportError:
                pass
        if cfg["insecure"]:
            self.upstream_ctx.check_hostname = False
            self.upstream_ctx.verify_mode = ssl.CERT_NONE
        self.self_ports = {cfg["port"], cfg["api_port"]}

    def is_self(self, host, port):
        if port not in self.self_ports:
            return False
        try:
            return any(ipaddress.ip_address(a[4][0]).is_loopback for a in socket.getaddrinfo(host, port))
        except (OSError, ValueError):
            return host in ("localhost",)

    # one client connection
    def serve(self, conn, addr):
        conn.settimeout(120)
        rfile = conn.makefile("rb", buffering=65536)
        wfile = conn.makefile("wb", buffering=0)
        try:
            head = read_head(rfile)
            if not head:
                return
            line, headers = head
            parts = line.split(" ")
            if len(parts) != 3 or not parts[2].startswith("HTTP/"):
                return self.plain_error(wfile, 400, "Bad request line")
            method = parts[0].upper()
            if method == "CONNECT":
                return self.connect(conn, rfile, wfile, parts[1], headers, addr)
            if "://" not in parts[1]:
                return self.plain_error(wfile, 400, "This is a proxy: send absolute-form requests (curl --proxy …)")
            self.http_loop(conn, rfile, wfile, (line, headers), "http", None, None, addr)
        except (Abort, OSError, ssl.SSLError, ValueError):
            pass
        finally:
            for f in (rfile, wfile):
                try:
                    f.close()
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass

    def plain_error(self, wfile, code, msg):
        body = (msg + "\n").encode()
        wfile.write(f"HTTP/1.1 {code} {http.client.responses.get(code, '')}\r\nContent-Type: text/plain; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\nX-Proxy-Explorer: error\r\n\r\n".encode() + body)

    def connect(self, conn, rfile, wfile, target, headers, addr):
        m = re.match(r"^\[?([^\]]+?)\]?:(\d+)$", target)
        if not m:
            return self.plain_error(wfile, 400, "CONNECT host:port expected")
        host, port = m.group(1), int(m.group(2))
        if self.is_self(host, port):
            return self.plain_error(wfile, 403, "The proxy does not relay to its own ports")
        capture = self.settings.capture
        passthrough = host_in(host, self.settings.passthrough)
        if not capture or passthrough or not self.ca:
            return self.tunnel(conn, rfile, wfile, host, port, addr, record=capture,
                               why="passthrough" if passthrough else ("no-cryptography" if capture and not self.ca else ""))
        wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        try:
            tls = self.ca.context(host).wrap_socket(conn, server_side=True)
        except (ssl.SSLError, OSError) as e:
            return self.tls_refused(host, port, addr, e)
        name = getattr(tls, "sni_name", None) or host
        trf = tls.makefile("rb", buffering=65536)
        twf = tls.makefile("wb", buffering=0)
        try:
            cipher = tls.cipher()
            seen = []
            try:
                self.http_loop(tls, trf, twf, None, "https", name, port, addr,
                               tls_info=f"{tls.version()} {cipher[0] if cipher else ''}", seen=seen)
            except (ssl.SSLError, OSError) as e:
                # TLS 1.3: the client checks our certificate after the handshake and sends its alert then
                if not seen:
                    self.tls_refused(name, port, addr, e)
                return
            if not seen:  # or it just hangs up
                self.tls_refused(name, port, addr, "closed without sending a request")
        finally:
            for f in (trf, twf):
                try:
                    f.close()
                except OSError:
                    pass
            try:
                tls.close()
            except OSError:
                pass

    def tls_refused(self, host, port, addr, e):
        f = self.store.new()
        f.method, f.scheme, f.host, f.port = "CONNECT", "https", host, port
        f.url = f"https://{host_port('https', host, port)}"
        f.client = f"{addr[0]}:{addr[1]}"
        f.state, f.end = "error", now_ms()
        f.error = (f"the client refused the proxy's certificate? ({getattr(e, 'reason', None) or e}): trust the local CA, "
                   f"or add {host} to the passthrough list (certificate pinning)")
        f.tags.append("tls-refused")
        self.store.touch(f)

    def tunnel(self, conn, rfile, wfile, host, port, addr, record, why):
        t0 = now_ms()
        try:
            up = socket.create_connection((host, port), timeout=15)
        except OSError as e:
            return self.plain_error(wfile, 502, f"cannot reach {host}:{port}: {e}")
        wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        f = None
        if record:
            f = self.store.new()
            f.method, f.scheme, f.host, f.port, f.state = "CONNECT", "https", host, port, "tunnel"
            f.url = f"https://{host_port('https', host, port)}"
            f.client = f"{addr[0]}:{addr[1]}"
            f.tags.append(why or "tunnel")
            f.timings = {"connect": now_ms() - t0}
            try:
                f.server_ip = up.getpeername()[0]
            except OSError:
                pass
            self.store.touch(f)
        # bytes the client sent along with the CONNECT, already in our buffer (without waiting for more)
        conn.setblocking(False)
        try:
            pending = rfile.peek()
        except (BlockingIOError, ssl.SSLWantReadError, OSError):
            pending = b""
        conn.setblocking(True)
        if pending:
            up.sendall(rfile.read(len(pending)))
            if f:
                f.req_size += len(pending)
        conn.settimeout(None)
        up.settimeout(None)
        socks = [conn, up]
        try:
            while True:
                r, _, _ = select.select(socks, [], [], 300)
                if not r:
                    break
                done = False
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        done = True
                        break
                    (up if s is conn else conn).sendall(data)
                    if f:
                        if s is conn:
                            f.req_size += len(data)
                        else:
                            f.resp_size += len(data)
                if done:
                    break
        except OSError:
            pass
        finally:
            up.close()
            if f:
                f.end = now_ms()
                self.store.touch(f)

    def http_loop(self, sock, rfile, wfile, first, scheme, host, port, addr, tls_info="", seen=None):
        pool = {}
        try:
            while True:
                head = first or read_head(rfile)
                first = None
                if not head:
                    return
                if seen is not None:
                    seen.append(1)
                line, headers = head
                parts = line.split(" ")
                if len(parts) != 3:
                    return self.plain_error(wfile, 400, "Bad request line")
                method, target, version = parts[0].upper(), parts[1], parts[2]
                if method == "CONNECT":
                    return self.plain_error(wfile, 400, "CONNECT inside a tunnel")
                if scheme == "https" and "://" not in target:
                    h = header(headers, "host") or host
                    hm = re.match(r"^\[?([^\]]+?)\]?(?::(\d+))?$", h)
                    req_host, req_port = (hm.group(1), int(hm.group(2) or port)) if hm else (host, port)
                    s, hh, pp, path = "https", req_host, req_port, target or "/"
                else:
                    s, hh, pp, path = split_target(target, scheme, host, port)
                if self.is_self(hh, pp):
                    return self.plain_error(wfile, 403, "The proxy does not relay to its own ports")
                body = read_body(rfile, headers)
                keep = self.exchange(sock, wfile, method, s, hh, pp, path, version, headers, body, addr, tls_info, pool)
                if not keep:
                    return
        finally:
            for c in pool.values():
                try:
                    c.close()
                except OSError:
                    pass

    def exchange(self, sock, wfile, method, scheme, host, port, path, version, headers, body, addr, tls_info, pool):
        """Relays one request; returns whether the client connection can be kept."""
        client_keep = (version == "HTTP/1.1" and "close" not in header(headers, "connection").lower()) or \
                      (version == "HTTP/1.0" and "keep-alive" in header(headers, "connection").lower())
        capture = self.settings.capture
        upgrade = header(headers, "upgrade")
        f = None
        if capture:
            f = self.store.new()
            f.method, f.scheme, f.host, f.port, f.path, f.version = method, scheme, host, port, path, version
            f.url = f"{scheme}://{host_port(scheme, host, port)}{path}"
            f.req_headers = clean_headers(headers) if not upgrade else [list(h) for h in headers]
            f.req_body = self.store.clip(body)
            f.req_size = len(body)
            f.client = f"{addr[0]}:{addr[1]}"
            f.tls = tls_info
            self.store.touch(f)
        if upgrade:
            return self.upgrade(sock, wfile, f, method, scheme, host, port, path, version, headers, body)
        req = {"method": method, "url": f"{scheme}://{host_port(scheme, host, port)}{path}",
               "headers": clean_headers(headers), "body": body}
        try:
            resp = self.run(f, req, pool, wfile, client_keep) if f else self.relay_plain(req, pool, wfile, client_keep)
        except Abort as e:
            if f:
                f.state, f.error, f.end = "error", str(e), now_ms()
                self.store.touch(f)
            self.plain_error(wfile, 502, f"proxy: {e}")
            return False
        return resp

    # capture off: plain relay, nothing recorded, no rules
    def relay_plain(self, req, pool, wfile, client_keep):
        resp, conn = self.send(req, pool)
        return self.stream_back(wfile, resp, conn, None, client_keep, req["method"], None)

    def send(self, req, pool, timings=None):
        u = urlsplit(req["url"])
        scheme, host = u.scheme, u.hostname
        port = u.port or (443 if scheme == "https" else 80)
        if self.is_self(host, port):
            raise Abort("the proxy does not relay to its own ports")
        key = (scheme, host, port)
        conn = pool.get(key)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        headers = set_header(req["headers"], "Host", host_port(scheme, host, port))
        if req["body"] or req["method"] in ("POST", "PUT", "PATCH"):
            headers = set_header(headers, "Content-Length", str(len(req["body"])))
        else:
            headers = set_header(headers, "Content-Length", None)
        for attempt in (0, 1):
            fresh = conn is None
            if fresh:
                t = time.monotonic()
                if scheme == "https":
                    conn = http.client.HTTPSConnection(host, port, timeout=60, context=self.upstream_ctx)
                else:
                    conn = http.client.HTTPConnection(host, port, timeout=60)
                try:
                    conn.connect()
                except ssl.SSLCertVerificationError as e:
                    raise Abort(f"upstream certificate of {host} not trusted: {e.verify_message} "
                                f"(--upstream-ca FILE or --insecure-upstream for a dev server)")
                except (OSError, ssl.SSLError) as e:
                    raise Abort(f"cannot reach {host}:{port}: {e}")
                if timings is not None:
                    timings["connect"] = int((time.monotonic() - t) * 1000)
                pool[key] = conn
            try:
                t = time.monotonic()
                conn.putrequest(req["method"], path, skip_host=True, skip_accept_encoding=True)
                for k, v in headers:
                    conn.putheader(k, v)
                conn.endheaders(req["body"] or None)
                if timings is not None:
                    timings["send"] = int((time.monotonic() - t) * 1000)
                    t = time.monotonic()
                resp = conn.getresponse()
                if timings is not None:
                    timings["wait"] = int((time.monotonic() - t) * 1000)
                return resp, conn
            except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError, http.client.CannotSendRequest,
                    http.client.BadStatusLine) as e:
                conn.close()
                pool.pop(key, None)
                conn = None
                if not fresh and attempt == 0:
                    continue
                raise Abort(f"{host}:{port} closed the connection: {e}")
            except (OSError, ssl.SSLError) as e:
                conn.close()
                pool.pop(key, None)
                raise Abort(f"{host}:{port}: {e}")

    def stream_back(self, wfile, resp, conn, f, client_keep, method, pace):
        """Streams the upstream response to the client, recording what it can."""
        status, reason = resp.status, resp.reason
        headers = [[k, v] for k, v in resp.getheaders()]
        out = clean_headers(headers)
        length = header(headers, "content-length")
        chunked = "chunked" in header(headers, "transfer-encoding").lower()
        no_body = method == "HEAD" or status in (204, 304) or 100 <= status < 200
        keep = client_keep
        if not no_body and not length:
            if client_keep:
                out.append(["Transfer-Encoding", "chunked"])
            else:
                keep = False
        out.append(["Connection", "keep-alive" if keep else "close"])
        t = time.monotonic()
        wfile.write(self.status_head(status, reason, out))
        stored = bytearray()
        size = 0
        try:
            if not no_body:
                while True:
                    chunk = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
                    if not chunk:
                        break
                    size += len(chunk)
                    if f is not None and len(stored) < self.store.max_body:
                        stored += chunk[:self.store.max_body - len(stored)]
                    data = chunk if length or not client_keep else b"%x\r\n%s\r\n" % (len(chunk), chunk)
                    write_paced(wfile, data, pace)
                if not length and client_keep:
                    wfile.write(b"0\r\n\r\n")
        except (OSError, http.client.HTTPException) as e:
            if f is not None:
                f.error = f"cut: {e}"
            keep = False
            conn.close()
        if resp.will_close:
            conn.close()
        if f is not None:
            f.status, f.reason = status, reason
            f.resp_version = "HTTP/1.1" if resp.version == 11 else "HTTP/1.0"
            f.resp_headers = headers
            f.resp_body = bytes(stored)
            f.resp_size = size
            f.timings["receive"] = int((time.monotonic() - t) * 1000)
        return keep

    @staticmethod
    def status_head(status, reason, headers):
        lines = [f"HTTP/1.1 {status} {reason}"] + [f"{k}: {v}" for k, v in headers]
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")

    def pause(self, f, phase, timeout=BREAK_TIMEOUT):
        f.state = f"paused-{phase}"
        f.event = threading.Event()
        f.decision = None
        if "breakpoint" not in f.tags:
            f.tags.append("breakpoint")
        self.store.touch(f)
        log(f"⏸  {phase} paused: {f.method} {f.url[:120]}  (resume it in the page)")
        if not f.event.wait(timeout):
            f.decision = {"action": "continue"}
            f.tags.append("timeout")
        d = f.decision or {"action": "continue"}
        f.event = None
        f.state = "pending"
        self.store.touch(f)
        return d

    def run(self, f, req, pool, wfile, client_keep):
        """Capture on: rules, breakpoints, recording."""
        s = self.settings
        th = dict(s.throttle)
        pace_up = Pace(th["upKbps"]) if th["on"] else None
        pace_down = Pace(th["downKbps"]) if th["on"] else None
        # breakpoint on the request
        if s.breakpoint(req["url"], req["method"], "request"):
            d = self.pause(f, "request")
            if d["action"] == "abort":
                f.state, f.error, f.end = "error", "aborted at the breakpoint", now_ms()
                self.store.touch(f)
                self.plain_error(wfile, 502, "proxy: request aborted at a breakpoint")
                return False
            if d.get("edit"):
                req = apply_request_edit(req, d["edit"])
                f.method, f.url = req["method"], req["url"]
                u = urlsplit(req["url"])
                f.scheme, f.host = u.scheme, u.hostname
                f.port = u.port or (443 if u.scheme == "https" else 80)
                f.path = (u.path or "/") + (f"?{u.query}" if u.query else "")
                f.req_headers, f.req_body, f.req_size = req["headers"], self.store.clip(req["body"]), len(req["body"])
                f.tags.append("edited")
        # map local / remote
        m = s.mapping(req["url"])
        if m and m["type"] == "local":
            return self.map_local(f, m, wfile, client_keep, pace_down, req["method"])
        if m and m["type"] == "remote":
            target = remote_url(m["match"], m["target"], req["url"])
            req = dict(req, url=target)
            f.tags.append(f"mapped → {target[:200]}")
        if th["on"] and th["latencyMs"]:
            time.sleep(th["latencyMs"] / 1000)
            f.tags.append("throttled")
        elif th["on"] and (th["downKbps"] or th["upKbps"]):
            f.tags.append("throttled")
        if pace_up and req["body"]:
            pace_up.wait(len(req["body"]))
        resp, conn = self.send(req, pool, f.timings)
        try:
            f.server_ip = conn.sock.getpeername()[0]
        except (OSError, AttributeError):
            pass
        if s.breakpoint(req["url"], req["method"], "response"):
            return self.response_break(f, resp, conn, wfile, client_keep, pace_down, req["method"])
        keep = self.stream_back(wfile, resp, conn, f, client_keep, req["method"], pace_down)
        f.state = "done" if not f.error else "error"
        f.end = now_ms()
        self.store.touch(f)
        return keep

    def response_break(self, f, resp, conn, wfile, client_keep, pace, method):
        t = time.monotonic()
        body = resp.read() if method != "HEAD" else b""
        if resp.will_close:
            conn.close()
        f.status, f.reason = resp.status, resp.reason
        f.resp_headers = [[k, v] for k, v in resp.getheaders()]
        f.resp_body, f.resp_size = self.store.clip(body), len(body)
        f.timings["receive"] = int((time.monotonic() - t) * 1000)
        d = self.pause(f, "response")
        if d["action"] == "abort":
            f.state, f.error, f.end = "error", "response dropped at the breakpoint", now_ms()
            self.store.touch(f)
            self.plain_error(wfile, 502, "proxy: response dropped at a breakpoint")
            return False
        status, reason, headers = f.status, f.reason, f.resp_headers
        if d.get("edit"):
            e = d["edit"]
            status = int(e.get("status") or status)
            reason = str(e.get("reason") or http.client.responses.get(status, reason))
            if "headers" in e:
                headers = [[str(k), str(v)] for k, v in e["headers"]]
            if "body" in e or "bodyBase64" in e:
                body = base64.b64decode(e["bodyBase64"]) if "bodyBase64" in e else str(e["body"]).encode()
                headers = set_header(headers, "Content-Encoding", None)
            f.status, f.reason, f.resp_headers = status, reason, headers
            f.resp_body, f.resp_size = self.store.clip(body), len(body)
            f.tags.append("edited")
        return self.send_whole(wfile, f, status, reason, headers, body, client_keep, pace, method)

    def send_whole(self, wfile, f, status, reason, headers, body, client_keep, pace, method):
        out = clean_headers(headers)
        out = set_header(out, "Content-Length", None if method == "HEAD" and not body else str(len(body)))
        out.append(["Connection", "keep-alive" if client_keep else "close"])
        wfile.write(self.status_head(status, reason, out))
        if method != "HEAD":
            write_paced(wfile, body, pace)
        f.state, f.end = "done", now_ms()
        self.store.touch(f)
        return client_keep

    def map_local(self, f, m, wfile, client_keep, pace, method):
        body = m.get("body", "").encode()
        if m.get("file"):
            path = os.path.join(self.cfg["map_dir"], m["file"])
            real = os.path.realpath(path)
            if not real.startswith(os.path.realpath(self.cfg["map_dir"]) + os.sep) or not os.path.isfile(real):
                f.state, f.error, f.end = "error", f"map local: no file {m['file']} in {self.cfg['map_dir']}", now_ms()
                self.store.touch(f)
                self.plain_error(wfile, 502, f"proxy: map local file {m['file']} not found in {self.cfg['map_dir']}")
                return False
            with open(real, "rb") as fh:
                body = fh.read(256 * 1024 * 1024)
        status = m.get("status", 200)
        headers = [["Content-Type", m.get("contentType") or "text/plain; charset=utf-8"], ["X-Proxy-Explorer", "map-local"],
                   ["Date", time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime())]]
        f.status, f.reason = status, http.client.responses.get(status, "")
        f.resp_headers, f.resp_body, f.resp_size = headers, self.store.clip(body), len(body)
        f.tags.append("map-local")
        return self.send_whole(wfile, f, status, f.reason, headers, body, client_keep, pace, method)

    def upgrade(self, client, wfile, f, method, scheme, host, port, path, version, headers, body):
        """WebSocket and other upgrades: relayed as raw bytes after the 101, sizes counted."""
        t0 = now_ms()
        try:
            up = socket.create_connection((host, port), timeout=15)
            if scheme == "https":
                up = self.upstream_ctx.wrap_socket(up, server_hostname=host)
        except (OSError, ssl.SSLError) as e:
            if f:
                f.state, f.error, f.end = "error", f"cannot reach {host}:{port}: {e}", now_ms()
                self.store.touch(f)
            self.plain_error(wfile, 502, f"proxy: cannot reach {host}:{port}")
            return False
        hs = [h for h in headers if h[0].lower() not in ("proxy-connection", "proxy-authorization")]
        hs = set_header(hs, "Host", host_port(scheme, host, port))
        up.sendall(f"{method} {path} {version}\r\n".encode() + "".join(f"{k}: {v}\r\n" for k, v in hs).encode("latin-1")
                   + b"\r\n" + body)
        urf = up.makefile("rb", buffering=0)
        try:
            head = read_head(urf)
        except Abort:
            head = None
        if not head:
            up.close()
            self.plain_error(wfile, 502, "proxy: no answer to the upgrade")
            return False
        status_line, rh = head
        sp = status_line.split(" ", 2)
        status = int(sp[1]) if len(sp) > 1 and sp[1].isdigit() else 502
        wfile.write((status_line + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in rh) + "\r\n").encode("latin-1", "replace"))
        if f:
            f.status, f.reason, f.resp_headers = status, sp[2] if len(sp) > 2 else "", rh
            f.tags.append("websocket" if "websocket" in header(headers, "upgrade").lower() else "upgrade")
            f.timings = {"wait": now_ms() - t0}
            self.store.touch(f)
        if status != 101:
            up.close()
            if f:
                f.state, f.end = "done", now_ms()
                self.store.touch(f)
            return False
        socks = [client, up]
        client.settimeout(None)
        up.settimeout(None)
        try:
            while True:
                r, _, _ = select.select(socks, [], [], 600)
                if not r:
                    break
                stop = False
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        stop = True
                        break
                    (up if s is client else client).sendall(data)
                    if f:
                        if s is client:
                            f.req_size += len(data)
                        else:
                            f.resp_size += len(data)
                if stop:
                    break
        except OSError:
            pass
        up.close()
        if f:
            f.state, f.end = "done", now_ms()
            self.store.touch(f)
        return False


def remote_url(match, target, url):
    """Map remote: a prefix pattern swaps the matched prefix for the target (like a rewrite rule); a glob keeps the
    request's path and query on the target's server."""
    m = match.strip()
    if "*" not in m and "?" not in m:
        bare = url.split("://", 1)[-1]
        if "://" in m and url.startswith(m):
            return target + url[len(m):]
        if bare.startswith(m):
            return target + bare[len(m):]
    u = urlsplit(url)
    return target.rstrip("/") + (u.path or "/") + (f"?{u.query}" if u.query else "")


def apply_request_edit(req, e):
    req = dict(req)
    if e.get("method"):
        req["method"] = str(e["method"]).upper()[:16]
    if e.get("url"):
        u = str(e["url"])
        if not re.match(r"^https?://[^/\s]+", u):
            raise Abort(f"edited URL is not http(s): {u[:200]}")
        req["url"] = u
    if "headers" in e:
        req["headers"] = clean_headers([[str(k), str(v)] for k, v in e["headers"]])
    if "bodyBase64" in e:
        req["body"] = base64.b64decode(e["bodyBase64"])
    elif "body" in e:
        req["body"] = str(e["body"]).encode()
    if "body" in e or "bodyBase64" in e:
        req["headers"] = set_header(req["headers"], "Content-Encoding", None)
    return req


class NullWriter:
    """The client side of a replay: nobody waits for the bytes."""

    def write(self, data):
        return len(data)

    def flush(self):
        pass


def replay(proxy, src, edit):
    if src.req_size > len(src.req_body):
        raise ValueError("the original body was cut at --max-body: it cannot be replayed as is")
    f = proxy.store.new()
    f.method, f.url, f.version = src.method, src.url, "HTTP/1.1"
    f.scheme, f.host, f.port, f.path = src.scheme, src.host, src.port, src.path
    f.req_headers, f.req_body, f.req_size = [list(h) for h in src.req_headers], src.req_body, src.req_size
    f.client = "replay"
    f.tags.append(f"replay of #{src.id}")
    req = {"method": src.method, "url": src.url, "headers": [list(h) for h in src.req_headers], "body": src.req_body}
    if edit:
        req = apply_request_edit(req, edit)
        u = urlsplit(req["url"])
        f.method, f.url, f.scheme, f.host = req["method"], req["url"], u.scheme, u.hostname
        f.port = u.port or (443 if u.scheme == "https" else 80)
        f.path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        f.req_headers, f.req_body, f.req_size = req["headers"], proxy.store.clip(req["body"]), len(req["body"])
        f.tags.append("edited")
    proxy.store.touch(f)

    def go():
        pool = {}
        try:
            proxy.run(f, req, pool, NullWriter(), True)
        except Abort as e:
            f.state, f.error, f.end = "error", str(e), now_ms()
            proxy.store.touch(f)
        finally:
            for c in pool.values():
                c.close()
    threading.Thread(target=go, daemon=True).start()
    return f


class ProxyServer(ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128


def make_proxy_handler(proxy):
    class H(StreamRequestHandler):
        def setup(self):
            pass

        def handle(self):
            proxy.serve(self.request, self.client_address)

        def finish(self):
            pass
    return H


# ── Control API for the page ──

def make_api(cfg, settings, store, proxy, ca):
    class Handler(BaseHTTPRequestHandler):
        server_version = "proxy-bridge/" + VERSION
        protocol_version = "HTTP/1.0"

        def log_message(self, fmt, *a):
            pass

        def origin_ok(self):
            return self.headers.get("Origin") in cfg["origins"]

        def host_ok(self):
            return self.headers.get("Host", "") in cfg["hosts"]

        def token_ok(self):
            auth = self.headers.get("Authorization", "")
            return hmac.compare_digest(auth.encode(), ("Bearer " + cfg["token"]).encode())

        def reply(self, code, obj, ctype="application/json"):
            body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
            self.send_response(code)
            if self.origin_ok():
                self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                self.send_header("Vary", "Origin")
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def fail(self, code, msg):
            self.reply(code, {"status": "Failure", "code": code, "message": msg})

        def guard(self):
            if not self.host_ok():
                self.fail(403, "host not allowed")
            elif not self.origin_ok():
                self.fail(403, "origin not allowed (start the bridge with --origin for another page)")
            elif not self.token_ok():
                self.fail(401, "bad or missing bridge token")
            else:
                return True
            return False

        def do_OPTIONS(self):
            if not (self.host_ok() and self.origin_ok()):
                return self.fail(403, "origin not allowed")
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Accept, Content-Type")
            self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Access-Control-Max-Age", "600")
            self.end_headers()

        def info(self):
            d = {"version": VERSION, "proxy": f"127.0.0.1:{cfg['port']}", "settings": settings.snapshot(),
                 "decrypt": bool(ca), "mapDir": cfg["map_dir"], "maxFlows": store.max_flows, "maxBody": store.max_body,
                 "insecureUpstream": cfg["insecure"], "epoch": store.epoch}
            if ca:
                d["ca"] = {"name": ca.name, "sha256": ca.sha256, "sha1": ca.sha1, "path": ca.cert_path,
                           "keyPath": ca.key_path, "notAfter": ca.not_after, "dir": ca.dir}
            return d

        def do_GET(self):
            if not self.guard():
                return
            u = urlsplit(self.path)
            q = dict(parse_qsl(u.query))
            if u.path == "/bridge":
                return self.reply(200, self.info())
            if u.path == "/flows":
                since = int(q.get("since") or 0) if q.get("epoch") == store.epoch else 0
                items = [summary(f) for f in store.all() if f.seq > since]
                return self.reply(200, {"epoch": store.epoch, "seq": store.seq, "full": since == 0,
                                        "capture": settings.capture, "flows": items})
            if u.path == "/flow":
                f = store.get(int(q.get("id") or 0))
                return self.reply(200, detail(f, store)) if f else self.fail(404, "no such flow (cleared or dropped)")
            if u.path == "/har":
                ids = {int(i) for i in q.get("ids", "").split(",") if i.isdigit()}
                flows = [f for f in store.all() if not ids or f.id in ids]
                return self.reply(200, har(flows, q.get("redact") == "1"))
            if u.path == "/ca.pem":
                if not ca:
                    return self.fail(404, "no certificate authority (the cryptography package is missing)")
                return self.reply(200, ca.pem, "application/x-pem-file")
            self.fail(404, "unknown path")

        def do_POST(self):
            if not self.guard():
                return
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_API_BODY:
                return self.fail(413, "body too large")
            try:
                d = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(d, dict):
                    raise ValueError("a JSON object is expected")
            except ValueError as e:
                return self.fail(400, f"bad JSON: {e}")
            path = urlsplit(self.path).path
            try:
                if path == "/capture":
                    with settings.lock:
                        settings.capture = bool(d.get("on"))
                    log(f"capture {'ON: exchanges are recorded' + (' and HTTPS decrypted' if ca else '') if settings.capture else 'OFF'}")
                    return self.reply(200, self.info())
                if path == "/settings":
                    settings.update(d, cfg["map_dir"])
                    return self.reply(200, self.info())
                if path == "/clear":
                    store.clear()
                    return self.reply(200, {"epoch": store.epoch})
                if path == "/resume":
                    f = store.get(int(d.get("id") or 0))
                    if not f or not f.event:
                        return self.fail(404, "this exchange is not paused any more")
                    action = d.get("action", "continue")
                    if action not in ("continue", "abort"):
                        return self.fail(400, "action: continue or abort")
                    f.decision = {"action": action, "edit": d.get("edit")}
                    f.event.set()
                    return self.reply(200, {"ok": True})
                if path == "/replay":
                    src = store.get(int(d.get("id") or 0))
                    if not src or not src.method or src.method == "CONNECT":
                        return self.fail(404, "no such request")
                    if not settings.capture:
                        return self.fail(409, "turn the capture on to replay")
                    f = replay(proxy, src, d.get("edit"))
                    log(f"↻  replay #{src.id} → #{f.id} {f.method} {f.url[:120]}")
                    return self.reply(200, {"id": f.id})
            except (ValueError, TypeError, KeyError, Abort) as e:
                return self.fail(400, str(e))
            self.fail(404, "unknown path")
    return Handler


def main():
    # A pipe (desktop app, CI) gets each line at once; a Windows console or pipe may use a code page
    # without ✓, ✗ or —: never crash on a character
    sys.stdout.reconfigure(line_buffering=True, errors="replace")
    sys.stderr.reconfigure(errors="replace")
    p = argparse.ArgumentParser(description="Local HTTP(S) debugging proxy for " + PAGE)
    p.add_argument("--port", type=int, default=8888, help="proxy port on 127.0.0.1 (default 8888)")
    p.add_argument("--api-port", type=int, default=8798, help="control API port for the page (default 8798)")
    p.add_argument("--capture", action="store_true", help="record from the start (default: off until the page turns it on)")
    p.add_argument("--passthrough", action="append", default=[], metavar="HOST",
                   help="host (or *.domain) tunneled without decryption; repeatable")
    p.add_argument("--dir", default=os.path.join(os.path.expanduser("~"), ".config", "proxy-explorer"),
                   help="folder of the local CA and of map-local files (default ~/.config/proxy-explorer)")
    p.add_argument("--origin", action="append", default=[], help="extra allowed page origin, e.g. http://localhost:4321")
    p.add_argument("--no-default-origin", action="store_true", help="do not allow https://duvoux.net")
    p.add_argument("--max-flows", type=int, default=1000, help="exchanges kept in memory (default 1000)")
    p.add_argument("--max-body", type=int, default=2 * 1024 * 1024, help="bytes of each body kept (default 2 MiB)")
    p.add_argument("--upstream-ca", help="PEM file of extra CAs to trust for upstream servers")
    p.add_argument("--insecure-upstream", action="store_true", help="do not verify upstream certificates (dev servers)")
    p.add_argument("--exit-on-stdin-eof", action="store_true",
                   help="stop when standard input closes (used by the desktop app, so the bridge never outlives it)")
    p.add_argument("--remove-ca", action="store_true", help="delete the local CA (ca.pem, ca-key.pem) and exit")
    args = p.parse_args()
    folder = os.path.abspath(args.dir)
    if args.remove_ca:
        return remove_ca(folder)
    stoppers = []  # filled once the API server exists
    if args.exit_on_stdin_eof:  # the app holds our stdin: when it quits or crashes, so do we
        def watch():
            try:
                while sys.stdin.buffer.read(4096):
                    pass
            except (OSError, ValueError):
                pass
            for f in stoppers:  # normal stop, so the ephemeral leaf-key folder is deleted
                threading.Thread(target=f, daemon=True).start()
            time.sleep(5)
            os._exit(0)
        threading.Thread(target=watch, daemon=True).start()
    ca = None
    if HAVE_CRYPTO:
        ca = CA(folder)
    map_dir = os.path.join(folder, "map")
    os.makedirs(map_dir, mode=0o700, exist_ok=True)
    origins = ([] if args.no_default_origin else ["https://duvoux.net"]) + [o.rstrip("/") for o in args.origin]
    if not origins:
        sys.exit("no page allowed: give --origin with --no-default-origin")
    token = secrets.token_urlsafe(24)
    hosts = {f"127.0.0.1:{args.api_port}", f"localhost:{args.api_port}"}
    cfg = {"token": token, "origins": origins, "hosts": hosts, "port": args.port, "api_port": args.api_port,
           "map_dir": map_dir, "insecure": args.insecure_upstream, "upstream_ca": args.upstream_ca}
    settings = Settings(args.passthrough)
    settings.capture = args.capture
    store = Store(max(10, args.max_flows), max(0, args.max_body))
    proxy = Proxy(cfg, settings, store, ca)
    try:
        psrv = ProxyServer(("127.0.0.1", args.port), make_proxy_handler(proxy))
        api = ThreadingHTTPServer(("127.0.0.1", args.api_port), make_api(cfg, settings, store, proxy, ca))
    except OSError as e:
        sys.exit(f"cannot listen on 127.0.0.1:{args.port} / {args.api_port}: {e}")
    api.daemon_threads = True
    stoppers.append(api.shutdown)
    threading.Thread(target=psrv.serve_forever, daemon=True).start()
    print(f"proxy-bridge {VERSION}")
    print(f"Proxy:   http://127.0.0.1:{args.port}   (capture {'ON' if args.capture else 'OFF until you turn it on in the page'})")
    if ca:
        print(f"CA:      {ca.cert_path}  ({ca.name}, SHA-256 {ca.sha256[:23]}…)")
        print(f"         key {ca.key_path} (600) never leaves this machine; the bridge never installs the CA")
        print(f"Try:     curl --proxy http://127.0.0.1:{args.port} --cacert {ca.cert_path} https://example.com")
    else:
        print("CA:      none (pip3 install cryptography to decrypt HTTPS); HTTPS is only tunneled")
    if settings.passthrough:
        print(f"Passthrough (never decrypted): {', '.join(settings.passthrough)}")
    pages = [PAGE if o == "https://duvoux.net" else o + "/proxy" for o in origins]
    for i, page in enumerate(pages):
        print(f"{'Open:' if i == 0 else '  or:'} {page}#bridge=127.0.0.1:{args.api_port}&token={token}")
    print("Ctrl+C to stop. Captures stay in memory and are gone when it stops.")

    def stop(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)
    try:
        api.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        psrv.shutdown()
        if ca:
            ca.cleanup()
        print("\nstopped. If you set a system or browser proxy to 127.0.0.1:%d, turn it off; if you trusted the CA,"
              " see %s/securite to remove it." % (args.port, PAGE))


if __name__ == "__main__":
    main()
