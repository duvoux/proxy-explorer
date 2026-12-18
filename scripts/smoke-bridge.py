#!/usr/bin/env python3
"""Start test of the proxy bridge, run by the release workflow on every target before publishing.

    python3 scripts/smoke-bridge.py dist/proxy-bridge-macos-arm64        (a built binary)
    python3 scripts/smoke-bridge.py public/proxy/proxy-bridge.py         (the script, run with this Python)

It starts the bridge for real, with its certificate authority in a temporary folder (never
~/.config/proxy-explorer), reads the link it prints, then checks:
  - the control API: answers with the token, refuses without it, refuses another page's origin and another Host;
  - the proxy: refuses a request that is not a proxy request, relays a plain-HTTP request to a test server
    started by this script on 127.0.0.1 without recording it while capture is off, then records it once
    capture is turned on through the API (list, detail, HAR);
  - the certificate authority: key file mode 600, ca.pem served by the API, and an HTTPS request to a local
    test server decrypted with it (skipped when this Python lacks the cryptography package to make the test
    server's certificate).
Nothing leaves the machine: every server is on 127.0.0.1, and no system setting or trust store is touched.
"""
import datetime
import http.client
import http.server
import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

sys.stdout.reconfigure(errors="replace")  # the bridge prints ✓ and —, a Windows code page may lack them
BIN = os.path.abspath(sys.argv[1])
ORIGIN = "https://duvoux.net"
procs = []
TMP = tempfile.mkdtemp(prefix="proxy-smoke-")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


PROXY, API = free_port(), free_port()


def check(name, ok, detail=""):
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f": {str(detail)[:600]}" if detail and not ok else ""), flush=True)
    if not ok:
        raise SystemExit(1)


def api(path, token=None, origin=ORIGIN, body=None, host=None):
    headers = {"Host": host or f"127.0.0.1:{API}", "Origin": origin, "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"http://127.0.0.1:{API}{path}", data=data, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never through a system proxy
    try:
        with opener.open(req, timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


class Upstream(http.server.BaseHTTPRequestHandler):
    """The test server the proxied requests go to."""

    def do_GET(self):
        body = json.dumps({"path": self.path, "via": "smoke-upstream"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def serve(ctx=None):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    if ctx:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def through_proxy(url):
    """A plain-HTTP request in absolute form, sent to the proxy (as curl --proxy does)."""
    c = http.client.HTTPConnection("127.0.0.1", PROXY, timeout=30)
    try:
        c.request("GET", url)
        r = c.getresponse()
        return r.status, r.read().decode("utf-8", "replace")
    finally:
        c.close()


def test_server_cert():
    """A self-signed certificate for 127.0.0.1, for the HTTPS test server; None without cryptography."""
    try:
        import ipaddress
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
    except ImportError:
        return None
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "smoke upstream")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = os.path.join(TMP, "upstream.pem"), os.path.join(TMP, "upstream-key.pem")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return cert_path, key_path


def start_bridge(args):
    cmd = [sys.executable, BIN] if BIN.endswith(".py") else [BIN]
    p = subprocess.Popen([*cmd, "--port", str(PROXY), "--api-port", str(API), "--dir", os.path.join(TMP, "ca"), *args],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    procs.append(p)
    out, token = [], None
    found = threading.Event()

    def read():
        nonlocal token
        for line in p.stdout:
            out.append(line.rstrip())
            print("  | " + line.rstrip(), flush=True)
            m = re.search(r"#bridge=127\.0\.0\.1:\d+&token=([\w-]+)", line)
            if m and not token:
                token = m[1]
                found.set()
        found.set()

    threading.Thread(target=read, daemon=True).start()
    found.wait(120)
    hint = ("the bridge is running but its link never reached the pipe: its stdout must be line-buffered, "
            "or the desktop app waits for it forever\n") if not token and p.poll() is None else ""
    check("bridge printed its link with a token", bool(token), hint + "\n".join(out))
    return token


def main():
    plain = serve()
    plain_url = f"http://127.0.0.1:{plain.server_address[1]}/smoke?x=1"
    tls_files = test_server_cert()
    tls_srv = None
    args = []
    if tls_files:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*tls_files)
        tls_srv = serve(ctx)
        args += ["--upstream-ca", tls_files[0]]
    token = start_bridge(args)

    # control API
    code, body = api("/bridge", token)
    check("GET /bridge answers with the token", code == 200 and json.loads(body).get("proxy") == f"127.0.0.1:{PROXY}",
          f"{code} {body}")
    info = json.loads(body)
    check("capture is off at start", info["settings"]["capture"] is False, body)
    code, body = api("/bridge")
    check("refused without the token", code == 401, f"{code} {body}")
    code, body = api("/bridge", token, origin="https://evil.example")
    check("refused from another origin", code == 403, f"{code} {body}")
    code, body = api("/bridge", token, host="evil.example")
    check("refused with another Host (DNS rebinding)", code == 403, f"{code} {body}")

    # the proxy, capture off
    code, body = through_proxy("/")
    check("a request that is not a proxy request is refused", code == 400, f"{code} {body}")
    code, body = through_proxy(plain_url)
    check("plain HTTP is relayed to the test server", code == 200 and "smoke-upstream" in body, f"{code} {body}")
    code, body = api("/flows", token)
    check("nothing is recorded while capture is off", code == 200 and json.loads(body)["flows"] == [], f"{code} {body}")

    # capture on
    code, body = api("/capture", token, body={"on": True})
    check("capture turned on through the API", code == 200, f"{code} {body}")
    code, body = through_proxy(plain_url)
    check("plain HTTP relayed with capture on", code == 200 and "smoke-upstream" in body, f"{code} {body}")
    flows = []
    for _ in range(50):
        code, body = api("/flows", token)
        flows = [f for f in json.loads(body)["flows"] if f.get("path", "").startswith("/smoke") and f.get("status") == 200]
        if flows:
            break
        time.sleep(0.1)
    check("the exchange is recorded", bool(flows), body)
    code, body = api(f"/flow?id={flows[0]['id']}", token)
    check("its detail is served", code == 200 and "smoke-upstream" in body, f"{code} {body}")
    code, body = api("/har", token)
    check("HAR export", code == 200 and json.loads(body).get("log", {}).get("entries"), f"{code} {body}")

    # certificate authority
    if info.get("decrypt"):
        key_path = info["ca"]["keyPath"]
        if os.name != "nt":
            mode = stat.S_IMODE(os.stat(key_path).st_mode)
            check("CA key file is mode 600", mode == 0o600, oct(mode))
        code, pem = api("/ca.pem", token)
        check("ca.pem is served to the page, the key is not", code == 200 and "BEGIN CERTIFICATE" in pem
              and "PRIVATE KEY" not in pem, f"{code} {pem[:80]}")
        if tls_srv:
            ctx = ssl.create_default_context(cafile=info["ca"]["path"])
            c = http.client.HTTPSConnection("127.0.0.1", PROXY, timeout=30, context=ctx)
            c.set_tunnel("127.0.0.1", tls_srv.server_address[1])
            c.request("GET", "/smoke-tls")
            r = c.getresponse()
            body = r.read().decode("utf-8", "replace")
            c.close()
            check("HTTPS through the proxy, certificate signed by the local CA", r.status == 200 and "smoke-upstream" in body,
                  f"{r.status} {body}")
            found = False
            for _ in range(50):
                code, body = api("/flows", token)
                found = any(f.get("scheme") == "https" and f.get("path", "").startswith("/smoke-tls")
                            for f in json.loads(body)["flows"])
                if found:
                    break
                time.sleep(0.1)
            check("the HTTPS exchange is recorded, decrypted", found, body)
        else:
            print("skip HTTPS test (no cryptography in this Python to make the test server's certificate)")
    else:
        check("the bridge can decrypt HTTPS (cryptography inside)", BIN.endswith(".py"), "no certificate authority")
        print("skip CA tests (this Python lacks the cryptography package)")
    print("smoke test passed", flush=True)


try:
    main()
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
    shutil.rmtree(TMP, ignore_errors=True)
