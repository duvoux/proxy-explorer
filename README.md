# proxy-explorer

An HTTP(S) debugging proxy that runs on your machine, with its page in the browser, in the style of Charles or
mitmproxy. Use it to see and change what your own applications send and receive. This is the code behind
[duvoux.net/proxy](https://duvoux.net/proxy). It is published so you can read it, build it and run it yourself.

**Try it without installing anything:** [duvoux.net/proxy#demo](https://duvoux.net/proxy#demo). The demo
simulates a bridge in your browser with a few made-up exchanges. Nothing is installed and nothing is sent
anywhere.

## What it does

- **Live exchanges**: method, host, status, type, size and time, with filters and search.
- **Details**: request and response headers, bodies formatted (JSON, form, text, images), timings, TLS.
- **HTTPS decrypted** with a certificate authority created on your machine. Only the applications that
  trust it are decrypted, and the hosts on the **passthrough** list are never decrypted (certificate
  pinning, banks…).
- **Breakpoints**: pause a request before it is sent or a response before it goes back, edit it, then send
  or abort.
- **Replay**, with or without changes.
- **Map local** (answer with your own content) and **map remote** (send to another server).
- **Bandwidth and latency limits**.
- **HAR export** (with or without cookies and `Authorization`) and **curl** commands.

Capture is **off** at start. Until you turn it on in the page, the bridge relays HTTP and tunnels HTTPS
without looking, and records nothing.

## Run it

You need Python 3.8+. To decrypt HTTPS you also need the `cryptography` package. Without it, HTTP is
captured and HTTPS is only tunneled.

```bash
pip3 install cryptography
python3 public/proxy/proxy-bridge.py                 # proxy on 127.0.0.1:8888, control API on 127.0.0.1:8798
python3 public/proxy/proxy-bridge.py --passthrough '*.bank.example' --max-flows 5000
python3 public/proxy/proxy-bridge.py --help
```

At start the bridge prints the proxy's address, the certificate authority's path and fingerprint, and a
link with a one-time token. Open the link and the page connects. Then turn the capture on in the page.

### Point an application at the proxy

The proxy is an explicit HTTP proxy on `127.0.0.1:8888`. It does nothing until an application sends its
traffic there. Nothing is redirected behind your back.

```bash
# one command
curl --proxy http://127.0.0.1:8888 --cacert ~/.config/proxy-explorer/ca.pem https://example.com

# one shell: most tools read these variables
export HTTP_PROXY=http://127.0.0.1:8888 HTTPS_PROXY=http://127.0.0.1:8888
export NODE_EXTRA_CA_CERTS=~/.config/proxy-explorer/ca.pem          # Node.js
export REQUESTS_CA_BUNDLE=~/.config/proxy-explorer/ca.pem           # Python requests
export SSL_CERT_FILE=~/.config/proxy-explorer/ca.pem                # OpenSSL, Go, Ruby (Linux)
```

For a browser, use a dedicated profile so your everyday browsing stays out of it. In a separate Firefox
profile, set Settings → Network Settings → Manual proxy to `127.0.0.1` port `8888` for HTTP and HTTPS, and
import `ca.pem` under Settings → Certificates → Authorities. For Chromium-based browsers, start a separate
instance with `--user-data-dir=/tmp/proxy-profile --proxy-server=127.0.0.1:8888`.

### Trust the certificate authority, and remove it

The bridge creates the authority on its first start, in `~/.config/proxy-explorer/` (`ca.pem` is the
public certificate, `ca-key.pem` its private key, mode 600). **The bridge never installs it anywhere.**
Trusting it is up to you. The safest way is per application, as above. If you need the whole system to
trust it:

| System | Trust | Remove |
|---|---|---|
| macOS | `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db ~/.config/proxy-explorer/ca.pem` | `security delete-certificate -Z <SHA-1> ~/Library/Keychains/login.keychain-db` |
| Debian, Ubuntu | `sudo cp ~/.config/proxy-explorer/ca.pem /usr/local/share/ca-certificates/proxy-explorer.crt && sudo update-ca-certificates` | `sudo rm /usr/local/share/ca-certificates/proxy-explorer.crt && sudo update-ca-certificates --fresh` |
| Fedora, RHEL | `sudo cp ~/.config/proxy-explorer/ca.pem /etc/pki/ca-trust/source/anchors/proxy-explorer.pem && sudo update-ca-trust` | `sudo rm /etc/pki/ca-trust/source/anchors/proxy-explorer.pem && sudo update-ca-trust` |
| Firefox | Settings → Certificates → Authorities → Import | Same place → "Proxy Explorer local CA …" → Delete |

The SHA-1 is shown in the page and printed by
`security find-certificate -a -c "Proxy Explorer local CA" -Z ~/Library/Keychains/login.keychain-db`.
When you are done, remove the authority from every place you trusted it, then delete it:

```bash
python3 public/proxy/proxy-bridge.py --remove-ca     # deletes ca.pem and ca-key.pem
rm -r ~/.config/proxy-explorer                       # or erase everything, map-local files included
```

The full procedure is in [SECURITY.md](SECURITY.md#uninstall-everything).

## Desktop app

**Proxy Explorer** is the same page in its own window, with the bridge inside: no Python, no terminal, no
link to copy. Download it from the [latest release](https://github.com/duvoux/proxy-explorer/releases/latest):

| System | File |
|---|---|
| macOS (Apple Silicon / Intel) | `proxy-explorer-macos-arm64.dmg` / `proxy-explorer-macos-amd64.dmg` |
| Linux (x64) | `proxy-explorer-linux-amd64.deb` or `proxy-explorer-linux-amd64.AppImage` |
| Linux (ARM) | `proxy-explorer-linux-arm64.deb` |

It starts the bridge with the proxy on `127.0.0.1:8888` (or on a free port when 8888 is taken, shown in the
page) and the control API on a free port, and opens the page already connected. Capture stays off until
you turn it on. Options on the app's command line go to the bridge:

```bash
open -a "Proxy Explorer" --args --port 9090 --passthrough '*.bank.example'     # macOS
proxy-explorer --capture --max-flows 5000                                       # Linux
```

**The app never changes your system's proxy settings and never installs the certificate authority.** It
shares the authority of the script (`~/.config/proxy-explorer/`). The page gets no access to the app's
native side (no Tauri permission): it talks to the bridge over HTTP like in a browser, and the bridge
accepts only the app's origin. The bridge is stopped when the app quits.

The app is not signed. On macOS, after copying it to Applications:
`xattr -cr "/Applications/Proxy Explorer.app"` (or right click → Open). On Windows, the
authority's key is protected by the user profile's ACL instead of POSIX permissions. The code is in [src-tauri/](src-tauri/).

### Standalone bridge, no Python to install

Each [release](https://github.com/duvoux/proxy-explorer/releases/latest) has the bridge as a single file
(Python, `cryptography` and `certifi` inside) for Linux and macOS, on amd64 and arm64:
`proxy-bridge-<system>-<arch>`. It takes the same options as the script. Each one is built by
[the release workflow](.github/workflows/release.yml) from this repository and started for real on its system
before release ([scripts/smoke-bridge.py](scripts/smoke-bridge.py): it proxies a plain-HTTP and an HTTPS
request to local test servers and checks the control API's guards).

```bash
chmod +x proxy-bridge-macos-arm64 && ./proxy-bridge-macos-arm64 --help
sha256sum -c SHA256SUMS --ignore-missing                       # from the same release
gh attestation verify proxy-bridge-macos-arm64 --repo duvoux/proxy-explorer
```

The files are not signed. On macOS, run `xattr -d com.apple.quarantine <file>` first (or right click → Open).

### Your own build of the page, without duvoux.net

```bash
npm install
npm run build && npm run preview                     # serves the page on http://localhost:4321
python3 public/proxy/proxy-bridge.py --no-default-origin --origin http://localhost:4321
```

`--no-default-origin` makes the bridge refuse https://duvoux.net, so only your build can use it. It prints
a link to `http://localhost:4321/proxy#bridge=…`. The paths are the same as on duvoux.net: `/proxy` in
French, `/en/proxy` in English, `/es/proxy` in Spanish, and `/en/proxy/securite` for the security model.

### Check that the bridge is the one served by duvoux.net

```bash
curl -s https://duvoux.net/proxy/proxy-bridge.py | shasum -a 256
shasum -a 256 public/proxy/proxy-bridge.py        # also in SHA256SUMS
```

The page at duvoux.net/proxy shows the same fingerprint, and so does
[its security page](https://duvoux.net/en/proxy/securite).

## Security

A proxy that decrypts HTTPS sees everything that goes through it: passwords, cookies, tokens. See
[SECURITY.md](SECURITY.md) for what the bridge listens on, how the certificate authority is kept, what is
captured and where, the risks that remain, and how to remove everything.

## Layout

| Path | What |
|---|---|
| `public/proxy/proxy-bridge.py` | The bridge: a single file, Python standard library plus `cryptography` for the authority |
| `src/components/ProxyExplorer.astro` | The page: connection, exchanges, details, rules, setup help |
| `src/components/ProxySecurity.astro` | The security page (`/proxy/securite`), with the bridge's SHA-256 computed at build time |
| `src/lib/proxy.ts` | Bridge client, demo bridge, filters, curl, body formatting |
| `src-tauri/` | The desktop app |
| `scripts/smoke-bridge.py` | Start test of the bridge, run on each release target |

On duvoux.net the same files sit inside the site, which is a private repository. They are copied here byte
for byte, so `public/proxy/proxy-bridge.py` has the same SHA-256 as the one the site serves. A few files
shared by the site's other explorers are copied too (`src/lib/render3d.ts`, `sphereGraph.ts`… and
`public/k8s/3d/studio.env`); the /proxy page does not use them.

## Status

This is a personal project, tested on personal machines and on the demo. Apart from the smoke test it has no
automated tests. Issues and pull requests are welcome.

## License

MIT. See [LICENSE](LICENSE).
