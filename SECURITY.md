# Security model

A proxy that decrypts HTTPS sees everything that goes through it: passwords, cookies, tokens. This one runs
only on your machine, for your own applications. The page runs in your browser; the bridge runs on your
machine with **your** user's rights. This file describes what each part does, what it refuses, the risks
that remain, what you trust, and how to remove everything.

## Who talks to whom

```
your application (curl, a script, a browser profile…)
   │  explicit proxy, only if you point it there
   ▼
proxy-bridge.py, proxy listener (127.0.0.1:8888) ───────► the server the application wanted to reach
   ▲
   │  HTTP to 127.0.0.1 only, Bearer token
browser (page from duvoux.net, or your own build, or the desktop app)
   = proxy-bridge.py, control API (127.0.0.1:8798): captured exchanges, rules, the public certificate
```

Nothing goes through duvoux.net. The site serves static files only (HTML, JS, CSS, the bridge script). It
never receives your traffic, the captured exchanges, the bridge token or the certificate authority.

## The bridge's guards

| Guard | Detail |
|---|---|
| Loopback only | Both listeners, the proxy and the control API, bind 127.0.0.1. No other machine can use them. |
| A proxy, nothing else | The proxy port accepts only proxy requests (absolute URL or `CONNECT host:port`). A web page that aims at 127.0.0.1:8888 through DNS rebinding sends a plain `GET /` and gets a 400. The proxy refuses to relay to its own two ports. |
| API: one page only | The API answers only `Host: 127.0.0.1` or `localhost` (no DNS rebinding). CORS answers only https://duvoux.net plus each `--origin` you add; `--no-default-origin` drops duvoux.net. Other origins get a 403. |
| Token | A random token (`secrets.token_urlsafe(24)`) is printed at start and checked on every API request with a constant-time comparison. The link carries it in the URL fragment (`#bridge=…&token=…`), which browsers never send to a server. The page keeps it in `sessionStorage` for the tab. |
| Capture off at start | Without `--capture`, the bridge relays HTTP and tunnels HTTPS **without looking and without recording anything**, until you turn the capture on in the page. Turning it off stops recording again. |
| Memory only | Captured exchanges stay in the bridge's memory: `--max-flows` (1,000 by default, oldest dropped first), bodies cut at `--max-body` (2 MiB). Nothing is written to disk, and everything is gone when the bridge stops. A HAR export is a file you download yourself, with an option to mask cookies and `Authorization`. |
| Passthrough | Hosts on this list (`--passthrough`, or set in the page) are never decrypted: the bridge sees only their name and the volume. Use it for apps that pin their certificate, and for anything outside your debugging (bank, messaging…). |
| Servers verified | Upstream, the bridge verifies certificates like any client. `--upstream-ca` adds your own authority. `--insecure-upstream` (for a dev server) turns the check off, and the page shows it in red. |
| Map local | A local mapping answers with text typed in the page, or with a file read only from `~/.config/proxy-explorer/map/` (a plain name, no path). The page cannot make the bridge read any other file. |
| Request size | API request bodies are capped. |

## The certificate authority

- **Created on your machine**, by the bridge, at its first start: an EC P-256 key, valid 2 years, which
  cannot sign an intermediate authority (path length 0). Its name has a random suffix
  ("Proxy Explorer local CA 3fa9c1") so you can recognise it in a trust store.
- **The key stays on this machine.** `ca-key.pem` is created with mode **0600**, in
  `~/.config/proxy-explorer/` with mode **0700**. The bridge refuses to start if another user can read the
  key or if it belongs to another user. The key is never sent to the page: the API serves only the public
  certificate `ca.pem` and its fingerprints.
- **Site certificates** are signed on the fly, valid 1 year, with one fresh key per start. They are kept in
  memory and in a private temporary folder (mode 0700) deleted when the bridge stops.
- **Never installed by the bridge or the app.** Neither touches your trust store, your keychain or your
  system's proxy settings. You decide who trusts the authority. Prefer one application at a time
  (`curl --cacert`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, a dedicated Firefox profile). Use the
  system trust store only if you have to, and remove it afterwards (below).
- The script and the desktop app share the same folder, so they use the same authority.

## The risks that remain

- **While the authority is trusted somewhere**, anyone who got `ca-key.pem` could impersonate any site to
  that program or this machine. Remove it from your trust store when you are done, and delete it
  (`--remove-ca`). Do not copy `ca-key.pem` anywhere, and do not back it up.
- **Captured exchanges hold your secrets**: session cookies, tokens, passwords sent inside HTTPS. They show
  in the page and go into a HAR export unless you tick "mask". Do not share a HAR without reading it first.
- **Any program on your machine can use the proxy** while it runs, as with any local proxy. It gets nothing
  more: capture and rules are driven only through the API, with the token.
- **The page you open.** A page whose origin the bridge accepts can read the captured exchanges and set
  rules (breakpoints, mappings). The /proxy pages are static files on S3 behind CloudFront, with no
  server-side code or database. Changing them would take access to the AWS account that hosts them, or a
  malicious npm dependency at build time. That is unlikely but not impossible. To rule it out, build the
  page from this repository and start the bridge with `--no-default-origin --origin http://localhost:4321`,
  or use the desktop app, whose bridge accepts only the app's own origin.
- **Captured content comes from arbitrary servers.** The page always escapes it and never interprets it: a
  captured HTML page shows as text and its scripts do not run; images are shown in an `<img>` tag, which
  runs nothing, SVG included.
- **A system proxy left on.** If you point your system's proxy at 127.0.0.1:8888, turn that setting off
  before stopping the bridge, or nothing gets out of the machine any more. The bridge reminds you when it
  stops.

## What you trust

1. **The bridge script.** It is one readable file, using the Python standard library plus `cryptography`
   for the authority. Check that the one you run matches this repository:
   `curl -s https://duvoux.net/proxy/proxy-bridge.py | shasum -a 256` against `SHA256SUMS`.
2. **The standalone builds and the desktop app**, if you use them. They are built from this repository by
   [the release workflow](.github/workflows/release.yml), with a build provenance attestation:
   `gh attestation verify <file> --repo duvoux/proxy-explorer`.
3. **The page you open** (see above).

## The desktop app

- It starts the bridge with the proxy on 127.0.0.1:8888 (or a free port when 8888 is taken) and the control
  API on a free port of 127.0.0.1, with `--no-default-origin`: only the app's own page can drive it.
- The page has no access to the app's native side (no Tauri permission). It talks to the bridge over HTTP,
  as in a browser.
- The app does not change any system setting: no system proxy, no trust store, no keychain, no login item.
- The bridge is stopped when the app quits.

## Outbound calls

- The bridge connects only to the servers your applications ask for, and to those of your remote mappings.
  No telemetry, no automatic update.
- In the browser, the page connects only to its own origin and to the loopback. On duvoux.net the
  Content-Security-Policy of /proxy allows only the site itself and 127.0.0.1 / localhost.

## What duvoux.net sees

- The standard CloudFront access logs: your IP address, user agent, and the paths you load (never the
  `#fragment`). They feed a private traffic statistics page.
- There is no analytics script, no cookie and no tracker on /proxy.
- duvoux.net loads its fonts from Google Fonts. A build from this repository doesn't: they are part of it.

## Uninstall everything

1. **Stop the bridge**: Ctrl+C in its terminal, or quit the desktop app. The captures go with it.
2. **Turn off the proxy settings you made**: `HTTP_PROXY` / `HTTPS_PROXY` variables, browser profile, and if
   you set the system proxy on macOS:
   `networksetup -setwebproxystate Wi-Fi off && networksetup -setsecurewebproxystate Wi-Fi off`.
3. **Remove the authority from every trust store you added it to**:
   - macOS: `security find-certificate -a -c "Proxy Explorer local CA" -Z ~/Library/Keychains/login.keychain-db`
     (note the SHA-1), then `security delete-certificate -Z <SHA-1> ~/Library/Keychains/login.keychain-db`.
   - Debian, Ubuntu: `sudo rm /usr/local/share/ca-certificates/proxy-explorer.crt && sudo update-ca-certificates --fresh`.
   - Fedora, RHEL: `sudo rm /etc/pki/ca-trust/source/anchors/proxy-explorer.pem && sudo update-ca-trust`.
   - Windows: `certutil -user -delstore Root <SHA-1>`.
   - Firefox: Settings → Certificates → Authorities → "Proxy Explorer local CA …" → Delete.
   - Environment variables pointing at `ca.pem` (`NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`):
     remove them from your shell profile.
4. **Delete the authority**: `python3 public/proxy/proxy-bridge.py --remove-ca` (deletes `ca.pem` and
   `ca-key.pem`), or `rm -r ~/.config/proxy-explorer` to erase everything, map-local files included.
5. **Delete the bridge or the app**: `rm proxy-bridge.py`, or move "Proxy Explorer" to the Trash
   (`sudo apt remove proxy-explorer` for the .deb). Nothing else was installed.

## Reporting a problem

Open an issue, or for anything sensitive write to contact@duvoux.net.
