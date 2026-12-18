// /proxy: HTTP(S) debugging proxy. The page talks to the local bridge (public/proxy/proxy-bridge.py) on
// http://127.0.0.1, never to duvoux.net. This file: bridge client, demo bridge, filters, curl, body formatting.
// Everything captured comes from arbitrary servers: it is escaped before display and never rendered as HTML.

export interface Bridge { base: string; token: string; demo?: boolean }

export interface Breakpoint { id: string; on: boolean; match: string; method: string; phase: 'request' | 'response' }
export interface MapRule {
  id: string; on: boolean; match: string; type: 'local' | 'remote';
  target?: string; status?: number; contentType?: string; body?: string; file?: string;
}
export interface Throttle { on: boolean; downKbps: number; upKbps: number; latencyMs: number }
export interface Settings { capture: boolean; passthrough: string[]; breakpoints: Breakpoint[]; maps: MapRule[]; throttle: Throttle }
export interface BridgeInfo {
  version: string; proxy: string; settings: Settings; decrypt: boolean; mapDir: string; maxFlows: number; maxBody: number;
  insecureUpstream: boolean; epoch: string;
  ca?: { name: string; sha256: string; sha1: string; path: string; keyPath: string; notAfter: string; dir: string };
}
export interface FlowSummary {
  id: number; seq: number; start: number; method: string; url: string; scheme: string; host: string; port: number;
  path: string; status: number; reason: string; type: string; reqSize: number; respSize: number; time: number | null;
  state: 'pending' | 'paused-request' | 'paused-response' | 'done' | 'error' | 'tunnel'; error: string; tags: string[]; client: string;
}
export interface Body { size: number; stored: number; truncated: boolean; decoded: boolean; encoding: string; text?: string; base64?: string }
export interface FlowDetail extends FlowSummary {
  version: string; respVersion: string; requestHeaders: [string, string][]; responseHeaders: [string, string][];
  timings: Record<string, number>; tls: string; serverIp: string; requestBody: Body; responseBody: Body;
}
export interface FlowList { epoch: string; seq: number; full: boolean; capture: boolean; flows: FlowSummary[] }

export class BridgeError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

const KEY = 'proxy-bridge';

/** Bridge from the link the bridge prints (#bridge=…&token=…), then sessionStorage; token dropped from the URL */
export function loadBridge(): Bridge | null {
  const h = new URLSearchParams(location.hash.slice(1));
  if (h.get('bridge') && h.get('token')) {
    const b = { base: `http://${h.get('bridge')}`, token: h.get('token')! };
    sessionStorage.setItem(KEY, JSON.stringify(b));
    h.delete('bridge'); h.delete('token');
    history.replaceState(null, '', location.pathname + location.search + (h.toString() ? `#${h}` : ''));
    return b;
  }
  try { return JSON.parse(sessionStorage.getItem(KEY) || 'null'); } catch { return null; }
}

export function saveBridge(b: Bridge | null) {
  if (b && !b.demo) sessionStorage.setItem(KEY, JSON.stringify(b)); else sessionStorage.removeItem(KEY);
}

async function call<T>(b: Bridge, path: string, body?: unknown, raw = false): Promise<T> {
  if (b.demo) return demoCall(path, body) as T;
  let r: Response;
  try {
    r = await fetch(`${b.base}${path}`, {
      method: body === undefined ? 'GET' : 'POST', cache: 'no-store',
      headers: { Authorization: `Bearer ${b.token}`, Accept: 'application/json', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new BridgeError(0, 'unreachable');
  }
  if (!r.ok) {
    let msg = `HTTP ${r.status}`;
    try { msg = (await r.json()).message ?? msg; } catch { /* empty */ }
    throw new BridgeError(r.status, msg);
  }
  return (raw ? r.text() : r.json()) as Promise<T>;
}

export const api = {
  info: (b: Bridge) => call<BridgeInfo>(b, '/bridge'),
  flows: (b: Bridge, epoch: string, since: number) => call<FlowList>(b, `/flows?epoch=${encodeURIComponent(epoch)}&since=${since}`),
  flow: (b: Bridge, id: number) => call<FlowDetail>(b, `/flow?id=${id}`),
  capture: (b: Bridge, on: boolean) => call<BridgeInfo>(b, '/capture', { on }),
  settings: (b: Bridge, s: Partial<Omit<Settings, 'capture'>>) => call<BridgeInfo>(b, '/settings', s),
  clear: (b: Bridge) => call<{ epoch: string }>(b, '/clear', {}),
  resume: (b: Bridge, id: number, action: 'continue' | 'abort', edit?: unknown) => call<{ ok: boolean }>(b, '/resume', { id, action, edit }),
  replay: (b: Bridge, id: number, edit?: unknown) => call<{ id: number }>(b, '/replay', { id, edit }),
  har: (b: Bridge, ids: number[], redact: boolean) => call<string>(b, `/har?redact=${redact ? 1 : 0}${ids.length ? `&ids=${ids.join(',')}` : ''}`, undefined, true),
  ca: (b: Bridge) => call<string>(b, '/ca.pem', undefined, true),
};

// ── Helpers ──

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
}

export function bytes(n: number): string {
  if (!n) return '0';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}

export function ms(n: number | null | undefined): string {
  if (n == null) return '…';
  return n < 1000 ? `${n} ms` : `${(n / 1000).toFixed(2)} s`;
}

export const header = (h: [string, string][], name: string) => h.find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1] ?? '';

/** Kind of content, for the quick filters and the formatting */
export function kind(f: { type: string; url: string; state: string; status: number; error: string }): string {
  const t = f.type.toLowerCase();
  if (f.state === 'tunnel') return 'tunnel';
  if (t.includes('json')) return 'json';
  if (t.includes('html')) return 'html';
  if (t.includes('javascript') || t.includes('ecmascript')) return 'js';
  if (t.includes('css')) return 'css';
  if (t.startsWith('image/')) return 'img';
  if (t.startsWith('font/') || t.includes('font')) return 'font';
  if (t.includes('xml')) return 'xml';
  if (t.startsWith('text/')) return 'text';
  return t ? 'other' : '';
}

/**
 * Search: words match the URL, method, status or host (all words must match). Prefixes:
 * method:POST  status:4xx|404|>=400  host:api. (host:=api.example.com: exactly)  type:json  -word excludes.  /regex/ on the URL.
 */
export function makeFilter(q: string): (f: FlowSummary) => boolean {
  const terms = q.trim().split(/\s+/).filter(Boolean).map((t) => {
    const neg = t.startsWith('-') && t.length > 1;
    const s = neg ? t.slice(1) : t;
    let test: (f: FlowSummary) => boolean;
    const m = s.match(/^(method|status|host|type|state|tag):(.+)$/i);
    if (m) {
      const [, k, v] = m;
      const lv = v.toLowerCase();
      if (k.toLowerCase() === 'status') {
        const cmp = v.match(/^(>=|<=|>|<)(\d+)$/);
        if (cmp) {
          const n = +cmp[2];
          test = (f) => ({ '>=': f.status >= n, '<=': f.status <= n, '>': f.status > n, '<': f.status < n } as Record<string, boolean>)[cmp[1]];
        } else if (/^\dxx$/i.test(v)) test = (f) => Math.floor(f.status / 100) === +v[0];
        else test = (f) => String(f.status) === v;
      } else if (k.toLowerCase() === 'method') test = (f) => f.method.toLowerCase() === lv;
      else if (k.toLowerCase() === 'host') test = lv.startsWith('=') ? (f) => f.host.toLowerCase() === lv.slice(1) : (f) => f.host.toLowerCase().includes(lv);
      else if (k.toLowerCase() === 'type') test = (f) => kind(f) === lv || f.type.toLowerCase().includes(lv);
      else if (k.toLowerCase() === 'state') test = (f) => f.state.startsWith(lv);
      else test = (f) => f.tags.some((x) => x.toLowerCase().includes(lv));
    } else if (/^\/.+\/$/.test(s)) {
      let re: RegExp | null = null;
      try { re = new RegExp(s.slice(1, -1), 'i'); } catch { /* invalid: plain text */ }
      test = re ? (f) => re!.test(f.url) : (f) => f.url.toLowerCase().includes(s.toLowerCase());
    } else {
      const ls = s.toLowerCase();
      test = (f) => f.url.toLowerCase().includes(ls) || f.method.toLowerCase() === ls || String(f.status) === ls || f.error.toLowerCase().includes(ls);
    }
    return neg ? (f: FlowSummary) => !test(f) : test;
  });
  return (f) => terms.every((t) => t(f));
}

// ── curl ──

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

export function bodyBytes(b: Body): Uint8Array {
  if (b.text !== undefined) return new TextEncoder().encode(b.text);
  if (b.base64) return Uint8Array.from(atob(b.base64), (c) => c.charCodeAt(0));
  return new Uint8Array();
}

/** curl command for a captured request; via: add the proxy and its CA */
export function toCurl(f: FlowDetail, via?: { proxy: string; caPath?: string }): string {
  const parts = ['curl'];
  if (f.method !== 'GET' || (f.method === 'GET' && f.requestBody.size)) parts.push('-X', f.method);
  parts.push(shq(f.url));
  let compressed = false;
  for (const [k, v] of f.requestHeaders) {
    const lk = k.toLowerCase();
    if (lk === 'content-length' || lk === 'host' && v === new URL(f.url).host) continue;
    if (lk === 'accept-encoding') { compressed = /gzip|br|deflate/.test(v); continue; }
    parts.push('-H', shq(`${k}: ${v}`));
  }
  if (compressed) parts.push('--compressed');
  const b = f.requestBody;
  if (b.size) {
    if (b.text !== undefined && !b.decoded) parts.push('--data-binary', shq(b.text));
    else if (b.text !== undefined) parts.push('--data-binary', shq(b.text), '# (body shown decoded: Content-Encoding removed)');
    else parts.push('--data-binary', '@body.bin', `# binary body, ${b.size} bytes`);
    if (b.truncated) parts.push(`# body cut at ${b.stored} of ${b.size} bytes`);
  }
  if (via) {
    parts.push('--proxy', `http://${via.proxy}`);
    if (via.caPath && f.scheme === 'https') parts.push('--cacert', shq(via.caPath));
  }
  return parts.join(' ');
}

// ── Body formatting (always escaped) ──

export interface Formatted { html: string; mode: string }

function jsonHtml(v: unknown, ind = ''): string {
  const pad = ind + '  ';
  if (v === null) return '<span class="pj-n">null</span>';
  if (typeof v === 'string') return `<span class="pj-s">${escapeHtml(JSON.stringify(v))}</span>`;
  if (typeof v === 'number' || typeof v === 'boolean') return `<span class="pj-n">${v}</span>`;
  if (Array.isArray(v)) {
    if (!v.length) return '[]';
    return `[\n${v.map((x) => pad + jsonHtml(x, pad)).join(',\n')}\n${ind}]`;
  }
  const e = Object.entries(v as Record<string, unknown>);
  if (!e.length) return '{}';
  return `{\n${e.map(([k, x]) => `${pad}<span class="pj-k">${escapeHtml(JSON.stringify(k))}</span>: ${jsonHtml(x, pad)}`).join(',\n')}\n${ind}}`;
}

function hexDump(u: Uint8Array, max = 4096): string {
  const out: string[] = [];
  for (let i = 0; i < Math.min(u.length, max); i += 16) {
    const row = u.slice(i, i + 16);
    const hex = Array.from(row, (x) => x.toString(16).padStart(2, '0')).join(' ');
    const asc = Array.from(row, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('');
    out.push(`${i.toString(16).padStart(8, '0')}  ${hex.padEnd(47)}  ${asc}`);
  }
  if (u.length > max) out.push(`… ${u.length - max} more bytes`);
  return escapeHtml(out.join('\n'));
}

export function formatBody(b: Body, contentType: string, mode = 'auto'): Formatted {
  const ct = contentType.toLowerCase();
  if (!b.size && !b.stored) return { html: '', mode: 'empty' };
  if (mode === 'auto') {
    if (b.base64 !== undefined && ct.startsWith('image/')) mode = 'image';
    else if (b.base64 !== undefined) mode = 'hex';
    else if (ct.includes('json') || /^\s*[[{]/.test(b.text ?? '')) mode = 'json';
    else if (ct.includes('x-www-form-urlencoded')) mode = 'form';
    else mode = 'text';
  }
  if (mode === 'image' && b.base64 !== undefined && /^image\/(png|jpe?g|gif|webp|avif|bmp|x-icon|vnd\.microsoft\.icon|svg\+xml)/.test(ct)) {
    // an <img> never runs a script, SVG included
    return { html: `<img alt="" class="max-w-full max-h-[50vh]" src="data:${escapeHtml(ct.split(';')[0])};base64,${b.base64}">`, mode };
  }
  if (mode === 'image' && b.text !== undefined && ct.includes('svg')) {
    return { html: `<img alt="" class="max-w-full max-h-[50vh]" src="data:image/svg+xml;base64,${btoa(unescape(encodeURIComponent(b.text)))}">`, mode };
  }
  if (mode === 'json' && b.text !== undefined) {
    try { return { html: jsonHtml(JSON.parse(b.text)), mode }; } catch { mode = 'text'; }
  }
  if (mode === 'form' && b.text !== undefined) {
    const rows = [...new URLSearchParams(b.text)].map(([k, v]) => `<span class="pj-k">${escapeHtml(k)}</span> = ${escapeHtml(v)}`);
    return { html: rows.join('\n'), mode };
  }
  if (mode === 'hex' || b.text === undefined) return { html: hexDump(bodyBytes(b)), mode: 'hex' };
  return { html: escapeHtml(b.text), mode: 'text' };
}

export function download(name: string, data: BlobPart, type: string) {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

// ── Saved rules (this browser only) ──

const RULES = 'proxy-rules.v1';
export function savedRules(): Omit<Settings, 'capture'> | null {
  try { return JSON.parse(localStorage.getItem(RULES) || 'null'); } catch { return null; }
}
export function saveRules(s: Omit<Settings, 'capture'>) {
  try { localStorage.setItem(RULES, JSON.stringify(s)); } catch { /* private mode */ }
}

// ── Demo bridge: a few canned exchanges, so the page can be tried without the bridge ──

const T0 = Date.now() - 60_000;
const enc = (s: string) => ({ size: new TextEncoder().encode(s).length, stored: new TextEncoder().encode(s).length, truncated: false, decoded: false, encoding: '', text: s });
const none = { size: 0, stored: 0, truncated: false, decoded: false, encoding: '' };
type Demo = Omit<FlowDetail, 'seq' | 'reqSize' | 'respSize' | 'type'>;
const DEMO: Demo[] = [
  { id: 1, start: T0, method: 'GET', url: 'https://api.example.dev/v1/users?page=2', scheme: 'https', host: 'api.example.dev', port: 443, path: '/v1/users?page=2', status: 200, reason: 'OK', time: 84, state: 'done', error: '', tags: [], client: '127.0.0.1:53110', version: 'HTTP/1.1', respVersion: 'HTTP/1.1',
    requestHeaders: [['Host', 'api.example.dev'], ['User-Agent', 'my-app/2.3'], ['Accept', 'application/json'], ['Authorization', 'Bearer eyJhbGciOi…demo']],
    responseHeaders: [['Content-Type', 'application/json'], ['Cache-Control', 'no-store'], ['X-Request-Id', '7f3c2a']],
    timings: { connect: 31, send: 0, wait: 49, receive: 4 }, tls: 'TLSv1.3 TLS_AES_128_GCM_SHA256', serverIp: '203.0.113.10',
    requestBody: none, responseBody: enc(JSON.stringify({ page: 2, users: [{ id: 41, name: 'Ada', roles: ['admin'] }, { id: 42, name: 'Linus', roles: [] }], next: null })) },
  { id: 2, start: T0 + 1200, method: 'POST', url: 'https://api.example.dev/v1/login', scheme: 'https', host: 'api.example.dev', port: 443, path: '/v1/login', status: 401, reason: 'Unauthorized', time: 112, state: 'done', error: '', tags: [], client: '127.0.0.1:53110', version: 'HTTP/1.1', respVersion: 'HTTP/1.1',
    requestHeaders: [['Host', 'api.example.dev'], ['Content-Type', 'application/json'], ['User-Agent', 'my-app/2.3']],
    responseHeaders: [['Content-Type', 'application/problem+json'], ['WWW-Authenticate', 'Bearer error="invalid_token"']],
    timings: { send: 0, wait: 108, receive: 4 }, tls: 'TLSv1.3 TLS_AES_128_GCM_SHA256', serverIp: '203.0.113.10',
    requestBody: enc('{"user":"ada","password":"demo"}'), responseBody: enc('{"type":"about:blank","title":"Unauthorized","status":401,"detail":"password mismatch"}') },
  { id: 3, start: T0 + 2500, method: 'GET', url: 'http://localhost:3000/', scheme: 'http', host: 'localhost', port: 3000, path: '/', status: 200, reason: 'OK', time: 9, state: 'done', error: '', tags: [], client: '127.0.0.1:53120', version: 'HTTP/1.1', respVersion: 'HTTP/1.1',
    requestHeaders: [['Host', 'localhost:3000'], ['Accept', 'text/html']], responseHeaders: [['Content-Type', 'text/html; charset=utf-8']],
    timings: { connect: 1, send: 0, wait: 7, receive: 1 }, tls: '', serverIp: '127.0.0.1',
    requestBody: none, responseBody: enc('<!doctype html>\n<html><head><title>My app</title><script>alert("never run")</script></head><body><h1>Hello</h1></body></html>') },
  { id: 4, start: T0 + 3100, method: 'GET', url: 'https://cdn.example.dev/app.js', scheme: 'https', host: 'cdn.example.dev', port: 443, path: '/app.js', status: 304, reason: 'Not Modified', time: 22, state: 'done', error: '', tags: [], client: '127.0.0.1:53121', version: 'HTTP/1.1', respVersion: 'HTTP/1.1',
    requestHeaders: [['Host', 'cdn.example.dev'], ['If-None-Match', '"abc123"']], responseHeaders: [['ETag', '"abc123"'], ['Content-Type', 'application/javascript']],
    timings: { send: 0, wait: 20, receive: 0 }, tls: 'TLSv1.3 TLS_AES_256_GCM_SHA384', serverIp: '198.51.100.7', requestBody: none, responseBody: none },
  { id: 5, start: T0 + 4000, method: 'PUT', url: 'https://api.example.dev/v1/users/42', scheme: 'https', host: 'api.example.dev', port: 443, path: '/v1/users/42', status: 0, reason: '', time: null, state: 'paused-request', error: '', tags: ['breakpoint'], client: '127.0.0.1:53110', version: 'HTTP/1.1', respVersion: 'HTTP/1.1',
    requestHeaders: [['Host', 'api.example.dev'], ['Content-Type', 'application/json']], responseHeaders: [],
    timings: {}, tls: 'TLSv1.3 TLS_AES_128_GCM_SHA256', serverIp: '', requestBody: enc('{"name":"Linus","roles":["maintainer"]}'), responseBody: none },
  { id: 6, start: T0 + 5000, method: 'GET', url: 'https://api.example.dev/v1/flags', scheme: 'https', host: 'api.example.dev', port: 443, path: '/v1/flags', status: 200, reason: 'OK', time: 0, state: 'done', error: '', tags: ['map-local'], client: '127.0.0.1:53110', version: 'HTTP/1.1', respVersion: 'HTTP/1.1',
    requestHeaders: [['Host', 'api.example.dev']], responseHeaders: [['Content-Type', 'application/json'], ['X-Proxy-Explorer', 'map-local']],
    timings: {}, tls: 'TLSv1.3 TLS_AES_128_GCM_SHA256', serverIp: '', requestBody: none, responseBody: enc('{"newCheckout":true}') },
  { id: 7, start: T0 + 6000, method: 'CONNECT', url: 'https://bank.example', scheme: 'https', host: 'bank.example', port: 443, path: '', status: 0, reason: '', time: 4100, state: 'tunnel', error: '', tags: ['passthrough'], client: '127.0.0.1:53130', version: 'HTTP/1.1', respVersion: 'HTTP/1.1',
    requestHeaders: [], responseHeaders: [], timings: { connect: 18 }, tls: '', serverIp: '192.0.2.44', requestBody: { ...none, size: 0 }, responseBody: none },
  { id: 8, start: T0 + 7000, method: 'CONNECT', url: 'https://pinned.example', scheme: 'https', host: 'pinned.example', port: 443, path: '', status: 0, reason: '', time: 0, state: 'error', error: 'the client refused the proxy\'s certificate? (closed without sending a request): trust the local CA, or add pinned.example to the passthrough list (certificate pinning)', tags: ['tls-refused'], client: '127.0.0.1:53140', version: 'HTTP/1.1', respVersion: 'HTTP/1.1',
    requestHeaders: [], responseHeaders: [], timings: {}, tls: '', serverIp: '', requestBody: none, responseBody: none },
];
const demoSettings: Settings = {
  capture: true, passthrough: ['bank.example', '*.apple.com'],
  breakpoints: [{ id: 'd1', on: true, match: 'api.example.dev/v1/users/', method: 'PUT', phase: 'request' }],
  maps: [{ id: 'd2', on: true, match: 'https://api.example.dev/v1/flags', type: 'local', status: 200, contentType: 'application/json', body: '{"newCheckout":true}' }],
  throttle: { on: false, downKbps: 96, upKbps: 32, latencyMs: 300 },
};
const demoDetail = (d: Demo): FlowDetail => ({ ...d, seq: d.id, reqSize: d.requestBody.size, respSize: d.responseBody.size, type: header(d.responseHeaders, 'content-type').split(';')[0] });

// Live demo: a new exchange every LIVE_EVERY ms, cycling through LIVE, so the list and the 3D view move
const LIVE_EVERY = 1200;
const LIVE_KEEP = 200;
const sized = (n: number) => ({ size: n, stored: 0, truncated: true, decoded: false, encoding: '' });
const LIVE: (Pick<Demo, 'method' | 'url' | 'status' | 'reason' | 'time'> & { ct?: string; body?: string; size?: number; tags?: string[]; state?: Demo['state']; error?: string })[] = [
  { method: 'GET', url: 'https://api.example.dev/v1/users?page=1', status: 200, reason: 'OK', time: 76, ct: 'application/json', body: JSON.stringify({ page: 1, users: [{ id: 1, name: 'Grace' }, { id: 2, name: 'Alan' }] }) },
  { method: 'GET', url: 'https://cdn.example.dev/assets/app.css', status: 200, reason: 'OK', time: 31, ct: 'text/css', body: '.btn{color:#0f0;border:1px solid}\n'.repeat(400) },
  { method: 'POST', url: 'https://telemetry.example.net/collect', status: 204, reason: 'No Content', time: 45, ct: '', body: '' },
  { method: 'GET', url: 'https://img.example.dev/hero.png', status: 200, reason: 'OK', time: 140, ct: 'image/png', size: 182_400 },
  { method: 'GET', url: 'http://localhost:3000/api/health', status: 200, reason: 'OK', time: 3, ct: 'application/json', body: '{"ok":true}' },
  { method: 'GET', url: 'https://auth.example.dev/authorize?client_id=demo', status: 302, reason: 'Found', time: 58, ct: 'text/html', body: '' },
  { method: 'GET', url: 'https://api.example.dev/v1/orders?since=today', status: 200, reason: 'OK', time: 132, ct: 'application/json', body: JSON.stringify({ orders: [{ id: 'A-1009', total: 42.5 }] }) },
  { method: 'GET', url: 'https://cdn.example.dev/assets/app.js', status: 304, reason: 'Not Modified', time: 19, ct: 'application/javascript', body: '' },
  { method: 'POST', url: 'https://api.example.dev/v1/cart', status: 500, reason: 'Internal Server Error', time: 610, ct: 'application/json', body: '{"error":"database timeout"}' },
  { method: 'CONNECT', url: 'https://bank.example', status: 0, reason: '', time: 2300, state: 'tunnel', tags: ['passthrough'], size: 9_800 },
  { method: 'GET', url: 'https://api.example.dev/v1/users/42', status: 404, reason: 'Not Found', time: 64, ct: 'application/problem+json', body: '{"title":"Not Found","status":404}' },
  { method: 'GET', url: 'https://fonts.example.net/inter.woff2', status: 200, reason: 'OK', time: 88, ct: 'font/woff2', size: 48_213 },
];
let demoFlows: FlowDetail[] | null = null;
let demoNext = 0;
let demoAt = 0;

function liveDemo(n: number, now: number): FlowDetail {
  const t = LIVE[n % LIVE.length];
  const u = new URL(t.url);
  const id = DEMO.length + 1 + n;
  const tunnel = t.state === 'tunnel';
  const body = t.size ? sized(t.size) : t.body ? enc(t.body) : none;
  const d: Demo = {
    id, start: now, method: t.method, url: t.url, scheme: u.protocol.slice(0, -1), host: u.hostname, port: +(u.port || (u.protocol === 'https:' ? 443 : 80)),
    path: tunnel ? '' : u.pathname + u.search, status: t.status, reason: t.reason, time: t.time, state: t.state ?? 'done', error: t.error ?? '', tags: t.tags ?? [],
    client: `127.0.0.1:${54000 + (n % 7)}`, version: 'HTTP/1.1', respVersion: 'HTTP/1.1',
    requestHeaders: tunnel ? [] : [['Host', u.host], ['User-Agent', 'my-app/2.3'], ['Accept', '*/*'], ...(u.hostname.startsWith('api.') ? [['Authorization', 'Bearer eyJhbGciOi…demo'] as [string, string]] : [])],
    responseHeaders: tunnel ? [] : [...(t.ct ? [['Content-Type', t.ct] as [string, string]] : []), ...(t.status === 302 ? [['Location', 'https://app.example.dev/callback?code=demo'] as [string, string]] : [])],
    timings: tunnel ? { connect: 20 } : { connect: 12, send: 0, wait: Math.max(1, (t.time ?? 0) - 15), receive: 3 },
    tls: u.protocol === 'https:' && !tunnel ? 'TLSv1.3 TLS_AES_128_GCM_SHA256' : '', serverIp: '203.0.113.' + (10 + (n % LIVE.length)),
    requestBody: tunnel ? sized(1_200) : t.method === 'POST' ? enc('{"items":[{"sku":"X1","qty":1}]}') : none, responseBody: body,
  };
  return demoDetail(d);
}

/** Canned exchanges, then a new one every LIVE_EVERY ms (at most 5 at once after a pause) */
function demoList(): FlowDetail[] {
  const now = Date.now();
  if (!demoFlows) { demoFlows = DEMO.map(demoDetail); demoAt = now; }
  let k = 0;
  while (now - demoAt >= LIVE_EVERY && k < 5) { demoFlows.push(liveDemo(demoNext++, now - k * 150)); demoAt += LIVE_EVERY; k++; }
  if (k === 5) demoAt = now;
  if (demoFlows.length > LIVE_KEEP) demoFlows.splice(0, demoFlows.length - LIVE_KEEP);
  return demoFlows;
}

const summaryOf = (d: FlowDetail): FlowSummary => {
  const { requestHeaders, responseHeaders, requestBody, responseBody, timings, tls, serverIp, version, respVersion, ...s } = d;
  return s;
};

/** HAR 1.2 of demo exchanges, built in the page (the bridge builds it for real captures) */
function demoHar(ids: number[], redact: boolean): string {
  const SECRET = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key)$/i;
  const hdrs = (h: [string, string][]) => h.map(([name, value]) => ({ name, value: redact && SECRET.test(name) ? '<redacted>' : value }));
  const list = demoList().filter((d) => (!ids.length || ids.includes(d.id)) && d.state !== 'tunnel' && d.method !== 'CONNECT');
  const entries = list.map((d) => {
    const u = new URL(d.url);
    const t = d.timings;
    return {
      startedDateTime: new Date(d.start).toISOString(), time: d.time ?? 0,
      request: {
        method: d.method, url: d.url, httpVersion: d.version, cookies: [], headers: hdrs(d.requestHeaders),
        queryString: [...u.searchParams].map(([name, value]) => ({ name, value })), headersSize: -1, bodySize: d.requestBody.size,
        ...(d.requestBody.text ? { postData: { mimeType: header(d.requestHeaders, 'content-type') || 'application/octet-stream', text: d.requestBody.text } } : {}),
      },
      response: {
        status: d.status, statusText: d.reason, httpVersion: d.respVersion, cookies: [], headers: hdrs(d.responseHeaders),
        content: { size: d.responseBody.size, mimeType: d.type || 'x-unknown', ...(d.responseBody.text ? { text: d.responseBody.text } : {}) },
        redirectURL: header(d.responseHeaders, 'location'), headersSize: -1, bodySize: d.responseBody.size,
      },
      cache: {}, timings: { blocked: -1, dns: -1, connect: t.connect ?? -1, ssl: -1, send: t.send ?? 0, wait: t.wait ?? 0, receive: t.receive ?? 0 },
      serverIPAddress: d.serverIp || undefined, comment: d.tags.join(', ') || undefined,
    };
  });
  return JSON.stringify({ log: { version: '1.2', creator: { name: 'proxy-explorer', version: 'demo' }, pages: [], entries } }, null, 1);
}

function demoCall(path: string, body: unknown): unknown {
  const info: BridgeInfo = {
    version: 'demo', proxy: '127.0.0.1:8888', settings: demoSettings, decrypt: true, mapDir: '~/.config/proxy-explorer/map',
    maxFlows: 1000, maxBody: 2097152, insecureUpstream: false, epoch: 'demo',
    ca: { name: 'Proxy Explorer local CA demo00', sha256: '00'.repeat(32).toUpperCase(), sha1: '00'.repeat(20).toUpperCase(), path: '~/.config/proxy-explorer/ca.pem', keyPath: '~/.config/proxy-explorer/ca-key.pem', notAfter: '2028-12-18', dir: '~/.config/proxy-explorer' },
  };
  const [p, qs] = path.split('?');
  const q = new URLSearchParams(qs);
  if (p === '/bridge' || p === '/capture') return info;
  if (p === '/settings') { Object.assign(demoSettings, body as object); return info; }
  if (p === '/flows') {
    const since = +(q.get('since') || 0);
    const list = demoList();
    const seq = list[list.length - 1].seq;
    return { epoch: 'demo', seq, full: since === 0, capture: true, flows: list.filter((d) => d.seq > since).map(summaryOf) };
  }
  if (p === '/flow') {
    const d = demoList().find((x) => x.id === +(q.get('id') || 0));
    if (!d) throw new BridgeError(404, 'no such flow');
    return d;
  }
  if (p === '/har') return demoHar((q.get('ids') || '').split(',').filter(Boolean).map(Number), q.get('redact') === '1');
  throw new BridgeError(409, 'demo: start the bridge to do this');
}
