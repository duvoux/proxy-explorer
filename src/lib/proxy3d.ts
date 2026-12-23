// /proxy 3D view: one capsule per host contacted, taller with the volume exchanged and coloured by its responses,
// standing on one platform per site (or per scheme). The client floats above them; each exchange of the last
// seconds runs as moving dots along the arc from the client to the host, so traffic can be watched live.
// Same Babylon.js scene as /k8s, /ceph and /aws (k8s3dScene.ts), downloaded the first time this view opens.

import { isLite, whenSized, QUALITIES, savedQuality, saveQuality, type Quality } from './render3d';
import { foldAside } from './controlRoom';
import { bytes, escapeHtml, type FlowSummary } from './proxy';
import type { Cluster3DScene, Flow3D, FlowVerdict, Node3D, Pick3D, Pod3D, PodState, Svc3D, World } from './k8s3dScene';

type Lang = 'fr' | 'en' | 'es';
type Group = 'site' | 'scheme';
type Scheme = 'http' | 'https' | 'tunnel';
const GROUPS: Group[] = ['site', 'scheme'];
const PREFS = 'proxy-3d';
/** An arc is drawn for a host seen within this window; its dots follow the exchanges of the last RATE_MS */
const LIVE_MS = 30_000;
const RATE_MS = 10_000;
const MAX_HOSTS = 300;
const CLIENT = '~client';

const L = {
  fr: {
    settings: 'Commandes et réglages', render: 'Rendu', qualities: { auto: 'auto', high: 'complet', low: 'léger' }, why: { auto: 'auto', forced: 'choisi', touch: 'appareil tactile' } as Record<string, string>, liteOn: 'rendu léger', liteOff: 'rendu complet',
    loading: 'chargement du moteur 3D…', noGl: 'WebGL indisponible dans ce navigateur : utilisez la liste.',
    home: 'recentrer', full: 'plein écran', client: 'client (vos applications)',
    help: 'glisser : tourner · ctrl/clic droit : déplacer · molette ou +/- : zoom · clic sur un hôte : filtrer la liste · clic sur le client : tout afficher',
    states: { ok: '2xx', warn: '3xx', pending: '4xx', bad: '5xx, erreur, TLS refusé', done: 'tunnel non déchiffré', term: 'en cours ou en pause' } as Record<PodState, string>,
    verdicts: { ok: 'échanges réussis', retrans: '4xx', dropped: '5xx ou erreur', unreplied: 'en attente (point d’arrêt)', denied: '' } as Record<FlowVerdict, string>,
    groupBy: 'Regrouper par', groups: { site: 'site', scheme: 'protocole' }, schemes: { http: 'HTTP', https: 'HTTPS déchiffré', tunnel: 'tunnel (non déchiffré)' },
    pick: 'Cliquez un hôte pour filtrer la liste ; la taille suit le volume échangé.', size: 'taille : volume échangé', live: 'points : échanges des 10 dernières secondes',
    status: (h: number, n: number, live: number) => `${h} hôte(s) · ${n} échange(s) · ${live} actif(s)`, empty: 'Aucun échange pour l’instant : la scène se remplit dès que le trafic passe par le proxy.',
    top: 'Hôtes les plus actifs', all: 'tout afficher', xch: 'échange(s)', vol: 'volume', last: 'dernier', filtered: 'liste filtrée sur', more: (n: number) => `${n} hôte(s) de plus non affiché(s)`,
  },
  en: {
    settings: 'Controls and settings', render: 'Rendering', qualities: { auto: 'auto', high: 'full', low: 'light' }, why: { auto: 'auto', forced: 'chosen', touch: 'touch device' } as Record<string, string>, liteOn: 'light rendering', liteOff: 'full rendering',
    loading: 'loading the 3D engine…', noGl: 'WebGL is not available in this browser: use the list.',
    home: 'recenter', full: 'full screen', client: 'client (your apps)',
    help: 'drag: rotate · ctrl/right drag: pan · wheel or +/-: zoom · click a host: filter the list · click the client: show all',
    states: { ok: '2xx', warn: '3xx', pending: '4xx', bad: '5xx, error, TLS refused', done: 'tunnel, not decrypted', term: 'in progress or paused' } as Record<PodState, string>,
    verdicts: { ok: 'successful exchanges', retrans: '4xx', dropped: '5xx or error', unreplied: 'waiting (breakpoint)', denied: '' } as Record<FlowVerdict, string>,
    groupBy: 'Group by', groups: { site: 'site', scheme: 'protocol' }, schemes: { http: 'HTTP', https: 'HTTPS decrypted', tunnel: 'tunnel (not decrypted)' },
    pick: 'Click a host to filter the list; size follows the volume exchanged.', size: 'size: volume exchanged', live: 'dots: exchanges of the last 10 seconds',
    status: (h: number, n: number, live: number) => `${h} host(s) · ${n} exchange(s) · ${live} active`, empty: 'No exchange yet: the scene fills up as soon as traffic goes through the proxy.',
    top: 'Busiest hosts', all: 'show all', xch: 'exchange(s)', vol: 'volume', last: 'last', filtered: 'list filtered on', more: (n: number) => `${n} more host(s) not shown`,
  },
  es: {
    settings: 'Controles y ajustes', render: 'Renderizado', qualities: { auto: 'auto', high: 'completo', low: 'ligero' }, why: { auto: 'auto', forced: 'elegido', touch: 'dispositivo táctil' } as Record<string, string>, liteOn: 'renderizado ligero', liteOff: 'renderizado completo',
    loading: 'cargando el motor 3D…', noGl: 'WebGL no está disponible en este navegador: use la lista.',
    home: 'recentrar', full: 'pantalla completa', client: 'cliente (sus aplicaciones)',
    help: 'arrastrar: girar · ctrl/clic derecho: desplazar · rueda o +/-: zoom · clic en un host: filtrar la lista · clic en el cliente: mostrar todo',
    states: { ok: '2xx', warn: '3xx', pending: '4xx', bad: '5xx, error, TLS rechazado', done: 'túnel sin descifrar', term: 'en curso o en pausa' } as Record<PodState, string>,
    verdicts: { ok: 'intercambios correctos', retrans: '4xx', dropped: '5xx o error', unreplied: 'en espera (punto de parada)', denied: '' } as Record<FlowVerdict, string>,
    groupBy: 'Agrupar por', groups: { site: 'sitio', scheme: 'protocolo' }, schemes: { http: 'HTTP', https: 'HTTPS descifrado', tunnel: 'túnel (sin descifrar)' },
    pick: 'Haga clic en un host para filtrar la lista; el tamaño sigue el volumen intercambiado.', size: 'tamaño: volumen intercambiado', live: 'puntos: intercambios de los últimos 10 segundos',
    status: (h: number, n: number, live: number) => `${h} host(s) · ${n} intercambio(s) · ${live} activo(s)`, empty: 'Ningún intercambio por ahora: la escena se llena en cuanto el tráfico pasa por el proxy.',
    top: 'Hosts más activos', all: 'mostrar todo', xch: 'intercambio(s)', vol: 'volumen', last: 'último', filtered: 'lista filtrada por', more: (n: number) => `${n} host(s) más sin mostrar`,
  },
};

/** Same colours as the scene's capsules and arcs (k8s3dScene PAL / FLOW_COLORS) */
const STATE_COLORS: Record<PodState, string> = { ok: '#2bff88', warn: '#ffd23f', pending: '#ff9f1c', bad: '#ff3b4e', term: '#9ca3af', done: '#6b7280' };
const LEGEND: PodState[] = ['ok', 'warn', 'pending', 'bad', 'done', 'term'];
const ARC_COLORS: [FlowVerdict, string][] = [['ok', '#36e7ff'], ['retrans', '#ffd23f'], ['dropped', '#ff3b4e'], ['unreplied', '#ff9f1c']];
const field = 'bg-black/40 border border-terminal-green/40 rounded px-1 py-0.5 text-terminal-white text-xs';
const btn = 'border border-terminal-green/40 text-terminal-green hover:bg-terminal-green/10 rounded px-2 py-0.5 text-xs';

/** What one exchange says about its host */
export function flowState(f: FlowSummary): PodState {
  if (f.state === 'tunnel') return 'done';
  if (f.state === 'error' || f.status >= 500) return 'bad';
  if (f.state === 'pending' || f.state.startsWith('paused')) return 'term';
  if (f.status >= 400) return 'pending';
  if (f.status >= 300) return 'warn';
  return 'ok';
}
const VERDICT: Record<PodState, FlowVerdict> = { ok: 'ok', warn: 'ok', done: 'ok', pending: 'retrans', bad: 'dropped', term: 'unreplied' };
/** Worst first: what colours a host and its arc */
const SEVERITY: PodState[] = ['bad', 'pending', 'term', 'ok', 'warn', 'done'];

/** example.com for api.example.com (co.uk-style suffixes keep one more label); IPs and single labels unchanged */
export function siteOf(host: string): string {
  if (/^[\d.]+$/.test(host) || host.includes(':') || !host.includes('.')) return host;
  const p = host.split('.');
  const n = p.length >= 3 && p[p.length - 1].length === 2 && p[p.length - 2].length <= 3 ? 3 : 2;
  return p.slice(-n).join('.');
}
const schemeOf = (f: FlowSummary): Scheme => (f.state === 'tunnel' || f.method === 'CONNECT' ? 'tunnel' : f.scheme === 'https' ? 'https' : 'http');

export interface HostData {
  key: string; host: string; port: number; site: string; scheme: Scheme;
  n: number; bytes: number; last: number; counts: Record<PodState, number>; state: PodState; recent: number; recentState: PodState | null;
}
interface GroupData { key: string; filter: string; hosts: number }

/** Hosts seen in the captured exchanges, busiest first */
export function hostsOf(flows: Iterable<FlowSummary>, now = Date.now()): HostData[] {
  const by = new Map<string, HostData>();
  for (const f of flows) {
    const scheme = schemeOf(f);
    const dflt = (f.scheme === 'https' ? 443 : 80) === f.port;
    const key = dflt ? f.host : `${f.host}:${f.port}`;
    let h = by.get(key);
    if (!h) {
      h = { key, host: f.host, port: f.port, site: siteOf(f.host), scheme, n: 0, bytes: 0, last: 0, counts: { ok: 0, warn: 0, pending: 0, bad: 0, done: 0, term: 0 }, state: 'ok', recent: 0, recentState: null };
      by.set(key, h);
    }
    const s = flowState(f);
    h.n++;
    h.bytes += f.reqSize + f.respSize;
    h.last = Math.max(h.last, f.start);
    h.counts[s]++;
    if (scheme !== 'tunnel') h.scheme = scheme;
    // a paused exchange stays live until it is resumed
    if (now - f.start < RATE_MS || s === 'term') {
      h.recent++;
      if (!h.recentState || SEVERITY.indexOf(s) < SEVERITY.indexOf(h.recentState)) h.recentState = s;
    }
  }
  for (const h of by.values()) {
    const worst = SEVERITY.find((s) => s !== 'ok' && s !== 'warn' && s !== 'done' && h.counts[s]);
    h.state = worst ?? (h.counts.ok || h.counts.warn ? (h.counts.ok >= h.counts.warn ? 'ok' : 'warn') : 'done');
  }
  return [...by.values()].sort((a, b) => b.bytes - a.bytes || b.n - a.n);
}

export interface Proxy3DOptions {
  lang: Lang;
  /** Sets the list filter ('' shows everything) */
  onFilter: (q: string) => void;
}

/** Puts the new list in place while keeping each host's button: a refresh between press and release, or under the
    keyboard focus, must not lose the click */
function syncHosts(ul: Element, html: string) {
  const next = document.createElement('ul');
  next.innerHTML = html;
  const key = (li: Element) => li.querySelector<HTMLElement>('[data-host]')?.dataset.host ?? '';
  const old = new Map([...ul.children].map((li) => [key(li), li]));
  const wanted = [...next.children].map((li) => {
    const had = old.get(key(li));
    if (!had) return li;
    if (had.innerHTML !== li.innerHTML) {
      const [a, b] = [had.firstElementChild, li.firstElementChild];
      if (a && b) { a.className = b.className; a.innerHTML = b.innerHTML; } else had.innerHTML = li.innerHTML;
    }
    return had;
  });
  for (const li of [...ul.children]) if (!wanted.includes(li)) li.remove();
  wanted.forEach((li, i) => { if (ul.children[i] !== li) ul.insertBefore(li, ul.children[i] ?? null); });
}

export class Proxy3DView {
  private T: (typeof L)['fr'];
  private scene: Cluster3DScene | null = null;
  private loading: Promise<void> | null = null;
  private visible = false;
  private flows: FlowSummary[] = [];
  private dirty = false;
  private tick = 0;
  private group: Group = 'site';
  private canvas: HTMLCanvasElement;
  private tip: HTMLElement;
  private info: HTMLElement;
  private status: HTMLElement;
  private stage: HTMLElement;
  private hostsHtml = '';
  private quality: Quality = savedQuality();
  private lite = isLite(this.quality);

  constructor(private el: HTMLElement, private o: Proxy3DOptions) {
    const T = (this.T = L[o.lang]);
    const dot = (c: string, shape = 'rounded-full') => `<span class="inline-block w-3 h-3 ${shape}" style="background:${c};box-shadow:0 0 6px ${c}"></span>`;
    el.innerHTML = `
      <div class="grid gap-3 items-start lg:grid-cols-[1fr_16rem]">
        <div data-stage class="relative border border-terminal-green/30 rounded overflow-hidden bg-black">
          <canvas data-canvas tabindex="0" aria-label="3D: hosts contacted through the proxy" class="block w-full outline-none touch-none" style="height: 48vh"></canvas>
          <div data-tip class="pointer-events-none absolute z-10 max-w-xs bg-gray-900/95 border border-terminal-green/30 rounded px-2 py-1 text-xs text-terminal-white whitespace-pre-line" hidden></div>
          <p data-status class="absolute left-2 bottom-2 right-2 text-xs text-terminal-dim"></p>
          <div class="absolute right-2 top-2 flex gap-1">
            <button data-act="home" type="button" class="${btn} bg-black/60">⌂ ${T.home}</button>
            <button data-act="full" type="button" class="${btn} bg-black/60">⛶ ${T.full}</button>
          </div>
        </div>
        <aside data-legend class="space-y-3 text-xs">
          <label class="flex items-center justify-between gap-2 text-terminal-dim">${T.groupBy}<select data-group class="${field}">${GROUPS.map((g) => `<option value="${g}">${T.groups[g]}</option>`).join('')}</select></label>
          <ul class="space-y-0.5 text-terminal-white">
            ${LEGEND.map((s) => `<li class="flex items-center gap-2">${dot(STATE_COLORS[s])}${T.states[s]} <span data-count="${s}" class="text-terminal-dim ml-auto"></span></li>`).join('')}
          </ul>
          <ul class="space-y-0.5 text-terminal-white">
            ${ARC_COLORS.map(([v, c]) => `<li class="flex items-center gap-2"><span class="inline-block w-4 h-1" style="background:${c}"></span>${T.verdicts[v]}</li>`).join('')}
          </ul>
          <p class="text-terminal-dim">${T.size} · ${T.live}</p>
          <div><p class="text-terminal-dim mb-1">${T.top} <button type="button" data-act="all" class="${btn} ml-1">${T.all}</button></p><ul data-hosts class="space-y-0.5"></ul></div>
          <p data-help class="text-terminal-dim">${T.help}</p>
          <label data-qwrap class="flex items-center justify-between gap-2 text-terminal-dim">${T.render}<select data-quality class="${field}">${QUALITIES.map((q) => `<option value="${q}">${T.qualities[q]}</option>`).join('')}</select></label>
          <p data-diag class="text-terminal-dim break-words"></p>
          <div data-info class="border border-terminal-green/20 rounded p-2 text-terminal-white whitespace-pre-wrap break-words">${T.pick}</div>
        </aside>
      </div>`;
    const q = <E extends HTMLElement>(s: string) => el.querySelector(s) as E;
    foldAside(el.querySelector('aside'), [q('[data-help]'), q('[data-qwrap]'), q('[data-diag]')], T.settings);
    this.canvas = q('[data-canvas]');
    this.tip = q('[data-tip]');
    this.info = q('[data-info]');
    this.status = q('[data-status]');
    this.stage = q('[data-stage]');
    try { const g = JSON.parse(localStorage.getItem(PREFS) || '{}').group; if (GROUPS.includes(g)) this.group = g; } catch { /* default */ }
    const gs = q<HTMLSelectElement>('[data-group]');
    gs.value = this.group;
    gs.addEventListener('change', () => {
      this.group = gs.value as Group;
      try { localStorage.setItem(PREFS, JSON.stringify({ group: this.group })); } catch { /* private mode */ }
      this.rebuild();
      setTimeout(() => this.scene?.home(), 300);
    });
    const qs = q<HTMLSelectElement>('[data-quality]');
    qs.value = this.quality;
    qs.addEventListener('change', () => {
      this.quality = qs.value as Quality;
      saveQuality(this.quality);
      this.lite = isLite(this.quality);
      this.scene?.dispose();
      this.scene = null;
      this.loading = null;
      if (this.visible) this.show();
    });
    el.addEventListener('click', (e) => {
      const act = (e.target as HTMLElement).closest<HTMLElement>('button[data-act]')?.dataset.act;
      const host = (e.target as HTMLElement).closest<HTMLElement>('button[data-host]')?.dataset.host;
      // same as a click on the capsule: the camera flies to it and the list is filtered
      if (host) {
        const h = hostsOf(this.flows).find((x) => x.key === host);
        if (h) { this.o.onFilter(`host:=${h.host}`); this.scene?.select('pod', host, true); }
        return;
      }
      if (act === 'all') { this.o.onFilter(''); this.info.textContent = this.T.pick; return; }
      if (act === 'home') this.scene?.home();
      else if (act === 'full') {
        if (document.fullscreenElement === this.stage) document.exitFullscreen();
        else this.stage.requestFullscreen?.().catch(() => {});
      }
    });
    document.addEventListener('fullscreenchange', () => {
      this.canvas.style.height = document.fullscreenElement === this.stage ? '100vh' : '48vh';
    });
  }

  get isVisible() { return this.visible; }

  show() {
    this.visible = true;
    this.ensureScene().then(() => {
      if (!this.visible || !this.scene) return;
      this.scene.start();
      this.rebuild();
    });
    // dots fade out as exchanges age, even when nothing new arrives
    clearInterval(this.tick);
    this.tick = window.setInterval(() => { if (!document.hidden) this.rebuild(); }, 2000);
  }

  hide() {
    this.visible = false;
    clearInterval(this.tick);
    this.scene?.stop();
    this.tip.hidden = true;
  }

  /** New exchanges: drawn at the next animation frame (several polls in one frame cost one rebuild) */
  update(flows: Iterable<FlowSummary>) {
    this.flows = [...flows];
    if (!this.visible || this.dirty) return;
    this.dirty = true;
    requestAnimationFrame(() => { this.dirty = false; this.rebuild(); });
  }

  private setStatus(text: string, bad = false) {
    this.status.className = `absolute left-2 bottom-2 right-2 text-xs ${bad ? 'text-terminal-red' : 'text-terminal-dim'}`;
    this.status.textContent = text;
  }

  private ensureScene(): Promise<void> {
    if (this.scene) return Promise.resolve();
    if (this.loading) return this.loading;
    const gl = document.createElement('canvas').getContext('webgl2') ?? document.createElement('canvas').getContext('webgl');
    if (!gl) { this.setStatus(this.T.noGl, true); return Promise.resolve(); }
    this.setStatus(this.T.loading);
    this.loading = whenSized(this.canvas).then(() => import('./k8s3dScene')).then(({ createClusterScene }) => {
      this.lite = isLite(this.quality);
      this.scene = createClusterScene(this.canvas, {
        shape: 'capsule',
        hubLabels: true,
        flows: true,
        gauges: ['', ''],
        lite: this.lite.lite,
        reducedMotion: matchMedia('(prefers-reduced-motion: reduce)').matches,
        envUrl: '/k8s/3d/studio.env',
        onHover: (p, x, y) => this.hover(p, x, y),
        onSelect: (p) => this.select(p),
      });
      const d = this.el.querySelector('[data-diag]');
      if (d) d.textContent = `${this.scene.info()} · ${this.lite.lite ? this.T.liteOn : this.T.liteOff} (${this.T.why[this.lite.why] ?? this.lite.why})`;
      this.setStatus('');
    }).catch((e) => this.setStatus(`${this.T.noGl} (${(e as Error).message})`, true));
    return this.loading;
  }

  private groupOf(h: HostData): { key: string; label: string; filter: string } {
    if (this.group === 'scheme') {
      const f = h.scheme === 'tunnel' ? 'state:tunnel' : h.scheme === 'https' ? '/^https:/ -state:tunnel' : '/^http:/';
      return { key: h.scheme, label: this.T.schemes[h.scheme], filter: f };
    }
    return { key: h.site, label: h.site, filter: `host:${h.site}` };
  }

  private rebuild() {
    if (!this.scene || !this.visible) return;
    const T = this.T;
    const all = hostsOf(this.flows);
    const hosts = all.slice(0, MAX_HOSTS);
    const now = Date.now();
    const maxB = Math.max(1, ...hosts.map((h) => h.bytes));
    const groups = new Map<string, { label: string; filter: string; hosts: HostData[] }>();
    const pods: Pod3D[] = hosts.map((h, i) => {
      const g = this.groupOf(h);
      (groups.get(g.key) ?? groups.set(g.key, { label: g.label, filter: g.filter, hosts: [] }).get(g.key)!).hosts.push(h);
      return {
        id: h.key, ns: h.site, name: h.key, node: g.label, state: h.state, data: h,
        // height follows the volume (square root: a big download does not flatten every other host)
        h: 0.45 + 1.55 * Math.sqrt(h.bytes / maxB),
        sort: `${String(i).padStart(4, '0')}`,
      };
    });
    const nodes: Node3D[] = [...groups.values()].map((g) => {
      const worst = SEVERITY.find((s) => g.hosts.some((h) => h.state === s)) ?? 'ok';
      const n = g.hosts.reduce((a, h) => a + h.n, 0);
      return {
        name: g.label, state: (worst === 'bad' ? 'bad' : worst === 'pending' || worst === 'term' ? 'warn' : 'ok') as Node3D['state'], cpu: null, mem: null,
        sub: `${g.hosts.length} host(s) · ${n} ${T.xch}`, data: { key: g.label, filter: g.filter, hosts: g.hosts.length } satisfies GroupData,
      };
    }).sort((a, b) => a.name.localeCompare(b.name));
    const svcs: Svc3D[] = hosts.length ? [{ id: CLIENT, ns: '', name: T.client, pods: hosts.map((h) => ({ id: h.key, ready: true })), data: null }] : [];
    const flows: Flow3D[] = hosts.filter((h) => now - h.last < LIVE_MS || h.recentState === 'term').map((h) => ({
      id: h.key,
      from: { kind: 'svc', id: CLIENT },
      to: { kind: 'pod', id: h.key },
      // a host with nothing in the last seconds keeps a faint arc and one slow dot until LIVE_MS
      rate: Math.min(1, h.recent / 5),
      verdict: VERDICT[h.recentState ?? h.state],
    }));
    const world: World = { nodes, pods, svcs, waiting: '', flows };
    this.scene.update(world);
    const counts = { ok: 0, warn: 0, pending: 0, bad: 0, done: 0, term: 0 } as Record<PodState, number>;
    for (const h of all) counts[h.state]++;
    for (const s of LEGEND) {
      const e = this.el.querySelector(`[data-count="${s}"]`);
      if (e) e.textContent = counts[s] ? String(counts[s]) : '';
    }
    const top = hosts.slice(0, 8).map((h) => `<li><button type="button" data-host="${escapeHtml(h.key)}" class="w-full flex items-center gap-2 rounded px-1 border border-transparent hover:border-terminal-green/40 text-left text-terminal-white"><span class="inline-block w-2.5 h-2.5 rounded-full shrink-0" style="background:${STATE_COLORS[h.state]}"></span><span class="truncate">${escapeHtml(h.key)}</span><span class="ml-auto text-terminal-dim">${h.n} · ${escapeHtml(bytes(h.bytes))}</span></button></li>`).join('');
    if (top !== this.hostsHtml) { this.hostsHtml = top; syncHosts(this.el.querySelector('[data-hosts]')!, top); }
    const n = all.reduce((a, h) => a + h.n, 0);
    const st = all.length ? T.status(all.length, n, flows.length) + (all.length > hosts.length ? ` · ${T.more(all.length - hosts.length)}` : '') : T.empty;
    this.setStatus(st, counts.bad > 0);
  }

  private describe(p: NonNullable<Pick3D>): string {
    const T = this.T;
    if (p.kind === 'pod') {
      const h = p.pod.data as HostData;
      return [
        h.key,
        `${T.schemes[h.scheme]} · ${h.n} ${T.xch} · ${T.vol} ${bytes(h.bytes)}`,
        ...LEGEND.filter((s) => h.counts[s]).map((s) => `${T.states[s]} : ${h.counts[s]}`),
        `${T.last} ${new Date(h.last).toLocaleTimeString()}`,
      ].join('\n');
    }
    if (p.kind === 'node') {
      return `${T.groups[this.group]} ${p.node.name}\n${p.node.sub}`;
    }
    return T.client;
  }

  private hover(p: Pick3D, x: number, y: number) {
    if (!p) { this.tip.hidden = true; return; }
    this.tip.textContent = this.describe(p);
    this.tip.style.left = `${Math.max(0, Math.min(x + 14, this.canvas.clientWidth - 280))}px`;
    this.tip.style.top = `${y + 14}px`;
    this.tip.hidden = false;
  }

  private select(p: Pick3D) {
    if (!p) { this.info.textContent = this.T.pick; return; }
    const q = p.kind === 'pod' ? `host:=${(p.pod.data as HostData).host}` : p.kind === 'node' ? (p.node.data as GroupData).filter : '';
    this.o.onFilter(q);
    this.info.innerHTML = escapeHtml(this.describe(p)) + (q ? `\n\n<span class="text-terminal-dim">${escapeHtml(this.T.filtered)}</span> <code class="text-terminal-cyan">${escapeHtml(q)}</code>` : '');
  }
}
