'use strict';

/* NullTunnel — Daemon (API local + dashboard).
 *
 * Servidor HTTP em 127.0.0.1:<port> (padrão 3978):
 *   - serve a UI estática (web/) sem token;
 *   - /api/* exige o token de acesso (arquivo <data_dir>/access_token, criado
 *     na primeira execução — só a janela nativa conhece; navegador → 403);
 *   - SSE em /api/stream entrega os eventos do proxy em tempo real;
 *   - bloqueio por senha da UI administrativa (mesmo contrato do NullGuard).
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const { performance } = require('node:perf_hooks');

const ACCESS_TOKEN_FILE = 'access_token';
const VERSION = require('../package.json').version;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

// CSP rígida — a UI só carrega recursos locais (mesma política do NullPass).
const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
  "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; " +
  "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

class Daemon {
  constructor(opts) {
    this.dataDir = opts.dataDir;
    this.port = opts.port || 3978;
    this.webDir = opts.webDir || path.join(__dirname, '..', 'web');
    this.rules = opts.rules;
    this.proxy = opts.proxy;
    this.audit = opts.audit;
    this.resolver = opts.resolver || null;
    this.mitm = opts.mitm || null;
    this.muter = opts.muter || null;
    this.startedAt = Date.now();
    this.sseClients = new Set();
    this.lock = { locked: false, token: null };
    this.accessToken = this._loadAccessToken();
    this.egress = { ip: null, masked: null, at: 0, error: null };
    this._cpu = { last: null, pct: 0 };
    this.server = null;
  }

  _loadAccessToken() {
    const p = path.join(this.dataDir, ACCESS_TOKEN_FILE);
    try {
      const t = fs.readFileSync(p, 'utf-8').trim();
      if (t) return t;
    } catch {}
    fs.mkdirSync(this.dataDir, { recursive: true });
    const tok = crypto.randomBytes(24).toString('hex');
    fs.writeFileSync(p, tok, { mode: 0o600 });
    return tok;
  }

  // ---- proc stats (CPU % e RSS a partir de /proc/self) ----

  _procStats() {
    let ramMb = 0;
    try {
      const status = fs.readFileSync('/proc/self/status', 'utf-8');
      const m = /^VmRSS:\s+(\d+)\s+kB$/m.exec(status);
      if (m) ramMb = Math.round(Number(m[1]) / 1024);
    } catch {}
    let cpuPct = 0;
    try {
      const stat = fs.readFileSync('/proc/self/stat', 'utf-8');
      // campo 14 (utime) e 15 (stime) — depois do comm entre parênteses
      const open = stat.lastIndexOf(')');
      const parts = stat.slice(open + 2).split(' ');
      const utime = Number(parts[11] || 0) + Number(parts[12] || 0);
      const now = performance.now();
      if (this._cpu.last) {
        const dT = (now - this._cpu.last.t) / 1000; // segundos
        const dU = (utime - this._cpu.last.u) / 100; // ticks (CLK_TCK=100)
        cpuPct = dT > 0 ? Math.min(100, Math.max(0, (dU / dT) * 100)) : 0;
      }
      this._cpu.last = { t: now, u: utime };
    } catch {}
    return { cpuPct: Math.round(cpuPct * 10) / 10, ramMb };
  }

  // ---- IP público de saída (best-effort, com timeout) ----

  /** Busca o IP público DIRETO (internet comum). */
  async _fetchDirectIp() {
    const endpoints = [
      'https://api.ipify.org?format=json',
      'https://ifconfig.me/ip',
      'https://icanhazip.com',
    ];
    for (const url of endpoints) {
      try {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 4000);
        const res = await fetch(url, { signal: ctrl.signal });
        clearTimeout(timer);
        if (!res.ok) continue;
        const text = (await res.text()).trim();
        const m = /(\d{1,3}(?:\.\d{1,3}){3})/.exec(text);
        if (m) return m[1];
      } catch {}
    }
    return null;
  }

  /** IP público visto através da rede Tor (se o SOCKS do Tor responder). */
  _fetchMaskedIp(torSocks) {
    return new Promise((resolve) => {
      const [tHost, tPort] = String(torSocks || '127.0.0.1:9052').split(':');
      execFile('curl', ['--socks5-hostname', `${tHost}:${Number(tPort) || 9052}`, '-m', '6', '-s', 'https://api.ipify.org'], (err, stdout) => {
        if (err || !stdout) return resolve(null);
        const m = /(\d{1,3}(?:\.\d{1,3}){3})/.exec(String(stdout).trim());
        resolve(m ? m[1] : null);
      });
    });
  }

  async _fetchEgress() {
    const [ip, masked] = await Promise.all([
      this._fetchDirectIp(),
      this._fetchMaskedIp(this.rules.get().tor_socks),
    ]);
    this.egress = {
      ip,
      masked,
      at: Date.now(),
      error: ip ? null : 'indisponível (offline?)',
    };
  }

  start() {
    return new Promise((resolve, reject) => {
      const server = http.createServer((req, res) => this._handle(req, res));
      server.on('error', reject);
      server.listen(this.port, '127.0.0.1', () => {
        this.server = server;
        this.port = server.address().port;
        void this._fetchEgress();
        resolve();
      });
    });
  }

  stop() {
    if (this.server) this.server.close();
    this.server = null;
    for (const res of this.sseClients) {
      try { res.end(); } catch {}
    }
    this.sseClients.clear();
  }

  /** Envia um evento (linha JSON) para todos os assinantes SSE. */
  broadcast(ev) {
    const payload = `data: ${JSON.stringify(ev)}\n\n`;
    for (const res of this.sseClients) {
      try {
        res.write(payload);
      } catch {
        this.sseClients.delete(res);
      }
    }
  }

  _send(res, code, body, type = 'application/json; charset=utf-8') {
    res.writeHead(code, {
      'Content-Type': type,
      'Cache-Control': 'no-store',
      'Content-Security-Policy': CSP,
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Frame-Options': 'DENY',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Resource-Policy': 'same-origin',
    });
    res.end(body);
  }

  _json(res, code, obj) {
    this._send(res, code, JSON.stringify(obj));
  }

  _readBody(req, max = 1 << 20) {
    return new Promise((resolve, reject) => {
      let buf = Buffer.alloc(0);
      req.on('data', (c) => {
        buf = Buffer.concat([buf, c]);
        if (buf.length > max) {
          reject(new Error('payload muito grande'));
          req.destroy();
        }
      });
      req.on('end', () => resolve(buf.toString('utf-8')));
      req.on('error', reject);
    });
  }

  _isAuthorized(req, url) {
    const q = url.searchParams.get('token');
    const h = req.headers['x-nulltunnel-token'];
    return q === this.accessToken || h === this.accessToken;
  }

  _requireUnlocked(req, url) {
    if (!this.lock.locked) return true;
    return url.searchParams.get('stoken') === this.lock.token;
  }

  async _handle(req, res) {
    const url = new URL(req.url, 'http://127.0.0.1');
    const p = url.pathname;

    // --- estáticos (sem token — não contêm dados sensíveis) ---
    if (req.method === 'GET' && ['/', '/app.css', '/app.js'].includes(p)) {
      const file = p === '/' ? 'index.html' : p.slice(1);
      const full = path.join(this.webDir, file);
      try {
        const data = fs.readFileSync(full);
        this._send(res, 200, data, MIME[path.extname(full)] || 'application/octet-stream');
      } catch {
        this._send(res, 404, 'não encontrado', 'text/plain; charset=utf-8');
      }
      return;
    }

    // --- API (exige token de acesso) ---
    if (!p.startsWith('/api/')) {
      this._send(res, 404, 'não encontrado', 'text/plain; charset=utf-8');
      return;
    }
    if (!this._isAuthorized(req, url)) {
      this._json(res, 403, { error: 'acesso negado — dashboard disponível apenas na janela nativa do NullTunnel' });
      return;
    }

    const m = this.proxy.metrics;

    try {
      if (req.method === 'GET' && p === '/api/status') {
        const stats = this._procStats();
        this._json(res, 200, {
          active: true,
          version: VERSION,
          data_dir: this.dataDir,
          uptime_secs: Math.round((Date.now() - this.startedAt) / 1000),
          port: this.port,
          proxy_port: this.proxy.proxyPort,
          tor_socks: this.rules.get().tor_socks,
          ...this.rules.get(),
          ...m,
          bandwidth_saved_bytes: m.bytes_saved,
          egress_ip: this.egress.ip,
          egress_masked: this.egress.masked,
          egress_error: this.egress.error,
          doh_stats: this.resolver ? this.resolver.stats : null,
          muter_state: this.muter ? this.muter.state : null,
          mitm_ca: this.mitm ? { cert: this.mitm.caPemPath, exists: fs.existsSync(this.mitm.caPemPath) } : null,
          cpu_pct: stats.cpuPct,
          ram_mb: stats.ramMb,
        });
        return;
      }

      if (req.method === 'POST' && p === '/api/refresh-egress') {
        await this._fetchEgress();
        this._json(res, 200, this.egress);
        return;
      }

      if (req.method === 'GET' && p === '/api/mitm-ca') {
        if (!this.mitm) return this._json(res, 200, { cert: null });
        await this.mitm.ensureCa();
        this._json(res, 200, { cert: this.mitm.caPemPath, exists: true });
        return;
      }

      if (req.method === 'POST' && p === '/api/mitm-open') {
        if (!this.mitm) return this._json(res, 400, { error: 'MITM não disponível' });
        await this.mitm.ensureCa();
        try {
          execFile('xdg-open', [this.mitm.dir], () => {});
          this._json(res, 200, { ok: true, dir: this.mitm.dir });
        } catch {
          this._json(res, 500, { error: 'falha ao abrir a pasta' });
        }
        return;
      }

      if (req.method === 'GET' && p === '/api/events') {
        const limit = Number(url.searchParams.get('limit')) || 100;
        const events = this.proxy.recent ? this.proxy.recent(limit) : [];
        this._json(res, 200, events);
        return;
      }

      if (req.method === 'GET' && p === '/api/stream') {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-store',
          'Connection': 'keep-alive',
          'X-Accel-Buffering': 'no',
        });
        res.write('retry: 2000\n\n');
        this.sseClients.add(res);
        req.on('close', () => this.sseClients.delete(res));
        return;
      }

      if (req.method === 'GET' && p === '/api/config') {
        this._json(res, 200, this.rules.get());
        return;
      }

      if (req.method === 'POST' && p === '/api/config') {
        if (!this._requireUnlocked(req, url)) return this._json(res, 403, { error: 'dashboard bloqueado' });
        const body = JSON.parse(await this._readBody(req));
        this._json(res, 200, this.rules.setOptions(body));
        return;
      }

      if (req.method === 'GET' && p === '/api/processes') {
        this._json(res, 200, this.proxy.appStats ? this.proxy.appStats() : []);
        return;
      }

      if (req.method === 'POST' && p === '/api/app-rule') {
        if (!this._requireUnlocked(req, url)) return this._json(res, 403, { error: 'dashboard bloqueado' });
        const body = JSON.parse(await this._readBody(req));
        const ok = this.rules.setAppRule(body.app, body.rule);
        this._json(res, ok ? 200 : 400, ok ? { ok: true } : { error: 'regra inválida' });
        return;
      }

      if (req.method === 'POST' && p === '/api/app-telemetry') {
        if (!this._requireUnlocked(req, url)) return this._json(res, 403, { error: 'dashboard bloqueado' });
        const body = JSON.parse(await this._readBody(req));
        const ok = this.rules.setAppTelemetry(body.app, Boolean(body.enabled));
        this._json(res, ok ? 200 : 400, ok ? { ok: true } : { error: 'aplicação inválida' });
        return;
      }

      if (req.method === 'POST' && p === '/api/domain') {
        if (!this._requireUnlocked(req, url)) return this._json(res, 403, { error: 'dashboard bloqueado' });
        const body = JSON.parse(await this._readBody(req));
        const r = this.rules.addDomain(body.domain);
        this._json(res, r.ok ? 200 : 400, r);
        return;
      }

      if (req.method === 'POST' && p === '/api/domain/remove') {
        if (!this._requireUnlocked(req, url)) return this._json(res, 403, { error: 'dashboard bloqueado' });
        const body = JSON.parse(await this._readBody(req));
        this._json(res, 200, this.rules.removeDomain(body.domain));
        return;
      }

      if (req.method === 'POST' && p === '/api/regex') {
        if (!this._requireUnlocked(req, url)) return this._json(res, 403, { error: 'dashboard bloqueado' });
        const body = JSON.parse(await this._readBody(req));
        const r = this.rules.addRegex(body.pattern);
        this._json(res, r.ok ? 200 : 400, r);
        return;
      }

      if (req.method === 'POST' && p === '/api/regex/remove') {
        if (!this._requireUnlocked(req, url)) return this._json(res, 403, { error: 'dashboard bloqueado' });
        const body = JSON.parse(await this._readBody(req));
        this._json(res, 200, this.rules.removeRegex(body.pattern));
        return;
      }

      if (req.method === 'GET' && p === '/api/audit') {
        const limit = Number(url.searchParams.get('limit')) || 200;
        this._json(res, 200, { entries: this.audit.list(limit), head: this.audit.head() });
        return;
      }

      if (req.method === 'POST' && p === '/api/audit/verify') {
        const report = this.audit.verify();
        this._json(res, 200, report);
        return;
      }

      // ---- bloqueio por senha da UI administrativa ----
      if (req.method === 'GET' && p === '/api/lock/status') {
        this._json(res, 200, {
          locked: this.lock.locked && this._hasPassword(),
          has_password: this._hasPassword(),
        });
        return;
      }
      if (req.method === 'POST' && p === '/api/lock/set') {
        const body = JSON.parse(await this._readBody(req));
        const pw = String(body.password || '');
        if (pw.length < 4) return this._json(res, 400, { error: 'senha muito curta (mínimo 4 caracteres)' });
        if (this._hasPassword()) return this._json(res, 400, { error: 'senha já definida; use /api/lock/change' });
        this._setPassword(pw);
        this.lock.token = crypto.randomBytes(16).toString('hex');
        this.lock.locked = false;
        this._json(res, 200, { ok: true, token: this.lock.token });
        return;
      }
      if (req.method === 'POST' && p === '/api/lock/change') {
        if (!this._requireUnlocked(req, url)) return this._json(res, 403, { error: 'dashboard bloqueado' });
        const body = JSON.parse(await this._readBody(req));
        const pw = String(body.password || '');
        if (pw.length < 4) return this._json(res, 400, { error: 'senha muito curta (mínimo 4 caracteres)' });
        this._setPassword(pw);
        this._json(res, 200, { ok: true });
        return;
      }
      if (req.method === 'POST' && p === '/api/unlock') {
        const body = JSON.parse(await this._readBody(req));
        const ok = this._verifyPassword(String(body.password || ''));
        if (!ok) return this._json(res, 401, { error: 'senha incorreta' });
        this.lock.token = crypto.randomBytes(16).toString('hex');
        this.lock.locked = false;
        this._json(res, 200, { ok: true, token: this.lock.token });
        return;
      }
      if (req.method === 'POST' && p === '/api/lock') {
        if (this._hasPassword()) {
          this.lock.locked = true;
          this.lock.token = null;
        }
        this._json(res, 200, { ok: true });
        return;
      }

      this._json(res, 404, { error: 'rota não encontrada' });
    } catch (err) {
      this._json(res, 500, { error: String(err.message || err) });
    }
  }

  // ---- senha da UI (hash com salt em <data_dir>/lock.json) ----

  _lockPath() {
    return path.join(this.dataDir, 'lock.json');
  }

  _readLockFile() {
    try {
      return JSON.parse(fs.readFileSync(this._lockPath(), 'utf-8'));
    } catch {
      return null;
    }
  }

  _hasPassword() {
    const l = this._readLockFile();
    return Boolean(l && l.salt && l.hash);
  }

  _setPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(password, salt, 32).toString('hex');
    fs.writeFileSync(this._lockPath(), JSON.stringify({ salt, hash }), { mode: 0o600 });
  }

  _verifyPassword(password) {
    const l = this._readLockFile();
    if (!l || !l.salt || !l.hash) return false;
    const h = crypto.scryptSync(password, l.salt, 32).toString('hex');
    return crypto.timingSafeEqual(Buffer.from(h, 'hex'), Buffer.from(l.hash, 'hex'));
  }
}

module.exports = { Daemon, ACCESS_TOKEN_FILE };
