'use strict';

/* NullTunnel — Core Engine (Proxy Local SOCKS5 / HTTP).
 *
 * Um único listener em 127.0.0.1:<proxyPort> (padrão 9050) atende os dois
 * protocolos, detectados pelo primeiro byte: `0x05` → SOCKS5, senão HTTP.
 *
 * Fluxo por conexão:
 *   1. identifica o processo de origem via /proc (porta efêmera → pid → nome);
 *   2. aplica a regra por aplicação (allow | clean | tor | block);
 *   3. filtra o domínio contra a blocklist de telemetria (antes do socket
 *      abrir — a requisição nem sai da máquina);
 *   4. higieniza cabeçalhos (Header Sanitizer) em HTTP;
 *   5. roteia: direto higienizado, via Tor (se configurado e disponível) ou
 *      Dark-Hole (nega com resposta nula);
 *   6. emite um evento para o daemon (feed ao vivo + auditoria hash-chain).
 *
 * TLS MITM (reescrita de cabeçalhos em HTTPS) NÃO está implementado nesta
 * versão — conexões CONNECT são tuneladas cruas (ver relatório final).
 */

const net = require('node:net');
const http = require('node:http');
const tls = require('node:tls');
const fs = require('node:fs');
const { performance } = require('node:perf_hooks');
const { sanitizeRequestHeaders, sanitizeResponseHeaders } = require('./sanitizer');
const { decide } = require('./blocklist');
const { resolvePort } = require('./procinfo');
const { isPeerProcess } = require('./peers');
const { DEFAULT_APP_RULE } = require('./rules');
const { lookupOriginal } = require('./tun');

// CA de upstream para testes (MITM): NULLTUNNEL_MITM_UPSTREAM_CA=/caminho/ca.pem
const MITM_UPSTREAM_CA = process.env.NULLTUNNEL_MITM_UPSTREAM_CA
  ? (() => { try { return [fs.readFileSync(process.env.NULLTUNNEL_MITM_UPSTREAM_CA)]; } catch { return null; } })()
  : null;

// Estimativa de bytes economizados por requisição bloqueada sem histórico.
const DEFAULT_SAVED_BYTES = 512 * 1024;

function contentLength(headers) {
  const v = headers['content-length'];
  if (v == null) return null;
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 ? n : null;
}

function hasTransferEncoding(headers) {
  return Boolean(headers['transfer-encoding']);
}
const MAX_HTTP_HEAD = 64 * 1024;
const IDLE_TIMEOUT_MS = 45_000;

const BLOCK_PAGE = (title, reason, host) =>
  `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>NullTunnel — ${title}</title>` +
  `<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#060609;color:#f4f4f5;font-family:system-ui,sans-serif}`
  + `.card{max-width:460px;padding:44px 40px;border:1px solid rgba(167,139,250,.18);border-radius:16px;background:rgba(20,18,32,.6);text-align:center}`
  + `.s{font-size:34px;filter:drop-shadow(0 0 14px rgba(167,139,250,.5))}.t{font-size:17px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;margin:14px 0 8px}`
  + `.d{font-size:13px;color:#a1a1aa;line-height:1.6}.h{font-family:ui-monospace,monospace;font-size:12px;color:#a78bfa;margin-top:14px;word-break:break-all}</style></head>`
  + `<body><div class="card"><div class="s">🛡️</div><div class="t">NullTunnel — ${title}</div><div class="d">${reason}</div>`
  + `<div class="h">${host}</div></div></body></html>`;

class ProxyEngine {
  constructor(opts) {
    this.rules = opts.rules;
    this.onEvent = opts.onEvent || (() => {});
    this.proxyPort = opts.proxyPort || 9050;
    this.resolver = opts.resolver || null; // DoH/DoT (engine/doh.js)
    this.mitm = opts.mitm || null; // TLS MITM (engine/mitm.js)
    this.muter = opts.muter || null; // silenciador em segundo plano
    this.notifier = opts.notifier || null; // notificações desktop
    this.server = null;
    this.eventId = 0;
    this.metrics = {
      headers_sanitized: 0,
      telemetry_blocked: 0,
      denied: 0,
      tor_routed: 0,
      connections: 0,
      bytes_relayed: 0,
      bytes_saved: 0,
    };
    /** host → { count, bytes } — média de tamanho de resposta por domínio,
     *  usada para estimar a banda economizada ao bloquear. */
    this.hostStats = new Map();
    /** ring buffer dos últimos eventos (feed + processos ativos). */
    this.recentEvents = [];
    this.recentEventsMax = 600;
    /** agregação por processo: name → { name, pid, conns, rule, last } */
    this.appMap = new Map();
  }

  /** Últimos `limit` eventos (mais recentes primeiro). */
  recent(limit = 100) {
    return this.recentEvents.slice(-limit).reverse();
  }

  /** Processos vistos pelo proxy, com regra e contagem de conexões. */
  appStats() {
    const out = [];
    for (const a of this.appMap.values()) {
      out.push({
        name: a.name,
        pid: a.pid,
        conns: a.conns,
        rule: this.rules.appRule(a.name),
        telemetry: this.rules.appTelemetry(a.name),
        last: a.last,
      });
    }
    out.sort((x, y) => y.last - x.last);
    return out;
  }

  start() {
    return new Promise((resolve, reject) => {
      const server = net.createServer((socket) => this._handle(socket));
      server.on('error', reject);
      server.listen(this.proxyPort, '127.0.0.1', () => {
        this.server = server;
        this.proxyPort = server.address().port;
        resolve();
      });
    });
  }

  stop() {
    if (this.server) this.server.close();
    this.server = null;
  }

  _emit(ev) {
    ev.id = ++this.eventId;
    this.recentEvents.push(ev);
    if (this.recentEvents.length > this.recentEventsMax) this.recentEvents.shift();
    this.onEvent(ev);
  }

  /** Atualiza métricas e estatísticas por host a partir de um evento. */
  _tally(ev) {
    this.metrics.connections++;
    if (ev.action === 'clean') this.metrics.headers_sanitized++;
    if (ev.action === 'block') {
      this.metrics.telemetry_blocked++;
      const st = this.hostStats.get(ev.host);
      const saved = st ? Math.round(st.bytes / st.count) : DEFAULT_SAVED_BYTES;
      this.metrics.bytes_saved += saved;
    }
    if (ev.action === 'deny') this.metrics.denied++;
    if (ev.action === 'tor') this.metrics.tor_routed++;
    // Dead Switch: notifica o usuário quando uma conexão é negada/bloqueada
    if ((ev.action === 'deny' || ev.action === 'block') && this.notifier) {
      this.notifier.notify(ev, this.rules.get());
    }
    // agregação por processo (App Firewall)
    if (ev.proc) {
      const a = this.appMap.get(ev.proc) || { name: ev.proc, pid: ev.pid, conns: 0, last: 0 };
      a.conns++;
      a.pid = ev.pid || a.pid;
      a.last = Date.now();
      this.appMap.set(ev.proc, a);
    }
  }

  _recordHostBytes(host, bytes) {
    if (!host) return;
    const st = this.hostStats.get(host) || { count: 0, bytes: 0 };
    st.count++;
    st.bytes += bytes;
    this.hostStats.set(host, st);
  }

  // -------------------------------------------------------------------------
  // Conexão recebida
  // -------------------------------------------------------------------------

  _handle(socket) {
    socket.setTimeout(IDLE_TIMEOUT_MS, () => socket.destroy());
    const proc = resolvePort(socket.remotePort);
    const peer = { pid: proc ? proc.pid : null, name: proc ? proc.name : null };
    const ctx = { peer, client: socket };
    // modo transparente (iptables REDIRECT): descobre o destino ORIGINAL via
    // conntrack — usado como fallback de host quando o Host header vier vazio
    if (this.rules.get().transparent) {
      try {
        ctx.originalDst = lookupOriginal(this.proxyPort, socket.remotePort);
      } catch {
        ctx.originalDst = null;
      }
    }

    socket.once('data', (chunk) => {
      if (chunk[0] === 0x05) this._socks(socket, chunk, ctx);
      else this._http(socket, chunk, ctx);
    });
    socket.on('error', () => {});
  }

  /** Resolve um host via DoH/DoT (quando habilitado). Retorna IP ou null. */
  _resolve(host) {
    const cfg = this.rules.get();
    const provider = cfg.doh && cfg.doh.provider;
    if (provider && provider !== 'off' && this.resolver) {
      return this.resolver.resolve(host, provider).then((ips) => {
        if (ips && ips.length) return ips[0];
        return null;
      });
    }
    return Promise.resolve(null);
  }

  /** Decisão central: muter + regra do app + blocklist + rota. */
  async _decision(ctx, host) {
    const cfg = this.rules.get();
    const rule = this.rules.appRule(ctx.peer.name);
    const appRule = rule || DEFAULT_APP_RULE;

    // Auto-aprovação silenciosa: tráfego do ecossistema Null nunca é negado.
    const isPeer = isPeerProcess(ctx.peer.name);

    // Silenciador de conexões em segundo plano (tela inativa / app sem foco)
    if (cfg.muter && this.muter) {
      try {
        if (await this.muter.shouldMute(ctx.peer) && !isPeer) {
          return { allow: false, action: 'deny', reason: 'conexão em segundo plano silenciada (tela inativa / sem foco)', appRule };
        }
      } catch {}
    }

    if (appRule === 'block' && !isPeer) {
      return { allow: false, action: 'deny', reason: 'conexão bloqueada pela regra do processo', appRule };
    }
    const b = decide(host, cfg);
    const appTele = this.rules.appTelemetry(ctx.peer.name);
    if (b.blocked && appTele && !isPeer) {
      return { allow: false, action: 'block', reason: `telemetria bloqueada — ${b.reason}`, appRule, blockKind: b.kind };
    }
    return { allow: true, action: appRule === 'tor' ? 'tor' : 'clean', appRule };
  }

  /**
   * Abre a conexão de saída — direta ou via Tor (SOCKS5 do Tor).
   * `failClosed`: se a rota Tor não estiver disponível, nega em vez de vazar
   * pelo caminho direto.
   */
  _connectOut(host, port, tor, ip) {
    return new Promise((resolve, reject) => {
      if (!tor) {
        const sock = net.connect({ host: ip || host, port });
        sock.once('connect', () => resolve(sock));
        sock.once('error', reject);
        return;
      }
      const cfg = this.rules.get();
      const [tHost, tPort] = String(cfg.tor_socks || '127.0.0.1:9052').split(':');
      const t = net.connect({ host: tHost, port: Number(tPort) || 9052 });
      // Handshake SOCKS5 em estágios (greeting → CONNECT), como um cliente
      // correto: enviar greeting+CONNECT juntos confunde servidores que
      // processam o greeting antes de ler o request (ex. Tor com pipelining).
      let stage = 0; // 0 = aguardando resposta do greeting, 1 = do CONNECT
      const fail = (msg) => {
        t.destroy();
        reject(new Error(msg));
      };
      const onData = (resp) => {
        if (stage === 0) {
          if (resp.length < 2) return;
          if (resp[0] !== 0x05 || resp[1] !== 0x00) {
            return fail('Tor recusou autenticação (código ' + (resp[1] ?? '?') + ')');
          }
          stage = 1;
          const buf = Buffer.alloc(4 + 1 + host.length + 2);
          buf[0] = 0x05; buf[1] = 0x01; buf[2] = 0x00; buf[3] = 0x03;
          buf.writeUInt8(host.length, 4);
          buf.write(host, 5, 'utf-8');
          buf.writeUInt16BE(port, 5 + host.length);
          t.write(buf);
          return;
        }
        t.removeListener('data', onData);
        t.removeListener('error', fail);
        if (resp.length >= 2 && resp[0] === 0x05 && resp[1] === 0x00) {
          resolve(t);
        } else {
          fail('Tor recusou a conexão (código ' + (resp[1] ?? '?') + ')');
        }
      };
      t.once('error', fail);
      t.once('connect', () => t.write(Buffer.from([0x05, 0x01, 0x00])));
      t.on('data', onData);
    });
  }

  _relay(a, b) {
    const cleanup = () => {
      a.destroy(); b.destroy();
    };
    a.on('error', cleanup);
    b.on('error', cleanup);
    a.on('close', cleanup);
    b.on('close', cleanup);
    a.pipe(b);
    b.pipe(a);
  }

  /** Responde HTTP com uma página de bloqueio e registra o evento. */
  _blockHttp(socket, ctx, host, port, decision, method) {
    const cfg = this.rules.get();
    const { headers, changes } = sanitizeRequestHeaders({}, cfg);
    const body = BLOCK_PAGE(
      decision.action === 'deny' ? 'Conexão negada' : 'Telemetria bloqueada',
      decision.reason,
      host,
    );
    const ev = {
      ts_ns: Date.now() * 1e6,
      kind: 'http',
      action: decision.action,
      proc: ctx.peer.name, pid: ctx.peer.pid,
      host, port, method,
      latency_ms: 0,
      bytes: Buffer.byteLength(body),
      note: decision.reason,
      headers_original: null,
      headers_cleaned: null,
      changes: [],
    };
    this._emit(ev);
    this._tally(ev);
    const head = `HTTP/1.1 ${decision.action === 'deny' ? '403 Forbidden' : '403 Forbidden'}\r\n` +
      'Content-Type: text/html; charset=utf-8\r\n' +
      `Content-Length: ${Buffer.byteLength(body)}\r\n` +
      'Cache-Control: no-store\r\n' +
      'Connection: close\r\n' +
      `X-NullTunnel: ${decision.action === 'deny' ? 'denied' : 'blocked'}\r\n\r\n`;
    socket.write(head + body);
    socket.end();
  }

  /** Responde SOCKS com código de erro e registra o evento. */
  _blockSocks(socket, ctx, host, port, decision) {
    const ev = {
      ts_ns: Date.now() * 1e6,
      kind: 'socks',
      action: decision.action,
      proc: ctx.peer.name, pid: ctx.peer.pid,
      host, port,
      latency_ms: 0,
      bytes: 0,
      note: decision.reason,
      headers_original: null, headers_cleaned: null, changes: [],
    };
    this._emit(ev);
    this._tally(ev);
    socket.write(Buffer.from([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); // not allowed
    socket.end();
  }

  // -------------------------------------------------------------------------
  // Proxy HTTP (inclui CONNECT para HTTPS)
  // -------------------------------------------------------------------------

  /** Proxy HTTP sobre um stream genérico (socket cru ou TLS do MITM). */
  _http(stream, firstChunk, ctx) {
    let buf = firstChunk || Buffer.alloc(0);
    const readMore = () => {
      stream.once('data', (c) => {
        buf = Buffer.concat([buf, c]);
        if (buf.length > MAX_HTTP_HEAD) return stream.destroy();
        proceed();
      });
    };
    const proceed = () => {
      const headEnd = buf.indexOf('\r\n\r\n');
      if (headEnd === -1) return readMore();
      const head = buf.toString('latin1', 0, headEnd);
      const lines = head.split('\r\n');
      const [method, target] = lines[0].split(/\s+/);
      const headers = {};
      for (let i = 1; i < lines.length; i++) {
        const idx = lines[i].indexOf(':');
        if (idx > 0) {
          const k = lines[i].slice(0, idx).trim();
          const v = lines[i].slice(idx + 1).trim();
          headers[k] = v;
        }
      }
      if (method === 'CONNECT') return this._connect(stream, ctx, target, buf, headEnd);
      this._httpRequest(stream, ctx, method, target, headers, buf, headEnd);
    };
    if (buf.length) proceed();
    else readMore();
  }

  _parseTarget(method, target, headers, defaultPort = 80) {
    if (target.startsWith('http://') || target.startsWith('https://')) {
      const u = new URL(target);
      return { host: u.hostname, port: u.port ? Number(u.port) : (u.protocol === 'https:' ? 443 : 80), path: u.pathname + u.search };
    }
    // origin-form: usa o Host (sem porta → defaultPort; no MITM o Host vem
    // sem porta porque HTTPS usa 443 implicitamente)
    const hostHeader = (headers.host || headers.Host || '').trim();
    const [h, p] = hostHeader.split(':');
    return { host: h, port: p ? Number(p) : defaultPort, path: target };
  }

  _httpRequest(stream, ctx, method, target, headers, buf, headEnd) {
    const cfg = this.rules.get();
    let parsed;
    try {
      // dentro do MITM o destino original é o do CONNECT (HTTPS → 443)
      const defaultPort = ctx.mitmTarget ? (ctx.mitmTarget.port || 443) : 80;
      parsed = this._parseTarget(method, target, headers, defaultPort);
    } catch {
      stream.write('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
      return stream.end();
    }
    // modo transparente: sem Host no cabeçalho → usa o destino original
    if ((!parsed.host || parsed.host === '0.0.0.0' || parsed.host === '127.0.0.1') && ctx.originalDst) {
      parsed.host = ctx.originalDst.host;
      parsed.port = ctx.originalDst.port || parsed.port;
    }
    const { host, port } = parsed;
    this._decision(ctx, host).then((decision) => {
      if (!decision.allow) return this._blockHttp(stream, ctx, host, port, decision, method);

      const sanitize = decision.appRule !== 'allow';
      const s = sanitizeRequestHeaders(headers, { ...cfg, sanitize: sanitize && cfg.sanitize !== false });
      const ev = {
        ts_ns: Date.now() * 1e6,
        kind: ctx.mitmTarget ? 'https' : 'http',
        action: decision.action, // clean | tor
        proc: ctx.peer.name, pid: ctx.peer.pid,
        host, port, method,
        latency_ms: 0, bytes: 0,
        headers_original: headers, headers_cleaned: s.headers,
        changes: s.changes,
        mitm: Boolean(ctx.mitmTarget),
      };
      if (ctx.mitmTarget) {
        // veio de uma interceptação TLS: o upstream também é TLS
        this._httpsUpstream(stream, ctx, ev, method, parsed.path, s.headers, buf, headEnd, headers, host, port, decision);
      } else {
        this._forwardHttp(stream, ctx, ev, method, parsed.path, s.headers, buf, headEnd, headers, host, port, decision);
      }
    });
  }

  /**
   * Repassa uma requisição HTTPS (MITM) ao upstream real via TLS, validando
   * o certificado com as raízes do sistema (rejectUnauthorized: true).
   */
  _httpsUpstream(stream, ctx, ev, method, path, cleanHeaders, buf, headEnd, origHeaders, host, port, decision) {
    const cfg = this.rules.get();
    const t0 = performance.now();
    const bodyStart = headEnd + 4;
    const cl = contentLength(origHeaders);
    const chunked = hasTransferEncoding(origHeaders);
    let sent = 0;
    let bodyDone = false;

    this._resolve(host).then((ip) => {
      if (ip) ev.resolver = 'doh';
      const upOpts = {
        host: ip || host,
        port,
        servername: host,
        rejectUnauthorized: true,
        ALPNProtocols: ['http/1.1'],
      };
      if (MITM_UPSTREAM_CA) upOpts.ca = MITM_UPSTREAM_CA;
      const up = tls.connect(upOpts);
      up.setTimeout(IDLE_TIMEOUT_MS, () => up.destroy());

      let respBuf = Buffer.alloc(0);
      let headDone = false;

      up.once('error', (err) => {
        ev.latency_ms = Math.round(performance.now() - t0);
        ev.note = 'falha no upstream TLS: ' + (err.code || err.message);
        ev.action = 'deny';
        this._emit(ev);
        this._tally(ev);
        stream.write('HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n' +
          BLOCK_PAGE('Falha de conexão', 'Não foi possível alcançar o destino.', host));
        stream.end();
      });

      const onData = (c) => {
        if (!headDone) {
          respBuf = Buffer.concat([respBuf, c]);
          const i = respBuf.indexOf('\r\n\r\n');
          if (i === -1) {
            if (respBuf.length > MAX_HTTP_HEAD) up.destroy();
            return;
          }
          headDone = true;
          up.removeListener('data', onData);
          const head = respBuf.toString('latin1', 0, i);
          const lines = head.split('\r\n');
          const [proto, code, ...reason] = lines[0].split(/\s+/);
          const respHeaders = {};
          for (let j = 1; j < lines.length; j++) {
            const idx = lines[j].indexOf(':');
            if (idx > 0) respHeaders[lines[j].slice(0, idx).trim()] = lines[j].slice(idx + 1).trim();
          }
          const rs = sanitizeResponseHeaders(respHeaders, cfg);
          if (rs.changes.length) ev.response_changes = rs.changes;
          ev.latency_ms = Math.round(performance.now() - t0);
          ev.action = decision.action === 'tor' ? 'tor' : 'clean';

          let out = `HTTP/1.1 ${code} ${reason.join(' ')}\r\n`;
          for (const [k, v] of Object.entries(rs.headers)) {
            if (k.toLowerCase() === 'connection') continue;
            out += `${k}: ${v}\r\n`;
          }
          out += 'Connection: close\r\n\r\n';
          stream.write(out);

          let bytes = 0;
          const relay = (cc) => { bytes += cc.length; stream.write(cc); };
          const rest = respBuf.subarray(i + 4);
          if (rest.length) relay(rest);
          up.on('data', relay);
          up.once('end', () => {
            ev.bytes = bytes;
            this._emit(ev);
            this._tally(ev);
            if (ev.host) this._recordHostBytes(ev.host, bytes);
            stream.end();
          });
          return;
        }
        // não deveria acontecer (handler trocado), mas relaya por segurança
        stream.write(c);
      };

      up.on('data', onData);

      up.once('secureConnect', () => {
        let req = `${method} ${path} HTTP/1.1\r\n`;
        for (const [k, v] of Object.entries(cleanHeaders)) {
          req += `${k}: ${Array.isArray(v) ? v.join(', ') : v}\r\n`;
        }
        req += 'Connection: close\r\n\r\n';
        up.write(req);

        const finish = () => {
          if (bodyDone) return;
          bodyDone = true;
          // Não chamamos up.end(): o header Connection: close já comunica o fim
          // da escrita — encerrar o socket aqui faz alguns servidores (ex.
          // Cloudflare) fecharem sem enviar a resposta.
        };
        const push = (c) => {
          if (bodyDone || !c.length) return;
          up.write(c);
          sent += c.length;
          if (cl !== null && sent >= cl) finish();
        };
        if (buf.length > bodyStart) push(buf.subarray(bodyStart));
        if (cl === null && !chunked) {
          finish();
        } else {
          stream.on('data', push);
          stream.on('end', finish);
        }
      });
    });
  }

  /** Repassa uma requisição HTTP (plaintext) ao upstream. */
  _forwardHttp(stream, ctx, ev, method, path, cleanHeaders, buf, headEnd, origHeaders, host, port, decision) {
    const cfg = this.rules.get();
    const t0 = performance.now();
    const bodyStart = headEnd + 4;
    const cl = contentLength(origHeaders);
    const chunked = hasTransferEncoding(origHeaders);
    let sent = 0;
    let bodyDone = false;
    let upstream = null;

    this._resolve(host).then((ip) => {
      if (ip) ev.resolver = 'doh';
      const viaTor = decision.action === 'tor';
      if (viaTor) {
        // rota Tor: conecta pelo SOCKS do Tor (fail-closed) e fala HTTP dentro
        return this._connectOut(host, port, true, ip).then((sock) => {
          upstream = sock;
          sock.setTimeout(IDLE_TIMEOUT_MS, () => sock.destroy());
          // o HTTP via Tor usa o mesmo fluxo de resposta abaixo
          this._forwardHttpOverSocket(stream, ctx, ev, method, path, cleanHeaders, buf, headEnd, origHeaders, sock, t0);
        }).catch((err) => {
          ev.latency_ms = Math.round(performance.now() - t0);
          ev.note = 'rota tor indisponível: ' + (err.code || err.message);
          ev.action = 'deny';
          this._emit(ev);
          this._tally(ev);
          stream.write('HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n' +
            BLOCK_PAGE('Rota Tor indisponível', 'O NullTunnel não vaza pelo caminho direto quando o Tor está fora — reconfigure o Tor e tente de novo.', host));
          stream.end();
        });
      }
      upstream = http.request({
        host: ip || host, port,
        method,
        path,
        headers: { ...cleanHeaders, connection: 'close' },
        agent: false,
      });
      upstream.setTimeout(IDLE_TIMEOUT_MS, () => upstream.destroy());

      upstream.once('error', (err) => {
        ev.latency_ms = Math.round(performance.now() - t0);
        ev.note = 'falha ao conectar: ' + (err.code || err.message);
        ev.action = 'deny';
        this._emit(ev);
        this._tally(ev);
        stream.write('HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n' +
          BLOCK_PAGE('Falha de conexão', 'Não foi possível alcançar o destino.', host));
        stream.end();
      });

      upstream.once('response', (res) => {
        ev.latency_ms = Math.round(performance.now() - t0);
        const rs = sanitizeResponseHeaders(res.headers, cfg);
        if (rs.changes.length) ev.response_changes = rs.changes;
        const statusLine = `HTTP/1.1 ${res.statusCode} ${res.statusMessage || ''}\r\n`;
        let out = statusLine;
        for (const [k, v] of Object.entries(rs.headers)) {
          if (k.toLowerCase() === 'connection') continue;
          out += `${k}: ${Array.isArray(v) ? v.join(', ') : v}\r\n`;
        }
        out += 'Connection: close\r\n';
        if (res.statusCode === 204 || res.statusCode === 304) {
          out += '\r\n';
          stream.write(out);
          stream.end();
          res.resume();
          this._finalizeHttp(ev, 0);
          return;
        }
        stream.write(out + '\r\n');
        let bytes = 0;
        res.on('data', (c) => { bytes += c.length; });
        res.once('end', () => this._finalizeHttp(ev, bytes));
        res.pipe(stream, { end: true });
      });

      // corpo do cliente → upstream (mesma lógica do MITM)
      const finish = () => {
        if (bodyDone) return;
        bodyDone = true;
        upstream.end();
      };
      const push = (c) => {
        if (bodyDone || !c.length) return;
        upstream.write(c);
        sent += c.length;
        if (cl !== null && sent >= cl) finish();
      };
      if (buf.length > bodyStart) push(buf.subarray(bodyStart));
      if (cl === null && !chunked) {
        finish();
      } else {
        stream.on('data', push);
        stream.on('end', finish);
      }
    });
  }

  _finalizeHttp(ev, bytes) {
    ev.bytes = bytes;
    this._emit(ev);
    this._tally(ev);
    if (ev.host) this._recordHostBytes(ev.host, bytes);
  }

  /**
   * Fala HTTP/1.1 cru sobre um socket já conectado (rota Tor via SOCKS).
   * Usado quando a regra do processo é `tor` — o tráfego não pode vazar
   * pelo caminho direto.
   */
  _forwardHttpOverSocket(stream, ctx, ev, method, path, cleanHeaders, buf, headEnd, origHeaders, sock, t0) {
    const cfg = this.rules.get();
    const bodyStart = headEnd + 4;
    const cl = contentLength(origHeaders);
    const chunked = hasTransferEncoding(origHeaders);
    let sent = 0;
    let bodyDone = false;
    let wroteHead = false;
    let respBuf = Buffer.alloc(0);

    let req = `${method} ${path} HTTP/1.1\r\n`;
    for (const [k, v] of Object.entries(cleanHeaders)) {
      req += `${k}: ${Array.isArray(v) ? v.join(', ') : v}\r\n`;
    }
    req += 'Connection: close\r\n\r\n';
    sock.write(req);

    const onData = (c) => {
      if (!wroteHead) {
        respBuf = Buffer.concat([respBuf, c]);
        const i = respBuf.indexOf('\r\n\r\n');
        if (i === -1) {
          if (respBuf.length > MAX_HTTP_HEAD) sock.destroy();
          return;
        }
        wroteHead = true;
        sock.removeListener('data', onData);
        const head = respBuf.toString('latin1', 0, i);
        const lines = head.split('\r\n');
        const [proto, code, ...reason] = lines[0].split(/\s+/);
        const respHeaders = {};
        for (let j = 1; j < lines.length; j++) {
          const idx = lines[j].indexOf(':');
          if (idx > 0) respHeaders[lines[j].slice(0, idx).trim()] = lines[j].slice(idx + 1).trim();
        }
        const rs = sanitizeResponseHeaders(respHeaders, cfg);
        if (rs.changes.length) ev.response_changes = rs.changes;
        ev.latency_ms = Math.round(performance.now() - t0);
        ev.action = 'tor';

        let out = `HTTP/1.1 ${code} ${reason.join(' ')}\r\n`;
        for (const [k, v] of Object.entries(rs.headers)) {
          if (k.toLowerCase() === 'connection') continue;
          out += `${k}: ${v}\r\n`;
        }
        out += 'Connection: close\r\n\r\n';
        stream.write(out);

        let bytes = 0;
        const relay = (cc) => { bytes += cc.length; stream.write(cc); };
        const rest = respBuf.subarray(i + 4);
        if (rest.length) relay(rest);
        sock.on('data', relay);
        sock.once('end', () => {
          this._finalizeHttp(ev, bytes);
          stream.end();
        });
        return;
      }
      stream.write(c);
    };
    sock.on('data', onData);
    sock.once('error', () => {});

    const finish = () => {
      if (bodyDone) return;
      bodyDone = true;
      // Connection: close já comunica o fim (evita servidores que fecham cedo)
    };
    const push = (c) => {
      if (bodyDone || !c.length) return;
      sock.write(c);
      sent += c.length;
      if (cl !== null && sent >= cl) finish();
    };
    if (buf.length > bodyStart) push(buf.subarray(bodyStart));
    if (cl === null && !chunked) {
      finish();
    } else {
      stream.on('data', push);
      stream.on('end', finish);
    }
  }

  /** CONNECT (HTTPS): MITM (reescrita de cabeçalhos) ou túnel cru. */
  _connect(socket, ctx, target, buf, headEnd) {
    const [host, portStr] = target.split(':');
    const port = Number(portStr) || 443;
    this._decision(ctx, host).then((decision) => {
      const cfg = this.rules.get();
      const ev = {
        ts_ns: Date.now() * 1e6,
        kind: 'connect',
        action: decision.allow ? 'relay' : decision.action,
        proc: ctx.peer.name, pid: ctx.peer.pid,
        host, port,
        latency_ms: 0, bytes: 0,
        headers_original: null, headers_cleaned: null, changes: [],
        mitm: false,
      };
      if (!decision.allow) {
        this._emit(ev);
        this._tally(ev);
        socket.write('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
        return socket.end();
      }
      // MITM ativo + processo sem regra tor → inspeciona HTTPS em qualquer porta
      if (cfg.mitm && this.mitm && decision.appRule !== 'tor') {
        return this._mitmConnect(socket, ctx, host, port, ev, decision);
      }
      const t0 = performance.now();
      this._resolve(host).then((ip) => {
        if (ip) ev.resolver = 'doh';
        return this._connectOut(host, port, decision.action === 'tor', ip);
      }).then((up) => {
        ev.latency_ms = Math.round(performance.now() - t0);
        ev.action = decision.action === 'tor' ? 'tor' : 'relay';
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        this._emit(ev);
        this._tally(ev);
        this._relay(socket, up);
      }).catch((err) => {
        ev.latency_ms = Math.round(performance.now() - t0);
        ev.action = 'deny';
        ev.note = 'rota indisponível: ' + (err.code || err.message);
        this._emit(ev);
        this._tally(ev);
        socket.write('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
        socket.end();
      });
    });
  }

  /**
   * Intercepta HTTPS: apresenta um certificado do host assinado pela CA local
   * e serve o tráfego decriptado para o Header Sanitizer reescrever.
   */
  _mitmConnect(socket, ctx, host, port, ev, decision) {
    const t0 = performance.now();
    this.mitm.ensureCa()
      .then(() => this.mitm.leaf(host))
      .then((leaf) => {
        const secureCtx = tls.createSecureContext({ key: leaf.key, cert: leaf.cert });
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        const clientTls = new tls.TLSSocket(socket, {
          isServer: true,
          secureContext: secureCtx,
          ALPNProtocols: ['http/1.1'], // força HTTP/1.1 (sem h2 nesta versão)
        });
        clientTls.on('error', () => {});
        // marca o contexto: requisições aqui dentro usam upstream TLS
        ctx.mitmTarget = { host, port };
        ev.mitm = true;
        ev.latency_ms = Math.round(performance.now() - t0);
        this._emit(ev);
        this._tally(ev);
        // a partir daqui, HTTP puro sobre o TLS → parser genérico
        this._http(clientTls, null, ctx);
      })
      .catch((err) => {
        ev.latency_ms = Math.round(performance.now() - t0);
        ev.action = 'deny';
        ev.note = 'MITM indisponível: ' + (err.code || err.message);
        this._emit(ev);
        this._tally(ev);
        socket.destroy();
      });
  }

  // -------------------------------------------------------------------------
  // SOCKS5
  // -------------------------------------------------------------------------

  _socks(socket, firstChunk, ctx) {
    let stage = 0; // 0 = greeting, 1 = request
    let greetBuf = Buffer.alloc(0);
    let reqBuf = null;
    let host = null;
    let port = null;
    let decision = null;

    const handle = (chunk) => {
      if (stage === 0) {
        // greeting: 0x05, nmethods, methods… (tamanho VARIÁVEL: 2 + nmethods)
        greetBuf = Buffer.concat([greetBuf, chunk]);
        if (greetBuf.length < 2) return;
        const nm = greetBuf[1];
        if (greetBuf.length < 2 + nm) return; // ainda não chegou tudo
        socket.write(Buffer.from([0x05, 0x00])); // no-auth
        stage = 1;
        reqBuf = Buffer.alloc(0);
        const rest = greetBuf.subarray(2 + nm);
        greetBuf = null;
        if (rest.length) handle(rest); // requisição veio junto no mesmo pacote
        return;
      }
      reqBuf = Buffer.concat([reqBuf, chunk]);
      if (reqBuf.length < 4) return; // VER CMD RSV ATYP
      const cmd = reqBuf[1];
      const atyp = reqBuf[3];
      let addrLen;
      if (atyp === 1) addrLen = 4;
      else if (atyp === 3) addrLen = 1 + reqBuf[4];
      else if (atyp === 4) addrLen = 16;
      else {
        socket.write(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        return socket.end();
      }
      if (reqBuf.length < 4 + addrLen + 2) return;
      const addrBuf = reqBuf.subarray(4, 4 + addrLen);
      if (atyp === 3) host = addrBuf.subarray(1).toString('utf-8');
      else if (atyp === 1) host = [...addrBuf].join('.');
      else host = [...addrBuf].map((b, i) => (i % 2 ? b : null)).join(''); // simplificado
      port = reqBuf.readUInt16BE(4 + addrLen);
      if (cmd !== 0x01) {
        socket.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); // command not supported
        return socket.end();
      }
      this._decision(ctx, host).then((d) => {
        decision = d;
        if (!decision.allow) return this._blockSocks(socket, ctx, host, port, decision);
        const ev = {
          ts_ns: Date.now() * 1e6,
          kind: 'socks',
          action: decision.action === 'tor' ? 'tor' : 'relay',
          proc: ctx.peer.name, pid: ctx.peer.pid,
          host, port,
          latency_ms: 0, bytes: 0,
          headers_original: null, headers_cleaned: null, changes: [],
        };
        const t0 = performance.now();
        this._resolve(host).then((ip) => {
          if (ip) ev.resolver = 'doh';
          return this._connectOut(host, port, decision.action === 'tor', ip);
        })
          .then((up) => {
            ev.latency_ms = Math.round(performance.now() - t0);
            socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            this._emit(ev);
            this._tally(ev);
            // o parser SOCKS já cumpriu seu papel: remove o listener para não
            // engolir o tráfego que agora é do relay (socket → upstream)
            socket.removeListener('data', handle);
            this._relay(socket, up);
          })
          .catch((err) => {
            ev.latency_ms = Math.round(performance.now() - t0);
            ev.action = 'deny';
            ev.note = 'rota indisponível: ' + (err.code || err.message);
            this._emit(ev);
            this._tally(ev);
            socket.write(Buffer.from([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); // general failure
            socket.end();
          });
      });
    };
    handle(firstChunk);
    socket.on('data', handle);
    socket.on('error', () => {});
  }
}

module.exports = { ProxyEngine };
