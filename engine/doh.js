'use strict';

/* NullTunnel — DNS seguro via DoH/DoT.
 *
 * Consultas DNS encriptadas (RFC 8484 para DoH; TLS na porta 853 para DoT)
 * usando servidores focados em privacidade (Quad9 / Mullvad), com cache por
 * TTL e fallback automático para o resolvedor do sistema se o encriptado
 * falhar (a navegação nunca quebra por causa do DNS).
 *
 * O codec de mensagens DNS é implementado aqui em Node puro (sem deps):
 * query com RD=1 e parsing de respostas com suporte a ponteiros de
 * compressão (0xC0 0xXX).
 */

const tls = require('node:tls');
const http2 = require('node:http2');
const dns = require('node:dns');
const { performance } = require('node:perf_hooks');

const PROVIDERS = {
  'quad9-doh': { mode: 'doh', url: 'https://dns.quad9.net/dns-query' },
  'mullvad-doh': { mode: 'doh', url: 'https://dns.mullvad.net/dns-query' },
  'quad9-dot': { mode: 'dot', host: '9.9.9.9', port: 853 },
  'mullvad-dot': { mode: 'dot', host: 'dns.mullvad.net', port: 853 },
};

const IP_RE = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]+$/i;

// ---------------------------------------------------------------------------
// Codec DNS (mínimo necessário: query A/AAAA + parsing de respostas)
// ---------------------------------------------------------------------------

function encodeName(name) {
  const parts = String(name).replace(/\.$/, '').split('.');
  const chunks = [];
  for (const p of parts) {
    const b = Buffer.from(p, 'utf-8');
    chunks.push(Buffer.from([b.length]), b);
  }
  chunks.push(Buffer.from([0]));
  return Buffer.concat(chunks);
}

/** Monta uma query DNS (A ou AAAA) com RD=1. */
function buildQuery(name, type, id) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2); // RD=1
  header.writeUInt16BE(1, 4); // QDCOUNT
  const qtype = type === 'AAAA' ? 28 : 1;
  const question = Buffer.concat([encodeName(name), Buffer.from([0, qtype, 0, 1])]);
  return Buffer.concat([header, question]);
}

/** Lê um nome (com suporte a ponteiros de compressão). */
function readName(buf, offset, out = []) {
  let pos = offset;
  let jumped = false;
  let jumpFrom = -1;
  let len;
  for (;;) {
    if (pos >= buf.length) return { name: null, next: -1 };
    len = buf[pos];
    if (len === 0) {
      pos += 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= buf.length) return { name: null, next: -1 };
      const ptr = ((len & 0x3f) << 8) | buf[pos + 1];
      if (!jumped) {
        jumped = true;
        jumpFrom = pos + 2;
      }
      pos = ptr;
      continue;
    }
    if (pos + 1 + len > buf.length) return { name: null, next: -1 };
    out.push(buf.subarray(pos + 1, pos + 1 + len).toString('utf-8'));
    pos += 1 + len;
  }
  return { name: out.join('.'), next: jumped ? jumpFrom : pos };
}

/** Extrai os endereços A/AAAA de uma resposta DNS. */
function parseResponse(buf) {
  if (buf.length < 12) return { answers: [], rcode: null };
  const flags = buf.readUInt16BE(2);
  const rcode = flags & 0x0f;
  const qd = buf.readUInt16BE(4);
  const an = buf.readUInt16BE(6);
  const answers = [];
  let pos = 12;
  // pula as perguntas
  for (let i = 0; i < qd; i++) {
    const r = readName(buf, pos);
    if (r.next < 0) return { answers, rcode };
    pos = r.next + 4;
  }
  for (let i = 0; i < an; i++) {
    const r = readName(buf, pos);
    if (r.next < 0) return { answers, rcode };
    pos = r.next;
    if (pos + 10 > buf.length) return { answers, rcode };
    const type = buf.readUInt16BE(pos);
    const ttl = buf.readUInt32BE(pos + 4);
    const rdlen = buf.readUInt16BE(pos + 8);
    pos += 10;
    if (pos + rdlen > buf.length) return { answers, rcode };
    if (type === 1 && rdlen === 4) {
      answers.push({ type: 'A', ttl, data: [...buf.subarray(pos, pos + 4)].join('.') });
    } else if (type === 28 && rdlen === 16) {
      const raw = buf.subarray(pos, pos + 16);
      let ip = '';
      for (let k = 0; k < 16; k += 2) {
        if (k) ip += ':';
        ip += raw.readUInt16BE(k).toString(16);
      }
      answers.push({ type: 'AAAA', ttl, data: ip });
    }
    pos += rdlen;
  }
  return { answers, rcode };
}

// ---------------------------------------------------------------------------
// Transportes: DoH (HTTPS) e DoT (TLS 853)
// ---------------------------------------------------------------------------

function dohQuery(url, queryBuf, timeoutMs) {
  // RFC 8484 §5.2 exige HTTP/2 — o fetch do Node 18 é HTTP/1.1 (Quad9/Mullvad
  // respondem 505). Usamos o cliente HTTP/2 nativo do Node.
  return new Promise((resolve, reject) => {
    let client = null;
    let u = null;
    const timer = setTimeout(() => {
      try { client?.close(); } catch {}
      reject(new Error('DoH timeout'));
    }, timeoutMs);
    try {
      u = new URL(url);
      client = http2.connect(u.origin, { timeout: timeoutMs });
    } catch (err) {
      clearTimeout(timer);
      reject(err);
      return;
    }
    client.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    const req = client.request({
      ':method': 'POST',
      ':path': u.pathname + u.search,
      'content-type': 'application/dns-message',
      'accept': 'application/dns-message',
    });
    const chunks = [];
    req.on('response', (headers) => {
      if (headers[':status'] !== 200) {
        clearTimeout(timer);
        try { client.close(); } catch {}
        reject(new Error(`DoH HTTP ${headers[':status']}`));
      }
    });
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      clearTimeout(timer);
      try { client.close(); } catch {}
      resolve(Buffer.concat(chunks));
    });
    req.on('error', (err) => {
      clearTimeout(timer);
      try { client.close(); } catch {}
      reject(err);
    });
    req.end(queryBuf);
  });
}

function dotQuery(host, port, queryBuf, timeoutMs) {
  return new Promise((resolve, reject) => {
    // RFC 6066: sem SNI quando o servidor é um IP (evita o deprecation
    // warning do Node "Setting the TLS ServerName to an IP address")
    const isIp = /^\d/.test(host) || host.includes(':');
    const sock = tls.connect({ host, port, ...(isIp ? {} : { servername: host }), rejectUnauthorized: true });
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error('DoT timeout'));
    }, timeoutMs);
    sock.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    sock.on('secureConnect', () => {
      const len = Buffer.alloc(2);
      len.writeUInt16BE(queryBuf.length);
      sock.write(Buffer.concat([len, queryBuf]));
    });
    sock.on('data', (c) => {
      buf = Buffer.concat([buf, c]);
      if (buf.length >= 2) {
        const want = buf.readUInt16BE(0);
        if (buf.length >= 2 + want) {
          clearTimeout(timer);
          sock.destroy();
          resolve(buf.subarray(2, 2 + want));
        }
      }
    });
  });
}

// ---------------------------------------------------------------------------
// Resolvedor com cache
// ---------------------------------------------------------------------------

class DnsResolver {
  constructor() {
    this.cache = new Map(); // host → { ips, expires }
    this.stats = { queries: 0, doh_ok: 0, fallback: 0, last_resolver: null };
  }

  _cached(host) {
    const e = this.cache.get(host);
    if (e && e.expires > Date.now()) return e.ips;
    return null;
  }

  /** Resolve `host` → [ips]. Usa DoH/DoT quando habilitado, senão o sistema. */
  async resolve(host, providerKey) {
    const cached = this._cached(host);
    if (cached) return cached;

    if (IP_RE.test(host)) {
      this.cache.set(host, { ips: [host], expires: Date.now() + 3600_000 });
      return [host];
    }

    const provider = PROVIDERS[providerKey];
    let ips = null;
    if (provider) {
      this.stats.queries++;
      try {
        ips = await this._queryProvider(provider, host);
        if (ips.length) {
          this.stats.doh_ok++;
          this.stats.last_resolver = providerKey;
        }
      } catch {}
    }

    if (!ips || !ips.length) {
      // fallback: resolvedor do sistema (nunca quebra a navegação)
      this.stats.fallback++;
      this.stats.last_resolver = 'system';
      ips = await new Promise((resolve) => {
        dns.lookup(host, { all: true }, (err, addrs) => {
          if (err) return resolve([]);
          resolve(addrs.map((a) => a.address));
        });
      });
    }

    this.cache.set(host, { ips, expires: Date.now() + 30_000 });
    return ips;
  }

  async _queryProvider(provider, host) {
    const out = [];
    // A primeiro; AAAA em seguida (conecta por IPv4 na maioria dos casos)
    for (const type of ['A', 'AAAA']) {
      const id = Math.floor(Math.random() * 0xffff);
      const q = buildQuery(host, type, id);
      let raw;
      if (provider.mode === 'doh') raw = await dohQuery(provider.url, q, 4000);
      else raw = await dotQuery(provider.host, provider.port, q, 5000);
      const { answers } = parseResponse(raw);
      for (const a of answers) {
        if (!out.includes(a.data)) out.push(a.data);
      }
    }
    return out;
  }
}

module.exports = { DnsResolver, PROVIDERS, buildQuery, parseResponse, encodeName };
