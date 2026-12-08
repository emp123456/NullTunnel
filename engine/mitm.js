'use strict';

/* NullTunnel — TLS Interception (MITM local).
 *
 * Gera uma Autoridade Certificadora (CA) raiz local e emite um certificado
 * por hostname assinado por ela — o proxy se apresenta como o servidor para
 * o cliente (que confia na CA instalada no sistema) e reescreve os cabeçalhos
 * em HTTPS ANTES de repassar ao destino real.
 *
 * Segurança:
 *   - a CA é criada uma única vez em <data_dir>/mitm/ (chave 0600);
 *   - os certificados dos hosts ficam cacheados em disco (<data_dir>/mitm/hosts/);
 *   - o upstream é validado com as raízes do SISTEMA (rejectUnauthorized: true)
 *     — o proxy não confia em si mesmo para o lado de fora;
 *   - a interceptação só acontece quando o usuário ativa o toggle MITM e
 *     instala a CA raiz no sistema.
 *
 * Requer `openssl` (3.x usa -addext / -copy_extensions).
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');

const CA_DAYS = 3650;
const LEAF_DAYS = 825; // ~2 anos e 3 meses (limite confiável p/ Chrome)
const IP_RE = /^(\d{1,3}\.){3}\d{1,3}$/;

function run(cmd, args) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout: 30_000 }, (err, stdout, stderr) => {
      if (err) reject(new Error(`openssl ${args[0]} falhou: ${stderr?.slice(0, 200) || err.message}`));
      else resolve(stdout);
    });
  });
}

class Mitm {
  constructor(dataDir) {
    this.dir = path.join(dataDir, 'mitm');
    this.hostsDir = path.join(this.dir, 'hosts');
    this.caKey = path.join(this.dir, 'ca.key');
    this.caCert = path.join(this.dir, 'ca.pem');
    this.certCache = new Map(); // host → { key, cert }
  }

  get caPemPath() {
    return this.caCert;
  }

  async ensureCa() {
    if (fs.existsSync(this.caKey) && fs.existsSync(this.caCert)) return;
    fs.mkdirSync(this.dir, { recursive: true });
    await run('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048',
      '-keyout', this.caKey, '-out', this.caCert,
      '-days', String(CA_DAYS), '-nodes',
      '-subj', '/CN=NullTunnel Local CA/O=NullTunnel Privacy',
    ]);
    try { fs.chmodSync(this.caKey, 0o600); } catch {}
  }

  _san(host) {
    return IP_RE.test(host) ? `IP:${host}` : `DNS:${host}`;
  }

  /** Certificado (chave + cert PEM) para um host, com cache em disco. */
  async leaf(host) {
    if (this.certCache.has(host)) return this.certCache.get(host);

    const safe = crypto.createHash('sha1').update(host).digest('hex').slice(0, 16);
    const keyPath = path.join(this.hostsDir, `${safe}.key`);
    const certPath = path.join(this.hostsDir, `${safe}.pem`);
    let key, cert;
    try {
      key = fs.readFileSync(keyPath, 'utf-8');
      cert = fs.readFileSync(certPath, 'utf-8');
    } catch {
      fs.mkdirSync(this.hostsDir, { recursive: true });
      const csr = path.join(this.hostsDir, `${safe}.csr`);
      await run('openssl', [
        'req', '-new', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', keyPath, '-out', csr,
        '-subj', `/CN=${host}`,
        '-addext', `subjectAltName=${this._san(host)}`,
      ]);
      await run('openssl', [
        'x509', '-req', '-in', csr,
        '-CA', this.caCert, '-CAkey', this.caKey, '-CAcreateserial',
        '-out', certPath, '-days', String(LEAF_DAYS),
        '-copy_extensions', 'copy',
      ]);
      fs.rmSync(csr, { force: true });
      try { fs.chmodSync(keyPath, 0o600); } catch {}
      key = fs.readFileSync(keyPath, 'utf-8');
      cert = fs.readFileSync(certPath, 'utf-8');
    }
    const entry = { key, cert };
    this.certCache.set(host, entry);
    return entry;
  }

  /** Remove o cache de certificados (para reemitir). */
  clearCache() {
    this.certCache.clear();
    try { fs.rmSync(this.hostsDir, { recursive: true, force: true }); } catch {}
  }
}

module.exports = { Mitm };
