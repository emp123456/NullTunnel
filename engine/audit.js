'use strict';

/* NullTunnel — Selo de Integridade para Logs (Hash-Chain).
 *
 * Idêntica à arquitetura do NullGuard: cada evento é selado numa cadeia
 * HMAC-SHA256 e o cabeçalho (hash do último elo) é mantido em disco. As
 * linhas ficam CIFRADAS em repouso (AES-256-GCM via engine/store.js) — um
 * malware que altere/apague linhas quebra a cadeia (detectável pelo
 * `audit-verify`).
 *
 * Arquivos:
 *   <data_dir>/audit.enc   — eventos (uma linha cifrada por evento)
 *   <data_dir>/audit_head  — hash do último elo (cabeçalho da cadeia)
 *   <data_dir>/key.bin     — chave (0600, criada uma única vez)
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const store = require('./store');

const AUDIT_FILE = 'audit.enc';
const HEAD_FILE = 'audit_head';

class AuditLog {
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.file = path.join(dataDir, AUDIT_FILE);
    this.headFile = path.join(dataDir, HEAD_FILE);
    this.key = store.getKey(dataDir);
  }

  /** Forma canônica do evento (ordem fixa — o que entra na cadeia). */
  _canonical(ev) {
    return JSON.stringify([
      ev.ts_ns,
      ev.kind || '',
      ev.action || '',
      ev.proc || '',
      ev.pid || 0,
      ev.host || '',
      ev.latency_ms || 0,
      ev.bytes || 0,
    ]);
  }

  _hash(prev, canonical) {
    return crypto.createHmac('sha256', this.key).update(prev + '|' + canonical).digest('hex');
  }

  /** Anexa um evento (cifrado em repouso) e sela o elo na cadeia. */
  append(ev) {
    const prev = this.head();
    const canonical = this._canonical(ev);
    const hash = this._hash(prev, canonical);
    const line = JSON.stringify({ ...ev, chain_hash: hash });
    store.appendLine(this.dataDir, AUDIT_FILE, line);
    fs.writeFileSync(this.headFile, hash);
    return hash;
  }

  head() {
    try {
      return fs.readFileSync(this.headFile, 'utf-8').trim();
    } catch {
      return '';
    }
  }

  /** Lista os últimos `limit` eventos (mais recentes primeiro). */
  list(limit = 200) {
    const lines = store.readLines(this.dataDir, AUDIT_FILE);
    const out = lines.map((l) => {
      if (!l) return null;
      try {
        return JSON.parse(l);
      } catch {
        return null;
      }
    }).filter(Boolean);
    return out.slice(-limit).reverse();
  }

  /**
   * Verifica a cadeia inteira (decifrando cada linha). Devolve
   * { total, tampered, clean } — `tampered` = índices 1-based suspeitos.
   */
  verify() {
    const lines = store.readLines(this.dataDir, AUDIT_FILE);
    let prev = '';
    const tampered = [];
    lines.forEach((line, i) => {
      if (!line) {
        tampered.push(i + 1); // linha ilegível (corrompida/adulterada)
        return;
      }
      let ev;
      try {
        ev = JSON.parse(line);
      } catch {
        tampered.push(i + 1);
        return;
      }
      const { chain_hash, ...rest } = ev;
      const canonical = this._canonical(rest);
      const expected = this._hash(prev, canonical);
      if (expected !== chain_hash) tampered.push(i + 1);
      prev = chain_hash;
    });
    if (tampered.length === 0 && prev !== this.head()) {
      tampered.push(lines.length || 1); // última linha removida/alterada
    }
    return { total: lines.length, tampered, clean: tampered.length === 0 };
  }
}

module.exports = { AuditLog };
