'use strict';

/* NullTunnel — Regras & Configuração.
 *
 * Persistência em <data_dir>/config.enc (cifrado). Contém as opções de higienização,
 * a blocklist de domínios, os filtros regex e as regras por aplicação
 * (per-app rule control). Alterações disparam um aviso de peer para o
 * NullGuard (aprovação silenciosa do ecossistema) — ver peers.js.
 */

const fs = require('node:fs');
const path = require('node:path');
const { DEFAULT_BLOCKLIST } = require('./blocklist');
const { notifyNullGuard } = require('./peers');
const store = require('./store');

// Config cifrada em repouso (AES-256-GCM). `config.json` é a migração de
// versões antigas — lida uma vez e convertida para `config.enc`.
const CONFIG_FILE = 'config.enc';
const LEGACY_FILE = 'config.json';

// Regras por aplicação possíveis.
const APP_RULES = ['allow', 'clean', 'tor', 'block'];
const DEFAULT_APP_RULE = 'clean';

function defaults() {
  return {
    // higienização global
    sanitize: true,
    block_telemetry: true,
    strip_referer: true,
    strip_etag: false,
    ua_rotation: false,
    // interceptação TLS (MITM) — exige instalar a CA raiz no sistema
    mitm: false,
    // DNS seguro via DoH/DoT (off | quad9-doh | mullvad-doh | quad9-dot | mullvad-dot)
    doh: { provider: 'off' },
    // silenciador de conexões em segundo plano
    muter: false,
    // notificações desktop de conexões negadas
    notifications: true,
    // modo transparente (TUN/iptables REDIRECT — ver install/nulltunnel-tun.sh)
    transparent: false,
    // rota Tor (exige Tor rodando com SocksPort; 127.0.0.1:9050 é o padrão
    // do Tor, mas o proxy do NullTunnel ocupa essa porta — use outra, ex. 9052)
    tor_socks: '127.0.0.1:9052',
    // bloqueios
    blocklist: [...DEFAULT_BLOCKLIST],
    regexes: [],
    // regras por processo (nome do executável → allow | clean | tor | block)
    apps: {},
    // bloqueio de telemetria por processo (padrão: true — ligado para todos)
    apps_telemetry: {},
  };
}

class Rules {
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.path = path.join(dataDir, CONFIG_FILE);
    this.cfg = defaults();
    this.load();
  }

  load() {
    let raw = null;
    const enc = store.readFile(this.dataDir, CONFIG_FILE);
    if (enc) {
      try {
        raw = JSON.parse(enc);
      } catch {
        raw = null;
      }
    }
    if (!raw) {
      // migração: config.json legado (versões anteriores, em texto puro)
      const legacy = path.join(this.dataDir, LEGACY_FILE);
      if (fs.existsSync(legacy)) {
        try {
          raw = JSON.parse(fs.readFileSync(legacy, 'utf-8'));
        } catch {}
      }
    }
    const base = defaults();
    this.cfg = raw
      ? {
          ...base,
          ...raw,
          blocklist: Array.isArray(raw.blocklist) ? raw.blocklist : base.blocklist,
          regexes: Array.isArray(raw.regexes) ? raw.regexes : base.regexes,
          apps: raw.apps && typeof raw.apps === 'object' ? raw.apps : base.apps,
          apps_telemetry: raw.apps_telemetry && typeof raw.apps_telemetry === 'object'
            ? raw.apps_telemetry
            : base.apps_telemetry,
        }
      : base;
    this.save(false); // grava cifrado já na primeira carga
  }

  save(notify = true) {
    store.writeFile(this.dataDir, CONFIG_FILE, JSON.stringify(this.cfg, null, 2));
    if (notify) notifyNullGuard([this.path]);
  }

  get() {
    return this.cfg;
  }

  setOptions(patch) {
    for (const k of ['sanitize', 'block_telemetry', 'strip_referer', 'strip_etag', 'mitm', 'muter', 'notifications', 'ua_rotation', 'transparent']) {
      if (typeof patch[k] === 'boolean') this.cfg[k] = patch[k];
    }
    if (typeof patch.tor_socks === 'string' && patch.tor_socks.trim()) {
      this.cfg.tor_socks = patch.tor_socks.trim();
    }
    if (patch.doh && typeof patch.doh === 'object' && typeof patch.doh.provider === 'string') {
      this.cfg.doh = { provider: patch.doh.provider };
    }
    this.save();
    return this.cfg;
  }

  /** Regra efetiva para um processo (nome). */
  appRule(name) {
    if (!name) return DEFAULT_APP_RULE;
    const r = this.cfg.apps[name];
    return APP_RULES.includes(r) ? r : DEFAULT_APP_RULE;
  }

  setAppRule(name, rule) {
    if (!name || !APP_RULES.includes(rule)) return false;
    if (rule === DEFAULT_APP_RULE) delete this.cfg.apps[name];
    else this.cfg.apps[name] = rule;
    this.save();
    return true;
  }

  /** Bloqueio de telemetria por processo (padrão: true). */
  appTelemetry(name) {
    if (name && this.cfg.apps_telemetry[name] === false) return false;
    return true;
  }

  setAppTelemetry(name, enabled) {
    if (!name) return false;
    if (enabled) delete this.cfg.apps_telemetry[name];
    else this.cfg.apps_telemetry[name] = false;
    this.save();
    return true;
  }

  addDomain(domain) {
    const d = String(domain || '').trim().toLowerCase().replace(/\.$/, '');
    if (!d || d.includes('/') || d.includes(' ')) return { ok: false, error: 'domínio inválido' };
    if (this.cfg.blocklist.includes(d)) return { ok: true, already: true };
    this.cfg.blocklist.push(d);
    this.save();
    return { ok: true };
  }

  removeDomain(domain) {
    const d = String(domain || '').trim().toLowerCase();
    this.cfg.blocklist = this.cfg.blocklist.filter((x) => x !== d);
    this.save();
    return { ok: true };
  }

  addRegex(pattern) {
    const p = String(pattern || '').trim();
    if (!p) return { ok: false, error: 'padrão vazio' };
    try {
      new RegExp(p);
    } catch {
      return { ok: false, error: 'regex inválida' };
    }
    if (this.cfg.regexes.includes(p)) return { ok: true, already: true };
    this.cfg.regexes.push(p);
    this.save();
    return { ok: true };
  }

  removeRegex(pattern) {
    const p = String(pattern || '').trim();
    this.cfg.regexes = this.cfg.regexes.filter((x) => x !== p);
    this.save();
    return { ok: true };
  }
}

module.exports = { Rules, APP_RULES, DEFAULT_APP_RULE };
