'use strict';

/* NullTunnel — Notificações desktop (Dead Switch).
 *
 * Avisa o usuário via notify-send (libnotify) quando uma conexão é negada ou
 * bloqueada pelo proxy. Com rate-limit (1 notificação a cada N segundos) para
 * não virar spam em rajadas de telemetria.
 *
 * Testável via NULLTUNNEL_NOTIFY_BIN (aponta para um binário fake).
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const RATE_LIMIT_MS = 5000;

function findIcon() {
  for (const p of [
    path.join(__dirname, '..', 'desktop', 'assets', 'nulltunnel.png'),
    path.join(__dirname, '..', 'install', 'nulltunnel.svg'),
  ]) {
    if (fs.existsSync(p)) return p;
  }
  return null;
}

class Notifier {
  constructor() {
    this.lastSent = 0;
    this.bin = process.env.NULLTUNNEL_NOTIFY_BIN || 'notify-send';
    this.icon = findIcon();
  }

  notify(ev, cfg) {
    if (!cfg || cfg.notifications === false) return;
    const now = Date.now();
    if (now - this.lastSent < RATE_LIMIT_MS) return;
    this.lastSent = now;

    const title = ev.action === 'block' ? 'NullTunnel — telemetria bloqueada' : 'NullTunnel — conexão negada';
    const body = `${ev.proc || 'processo desconhecido'} → ${ev.host}:${ev.port || ''}\n${ev.note || ''}`.trim();
    const args = [title, body];
    if (this.icon) args.unshift('-i', this.icon, '-a', 'NullTunnel');
    try {
      const child = spawn(this.bin, args, { stdio: 'ignore', detached: true });
      child.unref();
    } catch {}
  }
}

module.exports = { Notifier };
