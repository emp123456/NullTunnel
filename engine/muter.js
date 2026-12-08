'use strict';

/* NullTunnel — Silenciador de Conexões em Segundo Plano.
 *
 * Bloqueia tentativas de conexão iniciadas quando a tela está bloqueada ou
 * quando a aplicação que emite o tráfego NÃO está em foco (X11):
 *   - sessão inativa: `loginctl` (IdleHint do systemd-logind);
 *   - janela focada: `xprop -root _NET_ACTIVE_WINDOW` + `_NET_WM_PID`.
 *
 * Falhas de detecção nunca quebram o tráfego (fail-open da DETECÇÃO): se não
 * der para saber, não silencia. O tráfego do ecossistema Null é sempre
 * isento (auto-aprovação silenciosa — tratada no proxy).
 */

const { execFile } = require('node:child_process');

const CACHE_MS = 5000;
const RUN_TIMEOUT = 3000;

function run(cmd, args) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: RUN_TIMEOUT }, (err, stdout) => {
      resolve(err ? null : String(stdout));
    });
  });
}

class Muter {
  constructor() {
    this.state = { idle: false, focused_pid: null, known: false, checked_at: 0 };
  }

  /** Sessão ativa do usuário está inativa (tela bloqueada / idle)? */
  async sessionIdle() {
    const force = process.env.NULLTUNNEL_MUTER_FORCE === '1';
    if (force) return true;
    const sessions = await run('loginctl', ['list-sessions', '--no-legend']);
    if (!sessions) return false;
    let activeId = null;
    for (const line of sessions.split('\n')) {
      const cols = line.trim().split(/\s+/);
      if (cols[3] === 'active' || cols[2] === 'active') {
        activeId = cols[0];
        break;
      }
    }
    if (!activeId) return false;
    const info = await run('loginctl', ['show-session', activeId, '-p', 'IdleHint']);
    return /IdleHint=yes/i.test(info || '');
  }

  /** PID do processo dono da janela em foco (X11). */
  async focusedPid() {
    const winInfo = await run('xprop', ['-root', '_NET_ACTIVE_WINDOW']);
    if (!winInfo) return null;
    const m = /window id # (0x[0-9a-fA-F]+)/.exec(winInfo);
    if (!m) return null;
    const pidInfo = await run('xprop', ['-id', m[1], '_NET_WM_PID']);
    if (!pidInfo) return null;
    const pm = /=\s*(\d+)/.exec(pidInfo);
    return pm ? Number(pm[1]) : null;
  }

  /**
   * Deve silenciar o tráfego deste peer?
   * @param {{name: string|null, pid: number|null}} peer
   */
  async shouldMute(peer) {
    // força de teste (env): simula tela inativa
    if (process.env.NULLTUNNEL_MUTER_FORCE === '1') return true;

    // cache do estado (a detecção é cara e varia devagar)
    if (Date.now() - this.state.checked_at > CACHE_MS) {
      const [idle, focused] = await Promise.all([this.sessionIdle(), this.focusedPid()]);
      this.state = { idle: Boolean(idle), focused_pid: focused, known: true, checked_at: Date.now() };
    }

    // tela bloqueada / sessão inativa → silencia tudo
    if (this.state.idle) return true;

    // app sem foco → silencia (só quando sabemos qual janela está em foco)
    if (peer && peer.pid && this.state.focused_pid) {
      return peer.pid !== this.state.focused_pid;
    }
    return false;
  }
}

module.exports = { Muter };
