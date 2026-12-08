'use strict';

/* NullTunnel — Protocolo de Peers (ecossistema Null).
 *
 * Comunicação por arquivo-marcador e IPC local, mesmo padrão consagrado pelo
 * NullGuard/NullLock: um peer grava um JSON em <data_dir>/peers/ e o outro
 * consome.
 *
 * NullTunnel → NullGuard:
 *   - Ao alterar regras/config, grava um marcador em ~/.nullguard/peers/ para
 *     o NullGuard aprovar silenciosamente (sem alerta falso).
 *
 * Auto-aprovação silenciosa (NullTunnel → tráfego):
 *   - Conexões originadas por NullPass / NullLock / NullGuard / NullTunnel são
 *     reconhecidas como legítimas do ecossistema (nunca geram alerta).
 *
 * Heartbeat:
 *   - O daemon publica <data_dir>/status.json (ok/degraded) para o resto do
 *     ecossistema consultar (fail-closed, mesmo contrato do NullGuard).
 */

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

// Processos do ecossistema — tráfego deles é auto-aprovado.
const PEER_PROCESSES = new Set(['nullpass', 'nulllock', 'nullguard', 'nulltunnel']);

function tsNs() {
  return BigInt(Date.now()) * 1000000n;
}

function isPeerProcess(name) {
  return PEER_PROCESSES.has(String(name || '').toLowerCase());
}

/**
 * Grava um aviso de peer no data dir do NullGuard (best-effort).
 * Chamado quando o NullTunnel altera as próprias regras em disco.
 */
function notifyNullGuard(changedPaths) {
  const guardDir = process.env.NULLGUARD_DATA_DIR || path.join(os.homedir(), '.nullguard');
  if (!fs.existsSync(guardDir)) return; // NullGuard não instalado
  try {
    const peersDir = path.join(guardDir, 'peers');
    fs.mkdirSync(peersDir, { recursive: true });
    const notice = {
      v: 1,
      app: 'nulltunnel',
      action: 'changed',
      paths: (changedPaths || []).map((p) => String(p)),
      ts_ns: Number(tsNs() % 9007199254740991n), // mantém dentro de int64 seguro
    };
    const dest = path.join(peersDir, `nulltunnel-changed-${Date.now()}.json`);
    fs.writeFileSync(dest, JSON.stringify(notice), 'utf-8');
  } catch {
    /* best-effort: falha de notificação não derruba o daemon */
  }
}

/** Publica o heartbeat do daemon em <data_dir>/status.json. */
function writeHeartbeat(dataDir, state) {
  try {
    fs.mkdirSync(dataDir, { recursive: true });
    const json = JSON.stringify({
      v: 1,
      app: 'nulltunnel',
      state,
      ts_ns: Number(tsNs() % 9007199254740991n),
    });
    fs.writeFileSync(path.join(dataDir, 'status.json'), json, 'utf-8');
  } catch {}
}

module.exports = { isPeerProcess, notifyNullGuard, writeHeartbeat };
