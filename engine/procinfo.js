'use strict';

/* NullTunnel — Identificação de processo de origem (Linux /proc).
 *
 * O proxy enxerga apenas o socket do cliente (127.0.0.1:<porta efêmera>).
 * Para saber QUAL aplicação está emitindo o tráfego, casamos a porta local
 * da conexão com o inode em /proc/net/tcp{,6} e depois com /proc/<pid>/fd.
 * Funciona sem privilégios para processos do próprio usuário.
 *
 * Tudo é cacheado por ~1.5s para não virar gargalo (a varredura dos
 * descritores em /proc é a parte cara — feita uma vez por janela).
 */

const fs = require('node:fs');
const path = require('node:path');

const CACHE_MS = 1500;

let cache = { at: 0, inodeToPid: null, portToInode: null };

function hexPort(port) {
  return port.toString(16).padStart(4, '0').toUpperCase();
}

/** Lê /proc/net/tcp e /proc/net/tcp6 → mapa porta local → inode. */
function readPortToInode() {
  const map = new Map();
  for (const file of ['/proc/net/tcp', '/proc/net/tcp6']) {
    let raw;
    try {
      raw = fs.readFileSync(file, 'utf-8');
    } catch {
      continue;
    }
    const lines = raw.split('\n').slice(1);
    for (const line of lines) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 10) continue;
      const local = parts[1]; // ex.: 0100007F:C350
      const st = parts[3]; // 01 = ESTABLISHED (0A = LISTEN — ignorar)
      const inode = parts[9];
      const idx = local.lastIndexOf(':');
      if (idx < 0 || st !== '01' || !inode) continue;
      map.set(local.slice(idx + 1), inode);
    }
  }
  return map;
}

/** Lê /proc/<pid>/fd → mapa inode → pid. */
function readInodeToPid() {
  const map = new Map();
  let entries;
  try {
    entries = fs.readdirSync('/proc');
  } catch {
    return map;
  }
  for (const ent of entries) {
    if (!/^\d+$/.test(ent)) continue;
    const fdDir = path.join('/proc', ent, 'fd');
    let fds;
    try {
      fds = fs.readdirSync(fdDir);
    } catch {
      continue;
    }
    for (const fd of fds) {
      try {
        const target = fs.readlinkSync(path.join(fdDir, fd));
        const m = /^socket:\[(\d+)\]$/.exec(target);
        if (m) map.set(m[1], Number(ent));
      } catch {
        /* fd sumiu entre o readdir e o readlink */
      }
    }
  }
  return map;
}

function refresh() {
  cache.inodeToPid = readInodeToPid();
  cache.portToInode = readPortToInode();
  cache.at = Date.now();
}

function ensureFresh() {
  if (!cache.inodeToPid || Date.now() - cache.at > CACHE_MS) refresh();
}

/** Nome legível do processo (comm), com fallback para o binário do cmdline. */
function procName(pid) {
  try {
    const comm = fs.readFileSync(path.join('/proc', String(pid), 'comm'), 'utf-8').trim();
    if (comm) return comm;
  } catch {}
  try {
    const cmdline = fs.readFileSync(path.join('/proc', String(pid), 'cmdline'), 'utf-8');
    const first = cmdline.split('\0')[0];
    if (first) return path.basename(first);
  } catch {}
  return null;
}

/**
 * Resolve a porta local (efêmera) de uma conexão cliente para { pid, name }.
 * Retorna null quando não consegue identificar (outro usuário / proc sumiu).
 */
function resolvePort(port) {
  if (typeof port !== 'number' || !Number.isInteger(port)) return null;
  ensureFresh();
  let inode = cache.portToInode.get(hexPort(port));
  if (!inode) {
    // porta nova (conexão recém-aberta) não estava no snapshot: rescaneia só
    // o /proc/net/tcp — barato — antes de desistir.
    cache.portToInode = readPortToInode();
    inode = cache.portToInode.get(hexPort(port));
  }
  if (!inode) return null;
  let pid = cache.inodeToPid.get(inode);
  if (!pid) {
    // inode desconhecido: rescaneia os fds (caro, mas raro — um processo novo)
    cache.inodeToPid = readInodeToPid();
    pid = cache.inodeToPid.get(inode);
  }
  if (!pid) return null;
  const name = procName(pid);
  if (!name) return null;
  return { pid, name };
}

module.exports = { resolvePort, procName };
