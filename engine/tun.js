'use strict';

/* NullTunnel — Modo Transparente / TUN (Linux).
 *
 * Com `iptables REDIRECT` (ver install/nulltunnel-tun.sh), o tráfego de TODAS
 * as aplicações chega ao proxy em 127.0.0.1:9050 sem configuração manual.
 * Para HTTP, o cabeçalho Host já traz o destino real. Para descobrir o
 * destino original (porta/IP) quando necessário, consultamos a tabela de
 * conntrack do kernel (/proc/net/nf_conntrack) pela porta efêmera do cliente.
 *
 * Requer ROOT para criar a interface TUN e instalar as regras de iptables.
 * A resolução por conntrack é apenas leitura e funciona sem privilégios onde
 * o arquivo é legível.
 */

const fs = require('node:fs');

const CONNTRACK_PATH = '/proc/net/nf_conntrack';

/**
 * Procura a entrada de conntrack da conexão (clientePort → proxyPort) e
 * devolve o destino ORIGINAL { host, port } — o segundo par src/dst da linha
 * (direção de resposta) carrega o IP/porta reais.
 *
 * Linha de exemplo:
 *   ipv4 2 tcp 6 431999 ESTABLISHED src=127.0.0.1 dst=127.0.0.1 sport=48213
 *   dport=9050 src=127.0.0.1 dst=93.184.216.34 sport=9050 dport=80 [ASSURED]
 */
function lookupOriginal(proxyPort, clientPort, filePath = CONNTRACK_PATH) {
  if (!proxyPort || !clientPort) return null;
  let raw;
  try {
    raw = fs.readFileSync(filePath, 'utf-8');
  } catch {
    return null;
  }
  const wantSport = String(clientPort);
  const wantDport = String(proxyPort);
  for (const line of raw.split('\n')) {
    if (!line.includes(' tcp ')) continue;
    const parts = line.trim().split(/\s+/);
    // [0]=ipv4 [1]=family [2]=tcp [3]=proto_num [4]=timeout [5]=state [6..]=tuplas
    const srcA = parts[6]; const dstA = parts[7];
    const sportA = parts[8]; const dportA = parts[9];
    const srcB = parts[10]; const dstB = parts[11];
    const sportB = parts[12]; const dportB = parts[13];
    if (!sportA || !dportA || !dstB) continue;
    // direção cliente→proxy: src=<cliente> sport=<efêmera> dport=<proxy>
    if (sportA.replace(/^sport=/, '') === wantSport && dportA.replace(/^dport=/, '') === wantDport) {
      return { host: dstB.replace(/^dst=/, ''), port: Number(dportB.replace(/^dport=/, '')) || null };
    }
  }
  return null;
}

module.exports = { lookupOriginal, CONNTRACK_PATH };
