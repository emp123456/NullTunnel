#!/usr/bin/env node
'use strict';

/* NullTunnel — CLI.
 *
 *   node engine/cli.js daemon [--dir DIR] [--port PORT] [--proxy-port PORT]
 *   node engine/cli.js status [--dir DIR]
 *   node engine/cli.js stop [--dir DIR]
 *   node engine/cli.js audit-verify [--dir DIR]
 *   node engine/cli.js init [--dir DIR]
 */

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');

const { Rules } = require('./rules');
const { AuditLog } = require('./audit');
const { ProxyEngine } = require('./proxy');
const { Daemon } = require('./daemon');
const { DnsResolver } = require('./doh');
const { Mitm } = require('./mitm');
const { Muter } = require('./muter');
const { Notifier } = require('./notify');
const { writeHeartbeat } = require('./peers');

const PID_FILE = 'daemon.pid';

function args() {
  const out = { dir: process.env.NULLTUNNEL_HOME || path.join(os.homedir(), '.nulltunnel') };
  const a = process.argv.slice(2);
  for (let i = 0; i < a.length; i++) {
    if (a[i] === '--dir' && a[i + 1]) out.dir = a[i + 1];
    if (a[i] === '--port' && a[i + 1]) out.port = Number(a[i + 1]);
    if (a[i] === '--proxy-port' && a[i + 1]) out.proxyPort = Number(a[i + 1]);
    if (a[i] === '--transparent') out.transparent = true;
  }
  return out;
}

function pidPath(dir) {
  return path.join(dir, PID_FILE);
}

function isRunning(pid) {
  if (!pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function cmdDaemon(opts) {
  const dir = opts.dir;
  fs.mkdirSync(dir, { recursive: true });

  // instância única (evita dois daemons brigando pela porta 9050)
  const pidFile = pidPath(dir);
  if (fs.existsSync(pidFile)) {
    const old = Number(fs.readFileSync(pidFile, 'utf-8').trim());
    if (isRunning(old)) {
      console.error(`[nulltunnel] daemon já ativo (pid ${old}). Use "stop" para encerrar.`);
      process.exit(1);
    }
    fs.rmSync(pidFile, { force: true });
  }
  fs.writeFileSync(pidFile, String(process.pid));

  const rules = new Rules(dir);
  const audit = new AuditLog(dir);
  const resolver = new DnsResolver();
  const mitm = new Mitm(dir);
  const muter = new Muter();
  const notifier = new Notifier();

  if (opts.transparent) {
    rules.cfg.transparent = true;
  }

  const proxy = new ProxyEngine({
    rules,
    proxyPort: opts.proxyPort || 9050,
    resolver,
    mitm,
    muter,
    notifier,
  });
  const daemon = new Daemon({
    dataDir: dir,
    port: opts.port || 3978,
    rules,
    proxy,
    audit,
    resolver,
    mitm,
    muter,
  });

  // evento do proxy → feed SSE + auditoria hash-chain
  proxy.onEvent = (ev) => {
    daemon.broadcast(ev);
    try {
      audit.append(ev);
    } catch (err) {
      console.error('[nulltunnel] auditoria:', err.message);
    }
  };

  try {
    await proxy.start();
    await daemon.start();
  } catch (err) {
    console.error(`[nulltunnel] falha ao iniciar: ${err.message}`);
    fs.rmSync(pidFile, { force: true });
    process.exit(1);
  }

  // heartbeat para o ecossistema Null (fail-closed)
  writeHeartbeat(dir, 'ok');
  const hb = setInterval(() => writeHeartbeat(dir, 'ok'), 3000);

  const shutdown = (sig) => {
    console.log(`[nulltunnel] encerrando (${sig})…`);
    clearInterval(hb);
    daemon.stop();
    proxy.stop();
    fs.rmSync(pidFile, { force: true });
    process.exit(0);
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));

  console.log(`[nulltunnel] ativo — proxy ${proxy.proxyPort} (HTTP+SOCKS5) · dashboard http://127.0.0.1:${daemon.port}`);
  console.log(`[nulltunnel] data dir: ${dir}`);
  console.log(`[nulltunnel] MITM: ${rules.cfg.mitm ? 'ativado' : 'desativado'} · DoH: ${rules.cfg.doh.provider} · muter: ${rules.cfg.muter ? 'on' : 'off'}`);
}

async function cmdMitmCa(opts) {
  const mitm = new Mitm(opts.dir);
  await mitm.ensureCa();
  console.log('CA raiz do NullTunnel gerada em:');
  console.log(`  ${mitm.caPemPath}`);
  console.log('Instale-a no sistema para os apps confiarem nas conexões interceptadas:');
  console.log('  sudo cp ' + mitm.caPemPath + ' /usr/local/share/ca-certificates/nulltunnel.crt');
  console.log('  sudo update-ca-certificates');
  console.log('(Firefox: Configurações → Privacidade e Segurança → Certificados → Importar)');
}

function api(dir, method, route) {
  return new Promise((resolve) => {
    const token = fs.readFileSync(path.join(dir, 'access_token'), 'utf-8').trim();
    const sep = route.includes('?') ? '&' : '?';
    const req = http.request(
      { host: '127.0.0.1', port: 3978, path: `${route}${sep}token=${encodeURIComponent(token)}`, method, timeout: 4000 },
      (res) => {
        let body = '';
        res.on('data', (c) => (body += c));
        res.on('end', () => resolve({ status: res.statusCode, body }));
      },
    );
    req.on('timeout', () => req.destroy());
    req.on('error', () => resolve(null));
    req.end();
  });
}

async function cmdStatus(opts) {
  const r = await api(opts.dir, 'GET', '/api/status');
  if (!r) {
    console.log('NullTunnel: daemon não está respondendo em http://127.0.0.1:3978');
    process.exit(1);
  }
  const s = JSON.parse(r.body);
  console.log(`NullTunnel v${s.version} — ${s.active ? 'ATIVO' : 'inativo'}`);
  console.log(`  proxy (HTTP+SOCKS5): 127.0.0.1:${s.proxy_port}`);
  console.log(`  dashboard: http://127.0.0.1:${s.port} (apenas janela nativa)`);
  console.log(`  sanitizados: ${s.headers_sanitized} · telemetria bloqueada: ${s.telemetry_blocked}`);
  console.log(`  banda economizada: ${Math.round(s.bandwidth_saved_bytes / 1024)} KB`);
  console.log(`  IP de saída: ${s.egress_ip || s.egress_error || '—'}`);
  console.log(`  cpu: ${s.cpu_pct}% · ram: ${s.ram_mb} MB · uptime: ${s.uptime_secs}s`);
}

function cmdStop(opts) {
  const pidFile = pidPath(opts.dir);
  if (!fs.existsSync(pidFile)) {
    console.log('NullTunnel: nenhum daemon em execução.');
    process.exit(0);
  }
  const pid = Number(fs.readFileSync(pidFile, 'utf-8').trim());
  if (!isRunning(pid)) {
    fs.rmSync(pidFile, { force: true });
    console.log('NullTunnel: pidfile órfão removido.');
    process.exit(0);
  }
  process.kill(pid, 'SIGTERM');
  console.log(`NullTunnel: sinal de encerramento enviado ao daemon (pid ${pid}).`);
}

function cmdAuditVerify(opts) {
  const audit = new AuditLog(opts.dir);
  const report = audit.verify();
  console.log(`Cadeia de auditoria: ${report.total} eventos`);
  if (report.clean) {
    console.log('  ✓ íntegra — nenhuma adulteração detectada');
  } else {
    console.log(`  ✗ ADULTERADA — eventos suspeitos (linha ${report.tampered.join(', ')})`);
  }
}

function cmdInit(opts) {
  const rules = new Rules(opts.dir); // cria config.enc padrão se não existir
  const audit = new AuditLog(opts.dir);
  console.log(`NullTunnel inicializado em ${opts.dir}`);
  console.log(`  regras: ${rules.get().blocklist.length} domínios · ${rules.get().regexes.length} regex`);
  console.log(`  auditoria: ${audit.list(1).length ? 'ativos' : 'pronta'} (hash-chain HMAC-SHA256)`);
}

const cmd = process.argv[2];
const opts = args();
switch (cmd) {
  case 'daemon':
    cmdDaemon(opts).catch((e) => {
      console.error('[nulltunnel]', e.message);
      process.exit(1);
    });
    break;
  case 'mitm-ca':
    cmdMitmCa(opts).catch((e) => {
      console.error(e.message);
      process.exit(1);
    });
    break;
  case 'status':
    cmdStatus(opts).catch((e) => {
      console.error(e.message);
      process.exit(1);
    });
    break;
  case 'stop':
    cmdStop(opts);
    break;
  case 'audit-verify':
    cmdAuditVerify(opts);
    break;
  case 'init':
    cmdInit(opts);
    break;
  default:
    console.log('uso: node engine/cli.js <daemon|status|stop|audit-verify|init|mitm-ca> [--dir DIR] [--port N] [--proxy-port N] [--transparent]');
    process.exit(1);
}
