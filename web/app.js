/* NullTunnel — dashboard (estilo NullPass/NullGuard).
   Status via polling, feed ao vivo via SSE, App Firewall, regras/filtros,
   inspetor de cabeçalhos (diff), auditoria com hash-chain e bloqueio por
   senha da UI administrativa. */

'use strict';

const $ = (sel) => document.querySelector(sel);

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

function fmtTime(tsNs) {
  const d = new Date(Number(tsNs) / 1e6);
  if (Number.isNaN(d.getTime())) return '—';
  const pad = (n) => String(n).padStart(2, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function fmtDate(tsNs) {
  const d = new Date(Number(tsNs) / 1e6);
  if (Number.isNaN(d.getTime())) return '—';
  const pad = (n) => String(n).padStart(2, '0');
  return `${pad(d.getDate())}/${pad(d.getMonth() + 1)}`;
}

function fmtBytes(n) {
  if (!n) return '0 KB';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function fmtUptime(secs) {
  if (!secs) return '—';
  if (secs < 60) return `${secs}s`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ${secs % 60}s`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ${Math.floor((secs % 3600) / 60)}m`;
  return `${Math.floor(secs / 86400)}d ${Math.floor((secs % 86400) / 3600)}h`;
}

// Token de sessão emitido no unlock (nunca persiste — morre ao fechar a janela).
let sessionToken = null;
let selectedApp = null;

// Token de ACESSO ao dashboard — gerado pelo daemon, injetado pela janela
// nativa (preload). Toda chamada à API precisa dele (navegador → 403).
const accessToken =
  (window.nulltunnelNative && window.nulltunnelNative.accessToken) ||
  new URLSearchParams(location.search).get('token') ||
  '';

function withToken(path) {
  let p = path;
  if (accessToken) p += (p.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(accessToken);
  if (sessionToken) p += (p.includes('?') ? '&' : '?') + 'stoken=' + encodeURIComponent(sessionToken);
  return p;
}

async function api(path, opts) {
  const res = await fetch(withToken(path), opts);
  const text = await res.text();
  let data;
  try { data = text ? JSON.parse(text) : {}; } catch { data = text; }
  if (!res.ok && typeof data !== 'object') throw new Error(data);
  if (data && typeof data === 'object' && data.error) throw new Error(data.error);
  return data;
}

/* ---------------- Barra de título nativa (Electron) ---------------- */

const native = window.nulltunnelNative || null;

if (native) {
  document.documentElement.classList.add('native');
  const bar = $('#nativeBar');
  bar.hidden = false;

  const MAX_ICON = '<svg viewBox="0 0 24 24" width="12" height="12"><rect x="6" y="9" width="11" height="9" rx="1.4" stroke="currentColor" stroke-width="1.4" fill="none"/><path d="M9 9V6.5A1.5 1.5 0 0 1 10.5 5H17a1.5 1.5 0 0 1 1.5 1.5V12a1.5 1.5 0 0 1-1.5 1.5H15" stroke="currentColor" stroke-width="1.4" fill="none"/></svg>';
  const RESTORE_ICON = '<svg viewBox="0 0 24 24" width="12" height="12"><rect x="5.5" y="5.5" width="13" height="13" rx="2" stroke="currentColor" stroke-width="1.4" fill="none"/></svg>';
  const maxBtn = $('#navMax');
  const setMaxIcon = (m) => { maxBtn.innerHTML = m ? RESTORE_ICON : MAX_ICON; };

  $('#navMin').addEventListener('click', () => native.minimize());
  maxBtn.addEventListener('click', () => native.toggleMaximize());
  $('#navClose').addEventListener('click', () => native.closeToTray());
  bar.addEventListener('dblclick', (e) => {
    if (!e.target.closest('.native-ctl')) native.toggleMaximize();
  });
  native.isMaximized().then(setMaxIcon).catch(() => {});
  native.onMaximizeChange(setMaxIcon);
}

/* ---------------- Toasts & confirmação ---------------- */

function toast(msg, kind = 'info') {
  const box = document.createElement('div');
  box.className = `toast toast-${kind}`;
  const icons = { success: '✓', error: '✕', info: 'ℹ' };
  box.innerHTML = `<span class="toast-icon">${icons[kind] || 'ℹ'}</span><span class="toast-msg">${esc(msg)}</span>` +
    '<button class="toast-close" aria-label="Fechar">✕</button>';
  box.querySelector('.toast-close').addEventListener('click', () => box.remove());
  $('#toasts').appendChild(box);
  setTimeout(() => box.remove(), 6000);
}

function confirmDialog(title, msg) {
  return new Promise((resolve) => {
    $('#confirmTitle').textContent = title;
    $('#confirmMsg').textContent = msg;
    const overlay = $('#confirmOverlay');
    overlay.hidden = false;
    const done = (v) => { overlay.hidden = true; resolve(v); };
    $('#confirmOk').onclick = () => done(true);
    $('#confirmCancel').onclick = () => done(false);
    $('#confirmOk').focus();
  });
}

/* ---------------- Navegação ---------------- */

document.querySelectorAll('.nav-item').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.nav-item').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
    btn.classList.add('active');
    $(`#view-${btn.dataset.view}`).classList.add('active');
    if (btn.dataset.view === 'firewall') loadProcesses();
    if (btn.dataset.view === 'rules') loadConfig();
    if (btn.dataset.view === 'audit') loadAudit();
  });
});

/* ---------------- Status (polling) ---------------- */

async function refreshStatus() {
  let s;
  try {
    s = await api('/api/status');
  } catch {
    return;
  }
  $('#version').textContent = s.version;
  $('#dataDir').textContent = s.data_dir;
  $('#metricProxy').textContent = s.proxy_port;
  $('#metricCpu').textContent = `${s.cpu_pct}%`;
  $('#metricRam').textContent = `${s.ram_mb} MB`;
  $('#metricUptime').textContent = fmtUptime(s.uptime_secs);
  $('#metricSanitized').textContent = s.headers_sanitized;
  $('#metricBlocked').textContent = s.telemetry_blocked;
  $('#metricSaved').textContent = fmtBytes(s.bandwidth_saved_bytes);
  $('#metricEgress').textContent = s.egress_ip || '—';
  $('#egressHint').textContent = s.egress_masked ? `IP mascarado (rota anônima)` : (s.egress_error || 'IP público real');

  const down = !s.active;
  $('#tunnelStatus').classList.toggle('down', down);
  $('#ringWrap').classList.toggle('down', down);
  $('#statusState').textContent = down ? 'PARADO' : 'ATIVO';
  $('#ringState').textContent = down ? 'OFFLINE' : 'ATIVO';
  $('#ringSub').textContent = down ? 'PROXY INTERROMPIDO' : 'TRAFFIC SANITIZED';

  // toggles da view Regras refletem o estado real
  const toggles = {
    sanitize: s.sanitize,
    block_telemetry: s.block_telemetry,
    strip_referer: s.strip_referer,
    strip_etag: s.strip_etag,
    ua_rotation: s.ua_rotation,
    mitm: s.mitm,
    muter: s.muter,
    notifications: s.notifications,
    transparent: s.transparent,
  };
  document.querySelectorAll('.toggle[data-opt]').forEach((t) => {
    const on = toggles[t.dataset.opt];
    t.classList.toggle('on', Boolean(on));
  });
  $('#sanitizeToggle').checked = Boolean(s.sanitize);

  // status do DNS seguro
  const dohStats = $('#dohStats');
  if (dohStats && s.doh_stats) {
    const st = s.doh_stats;
    const label = st.last_resolver || 'off';
    if (st.queries > 0 || st.last_resolver) {
      dohStats.textContent = `resolvedor: ${label} · ${st.queries} consultas · fallback: ${st.fallback}`;
    } else {
      dohStats.textContent = '';
    }
  }
  // caixa da CA (estado real)
  const mitmBox = $('#mitmCaBox');
  if (mitmBox) mitmBox.hidden = !s.mitm;
}

/* ---------------- Feed ao vivo (SSE) ---------------- */

const FEED_MAX = 100;

const ACTION_LABEL = { clean: 'CLEAN', block: 'BLOCK', deny: 'DENY', tor: 'TOR', relay: 'RELAY' };

function renderFeedRow(ev) {
  const tr = document.createElement('tr');
  const action = ACTION_LABEL[ev.action] || ev.action;
  const note = ev.note ? ` title="${esc(ev.note)}"` : '';
  const inspectable = (ev.kind === 'http' || ev.kind === 'https') && ev.headers_original;
  tr.innerHTML =
    `<td class="time">${fmtTime(ev.ts_ns)}</td>` +
    `<td class="proc">${esc(ev.proc || '?')}${ev.pid ? ` <span class="faint">(${ev.pid})</span>` : ''}</td>` +
    `<td class="dom">${esc(ev.host || '—')}${ev.port ? `:${ev.port}` : ''}</td>` +
    `<td><span class="action-chip action-${esc(ev.action)}"${note}>${esc(action)}</span></td>` +
    `<td class="lat">${ev.latency_ms ? `${ev.latency_ms} ms` : '—'}</td>` +
    `<td class="inspect-cell">${inspectable ? '<button class="inspect-btn" data-inspect>diff</button>' : ''}</td>`;
  if (inspectable) {
    tr.querySelector('[data-inspect]').addEventListener('click', () => openInspector(ev));
  }
  return tr;
}

function prependFeed(ev) {
  const tbody = $('#feedBody');
  const placeholderRow = tbody.querySelector('tr .empty')?.closest('tr');
  if (placeholderRow) placeholderRow.remove();
  tbody.prepend(renderFeedRow(ev));
  while (tbody.children.length > FEED_MAX) tbody.lastElementChild.remove();
}

function connectStream() {
  const es = new EventSource('/api/stream' + (accessToken ? '?token=' + encodeURIComponent(accessToken) : ''));
  es.onmessage = (e) => {
    try {
      prependFeed(JSON.parse(e.data));
    } catch {}
  };
  es.onerror = () => {
    // reconecta automaticamente (EventSource nativo faz retry)
  };
}

/* ---------------- Inspetor de cabeçalhos (Header Diff Viewer) ---------------- */

function hdrLines(headers) {
  if (!headers) return [];
  return Object.entries(headers).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`);
}

function openInspector(ev) {
  const insp = $('#inspector');
  insp.hidden = false;
  $('#inspectorMeta').textContent =
    `${ev.proc || '?'}${ev.pid ? ` (${ev.pid})` : ''} → ${ev.host}:${ev.port} · ${ev.method || ''} · ${ev.latency_ms || '—'} ms`;

  const body = $('#inspectorBody');
  body.innerHTML = '';

  if (ev.kind === 'connect' || !ev.headers_original) {
    body.innerHTML = `
      <div class="diff-note">
        <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16.5v.5"/></svg>
        <div><b>Tráfego cifrado (HTTPS)</b> — esta conexão foi tunelada crua (CONNECT) e o conteúdo não pode ser inspecionado. Ative a <b>Interceptação TLS (MITM)</b> em Regras &amp; Filtros para reescrever cabeçalhos em HTTPS.</div>
      </div>
      <div class="diff-side original">
        <div class="diff-side-title"><span class="dot"></span> Destino</div>
        <div class="diff-box">${esc(ev.host)}:${ev.port || '—'}<br>método: ${esc(ev.method || 'CONNECT')}<br>ação: ${esc(ev.action)}${ev.note ? '<br>motivo: ' + esc(ev.note) : ''}</div>
      </div>`;
    return;
  }

  const changes = ev.changes || [];
  const strippedNames = new Set(
    changes.filter((c) => c.removed).map((c) => c.name.toLowerCase()),
  );

  const renderOriginal = () => {
    if (!ev.headers_original) return '<div class="diff-box faint">sem dados</div>';
    const lines = hdrLines(ev.headers_original)
      .map((l) => {
        const name = l.split(':')[0].toLowerCase();
        if (strippedNames.has(name)) {
          return `<div class="hdr-stripped">${esc(l)}</div>`;
        }
        const idx = l.indexOf(':');
        return `<div><span class="hdr-key">${esc(l.slice(0, idx + 1))}</span> <span class="hdr-val">${esc(l.slice(idx + 1))}</span></div>`;
      })
      .join('');
    return `<div class="diff-box">${lines}</div>`;
  };

  const cleaned = ev.headers_cleaned || {};
  const cleanedLines = Object.entries(cleaned).map(([k, v]) => {
    const before = ev.headers_original && Object.keys(ev.headers_original).find(
      (ok) => ok.toLowerCase() === k.toLowerCase(),
    ) ? Object.entries(ev.headers_original).find(([ok]) => ok.toLowerCase() === k.toLowerCase())[1] : null;
    const changed = before != null && String(before) !== String(v);
    const cls = changed ? 'hdr-new' : 'hdr-val';
    return `<div><span class="hdr-key">${esc(k)}:</span> <span class="${cls}">${esc(Array.isArray(v) ? v.join(', ') : v)}</span></div>`;
  }).join('');

  const summary = changes.map((c) => {
    if (c.removed) return `<span class="action-chip action-deny">removido: ${esc(c.name)}</span>`;
    if (c.replaced) return `<span class="action-chip action-clean">UA normalizado</span>`;
    if (c.truncated) return `<span class="action-chip action-clean">referer truncado</span>`;
    return '';
  }).join('');

  body.innerHTML = `
    <div class="diff-summary">${summary || '<span class="faint small">nenhuma alteração</span>'}</div>
    <div class="diff-side original">
      <div class="diff-side-title"><span class="dot"></span> Cabeçalho original (enviado pelo app)</div>
      ${renderOriginal()}
    </div>
    <div class="diff-side cleaned">
      <div class="diff-side-title"><span class="dot"></span> Cabeçalho limpo (enviado para a internet)</div>
      <div class="diff-box">${cleanedLines || '<span class="faint">sem cabeçalhos</span>'}</div>
    </div>`;
}

$('#inspectorClose').addEventListener('click', () => { $('#inspector').hidden = true; });

/* ---------------- App Firewall ---------------- */

async function loadProcesses() {
  let procs;
  try {
    procs = await api('/api/processes');
  } catch {
    return;
  }
  const list = $('#procsList');
  $('#procCount').textContent = `${procs.length} ${procs.length === 1 ? 'processo' : 'processos'}`;
  if (!procs.length) {
    list.innerHTML = '<p class="empty">Nenhuma conexão registrada ainda — aponte o proxy do sistema para 127.0.0.1:9050 e navegue.</p>';
    renderFirewallActions(null);
    return;
  }
  list.innerHTML = '';
  for (const p of procs) {
    const card = document.createElement('button');
    card.className = 'proc-card' + (selectedApp === p.name ? ' selected' : '');
    const chipClass = { allow: 'pr-allow', clean: 'pr-clean', tor: 'pr-tor', block: 'pr-block' }[p.rule] || 'pr-unknown';
    card.innerHTML = `
      <span class="proc-avatar">${esc((p.name || '?').slice(0, 2))}</span>
      <span class="proc-info">
        <span class="proc-name">${esc(p.name)} <span class="pid">PID ${p.pid || '?'}</span></span>
        <span class="proc-sub">${p.conns} conexões · última ${fmtTime(p.last * 1e6)}</span>
      </span>
      <span class="proc-rule-chip ${chipClass}">${esc(p.rule || 'clean')}</span>`;
    card.addEventListener('click', () => {
      selectedApp = p.name;
      list.querySelectorAll('.proc-card').forEach((c) => c.classList.remove('selected'));
      card.classList.add('selected');
      renderFirewallActions(p);
    });
    list.appendChild(card);
  }
  // mantém a seleção (ou seleciona o primeiro)
  if (selectedApp && procs.some((p) => p.name === selectedApp)) {
    renderFirewallActions(procs.find((p) => p.name === selectedApp));
  } else if (procs[0]) {
    selectedApp = procs[0].name;
    renderFirewallActions(procs[0]);
  } else {
    renderFirewallActions(null);
  }
}

const RULE_META = {
  clean: { label: 'Limpar Cabeçalhos', desc: 'higieniza a saída (UA genérico, remove vazamentos)', cls: 'clean' },
  tor: { label: 'Rota Tor', desc: 'roteia por rede anônima (requer Tor instalado)', cls: 'tor' },
  block: { label: 'Bloquear Totalmente', desc: 'nega qualquer conexão de saída deste processo', cls: 'block' },
};

function renderFirewallActions(proc) {
  const box = $('#firewallActions');
  if (!proc) {
    box.innerHTML = '<span class="faint">Selecione um processo na lista acima.</span>';
    return;
  }
  const meta = RULE_META[proc.rule] || RULE_META.clean;
  const buttons = ['clean', 'tor', 'block'].map((r) => {
    const m = RULE_META[r];
    const on = proc.rule === r;
    const disabled = r === 'tor' ? '' : '';
    return `<button class="fw-btn ${on ? 'on' : ''} ${m.cls}" data-rule="${r}"${disabled}>
      <span class="fw-body"><span class="fw-label">${m.label}</span><span class="fw-desc">${m.desc}</span></span>
      <span class="toggle-switch"><span class="toggle-knob"></span></span>
    </button>`;
  }).join('');
  const tele = `
    <button class="fw-btn ${proc.telemetry ? 'on' : ''} clean" data-rule="telemetry">
      <span class="fw-body"><span class="fw-label">Bloquear Telemetria</span><span class="fw-desc">filtra domínios de rastreamento para este processo</span></span>
      <span class="toggle-switch"><span class="toggle-knob"></span></span>
    </button>`;
  box.innerHTML = buttons + tele;
  box.querySelectorAll('.fw-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const rule = btn.dataset.rule;
      try {
        if (rule === 'telemetry') {
          const enabled = !btn.classList.contains('on');
          await api('/api/app-telemetry', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ app: proc.name, enabled }),
          });
        } else {
          await api('/api/app-rule', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ app: proc.name, rule }),
          });
        }
        toast(`Regra de ${proc.name} atualizada`, 'success');
        loadProcesses();
      } catch (err) {
        toast(err.message, 'error');
      }
    });
  });
}

$('#refreshProcs').addEventListener('click', loadProcesses);

/* ---------------- Regras & Filtros ---------------- */

async function loadConfig() {
  let cfg;
  try {
    cfg = await api('/api/config');
  } catch {
    return;
  }
  const toggles = {
    sanitize: cfg.sanitize, block_telemetry: cfg.block_telemetry,
    strip_referer: cfg.strip_referer, strip_etag: cfg.strip_etag,
    ua_rotation: cfg.ua_rotation, mitm: cfg.mitm, muter: cfg.muter,
    notifications: cfg.notifications, transparent: cfg.transparent,
  };
  document.querySelectorAll('.toggle[data-opt]').forEach((t) => {
    t.classList.toggle('on', Boolean(toggles[t.dataset.opt]));
  });
  $('#sanitizeToggle').checked = Boolean(cfg.sanitize);

  // DNS seguro (DoH/DoT)
  const dohSel = $('#dohSelect');
  if (dohSel && cfg.doh && cfg.doh.provider) dohSel.value = cfg.doh.provider;

  // Interceptação TLS: mostra a caixa da CA quando ativa
  const mitmBox = $('#mitmCaBox');
  if (mitmBox) {
    mitmBox.hidden = !cfg.mitm;
    if (cfg.mitm) {
      try {
        const ca = await api('/api/mitm-ca');
        if (ca && ca.cert) $('#mitmCaPath').textContent = ca.cert;
      } catch {}
    }
  }

  $('#domainCount').textContent = `${cfg.blocklist.length} domínios`;
  const dl = $('#domainsList');
  dl.innerHTML = '';
  for (const d of cfg.blocklist) {
    const row = document.createElement('div');
    row.className = 'rule-row';
    row.innerHTML = `<span class="rule-path">${esc(d)}</span><span class="rule-right"><button class="rule-del" title="Remover">✕</button></span>`;
    row.querySelector('.rule-del').addEventListener('click', async () => {
      if (!(await confirmDialog('Remover domínio', `Deixar de bloquear ${d}?`))) return;
      await api('/api/domain/remove', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ domain: d }) });
      loadConfig();
    });
    dl.appendChild(row);
  }

  $('#regexCount').textContent = `${cfg.regexes.length} padrões`;
  const rl = $('#regexList');
  rl.innerHTML = '';
  for (const r of cfg.regexes) {
    const row = document.createElement('div');
    row.className = 'rule-row';
    row.innerHTML = `<span class="rule-path">${esc(r)}</span><span class="rule-meta">regex</span><span class="rule-right"><button class="rule-del" title="Remover">✕</button></span>`;
    row.querySelector('.rule-del').addEventListener('click', async () => {
      if (!(await confirmDialog('Remover filtro', `Remover o padrão ${r}?`))) return;
      await api('/api/regex/remove', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ pattern: r }) });
      loadConfig();
    });
    rl.appendChild(row);
  }
}

document.querySelectorAll('.toggle[data-opt]').forEach((t) => {
  t.addEventListener('click', async () => {
    const opt = t.dataset.opt;
    const next = !t.classList.contains('on');
    t.classList.toggle('on', next);
    try {
      await api('/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ [opt]: next }),
      });
      toast(t.dataset.label || `${opt} atualizado`, 'success');
    } catch (err) {
      t.classList.toggle('on', !next);
      toast(err.message, 'error');
    }
  });
});

$('#dohSelect')?.addEventListener('change', async (e) => {
  try {
    await api('/api/config', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ doh: { provider: e.target.value } }) });
    toast(`DNS seguro: ${e.target.value}`, 'success');
    loadConfig();
  } catch (err) {
    toast(err.message, 'error');
  }
});

$('#mitmOpenDir')?.addEventListener('click', async () => {
  try {
    await api('/api/mitm-open', { method: 'POST' });
  } catch (err) {
    toast(err.message, 'error');
  }
});

$('#sanitizeToggle').addEventListener('change', async (e) => {
  try {
    await api('/api/config', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ sanitize: e.target.checked }) });
  } catch (err) {
    toast(err.message, 'error');
  }
});

$('#addDomain').addEventListener('click', async () => {
  const input = $('#newDomain');
  const domain = input.value.trim();
  if (!domain) return;
  try {
    const r = await api('/api/domain', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ domain }) });
    if (r.already) toast('Domínio já estava bloqueado', 'info');
    else toast(`Domínio ${domain} bloqueado`, 'success');
    input.value = '';
    loadConfig();
  } catch (err) {
    toast(err.message, 'error');
  }
});
$('#newDomain').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#addDomain').click(); });

$('#addRegex').addEventListener('click', async () => {
  const input = $('#newRegex');
  const pattern = input.value.trim();
  if (!pattern) return;
  try {
    const r = await api('/api/regex', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ pattern }) });
    if (r.already) toast('Padrão já existia', 'info');
    else toast('Filtro regex adicionado', 'success');
    input.value = '';
    loadConfig();
  } catch (err) {
    toast(err.message, 'error');
  }
});
$('#newRegex').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#addRegex').click(); });

/* ---------------- Auditoria ---------------- */

async function loadAudit() {
  let data;
  try {
    data = await api('/api/audit?limit=200');
  } catch {
    return;
  }
  const tbody = $('#auditBody');
  $('#auditCount').textContent = `${data.entries.length} eventos · cabeçalho da cadeia ${(data.head || '').slice(0, 16)}…`;
  if (!data.entries.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty">Nenhum evento registrado ainda.</td></tr>';
    return;
  }
  tbody.innerHTML = '';
  for (const ev of data.entries) {
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td class="time">${fmtDate(ev.ts_ns)}</td>` +
      `<td class="time">${fmtTime(ev.ts_ns)}</td>` +
      `<td class="proc">${esc(ev.proc || '?')}${ev.pid ? ` (${ev.pid})` : ''}</td>` +
      `<td class="dom">${esc(ev.host || '—')}</td>` +
      `<td><span class="action-chip action-${esc(ev.action)}">${esc(ACTION_LABEL[ev.action] || ev.action)}</span></td>` +
      `<td class="lat">${esc((ev.chain_hash || '').slice(0, 10))}</td>`;
    tbody.appendChild(tr);
  }
}

$('#auditVerify').addEventListener('click', async () => {
  try {
    const r = await api('/api/audit/verify', { method: 'POST' });
    if (r.clean) toast(`Cadeia de auditoria íntegra — ${r.total} eventos selados`, 'success');
    else toast(`⚠ Cadeia ADULTERADA — ${r.tampered.length} eventos suspeitos (linhas ${r.tampered.slice(0, 5).join(', ')})`, 'error');
  } catch (err) {
    toast(err.message, 'error');
  }
});

$('#auditRefresh').addEventListener('click', loadAudit);

/* ---------------- Egress ---------------- */

$('#egressSeg').addEventListener('click', async (e) => {
  if (!e.target.closest('.seg-btn')) return;
  const btn = e.target.closest('.seg-btn');
  btn.textContent = '↻ …';
  try {
    const r = await api('/api/refresh-egress', { method: 'POST' });
    if (r.ip) {
      $('#metricEgress').textContent = r.ip;
      toast('IP de saída atualizado', 'success');
    } else {
      toast('Não foi possível consultar o IP de saída', 'error');
    }
  } catch (err) {
    toast(err.message, 'error');
  } finally {
    btn.textContent = '↻ IP';
  }
});

/* ---------------- Bloqueio por senha da UI ---------------- */

let locked = false;

async function checkLock() {
  let st;
  try {
    st = await api('/api/lock/status');
  } catch {
    return;
  }
  if (st.locked && !locked) showLock(st.has_password);
  else if (!st.locked) hideLock();
}

function showLock(hasPassword) {
  locked = true;
  $('#lockPassword2').hidden = hasPassword;
  $('#lockPassword2').value = '';
  $('#lockPassword').value = '';
  $('#lockTitle').textContent = hasPassword ? 'NullTunnel bloqueado' : 'Proteja o dashboard';
  $('#lockSub').textContent = hasPassword
    ? 'Digite a senha para acessar o dashboard.'
    : 'Defina uma senha — reabrir a janela exigirá ela para acessar.';
  $('#lockError').textContent = '';
  $('#lockOverlay').hidden = false;
  setTimeout(() => $('#lockPassword').focus(), 50);
}

function hideLock() {
  locked = false;
  $('#lockOverlay').hidden = true;
}

$('#lockForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const pw = $('#lockPassword').value;
  const hasPassword = $('#lockPassword2').hidden;
  $('#lockError').textContent = '';
  try {
    if (hasPassword) {
      const r = await api('/api/unlock', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: pw }) });
      sessionToken = r.token;
      hideLock();
      toast('Dashboard desbloqueado', 'success');
    } else {
      const pw2 = $('#lockPassword2').value;
      if (pw !== pw2) {
        $('#lockError').textContent = 'As senhas não conferem.';
        return;
      }
      const r = await api('/api/lock/set', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: pw }) });
      sessionToken = r.token;
      hideLock();
      toast('Senha definida — dashboard protegido', 'success');
    }
  } catch (err) {
    $('#lockError').textContent = err.message;
  }
});

if (native) {
  native.onVisibilityChange?.(() => {
    checkLock();
    refreshStatus();
  });
}

/* ---------------- Inicialização ---------------- */

(async function init() {
  await checkLock();
  await refreshStatus();
  // carrega o histórico recente antes de abrir o stream ao vivo
  try {
    const events = await api('/api/events?limit=60');
    for (const ev of events) prependFeed(ev);
  } catch {}
  connectStream();
  setInterval(refreshStatus, 2500);
  setInterval(loadProcesses, 4000);
  if (native) {
    try {
      const info = await native.info();
      if (info && info.name) $('#dataDir').textContent = info.dataDir || $('#dataDir').textContent;
    } catch {}
  }
})();
