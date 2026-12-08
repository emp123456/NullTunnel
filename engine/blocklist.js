'use strict';

/* NullTunnel — Telemetry Blocker.
 *
 * Motor de regras DNS/host (estilo Pi-hole local): filtra a requisição de
 * domínio ANTES de o socket de rede abrir, bloqueando endpoints conhecidos de
 * coleta de dados (telemetria de SO, analíticos, trackers de jogos…).
 *
 * Matching: domínio exato ou qualquer subdomínio do domínio bloqueado
 * (bloquear `telemetry.microsoft.com` cobre `foo.telemetry.microsoft.com`).
 * Além disso, aceita padrões regex customizados (adicionados pela UI).
 */

// Lista padrão de telemetria — enxuta e de código aberto (o usuário pode
// estender na UI). Agrupada por origem.
const DEFAULT_BLOCKLIST = [
  // Microsoft telemetry
  'telemetry.microsoft.com', 'watson.telemetry.microsoft.com',
  'vortex.data.microsoft.com', 'settings-win.data.microsoft.com',
  'settings.data.microsoft.com', 'v10.vortex-win.data.microsoft.com',
  'vortex.data.global.microsoft.com', 'oca.telemetry.microsoft.com',
  'sqm.telemetry.microsoft.com', 'preview.msn.com', 'msn.com',
  'diagnostics.support.microsoft.com', 'arc.msn.com', 'dns.msftncsi.com',
  // Google / Android analytics
  'google-analytics.com', 'analytics.google.com', 'ssl.google-analytics.com',
  'www.google-analytics.com', 'googletagmanager.com', 'googlesyndication.com',
  'doubleclick.net', 'googleadservices.com', 'pagead2.googlesyndication.com',
  'stats.g.doubleclick.net', 'adservice.google.com', 'android.clients.google.com',
  'mtalk.google.com', 'connectivitycheck.gstatic.com',
  // Adobe / marketing
  'adobe.com', 'omtrdc.net', 'demdex.net', 'everesttech.net',
  'marketo.com', 'pardot.com', 'hubspot.com', 'actonservice.com',
  // Meta / social trackers
  'facebook.com', 'facebook.net', 'connect.facebook.net',
  'analytics.tiktok.com', 'analytics.snapchat.com', 'ads.linkedin.com',
  'licdn.com', 'pixel.instagram.com',
  // Discord / games
  'discord.com', 'discordapp.com', 'analytics.discord.com',
  'tracking.epicgames.com', 'telemetry.epicgames.dev', 'data.blizzard.com',
  'ingameads.garena.com', 'telemetry.riotgames.com', 'track.leagueoflegends.com',
  'valorant.secure.dyn.riotcdn.net', 'events.steam.com',
  // OS / browsers telemetry
  'app-measurement.com', 'firebaseio.com', 'app-analytics-services.com',
  'crashpad.chromium.org', 'clients2.google.com', 'update.googleapis.com',
  'updates.cdn.mozilla.net', 'telemetry.mozilla.org', 'incoming.telemetry.mozilla.org',
  'sentry.io', 'bugsnag.com', 'loggly.com', 'mixpanel.com', 'segment.com',
  'amplitude.com', 'branch.io', 'adjust.com', 'appsflyer.com',
  // redes de anúncios
  'adnxs.com', 'adsrvr.org', 'criteo.com', 'taboola.com', 'outbrain.com',
  'pubmatic.com', 'rubiconproject.com', 'openx.net', 'smartadserver.com',
  'zedo.com', 'moatads.com', 'scorecardresearch.com', 'quantserve.com',
  'krxd.net', 'media.net', 'casalemedia.com',
];

/**
 * Normaliza um domínio (lowercase, sem www.) para comparação.
 */
function normalize(host) {
  let h = String(host || '').trim().toLowerCase().replace(/\.$/, '');
  if (h.startsWith('www.')) h = h.slice(4);
  return h;
}

/**
 * Verifica se `host` casa com um domínio da lista (exato ou subdomínio).
 */
function matchesDomain(host, list) {
  const h = normalize(host);
  if (!h) return false;
  for (const entry of list) {
    const e = normalize(entry);
    if (!e) continue;
    if (h === e || h.endsWith('.' + e)) return true;
  }
  return false;
}

/**
 * Verifica se `host` casa com algum padrão regex da lista.
 */
function matchesRegex(host, regexes) {
  const h = normalize(host);
  if (!h) return false;
  for (const pattern of regexes) {
    try {
      const re = new RegExp(pattern, 'i');
      if (re.test(h)) return true;
    } catch {
      /* padrão inválido: ignora sem derrubar o motor */
    }
  }
  return false;
}

/**
 * Decisão de bloqueio para um hostname.
 * @returns {{blocked: boolean, reason?: string, kind?: 'domain'|'regex'|null}}
 */
function decide(host, cfg) {
  if (cfg.block_telemetry === false) return { blocked: false };
  if (matchesDomain(host, cfg.blocklist)) {
    return { blocked: true, kind: 'domain', reason: 'domínio de telemetria' };
  }
  if (matchesRegex(host, cfg.regexes)) {
    return { blocked: true, kind: 'regex', reason: 'filtro customizado' };
  }
  return { blocked: false };
}

module.exports = { DEFAULT_BLOCKLIST, normalize, matchesDomain, matchesRegex, decide };
