'use strict';

/* NullTunnel — Header Sanitizer.
 *
 * Higienização de cabeçalhos HTTP/HTTPS antes de a requisição sair da rede:
 * normaliza User-Agent, remove cabeçalhos que revelam topologia/fingerprint
 * (X-Forwarded-For, Via, Client-Hints…) e controla o Referer. Na resposta,
 * remove ETag de rastreamento persistente quando habilitado.
 */

// User-Agent genérico e atualizado: Firefox em Linux (assinatura limpa, sem
// modelo de máquina nem versão exata do SO). Com `ua_rotation`, alterna entre
// assinaturas genéricas de navegadores de privacidade.
const GENERIC_UA = 'Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0';

const GENERIC_UAS = [
  GENERIC_UA,
  'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0',
  'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0',
  'Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/109.0',
  'Mozilla/5.0 (X11; Linux x86_64; rv:102.0) Gecko/20100101 Firefox/102.0',
];

function pickUa(rotate) {
  if (rotate) {
    return GENERIC_UAS[Math.floor(Math.random() * GENERIC_UAS.length)];
  }
  return GENERIC_UA;
}

// Cabeçalhos que vazam privacidade — removidos sempre que a sanitização está
// ativa (spec: Header Stripper).
const STRIP_HEADERS = new Set([
  // topologia da rede (revelam arquitetura e proxies intermediários)
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-forwarded-port',
  'forwarded',
  'via',
  // IP / identificadores de origem
  'x-real-ip',
  'x-client-ip',
  'x-originating-ip',
  'client-ip',
  'x-request-id',
  'x-amzn-trace-id',
  'x-trace-id',
  // Client-Hints (Sec-CH-UA-*) — fingerprint completo do hardware/SO
  'sec-ch-ua',
  'sec-ch-ua-arch',
  'sec-ch-ua-bitness',
  'sec-ch-ua-full-version',
  'sec-ch-ua-full-version-list',
  'sec-ch-ua-mobile',
  'sec-ch-ua-model',
  'sec-ch-ua-platform',
  'sec-ch-ua-platform-version',
  'sec-ch-ua-wow64',
  'sec-ch-prefers-color-scheme',
  // rastreamento distribuído
  'traceparent',
  'tracestate',
]);

/**
 * Higieniza os cabeçalhos de uma requisição HTTP.
 * @returns {{headers: Object, changes: Array<{name, removed|replaced|truncated, before, after?}>}}
 */
/** Localiza a chave de um objeto de cabeçalhos sem diferenciar maiúsculas. */
function findKey(obj, lower) {
  if (Object.prototype.hasOwnProperty.call(obj, lower)) return lower;
  for (const k of Object.keys(obj)) {
    if (k.toLowerCase() === lower) return k;
  }
  return null;
}

function sanitizeRequestHeaders(headers, opts) {
  const out = {};
  const changes = [];
  for (const [k, v] of Object.entries(headers || {})) {
    const lk = k.toLowerCase();
    if (STRIP_HEADERS.has(lk)) {
      changes.push({ name: k, removed: true, before: v });
      continue; // não copia para a saída
    }
    out[k] = v;
  }

  const uaKey = findKey(out, 'user-agent');
  if (opts.sanitize !== false && uaKey) {
    const before = out[uaKey];
    const after = pickUa(opts.ua_rotation);
    out[uaKey] = after;
    changes.push({ name: uaKey, replaced: true, before, after });
  }

  const refKey = findKey(out, 'referer');
  if (opts.strip_referer && refKey) {
    const before = out[refKey];
    try {
      const u = new URL(before);
      out[refKey] = u.origin + '/'; // trunca para a origem (sem path/query)
      changes.push({ name: refKey, truncated: true, before, after: out[refKey] });
    } catch {
      delete out[refKey];
      changes.push({ name: refKey, removed: true, before });
    }
  }

  return { headers: out, changes };
}

/**
 * Higieniza os cabeçalhos de uma resposta HTTP (ex.: ETag de rastreamento).
 */
function sanitizeResponseHeaders(headers, opts) {
  if (!opts.strip_etag) return { headers: { ...headers }, changes: [] };
  const out = {};
  const changes = [];
  for (const [k, v] of Object.entries(headers || {})) {
    if (k.toLowerCase() === 'etag') {
      changes.push({ name: k, removed: true, before: v });
      continue;
    }
    out[k] = v;
  }
  return { headers: out, changes };
}

module.exports = { GENERIC_UA, GENERIC_UAS, pickUa, sanitizeRequestHeaders, sanitizeResponseHeaders };
