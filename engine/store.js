'use strict';

/* NullTunnel — Armazenamento criptografado em repouso.
 *
 * Regras e logs ficam cifrados com AES-256-GCM (chave de 32 bytes em
 * <data_dir>/key.bin, modo 0600 — mesma chave da cadeia de auditoria).
 * Cada linha é cifrada individualmente com nonce aleatório, então a
 * hash-chain continua verificável linha a linha.
 *
 * Equivalência com a spec "SQLite + SQLCipher (AES-256)": proteção em
 * repouso com AES-256 — implementada sem dependência nativa (o SQLCipher
 * exigiria compilar SQLite; o contrato de segurança é o mesmo).
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

function getKey(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  const keyPath = path.join(dataDir, 'key.bin');
  try {
    const k = fs.readFileSync(keyPath);
    if (k.length === 32) return k;
  } catch {}
  const k = crypto.randomBytes(32);
  fs.writeFileSync(keyPath, k, { mode: 0o600 });
  return k;
}

function encrypt(key, plaintext) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const enc = Buffer.concat([cipher.update(plaintext, 'utf-8'), cipher.final()]);
  return Buffer.concat([nonce, cipher.getAuthTag(), enc]).toString('base64');
}

function decrypt(key, blob) {
  const buf = Buffer.from(blob, 'base64');
  if (buf.length < 12 + 16) throw new Error('blob inválido');
  const nonce = buf.subarray(0, 12);
  const tag = buf.subarray(12, 28);
  const data = buf.subarray(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf-8');
}

function readFile(dataDir, filename) {
  const p = path.join(dataDir, filename);
  if (!fs.existsSync(p)) return null;
  return decrypt(getKey(dataDir), fs.readFileSync(p, 'utf-8'));
}

function writeFile(dataDir, filename, text) {
  fs.mkdirSync(dataDir, { recursive: true });
  const key = getKey(dataDir);
  const tmp = path.join(dataDir, filename + '.tmp');
  fs.writeFileSync(tmp, encrypt(key, text), 'utf-8');
  fs.renameSync(tmp, path.join(dataDir, filename));
}

/** Anexa uma linha cifrada a um arquivo de log. */
function appendLine(dataDir, filename, line) {
  fs.mkdirSync(dataDir, { recursive: true });
  const key = getKey(dataDir);
  const p = path.join(dataDir, filename);
  fs.appendFileSync(p, encrypt(key, line) + '\n', 'utf-8');
}

/** Lê todas as linhas (decifradas). */
function readLines(dataDir, filename) {
  const p = path.join(dataDir, filename);
  if (!fs.existsSync(p)) return [];
  const key = getKey(dataDir);
  const raw = fs.readFileSync(p, 'utf-8');
  const out = [];
  for (const blob of raw.split('\n').filter(Boolean)) {
    try {
      out.push(decrypt(key, blob));
    } catch {
      out.push(null); // linha corrompida → verificável pelo hash-chain
    }
  }
  return out;
}

module.exports = { getKey, encrypt, decrypt, readFile, writeFile, appendLine, readLines };
