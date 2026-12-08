#!/usr/bin/env bash
# NullTunnel — Modo Transparente / TUN (Linux). REQUER ROOT.
#
# Redireciona o tráfego de SAÍDA de todas as aplicações para o proxy local
# (127.0.0.1:9050) via iptables REDIRECT, sem precisar configurar proxy em
# cada app. O daemon deve rodar com o modo transparente ativo:
#
#   node engine/cli.js daemon --transparent
#
# Limitações honestas:
#   - HTTP: funciona por completo (o Host header traz o destino real).
#   - HTTPS: o cliente ainda abre a conexão com o hostname real; a
#     reescrita exige MITM + SNI (não implementado) — use o proxy explícito
#     (127.0.0.1:9050) para HTTPS.
#   - Testado apenas sintaticamente neste ambiente (sem root).
#
# Uso:  sudo install/nulltunnel-tun.sh on   |   sudo install/nulltunnel-tun.sh off
set -euo pipefail

PROXY_PORT="${NULLTUNNEL_PROXY_PORT:-9050}"
PROXY_UID="${NULLTUNNEL_PROXY_UID:-$(id -u)}"

if [ "$(id -u)" != "0" ]; then
  echo ">> Este script precisa de root (sudo)."
  exit 1
fi

case "${1:-}" in
  on)
    echo ">> REDIRECT do tráfego de saída (portas 80/443) para 127.0.0.1:$PROXY_PORT"
    # não captura o próprio tráfego do proxy (evita loop)
    iptables -t nat -C OUTPUT -m owner --uid-owner "$PROXY_UID" -j RETURN 2>/dev/null || \
      iptables -t nat -A OUTPUT -m owner --uid-owner "$PROXY_UID" -j RETURN
    iptables -t nat -C OUTPUT -p tcp --dport 80 -j REDIRECT --to-ports "$PROXY_PORT" 2>/dev/null || \
      iptables -t nat -A OUTPUT -p tcp --dport 80 -j REDIRECT --to-ports "$PROXY_PORT"
    iptables -t nat -C OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports "$PROXY_PORT" 2>/dev/null || \
      iptables -t nat -A OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports "$PROXY_PORT"
    echo ">> Transparente ATIVO. O daemon precisa rodar com --transparent."
    ;;
  off)
    echo ">> Removendo REDIRECT…"
    iptables -t nat -D OUTPUT -p tcp --dport 80 -j REDIRECT --to-ports "$PROXY_PORT" 2>/dev/null || true
    iptables -t nat -D OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports "$PROXY_PORT" 2>/dev/null || true
    iptables -t nat -D OUTPUT -m owner --uid-owner "$PROXY_UID" -j RETURN 2>/dev/null || true
    echo ">> Transparente DESATIVADO."
    ;;
  *)
    echo "uso: sudo $0 on|off"
    exit 1
    ;;
esac
