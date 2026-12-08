#!/usr/bin/env bash
# NullTunnel — lançador do aplicativo de desktop.
# Garante o daemon ativo (systemd do usuário ou processo em background) e
# abre a janela nativa (Electron) — única interface do dashboard (o daemon
# exige token de acesso que só a janela conhece; navegador recebe 403).
set -u

DATA="${NULLTUNNEL_HOME:-$HOME/.nulltunnel}"
PORT="${NULLTUNNEL_PORT:-3978}"
URL="http://127.0.0.1:$PORT"
LOG="$DATA/launch.log"

mkdir -p "$DATA"

# ---- 1) janela nativa (Electron) ----
if command -v nulltunnel-gui >/dev/null 2>&1 || [ -x "$HOME/.local/bin/nulltunnel-gui" ]; then
  exec "$HOME/.local/bin/nulltunnel-gui" || exec nulltunnel-gui
  exit 0
fi

# ---- 2) fallback: garante o daemon rodando (a janela nativa faz o resto) ----
if systemctl --user is-active --quiet nulltunnel 2>/dev/null; then
  : # serviço já ativo
elif systemctl --user list-unit-files nulltunnel.service >/dev/null 2>&1; then
  systemctl --user start nulltunnel 2>>"$LOG" || true
else
  if ! pgrep -f "engine/cli.js daemon --dir $DATA" >/dev/null 2>&1; then
    nohup node "$HOME/.local/share/nulltunnel/engine/cli.js" daemon --dir "$DATA" --port "$PORT" >>"$LOG" 2>&1 &
    disown
  fi
fi

for _ in $(seq 1 40); do
  if curl -s -m 1 "$URL/api/status" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

echo "== NullTunnel ativo: proxy 127.0.0.1:9050 (HTTP+SOCKS5) =="
echo "   (dashboard acessível apenas pela janela nativa — navegador recebe 403)"
sleep 1
exit 0
