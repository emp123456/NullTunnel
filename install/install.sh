#!/usr/bin/env bash
# NullTunnel — instalação no desktop do usuário (sem sudo).
# Instala o engine (proxy local) + janela nativa (Electron), ícone e entrada
# de menu, um atalho na área de trabalho e, se possível, um serviço systemd
# do usuário para manter o proxy ativo em segundo plano.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if ! command -v node >/dev/null 2>&1; then
  echo ">> ERRO: Node.js não encontrado — o engine do NullTunnel precisa dele."
  echo "   Instale o Node.js (https://nodejs.org) e rode o install.sh de novo."
  exit 1
fi
NODE_BIN="$(command -v node)"

mkdir -p "$HOME/.local/bin" \
         "$HOME/.local/share/icons/hicolor/scalable/apps" \
         "$HOME/.local/share/applications" \
         "$HOME/.config/systemd/user"

# janela nativa + engine (instala ~/.local/share/nulltunnel, nulltunnel-gui,
# ícone e entrada de menu com Exec absoluto) — não aborta se o Electron falhar
"$PROJECT_DIR/desktop/install-linux.sh"

# serviço systemd do usuário (mantém o proxy ativo no login) — best-effort
if command -v systemctl >/dev/null 2>&1; then
  sed "s|@NODE@|$NODE_BIN|g; s|@APP@|$HOME/.local/share/nulltunnel|g" \
      "$PROJECT_DIR/install/nulltunnel.service" > "$HOME/.config/systemd/user/nulltunnel.service"
  systemctl --user daemon-reload 2>/dev/null || true
  systemctl --user enable nulltunnel.service 2>/dev/null || true
  systemctl --user restart nulltunnel.service 2>/dev/null || true
fi

# --- atalho na área de trabalho (Desktop / Área de Trabalho / Escritorio) ---
DESKTOP_DIR=""
for d in "$HOME/Desktop" "$HOME/Área de Trabalho" "$HOME/Escritorio" "$HOME/Área de trabalho"; do
  if [ -d "$d" ]; then
    DESKTOP_DIR="$d"
    break
  fi
done
if [ -n "$DESKTOP_DIR" ]; then
  cat > "$DESKTOP_DIR/NullTunnel.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=NullTunnel
GenericName=Local Traffic Sanitizer
Comment=Proxy local de privacidade — higieniza cabeçalhos e bloqueia telemetria
Exec=$HOME/.local/bin/nulltunnel-gui
Icon=$HOME/.local/share/icons/hicolor/scalable/apps/nulltunnel.svg
Terminal=false
Categories=System;Security;
StartupNotify=true
EOF
  chmod +x "$DESKTOP_DIR/NullTunnel.desktop" 2>/dev/null || true
  echo ">> Atalho criado na área de trabalho: $DESKTOP_DIR/NullTunnel.desktop"
  echo "   (se pedir permissão ao clicar, escolha \"Permitir execução\")"
fi

echo ""
echo ">> NullTunnel instalado!"
echo "   • Ícone no menu de aplicativos: \"NullTunnel\" (escudo roxo com túnel)"
echo "   • Ícone na área de trabalho (se houver uma pasta Desktop)"
echo "   • Lançador direto: $HOME/.local/bin/nulltunnel-gui"
echo ""
echo "   Configure o proxy do sistema para 127.0.0.1:9050 (HTTP ou SOCKS5) —"
echo "   o tráfego passará a ser higienizado e a telemetria bloqueada."
echo "   Ao fechar a janela, o proxy continua ativo na bandeja."
echo ""
echo "   Se o nome não aparecer no menu, rode o diagnóstico:"
echo "     $PROJECT_DIR/scripts/diagnose.sh"
echo "   (ou, do pacote extraído: ./scripts/diagnose.sh)"
