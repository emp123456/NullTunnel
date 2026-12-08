#!/usr/bin/env bash
# NullTunnel Desktop — instala a janela nativa (Electron) + engine.
# Instala o projeto inteiro em ~/.local/share/nulltunnel (engine + web + janela)
# e cria o lançador nulltunnel-gui em ~/.local/bin.
#
# Robustez: mesmo que o download do Electron (npm install) falhe, o engine,
# o ícone e a entrada de menu são instalados — o launcher mostra o erro ao
# abrir em vez de a instalação inteira abortar silenciosamente.
set -uo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DESKTOP_DIR="$PROJECT_DIR/desktop"

BIN_DEST="$HOME/.local/bin"
APP_DIR="$HOME/.local/share/nulltunnel"
ICON_DEST="$HOME/.local/share/icons/hicolor/scalable/apps"
APP_DEST="$HOME/.local/share/applications"

mkdir -p "$BIN_DEST" "$APP_DIR" "$APP_DIR/desktop" "$ICON_DEST" "$APP_DEST"

echo ">> Copiando engine + janela para $APP_DIR ..."
# copia o projeto (engine + web + janela) para ~/.local/share/nulltunnel
cp -r "$PROJECT_DIR/engine" "$PROJECT_DIR/web" "$PROJECT_DIR/package.json" "$APP_DIR/"
cp -r "$DESKTOP_DIR/main.js" "$DESKTOP_DIR/preload.js" "$DESKTOP_DIR/assets" "$DESKTOP_DIR/package.json" "$APP_DIR/desktop/"

# --- Electron: tenta instalar, mas não derruba a instalação se falhar ---
if [ -d "$DESKTOP_DIR/node_modules/electron" ]; then
  echo ">> Electron já presente (desktop/node_modules)."
elif [ -d "$APP_DIR/desktop/node_modules/electron" ]; then
  echo ">> Electron já instalado em $APP_DIR/desktop."
else
  echo ">> Baixando a janela nativa (Electron, ~1 download)..."
  if (cd "$DESKTOP_DIR" && npm install --no-audit --no-fund); then
    echo ">> Electron instalado com sucesso."
  else
    echo ""
    echo ">> AVISO: falha ao baixar o Electron (rede/npm?)."
    echo "   O NullTunnel foi instalado mesmo assim — o engine (proxy) funciona."
    echo "   Para instalar a janela depois, rode:"
    echo "     cd \"$DESKTOP_DIR\" && npm install"
    echo ""
  fi
fi

# copia o Electron baixado (se houver) para o app instalado
if [ -d "$DESKTOP_DIR/node_modules" ]; then
  cp -r "$DESKTOP_DIR/node_modules" "$APP_DIR/desktop/"
fi

# launcher: roda o Electron apontando para o app instalado
cat > "$BIN_DEST/nulltunnel-gui" <<EOF
#!/usr/bin/env bash
# NullTunnel — janela nativa (Electron). O daemon (engine Node) fica em
# segundo plano higienizando o tráfego.
if [ ! -x "$APP_DIR/desktop/node_modules/.bin/electron" ]; then
  echo "NullTunnel: janela nativa não instalada (Electron)." >&2
  echo "Rode: cd \"$DESKTOP_DIR\" && npm install" >&2
  exit 1
fi
exec "$APP_DIR/desktop/node_modules/.bin/electron" "$APP_DIR/desktop" "\$@"
EOF
chmod +x "$BIN_DEST/nulltunnel-gui"

# --- ícone + entrada de menu ---
install -m 0644 "$PROJECT_DIR/install/nulltunnel.svg" "$ICON_DEST/nulltunnel.svg"

cat > "$APP_DEST/nulltunnel.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=NullTunnel
GenericName=Local Traffic Sanitizer
Comment=Proxy local de privacidade — higieniza cabeçalhos e bloqueia telemetria
Keywords=security;privacy;proxy;socks5;sanitizer;tunnel;
Exec=$BIN_DEST/nulltunnel-gui
Icon=nulltunnel
Terminal=false
Categories=System;Security;
StartupNotify=true
EOF
chmod +x "$APP_DEST/nulltunnel.desktop"

# ícone também em PNG nos tamanhos comuns (alguns painéis não renderizam SVG)
if command -v convert >/dev/null 2>&1; then
  for size in 32 48 64 128 256; do
    mkdir -p "$HOME/.local/share/icons/hicolor/${size}x${size}/apps"
    convert -background none "$PROJECT_DIR/install/nulltunnel.svg" -resize ${size}x${size} \
      "$HOME/.local/share/icons/hicolor/${size}x${size}/apps/nulltunnel.png" 2>/dev/null || true
  done
fi

# --- atualiza os caches do menu e dos ícones (se disponíveis) ---
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$APP_DEST" 2>/dev/null || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t "$HOME/.local/share/icons/hicolor" 2>/dev/null || true
fi

echo ""
echo ">> NullTunnel Desktop instalado!"
echo "   • ícone:      $ICON_DEST/nulltunnel.svg"
echo "   • menu:       $APP_DEST/nulltunnel.desktop"
echo "   • lançador:   $BIN_DEST/nulltunnel-gui"
echo ""
echo "   Busque por \"NullTunnel\" no menu de aplicativos (ícone de escudo roxo)."
echo "   Se não aparecer agora, faça logout/login — o menu lê a pasta uma vez por sessão."
echo "   Ao fechar a janela, o proxy continua em segundo plano (bandeja)."
echo "   Configure o proxy do sistema para 127.0.0.1:9050 (HTTP ou SOCKS5)."
