#!/usr/bin/env bash
# NullTunnel — diagnóstico da instalação (o que está instalado e onde).
# Uso: ./scripts/diagnose.sh   (ou, do pacote extraído: ./diagnose.sh)
set -u

HOME_DIR="${HOME}"
BIN_DEST="$HOME_DIR/.local/bin/nulltunnel-gui"
APP_DIR="$HOME_DIR/.local/share/nulltunnel"
ICON_DEST="$HOME_DIR/.local/share/icons/hicolor/scalable/apps/nulltunnel.svg"
APP_DEST="$HOME_DIR/.local/share/applications/nulltunnel.desktop"
ELECTRON="$APP_DIR/desktop/node_modules/.bin/electron"

echo "== NullTunnel — diagnóstico =="
echo ""
echo "Node.js:      $(command -v node || echo 'NÃO ENCONTRADO')"
echo ""

echo "-- lançador --"
[ -x "$BIN_DEST" ] && echo "OK   $BIN_DEST" || echo "FALTA $BIN_DEST"

echo "-- engine (proxy) --"
[ -f "$APP_DIR/engine/cli.js" ] && echo "OK   $APP_DIR/engine/cli.js" || echo "FALTA $APP_DIR/engine/cli.js"

echo "-- janela nativa (Electron) --"
[ -x "$ELECTRON" ] && echo "OK   $ELECTRON" || echo "FALTA $ELECTRON (rode: cd $APP_DIR/desktop && npm install)"

echo "-- ícone do menu --"
[ -f "$ICON_DEST" ] && echo "OK   $ICON_DEST" || echo "FALTA $ICON_DEST"

echo "-- entrada de menu (.desktop) --"
if [ -f "$APP_DEST" ]; then
  echo "OK   $APP_DEST"
  echo ""
  echo "conteúdo:"
  cat "$APP_DEST"
else
  echo "FALTA $APP_DEST"
fi

echo ""
echo "-- o menu consegue ler a pasta de aplicativos? --"
if command -v update-desktop-database >/dev/null 2>&1; then
  echo "OK   update-desktop-database disponível"
  echo ">>> rodando update-desktop-database \"$HOME_DIR/.local/share/applications\" ..."
  update-desktop-database "$HOME_DIR/.local/share/applications" 2>&1 || echo "    (aviso do update-desktop-database acima — pode ser inofensivo)"
else
  echo "AVISO update-desktop-database não encontrado (pacote desktop-file-utils)"
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  echo ">>> rodando gtk-update-icon-cache ..."
  gtk-update-icon-cache -f -t "$HOME_DIR/.local/share/icons/hicolor" 2>/dev/null || true
fi

echo ""
echo "Dica: se tudo estiver OK acima e o nome ainda não aparecer, faça"
echo "logout/login (o menu lê a pasta uma vez por sessão)."
