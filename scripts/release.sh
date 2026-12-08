#!/usr/bin/env bash
# NullTunnel — gera o pacote de release (tar.gz instalável).
#
# Uso:  ./scripts/release.sh [versão]
# Saída: dist/nulltunnel-<versão>-linux-x64.tar.gz
#
# O pacote contém o projeto inteiro (engine + web + desktop + install) e um
# install.sh na raiz. No PC de destino: extrair e rodar ./install.sh — o ícone
# aparece no menu de aplicativos com o escudo roxo da família Null.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-$(node -e "console.log(require('$PROJECT_DIR/package.json').version)" 2>/dev/null || echo '0.1.0')}"
DIST="$PROJECT_DIR/dist"
STAGE="$(mktemp -d)"
NAME="nulltunnel-$VERSION"

echo ">> Preparando release $NAME…"

# --- monta a árvore do pacote na raiz (estrutura idêntica ao repo) ---
mkdir -p "$STAGE/$NAME"
cp -r "$PROJECT_DIR/engine"     "$STAGE/$NAME/"
cp -r "$PROJECT_DIR/web"        "$STAGE/$NAME/"
cp -r "$PROJECT_DIR/desktop"    "$STAGE/$NAME/"
cp -r "$PROJECT_DIR/install"    "$STAGE/$NAME/"
cp -r "$PROJECT_DIR/scripts"    "$STAGE/$NAME/"
cp -r "$PROJECT_DIR/docs"       "$STAGE/$NAME/"
cp "$PROJECT_DIR/package.json"  "$STAGE/$NAME/"
cp "$PROJECT_DIR/README.md"     "$STAGE/$NAME/"

# limpa artefatos de desenvolvimento (node_modules não vai — o install baixa)
rm -rf "$STAGE/$NAME/desktop/node_modules" "$STAGE/$NAME/dist"

# install.sh na raiz do pacote (o usuário roda ./install.sh direto)
cat > "$STAGE/$NAME/install.sh" <<EOF
#!/usr/bin/env bash
# NullTunnel <$VERSION> — instalador.
# Extraído do pacote release: instala o engine + janela nativa + ícone no menu.
set -euo pipefail
cd "\$(cd "\$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
exec ./install/install.sh
EOF
chmod +x "$STAGE/$NAME/install.sh"

# --- gera o tar.gz ---
mkdir -p "$DIST"
tar -czf "$DIST/$NAME-linux-x64.tar.gz" -C "$STAGE" "$NAME"
rm -rf "$STAGE"

echo ""
echo ">> Release pronto:"
echo "   $DIST/$NAME-linux-x64.tar.gz"
echo ""
echo "   No seu PC:"
echo "     tar xzf $NAME-linux-x64.tar.gz"
echo "     cd $NAME && ./install.sh"
echo ""
echo "   Depois busque por \"NullTunnel\" no menu de aplicativos (ícone de escudo roxo)."
