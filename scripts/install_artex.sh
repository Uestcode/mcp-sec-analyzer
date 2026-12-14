#!/usr/bin/env bash
set -euo pipefail

# Bootstrap installer for ARTEX-CC + Portable PostgreSQL 16.16 + Antigravity Multi-Model Bridge
# Run on a fresh Linux machine after cloning mcp-sec-analyzer:
#   ./scripts/install_artex.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOCAL_BIN="$HOME/.local/bin"
ARTEX_SHARE="$HOME/.local/share/artex-cc"
PG_HOME="$ARTEX_SHARE/postgres"
PG_DATA="$ARTEX_SHARE/pgdata"
PG_LOG="$ARTEX_SHARE/postgres.log"
ARTEX_DATA="$ARTEX_SHARE/data"
PG_PORT=5433
PG_USER="ccartex"
PG_DB="ccartex"
PG_DSN="postgres://${PG_USER}@127.0.0.1:${PG_PORT}/${PG_DB}?sslmode=disable"

ARTEX_VERSION="${ARTEX_VERSION:-0.14.0}"
PG_PORTABLE_VERSION="${PG_PORTABLE_VERSION:-16.16.0}"

mkdir -p "$LOCAL_BIN" "$ARTEX_SHARE" "$ARTEX_DATA"

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64)
    ARTEX_ARCH="amd64"
    PG_ARTIFACT="embedded-postgres-binaries-linux-amd64"
    ;;
  aarch64|arm64)
    ARTEX_ARCH="arm64"
    PG_ARTIFACT="embedded-postgres-binaries-linux-arm64v8"
    ;;
  *)
    echo "❌ Arquitetura não suportada automaticamente: $ARCH_RAW"
    exit 1
    ;;
esac

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "============================================================"
echo " 🎯 ARTEX-CC + PostgreSQL 16 + Antigravity Bridge Installer"
echo "============================================================"

# 1. Install ARTEX-CC official binary into ~/.local/bin/artex-cc
if [[ ! -x "$LOCAL_BIN/artex-cc" || "${FORCE_UPDATE:-0}" == "1" ]]; then
  TAR_URL="https://github.com/SREsAreHumanToo/ARTEX-CC/releases/download/v${ARTEX_VERSION}/artex-cc_${ARTEX_VERSION}_linux_${ARTEX_ARCH}.tar.gz"
  echo "⬇️  [1/4] Baixando ARTEX-CC v${ARTEX_VERSION} (${ARTEX_ARCH})..."
  curl -fsSL "$TAR_URL" -o "$TMP_DIR/artex-cc.tar.gz"
  tar -xzf "$TMP_DIR/artex-cc.tar.gz" -C "$TMP_DIR"
  FOUND_BIN="$(find "$TMP_DIR" -maxdepth 3 -type f -name 'artex-cc' | head -n1)"
  if [[ -z "$FOUND_BIN" ]]; then
    echo "❌ Binário 'artex-cc' não encontrado dentro do pacote."
    exit 1
  fi
  install -m 0755 "$FOUND_BIN" "$LOCAL_BIN/artex-cc"
  for doc_file in README.md LICENSE NOTICE CHANGELOG.md; do
    DOC_SRC="$(find "$TMP_DIR" -maxdepth 3 -type f -name "$doc_file" | head -n1 || true)"
    [[ -n "$DOC_SRC" ]] && cp -f "$DOC_SRC" "$ARTEX_SHARE/$doc_file"
  done
  echo "✅ ARTEX-CC instalado em $LOCAL_BIN/artex-cc"
else
  echo "✅ [1/4] artex-cc já existe em $LOCAL_BIN/artex-cc (use FORCE_UPDATE=1 para atualizar)."
fi

# 2. Install Portable PostgreSQL 16 (no sudo required)
if [[ ! -x "$PG_HOME/bin/initdb" ]]; then
  PG_JAR_URL="https://repo1.maven.org/maven2/io/zonky/test/postgres/${PG_ARTIFACT}/${PG_PORTABLE_VERSION}/${PG_ARTIFACT}-${PG_PORTABLE_VERSION}.jar"
  echo "⬇️  [2/4] Baixando PostgreSQL ${PG_PORTABLE_VERSION} portátil..."
  curl -fsSL "$PG_JAR_URL" -o "$TMP_DIR/pg.jar"
  python3 - "$TMP_DIR/pg.jar" "$TMP_DIR/pg.txz" <<'PY'
import sys, zipfile
jar_path, out_txz = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(jar_path, "r") as zf:
    txz_names = [n for n in zf.namelist() if n.endswith(".txz")]
    if not txz_names:
        raise SystemExit("Nenhum .txz encontrado dentro do pacote PostgreSQL portátil.")
    with open(out_txz, "wb") as f:
        f.write(zf.read(txz_names[0]))
PY
  mkdir -p "$PG_HOME"
  tar -xJf "$TMP_DIR/pg.txz" -C "$PG_HOME"
  echo "✅ PostgreSQL portátil extraído em $PG_HOME"
else
  echo "✅ [2/4] PostgreSQL portátil já presente em $PG_HOME"
fi

# 3. Initialize pgdata cluster & ccartex database on port 5433
export LD_LIBRARY_PATH="${PG_HOME}/lib:${LD_LIBRARY_PATH:-}"
if [[ ! -d "$PG_DATA/base" ]]; then
  echo "🗄️  [3/4] Inicializando cluster PostgreSQL em $PG_DATA..."
  mkdir -p "$PG_DATA"
  chmod 700 "$PG_DATA"
  "$PG_HOME/bin/initdb" -D "$PG_DATA" -U "$PG_USER" --auth=trust --encoding=UTF8 --locale=C.UTF-8 >/dev/null
fi

if ! python3 -c "import socket; s=socket.create_connection(('127.0.0.1', ${PG_PORT}), 0.5); s.close()" 2>/dev/null; then
  "$PG_HOME/bin/pg_ctl" -D "$PG_DATA" -l "$PG_LOG" -o "-h 127.0.0.1 -p ${PG_PORT} -k $ARTEX_SHARE" start
  sleep 1
fi

"$PG_HOME/bin/createdb" -h 127.0.0.1 -p "$PG_PORT" -U "$PG_USER" "$PG_DB" 2>/dev/null || true

if [[ ! -f "$ARTEX_DATA/.artex.json" ]]; then
  echo "🎯 Inicializando schema ARTEX-CC no PostgreSQL..."
  "$LOCAL_BIN/artex-cc" init --pg "$PG_DSN" --data "$ARTEX_DATA" --goal "Pentest engagement"
fi

# 4. Install portable MCP wrapper + Antigravity Multi-Model CLI bridge
echo "🔌 [4/4] Instalando wrappers MCP e Ponte Antigravity em $LOCAL_BIN..."
install -m 0755 "$SCRIPT_DIR/artex-cc-mcp" "$LOCAL_BIN/artex-cc-mcp"
install -m 0755 "$SCRIPT_DIR/artex-claude-agy-bridge" "$LOCAL_BIN/artex-claude-agy-bridge"

if [[ ! -f "$ARTEX_DATA/antigravity-llm.json" ]]; then
  cat > "$ARTEX_DATA/antigravity-llm.json" <<'JSON'
{
  "backend": "antigravity",
  "default_model": "gemini-4-hydrogen-high",
  "master_model": "gemini-4-hydrogen-high",
  "subagent_model": "gemini-3.8-flash-medium"
}
JSON
fi

echo ""
echo "============================================================"
echo " ✅ ARTEX-CC pronto nesta máquina!"
echo " - Binário:        $LOCAL_BIN/artex-cc"
echo " - PostgreSQL 16:  127.0.0.1:${PG_PORT} ($PG_DATA)"
echo " - Ponte MCP:      $LOCAL_BIN/artex-cc-mcp"
echo " - Ponte Agy/LLM:  $LOCAL_BIN/artex-claude-agy-bridge"
echo ""
echo " Para iniciar tudo agora:"
echo "   .venv/bin/python web.py"
echo "============================================================"
