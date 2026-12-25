#!/usr/bin/env sh
# Build the book to static HTML via Nimble (`nimble html`) and open it.
#
# Usage:
#   ./docs/open.sh                 # build HTML and open Contents (README.html)
#   ./docs/open.sh story           # build HTML and open the illustrated story
#   ./docs/open.sh 04              # build HTML and open Chapter 4 (prefix match)
#   ./docs/open.sh appendix-b      # build HTML and open Appendix B (prefix match)
#   ./docs/open.sh --no-open [arg] # build HTML only and print the file:// URL

set -eu

DOCS_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$DOCS_DIR/.." && pwd)
OUT_DIR="$ROOT_DIR/build/book-html"

DO_OPEN=1
QUERY=""
for arg in "$@"; do
  case "$arg" in
    --no-open) DO_OPEN=0 ;;
    -h|--help)
      sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) QUERY="$arg" ;;
  esac
done

START="README.md"
if [ -n "$QUERY" ]; then
  if [ -f "$DOCS_DIR/$QUERY" ]; then
    START="$QUERY"
  elif [ -f "$DOCS_DIR/$QUERY.md" ]; then
    START="$QUERY.md"
  else
    MATCH=""
    for f in "$DOCS_DIR"/"$QUERY"*.md "$DOCS_DIR"/0"$QUERY"*.md; do
      if [ -f "$f" ]; then
        MATCH=$(basename "$f")
        break
      fi
    done
    if [ -z "$MATCH" ]; then
      echo "open.sh: no chapter matching '$QUERY' in $DOCS_DIR" >&2
      exit 1
    fi
    START="$MATCH"
  fi
fi

(cd "$ROOT_DIR" && nimble html)

TARGET="$OUT_DIR/${START%.md}.html"
echo "open: file://$TARGET"

if [ "$DO_OPEN" -eq 0 ]; then
  exit 0
fi

if command -v xdg-open >/dev/null 2>&1; then
  nohup xdg-open "$TARGET" >/dev/null 2>&1 &
elif command -v open >/dev/null 2>&1; then
  open "$TARGET"
elif command -v cygstart >/dev/null 2>&1; then
  cygstart "$TARGET"
elif command -v cmd.exe >/dev/null 2>&1; then
  win_target="$TARGET"
  if command -v wslpath >/dev/null 2>&1; then
    win_target=$(wslpath -w "$TARGET")
  elif command -v cygpath >/dev/null 2>&1; then
    win_target=$(cygpath -w "$TARGET")
  fi
  cmd.exe /c start "" "$win_target" >/dev/null 2>&1
else
  echo "open.sh: no browser opener found; open manually: $TARGET" >&2
fi
