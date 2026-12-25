#!/bin/sh
# kiwix_start.sh <folder> <port>: serves every .zim file in <folder> and picks up new ones by itself.
#
# kiwix-serve alone exits when there is no .zim file yet, and never notices files that are added later.
# Here it serves a library file that this script rewrites when the folder changes; without any file the
# page is simply empty.
set -eu
ZIMS=$1
PORT=$2
LIB=${KIWIX_LIBRARY:-/tmp/kiwix-library.xml}
EVERY=${KIWIX_SCAN_SEC:-30}

scan() { ls -ln "$ZIMS"/*.zim 2>/dev/null || true; }
build() {
  rm -f "$LIB.new"
  echo '<library version="20110515"></library>' > "$LIB.new"
  for f in "$ZIMS"/*.zim; do
    [ -e "$f" ] || continue
    kiwix-manage "$LIB.new" add "$f" || echo "Skipped $f: not a complete .zim file"
  done
  mv "$LIB.new" "$LIB"
}

served=$(scan)
build
[ -n "$served" ] || echo "No .zim file yet. Copy one to the app's zim folder; it appears here within a minute."
kiwix-serve --port "$PORT" --library --monitorLibrary "$LIB" &
pid=$!
trap 'kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; exit 0' TERM INT

seen=$served
while kill -0 "$pid" 2>/dev/null; do
  sleep "$EVERY" & wait $! || true
  now=$(scan)
  # Twice the same, so a file that is still being copied is left alone
  if [ "$now" = "$seen" ] && [ "$now" != "$served" ]; then
    echo "The .zim files changed; loading them"
    build
    served=$now
  fi
  seen=$now
done
wait "$pid"
