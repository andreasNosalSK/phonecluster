#!/bin/sh
# PhoneCluster Opt-In OLED-Safe Pixel-Shifted Terminal Status HUD
# Strict POSIX sh, zero bashisms, dim low-luminance palette with periodic X/Y shift.
set -eu

WORKER_URL="${OLED_WORKER_URL:-http://127.0.0.1:${WORKER_PORT:-8765}/health}"
HEALTH_FILE="${OLED_HEALTH_FILE:-}"
INTERVAL_SEC="${OLED_INTERVAL_SEC:-15}"
SHIFT_COLS="${OLED_SHIFT_COLS:-6}"
SHIFT_ROWS="${OLED_SHIFT_ROWS:-4}"
SHIFT_STEP="${OLED_SHIFT_STEP:-0}"
ONCE=0
CHECK_ONLY=0

usage() {
  printf 'Usage: %s [--worker-url URL] [--health-file PATH] [--interval SEC] [--shift-cols N] [--shift-rows N] [--shift-step N] [--once] [--check]\n' "$0" >&2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --worker-url)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      WORKER_URL="$2"
      shift 2
      ;;
    --health-file)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      HEALTH_FILE="$2"
      shift 2
      ;;
    --interval)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      INTERVAL_SEC="$2"
      shift 2
      ;;
    --shift-cols)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      SHIFT_COLS="$2"
      shift 2
      ;;
    --shift-rows)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      SHIFT_ROWS="$2"
      shift 2
      ;;
    --shift-step)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      SHIFT_STEP="$2"
      shift 2
      ;;
    --once)
      ONCE=1
      shift
      ;;
    --check)
      CHECK_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$1" >&2
      usage
      exit 2
      ;;
  esac
done

case "$WORKER_URL" in
  http://127.0.0.1:*|https://127.0.0.1:*|http://localhost:*|https://localhost:*) ;;
  *)
    printf 'OLED worker URL must target local loopback (127.0.0.1/localhost), got: %s\n' "$WORKER_URL" >&2
    exit 2
    ;;
esac

case "$WORKER_URL" in
  *" "*|*"	"*|*"@"*|*";"*|*"|"*|*"&"*|*"$"*|*"\`"*|*"'"*|*"\""*|*"<"*|*">"*)
    printf 'OLED worker URL contains forbidden characters or userinfo\n' >&2
    exit 2
    ;;
esac

for NUM in "$INTERVAL_SEC" "$SHIFT_COLS" "$SHIFT_ROWS" "$SHIFT_STEP"; do
  case "$NUM" in
    ''|*[!0-9]*)
      printf 'Numeric option expected, got: %s\n' "$NUM" >&2
      exit 2
      ;;
  esac
done

if [ "$SHIFT_COLS" -lt 1 ]; then SHIFT_COLS=1; fi
if [ "$SHIFT_ROWS" -lt 1 ]; then SHIFT_ROWS=1; fi
if [ "$INTERVAL_SEC" -lt 1 ]; then INTERVAL_SEC=1; fi

if [ "$CHECK_ONLY" -eq 1 ]; then
  printf 'oled_status: ok worker_url=%s interval=%s shift=%sx%s\n' \
    "$WORKER_URL" "$INTERVAL_SEC" "$SHIFT_COLS" "$SHIFT_ROWS"
  exit 0
fi

fetch_health_summary() {
  if command -v python3 >/dev/null 2>&1; then
    OLED_TARGET="$WORKER_URL" OLED_FILE="$HEALTH_FILE" python3 - <<'PY'
import json
import os
import urllib.request

path = os.environ.get("OLED_FILE", "").strip()
url = os.environ.get("OLED_TARGET", "").strip()
data = {}
try:
    if path:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    else:
        with urllib.request.urlopen(url, timeout=3.0) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
except Exception as exc:
    print(f"NODE=offline ERR={str(exc)[:48]}")
    raise SystemExit(0)

node = data.get("node_id") or data.get("hostname") or "worker"
bat = data.get("battery_pct")
bat_s = f"{bat}%" if bat is not None else "AC"
bstat = data.get("battery_status") or "UNKNOWN"
temp = data.get("temp_c")
temp_s = f"{temp}C" if temp is not None else "--"
cpu = data.get("cpu_pct")
cpu_s = f"{cpu}%" if cpu is not None else "--"
mem_a = data.get("mem_available_mb")
mem_t = data.get("mem_total_mb")
mem_s = f"{mem_a}/{mem_t}MB" if (mem_a is not None and mem_t is not None) else "--"
jobs = data.get("active_jobs", 0)
print(f"NODE={node} BAT={bat_s}({bstat}) TEMP={temp_s}")
print(f"CPU={cpu_s} RAM_FREE={mem_s} JOBS={jobs}")
PY
  else
    printf 'NODE=local STATUS=ok\n'
  fi
}

render_frame() {
  STEP_CUR="$1"
  OFF_X=$(( (STEP_CUR % SHIFT_COLS) + 1 ))
  OFF_Y=$(( ((STEP_CUR / SHIFT_COLS) % SHIFT_ROWS) + 1 ))
  SUMMARY="$(fetch_health_summary)"
  # Clear screen, enable ANSI dim (2) + muted gray (37) on black (40) for low OLED power & burn-in protection
  printf '\033[2J\033[40m\033[2;37m'
  ROW="$OFF_Y"
  printf '\033[%s;%sHPhoneCluster HUD [shift %s,%s]' "$ROW" "$OFF_X" "$OFF_X" "$OFF_Y"
  ROW=$((ROW + 1))
  printf '%s\n' "$SUMMARY" | while IFS= read -r LINE; do
    printf '\033[%s;%sH%s' "$ROW" "$OFF_X" "$LINE"
    ROW=$((ROW + 1))
  done
  printf '\033[0m\n'
}

STEP="$SHIFT_STEP"
while true; do
  render_frame "$STEP"
  if [ "$ONCE" -eq 1 ]; then
    break
  fi
  STEP=$((STEP + 1))
  sleep "$INTERVAL_SEC"
done
