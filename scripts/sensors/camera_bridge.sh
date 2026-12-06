#!/bin/sh
# PhoneCluster Opt-In Camera Bridge (RTSP -> mediamtx-cam-hub / MJPEG -> printfarm-ai-watcher)
# Strict POSIX sh, zero bashisms, no remote pipe-to-shell downloads, MicroSD/eMMC wear-safe (uses tmpfs/runtime dir).
set -eu

CAMERA_MODE="${CAMERA_MODE:-rtsp}"
CAMERA_TARGET_URL="${CAMERA_TARGET_URL:-}"
CAMERA_SOURCE="${CAMERA_SOURCE:-auto}"
CAMERA_FPS="${CAMERA_FPS:-10}"
CAMERA_RESOLUTION="${CAMERA_RESOLUTION:-640x480}"
CAMERA_DRY_RUN="${CAMERA_DRY_RUN:-0}"
CHECK_ONLY=0

usage() {
  printf 'Usage: %s [--mode rtsp|mjpeg] [--target-url URL] [--source auto|/dev/video0|termux] [--fps N] [--resolution WxH] [--dry-run] [--check]\n' "$0" >&2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --mode)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      CAMERA_MODE="$2"
      shift 2
      ;;
    --target-url)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      CAMERA_TARGET_URL="$2"
      shift 2
      ;;
    --source)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      CAMERA_SOURCE="$2"
      shift 2
      ;;
    --fps)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      CAMERA_FPS="$2"
      shift 2
      ;;
    --resolution)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      CAMERA_RESOLUTION="$2"
      shift 2
      ;;
    --dry-run)
      CAMERA_DRY_RUN=1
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

case "$CAMERA_MODE" in
  rtsp|mjpeg) ;;
  *)
    printf 'Invalid CAMERA_MODE: %s (expected rtsp or mjpeg)\n' "$CAMERA_MODE" >&2
    exit 2
    ;;
esac

if [ -z "$CAMERA_TARGET_URL" ]; then
  printf 'CAMERA_TARGET_URL is required (e.g. rtsp://192.168.1.10:8555/phone1)\n' >&2
  exit 2
fi

case "$CAMERA_TARGET_URL" in
  rtsp://*|rtsps://*|http://*|https://*) ;;
  *)
    printf 'CAMERA_TARGET_URL must start with rtsp://, rtsps://, http://, or https://\n' >&2
    exit 2
    ;;
esac

# Reject whitespace, URL userinfo (@), and shell metacharacters
case "$CAMERA_TARGET_URL" in
  *" "*|*"	"*|*"@"*|*";"*|*"|"*|*"&"*|*"$"*|*"\`"*|*"'"*|*"\""*|*"<"*|*">"*)
    printf 'CAMERA_TARGET_URL contains forbidden characters or embedded credentials\n' >&2
    exit 2
    ;;
esac

case "$CAMERA_FPS" in
  ''|*[!0-9]*)
    printf 'CAMERA_FPS must be an integer between 1 and 30\n' >&2
    exit 2
    ;;
esac
if [ "$CAMERA_FPS" -lt 1 ] || [ "$CAMERA_FPS" -gt 30 ]; then
  printf 'CAMERA_FPS must be between 1 and 30 (got %s)\n' "$CAMERA_FPS" >&2
  exit 2
fi

RES_W="${CAMERA_RESOLUTION%%x*}"
RES_H="${CAMERA_RESOLUTION#*x}"
if [ "$RES_W" = "$CAMERA_RESOLUTION" ] || [ -z "$RES_W" ] || [ -z "$RES_H" ]; then
  printf 'CAMERA_RESOLUTION must be WxH (e.g. 640x480)\n' >&2
  exit 2
fi
case "$RES_W$RES_H" in
  *[!0-9]*)
    printf 'CAMERA_RESOLUTION dimensions must be numeric (got %s)\n' "$CAMERA_RESOLUTION" >&2
    exit 2
    ;;
esac

RESOLVED_SRC="$CAMERA_SOURCE"
if [ "$RESOLVED_SRC" = "auto" ]; then
  if [ -c /dev/video0 ]; then
    RESOLVED_SRC="/dev/video0"
  elif command -v termux-camera-photo >/dev/null 2>&1; then
    RESOLVED_SRC="termux"
  else
    RESOLVED_SRC="/dev/video0"
  fi
fi

if [ "$RESOLVED_SRC" != "termux" ]; then
  case "$RESOLVED_SRC" in
    /dev/video[0-9]|/dev/video[0-9][0-9]) ;;
    *)
      printf 'CAMERA_SOURCE must be auto, termux, or /dev/videoN (got %s)\n' "$RESOLVED_SRC" >&2
      exit 2
      ;;
  esac
fi

if [ "$CHECK_ONLY" -eq 1 ] || [ "$CAMERA_DRY_RUN" = "1" ]; then
  printf 'camera_bridge: ok mode=%s source=%s fps=%s resolution=%s target=%s\n' \
    "$CAMERA_MODE" "$RESOLVED_SRC" "$CAMERA_FPS" "$CAMERA_RESOLUTION" "$CAMERA_TARGET_URL"
  exit 0
fi

if [ "$RESOLVED_SRC" = "termux" ]; then
  if ! command -v termux-camera-photo >/dev/null 2>&1; then
    printf 'termux-camera-photo is required for termux camera source\n' >&2
    exit 127
  fi
  if ! command -v ffmpeg >/dev/null 2>&1; then
    printf 'ffmpeg is required to stream captured frames\n' >&2
    exit 127
  fi
  TMP_BASE="${XDG_RUNTIME_DIR:-/tmp}"
  FRAME_DIR="${TMP_BASE}/phonecluster-cam-$$"
  mkdir -p "$FRAME_DIR"
  chmod 0700 "$FRAME_DIR"
  trap 'rm -rf "$FRAME_DIR"' EXIT INT TERM
  FRAME_FILE="${FRAME_DIR}/frame.jpg"
  SLEEP_SEC=1
  if [ "$CAMERA_FPS" -gt 1 ]; then
    SLEEP_SEC=1
  fi
  while true; do
    termux-camera-photo -c 0 "$FRAME_FILE" >/dev/null 2>&1 || true
    if [ -s "$FRAME_FILE" ]; then
      if [ "$CAMERA_MODE" = "rtsp" ]; then
        ffmpeg -nostdin -loglevel error -re -loop 1 -t "$SLEEP_SEC" -i "$FRAME_FILE" \
          -vf "scale=${RES_W}:${RES_H}" -c:v libx264 -preset ultrafast -tune zerolatency \
          -f rtsp "$CAMERA_TARGET_URL" >/dev/null 2>&1 || true
      else
        ffmpeg -nostdin -loglevel error -i "$FRAME_FILE" -vf "scale=${RES_W}:${RES_H}" \
          -f mjpeg "$CAMERA_TARGET_URL" >/dev/null 2>&1 || true
      fi
    fi
    sleep "$SLEEP_SEC"
  done
fi

if ! command -v ffmpeg >/dev/null 2>&1; then
  printf 'ffmpeg is required to stream %s\n' "$RESOLVED_SRC" >&2
  exit 127
fi
if [ ! -c "$RESOLVED_SRC" ]; then
  printf 'Video device %s not found\n' "$RESOLVED_SRC" >&2
  exit 1
fi

if [ "$CAMERA_MODE" = "rtsp" ]; then
  exec ffmpeg -nostdin -loglevel warning \
    -f v4l2 -framerate "$CAMERA_FPS" -video_size "$CAMERA_RESOLUTION" -i "$RESOLVED_SRC" \
    -c:v libx264 -preset ultrafast -tune zerolatency -pix_fmt yuv420p \
    -f rtsp -rtsp_transport tcp "$CAMERA_TARGET_URL"
fi

exec ffmpeg -nostdin -loglevel warning \
  -f v4l2 -framerate "$CAMERA_FPS" -video_size "$CAMERA_RESOLUTION" -i "$RESOLVED_SRC" \
  -c:v mjpeg -q:v 6 -f mpjpeg "$CAMERA_TARGET_URL"
