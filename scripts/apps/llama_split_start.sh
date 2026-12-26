#!/bin/sh
# llama_split_start.sh: runs one language model whose layers are split over several phones.
#
#   sh llama_split_start.sh part    a phone that lends its memory (llama.cpp RPC server)
#   sh llama_split_start.sh head    the phone that holds the model file and answers the chat API
#
# The published llama.cpp images are built without RPC. So both use the official release build of the same
# version, downloaded once to the app's data folder and checked against the SHA-256 below.
#
# llama.cpp gives up as soon as one part is gone, or waits for it forever. The head therefore watches the
# parts, stops the server when one is lost, waits until all are back and loads the model again.
set -eu

DATA="${SPLIT_DATA_DIR:-/data}"
BUILD=b13681
SHA_ARM64=82a4a7373a84adb813ef1f35df5a110aa9263afe8b8da3f369de04effe90febd
SHA_X64=1d016eb3f2836426cbc9460136f80ae291d3780bd240757db7f193b89773ed47
RPC_PORT="${RPC_PORT:-50152}"
API_PORT="${API_PORT:-8081}"
THREADS="${LLAMA_THREADS:-4}"
CHECK_SEC="${SPLIT_CHECK_SEC:-5}"      # how often the connections are looked at
PING_SEC="${SPLIT_PING_SEC:-600}"      # a one-word request this often keeps idle connections open
STALL_SEC="${SPLIT_STALL_SEC:-300}"    # no step finished for this long: a part is gone
CHILD=

say() { echo "llama-split: $*"; }
fail() { echo "llama-split: Error: $*" >&2; sleep 15; exit 1; }  # the pause keeps restarts slow
number() { case "$2" in ""|*[!0-9]*) fail "$1 must be a number, got '$2'" ;; esac; }

stop_child() {
  [ -n "$CHILD" ] || return 0
  kill "$CHILD" 2>/dev/null || true
  n=0
  while kill -0 "$CHILD" 2>/dev/null && [ "$n" -lt 5 ]; do sleep 1; n=$((n + 1)); done
  kill -9 "$CHILD" 2>/dev/null || true
  wait "$CHILD" 2>/dev/null || true
  CHILD=
}
trap 'stop_child; exit 0' TERM INT

checksum_ok() { [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$2" ]; }

fetch() { # url file sha256: continues a broken download, and never uses a file with another checksum
  # -g: brackets are part of the address, not a list of addresses
  if [ ! -f "$2.part" ] || ! checksum_ok "$2.part" "$3"; then
    curl -g -fL --proto '=https' --proto-redir '=https' --retry 5 --retry-delay 5 --connect-timeout 20 \
      --speed-limit 1000 --speed-time 60 -sS -C - -o "$2.part" -w '%{http_code}' "$1" > "$2.status" &
    CHILD=$!
    if ! wait "$CHILD"; then
      CHILD=
      # 416: nothing is left to continue, yet the checksum is wrong. Only a new download helps.
      if [ "$(cat "$2.status")" = 416 ]; then rm -f -- "$2.part"; fi
      fail "download stopped; the next start continues it: $1"
    fi
    CHILD=
    if ! checksum_ok "$2.part" "$3"; then
      rm -f -- "$2.part"
      fail "the download has another checksum than expected and was deleted: $1"
    fi
  fi
  rm -f -- "$2.status"
  mv -f -- "$2.part" "$2"
}

install_llama() {
  case "$(uname -m)" in
    aarch64|arm64) arch=arm64; sha=$SHA_ARM64 ;;
    x86_64|amd64) arch=x64; sha=$SHA_X64 ;;
    *) fail "no llama.cpp build for $(uname -m)" ;;
  esac
  BIN="$DATA/llama-$BUILD"
  [ -f "$BIN/.complete" ] && return 0
  say "downloading llama.cpp $BUILD (about 25 MB)"
  tgz="$DATA/llama-$BUILD-$arch.tar.gz"
  fetch "https://github.com/ggml-org/llama.cpp/releases/download/$BUILD/llama-$BUILD-bin-ubuntu-$arch.tar.gz" "$tgz" "$sha"
  mkdir -p "$BIN"
  tar -xzf "$tgz" -C "$BIN" --strip-components=1 --no-same-owner
  rm -f -- "$tgz"
  : > "$BIN/.complete"
}

# Connections of this container that are open: "local-port remote-address:port inode", ports in hex.
# One whose data was sent again 8 times without an answer (about a minute) counts as gone.
open_connections() {
  cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | while read -r _ local remote state _ _ resent _ _ inode _; do
    case "$state $resent" in "01 0000000"[0-7]) echo "${local##*:} $remote $inode" ;; esac
  done
}

run_part() {
  number RPC_PORT "$RPC_PORT"; number LLAMA_THREADS "$THREADS"
  port_hex=$(printf '%04X' "$RPC_PORT")
  while :; do
    say "lending memory on port $RPC_PORT"
    "$BIN/ggml-rpc-server" -H 0.0.0.0 -p "$RPC_PORT" -t "$THREADS" &
    CHILD=$!
    waiting=0
    while kill -0 "$CHILD" 2>/dev/null; do
      sleep "$CHECK_SEC" & wait $! || true
      # The server talks to one head at a time. If a new connection stays unanswered (inode 0), the old
      # head vanished without a goodbye (its phone lost power): start over for the new one.
      if open_connections | grep -q "^$port_hex .* 0\$"; then waiting=$((waiting + 1)); else waiting=0; fi
      if [ "$waiting" -ge 3 ]; then say "the previous head is gone, starting over"; break; fi
    done
    stop_child
    sleep 1
  done
}

model_file() {
  case "$MODEL_URL" in https://*) ;; *) fail "MODEL_URL must start with https://" ;; esac
  case "$MODEL_SHA256" in *[!0-9a-f]*) fail "MODEL_SHA256 must be 64 lowercase hex digits" ;; esac
  [ "${#MODEL_SHA256}" -eq 64 ] || fail "MODEL_SHA256 must be 64 lowercase hex digits"
  MODEL="$DATA/model-$MODEL_SHA256.gguf"
  for old in "$DATA"/model-*.gguf "$DATA"/model-*.gguf.part; do  # a model this app used before
    case "$old" in "$MODEL"|"$MODEL.part") ;; *) if [ -f "$old" ]; then rm -f -- "$old"; fi ;; esac
  done
  if [ ! -f "$MODEL" ]; then
    say "downloading the model (a broken download continues where it stopped)"
    fetch "$MODEL_URL" "$MODEL" "$MODEL_SHA256"
  fi
}

part_ready() { # asks the RPC server itself: PhoneCluster's port guard accepts connections even without it
  timeout 20 "$BIN/llama-server" --rpc "$1" --list-devices 2>&1 | grep -q "RPC.*MiB"
}

wait_for_parts() {  # each question starts the whole server program, so a phone that stays away is asked less often
  for part in $(echo "$RPC_SERVERS" | tr ',' ' '); do
    told=
    pause=$CHECK_SEC
    until part_ready "$part"; do
      [ -n "$told" ] || say "waiting for the part on $part"
      told=1
      sleep "$pause" & wait $! || true
      [ "$pause" -ge $((CHECK_SEC * 6)) ] || pause=$((pause + CHECK_SEC))
    done
  done
}

parts_connected() { # number of different parts with an open connection
  open_connections | while read -r _ remote _; do
    case " $port_list " in *" ${remote##*:} "*) echo "$remote" ;; esac
  done | sort -u | grep -c . || true
}

api() { # path curl-options...: the key goes in through a pipe, not the process list
  path=$1; shift
  printf 'header = "Authorization: Bearer %s"\n' "$LLAMA_API_KEY" |
    curl -K - -fsS "$@" "http://127.0.0.1:$API_PORT$path" 2>/dev/null
}

run_head() {
  : "${RPC_SERVERS:=}" "${TENSOR_SPLIT:=}" "${SPLIT_LAYERS:=0}" "${LLAMA_CTX_SIZE:=2048}"
  [ -n "${MODEL_URL:-}" ] && [ -n "${MODEL_SHA256:-}" ] || fail "MODEL_URL and MODEL_SHA256 must be set"
  [ -n "${LLAMA_API_KEY:-}" ] || fail "LLAMA_API_KEY is not set; refusing to start a chat API without a login"
  case "$LLAMA_API_KEY" in "{{"*|*[!A-Za-z0-9._-]*) fail "LLAMA_API_KEY is not a usable key" ;; esac
  case "$RPC_SERVERS" in *[!A-Za-z0-9.:,_-]*) fail "unsupported characters in RPC_SERVERS" ;; esac
  case "$TENSOR_SPLIT" in *[!0-9,]*) fail "TENSOR_SPLIT must be numbers with commas" ;; esac
  number SPLIT_LAYERS "$SPLIT_LAYERS"; number LLAMA_CTX_SIZE "$LLAMA_CTX_SIZE"; number LLAMA_THREADS "$THREADS"
  model_file
  count=0; port_list=
  for part in $(echo "$RPC_SERVERS" | tr ',' ' '); do
    count=$((count + 1)); port_list="$port_list $(printf '%04X' "${part##*:}")"
  done
  if [ "$count" -gt 0 ]; then
    # The output matrix stays on this phone: a part would send a number for every word in the vocabulary
    # back for each token (0.2 to 1 MB), instead of a few KB.
    set -- --rpc "$RPC_SERVERS" --split-mode layer --tensor-split "$TENSOR_SPLIT" --n-gpu-layers "$SPLIT_LAYERS" \
      --override-tensor '^(output|token_embd)[.]weight$=CPU'
  else
    set --  # the whole model on this phone
  fi
  while :; do
    wait_for_parts
    say "loading the model ($count other phones lend memory)"
    # One conversation at a time and no prompt cache in memory: both would need room the plan did not count.
    "$BIN/llama-server" --model "$MODEL" --host 0.0.0.0 --port "$API_PORT" "$@" --fit off \
      --ctx-size "$LLAMA_CTX_SIZE" --parallel 1 --cache-ram 0 --ctx-checkpoints 0 \
      --batch-size 128 --ubatch-size 128 --threads "$THREADS" &
    CHILD=$!
    loaded=; linked=; missing=0; idle=0; stalled=0; before=
    while kill -0 "$CHILD" 2>/dev/null; do
      sleep "$CHECK_SEC" & wait $! || true
      if [ "$(parts_connected)" -ge "$count" ]; then linked=1; missing=0; else missing=$((missing + 1)); fi
      if [ -n "$linked" ] && [ "$missing" -ge 2 ]; then say "lost a part"; break; fi
      if [ -z "$loaded" ]; then
        curl -fsS -m 5 -o /dev/null "http://127.0.0.1:$API_PORT/health" 2>/dev/null || continue
        loaded=1; say "ready"
      fi
      # The server lists what it works on, with counters that change after every step. If they stand
      # still, it waits for a part that will not answer any more.
      now=$(api /slots -m 5) || now=
      case "$now" in
        *'"is_processing":true'*)
          idle=0
          if [ "$now" = "$before" ]; then stalled=$((stalled + CHECK_SEC)); else stalled=0; fi
          if [ "$stalled" -ge "$STALL_SEC" ]; then say "no step finished for $STALL_SEC s"; break; fi ;;
        *)
          stalled=0; idle=$((idle + CHECK_SEC))
          if [ "$idle" -ge "$PING_SEC" ]; then
            idle=0
            api /completion -m "$STALL_SEC" -o /dev/null -H 'Content-Type: application/json' \
              -d '{"prompt":"Hi","n_predict":1,"cache_prompt":false}' &
          fi ;;
      esac
      before=$now
    done
    stop_child
    say "starting over"
    sleep 2
  done
}

mkdir -p "$DATA"
export HOME="$DATA"
case "${1:-}" in
  part) install_llama; run_part ;;
  head) install_llama; run_head ;;
  *) fail "usage: llama_split_start.sh part|head" ;;
esac
