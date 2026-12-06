#!/bin/sh
# Run from the repository root, the same way as the two CI workflows.
set -eu
for script in install.sh scripts/*.sh scripts/apps/*.sh scripts/sensors/*.sh tests/container_shim/docker "$0"; do
  IFS= read -r shebang < "$script"
  case "$shebang" in
    '#!/usr/bin/env bash'|'#!/bin/bash') bash -n "$script" ;;
    '#!/usr/bin/env sh'|'#!/bin/sh') sh -n "$script" ;;
    *) printf 'Unrecognized shell in %s: %s\n' "$script" "$shebang" >&2; exit 1 ;;
  esac
done
