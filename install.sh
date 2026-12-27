#!/usr/bin/env bash
# PhoneCluster Universal One-Command Installer & Updater
# Works on: Android Termux (unrooted), Ubuntu Touch (Snap Docker), Debian 13 ARM64 chroot, and Linux/macOS PCs.
#
# True one-line remote install (newest vX.Y.Z release; main with a warning while none exists):
#   curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash
#
# Pinned to one release (installer and code from the same tag):
#   curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/v1.2.3/install.sh | PHONECLUSTER_REF=v1.2.3 bash
#
# Local install / flags:
#   bash install.sh --master --with-compute
#   bash install.sh --worker --node-id node1 --with-compute
#
# Add a phone without a cable: run `pc pair` on the Master, then on the phone
#   curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash -s -- --join <code>
set -euo pipefail

ROLE=""
NODE_ID=""
JOIN_CODE=""
WITH_COMPUTE=0
WITH_SERVICE=0
NON_INTERACTIVE=0
DIR_EXPLICIT=0
TERMUX_PACKAGES_READY=0
INSTALL_DIR="${PHONECLUSTER_DIR:-${HOME}/phonecluster}"
REPO_URL="${PHONECLUSTER_REPO_URL:-https://github.com/andreasNosalSK/phonecluster.git}"
RELEASE_REF="${PHONECLUSTER_REF:-}"
REQUIRE_SIGNED=0
case "$(printf '%s' "${PHONECLUSTER_REQUIRE_SIGNED:-}" | tr '[:upper:]' '[:lower:]')" in
  1|true|yes|on) REQUIRE_SIGNED=1 ;;
esac

usage() {
  cat <<'EOF'
PhoneCluster Easy Installer & Updater

Usage: bash install.sh [options]

Options:
  --master            Configure this device as the Master phone (node0 + Web Dashboard)
  --worker            Configure this device as a Worker phone
  --node-id <id>      Node ID (e.g. node0, node1, node2)
  --join <code>       Worker: install, then pair with the Master using the code `pc pair` prints
                      (host:port/FINGERPRINT); you type the 6-digit PIN when asked
  --with-compute      Also install clang, cmake, distcc, openmpi, htop
  --service           Master on a Linux PC or Pi: keep the dashboard running 24/7 as a system service
                      (asks for your sudo password once; interactive installs offer it anyway)
  --dir <path>        Install directory (default: ~/phonecluster)
  --ref <ref>         Release tag, commit or origin branch to install (default: $PHONECLUSTER_REF,
                      else the newest vX.Y.Z release tag, or main with a warning while none exists)
  --require-signed    Refuse refs without a verified git signature (or PHONECLUSTER_REQUIRE_SIGNED=1;
                      an existing install also honours `pc update require-signed on`)
  --non-interactive   Skip prompts and use flags/defaults
  -h, --help          Show this help

A signature from a trusted key must pass `git tag -v` / `git verify-commit`; an invalid one is refused.
A signature from an unknown key (e.g. GitHub's merge key) counts as unsigned unless --require-signed.
Unsigned refs must be a fast-forward of the current checkout, and the incoming commits are listed first.
EOF
}

has_tty() {
  (exec < /dev/tty) 2>/dev/null
}

# Read safely from /dev/tty even when invoked via `curl ... | bash`
ask() {
  local prompt="$1"
  local default_val="$2"
  local reply=""
  if has_tty; then
    read -r -p "${prompt}" reply < /dev/tty || reply=""
  elif [[ -t 0 ]]; then
    read -r -p "${prompt}" reply || reply=""
  fi
  printf '%s' "${reply:-${default_val}}"
}

# ---------------------------------------------------------------------------
# Release pinning: choose, verify and check out the ref this install runs.
# `pc update` applies the same rules in phonecluster/updater.py, and
# tests/test_release_pinning.py runs both through the same scenarios, so change
# their rules and messages together.
#   * RELEASE_REF (PHONECLUSTER_REF / --ref) names a tag, commit id or origin branch.
#     7-64 hex digits always mean a commit id; a tag or branch of that name that
#     points elsewhere is refused, so it cannot redirect a pinned install.
#   * Otherwise the newest vMAJOR.MINOR.PATCH tag is used, or origin/main with a
#     warning while no release tag exists.
#   * Signed tags must pass `git tag -v` and signed commits `git verify-commit`. An invalid
#     signature is refused; one from an unknown key counts as unsigned unless REQUIRE_SIGNED=1.
#   * Unsigned targets must fast-forward the current checkout, and the incoming
#     commits are printed first. REQUIRE_SIGNED=1 refuses unsigned targets.
#   * The checkout ends on a detached HEAD at the verified commit.
# These functions run inside `if ! pc_checkout_release ...`, where `set -e` is
# off, so every step checks its own exit status.
# ---------------------------------------------------------------------------
RELEASE_TAG_RE='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

pc_valid_ref() {
  [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$ && "$1" != *..* && "$1" != *//* && "$1" != */.* \
     && "$1" != */ && "$1" != *. && "$1" != *.lock ]]
}

pc_git() {
  LC_ALL=C GIT_TERMINAL_PROMPT=0 git \
    -c core.hooksPath=/dev/null \
    -c core.fsmonitor=false \
    -c protocol.ext.allow=never \
    -c transfer.fsckObjects=true \
    -C "${INSTALL_DIR}" "$@"
}

pc_valid_repo_url() {
  local u="$1"
  [[ -n "${u}" && "${u}" != -* && "${u}" != *$'\n'* && "${u}" != *$'\r'* && "${u}" != *[[:space:]]* ]] || return 1
  case "${u}" in
    ext::*|fd::*) return 1 ;;
  esac
  return 0
}

# Commit messages are untrusted: replace terminal controls and bidi overrides before printing.
pc_clean() {
  LC_ALL=C tr '\000-\010\013-\037\177' '[?*]' \
    | LC_ALL=C sed -e $'s/\xc2[\x80-\x9f]/?/g' -e $'s/\xe2\x80[\x8e\x8f\xaa-\xae]/?/g' -e $'s/\xe2\x81[\xa6-\xa9]/?/g'
}

pc_indent() {
  pc_clean | sed 's/^/  /'
}

pc_commit_of() {
  pc_git rev-parse --verify --quiet "$1^{commit}" 2>/dev/null
}

# Sets PC_COMMIT to the commit whose id starts with $1 and PC_ID_MATCHES to the number of such
# commits. Object ids only: `git rev-parse <hex>` would prefer a tag or branch of that name.
pc_commit_by_id() {
  local prefix oid
  prefix="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  PC_COMMIT="" PC_ID_MATCHES=0
  while read -r oid; do
    [[ "${oid}" == "${prefix}"* && "$(pc_git cat-file -t "${oid}" 2>/dev/null)" == "commit" ]] || continue
    PC_COMMIT="${oid}"
    PC_ID_MATCHES=$(( PC_ID_MATCHES + 1 ))
  done < <(pc_git rev-parse --disambiguate="${prefix}" 2>/dev/null)
}

# Sets PC_KIND (tag, commit or branch), PC_NAME and PC_COMMIT.
pc_select_ref() {
  PC_KIND="" PC_NAME="" PC_COMMIT=""
  if [[ -n "${RELEASE_REF}" ]]; then
    PC_NAME="${RELEASE_REF}"
    if [[ "${RELEASE_REF}" =~ ^[0-9a-fA-F]{7,64}$ ]]; then
      local other other_commit
      pc_commit_by_id "${RELEASE_REF}"
      if (( PC_ID_MATCHES > 1 )); then
        echo "Error: commit id '${RELEASE_REF}' matches ${PC_ID_MATCHES} commits; use more digits." >&2
        return 1
      elif [[ -z "${PC_COMMIT}" ]]; then
        echo "Error: unknown PhoneCluster commit '${RELEASE_REF}': no commit has that id (a ref of 7 to 64 hex digits always names a commit)." >&2
        return 1
      fi
      local ref_lower cand
      ref_lower="$(printf '%s' "${RELEASE_REF}" | tr '[:upper:]' '[:lower:]')"
      for cand in "${RELEASE_REF}" $([[ "${ref_lower}" != "${RELEASE_REF}" ]] && printf '%s' "${ref_lower}"); do
        for other in "refs/tags/${cand}" "refs/remotes/origin/${cand}"; do
          if other_commit="$(pc_commit_of "${other}")" && [[ "${other_commit}" != "${PC_COMMIT}" ]]; then
            echo "Error: '${RELEASE_REF}' is commit ${PC_COMMIT:0:12}, but ${other} points to ${other_commit:0:12}; refusing the ambiguous ref." >&2
            echo "  A tag or branch named like a commit id could redirect a pinned install. Ask the maintainer why it exists." >&2
            return 1
          fi
        done
      done
      PC_KIND="commit"
      return 0
    fi
    if PC_COMMIT="$(pc_commit_of "refs/tags/${RELEASE_REF}")"; then
      PC_KIND="tag"
    elif PC_COMMIT="$(pc_commit_of "refs/remotes/origin/${RELEASE_REF}")"; then
      PC_KIND="branch"
    else
      echo "Error: unknown PhoneCluster ref '${RELEASE_REF}': no tag, commit or origin branch has that name." >&2
      return 1
    fi
    return 0
  fi
  PC_NAME="$(pc_git tag --list 'v*' --sort=-v:refname | grep -E "${RELEASE_TAG_RE}" | head -n 1 || true)"
  if [[ -n "${PC_NAME}" ]]; then
    PC_KIND="tag"
    PC_COMMIT="$(pc_commit_of "refs/tags/${PC_NAME}")" && return 0
    echo "Error: release tag ${PC_NAME} does not point to a commit." >&2
    return 1
  fi
  PC_NAME="main" PC_KIND="branch"
  PC_COMMIT="$(pc_commit_of "refs/remotes/origin/main")" && return 0
  echo "Error: origin has no release tags and no 'main' branch; set PHONECLUSTER_REF." >&2
  return 1
}

pc_commit_is_signed() {
  local object
  object="$(pc_git cat-file commit "${PC_COMMIT}")" || return 1
  grep -qE '^gpgsig(-sha256)? ' <<<"${object%%$'\n\n'*}"
}

# Whether the tag object (for tags) or the commit (otherwise) carries a signature.
pc_is_signed() {
  local object
  if [[ "${PC_KIND}" == "tag" ]]; then
    [[ "$(pc_git cat-file -t "refs/tags/${PC_NAME}" 2>/dev/null)" == "tag" ]] || return 1
    object="$(pc_git cat-file tag "refs/tags/${PC_NAME}")" || return 1
    grep -qE '^-----BEGIN (PGP SIGNATURE|SSH SIGNATURE|SIGNED MESSAGE)-----$' <<<"${object}"
  else
    pc_commit_is_signed
  fi
}

# Returns 0 when a trusted key verifies the signature. Otherwise sets PC_SIG_BAD=1 when the signature
# does not match the content or its key was revoked, PC_SIG_BAD=2 when the tag was signed under another
# name, and PC_SIG_BAD=0 when the key is unknown/untrusted.
pc_verify_signature() {
  local mode="${1:-auto}" out rc=0 status="" signed_name
  PC_SIG_BAD=0
  if [[ "${mode}" != "commit" && "${PC_KIND}" == "tag" ]]; then
    # The signature covers the name inside the tag, not the name it was fetched as: a server could offer a
    # genuine but old release under a newer version number.
    signed_name="$(pc_git cat-file tag "refs/tags/${PC_NAME}" | sed -n -e '/^$/q' -e 's/^tag //p' | pc_clean)"
    if [[ "${signed_name}" != "${PC_NAME}" ]]; then
      echo "Error: ${PC_NAME} was signed as '${signed_name:0:120}'; refusing a renamed release." >&2
      PC_SIG_BAD=2
      return 1
    fi
    out="$(pc_git -c gpg.minTrustLevel=fully tag -v "${PC_NAME}" 2>&1 >/dev/null)" || rc=$?
  else
    out="$(pc_git -c gpg.minTrustLevel=fully verify-commit "${PC_COMMIT}" 2>&1 >/dev/null)" || rc=$?
    [[ "${rc}" -eq 0 ]] || status="$(pc_git log -1 --format=%G? "${PC_COMMIT}" 2>/dev/null || true)"
  fi
  [[ -z "${out}" ]] || printf '%s\n' "${out}" | pc_indent
  if [[ "${rc}" -ne 0 ]] && { [[ "${status}" == "B" || "${status}" == "R" ]] || grep -qE 'BAD signature|incorrect signature' <<<"${out}"; }; then
    PC_SIG_BAD=1
  fi
  return "${rc}"
}

pc_untrusted_signature() {  # $1: refuse (1) or continue as unsigned (0)
  [[ "${PC_SIG_BAD}" -ne 2 ]] || return 1  # a renamed release; already explained
  if [[ "${PC_SIG_BAD}" -eq 1 ]]; then
    echo "Error: the signature on ${PC_NAME} is invalid (it does not match the content, or its key was revoked); refusing to switch." >&2
    return 1
  fi
  if [[ "$1" -eq 1 ]]; then
    echo "Error: the signature on ${PC_NAME} could not be verified against a trusted key; refusing to switch." >&2
    echo "  Trust the maintainer's release key with \`pc update trust-key <file|url>\` (see docs/release-keys/README.md) and retry." >&2
    return 1
  fi
  echo "WARNING: ${PC_NAME} is signed by a key this machine does not trust (commits merged on github.com carry GitHub's own key). Treating it as unsigned: it must fast-forward the current checkout." >&2
  echo "WARNING: Use pc update --require-signed (or PHONECLUSTER_REQUIRE_SIGNED=1) to refuse such updates instead." >&2
}

pc_print_incoming() {  # <from> <to>
  local count
  count="$(pc_git rev-list --count "$1..$2")" || return 1
  echo "Incoming commits ${1:0:12}..${2:0:12} (${count}):"
  pc_git log --max-count=20 --no-decorate --date=short --format='  %h %ad %s (%an)' "$1..$2" | pc_clean
  if (( count > 20 )); then
    echo "  ... and $(( count - 20 )) more: git -C \"${INSTALL_DIR}\" log ${1:0:12}..${2:0:12}"
  fi
  pc_git diff --shortstat "$1" "$2" | pc_clean
}

# $1: "fresh" for a new --no-checkout clone, "existing" for an installed checkout, "resume" for a first
# install that was cut off (power, a closed terminal) before git had written all files.
pc_checkout_release() {
  local mode="$1" head="" signed=0 fetch_log ahead force=()
  if [[ "${mode}" == "resume" ]]; then
    force=(--force)  # over the half-written files of that attempt; other files are left alone
    rm -f -- "${INSTALL_DIR}/.git/index.lock"
    pc_git init --quiet || return 1
    pc_git config remote.origin.url >/dev/null || pc_git config remote.origin.url "${REPO_URL}" || return 1
    pc_git config remote.origin.fetch '+refs/heads/*:refs/remotes/origin/*' || return 1
  fi
  if [[ "${mode}" != "fresh" ]]; then
    echo "Fetching PhoneCluster releases from origin..."
    if ! fetch_log="$(pc_git fetch --tags origin 2>&1)"; then
      if [[ "${fetch_log}" == *"would clobber existing tag"* ]]; then
        echo "Error: origin moved a release tag that this checkout already has; refusing to update." >&2
        echo "  A published tag should never change. Ask the maintainer what happened; once you trust the new tag," >&2
        echo "  delete the local copy (git -C \"${INSTALL_DIR}\" tag -d <tag>) and run the installer again." >&2
      else
        echo "Error: could not fetch from origin." >&2
      fi
      printf '%s\n' "${fetch_log}" | pc_indent >&2
      return 1
    fi
    if [[ "${mode}" == "existing" ]] && ! head="$(pc_git rev-parse --verify --quiet HEAD)"; then
      echo "Error: ${INSTALL_DIR} has no checked-out commit." >&2
      return 1
    fi
  fi
  pc_select_ref || return 1
  echo "Selected ${PC_KIND} ${PC_NAME} (commit ${PC_COMMIT:0:12})."
  if [[ "${PC_KIND}" == "branch" ]]; then
    if [[ -n "${RELEASE_REF}" ]]; then
      echo "WARNING: '${PC_NAME}' is a branch: you get whatever was pushed to it last, not a reviewed release." >&2
    else
      echo "WARNING: No PhoneCluster release tags (vX.Y.Z) exist yet; using the unreviewed tip of 'main'." >&2
    fi
    echo "WARNING: Pin a reviewed commit with PHONECLUSTER_REF=<commit> or pc update --ref <commit>." >&2
  fi

  # Only a signature from a trusted key counts; one from an unknown key (such as GitHub's merge key)
  # is treated like no signature unless signed releases are required.
  if pc_is_signed; then
    echo "Verifying the signature on ${PC_NAME}..."
    if pc_verify_signature; then
      signed=1
    else
      pc_untrusted_signature "${REQUIRE_SIGNED}" || return 1
    fi
  elif [[ "${REQUIRE_SIGNED}" -eq 1 ]]; then
    echo "Error: ${PC_NAME} is not signed, and signed releases are required (--require-signed / PHONECLUSTER_REQUIRE_SIGNED)." >&2
    return 1
  elif [[ "${PC_KIND}" == "tag" ]] && pc_commit_is_signed; then
    echo "Verifying the commit signature referenced by unsigned tag ${PC_NAME}..."
    pc_verify_signature commit || pc_untrusted_signature 0 || return 1
  fi

  if [[ "${mode}" != "existing" ]]; then
    [[ "${signed}" -eq 1 ]] || echo "Note: ${PC_NAME} is unsigned; a fresh install has no earlier checkout to compare it with."
    pc_git log -1 --no-decorate --date=short --format='  %h %ad %s (%an)' "${PC_COMMIT}" | pc_clean
  elif [[ "${head}" == "${PC_COMMIT}" ]]; then
    echo "Already at ${PC_NAME} (${head:0:12})."
    if [[ -n "$(pc_git status --porcelain --untracked-files=no)" ]]; then
      echo "Error: ${INSTALL_DIR} has local changes to tracked files; commit or stash them first." >&2
      return 1
    fi
    pc_git checkout --quiet --detach "${PC_COMMIT}" || return 1
    return 0
  elif pc_git merge-base --is-ancestor "${head}" "${PC_COMMIT}"; then
    pc_print_incoming "${head}" "${PC_COMMIT}" || return 1
  elif [[ "${signed}" -eq 1 && -n "${RELEASE_REF}" ]]; then
    echo "Note: ${PC_NAME} is not a fast-forward of ${head:0:12}; switching because its signature verified."
    pc_print_incoming "${head}" "${PC_COMMIT}" || return 1
  elif [[ -z "${RELEASE_REF}" ]] && pc_git merge-base --is-ancestor "${PC_COMMIT}" "${head}"; then
    ahead="$(pc_git rev-list --count "${PC_COMMIT}..${head}")" || ahead="?"
    echo "This checkout (${head:0:12}) already contains ${PC_NAME} and is ${ahead} commit(s) ahead of it; leaving it as is."
    echo "To switch to the release anyway, review it and run: git -C \"${INSTALL_DIR}\" checkout --detach ${PC_NAME}"
    return 0
  else
    echo "Error: ${PC_NAME} (${PC_COMMIT:0:12}) is not a fast-forward of the current checkout (${head:0:12}); refusing to switch." >&2
    echo "  This happens when origin's history was rewritten, or when going back to an older unsigned release." >&2
    echo "  If that is intended, review the commit and switch by hand: git -C \"${INSTALL_DIR}\" checkout --detach ${PC_COMMIT:0:12}" >&2
    return 1
  fi

  if [[ "${mode}" == "existing" && -n "$(pc_git status --porcelain --untracked-files=no)" ]]; then
    echo "Error: ${INSTALL_DIR} has local changes to tracked files; commit or stash them first." >&2
    return 1
  fi
  pc_git checkout --quiet ${force[@]+"${force[@]}"} --detach "${PC_COMMIT}" || return 1
  echo "PhoneCluster is now at ${PC_NAME} (${PC_COMMIT:0:12})."
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --master) ROLE="master"; shift ;;
    --worker) ROLE="worker"; shift ;;
    --join)
      [[ $# -ge 2 ]] || { echo "Error: --join requires the code printed by 'pc pair'" >&2; usage; exit 2; }
      JOIN_CODE="$2"; ROLE="worker"; shift 2 ;;
    --node-id)
      [[ $# -ge 2 ]] || { echo "Error: --node-id requires a value" >&2; usage; exit 2; }
      NODE_ID="$2"; shift 2 ;;
    --with-compute) WITH_COMPUTE=1; shift ;;
    --service) WITH_SERVICE=1; shift ;;
    --dir)
      [[ $# -ge 2 ]] || { echo "Error: --dir requires a path" >&2; usage; exit 2; }
      INSTALL_DIR="$2"; DIR_EXPLICIT=1; shift 2 ;;
    --ref)
      [[ $# -ge 2 ]] || { echo "Error: --ref requires a tag, commit or branch" >&2; usage; exit 2; }
      RELEASE_REF="$2"; shift 2 ;;
    --require-signed) REQUIRE_SIGNED=1; shift ;;
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ -n "${NODE_ID}" && ! "${NODE_ID}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$ ]]; then
  echo "Error: Invalid --node-id '${NODE_ID}' (must start with alphanumeric and contain only A-Za-z0-9._-, max 40 chars)." >&2
  exit 2
fi

# In a POSIX bracket a backslash does not escape ']': list ']' first, keep the pattern in a variable.
PC_JOIN_RE='^[][A-Za-z0-9.:-]{1,80}/[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}$'
if [[ -n "${JOIN_CODE}" && ! "${JOIN_CODE}" =~ ${PC_JOIN_RE} ]]; then
  echo "Error: Invalid --join code '${JOIN_CODE}' (expected something like 192.168.1.20:8767/A4F2-91C8 from 'pc pair')." >&2
  exit 2
fi

if [[ -n "${RELEASE_REF}" ]] && ! pc_valid_ref "${RELEASE_REF}"; then
  echo "Error: Invalid PHONECLUSTER_REF/--ref '${RELEASE_REF}' (use a release tag such as v1.2.3, a commit id or a branch name)." >&2
  exit 2
fi

IS_TERMUX=0
if [[ "${PREFIX:-}" == *"com.termux"* ]] || [[ -n "${TERMUX_VERSION:-}" ]]; then
  IS_TERMUX=1
fi

IS_UBUNTU_TOUCH=0
if [[ "${IS_TERMUX}" -eq 0 ]] && {
  [[ -n "${UBUNTU_TOUCH:-}" || -n "${LOMIRI_SESSION:-}" ]] \
  || [[ -f "/etc/system-image/channel.ini" || -f "/etc/ubuntu-build" ]] \
  || command -v repowerd-cli >/dev/null 2>&1 \
  || command -v powerd-cli >/dev/null 2>&1;
}; then
  IS_UBUNTU_TOUCH=1
fi

echo "============================================================"
echo "  PhoneCluster Easy Installer"
echo "============================================================"

# Plain Linux (postmarketOS, Mobian, Droidian, a Pi…): say exactly what to install if something is missing.
if [[ "${IS_TERMUX}" -eq 0 && "${IS_UBUNTU_TOUCH}" -eq 0 ]]; then
  PC_MISSING=()
  for pc_tool in git python3 openssl curl tar; do
    command -v "${pc_tool}" >/dev/null 2>&1 || PC_MISSING+=("${pc_tool}")
  done
  if [[ "${#PC_MISSING[@]}" -gt 0 ]]; then
    PC_ROOT=""
    if [[ "$(id -u)" -ne 0 ]]; then
      if command -v sudo >/dev/null 2>&1; then PC_ROOT="sudo "; elif command -v doas >/dev/null 2>&1; then PC_ROOT="doas "; fi
    fi
    if command -v apk >/dev/null 2>&1; then
      PC_INSTALL="${PC_ROOT}apk add ${PC_MISSING[*]}"
    elif command -v apt-get >/dev/null 2>&1; then
      PC_INSTALL="${PC_ROOT}apt-get install -y ${PC_MISSING[*]}"
    elif command -v dnf >/dev/null 2>&1; then
      PC_INSTALL="${PC_ROOT}dnf install -y ${PC_MISSING[*]}"
    elif command -v pacman >/dev/null 2>&1; then
      PC_INSTALL="${PC_ROOT}pacman -S --needed ${PC_MISSING[*]/python3/python}"
    else
      PC_INSTALL="(install with your package manager) ${PC_MISSING[*]}"
    fi
    echo "Error: missing on this device: ${PC_MISSING[*]}" >&2
    echo "Install them, then run this installer again:" >&2
    echo "  ${PC_INSTALL}" >&2
    echo "(Or set it up from the Master instead: pc ssh-setup <user>@<this device's address>)" >&2
    exit 1
  fi
fi

# Locate source directory if running from inside a cloned repo (unless --dir was explicitly set)
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [[ "${DIR_EXPLICIT}" -eq 0 && -n "${SCRIPT_DIR}" && -f "${SCRIPT_DIR}/phonecluster_cli.py" ]]; then
  INSTALL_DIR="${SCRIPT_DIR}"
fi

# Canonicalize relative or ~/ install paths to absolute paths so global `pc` wrapper works from any cwd
case "${INSTALL_DIR}" in
  '~') INSTALL_DIR="${HOME}" ;;
  '~/'*) INSTALL_DIR="${HOME}/${INSTALL_DIR#??}" ;;
  /*) ;;
  *) INSTALL_DIR="${PWD}/${INSTALL_DIR#./}" ;;
esac

if [[ "${INSTALL_DIR}" == *$'\n'* || "${INSTALL_DIR}" == *'"'* || "${INSTALL_DIR}" == *'$'* || "${INSTALL_DIR}" == *'`'* || "${INSTALL_DIR}" == *'\'* || "${INSTALL_DIR}" == *'}'* ]]; then
  echo "Error: Unsupported special characters in install directory '${INSTALL_DIR}'." >&2
  exit 2
fi

# Termux: one upgrade, which also fetches the package lists, and then one install of what is missing. Every start of
# `pkg` tests mirrors, and installing before upgrading can leave programs that do not fit their libraries.
TERMUX_PACKAGES=(openssh termux-api python jq tmux git openssl-tool)
if [[ "${WITH_COMPUTE}" -eq 1 ]]; then
  TERMUX_PACKAGES+=(clang cmake make distcc openmpi htop)
fi

termux_has_packages() {
  local installed
  installed="$(dpkg-query -W -f='${db:Status-Status}\n' "${TERMUX_PACKAGES[@]}" 2>/dev/null | grep -cx installed || true)"
  [[ "${installed}" -eq "${#TERMUX_PACKAGES[@]}" ]]
}

termux_packages() {
  local opts=(-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o APT::Get::Fix-Broken=true)
  [[ "${TERMUX_PACKAGES_READY}" -eq 0 ]] || return 0
  export DEBIAN_FRONTEND=noninteractive
  echo "[1/4] Updating Termux and installing packages (${TERMUX_PACKAGES[*]})..."
  echo "  The first time this takes several minutes. Keep Termux open and the phone on its charger."
  # No input for these: with `curl ... | bash` it would be the rest of this script.
  # If the phone went off while packages were being installed, apt refuses all work until this has run.
  dpkg --force-confdef --force-confold --configure -a < /dev/null || true
  if ! pkg upgrade "${opts[@]}" < /dev/null; then
    if ! termux_has_packages; then
      echo "Error: the Termux packages could not be updated. Check the internet connection, then run this installer again:" >&2
      echo "  it continues where it stopped. If it fails again, choose another server with: termux-change-repo" >&2
      exit 1
    fi
    echo "Warning: Termux was not updated (no internet?). Everything needed is installed, so the setup continues." >&2
  fi
  if ! termux_has_packages && ! pkg install "${opts[@]}" "${TERMUX_PACKAGES[@]}" < /dev/null; then
    echo "Error: not all Termux packages could be installed. Check the internet connection and the free storage, then" >&2
    echo "  run this installer again: it continues where it stopped." >&2
    exit 1
  fi
  TERMUX_PACKAGES_READY=1
}

if [[ -d "${INSTALL_DIR}/.git" && ! -e "${INSTALL_DIR}/.git/index" ]] && command -v git >/dev/null 2>&1; then
  echo "An earlier installation in ${INSTALL_DIR} was not finished. Continuing it..."
  if ! pc_valid_repo_url "${REPO_URL}"; then
    echo "Error: Invalid PHONECLUSTER_REPO_URL '${REPO_URL}'." >&2
    exit 2
  fi
  if ! pc_checkout_release resume; then
    echo "Error: the installation in ${INSTALL_DIR} could not be finished. Check the internet connection and run this again." >&2
    exit 1
  fi
elif [[ -d "${INSTALL_DIR}/.git" ]]; then
  if command -v git >/dev/null 2>&1; then
    echo "Existing installation found at ${INSTALL_DIR} — updating..."
    # `pc update require-signed on` (or `pc update trust-key --require-signed`) stores this in the checkout.
    if [[ "$(pc_git config --bool phonecluster.requireSigned 2>/dev/null || true)" == "true" ]]; then
      REQUIRE_SIGNED=1
    fi
    if ! pc_checkout_release existing; then
      if [[ -n "${RELEASE_REF}" || "${REQUIRE_SIGNED}" -eq 1 ]]; then
        echo "Error: the requested PhoneCluster release was not installed; ${INSTALL_DIR} is unchanged." >&2
        exit 1
      fi
      # Re-running the installer to reconfigure a phone still works offline or on a refused update.
      echo "Warning: update skipped; keeping the current checkout in ${INSTALL_DIR}." >&2
    fi
  elif [[ -n "${RELEASE_REF}" || "${REQUIRE_SIGNED}" -eq 1 ]]; then
    echo "Error: git is required to verify/check out '${RELEASE_REF:-signed release}' in ${INSTALL_DIR}." >&2
    exit 1
  fi
elif [[ ! -f "${INSTALL_DIR}/phonecluster_cli.py" ]]; then
  if ! pc_valid_repo_url "${REPO_URL}"; then
    echo "Error: Invalid PHONECLUSTER_REPO_URL '${REPO_URL}'." >&2
    exit 2
  fi
  if ! command -v git >/dev/null 2>&1; then
    if [[ "${IS_TERMUX}" -eq 1 ]]; then
      termux_packages  # git is one of them
    else
      echo "Error: 'git' is required to download PhoneCluster from ${REPO_URL}." >&2
      exit 1
    fi
  fi
  echo "Cloning PhoneCluster into ${INSTALL_DIR}..."
  CLONE_MADE_DIR=1
  if [[ -e "${INSTALL_DIR}" ]]; then
    CLONE_MADE_DIR=0
  fi
  # --no-checkout: no repository file is checked out until a ref has been chosen and verified.
  LC_ALL=C GIT_TERMINAL_PROMPT=0 git \
    -c core.hooksPath=/dev/null \
    -c core.fsmonitor=false \
    -c protocol.ext.allow=never \
    -c transfer.fsckObjects=true \
    clone --no-checkout -- "${REPO_URL}" "${INSTALL_DIR}" || {
      echo "Error: PhoneCluster could not be downloaded. Check the internet connection and run this installer again." >&2
      exit 1
    }
  if ! pc_checkout_release fresh; then
    if [[ "${CLONE_MADE_DIR}" -eq 1 ]]; then
      rm -rf -- "${INSTALL_DIR}"
    else
      rm -rf -- "${INSTALL_DIR}/.git"
    fi
    echo "Error: no verified PhoneCluster release could be checked out, so nothing was installed." >&2
    exit 1
  fi
elif [[ -n "${RELEASE_REF}" || "${REQUIRE_SIGNED}" -eq 1 ]]; then
  echo "Error: ${INSTALL_DIR} is not a git checkout, so '${RELEASE_REF:-a signed release}' cannot be verified there." >&2
  exit 1
fi

ENV_LABEL="Standard Linux / Debian"
if [[ "${IS_TERMUX}" -eq 1 ]]; then
  ENV_LABEL="Android Termux"
elif [[ "${IS_UBUNTU_TOUCH}" -eq 1 ]]; then
  ENV_LABEL="Ubuntu Touch (UBports)"
fi

HOST_LABEL="$(hostname 2>/dev/null || uname -n 2>/dev/null || printf 'unknown')"
DETECTED_ROLE="none"
if [[ -f "${INSTALL_DIR}/config/cluster.json" ]]; then
  if command -v python3 >/dev/null 2>&1; then
    DETECTED_ROLE="$(python3 - "${INSTALL_DIR}/config/cluster.json" <<'PYROLE' 2>/dev/null || printf 'none'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        data = json.load(fh)
    nodes = data.get("nodes") if isinstance(data, dict) else None
    if isinstance(nodes, list) and nodes:
        roles = [str(n.get("role") or "worker").strip().lower() for n in nodes if isinstance(n, dict)]
        if "master" in roles:
            print("master")
        elif roles:
            print("worker")
        else:
            print("none")
    else:
        print("none")
except Exception:
    print("none")
PYROLE
)"
  elif grep -qE '"role"[[:space:]]*:[[:space:]]*"master"' "${INSTALL_DIR}/config/cluster.json" 2>/dev/null; then
    DETECTED_ROLE="master"
  elif grep -qE '"nodes"[[:space:]]*:' "${INSTALL_DIR}/config/cluster.json" 2>/dev/null; then
    DETECTED_ROLE="worker"
  fi
fi

MASTER_OVERWRITE_CONFIRMED=0
pc_guard_master_overwrite() {
  if [[ "${DETECTED_ROLE}" != "master" || "${ROLE}" != "worker" || "${MASTER_OVERWRITE_CONFIRMED}" -eq 1 ]]; then
    return 0
  fi
  if [[ "${PHONECLUSTER_CONFIRM_OVERWRITE_MASTER:-}" == "1" ]]; then
    echo "WARNING: PHONECLUSTER_CONFIRM_OVERWRITE_MASTER=1 set — proceeding to reconfigure Master '${HOST_LABEL}' as worker." >&2
    MASTER_OVERWRITE_CONFIRMED=1
    return 0
  fi
  echo >&2
  echo "============================================================" >&2
  echo "  WARNING: THIS HOST IS ALREADY CONFIGURED AS MASTER!" >&2
  echo "============================================================" >&2
  echo "  Host: ${HOST_LABEL} | OS: ${ENV_LABEL} | Detected Role: ${DETECTED_ROLE}" >&2
  echo "  Config: ${INSTALL_DIR}/config/cluster.json" >&2
  echo "  Reconfiguring a Master as a Worker can overwrite its control plane config." >&2
  if [[ "${NON_INTERACTIVE}" -eq 1 ]]; then
    echo "Error: Refusing to overwrite existing Master as Worker in --non-interactive mode." >&2
    echo "       Set PHONECLUSTER_CONFIRM_OVERWRITE_MASTER=1 explicitly if you intend to replace this Master." >&2
    exit 1
  fi
  if ! has_tty && [[ ! -t 0 ]]; then
    echo "Aborted: Cannot prompt for 'OVERWRITE MASTER' confirmation without a TTY." >&2
    echo "         Set PHONECLUSTER_CONFIRM_OVERWRITE_MASTER=1 explicitly if you intend to replace this Master." >&2
    exit 1
  fi
  CONFIRM_OVERWRITE="$(ask "Confirm Master overwrite — type 'OVERWRITE MASTER' to continue: " "")"
  if [[ "${CONFIRM_OVERWRITE}" != "OVERWRITE MASTER" ]]; then
    echo "Aborted: Master configuration at ${INSTALL_DIR}/config/cluster.json was left untouched." >&2
    exit 1
  fi
  MASTER_OVERWRITE_CONFIRMED=1
}

echo "------------------------------------------------------------"
echo "  Host: ${HOST_LABEL} | OS: ${ENV_LABEL} | Detected Role: ${DETECTED_ROLE}"
echo "------------------------------------------------------------"
echo "Install path : ${INSTALL_DIR}"
echo "Environment  : ${ENV_LABEL}"
echo

# Guard immediately if --worker was requested on a host already configured as Master
pc_guard_master_overwrite

# 1. Install OS packages cleanly
if [[ "${IS_TERMUX}" -eq 1 ]]; then
  termux_packages
else
  echo "[1/4] Checking Python 3..."
  if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 not found. Install it first (e.g. sudo apt install -y python3 openssh-server)." >&2
    exit 1
  fi
fi

# 2. Install global CLI wrappers `phonecluster` and short alias `pc`
echo "[2/4] Creating global commands: 'phonecluster' and 'pc'..."
if [[ "${IS_TERMUX}" -eq 1 ]]; then
  BIN_DIR="${PREFIX}/bin"
else
  BIN_DIR="${HOME}/.local/bin"
fi
mkdir -p "${BIN_DIR}"

# Android has no /usr/bin/env. Termux's shell hides that, but programs started by Termux:Boot or a widget lack its help.
PC_SHEBANG="/usr/bin/env sh"
if [[ "${IS_TERMUX}" -eq 1 && -n "${PREFIX:-}" ]]; then
  PC_SHEBANG="${PREFIX}/bin/sh"
fi
cat > "${BIN_DIR}/phonecluster" <<EOF
#!${PC_SHEBANG}
if [ -d "/snap/bin" ]; then
  PATH="/snap/bin:\${PATH}"
  export PATH
fi
export PHONECLUSTER_CONFIG="\${PHONECLUSTER_CONFIG:-${INSTALL_DIR}/config/cluster.json}"
exec python3 "${INSTALL_DIR}/phonecluster_cli.py" "\$@"
EOF
chmod +x "${BIN_DIR}/phonecluster"
ln -sf "${BIN_DIR}/phonecluster" "${BIN_DIR}/pc"

PC_PATH_ADDED=0
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
  # New terminals find `pc` without any manual step (PHONECLUSTER_NO_MODIFY_PATH=1 opts out).
  if [[ -z "${PHONECLUSTER_NO_MODIFY_PATH:-}" ]]; then
    PC_PATH_LINE="export PATH=\"${BIN_DIR}:\$PATH\"  # added by the PhoneCluster installer"
    for rc in "${HOME}/.profile" "${HOME}/.bashrc" "${HOME}/.zshrc"; do
      [[ -e "${rc}" || "${rc}" == "${HOME}/.profile" ]] || continue
      if ! grep -qsF "added by the PhoneCluster installer" "${rc}"; then
        printf '\n%s\n' "${PC_PATH_LINE}" >> "${rc}"
      fi
    done
    PC_PATH_ADDED=1
    echo "  Added ${BIN_DIR} to your PATH for new terminals (~/.profile, plus ~/.bashrc / ~/.zshrc if you have them)."
  else
    echo "  Note: Add ${BIN_DIR} to your PATH (e.g. export PATH=\"${BIN_DIR}:\$PATH\")."
  fi
fi

# 3. Interactive role selection if not provided via flags
if [[ -z "${ROLE}" && "${NON_INTERACTIVE}" -eq 0 ]]; then
  echo
  echo "[3/4] What role will this device play?"
  echo "  1) Master phone (Controls the cluster + runs Web Dashboard + runs jobs)"
  echo "  2) Worker phone (Joins the cluster and runs jobs)"
  echo "  3) Just install CLI tools (configure later)"
  CHOICE="$(ask "Choose [1/2/3] (default 1): " "1")"
  case "${CHOICE}" in
    1) ROLE="master" ;;
    2) ROLE="worker" ;;
    *) ROLE="cli-only" ;;
  esac
fi

pc_guard_master_overwrite
if [[ -n "${ROLE}" && "${NON_INTERACTIVE}" -eq 1 ]]; then
  echo "[3/4] Setting this device up as: ${ROLE}"
fi

if [[ "${ROLE}" == "master" ]]; then
  if [[ -f "${INSTALL_DIR}/config/cluster.json" ]]; then
    CONFIGURED_ID="$(python3 - "${INSTALL_DIR}" <<'PYCONFIG'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from phonecluster.config import load_config
cfg = load_config(Path(sys.argv[1]) / "config" / "cluster.json")
masters = [node for node in cfg.nodes if node.role == "master"]
if len(masters) != 1:
    raise SystemExit("Expected exactly one master in the existing config.")
print(masters[0].id)
PYCONFIG
)"
    if [[ -n "${NODE_ID}" && "${NODE_ID}" != "${CONFIGURED_ID}" ]]; then
      echo "Error: --node-id '${NODE_ID}' differs from the configured master '${CONFIGURED_ID}'." >&2
      exit 2
    fi
    NODE_ID="${CONFIGURED_ID}"
  fi
  NODE_ID="${NODE_ID:-node0}"
elif [[ "${ROLE}" == "worker" && -z "${NODE_ID}" ]]; then
  if [[ "${NON_INTERACTIVE}" -eq 0 && -z "${JOIN_CODE}" ]]; then
    NODE_ID="$(ask "Enter Worker node ID [node1]: " "node1")"
  fi
  NODE_ID="${NODE_ID:-node1}"
fi

if [[ -n "${NODE_ID}" && ! "${NODE_ID}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$ ]]; then
  echo "Error: Invalid node ID '${NODE_ID}' (must start with alphanumeric and contain only A-Za-z0-9._-, max 40 chars)." >&2
  exit 2
fi

if [[ "${ROLE}" == "master" && "${NON_INTERACTIVE}" -eq 0 && ! -f "${INSTALL_DIR}/config/cluster.json" ]]; then
  RUN_WIZ="$(ask "Launch the Guided Setup Wizard right now? [Y/n]: " "y")"
  RUN_WIZ_LC="$(printf '%s' "${RUN_WIZ}" | tr '[:upper:]' '[:lower:]')"
  if [[ "${RUN_WIZ_LC}" == "y" || "${RUN_WIZ_LC}" == "yes" ]]; then
    if has_tty; then
      "${BIN_DIR}/phonecluster" wizard --master-id "${NODE_ID}" < /dev/tty
    else
      "${BIN_DIR}/phonecluster" wizard --master-id "${NODE_ID}"
    fi
  fi
fi

# A Master installed without the wizard still gets a working config (LAN IP, fresh secret token).
if [[ "${ROLE}" == "master" && ! -f "${INSTALL_DIR}/config/cluster.json" ]]; then
  echo "Creating ${INSTALL_DIR}/config/cluster.json for Master '${NODE_ID}'..."
  python3 - "${INSTALL_DIR}" "${NODE_ID}" <<'PYMASTER' || echo "Warning: could not create the cluster config; run 'pc wizard' later." >&2
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from phonecluster.onboard import ensure_master_cluster_config
res = ensure_master_cluster_config(Path(sys.argv[1]) / "config" / "cluster.json", master_id=sys.argv[2])
print(f"  Config ready at {res['path']}")
PYMASTER
fi

# A Master on a Linux PC or Pi: keep the dashboard running 24/7 (systemd service, needs sudo once).
DASHBOARD_SERVICE=0
PC_CAN_SERVICE=0
if [[ "${ROLE}" == "master" && "${IS_TERMUX}" -eq 0 && "${IS_UBUNTU_TOUCH}" -eq 0 ]] \
    && command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  PC_CAN_SERVICE=1
  WANT_SERVICE="${WITH_SERVICE}"
  if [[ "${WANT_SERVICE}" -eq 0 && "${NON_INTERACTIVE}" -eq 0 ]] && has_tty; then
    REPLY_SVC="$(ask "Keep the dashboard running all the time, also after a reboot? (asks for sudo once) [Y/n]: " "y")"
    case "$(printf '%s' "${REPLY_SVC}" | tr '[:upper:]' '[:lower:]')" in
      y|yes) WANT_SERVICE=1 ;;
    esac
  fi
  if [[ "${WANT_SERVICE}" -eq 1 ]]; then
    echo "Installing the dashboard as a system service (phonecluster-dashboard)..."
    if [[ "$(id -u)" -eq 0 ]]; then
      "${BIN_DIR}/phonecluster" dashboard install-service --apply && DASHBOARD_SERVICE=1
    elif command -v sudo >/dev/null 2>&1; then
      sudo "${BIN_DIR}/phonecluster" dashboard install-service --apply && DASHBOARD_SERVICE=1
      # This computer's own worker runs as a user service: let it start at boot too, before anyone logs in.
      if [[ "${DASHBOARD_SERVICE}" -eq 1 ]] && command -v loginctl >/dev/null 2>&1; then
        sudo loginctl enable-linger "$(id -un)" || true
      fi
    fi
    if [[ "${DASHBOARD_SERVICE}" -ne 1 ]]; then
      echo "Warning: the dashboard service was not installed. Later, run: pc dashboard install-service --apply" >&2
    fi
  fi
fi

# 4. OS boot & persistence setup (Termux:Boot on Android, systemd --user + Snap Docker on Ubuntu Touch)
if [[ "${IS_TERMUX}" -eq 1 && -n "${JOIN_CODE}" ]]; then
  echo "[4/4] Termux:Boot auto-start is configured by 'pc join' below (packages are already installed)."
elif [[ "${IS_TERMUX}" -eq 1 && "${ROLE}" != "cli-only" && -n "${ROLE}" ]]; then
  echo "[4/4] Setting up Termux SSH + Termux:Boot auto-start for '${NODE_ID}' (${ROLE})..."
  EXTRA_ARGS=(--node-id "${NODE_ID}" --repo-dir "${INSTALL_DIR}")
  [[ "${ROLE}" == "master" ]] && EXTRA_ARGS+=(--master)
  [[ "${WITH_COMPUTE}" -eq 1 ]] && EXTRA_ARGS+=(--with-compute)
  export PHONECLUSTER_PACKAGES_READY=1  # no second upgrade; an older script ignores this
  if [[ "${NON_INTERACTIVE}" -eq 1 ]]; then
    bash "${INSTALL_DIR}/scripts/02_termux_node_setup.sh" "${EXTRA_ARGS[@]}" < /dev/null
  elif has_tty; then
    bash "${INSTALL_DIR}/scripts/02_termux_node_setup.sh" "${EXTRA_ARGS[@]}" < /dev/tty
  else
    bash "${INSTALL_DIR}/scripts/02_termux_node_setup.sh" "${EXTRA_ARGS[@]}"
  fi
elif [[ "${IS_UBUNTU_TOUCH}" -eq 1 && "${ROLE}" != "cli-only" && -n "${ROLE}" ]]; then
  echo "[4/4] Setting up Ubuntu Touch SSH + Snap Docker + systemd --user auto-start for '${NODE_ID}' (${ROLE})..."
  EXTRA_ARGS=(--node-id "${NODE_ID}" --repo-dir "${INSTALL_DIR}")
  [[ "${ROLE}" == "master" ]] && EXTRA_ARGS+=(--master)
  if [[ "${NON_INTERACTIVE}" -eq 1 ]]; then
    bash "${INSTALL_DIR}/scripts/06_ubuntu_touch_node_setup.sh" "${EXTRA_ARGS[@]}" < /dev/null
  elif has_tty; then
    bash "${INSTALL_DIR}/scripts/06_ubuntu_touch_node_setup.sh" "${EXTRA_ARGS[@]}" < /dev/tty
  else
    bash "${INSTALL_DIR}/scripts/06_ubuntu_touch_node_setup.sh" "${EXTRA_ARGS[@]}"
  fi
else
  echo "[4/4] Skipping mobile auto-start setup (not Termux/Ubuntu Touch, or cli-only mode)."
fi

echo
echo "============================================================"
echo "  PhoneCluster Installed!"
echo "============================================================"
if [[ "${ROLE}" == "master" ]]; then
  PC_IP="$(python3 - <<'PYIP' 2>/dev/null || echo localhost
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.connect(("192.0.2.1", 9))  # sends nothing; only picks the network interface other devices reach
    print(s.getsockname()[0])
finally:
    s.close()
PYIP
)"
  echo "Next steps:"
  if [[ "${DASHBOARD_SERVICE}" -eq 1 ]]; then
    echo "  1. Open the dashboard:   http://${PC_IP}:8080   (unlock code: pc token)"
  else
    echo "  1. Start the dashboard:  pc dashboard   then open http://${PC_IP}:8080   (unlock code: pc token)"
    if [[ "${PC_CAN_SERVICE}" -eq 1 ]]; then
      echo "     To keep it running after reboots: pc dashboard install-service --apply"
    fi
  fi
  if [[ "${IS_TERMUX}" -eq 0 && "${IS_UBUNTU_TOUCH}" -eq 0 ]]; then
    echo "  2. Let this computer run jobs too:  pc sync --node ${NODE_ID}   (also after a reboot; until then it shows as offline)"
    echo "  3. Add a phone:          pc add"
    echo "  4. Check everything:     pc doctor"
  else
    echo "  2. Add a phone:          pc add"
    echo "  3. Check everything:     pc doctor"
  fi
elif [[ "${ROLE}" == "worker" && -z "${JOIN_CODE}" ]]; then
  echo "Next step: join the cluster with  pc join  (open pairing on the Master first: pc pair)."
  echo "  Easier: set phones up from the Master with  pc add"
elif [[ -z "${JOIN_CODE}" ]]; then
  echo "Next step: run  pc  for a menu."
fi
echo "Most used commands: pc help     (pc on its own opens a menu)"
if [[ "${PC_PATH_ADDED}" -eq 1 ]]; then
  echo "Open a new terminal first so the pc command is found (or run: export PATH=\"${BIN_DIR}:\$PATH\")."
fi
echo

if [[ -n "${JOIN_CODE}" ]]; then
  echo "Joining the cluster with code ${JOIN_CODE} (type the 6-digit PIN shown on the Master)..."
  if has_tty; then
    while true; do
      JOIN_RC=0
      "${BIN_DIR}/phonecluster" join "${JOIN_CODE}" --trust-ssh < /dev/tty || JOIN_RC=$?
      case "${JOIN_RC}" in
        2|3) ;;  # 3: the pairing window closed, often while this phone installed. 2: a mistyped code
        *) exit "${JOIN_RC}" ;;
      esac
      JOIN_CODE="$(ask "New join code (Enter to stop): " "")"
      if [[ -z "${JOIN_CODE}" ]]; then
        echo "PhoneCluster is installed, but this phone has not joined yet. Run \`pc pair\` on the Master, then here:" >&2
        echo "  pc join <code>" >&2
        exit 1
      fi
    done
  else
    echo "Error: --join needs a terminal to type the PIN. Run: pc join ${JOIN_CODE}" >&2
    exit 1
  fi
elif [[ "${ROLE}" == "worker" && "${NON_INTERACTIVE}" -eq 0 && ! -f "${INSTALL_DIR}/config/cluster.json" ]]; then
  echo "Ready to join your cluster securely!"
  echo "  -> On your Master phone, open Pairing first (Web UI Tab 6 or run: pc pair)"
  RUN_JOIN="$(ask "Auto-search Wi-Fi for your Master phone and pair now? [Y/n]: " "y")"
  RUN_JOIN_LC="$(printf '%s' "${RUN_JOIN}" | tr '[:upper:]' '[:lower:]')"
  if [[ "${RUN_JOIN_LC}" == "y" || "${RUN_JOIN_LC}" == "yes" ]]; then
    if has_tty; then
      "${BIN_DIR}/phonecluster" join < /dev/tty
    else
      "${BIN_DIR}/phonecluster" join
    fi
  fi
fi
