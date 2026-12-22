#!/usr/bin/env bash
# release.sh — cut a signed PhoneCluster release on the maintainer's own machine.
#
#   scripts/release.sh X.Y.Z              bump (if needed), test, commit, and create the signed tag vX.Y.Z
#   scripts/release.sh X.Y.Z --prepare    bump, test and commit on a new branch release/vX.Y.Z (for a PR);
#                                         after it is merged, run `scripts/release.sh X.Y.Z` on main to tag
#
# The tag is an annotated tag signed with YOUR key (git config gpg.format ssh + user.signingkey, or a
# GPG secret key). No key ever goes to CI: pushing the tag runs .github/workflows/release.yml, which
# checks the signature against docs/release-keys/ on main, runs the tests and publishes the release.
# This script never pushes anything; it prints the push commands at the end.
#
# Environment:
#   PHONECLUSTER_RELEASE_TEST_CMD   test command (default: python3 -W error -m unittest discover -s tests)
#   PHONECLUSTER_RELEASE_REMOTE     remote to compare with (default: origin)
set -euo pipefail

usage() {
  sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

die() {
  echo "Error: $*" >&2
  exit 1
}

VERSION=""
PREPARE=0
SKIP_TESTS=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prepare) PREPARE=1; shift ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    *)
      [[ -z "${VERSION}" ]] || { echo "Only one version, please." >&2; exit 2; }
      VERSION="$1"; shift ;;
  esac
done
[[ -n "${VERSION}" ]] || { usage >&2; exit 2; }
VERSION="${VERSION#v}"
[[ "${VERSION}" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] \
  || die "version must be MAJOR.MINOR.PATCH (e.g. 0.2.0), got '${VERSION}'."
TAG="v${VERSION}"
REMOTE="${PHONECLUSTER_RELEASE_REMOTE:-origin}"
TEST_CMD="${PHONECLUSTER_RELEASE_TEST_CMD:-python3 -W error -m unittest discover -s tests}"
KEYS_DIR="docs/release-keys"

ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || die "run this inside the PhoneCluster git checkout."
cd "${ROOT}"
[[ -f pyproject.toml && -f phonecluster/__init__.py ]] || die "${ROOT} is not a PhoneCluster checkout."

TMP="$(mktemp -d "${TMPDIR:-/tmp}/pc-release.XXXXXX")"
trap 'rm -rf -- "${TMP}"' EXIT

# --- 1. Preconditions -------------------------------------------------------------------
[[ -z "$(git status --porcelain --untracked-files=no)" ]] \
  || die "you have uncommitted changes to tracked files; commit or stash them first."
git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null && die "tag ${TAG} already exists locally. Published tags never move."

HAVE_REMOTE=0
if git remote get-url "${REMOTE}" >/dev/null 2>&1; then
  echo "Fetching ${REMOTE}..."
  if git fetch --quiet "${REMOTE}" 2>"${TMP}/fetch.err"; then
    HAVE_REMOTE=1
    if git ls-remote --exit-code --tags "${REMOTE}" "refs/tags/${TAG}" >/dev/null 2>&1; then
      die "${REMOTE} already has ${TAG}. Pick the next version."
    fi
  else
    echo "Warning: could not fetch ${REMOTE}; continuing offline." >&2
    sed 's/^/  /' "${TMP}/fetch.err" >&2
  fi
fi

SIGN_FORMAT="$(git config gpg.format || echo openpgp)"
SIGN_KEY="$(git config user.signingkey || true)"
case "${SIGN_FORMAT}" in
  ssh)
    [[ -n "${SIGN_KEY}" ]] || die "gpg.format is ssh but user.signingkey is not set.
  git config user.signingkey ~/.ssh/phonecluster-release.pub"
    ;;
  openpgp)
    if [[ -z "${SIGN_KEY}" ]] && ! gpg --batch --list-secret-keys 2>/dev/null | grep -q '^sec'; then
      die "no signing key is configured. Make an SSH key only for releases (see CONTRIBUTING.md):
  ssh-keygen -t ed25519 -f ~/.ssh/phonecluster-release -C phonecluster-release
  git config gpg.format ssh
  git config user.signingkey ~/.ssh/phonecluster-release.pub
or a GPG key: git config --global user.signingkey <GPG key id>"
    fi
    ;;
  *) die "gpg.format=${SIGN_FORMAT} is not supported for releases (use ssh or openpgp)." ;;
esac

read_version() {
  python3 - <<'PY'
import re, pathlib
pyp = pathlib.Path("pyproject.toml").read_text(encoding="utf-8")
project = pyp.split("[project]", 1)[1].split("\n[", 1)[0]
print(re.search(r'^version\s*=\s*"([^"]+)"', project, re.M).group(1))
PY
}

version_gt() {  # $1 > $2 ?
  python3 -c 'import sys; a, b = (tuple(map(int, v.split("."))) for v in sys.argv[1:]); sys.exit(0 if a > b else 1)' "$1" "$2"
}

# --- 2. Public key in docs/release-keys -----------------------------------------------------
SSH_PUB=""
GPG_FPR=""
if [[ "${SIGN_FORMAT}" == ssh ]]; then
  key_path="${SIGN_KEY/#\~/${HOME}}"
  if [[ "${SIGN_KEY}" == key::* ]]; then
    SSH_PUB="${SIGN_KEY#key::}"
  elif [[ -f "${key_path}" && "${key_path}" == *.pub ]]; then
    SSH_PUB="$(head -n 1 "${key_path}")"
  elif [[ -f "${key_path}.pub" ]]; then
    SSH_PUB="$(head -n 1 "${key_path}.pub")"
  elif [[ -f "${key_path}" ]]; then
    SSH_PUB="$(ssh-keygen -y -f "${key_path}")" || die "could not read the public half of ${key_path}."
  else
    die "user.signingkey ${SIGN_KEY} is neither a key file nor key::<public key>."
  fi
  read -r ssh_type ssh_blob _ <<<"${SSH_PUB}"
  [[ -n "${ssh_type}" && -n "${ssh_blob}" ]] || die "could not parse your SSH public key."
  SSH_PUB="${ssh_type} ${ssh_blob} phonecluster-release"
  KEY_FINGERPRINT="$(printf '%s\n' "${SSH_PUB}" | ssh-keygen -lf - | awk '{print $2}')"
else
  GPG_FPR="$(gpg --batch --with-colons --list-secret-keys ${SIGN_KEY:+"${SIGN_KEY}"} 2>/dev/null \
    | awk -F: '$1=="sec"{p=1} $1=="fpr"&&p{print $10; exit}')"
  [[ -n "${GPG_FPR}" ]] || die "gpg has no secret key for '${SIGN_KEY:-default}'."
  KEY_FINGERPRINT="${GPG_FPR}"
fi

key_published() {
  local f
  shopt -s nullglob
  if [[ -n "${SSH_PUB}" ]]; then
    for f in "${KEYS_DIR}"/*.pub; do
      grep -qF -- "${ssh_blob}" "$f" && return 0
    done
  else
    for f in "${KEYS_DIR}"/*.asc; do
      gpg --batch --with-colons --import-options show-only --import "$f" 2>/dev/null \
        | grep -q "^fpr:.*:${GPG_FPR}:" && return 0
    done
  fi
  return 1
}

# --- 3. Bump, test, commit ------------------------------------------------------------------
CURRENT="$(read_version)"
BUMPED=0
BRANCH="$(git symbolic-ref --quiet --short HEAD || true)"
if [[ "${CURRENT}" != "${VERSION}" || "${PREPARE}" -eq 1 ]]; then
  [[ "${CURRENT}" != "${VERSION}" ]] || die "pyproject.toml already says ${VERSION}; run without --prepare to tag it."
  version_gt "${VERSION}" "${CURRENT}" || die "${VERSION} is not newer than the current version ${CURRENT}."
  if [[ "${PREPARE}" -eq 1 ]]; then
    git switch --quiet -c "release/${TAG}"
    BRANCH="release/${TAG}"
  elif [[ "${BRANCH}" != main ]]; then
    die "the release commit must land on main as it is (a squash or rebase merge would change it).
  On main:          scripts/release.sh ${VERSION}
  Via a pull request: scripts/release.sh ${VERSION} --prepare, merge it, then run scripts/release.sh ${VERSION} on main."
  fi
  echo "Bumping ${CURRENT} -> ${VERSION}..."
  python3 - "${VERSION}" <<'PY'
import datetime, pathlib, re, sys
ver = sys.argv[1]
p = pathlib.Path("pyproject.toml")
text = p.read_text(encoding="utf-8")
head, sep, rest = text.partition("[project]")
rest = re.sub(r'^(version\s*=\s*)"[^"]+"', lambda m: f'{m.group(1)}"{ver}"', rest, count=1, flags=re.M)
p.write_text(head + sep + rest, encoding="utf-8")
init = pathlib.Path("phonecluster/__init__.py")
init.write_text(re.sub(r'^__version__\s*=\s*"[^"]+"', f'__version__ = "{ver}"', init.read_text(encoding="utf-8"), count=1, flags=re.M), encoding="utf-8")
log = pathlib.Path("CHANGELOG.md")
if log.is_file():
    text = log.read_text(encoding="utf-8")
    today = datetime.date.today().isoformat()
    if "## [Unreleased]" in text and f"## [{ver}]" not in text:
        log.write_text(text.replace("## [Unreleased]", f"## [Unreleased]\n\n## [{ver}] - {today}", 1), encoding="utf-8")
PY
  git add pyproject.toml phonecluster/__init__.py
  [[ -f CHANGELOG.md ]] && git add CHANGELOG.md
  if ! key_published; then
    mkdir -p "${KEYS_DIR}"
    if [[ -n "${SSH_PUB}" ]]; then
      dest="${KEYS_DIR}/maintainer.pub"
      [[ ! -e "${dest}" ]] || die "${dest} holds a different key than your signing key.
  Replacing the release key is a deliberate step: update ${dest} in its own reviewed commit first."
      printf '%s\n' "${SSH_PUB}" > "${dest}"
    else
      dest="${KEYS_DIR}/maintainer.asc"
      [[ ! -e "${dest}" ]] || die "${dest} holds a different key than your signing key.
  Replacing the release key is a deliberate step: update ${dest} in its own reviewed commit first."
      gpg --batch --armor --export "${GPG_FPR}" > "${dest}"
    fi
    echo "Published your public release key as ${dest} (fingerprint ${KEY_FINGERPRINT})."
    git add "${dest}"
  fi
  BUMPED=1
fi

if [[ "${SKIP_TESTS}" -eq 0 ]]; then
  echo "Running the tests: ${TEST_CMD}"
  if ! bash -c "${TEST_CMD}"; then
    if [[ "${BUMPED}" -eq 1 ]]; then
      echo "The version bump is staged but not committed; undo it with: git reset --hard HEAD" >&2
    fi
    die "the tests failed; nothing was tagged."
  fi
else
  echo "Warning: --skip-tests: the release workflow still runs the full suite before publishing." >&2
fi

if [[ "${BUMPED}" -eq 1 ]]; then
  git commit --quiet -S -m "Release ${TAG}"
  echo "Committed the release ($(git rev-parse --short=12 HEAD), signed)."
fi

if [[ "${PREPARE}" -eq 1 ]]; then
  cat <<EOF

Prepared ${TAG} on branch ${BRANCH}. Next:
  git push ${REMOTE} ${BRANCH}
  Open a pull request and merge it with a MERGE COMMIT or fast-forward (never squash/rebase: that would drop the signed commit).
  Then on an up-to-date main: scripts/release.sh ${VERSION}
EOF
  exit 0
fi

key_published || die "your signing key (${KEY_FINGERPRINT}) is not in ${KEYS_DIR}/ on this commit.
  CI verifies tags with the keys published on main; add the key in a reviewed commit first."

# --- 4. Signed tag ---------------------------------------------------------------------------
ON_MAIN=1
if [[ "${HAVE_REMOTE}" -eq 1 ]] && git rev-parse -q --verify "refs/remotes/${REMOTE}/main" >/dev/null; then
  if ! git merge-base --is-ancestor HEAD "${REMOTE}/main"; then
    ON_MAIN=0
    [[ "${BRANCH}" == main ]] || die "HEAD is not on ${REMOTE}/main. Releases are tagged on main."
    git merge-base --is-ancestor "${REMOTE}/main" HEAD \
      || die "your main has diverged from ${REMOTE}/main; update it first (git pull --ff-only)."
  fi
fi

git tag -s -m "PhoneCluster ${VERSION}" "${TAG}" HEAD
signers="${TMP}/allowed_signers"
: > "${signers}"
shopt -s nullglob
for pub in "${KEYS_DIR}"/*.pub; do
  while read -r ktype kdata _; do
    [[ -n "${ktype}" && "${ktype}" != \#* ]] && printf 'phonecluster-release namespaces="git" %s %s\n' "${ktype}" "${kdata}" >> "${signers}"
  done < "${pub}"
done
if ! git -c gpg.ssh.allowedSignersFile="${signers}" -c gpg.minTrustLevel=fully tag -v "${TAG}" >"${TMP}/verify.log" 2>&1; then
  sed 's/^/  /' "${TMP}/verify.log" >&2
  git tag -d "${TAG}" >/dev/null
  die "the new tag did not verify against ${KEYS_DIR}/; it was deleted again."
fi
echo "Created ${TAG} on $(git rev-parse --short=12 HEAD), signed and verified (key ${KEY_FINGERPRINT})."

echo
echo "Next (nothing was pushed):"
if [[ "${ON_MAIN}" -eq 0 ]]; then
  echo "  git push ${REMOTE} main"
fi
echo "  git push ${REMOTE} ${TAG}"
echo
echo "The Release workflow then verifies ${TAG}, runs the tests and publishes the .deb and SHA256SUMS."
echo "Phones: pc update trust-key <${KEYS_DIR} URL> --fingerprint ${KEY_FINGERPRINT}   (once), then pc update"
