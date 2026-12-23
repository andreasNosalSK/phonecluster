#!/usr/bin/env bash
# build_deb.sh — Build an Architecture:all Debian package `dist/phonecluster_<ver>_all.deb`
# and `dist/SHA256SUMS` with zero CI-held signing keys and a strictly non-networked,
# non-destructive postinst script.
set -euo pipefail
umask 022

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${REPO_ROOT}/dist"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)
      [[ $# -ge 2 ]] || { echo "Error: --out-dir requires a path" >&2; exit 2; }
      OUT_DIR="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: ./scripts/build_deb.sh [--out-dir <dir>]"
      exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

VERSION="$(python3 - "${REPO_ROOT}" <<'PY'
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
pyp = (root / "pyproject.toml").read_text(encoding="utf-8")
m1 = re.search(r'^version\s*=\s*"([^"]+)"', pyp, re.M)
if not m1:
    raise SystemExit("Could not read version from pyproject.toml")
ver = m1.group(1)
init_txt = (root / "phonecluster" / "__init__.py").read_text(encoding="utf-8")
m2 = re.search(r'^__version__\s*=\s*"([^"]+)"', init_txt, re.M)
if not m2 or m2.group(1) != ver:
    raise SystemExit(f"Version mismatch between pyproject.toml ({ver}) and phonecluster/__init__.py")
if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", ver):
    raise SystemExit(f"Unsupported Debian version format: {ver}")
print(ver)
PY
)"

mkdir -p "${OUT_DIR}"
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/phonecluster-deb.XXXXXX")"
trap 'rm -rf -- "${STAGE_DIR}"' EXIT

PKG_ROOT="${STAGE_DIR}/pkg"
mkdir -p "${PKG_ROOT}/DEBIAN" "${PKG_ROOT}/opt/phonecluster" "${PKG_ROOT}/usr/local/bin"

# Copy ONLY code-allowlisted files (never user configs, apps/custom/, keys, or git metadata)
python3 - "${REPO_ROOT}" "${PKG_ROOT}/opt/phonecluster" <<'PY'
import pathlib, shutil, sys
src = pathlib.Path(sys.argv[1]).resolve()
dst = pathlib.Path(sys.argv[2]).resolve()
sys.path.insert(0, str(src))
from phonecluster.state_vault import collect_code_only_files

files = collect_code_only_files(src)
for rel, src_path in sorted(files.items()):
    out = dst / rel
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(src_path.read_bytes())
    mode = 0o755 if (rel in {"phonecluster_cli.py", "scripts/phonecluster-usb-recover.py"} or rel.endswith(".sh")) else 0o644
    out.chmod(mode)
for d in [dst, *sorted(p for p in dst.rglob("*") if p.is_dir())]:
    d.chmod(0o755)
PY
chmod 0755 "${PKG_ROOT}" "${PKG_ROOT}/DEBIAN" "${PKG_ROOT}/opt" "${PKG_ROOT}/opt/phonecluster" "${PKG_ROOT}/usr" "${PKG_ROOT}/usr/local" "${PKG_ROOT}/usr/local/bin"

cat > "${PKG_ROOT}/usr/local/bin/pc" <<'EOF'
#!/usr/bin/env bash
exec python3 /opt/phonecluster/phonecluster_cli.py "$@"
EOF
chmod 0755 "${PKG_ROOT}/usr/local/bin/pc"

INSTALLED_KB="$(du -sk "${PKG_ROOT}/opt" "${PKG_ROOT}/usr" | awk '{s+=$1} END {print s+0}')"

cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: phonecluster
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: all
Installed-Size: ${INSTALLED_KB}
Maintainer: PhoneCluster Maintainers <maintainers@phonecluster.local>
Depends: python3 (>= 3.9), git, openssh-client
Homepage: https://github.com/andreasNosalSK/phonecluster
Description: Zero-dependency Master-Worker phone cluster platform
 PhoneCluster turns recycled Android, LineageOS, Ubuntu Touch, and Debian
 devices into a thermally protected, pinned-TLS local compute and app cluster
 with zero external Python pip dependencies.
EOF
chmod 0644 "${PKG_ROOT}/DEBIAN/control"

# Strictly non-networked, non-destructive postinst (never runs curl/pip/git or alters user state)
cat > "${PKG_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
# The user running pc cannot write here, so without this Python compiles the code again for every command.
python3 -m compileall -q /opt/phonecluster/phonecluster >/dev/null 2>&1 || true
chmod 0755 /usr/local/bin/pc /opt/phonecluster/phonecluster_cli.py /opt/phonecluster/scripts/phonecluster-usb-recover.py 2>/dev/null || true
echo "PhoneCluster installed into /opt/phonecluster (CLI wrapper: /usr/local/bin/pc)."
echo "Existing configs, custom profiles, and backups were preserved untouched."
exit 0
EOF
cat > "${PKG_ROOT}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
rm -rf /opt/phonecluster/phonecluster/__pycache__
exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postinst" "${PKG_ROOT}/DEBIAN/prerm"

DEB_NAME="phonecluster_${VERSION}_all.deb"
DEB_PATH="${OUT_DIR}/${DEB_NAME}"

if command -v dpkg-deb >/dev/null 2>&1; then
  # xz explicitly: Ubuntu's dpkg-deb defaults to zstd, which dpkg before 1.21.18 (Debian 11, older
  # Ubuntu Touch images) cannot unpack, so a package built on an Ubuntu CI runner would not install there.
  dpkg-deb -Zxz --root-owner-group --build "${PKG_ROOT}" "${DEB_PATH}" >/dev/null
else
  # Pure Python stdlib Debian .deb (ar archive: debian-binary + control.tar.gz + data.tar.gz)
  python3 - "${PKG_ROOT}" "${DEB_PATH}" <<'PY'
import io, os, pathlib, tarfile, time, sys

pkg_root = pathlib.Path(sys.argv[1]).resolve()
deb_path = pathlib.Path(sys.argv[2]).resolve()
mtime = int(time.time())

def _make_tar_gz(base_dir: pathlib.Path, *, include_debian: bool) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for p in sorted(base_dir.rglob("*")):
            rel = p.relative_to(base_dir).as_posix()
            is_deb = (rel == "DEBIAN" or rel.startswith("DEBIAN/"))
            if include_debian != is_deb:
                continue
            if include_debian and rel == "DEBIAN":
                continue
            arc = "./" + (rel[len("DEBIAN/"):] if include_debian else rel)
            ti = tf.gettarinfo(str(p), arcname=arc)
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = mtime
            if p.is_file():
                with p.open("rb") as fh:
                    tf.addfile(ti, fh)
            elif p.is_dir():
                ti.mode = 0o755
                tf.addfile(ti)
    return buf.getvalue()

def _ar_member(name: str, data: bytes) -> bytes:
    hdr = f"{name:<16}{mtime:<12}0     0     100644  {len(data):<10}`\n".encode("ascii")
    assert len(hdr) == 60
    pad = b"\n" if (len(data) % 2 == 1) else b""
    return hdr + data + pad

debian_bin = b"2.0\n"
control_tgz = _make_tar_gz(pkg_root, include_debian=True)
data_tgz = _make_tar_gz(pkg_root, include_debian=False)

with deb_path.open("wb") as out:
    out.write(b"!<arch>\n")
    out.write(_ar_member("debian-binary", debian_bin))
    out.write(_ar_member("control.tar.gz", control_tgz))
    out.write(_ar_member("data.tar.gz", data_tgz))
PY
fi

python3 - "${OUT_DIR}" "${DEB_NAME}" <<'PY'
import hashlib, pathlib, sys
out_dir = pathlib.Path(sys.argv[1])
deb_name = sys.argv[2]
data = (out_dir / deb_name).read_bytes()
digest = hashlib.sha256(data).hexdigest()
(out_dir / "SHA256SUMS").write_text(f"{digest}  {deb_name}\n", encoding="utf-8")
print(f"Built {out_dir / deb_name} ({len(data)} bytes) sha256={digest}")
PY
