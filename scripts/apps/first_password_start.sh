#!/bin/sh
# first_password_start.sh: start an app that would create the same public login in every new installation.
#
# Usage: sh first_password_start.sh <file> <text> <replacement> <image entrypoint...>
#
# Some apps have the password of their first user written in their own code and offer no setting for it.
# This launcher replaces <text>, which holds that password, by an expression that reads the generated
# FIRST_PASSWORD (`pc apps credentials <app>`), then starts the image as usual. The code only runs when
# the app makes a new database, so an existing one keeps its users. It refuses to start when the text is
# not there, because the app would then come up with the public login again.
set -eu

fail() {
  echo "Error: $*" >&2
  exit 1
}

[ "$#" -ge 4 ] || fail "usage: first_password_start.sh <file> <text> <replacement> <image entrypoint...>"
file="$1" text="$2" new="$3"
shift 3
case "${FIRST_PASSWORD:-}" in
  ""|"{{"*) fail "FIRST_PASSWORD is not set; refusing to start with a public login." ;;
esac
[ -f "${file}" ] || fail "${file} is missing; refusing to start with a public login."
if ! grep -qF -- "${new}" "${file}"; then
  grep -qF -- "${text}" "${file}" || fail "the first password is not in ${file} any more; refusing to start with a public login."
  # awk instead of sed: both texts are used as they are, without special characters
  OLD="${text}" NEW="${new}" awk '
    { while ((at = index($0, ENVIRON["OLD"])) > 0) {
        printf "%s%s", substr($0, 1, at - 1), ENVIRON["NEW"]; $0 = substr($0, at + length(ENVIRON["OLD"])) }
      print }' "${file}" > "${file}.phonecluster"
  cat "${file}.phonecluster" > "${file}"
  rm -f "${file}.phonecluster"
  echo "phonecluster: a new installation gets the generated password"
fi
exec "$@"
