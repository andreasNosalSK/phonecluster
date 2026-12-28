#!/bin/sh
# kanboard_start.sh: start Kanboard without its public login admin / admin.
#
# Usage: sh kanboard_start.sh <image entrypoint...>     e.g. sh kanboard_start.sh /usr/local/bin/entrypoint.sh
#
# A new Kanboard database always starts with the user admin and the password admin. This launcher makes
# the first database itself, in a folder of its own, gives admin the generated KANBOARD_ADMIN_PASSWORD
# (`pc apps credentials kanboard`) and only then moves it into the data folder. So no start, not even an
# interrupted one, leaves a database with the public login. An existing database is never changed.
set -eu

APP="${KANBOARD_APP_DIR:-/var/www/app}"

fail() {
  echo "Error: $*" >&2
  exit 1
}

[ "$#" -ge 1 ] || fail "usage: kanboard_start.sh <image entrypoint...>"

if [ ! -e "${APP}/data/db.sqlite" ]; then
  case "${KANBOARD_ADMIN_PASSWORD:-}" in
    ""|"{{"*) fail "KANBOARD_ADMIN_PASSWORD is not set; refusing to start Kanboard with the public login admin / admin." ;;
  esac
  new="${APP}/data/.phonecluster-new"
  rm -rf "${new}"
  mkdir -p "${new}"
  (cd "${APP}" && DATA_DIR="${new}" ./cli db:migrate) || fail "Kanboard could not create its database."
  # The password travels in the environment, never as an argument
  # shellcheck disable=SC2016
  php -r '
    $db = new PDO("sqlite:" . $argv[1]);
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $set = $db->prepare("UPDATE users SET password = ? WHERE username = ?");
    $set->execute([password_hash(getenv("KANBOARD_ADMIN_PASSWORD"), PASSWORD_BCRYPT), "admin"]);
    exit($set->rowCount() === 1 ? 0 : 1);
  ' "${new}/db.sqlite" || fail "Kanboard's admin did not get the generated password."
  mv "${new}/db.sqlite" "${APP}/data/db.sqlite"
  rm -rf "${new}"
  echo "phonecluster: created Kanboard's database, admin has the generated password"
fi
exec "$@"
