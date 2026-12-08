#!/bin/sh
# Restores a backup from deploy/scripts/backup.sh into Command's database,
# replacing what is there. Stop Command first (systemctl stop
# agentux-command), then start it and run `agentux-command check`.
#
#   deploy/scripts/restore.sh --yes /var/lib/agentux/command/backups/agentux-command-<time>.dump
#
# ENGINE, PG_CONTAINER, PG_DATABASE and PG_USER as for backup.sh.
set -eu

if [ "${1:-}" != "--yes" ] || [ -z "${2:-}" ]; then
    echo "usage: restore.sh --yes <dump>   (replaces the database's contents)" >&2
    exit 2
fi
dump=$2
engine=${ENGINE:-podman}
container=${PG_CONTAINER:-agentux-command-postgres}
database=${PG_DATABASE:-agentux}
user=${PG_USER:-agentux}

if [ -f "$dump.sha256" ]; then
    (cd "$(dirname "$dump")" && sha256sum --check --quiet "$(basename "$dump").sha256")
else
    echo "restore.sh: no $dump.sha256; the dump's integrity is not checked" >&2
fi
# One transaction: the schema is emptied and the dump applied, or nothing
# changes. (pg_restore --clean cannot drop the event log's partitions'
# inherited keys, so it fails on a database that has them.) The dump is
# turned into SQL first, so a damaged dump changes nothing either.
"$engine" exec -i "$container" sh -euc '
    export PGDATABASE=$1 PGUSER=$2
    sql=$(mktemp)
    trap "rm -f \"\$sql\"" EXIT
    { echo "DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;"
      pg_restore --no-owner --file=-; } >"$sql"
    psql --quiet --no-psqlrc --single-transaction -v ON_ERROR_STOP=1 --file="$sql" >/dev/null' restore "$database" "$user" <"$dump"
echo "restored $dump into $database; start Command and run: agentux-command check"
