#!/bin/sh
# Restores a backup from deploy/scripts/backup.sh into Command's database,
# replacing what is there. Stop Command first (systemctl stop
# agentux-command), then start it and run `agentux-command check`.
#
#   deploy/scripts/restore.sh --yes /var/lib/agentux/command/backups/agentux-command-<time>.dump [revocations]...
#
# Node revocations made since the backup are re-applied (agentux ADR 0031):
# those of the database being replaced, read before it is, and those of the
# files given after the dump: the revocations file of the latest off-site
# snapshot, and the `node.revoked` events the event sink received
# (revocations.sh).
#
# ENGINE, PG_CONTAINER, PG_DATABASE and PG_USER as for backup.sh.
set -eu

if [ "${1:-}" != "--yes" ] || [ -z "${2:-}" ]; then
    echo "usage: restore.sh --yes <dump> [revocations]...   (replaces the database's contents)" >&2
    exit 2
fi
dump=$2
shift 2
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
for file in "$@"; do
    [ -r "$file" ] || { echo "restore.sh: cannot read $file" >&2; exit 1; }
done
engine=${ENGINE:-podman}
container=${PG_CONTAINER:-agentux-command-postgres}
database=${PG_DATABASE:-agentux}
user=${PG_USER:-agentux}

if [ -f "$dump.sha256" ]; then
    (cd "$(dirname "$dump")" && sha256sum --check --quiet "$(basename "$dump").sha256")
else
    echo "restore.sh: no $dump.sha256; the dump's integrity is not checked" >&2
fi
# The revocations of the database being replaced, if it has any.
replaced=$(mktemp)
trap 'rm -f "$replaced"' EXIT
if ! "$here/revocations.sh" export >"$replaced" 2>/dev/null; then
    echo "restore.sh: the database being replaced has no node revocations to keep" >&2
    : >"$replaced"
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
"$here/revocations.sh" apply "$replaced" "$@"
echo "restored $dump into $database; start Command and run: agentux-command check"
