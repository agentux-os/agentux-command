#!/bin/sh
# Node revocations, kept off the host so that a restore can re-apply them
# (agentux ADR 0031): restoring a backup brings back the database's past,
# with the nodes revoked since active again.
#
#   deploy/scripts/revocations.sh export >revocations.jsonl
#   deploy/scripts/revocations.sh apply <file>...
#
# export prints every revoked node, one JSON object per line:
#   {"nodeId": …, "organizationId": …, "enrolledAt": …, "revokedAt": …}
# backup-offsite.sh uploads it with each snapshot.
#
# apply revokes again, in the database as it is now, each node of the files
# that is not revoked there. It also takes the `node.revoked` events the
# event sink received (one JSON event per line). A revocation applies to
# the node's enrollment it was made for, or an older one: a node id enrolled
# again after it is left alone. Run it with Command stopped, after
# restore.sh (which runs it itself), then start Command.
#
# ENGINE, PG_CONTAINER, PG_DATABASE and PG_USER as for backup.sh.
set -eu

engine=${ENGINE:-podman}
container=${PG_CONTAINER:-agentux-command-postgres}
database=${PG_DATABASE:-agentux}
user=${PG_USER:-agentux}

psql_in() {
    "$engine" exec -i "$container" psql --quiet --no-psqlrc --no-align --tuples-only \
        -v ON_ERROR_STOP=1 --username "$user" --dbname "$database" "$@"
}

case "${1:-}" in
    export)
        psql_in --command "SELECT jsonb_build_object(
                'nodeId', node_id, 'organizationId', organization_id,
                'enrolledAt', enrolled_at, 'revokedAt', revoked_at)
            FROM node_credentials WHERE revoked_at IS NOT NULL
            ORDER BY revoked_at, node_id"
        ;;
    apply)
        shift
        [ "$#" -gt 0 ] || { echo "usage: revocations.sh apply <file>..." >&2; exit 2; }
        for file in "$@"; do
            [ -r "$file" ] || { echo "revocations.sh: cannot read $file" >&2; exit 1; }
        done
        # The lines go in as data (COPY, with delimiter and quote characters
        # no JSON line holds), never as SQL.
        applied=$({
            printf '%s\n' \
                "CREATE TEMP TABLE revocation_lines (line text);" \
                "COPY revocation_lines FROM STDIN WITH (FORMAT csv, DELIMITER E'\\x1f', QUOTE E'\\x1e');"
            cat "$@" | tr -d '\036\037\r' | grep -v '^[[:space:]]*$' || true
            printf '%s\n' '\.' \
                "WITH lines AS (
                    SELECT line::jsonb AS j FROM revocation_lines
                ), revocations AS (
                    SELECT CASE WHEN j->>'eventType' = 'node.revoked' THEN j->'data'->>'nodeId' ELSE j->>'nodeId' END AS node_id,
                           (CASE WHEN j->>'eventType' = 'node.revoked' THEN j->>'occurredAt' ELSE j->>'revokedAt' END)::timestamptz AS revoked_at,
                           (j->>'enrolledAt')::timestamptz AS enrolled_at
                    FROM lines
                    WHERE (j->>'eventType' = 'node.revoked') OR (j ? 'nodeId' AND j ? 'revokedAt' AND NOT j ? 'eventType')
                ), latest AS (
                    SELECT DISTINCT ON (node_id) node_id, revoked_at, enrolled_at
                    FROM revocations WHERE node_id IS NOT NULL AND revoked_at IS NOT NULL
                    ORDER BY node_id, revoked_at DESC
                ), changed AS (
                    UPDATE node_credentials n SET revoked_at = latest.revoked_at
                    FROM latest
                    WHERE n.node_id = latest.node_id AND n.revoked_at IS NULL
                      AND n.enrolled_at <= latest.revoked_at
                      AND n.enrolled_at <= COALESCE(latest.enrolled_at, latest.revoked_at)
                    RETURNING n.node_id
                )
                SELECT count(*) FROM changed;"
        } | psql_in --single-transaction)
        echo "re-applied $applied node revocation(s)"
        ;;
    *)
        echo "usage: revocations.sh export | apply <file>..." >&2
        exit 2
        ;;
esac
