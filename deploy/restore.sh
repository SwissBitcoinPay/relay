#!/usr/bin/env bash
# Puts a backup back in place of the relay database. Decrypt the backup on your own machine (the age
# private key never goes on the server), copy it to the server, then:
#
#   age -d -i <your age key file> relay-….sqlite.age > relay.sqlite      (your machine)
#   scp relay.sqlite <admin>@<server>:                                    (your machine)
#   sudo /opt/card-relay/current/deploy/restore.sh ~/relay.sqlite         (the server)
#
# The relay is stopped meanwhile (taps fail for a few seconds). The database it replaces is kept
# beside it as relay.sqlite.before-restore-<time>.
set -euo pipefail

die() {
  echo "error: $*" >&2
  exit 1
}
[[ $EUID -eq 0 ]] || die "run as root (sudo)"
file=${1:-}
[[ -n $file && -f $file ]] || die "usage: restore.sh <relay.sqlite>"
[[ $(head -c 15 "$file") == "SQLite format 3" ]] || die "$file is not an SQLite database (still encrypted?)"
file=$(readlink -f "$file")
stamp=$(date -u +%Y%m%dT%H%M%SZ)

# Readable by the relay's user inside the container, whatever the copied file's own mode.
tmp=$(mktemp -d)
install -m 0644 "$file" "$tmp/restore.sqlite"

relay=/usr/local/sbin/card-relay
"$relay" stop relay
# Whatever happens from here, the relay is started again.
trap '"$relay" start relay; rm -rf "$tmp"' EXIT
# A one-off container of the relay's service: same volume, same user (node, who owns /data), same
# missing capabilities. The old database moves aside with its WAL files, which must not be replayed
# onto the restored one.
"$relay" run --rm --no-deps --entrypoint sh -v "$tmp/restore.sqlite:/restore.sqlite:ro" relay -c "
  set -e
  cd /data
  for f in relay.sqlite relay.sqlite-wal relay.sqlite-shm; do
    if [ -f \$f ]; then mv \$f \$(echo \$f | sed 's/^relay.sqlite/relay.sqlite.before-restore-$stamp/'); fi
  done
  cp /restore.sqlite relay.sqlite
  chmod 0600 relay.sqlite"
echo "restored from $file; previous database kept as /data/relay.sqlite.before-restore-$stamp"
echo "$file is the database in clear: delete it once the relay works (rm $file)"
