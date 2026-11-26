#!/usr/bin/env bash
# Nightly (card-relay-backup.timer): a consistent copy of the relay database, encrypted for
# AGE_RECIPIENT, so that only the holder of the matching age private key can read it. Kept in
# /var/backups/card-relay (the newest BACKUP_KEEP) and, when BACKUP_REMOTE is set, copied off the
# server with rclone (destination defined in /etc/card-relay/rclone.conf).
# The database is never written in clear outside the relay's own volume.
#
# Restore, on your machine: age -d -i <your age key file> relay-….sqlite.age > relay.sqlite
# then on the server: sudo card-relay stop relay
#                     sudo card-relay cp relay.sqlite relay:/data/relay.sqlite
#                     sudo card-relay start relay
set -euo pipefail
shopt -s nullglob

# shellcheck source=/dev/null
. /etc/card-relay/backup.env
: "${AGE_RECIPIENT:?AGE_RECIPIENT is not set in /etc/card-relay/backup.env}"
keep=${BACKUP_KEEP:-14}
[[ $keep =~ ^[1-9][0-9]*$ ]] || { echo "BACKUP_KEEP must be a positive integer" >&2; exit 1; }

dir=/var/backups/card-relay
install -d -m 0700 "$dir"
name=relay-$(date -u +%Y%m%dT%H%M%SZ).sqlite.age
part=$dir/.$name.part
relay() { /usr/local/sbin/card-relay exec -T relay "$@"; }
cleanup() {
  rm -f "$part"
  relay rm -f /data/backup.sqlite 2>/dev/null || true
}
trap cleanup EXIT

# VACUUM INTO writes a consistent copy while the relay keeps running; it refuses an existing file.
relay rm -f /data/backup.sqlite
relay node -e "new (require('node:sqlite').DatabaseSync)('/data/relay.sqlite').exec(\"VACUUM INTO '/data/backup.sqlite'\")"
relay cat /data/backup.sqlite | age -r "$AGE_RECIPIENT" -o "$part"
chmod 0600 "$part"
mv "$part" "$dir/$name"

all=("$dir"/relay-*.sqlite.age)
if ((${#all[@]} > keep)); then rm -f -- "${all[@]:0:${#all[@]}-keep}"; fi

if [[ -n ${BACKUP_REMOTE:-} ]]; then
  rclone --config /etc/card-relay/rclone.conf copyto "$dir/$name" "$BACKUP_REMOTE/$name"
fi
echo "backup written: $dir/$name${BACKUP_REMOTE:+ (and copied to $BACKUP_REMOTE)}"
