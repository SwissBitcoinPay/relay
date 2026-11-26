#!/usr/bin/env bash
# Prepares a Debian 12/13 or Ubuntu 24.04/26.04 server for the relay and (re)starts the relay from
# this copy of the repository. Run as root through sudo by deploy/deploy.sh; running it again is
# safe: every step converges to the same state, so the same command installs and updates.
#
#   sudo bash deploy/server-setup.sh --public-host relay.example.com [--age-recipient age1…]
#                                    [--release-name <name>] [--skip-dns-check]
#
# What it sets up, and nothing else:
#   - security updates installed every day, with a reboot at 04:30 when one needs it;
#   - SSH by key only, no root login (refused if the admin account has no key: no lock-out);
#   - Docker from Docker's own apt repository (signing key checked against its fingerprint);
#   - the relay and Caddy (docker-compose.yml), from a release kept in /opt/card-relay/releases;
#   - a watchdog that restarts the relay if its health check fails (watchdog.sh);
#   - with --age-recipient only: an encrypted backup of the database every night (backup.sh), and
#     one before each new release. Without it, no backup: losing the server means every phone sets
#     its channel up again;
#   - `card-relay`, a shortcut for docker compose on this project: `sudo card-relay logs relay`.
# The firewall is not set here: let in TCP 80 and 443 (and UDP 443, HTTP/3) from everywhere, and
# SSH from wherever you deploy.
set -euo pipefail
shopt -s nullglob

readonly BASE=/opt/card-relay
readonly ETC=/etc/card-relay
readonly BACKUPS=/var/backups/card-relay
readonly WRAPPER=/usr/local/sbin/card-relay
# Docker's apt signing key (docs.docker.com/engine/install), the same for Debian and Ubuntu.
readonly DOCKER_KEY_FPR=9DC858229FC7DD38854AE2D88D81803C0EBFCD88

log() { printf '\n== %s\n' "$*"; }
die() {
  printf '\nerror: %s\n' "$*" >&2
  exit 1
}

usage() {
  sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

PUBLIC_HOST=""
AGE_RECIPIENT=""
RELEASE_NAME=""
SKIP_DNS_CHECK=0
value() { (($# >= 2)) || die "$1 needs a value"; }
while (($#)); do
  case "$1" in
    --public-host) value "$@" && PUBLIC_HOST=$2 && shift ;;
    --age-recipient) value "$@" && AGE_RECIPIENT=$2 && shift ;;
    --release-name) value "$@" && RELEASE_NAME=$2 && shift ;;
    --skip-dns-check) SKIP_DNS_CHECK=1 ;;
    -h | --help) usage ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
  shift
done

# --- checks before changing anything --------------------------------------------------------------

[[ $EUID -eq 0 ]] || die "run as root (sudo bash $0 …)"
[[ -n $PUBLIC_HOST ]] || die "--public-host is required (see --help)"
# A DNS name, as the relay's own configuration accepts it (src/config.ts); checked here as well
# because the value is written into files and commands below.
[[ $PUBLIC_HOST =~ ^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$ && $PUBLIC_HOST != *..* ]] ||
  die "--public-host must be a lower-case DNS name, without scheme, port or path: $PUBLIC_HOST"
if [[ -n $AGE_RECIPIENT ]]; then
  [[ $AGE_RECIPIENT =~ ^age1[02-9ac-hj-np-z]{58}$ ]] ||
    die "--age-recipient must be an age public key (age1…, from age-keygen)"
fi
if [[ -z $RELEASE_NAME ]]; then RELEASE_NAME=$(date -u +%Y%m%d%H%M%S)-manual; fi
[[ $RELEASE_NAME =~ ^[0-9]{14}-[0-9a-z]{1,40}$ ]] || die "bad --release-name: $RELEASE_NAME"

SOURCE=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
[[ -f $SOURCE/docker-compose.yml && -f $SOURCE/Caddyfile && -f $SOURCE/deploy/backup.sh ]] ||
  die "$SOURCE is not a copy of the relay repository"
# Caddy serves both (Caddyfile, SECURITY.md); Docker would mount a missing one as an empty directory.
for file in security.txt pgp-key.txt; do
  [[ -f $SOURCE/.well-known/$file && -s $SOURCE/.well-known/$file ]] ||
    die "$SOURCE/.well-known/$file is missing or empty"
done

# shellcheck source=/dev/null
. /etc/os-release
case "$ID:$VERSION_ID" in
  debian:12 | debian:13 | ubuntu:24.04 | ubuntu:26.04) ;; # the systems this script was tested on
  *) die "unsupported system $PRETTY_NAME: use Debian 12/13 or Ubuntu 24.04/26.04" ;;
esac

# The admin account (the one sudo was called from) must log in with a key before passwords go.
ADMIN=${SUDO_USER:-}
[[ -n $ADMIN && $ADMIN != root ]] || die "run through sudo from the admin account (debian, ubuntu…)"
ADMIN_HOME=$(getent passwd "$ADMIN" | cut -d: -f6)
ssh-keygen -l -f "$ADMIN_HOME/.ssh/authorized_keys" >/dev/null 2>&1 ||
  die "no valid key in $ADMIN_HOME/.ssh/authorized_keys: SSH by key only would lock you out"

if [[ -f $ETC/relay.env ]]; then
  current_host=$(sed -n 's/^PUBLIC_HOST=//p' "$ETC/relay.env")
  [[ $current_host == "$PUBLIC_HOST" ]] ||
    die "this server already serves $current_host. Cards are programmed with that name: to change it
on purpose, edit $ETC/relay.env first, knowing every card must then be programmed again."
fi
if [[ -z $AGE_RECIPIENT && -f $ETC/backup.env ]]; then
  AGE_RECIPIENT=$(sed -n 's/^AGE_RECIPIENT=//p' "$ETC/backup.env")
fi
# Backups are on once an age key was given (kept in $ETC/backup.env); off otherwise. To turn them
# off later: delete $ETC/backup.env and run this again.
BACKUPS_ON=0
[[ -n $AGE_RECIPIENT ]] && BACKUPS_ON=1

if ((!SKIP_DNS_CHECK)); then
  # Caddy needs PUBLIC_HOST to reach this machine to get its certificate: check it before starting,
  # rather than burning the certificate authority's rate limit on a wrong DNS record.
  mapfile -t local_ips < <(ip -o addr show scope global | awk '{print $4}' | cut -d/ -f1)
  mapfile -t a_records < <(getent ahostsv4 "$PUBLIC_HOST" | awk '{print $1}' | sort -u)
  mapfile -t aaaa_records < <(getent ahostsv6 "$PUBLIC_HOST" | awk '$1 !~ /^::ffff:/ {print $1}' | sort -u)
  ((${#a_records[@]})) || die "$PUBLIC_HOST has no A record yet: point it to this server's IPv4 address"
  for ip in "${a_records[@]}" "${aaaa_records[@]}"; do
    [[ " ${local_ips[*]} " == *" $ip "* ]] ||
      die "$PUBLIC_HOST points to $ip, which is not an address of this server (${local_ips[*]}).
Fix the DNS record (an AAAA record only if this server has that IPv6 address), wait for it to
propagate, then run again. If this server sits behind NAT, use --skip-dns-check."
  done
fi

# One run at a time.
exec 9>/run/card-relay-deploy.lock
flock -n 9 || die "another deployment is running on this server: run again once it is over"

# --- system ---------------------------------------------------------------------------------------

export DEBIAN_FRONTEND=noninteractive
# Waits for the apt lock: on a fresh server, the image's own unattended-upgrades may hold it.
apt_get() {
  apt-get -q -y -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef \
    -o Dpkg::Options::=--force-confold "$@"
}

log "System packages"
apt_get update
apt_get upgrade
apt_get install ca-certificates curl gnupg iproute2 openssh-server unattended-upgrades age rclone

log "Clock"
# TLS certificates and the relay's time checks need a correct clock.
if [[ $(timedatectl show -p NTP --value 2>/dev/null || true) != yes ]]; then
  dpkg -s chrony >/dev/null 2>&1 || dpkg -s systemd-timesyncd >/dev/null 2>&1 || apt_get install systemd-timesyncd
  timedatectl set-ntp true 2>/dev/null || true
fi

log "Automatic security updates"
cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
cat >/etc/apt/apt.conf.d/52card-relay <<'EOF'
// card-relay: security updates install every day (unattended-upgrades' default origins); when one
// needs a reboot (a new kernel), it happens at 04:30 UTC, and the relay comes back with Docker.
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:30";
EOF

log "SSH: keys only, no root login"
# sshd keeps the first value it reads and Debian/Ubuntu read sshd_config.d/*.conf first, in name
# order: "10-" comes before the images' own files (50-cloud-init.conf may allow passwords).
cat >/etc/ssh/sshd_config.d/10-card-relay.conf <<EOF
# Written by card-relay's deploy/server-setup.sh.
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
EOF
if ! sshd -t; then
  rm -f /etc/ssh/sshd_config.d/10-card-relay.conf
  die "sshd refused the configuration; nothing was changed"
fi
# Read whole, then searched: `sshd -T | grep -q` fails under pipefail once sshd's answer passes
# 4 KB (grep stops at its line, sshd's next write gets SIGPIPE).
effective=$(sshd -T -C user="$ADMIN",host=localhost,addr=127.0.0.1 2>/dev/null)
if ! grep -qx 'passwordauthentication no' <<<"$effective" || ! grep -qx 'permitrootlogin no' <<<"$effective"; then
  die "sshd does not apply /etc/ssh/sshd_config.d/10-card-relay.conf (no Include line in sshd_config?)"
fi
systemctl try-reload-or-restart ssh 2>/dev/null || systemctl try-reload-or-restart sshd

log "Docker"
if ! docker compose version >/dev/null 2>&1; then
  install -m 0755 -d /etc/apt/keyrings
  key=$(mktemp)
  curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o "$key"
  gnupg_home=$(mktemp -d)
  fpr=$(GNUPGHOME=$gnupg_home gpg --show-keys --with-colons "$key" | awk -F: '$1 == "fpr" {print $10; exit}')
  rm -rf "$gnupg_home"
  [[ $fpr == "$DOCKER_KEY_FPR" ]] || die "Docker's signing key has fingerprint '$fpr', expected $DOCKER_KEY_FPR"
  install -m 0644 "$key" /etc/apt/keyrings/docker.asc
  rm -f "$key"
  cat >/etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/$ID
Suites: ${UBUNTU_CODENAME:-$VERSION_CODENAME}
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
  apt_get update
  apt_get install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
# Bounded container logs (Docker keeps them forever by default), and containers that keep running
# while the Docker daemon itself restarts (an upgrade of Docker).
daemon_json='{
  "log-driver": "local",
  "log-opts": { "max-size": "10m", "max-file": "3" },
  "live-restore": true
}'
if [[ ! -f /etc/docker/daemon.json || $(</etc/docker/daemon.json) != "$daemon_json" ]]; then
  install -d -m 0755 /etc/docker
  printf '%s\n' "$daemon_json" >/etc/docker/daemon.json
  systemctl restart docker
fi
systemctl enable --now docker >/dev/null

# --- the relay ------------------------------------------------------------------------------------

log "Configuration ($ETC)"
install -d -m 0755 "$ETC"
if [[ ! -f $ETC/relay.env ]]; then
  cat >"$ETC/relay.env" <<EOF
# The relay's settings (README, "Host your own relay"). No secret here.
# PUBLIC_HOST is written into every card: never change it without reprogramming the cards.
PUBLIC_HOST=$PUBLIC_HOST
# RATE_CHANNEL_PER_MINUTE=120
# RATE_CREATE_PER_HOUR=30
# RATE_TAP_PER_MINUTE=100
# CHANNEL_POW_BITS=0
EOF
fi
if ((!BACKUPS_ON)); then
  :
elif [[ ! -f $ETC/backup.env ]]; then
  cat >"$ETC/backup.env" <<EOF
# Nightly backups (deploy/backup.sh). AGE_RECIPIENT: the age public key the backups are encrypted
# for; its private key stays with you, off this server.
AGE_RECIPIENT=$AGE_RECIPIENT
# How many backups to keep in $BACKUPS.
BACKUP_KEEP=14
# Optional copy off this server: an rclone destination (remote:path) defined in $ETC/rclone.conf.
BACKUP_REMOTE=
EOF
else
  sed -i "s|^AGE_RECIPIENT=.*|AGE_RECIPIENT=$AGE_RECIPIENT|" "$ETC/backup.env"
fi

# Before a new release replaces a running one, when backups were already on (the backup's unit,
# from an earlier run: on a first installation there is nothing to back up yet).
backed_up=0
if ((BACKUPS_ON)) && [[ -e $BASE/current && -f /etc/systemd/system/card-relay-backup.service ]]; then
  log "Backup of the database before the release"
  backed_up=1
  # As it is before this release starts: a release may move the database's schema forward, which the
  # previous release then refuses to open (src/db.ts). The release is not changed when it fails.
  systemctl start card-relay-backup.service ||
    die "the backup failed, the release was not changed: journalctl -u card-relay-backup.service"
  backups=("$BACKUPS"/relay-*.sqlite.age)
  ((${#backups[@]})) || die "the backup wrote no file in $BACKUPS, the release was not changed"
  echo "backup: ${backups[-1]}"
fi

log "Release $RELEASE_NAME"
release=$BASE/releases/$RELEASE_NAME
install -d -m 0755 "$BASE/releases"
if [[ $SOURCE != "$release" ]]; then
  rm -rf "$release.tmp"
  cp -a "$SOURCE" "$release.tmp"
  chown -R root:root "$release.tmp"
  chmod -R go-w "$release.tmp"
  rm -rf "$release"
  mv "$release.tmp" "$release"
fi
cat >"$WRAPPER" <<EOF
#!/bin/sh
# docker compose for the card relay: sudo card-relay ps | logs relay | restart | …
exec docker compose -p card-relay --env-file $ETC/relay.env -f $BASE/current/docker-compose.yml "\$@"
EOF
chmod 0755 "$WRAPPER"
# The release running until now, if any (-e: empty when there is none, or the link is broken).
previous=$(readlink -e "$BASE/current" 2>/dev/null || true)
ln -sfn "$release" "$BASE/current.new"
mv -T "$BASE/current.new" "$BASE/current"

log "Starting the relay (image build, then Caddy and the relay)"
if ! "$WRAPPER" up -d --build --remove-orphans; then
  if [[ -n $previous && -d $previous && $previous != "$release" ]]; then
    ln -sfn "$previous" "$BASE/current.new" && mv -T "$BASE/current.new" "$BASE/current"
    "$WRAPPER" up -d --remove-orphans || true
    die "the new release did not start; back to $(basename "$previous")"
  fi
  die "the relay did not start"
fi

status=""
for _ in $(seq 60); do
  id=$("$WRAPPER" ps -q relay || true)
  status=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$id" 2>/dev/null || true)
  [[ $status == healthy ]] && break
  sleep 3
done
[[ $status == healthy ]] || die "the relay is not healthy after 3 minutes: sudo card-relay logs relay"

# Caddy reads /opt/card-relay/current/Caddyfile, .well-known/security.txt and pgp-key.txt through
# bind mounts, which keep the files they found when the container started: `up` does not recreate
# Caddy for a new release, so a changed file would not apply. Compared with what Caddy actually
# sees, and recreated only when they differ (the HTTPS check below then runs on the new
# configuration).
if ! "$WRAPPER" exec -T caddy cat /etc/caddy/Caddyfile | cmp -s - "$release/Caddyfile" ||
  ! "$WRAPPER" exec -T caddy cat /srv/.well-known/security.txt |
  cmp -s - "$release/.well-known/security.txt" ||
  ! "$WRAPPER" exec -T caddy cat /srv/.well-known/pgp-key.txt |
  cmp -s - "$release/.well-known/pgp-key.txt"; then
  log "Caddyfile, security.txt or pgp-key.txt changed: recreating Caddy"
  "$WRAPPER" up -d --no-deps --force-recreate caddy
fi

log "HTTPS on $PUBLIC_HOST (Caddy obtains the certificate on first start)"
info=""
for _ in $(seq 36); do
  # Straight to this machine's port 443 (--resolve), never through a proxy the environment may set.
  info=$(curl -fsS --noproxy '*' --max-time 10 --resolve "$PUBLIC_HOST:443:127.0.0.1" \
    "https://$PUBLIC_HOST/v1/info" 2>/dev/null) && break
  info=""
  sleep 5
done
[[ $info == *'"protocol":2'* ]] ||
  die "no answer on https://$PUBLIC_HOST after 3 minutes: sudo card-relay logs caddy"
echo "$info"
# The security contact, as this release has it.
security_txt=$(curl -fsS --noproxy '*' --max-time 10 --resolve "$PUBLIC_HOST:443:127.0.0.1" \
  "https://$PUBLIC_HOST/.well-known/security.txt") || security_txt=""
[[ $security_txt == "$(cat "$release/.well-known/security.txt")" ]] ||
  die "https://$PUBLIC_HOST/.well-known/security.txt is not this release's: sudo card-relay logs caddy"

log "Watchdog$( ((BACKUPS_ON)) && echo ' and nightly backup')"
cat >/etc/systemd/system/card-relay-watchdog.service <<EOF
[Unit]
Description=Restart the card relay if its health check fails
Requires=docker.service
After=docker.service

[Service]
Type=oneshot
ExecStart=$BASE/current/deploy/watchdog.sh
EOF
cat >/etc/systemd/system/card-relay-watchdog.timer <<'EOF'
[Unit]
Description=Check the card relay's health every minute

[Timer]
OnBootSec=5min
OnUnitActiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
EOF
if ((BACKUPS_ON)); then
  install -d -m 0700 "$BACKUPS"
  cat >/etc/systemd/system/card-relay-backup.service <<EOF
[Unit]
Description=Encrypted backup of the card relay database
Requires=docker.service
After=docker.service

[Service]
Type=oneshot
ExecStart=$BASE/current/deploy/backup.sh
EOF
  cat >/etc/systemd/system/card-relay-backup.timer <<'EOF'
[Unit]
Description=Nightly backup of the card relay database

[Timer]
OnCalendar=*-*-* 03:15:00 UTC
RandomizedDelaySec=30m
Persistent=true

[Install]
WantedBy=timers.target
EOF
else
  # Off, or turned off since the last run.
  systemctl disable --now card-relay-backup.timer >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/card-relay-backup.timer /etc/systemd/system/card-relay-backup.service
fi
systemctl daemon-reload
systemctl enable --now card-relay-watchdog.timer >/dev/null
if ((BACKUPS_ON)); then
  systemctl enable --now card-relay-backup.timer >/dev/null
fi
if ((BACKUPS_ON && !backed_up)); then
  # A first backup now: proves the whole chain (database copy, encryption, optional upload) works.
  # (Made already before the release, when one was running.)
  systemctl start card-relay-backup.service ||
    die "the backup failed: journalctl -u card-relay-backup.service"
  backups=("$BACKUPS"/relay-*.sqlite.age)
  ((${#backups[@]})) || die "the backup wrote no file in $BACKUPS"
  echo "backup: ${backups[-1]}"
fi

log "Cleaning up"
# Keep the current release and the two before it (a quick way back), and drop unused images.
# Release names start with their UTC time: sorting them sorts by age.
mapfile -t old < <(find "$BASE/releases" -mindepth 1 -maxdepth 1 -type d ! -name '*.tmp' -printf '%f\n' |
  sort -r | grep -vxF "$RELEASE_NAME" | tail -n +3 | sed "s:^:$BASE/releases/:")
((${#old[@]})) && rm -rf -- "${old[@]}"
docker image prune -f >/dev/null

cat <<EOF

The relay is running: https://$PUBLIC_HOST/v1/info -> $info
  release        $release
  settings       $ETC/relay.env$( ((BACKUPS_ON)) && echo ", $ETC/backup.env")
  backups        $( ((BACKUPS_ON)) && echo "$BACKUPS (nightly, encrypted for $AGE_RECIPIENT)" || echo "none (no --age-recipient)")
  commands       sudo card-relay ps | logs relay | logs caddy
                 systemctl list-timers 'card-relay-*'
EOF
