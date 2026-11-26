#!/usr/bin/env bash
# Every minute (card-relay-watchdog.timer): restarts the relay when Docker reports its health check
# failing. Docker restarts a container that exits, not one that is still running but stuck.
# A relay stopped on purpose (sudo card-relay stop relay) is left alone.
set -euo pipefail

id=$(/usr/local/sbin/card-relay ps -q relay 2>/dev/null || true)
[[ -n $id ]] || exit 0
health=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$id" 2>/dev/null || true)
[[ $health == unhealthy ]] || exit 0
echo "relay unhealthy: restarting it"
/usr/local/sbin/card-relay restart relay
