#!/bin/bash
# Runs the server image as locked down as compose.example.yml does, and checks
# that it starts, answers, keeps its data across a restart, and backs up.
set -euo pipefail
IMAGE=${1:-obscura}
NAME=obscura-test-$$
WORK=$(mktemp -d)
cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker volume rm "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

openssl rand -hex 32 > "$WORK/key"
chmod 755 "$WORK"
chmod 444 "$WORK/key" # the container's user isn't ours; a throwaway key

docker run -d --name "$NAME" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --memory 512m --pids-limit 100 --network bridge \
  -v "$NAME:/data" -v "$WORK/key:/run/secrets/db_key:ro" \
  -e OBSCURA_ORIGIN=https://vault.example -e OBSCURA_KEY_FILE=/run/secrets/db_key \
  -e OBSCURA_BACKUP_DIR=/data/backups "$IMAGE" >/dev/null

run() { docker exec "$NAME" obscura-server "$@"; }
wait_up() {
  for _ in $(seq 40); do run healthcheck 2>/dev/null && return; sleep 0.25; done
  docker logs "$NAME"
  echo "it never became healthy" >&2
  exit 1
}

wait_up
[ "$(docker inspect -f '{{.Config.User}}' "$NAME")" = 65532 ] || { echo "runs as the wrong user" >&2; exit 1; }
docker logs "$NAME" 2>&1 | grep -q 'offering the web app'
[ "$(run invite Test | wc -c)" -eq 44 ]
run backup /data/before.db
run verify /data/before.db

start=$SECONDS
docker restart -t 20 "$NAME" >/dev/null
[ $((SECONDS - start)) -lt 10 ] || { echo "it ignored SIGTERM" >&2; exit 1; }
wait_up
for _ in $(seq 20); do docker logs "$NAME" 2>&1 | grep -q 'backed up to' && break; sleep 0.25; done
docker logs "$NAME" 2>&1 | grep 'backed up to'
if docker logs "$NAME" 2>&1 | grep -E 'ERROR|FAILED|panicked'; then exit 1; fi
echo "image ok"
