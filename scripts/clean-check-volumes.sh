#!/usr/bin/env bash
# Cleans up leftovers from interrupted or older check runs without touching a check that is still
# running on this machine: containers named roxipam-<check>-<pid> whose script process is gone (with
# their volumes), then dangling anonymous Docker volumes (not attached to any container), oldest
# first, after a grace period and up to a per-run limit. Named volumes and volumes still referenced
# by any container (running or stopped) are never removed.
#
#   scripts/clean-check-volumes.sh [--dry-run]
#
# CHECK_VOLUME_MIN_AGE overrides the grace period in seconds (default 60, for anonymous volumes).
# CHECK_VOLUME_MAX overrides the most anonymous volumes removed in one run (default 200).
set -euo pipefail

dry_run=0
case "${1:-}" in
    --dry-run) dry_run=1 ;;
    "") ;;
    *) echo "usage: $0 [--dry-run]" >&2; exit 2 ;;
esac

min_age="${CHECK_VOLUME_MIN_AGE:-60}"
max_volumes="${CHECK_VOLUME_MAX:-200}"
case "$min_age" in ''|*[!0-9]*) echo "CHECK_VOLUME_MIN_AGE must be a number of seconds" >&2; exit 2 ;; esac
case "$max_volumes" in ''|*[!0-9]*) echo "CHECK_VOLUME_MAX must be a number" >&2; exit 2 ;; esac

if ! command -v docker >/dev/null 2>&1; then
    echo "docker is not installed" >&2
    exit 1
fi
if ! docker info >/dev/null 2>&1; then
    echo "Docker daemon is not reachable" >&2
    exit 1
fi

containers=0
while read -r id name; do
    [ -n "${id:-}" ] || continue
    name="${name#/}"
    [[ "$name" =~ ^roxipam-[a-z0-9-]+-([0-9]+)$ ]] || continue
    if kill -0 "${BASH_REMATCH[1]}" 2>/dev/null; then
        continue
    fi
    if [ "$dry_run" = "1" ]; then
        echo "would remove stale container $name ($id)"
    else
        docker rm -fv "$id" >/dev/null 2>&1 || true
    fi
    containers=$((containers + 1))
done < <(docker ps -a --format '{{.ID}} {{.Names}}')

now="$(date +%s)"
volumes=0
recent=0
over_limit=0
while read -r created_ts name; do
    [ -n "${name:-}" ] || continue
    age=$((now - created_ts))
    if [ "$age" -lt "$min_age" ]; then
        recent=$((recent + 1))
        continue
    fi
    if [ "$volumes" -ge "$max_volumes" ]; then
        over_limit=$((over_limit + 1))
        continue
    fi
    if [ "$dry_run" = "1" ]; then
        echo "would remove anonymous volume $name (age ${age}s)"
    else
        docker volume rm "$name" >/dev/null 2>&1 || true
    fi
    volumes=$((volumes + 1))
done < <(
    docker volume ls -q --filter dangling=true | while read -r name; do
        [[ "$name" =~ ^[0-9a-f]{64}$ ]] || continue
        info="$(docker volume inspect --format '{{.CreatedAt}} {{json .Labels}}' "$name" 2>/dev/null || true)"
        read -r created labels <<< "$info"
        [ -n "${created:-}" ] || continue
        [[ "$labels" == *'"com.docker.volume.anonymous"'* ]] || continue
        ts="$(date -u -d "$created" +%s 2>/dev/null || echo 0)"
        printf '%s %s\n' "$ts" "$name"
    done | sort -n
)

if [ "$dry_run" = "1" ]; then
    echo "Dry run: would remove $containers stale container(s) and $volumes dangling anonymous volume(s); $recent younger than ${min_age}s, $over_limit over the ${max_volumes}-per-run limit."
else
    echo "Removed $containers stale container(s) and $volumes dangling anonymous volume(s); $recent younger than ${min_age}s, $over_limit over the ${max_volumes}-per-run limit."
fi
if [ "$over_limit" -gt 0 ]; then
    echo "Run again to remove the remaining $over_limit."
fi
