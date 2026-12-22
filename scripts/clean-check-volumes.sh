#!/usr/bin/env bash
# Cleans up leftovers from interrupted ROXIPAM checks without touching anything else on the Docker
# host. Only resources a check positively labels are handled:
#  - containers with label roxipam.check=1 whose script process (the pid and pidns labels match
#    this process's PID namespace and /proc has no such process) is gone, together with the
#    labelled data volumes they mount;
#  - dangling volumes labelled roxipam.check=1, oldest first, after a grace period and up to a
#    per-run limit.
# A container whose process exists (or cannot be checked) is left alone, as are volumes still
# referenced by any container, named volumes without the label, and every other project.
#
# The explicit --legacy-anonymous flag also removes dangling Docker anonymous volumes (not
# referenced by any container) after the same grace period and limit. Those cannot be tied to a
# check and may belong to another container on the host, so use it only on machines dedicated to
# these checks (for volumes left by older check scripts).
#
#   scripts/clean-check-volumes.sh [--dry-run] [--legacy-anonymous]
#
# CHECK_VOLUME_MIN_AGE overrides the grace period in seconds (default 60).
# CHECK_VOLUME_MAX overrides the most volumes removed in one run (default 200).
set -euo pipefail

dry_run=0
legacy=0
for arg in "$@"; do
    case "$arg" in
        --dry-run) dry_run=1 ;;
        --legacy-anonymous) legacy=1 ;;
        -h|--help) echo "usage: $0 [--dry-run] [--legacy-anonymous]"; exit 0 ;;
        *) echo "usage: $0 [--dry-run] [--legacy-anonymous]" >&2; exit 2 ;;
    esac
done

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

my_pidns="$(readlink /proc/self/ns/pid 2>/dev/null | tr -dc '0-9' || true)"
containers=0
if [ -z "$my_pidns" ] || [ ! -d /proc ]; then
    echo "note: cannot read this PID namespace; leaving check containers alone" >&2
else
    while read -r id name; do
        [ -n "${id:-}" ] || continue
        name="${name#/}"
        pid="$(docker inspect --format '{{index .Config.Labels "roxipam.pid"}}' "$id" 2>/dev/null || true)"
        pidns="$(docker inspect --format '{{index .Config.Labels "roxipam.pidns"}}' "$id" 2>/dev/null || true)"
        [[ "$pid" =~ ^[0-9]+$ ]] || continue
        [ "$pidns" = "$my_pidns" ] || continue
        if [ -e "/proc/$pid" ]; then
            continue
        fi
        mounts="$(docker inspect --format '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}' "$id" 2>/dev/null || true)"
        if [ "$dry_run" = "1" ]; then
            echo "would remove stale check container $name ($id)"
            for v in $mounts; do
                labels="$(docker volume inspect --format '{{json .Labels}}' "$v" 2>/dev/null || true)"
                if [[ "$labels" == *'"roxipam.check"'* ]]; then
                    echo "would remove its volume $v"
                fi
            done
        else
            docker rm -fv "$id" >/dev/null 2>&1 || true
            for v in $mounts; do
                labels="$(docker volume inspect --format '{{json .Labels}}' "$v" 2>/dev/null || true)"
                if [[ "$labels" == *'"roxipam.check"'* ]]; then
                    docker volume rm "$v" >/dev/null 2>&1 || true
                fi
            done
        fi
        containers=$((containers + 1))
    done < <(docker ps -a --filter label=roxipam.check=1 --format '{{.ID}} {{.Names}}')
fi

now="$(date +%s)"
volumes=0
recent=0
over_limit=0

consider_volume() {
    local age="$1" what="$2" name="$3"
    if [ "$volumes" -ge "$max_volumes" ]; then
        over_limit=$((over_limit + 1))
        return 0
    fi
    if [ "$age" -lt "$min_age" ]; then
        recent=$((recent + 1))
        return 0
    fi
    if [ "$dry_run" = "1" ]; then
        echo "would remove $what volume $name (age ${age}s)"
    else
        docker volume rm "$name" >/dev/null 2>&1 || true
    fi
    volumes=$((volumes + 1))
}

while read -r ts name; do
    [ -n "${name:-}" ] && consider_volume "$((now - ts))" "labelled" "$name"
done < <(
    docker volume ls -q --filter label=roxipam.check=1 --filter dangling=true | while read -r name; do
        created="$(docker volume inspect --format '{{.CreatedAt}}' "$name" 2>/dev/null || true)"
        [ -n "$created" ] || continue
        ts="$(date -u -d "$created" +%s 2>/dev/null || echo 0)"
        printf '%s %s\n' "$ts" "$name"
    done | sort -n
)

if [ "$legacy" = "1" ]; then
    while read -r ts name; do
        [ -n "${name:-}" ] && consider_volume "$((now - ts))" "legacy anonymous" "$name"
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
fi

if [ "$dry_run" = "1" ]; then
    echo "Dry run: would remove $containers stale container(s) and $volumes volume(s); $recent younger than ${min_age}s, $over_limit over the ${max_volumes}-per-run limit."
else
    echo "Removed $containers stale container(s) and $volumes volume(s); $recent younger than ${min_age}s, $over_limit over the ${max_volumes}-per-run limit."
fi
if [ "$over_limit" -gt 0 ]; then
    echo "Run again to remove the remaining $over_limit."
fi
