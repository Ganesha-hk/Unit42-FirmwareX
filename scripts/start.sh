#!/bin/sh
# Build and start the local application without replacing existing credentials.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
case "${1:-}" in ''|--no-build|--check) ;; *) echo 'Usage: sh scripts/start.sh [--no-build|--check]' >&2; exit 2;; esac
step='Checking prerequisites'
trap 'code=$?; if [ "$code" -ne 0 ]; then printf "\nStartup stopped during: %s (exit %s).\nFix the error above and rerun the same command; existing credentials and cached build layers are retained.\n" "$step" "$code" >&2; fi' 0
if ! command -v python3 >/dev/null 2>&1; then
    echo 'Python 3 is missing. On Ubuntu install it with: sudo apt-get update && sudo apt-get install -y python3' >&2
    exit 1
fi
printf '\n[1/7] Checking host prerequisites and checkout files…\n'
python3 scripts/check-setup.py
[ "${1:-}" != --check ] || exit 0
step='Preparing private configuration'
printf '\n[2/7] Preparing configuration (existing .env is preserved)…\n'
if [ ! -f .env ]; then python3 scripts/bootstrap.py; fi
if [ "${1:-}" != --no-build ]; then
    printf '\nThe first build downloads Linux tools and Python dependencies inside Docker.\nThis can take tens of minutes, depending on the connection and VM resources.\nLater builds reuse cached layers. No host system upgrade is required.\n'
    step='Building extraction tools'
    printf '\n[3/7] Building extraction tools…\n'
    docker build --progress=plain -f infra/images/extract/Dockerfile -t firmwarex-native:day1 .
    docker tag firmwarex-native:day1 firmwarex-static:day1
    step='Building emulation tools'
    printf '\n[4/7] Building emulation tools…\n'
    docker build --progress=plain -f infra/images/qemu/Dockerfile -t firmwarex-qemu:task3 .
    step='Building analysis dependencies'
    printf '\n[5/7] Building analysis dependencies (usually the longest step)…\n'
    docker build --progress=plain -f infra/images/pipeline/Dockerfile -t firmwarex-pipeline:task5 .
    step='Building application'
    printf '\n[6/7] Building application…\n'
    BUILDKIT_PROGRESS=plain docker compose build api
else
    step='Checking previously built images'
    printf '\n[3–6/7] Using existing images; source changes will not be rebuilt.\n'
    for image in firmwarex-native:day1 firmwarex-static:day1 firmwarex-qemu:task3 firmwarex-pipeline:task5 firmwarex-control:day1; do
        if ! docker image inspect "$image" >/dev/null 2>&1; then
            printf 'Missing image: %s. Run sh scripts/start.sh without --no-build first.\n' "$image" >&2
            exit 1
        fi
    done
fi
step='Starting services and applying database migrations'
printf '\n[7/7] Starting services and applying database migrations…\n'
docker compose up -d
step='Waiting for HTTP readiness'
python3 scripts/wait-ready.py
printf '\nNext startup without source changes: sh scripts/start.sh --no-build\n'
