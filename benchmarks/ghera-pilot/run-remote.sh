#!/bin/bash
set -euo pipefail
RUN_DIR=$1
ROOT=/home/ec2-user/strix-experiment/repo
HERE="$ROOT/benchmarks/ghera-pilot"
NETWORK="ghera-feasibility-20261212t2225z"
cleanup() {
    rm -f "$RUN_DIR/remote-config.json"
    find "$RUN_DIR/comparison" -name cli-config.json -type f -delete 2>/dev/null || true
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cd "$ROOT"
# Analysis containers cannot reach external networks; model calls stay on host.
docker network create --internal --label strix-experiment=ghera-feasibility "$NETWORK" > "$RUN_DIR/network-id.txt"
uv run python "$HERE/smoke.py" --inputs "$RUN_DIR/inputs" \
    --images "$RUN_DIR/images-ready/images.json" --output "$RUN_DIR/smoke"
# Leave ten minutes to retrieve results before the existing four-hour shutdown.
DEADLINE=$(/usr/bin/python3 -c 'import time; uptime=float(open("/proc/uptime").read().split()[0]); print(time.time()-uptime+4*3600-600)')
uv run python "$HERE/run_matrix.py" --inputs "$RUN_DIR/inputs" \
    --images "$RUN_DIR/images-ready/images.json" --output "$RUN_DIR/comparison" \
    --config "$RUN_DIR/remote-config.json" --network "$NETWORK" --deadline-epoch "$DEADLINE"
date -u +%FT%TZ > "$RUN_DIR/finished-at.txt"
