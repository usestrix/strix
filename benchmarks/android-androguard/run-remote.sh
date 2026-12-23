#!/bin/bash
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
RUN_DIR=$1
cd "$ROOT"
cleanup_credentials() {
    rm -f "$RUN_DIR/remote-config.json"
    docker rm -f "$(basename "$RUN_DIR")-smoke" >/dev/null 2>&1 || true
}
trap cleanup_credentials EXIT
mkdir -p "$RUN_DIR/build-context"
cp containers/Dockerfile.android-androguard "$RUN_DIR/build-context/Dockerfile"
docker build -f "$RUN_DIR/build-context/Dockerfile" \
    --build-arg SANDBOX_IMAGE=strix-sandbox:android-baseline \
    -t strix-sandbox:android-androguard "$RUN_DIR/build-context" > "$RUN_DIR/build.log" 2>&1
mkdir -p "$RUN_DIR/smoke"
timeout --kill-after=15s 600s docker run --name "$(basename "$RUN_DIR")-smoke" --rm --network none --memory 8g --cpus 4 \
    --mount type=bind,source=/home/ec2-user/strix-experiment/allsafe.apk,target=/input.apk,readonly \
    --mount "type=bind,source=$RUN_DIR/smoke,target=/output" \
    --mount "type=bind,source=$HERE/smoke.py,target=/smoke.py,readonly" \
    --entrypoint /app/.venv/bin/python3 strix-sandbox:android-androguard \
    -u /smoke.py > "$RUN_DIR/smoke.log" 2>&1
uv run python "$HERE/run_trial.py" \
    --apk /home/ec2-user/strix-experiment/allsafe.apk --output "$RUN_DIR/comparison" \
    --config "$RUN_DIR/remote-config.json" --image strix-sandbox:android-androguard
date -u +%FT%TZ > "$RUN_DIR/finished-at.txt"
