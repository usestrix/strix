#!/usr/bin/env bash
# Manual offline integration smoketest for strix/tools/evm/sandbox_helper.py.
# Usage: scripts/evm_helper_smoketest.sh [docker-image-tag]
set -euo pipefail

IMAGE="${1:-strix-evm-verify}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
HELPER_PATH="${REPO_ROOT}/strix/tools/evm/sandbox_helper.py"

if [[ ! -f "${HELPER_PATH}" ]]; then
  echo "error: helper not found at ${HELPER_PATH}" >&2
  exit 1
fi

if [[ -z "${DOCKER_HOST:-}" && ! -S /var/run/docker.sock ]]; then
  for sock in "${HOME}/.orbstack/run/docker.sock" "${HOME}/.docker/run/docker.sock"; do
    if [[ -S "${sock}" ]]; then
      export DOCKER_HOST="unix://${sock}"
      break
    fi
  done
fi

docker run --rm --network none \
  -v "${HELPER_PATH}:/tmp/strix_evm_helper.py:ro" \
  "${IMAGE}" \
  bash -euo pipefail -c '
export STRIX_EVM_STATE_DIR=/tmp/strix-evm-smoketest
HELPER="python3 /tmp/strix_evm_helper.py"

ACC0="0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
ACC1="0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
ACC2="0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
SHA256_PRECOMPILE="0x0000000000000000000000000000000000000002"

assert_ok() {
  local label="$1"
  local out="$2"
  echo "=== ${label} ==="
  echo "${out}"
  python3 -c "import json, sys; d = json.loads(sys.argv[1]); assert d.get(\"ok\") is True, d" "${out}"
}

cleanup() {
  ${HELPER} fork_stop "{\"name\":\"default\"}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

OUT_START=$(${HELPER} fork_start "{}")
assert_ok "fork_start" "${OUT_START}"

OUT_STATUS=$(${HELPER} fork_status "{}")
assert_ok "fork_status" "${OUT_STATUS}"

OUT_CALL=$(${HELPER} call "{\"rpc\":\"fork\",\"to\":\"${SHA256_PRECOMPILE}\",\"signature\":\"hash(uint256)(bytes32)\",\"args\":[\"42\"]}")
assert_ok "call" "${OUT_CALL}"

OUT_INSPECT=$(${HELPER} inspect "{\"rpc\":\"fork\",\"address\":\"${ACC0}\"}")
assert_ok "inspect" "${OUT_INSPECT}"

OUT_SIM=$(${HELPER} simulate "{\"fork\":\"default\",\"from\":\"${ACC0}\",\"to\":\"${ACC1}\",\"value\":\"1000000000000000000\",\"watch_accounts\":[\"${ACC2}\"]}")
assert_ok "simulate" "${OUT_SIM}"

python3 -c "
import json, sys
d = json.loads(sys.argv[1])
diff = d[\"diff\"]
acc1 = \"${ACC1}\".lower()
acc0 = \"${ACC0}\".lower()
assert diff[acc1][\"ETH\"][\"delta\"] == \"1\", diff
assert float(diff[acc0][\"ETH\"][\"delta\"]) < -1.0, diff
print(\"smoketest assertions passed\")
" "${OUT_SIM}"

OUT_STOP=$(${HELPER} fork_stop "{\"name\":\"default\"}")
assert_ok "fork_stop" "${OUT_STOP}"
'
