#!/usr/bin/env bash
# Case 13: clone to CPU.
# sudo ./run.sh checks original frames and matching CPU copies in both directions.
# sudo ./run.sh cli opens the P4Net shell.
set -euo pipefail
CASE_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${CASE_DIR}/.." && pwd)"
# shellcheck source=/dev/null
source "${REPO_ROOT}/common/run_helpers.sh"
require_root
require_p4net_python "${REPO_ROOT}"

compile_p4 "${CASE_DIR}/main.p4"
BIN_DIR="${CASE_DIR}/bin"
mkdir -p "${BIN_DIR}"
log "Building Go controller"
( cd "${REPO_ROOT}" && go build -o "${BIN_DIR}/controller" ./13_clone_to_cpu/controller )

MODE="${1:-test}"
EXTRA=()
if [[ "${MODE}" == "test" ]]; then EXTRA+=(--run-test); fi

log "Starting P4Net and the Go controller"
exec "${P4NET_PYTHON}" "${CASE_DIR}/topology.py" \
    --p4info "${BUILD_DIR}/main.p4info.txt" \
    --config "${BUILD_DIR}/main.json" \
    --controller "${BIN_DIR}/controller" \
    "${EXTRA[@]}"
