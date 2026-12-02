#!/usr/bin/env bash
# Compile the P4 program, boot the P4Net topology, let the Go
# controller push the pipeline, verify complete reflected frames, and
# tear everything down.
#
#   sudo ./run.sh         # run automated test and exit
#   sudo ./run.sh cli     # run, then open the P4Net shell

set -euo pipefail

CASE_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${CASE_DIR}/.." && pwd)"

# shellcheck source=/dev/null
source "${REPO_ROOT}/common/run_helpers.sh"
require_root

P4NET_PYTHON="${P4NET_PYTHON:-${REPO_ROOT}/venv/bin/python}"
[[ -f "${P4NET_PYTHON}" && -x "${P4NET_PYTHON}" ]] || \
    die "Python environment not found at ${P4NET_PYTHON}. See the Case 01 README."

compile_p4 "${CASE_DIR}/main.p4"

BIN_DIR="${CASE_DIR}/bin"
mkdir -p "${BIN_DIR}"
log "Building Go controller"
( cd "${REPO_ROOT}" && go build -o "${BIN_DIR}/controller" ./01_packet_reflector/controller )

MODE="${1:-test}"
EXTRA=()
if [[ "${MODE}" == "test" ]]; then
    EXTRA+=(--run-test)
fi

log "Starting P4Net and the Go controller"
exec "${P4NET_PYTHON}" "${CASE_DIR}/topology.py" \
    --p4info "${BUILD_DIR}/main.p4info.txt" \
    --config "${BUILD_DIR}/main.json" \
    --controller "${BIN_DIR}/controller" \
    "${EXTRA[@]}"
