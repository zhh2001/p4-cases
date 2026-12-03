#!/usr/bin/env bash
# Shared helpers for per-case run.sh scripts.
# Source this file, not execute it.

set -euo pipefail

# Prefer the modern Go toolchain under /usr/local/go when both it and the
# older apt-installed Go co-exist on PATH. The p4-cases go.mod declares
# `go 1.25` which the 1.22 apt build misunderstands as a request to
# download an exact "1.25" toolchain.
if [[ -x /usr/local/go/bin/go ]]; then
    export PATH="/usr/local/go/bin:$PATH"
fi

CASE_DIR="${CASE_DIR:-$(pwd)}"
BUILD_DIR="${BUILD_DIR:-${CASE_DIR}/build}"

log() { printf '\033[1;34m[%s]\033[0m %s\n' "$(basename "${CASE_DIR}")" "$*" >&2; }
die() { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

require_root() {
    [[ $EUID -eq 0 ]] || die "Run this script with sudo to create the network topology."
}

require_p4net_python() {
    local repo_root="$1"
    P4NET_PYTHON="${P4NET_PYTHON:-${repo_root}/venv/bin/python}"
    [[ -f "${P4NET_PYTHON}" && -x "${P4NET_PYTHON}" ]] || \
        die "Python environment not found at ${P4NET_PYTHON}. See the repository README."
    # Avoid a final buffered write to a disconnected terminal after cleanup.
    export PYTHONUNBUFFERED=1
}

# compile_p4 <main.p4> → ${BUILD_DIR}/{main.json, main.p4info.txt}
compile_p4() {
    local src="$1"
    local base
    base="$(basename "${src}" .p4)"
    mkdir -p "${BUILD_DIR}"
    log "Compiling ${src} -> ${BUILD_DIR}/${base}.{json,p4info.txt}"
    p4c -b bmv2 --target bmv2 --arch v1model \
        --std p4-16 \
        --p4runtime-files "${BUILD_DIR}/${base}.p4info.txt" \
        -o "${BUILD_DIR}" \
        "${src}"
}
