#!/usr/bin/env bash
# Stage Ocelot C/C++ headers, sources, and LICENSE before `cargo package` / `cargo publish`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
DEST="${SCRIPT_DIR}/ocelot-sys/_csrc"

rm -rf "${DEST}"
mkdir -p "${DEST}"
cp -R "${REPO_ROOT}/include" "${DEST}/include"
cp -R "${REPO_ROOT}/src" "${DEST}/src"
cp -f "${REPO_ROOT}/LICENSE" "${SCRIPT_DIR}/ocelot-sys/LICENSE"
cp -f "${REPO_ROOT}/LICENSE" "${SCRIPT_DIR}/ocelot/LICENSE"
echo "Staged Ocelot C/C++ sources and LICENSE into ${DEST}"
