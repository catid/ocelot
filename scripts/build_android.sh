#!/usr/bin/env bash
# Cross-build Ocelot for Android NDK (arm64-v8a, armeabi-v7a, x86_64) with 16 KiB ELF LOAD alignment check
# Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

NDK_ROOT="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-${ANDROID_NDK:-}}}"
if [[ -z "${NDK_ROOT}" && -n "${ANDROID_HOME:-}" && -d "${ANDROID_HOME}/ndk" ]]; then
    NDK_ROOT="$(find "${ANDROID_HOME}/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1 || true)"
fi

if [[ -z "${NDK_ROOT}" || ! -f "${NDK_ROOT}/build/cmake/android.toolchain.cmake" ]]; then
    echo "ERROR: Android NDK not found. Set ANDROID_NDK_HOME (expected build/cmake/android.toolchain.cmake)." >&2
    exit 1
fi

BUILD_ROOT="${OCELOT_ANDROID_BUILD_DIR:-${BUILD_ROOT:-${BUILD_DIR:-${ROOT_DIR}/build-android}}}"
ANDROID_API="${ANDROID_API:-24}"
OCELOT_BUILD_TESTS="${OCELOT_BUILD_TESTS:-OFF}"
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"
read -r -a ABIS <<< "${OCELOT_ANDROID_ABIS:-arm64-v8a armeabi-v7a x86_64}"

READELF_BIN="$(find "${NDK_ROOT}/toolchains/llvm/prebuilt" -name llvm-readelf -type f 2>/dev/null | head -n 1 || true)"
if [[ -z "${READELF_BIN}" ]]; then
    READELF_BIN="$(command -v llvm-readelf || command -v readelf || true)"
fi
if [[ -z "${READELF_BIN}" ]]; then
    echo "ERROR: neither llvm-readelf nor readelf found to verify 16 KiB ELF LOAD alignment." >&2
    exit 1
fi

for abi in "${ABIS[@]}"; do
    ABI_BDIR="${BUILD_ROOT}/${abi}"
    echo "=== Building Ocelot Android ABI: ${abi} (android-${ANDROID_API}, 16K pages ON) ==="
    cmake -S "${ROOT_DIR}" -B "${ABI_BDIR}" \
        -DCMAKE_TOOLCHAIN_FILE="${NDK_ROOT}/build/cmake/android.toolchain.cmake" \
        -DANDROID_ABI="${abi}" \
        -DANDROID_PLATFORM="android-${ANDROID_API}" \
        -DANDROID_STL=c++_static \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
        -DOCELOT_BUILD_SHARED=ON \
        -DOCELOT_ANDROID_16K_PAGES=ON \
        -DOCELOT_BUILD_TESTS="${OCELOT_BUILD_TESTS}" \
        -DOCELOT_ENABLE_PGO=OFF
    cmake --build "${ABI_BDIR}" --config Release -j "${JOBS}"

    SO_PATH="${ABI_BDIR}/libocelot.so"
    if [[ ! -f "${SO_PATH}" ]]; then
        echo "ERROR: ${SO_PATH} was not produced for ABI ${abi}" >&2
        exit 1
    fi

    python3 -B - "${READELF_BIN}" "${SO_PATH}" "${abi}" << 'PYCHK'
import re
import subprocess
import sys

readelf_bin, so_path, abi = sys.argv[1], sys.argv[2], sys.argv[3]
out = subprocess.check_output([readelf_bin, "-lW", so_path], text=True)
aligns = []
for line in out.splitlines():
    s = line.strip()
    if s.startswith("LOAD"):
        toks = s.split()
        align_hex = toks[-1]
        aligns.append(int(align_hex, 16))
if not aligns:
    raise SystemExit(f"FAIL [{abi}]: 0 PT_LOAD segments parsed in {so_path}")
bad = [hex(a) for a in aligns if a < 0x4000 or (a & 0x3FFF) != 0]
if bad:
    raise SystemExit(f"FAIL [{abi}]: PT_LOAD alignment < 0x4000 (16 KiB) in {so_path}: {bad}")
print(f"PASS [{abi}]: {len(aligns)} PT_LOAD segments aligned >= 0x4000 ({[hex(a) for a in aligns]})")
PYCHK
    python3 -B "${ROOT_DIR}/scripts/audit_isa.py" --build-dir "${ABI_BDIR}" --hooks-off --require-shared
done

echo "PASS: Android NDK build & 16 KiB PT_LOAD verification succeeded for: ${ABIS[*]}"
