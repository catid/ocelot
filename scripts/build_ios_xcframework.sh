#!/usr/bin/env bash
# Build Ocelot.xcframework (iOS arm64 device + arm64/x86_64 universal iOS Simulator)
# Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

BUILD_ROOT="${OCELOT_IOS_BUILD_DIR:-${BUILD_ROOT:-${BUILD_DIR:-${ROOT_DIR}/build-ios}}}"
OUT_XCFRAMEWORK="${OCELOT_XCFRAMEWORK_OUT:-${BUILD_ROOT}/Ocelot.xcframework}"
IOS_DEPLOYMENT_TARGET="${IOS_DEPLOYMENT_TARGET:-14.0}"
JOBS="${JOBS:-$(sysctl -n hw.ncpu 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "ERROR: scripts/build_ios_xcframework.sh requires macOS with Xcode command-line tools (xcrun, lipo, xcodebuild)." >&2
    exit 1
fi

for tool in cmake xcrun lipo xcodebuild; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: required tool '${tool}' not found on PATH." >&2
        exit 1
    fi
done

Toolchain="${ROOT_DIR}/cmake/ios.toolchain.cmake"

for plat in OS64 SIMULATORARM64 SIMULATOR64; do
    echo "=== Configuring Ocelot iOS slice: ${plat} (min iOS ${IOS_DEPLOYMENT_TARGET}) ==="
    cmake -S "${ROOT_DIR}" -B "${BUILD_ROOT}/${plat}" \
        -DCMAKE_TOOLCHAIN_FILE="${Toolchain}" \
        -DPLATFORM="${plat}" \
        -DDEPLOYMENT_TARGET="${IOS_DEPLOYMENT_TARGET}" \
        -DCMAKE_BUILD_TYPE=Release \
        -DOCELOT_BUILD_SHARED=OFF \
        -DOCELOT_BUILD_TESTS=OFF \
        -DOCELOT_ENABLE_PGO=OFF
    cmake --build "${BUILD_ROOT}/${plat}" --config Release -j "${JOBS}"
done

SIM_UNIVERSAL_DIR="${BUILD_ROOT}/SIMULATOR_UNIVERSAL"
mkdir -p "${SIM_UNIVERSAL_DIR}"
SIM_FAT_LIB="${SIM_UNIVERSAL_DIR}/libocelot_static.a"

echo "=== Creating universal iOS Simulator static library (arm64 + x86_64) ==="
lipo -create \
    "${BUILD_ROOT}/SIMULATORARM64/libocelot_static.a" \
    "${BUILD_ROOT}/SIMULATOR64/libocelot_static.a" \
    -output "${SIM_FAT_LIB}"
lipo -info "${SIM_FAT_LIB}"

STAGE_HEADERS="${BUILD_ROOT}/headers"
rm -rf "${STAGE_HEADERS}"
mkdir -p "${STAGE_HEADERS}/ocelot"
cp -f "${ROOT_DIR}/include/module.modulemap" "${STAGE_HEADERS}/module.modulemap"
cp -f "${ROOT_DIR}/include/ocelot.h" "${STAGE_HEADERS}/ocelot.h"
cp -f "${ROOT_DIR}/include/ocelot.hpp" "${STAGE_HEADERS}/ocelot.hpp"
cp -f "${ROOT_DIR}/include/ocelot/ocelot.h" "${STAGE_HEADERS}/ocelot/ocelot.h"
cp -f "${ROOT_DIR}/include/ocelot/ocelot.hpp" "${STAGE_HEADERS}/ocelot/ocelot.hpp"

rm -rf "${OUT_XCFRAMEWORK}"
echo "=== Packaging ${OUT_XCFRAMEWORK} ==="
xcodebuild -create-xcframework \
    -library "${BUILD_ROOT}/OS64/libocelot_static.a" -headers "${STAGE_HEADERS}" \
    -library "${SIM_FAT_LIB}" -headers "${STAGE_HEADERS}" \
    -output "${OUT_XCFRAMEWORK}"

echo "PASS: Built ${OUT_XCFRAMEWORK}"
