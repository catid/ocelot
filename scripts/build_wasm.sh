#!/usr/bin/env bash
# Build compact freestanding WebAssembly reactor modules for Ocelot:
#   - <out_dir>/ocelot_simd128.wasm (-msimd128 on isolated SIMD128 kernel TU, -mno-simd128 on core/scalar TUs)
#   - <out_dir>/ocelot_scalar.wasm  (-mno-simd128 pure scalar fallback, 0 SIMD128 opcodes)
# Set WASM_RELAXED_SIMD=ON for an additional ocelot_relaxed_simd128.wasm.
#
# Exports the exact 80-symbol OCELOT_2.0/2.1 C99 ABI + malloc + free + memory,
# importing ONLY WebCrypto-compatible wasi_snapshot_preview1.random_get.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${1:-${REPO_ROOT}/build_wasm}"
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

TOOLCHAIN_FILE="${REPO_ROOT}/cmake/wasm32.toolchain.cmake"
MAP_FILE="${REPO_ROOT}/cmake/ocelot.map"

if [[ -z "${WASI_SYSROOT:-}" ]]; then
    if [[ -n "${WASI_SDK_PATH:-}" && -d "${WASI_SDK_PATH}/share/wasi-sysroot" ]]; then
        WASI_SYSROOT="${WASI_SDK_PATH}/share/wasi-sysroot"
    elif [[ -d "/opt/wasi-sdk/share/wasi-sysroot" ]]; then
        WASI_SYSROOT="/opt/wasi-sdk/share/wasi-sysroot"
    elif [[ -d "/usr/share/wasi-sysroot" ]]; then
        WASI_SYSROOT="/usr/share/wasi-sysroot"
    else
        echo "ERROR: WASI_SYSROOT not found" >&2
        exit 1
    fi
fi

CLANG_BIN=""
for cand in "${CC:-}" clang-20 clang-19 clang-18 clang; do
    if [[ -n "${cand}" ]] && command -v "${cand}" >/dev/null 2>&1; then
        CLANG_BIN="$(command -v "${cand}")"
        break
    fi
done
if [[ -z "${CLANG_BIN}" ]]; then
    echo "ERROR: clang not found" >&2
    exit 1
fi

RESOURCE_FLAG=()
if [[ -n "${CLANG_RESOURCE_DIR:-}" && -d "${CLANG_RESOURCE_DIR}" ]]; then
    RESOURCE_FLAG=("-resource-dir=${CLANG_RESOURCE_DIR}")
fi

# Freestanding WASI preview1 stubs (leaving ONLY random_get imported for WebCrypto CSPRNG)
STUBS_C="${OUT_DIR}/_wasi_freestanding_stubs.c"
cat > "${STUBS_C}" << 'STUBEOF'
#include <stdint.h>
__attribute__((weak)) int32_t __imported_wasi_snapshot_preview1_fd_close(int32_t fd) { (void)fd; return 0; }
__attribute__((weak)) int32_t __imported_wasi_snapshot_preview1_fd_seek(
    int32_t fd, int64_t off, int32_t whence, int32_t newoff_ptr) {
    (void)fd; (void)off; (void)whence; (void)newoff_ptr; return 0;
}
__attribute__((weak)) int32_t __imported_wasi_snapshot_preview1_fd_write(
    int32_t fd, int32_t iovs, int32_t iovs_len, int32_t nwritten_ptr) {
    (void)fd; (void)iovs; (void)iovs_len;
    if (nwritten_ptr) *(uint32_t*)(uintptr_t)nwritten_ptr = 0;
    return 0;
}
__attribute__((weak)) int32_t __imported_wasi_snapshot_preview1_fd_read(
    int32_t fd, int32_t iovs, int32_t iovs_len, int32_t nread_ptr) {
    (void)fd; (void)iovs; (void)iovs_len;
    if (nread_ptr) *(uint32_t*)(uintptr_t)nread_ptr = 0;
    return 0;
}
__attribute__((weak)) int32_t __imported_wasi_snapshot_preview1_environ_sizes_get(int32_t c_ptr, int32_t b_ptr) {
    if (c_ptr) *(uint32_t*)(uintptr_t)c_ptr = 0;
    if (b_ptr) *(uint32_t*)(uintptr_t)b_ptr = 0;
    return 0;
}
__attribute__((weak)) int32_t __imported_wasi_snapshot_preview1_environ_get(int32_t e, int32_t b) { (void)e; (void)b; return 0; }
__attribute__((weak)) int32_t __imported_wasi_snapshot_preview1_clock_time_get(int32_t id, int64_t prec, int32_t t_ptr) {
    (void)id; (void)prec;
    if (t_ptr) *(uint64_t*)(uintptr_t)t_ptr = 0;
    return 0;
}
__attribute__((weak)) _Noreturn void __imported_wasi_snapshot_preview1_proc_exit(int32_t code) { (void)code; __builtin_trap(); }
__attribute__((weak)) int32_t __imported_wasi_snapshot_preview1_sched_yield(void) { return 0; }
__attribute__((weak)) int32_t __imported_wasi_snapshot_preview1_poll_oneoff(
    int32_t in_ptr, int32_t out_ptr, int32_t nsubscriptions, int32_t *nevents) {
    (void)in_ptr; (void)out_ptr; (void)nsubscriptions;
    if (nevents) *nevents = 0;
    return 0;
}
STUBEOF

EXPORT_FLAGS=("-Wl,--export=malloc" "-Wl,--export=free")
ABI_COUNT=0
while IFS= read -r sym; do
    [[ -z "${sym}" ]] && continue
    EXPORT_FLAGS+=("-Wl,--export=${sym}")
    ABI_COUNT=$((ABI_COUNT + 1))
done < <(awk '/^[[:space:]]*ocelot_[a-zA-Z0-9_]+;[[:space:]]*$/ { gsub(/[[:space:];]/, "", $0); print $0 }' "${MAP_FILE}")

if [[ "${ABI_COUNT}" -ne 80 ]]; then
    echo "ERROR: Expected 80 OCELOT_2.0/2.1 ABI exports in ${MAP_FILE}, found ${ABI_COUNT}" >&2
    exit 1
fi

JOBS="${JOBS:-4}"

build_variant() {
    local variant="$1"
    local enable_simd="$2"
    local extra_cflag="$3"
    local relaxed_opt="${4:-OFF}"
    local bdir="${OUT_DIR}/build_${variant}"
    local out_wasm="${OUT_DIR}/ocelot_${variant}.wasm"

    cmake -S "${REPO_ROOT}" -B "${bdir}" \
        -DCMAKE_TOOLCHAIN_FILE="${TOOLCHAIN_FILE}" \
        -DWASI_SYSROOT="${WASI_SYSROOT}" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_POSITION_INDEPENDENT_CODE=OFF \
        -DOCELOT_BUILD_SHARED=OFF \
        -DOCELOT_BUILD_TESTS=OFF \
        -DOCELOT_BUILD_BENCH=OFF \
        -DOCELOT_BUILD_SYNC_SHOOTOUT=OFF \
        -DOCELOT_BUILD_FUZZERS=OFF \
        -DOCELOT_ENABLE_PGO=OFF \
        -DOCELOT_ENABLE_WASM_SIMD128="${enable_simd}" \
        -DOCELOT_WASM_RELAXED_SIMD="${relaxed_opt}" \
        -DCMAKE_C_FLAGS_RELEASE="-O3 -DNDEBUG ${extra_cflag}" \
        -DCMAKE_CXX_FLAGS_RELEASE="-O3 -DNDEBUG -fstack-usage ${extra_cflag}"

    cmake --build "${bdir}" --parallel "${JOBS}"

    "${CLANG_BIN}" --target=wasm32-wasi --sysroot="${WASI_SYSROOT}" ${RESOURCE_FLAG[@]+"${RESOURCE_FLAG[@]}"} \
        -O3 ${extra_cflag} -mexec-model=reactor -fno-lto \
        "${STUBS_C}" "${bdir}/libocelot_static.a" \
        -Wl,--no-entry -Wl,--stack-first -Wl,-z,stack-size=262144 -Wl,--gc-sections -Wl,--strip-all \
        "${EXPORT_FLAGS[@]}" \
        -o "${out_wasm}"

    local sz
    sz="$(wc -c < "${out_wasm}" | tr -d ' ')"
    echo "Built ${out_wasm} (${sz} bytes)"
}

build_variant "simd128" "ON"  "" "OFF"
build_variant "scalar"  "OFF" "-mno-simd128 -mno-relaxed-simd" "OFF"
if [[ "${WASM_RELAXED_SIMD:-${OCELOT_WASM_RELAXED_SIMD:-OFF}}" == ON ]]; then
    build_variant "relaxed_simd128" "ON" "" "ON"
fi

rm -f "${STUBS_C}"
