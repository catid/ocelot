#!/usr/bin/env bash
set -euo pipefail

# Build isolated per-TU libocelot.a strictly inside bindings/go/native/ (gitignored, matching #cgo LDFLAGS).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="$SCRIPT_DIR/native"
OBJ_DIR="$OUT_DIR/obj"
CXX="${CXX:-c++}"
ARCH="${OCELOT_TARGET_ARCH:-$(uname -m)}"

rm -rf "$OBJ_DIR"
mkdir -p "$OBJ_DIR"

COMMON_FLAGS=(
  -std=c++20 -O3 -DNDEBUG -fPIC
  -Wall -Wextra -Wpedantic -Wvla -Werror -fstack-usage
  -fno-exceptions -fno-rtti -fno-lto
  -fvisibility=hidden -fvisibility-inlines-hidden
  -DOCELOT_BUILDING=1 -DOCELOT_STATIC=1 -DOCELOT_ENABLE_TEST_HOOKS=0
  "-I$REPO_ROOT/include"
)

BASELINE_FLAGS=()
case "$ARCH" in
  x86_64|amd64)
    BASELINE_FLAGS=(
      -mno-mmx -mno-sse -mno-sse2 -mno-ssse3 -mno-sse4.1 -mno-sse4.2 -mno-avx -mno-avx2
      -mno-avx512f -mno-pclmul -mno-aes -mno-gfni -mno-vpclmulqdq -mno-vaes
      -mno-bmi -mno-bmi2 -mno-lzcnt -mno-popcnt -mno-fma -mno-f16c -mno-movbe -mno-adx
    )
    ;;
  aarch64|arm64)
    if [[ "$(uname -s)" == Darwin ]]; then
      COMMON_FLAGS+=(-mcpu=generic -mtune=apple-m1)
    else
      COMMON_FLAGS+=(-mno-outline-atomics)
    fi
    BASELINE_FLAGS=(-march=armv8-a+nosimd+nocrypto -mgeneral-regs-only)
    ;;
  wasm32|wasm64|wasm*)
    BASELINE_FLAGS=(-mno-simd128 -mno-relaxed-simd)
    ;;
esac

OBJS=()
DISPATCH_DEFS=()

try_simd_tu() {
  local rel="$1"
  local def="$2"
  shift 2
  local src="$REPO_ROOT/$rel"
  if [ -f "$src" ]; then
    local stem
    stem="$(basename "$rel" .cpp)"
    local obj="$OBJ_DIR/${stem}.o"
    "$CXX" "${COMMON_FLAGS[@]}" "$@" -c "$src" -o "$obj"
    OBJS+=("$obj")
    DISPATCH_DEFS+=("-D${def}=1")
  fi
}

case "$ARCH" in
  x86_64|amd64)
    try_simd_tu src/kernels/ocelot_kernels_ssse3.cpp OCELOT_HAS_KERNEL_SSSE3 \
      -mssse3 -mpclmul -mno-sse4.1 -mno-sse4.2 -mno-avx -mno-avx2 -mno-avx512f -mno-aes -mno-gfni -mno-bmi -mno-bmi2 -mno-lzcnt -mno-popcnt
    try_simd_tu src/kernels/ocelot_sync_ssse3.cpp OCELOT_HAS_KERNEL_SYNC_SSSE3 \
      -mssse3 -mno-pclmul -mno-aes -mno-sse4.1 -mno-sse4.2 -mno-avx -mno-avx2 -mno-avx512f -mno-gfni -mno-vaes -mno-vpclmulqdq -mno-bmi -mno-bmi2 -mno-lzcnt -mno-popcnt
    try_simd_tu src/kernels/ocelot_kernels_avx2.cpp OCELOT_HAS_KERNEL_AVX2 \
      -mavx2 -mpclmul -maes -mbmi -mbmi2 -mlzcnt -mpopcnt -mno-avx512f -mno-gfni -mno-vpclmulqdq -mno-vaes
    try_simd_tu src/kernels/ocelot_kernels_avx2_gfni.cpp OCELOT_HAS_KERNEL_AVX2_GFNI \
      -mavx2 -mpclmul -maes -mbmi -mbmi2 -mlzcnt -mpopcnt -mgfni -mvpclmulqdq -mvaes -mno-avx512f
    try_simd_tu src/kernels/ocelot_kernels_avx512.cpp OCELOT_HAS_KERNEL_AVX512 \
      -mavx512f -mavx512bw -mavx512vl -mavx512dq -mpclmul -mvpclmulqdq -maes -mbmi -mbmi2 -mlzcnt -mpopcnt -mno-gfni -mno-vaes
    try_simd_tu src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp OCELOT_HAS_KERNEL_AVX512_GFNI_VAES \
      -mavx512f -mavx512bw -mavx512vl -mavx512dq -mpclmul -mvpclmulqdq -maes -mvaes -mgfni -mbmi -mbmi2 -mlzcnt -mpopcnt
    ;;
  aarch64|arm64)
    try_simd_tu src/kernels/ocelot_kernels_neon_v80.cpp OCELOT_HAS_KERNEL_NEON_V80 \
      -march=armv8-a+simd+nocrypto
    try_simd_tu src/kernels/ocelot_kernels_neon_pmull.cpp OCELOT_HAS_KERNEL_NEON_PMULL \
      -march=armv8-a+simd+crypto
    ;;
  wasm32|wasm64|wasm)
    try_simd_tu src/kernels/ocelot_kernels_wasm_simd128.cpp OCELOT_HAS_KERNEL_WASM_SIMD128 \
      -msimd128
    ;;
esac

CORE_SOURCES=(
  src/core/ocelot_dispatch.cpp
  src/core/ocelot_api.cpp
  src/core/ocelot_wire.cpp
  src/core/ocelot_slab_builder.cpp
  src/core/ocelot_peel_decoder.cpp
  src/core/ocelot_pinsketch.cpp
  src/core/ocelot_sync_prp.cpp
  src/core/ocelot_sync_arena.cpp
  src/core/ocelot_sync_ingest.cpp
  src/core/ocelot_sync_wire.cpp
  src/core/ocelot_sync_bch.cpp
  src/core/ocelot_sync_plane1.cpp
  src/core/ocelot_sync_plane2.cpp
  src/core/ocelot_sync_m4ri.cpp
  src/core/ocelot_sync_commit.cpp
  src/core/ocelot_sync_api.cpp
  src/core/ocelot_kv.cpp
  src/core/ocelot_page.cpp
  src/kernels/ocelot_kernels_scalar.cpp
)

for rel in "${CORE_SOURCES[@]}"; do
  src="$REPO_ROOT/$rel"
  if [ -f "$src" ]; then
    stem="$(basename "$rel" .cpp)"
    obj="$OBJ_DIR/${stem}.o"
    "$CXX" "${COMMON_FLAGS[@]}" "${BASELINE_FLAGS[@]}" "${DISPATCH_DEFS[@]}" -c "$src" -o "$obj"
    OBJS+=("$obj")
  fi
done

rm -f "$OUT_DIR/libocelot.a"
ar crs "$OUT_DIR/libocelot.a" "${OBJS[@]}"
echo "Built $OUT_DIR/libocelot.a (${#OBJS[@]} TUs, arch=$ARCH)"
