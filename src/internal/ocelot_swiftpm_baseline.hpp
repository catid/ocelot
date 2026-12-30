/*
 * Ocelot SwiftPM Per-TU Baseline ISA Isolation Guard (`Carbon O2-09`)
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Included AFTER all system/internal headers in baseline core TUs and
 * `ocelot_kernels_scalar.cpp` so SwiftPM single-target Clang builds cannot leak
 * host SIMD/crypto instructions into baseline/scalar code. No-op under CMake.
 */
#ifndef OCELOT_SWIFTPM_BASELINE_HPP
#define OCELOT_SWIFTPM_BASELINE_HPP

#if defined(OCELOT_SWIFTPM) && defined(__clang__) && (defined(__x86_64__) || defined(_M_X64))
#  define OCELOT_SWIFTPM_BASELINE_ACTIVE 1
#  define OCELOT_SWIFTPM_BASELINE_BEGIN \
    _Pragma("clang attribute push(__attribute__((target(\"no-mmx,no-sse,no-sse2,no-ssse3,no-sse4.1,no-sse4.2,no-avx,no-avx2,no-avx512f,no-pclmul,no-aes,no-gfni,no-vpclmulqdq,no-vaes,no-bmi,no-bmi2,no-lzcnt,no-popcnt,no-fma,no-f16c,no-movbe,no-adx\"))), apply_to=function)")
#  define OCELOT_SWIFTPM_BASELINE_END _Pragma("clang attribute pop")
#elif defined(OCELOT_SWIFTPM) && defined(__clang__) && (defined(__aarch64__) || defined(_M_ARM64))
#  define OCELOT_SWIFTPM_BASELINE_ACTIVE 1
#  define OCELOT_SWIFTPM_BASELINE_BEGIN \
    _Pragma("clang attribute push(__attribute__((target(\"general-regs-only\"))), apply_to=function)")
#  define OCELOT_SWIFTPM_BASELINE_END _Pragma("clang attribute pop")
#else
#  define OCELOT_SWIFTPM_BASELINE_ACTIVE 0
#  define OCELOT_SWIFTPM_BASELINE_BEGIN
#  define OCELOT_SWIFTPM_BASELINE_END
#endif

#endif /* OCELOT_SWIFTPM_BASELINE_HPP */
