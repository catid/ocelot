/*
 * Ocelot Runtime CPU Capability Detection & Kernel Vtable Dispatcher
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Baseline compilation flags ONLY (zero SIMD intrinsics, zero .init_array static constructors).
 */

#include "../internal/ocelot_kernels.hpp"
#include <stdlib.h>

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#  if defined(_MSC_VER)
#    include <intrin.h>
#  else
#    include <cpuid.h>
#  endif
#elif defined(__aarch64__) && defined(__linux__)
#  include <sys/auxv.h>
#  ifndef HWCAP_PMULL
#    define HWCAP_PMULL (1UL << 4)
#  endif
#  ifndef HWCAP_AES
#    define HWCAP_AES (1UL << 3)
#  endif
#elif defined(__aarch64__) && defined(__APPLE__)
#  include <sys/sysctl.h>
#endif

namespace ocelot {
namespace {

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
static inline uint64_t xgetbv_u64(uint32_t idx) noexcept {
#if defined(_MSC_VER)
    return _xgetbv(idx);
#else
    uint32_t eax = 0, edx = 0;
    __asm__ volatile(".byte 0x0f, 0x01, 0xd0" : "=a"(eax), "=d"(edx) : "c"(idx));
    return (static_cast<uint64_t>(edx) << 32) | eax;
#endif
}

struct X86Caps {
    bool ssse3_pclmul;
    bool avx2_pclmul;
    bool avx2_gfni_vpclmul;
    bool avx512_vpclmul;
    bool avx512_gfni_vaes;
};

[[maybe_unused]] static X86Caps detect_x86_caps() noexcept {
    X86Caps c{false, false, false, false, false};
#if defined(__GNUC__) || defined(__clang__)
    unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (!__get_cpuid(0, &eax, &ebx, &ecx, &edx) || eax < 1u) return c;
    const unsigned max_leaf = eax;
    __get_cpuid(1, &eax, &ebx, &ecx, &edx);
    const bool has_ssse3   = (ecx & (1u << 9))  != 0;
    const bool has_pclmul  = (ecx & (1u << 1))  != 0;
    const bool has_popcnt  = (ecx & (1u << 23)) != 0;
    const bool has_aesni   = (ecx & (1u << 25)) != 0;
    const bool has_osxsave = (ecx & (1u << 27)) != 0;
    const bool has_avx     = (ecx & (1u << 28)) != 0;
    c.ssse3_pclmul = has_ssse3 && has_pclmul;
    if (!has_osxsave || !has_avx || max_leaf < 7u) return c;

    const uint64_t xcr0 = xgetbv_u64(0);
    const bool os_ymm = (xcr0 & 0x6ULL) == 0x6ULL;
    const bool os_zmm = (xcr0 & 0xE6ULL) == 0xE6ULL;
    if (!os_ymm) return c;

    unsigned eax7 = 0, ebx7 = 0, ecx7 = 0, edx7 = 0;
    __get_cpuid_count(7, 0, &eax7, &ebx7, &ecx7, &edx7);
    const bool has_bmi1      = (ebx7 & (1u << 3))  != 0;
    const bool has_avx2      = (ebx7 & (1u << 5))  != 0;
    const bool has_bmi2      = (ebx7 & (1u << 8))  != 0;
    const bool has_gfni      = (ecx7 & (1u << 8))  != 0;
    const bool has_vaes      = (ecx7 & (1u << 9))  != 0;
    const bool has_vpclmul   = (ecx7 & (1u << 10)) != 0;
    const bool has_avx512f   = (ebx7 & (1u << 16)) != 0;
    const bool has_avx512dq  = (ebx7 & (1u << 17)) != 0;
    const bool has_avx512bw  = (ebx7 & (1u << 30)) != 0;
    const bool has_avx512vl  = (ebx7 & (1u << 31)) != 0;

    bool has_lzcnt = false;
    unsigned ext_max = 0, ext_b = 0, ext_c = 0, ext_d = 0;
    if (__get_cpuid(0x80000000u, &ext_max, &ext_b, &ext_c, &ext_d) && ext_max >= 0x80000001u) {
        unsigned e1a = 0, e1b = 0, e1c = 0, e1d = 0;
        if (__get_cpuid(0x80000001u, &e1a, &e1b, &e1c, &e1d)) {
            has_lzcnt = (e1c & (1u << 5)) != 0;
        }
    }

    c.avx2_pclmul = has_avx2 && has_pclmul && has_bmi1 && has_bmi2 && has_aesni && has_popcnt && has_lzcnt;
    c.avx2_gfni_vpclmul = c.avx2_pclmul && has_gfni && has_vpclmul && has_vaes;
    if (c.avx2_pclmul && os_zmm && has_avx512f && has_avx512dq && has_avx512bw && has_avx512vl && has_vpclmul) {
        c.avx512_vpclmul = true;
        c.avx512_gfni_vaes = has_gfni && has_vaes;
    }
#endif
    return c;
}
#endif

#if defined(__aarch64__)
static bool detect_arm64_pmull_aes() noexcept {
#if defined(__linux__)
    const unsigned long hw = getauxval(AT_HWCAP);
    return ((hw & HWCAP_PMULL) != 0UL) && ((hw & HWCAP_AES) != 0UL);
#elif defined(__APPLE__)
    int pmull = 0;
    size_t sz_pmull = sizeof(pmull);
    if (sysctlbyname("hw.optional.arm.FEAT_PMULL", &pmull, &sz_pmull, nullptr, 0) != 0 || pmull == 0) {
        return false;
    }
    int aes = 0;
    size_t sz_aes = sizeof(aes);
    if (sysctlbyname("hw.optional.arm.FEAT_AES", &aes, &sz_aes, nullptr, 0) != 0 || aes == 0) {
        return false;
    }
    return true;
#else
    return false;
#endif
}
#endif

static ocelot_isa_t parse_env_isa_override() noexcept {
    const char* env = getenv("OCELOT_FORCE_ISA");
    if (!env || !env[0]) return OCELOT_ISA_AUTO;
    char* end = nullptr;
    const long v = strtol(env, &end, 10);
    if (end && *end == '\0' && v >= 1 && v <= 9) {
        return static_cast<ocelot_isa_t>(v);
    }
    return OCELOT_ISA_AUTO;
}

static const OcelotKernelTable* try_get_compiled_isa(ocelot_isa_t req) noexcept {
    switch (req) {
        case OCELOT_ISA_SCALAR:
            return ocelot_get_kernels_scalar();
        case OCELOT_ISA_SSSE3:
#if defined(OCELOT_HAS_KERNEL_SSSE3) && (defined(__x86_64__) || defined(_M_X64) || defined(__i386__))
            if (detect_x86_caps().ssse3_pclmul) return ocelot_get_kernels_ssse3();
#endif
            return nullptr;
        case OCELOT_ISA_AVX2:
#if defined(OCELOT_HAS_KERNEL_AVX2) && (defined(__x86_64__) || defined(_M_X64))
            if (detect_x86_caps().avx2_pclmul) return ocelot_get_kernels_avx2();
#endif
            return nullptr;
        case OCELOT_ISA_AVX2_GFNI:
#if defined(OCELOT_HAS_KERNEL_AVX2_GFNI) && (defined(__x86_64__) || defined(_M_X64))
            if (detect_x86_caps().avx2_gfni_vpclmul) return ocelot_get_kernels_avx2_gfni();
#endif
            return nullptr;
        case OCELOT_ISA_AVX512:
#if defined(OCELOT_HAS_KERNEL_AVX512) && (defined(__x86_64__) || defined(_M_X64))
            if (detect_x86_caps().avx512_vpclmul) return ocelot_get_kernels_avx512();
#endif
            return nullptr;
        case OCELOT_ISA_AVX512_GFNI_VAES:
#if defined(OCELOT_HAS_KERNEL_AVX512_GFNI_VAES) && (defined(__x86_64__) || defined(_M_X64))
            if (detect_x86_caps().avx512_gfni_vaes) return ocelot_get_kernels_avx512_gfni_vaes();
#endif
            return nullptr;
        case OCELOT_ISA_NEON_V80:
#if defined(OCELOT_HAS_KERNEL_NEON_V80) && defined(__aarch64__)
            return ocelot_get_kernels_neon_v80();
#else
            return nullptr;
#endif
        case OCELOT_ISA_NEON_PMULL:
#if defined(OCELOT_HAS_KERNEL_NEON_PMULL) && defined(__aarch64__)
            if (detect_arm64_pmull_aes()) return ocelot_get_kernels_neon_pmull();
#endif
            return nullptr;
        case OCELOT_ISA_WASM_SIMD128:
#if defined(OCELOT_HAS_KERNEL_WASM_SIMD128) && (defined(__wasm__) || defined(__wasm32__) || defined(__wasm64__))
            return ocelot_get_kernels_wasm_simd128();
#else
            return nullptr;
#endif
        default:
            return nullptr;
    }
}

} // namespace

const OcelotKernelTable* ocelot_resolve_kernels(
    ocelot_isa_t isa_override,
    ocelot_status_t* status_out) noexcept {
    if (isa_override == OCELOT_ISA_AUTO) {
        isa_override = parse_env_isa_override();
    }

    if (isa_override != OCELOT_ISA_AUTO) {
        if (isa_override < OCELOT_ISA_SCALAR || isa_override > OCELOT_ISA_WASM_SIMD128) {
            if (status_out) *status_out = OCELOT_UNSUPPORTED_ISA;
            return nullptr;
        }
        const OcelotKernelTable* kt = try_get_compiled_isa(isa_override);
        if (!kt) {
            if (status_out) *status_out = OCELOT_UNSUPPORTED_ISA;
            return nullptr;
        }
        if (status_out) *status_out = OCELOT_OK;
        return kt;
    }

    /* Automatic highest-tier runtime selection */
    static constexpr ocelot_isa_t kOrder[] = {
        OCELOT_ISA_AVX512_GFNI_VAES,
        OCELOT_ISA_AVX512,
        OCELOT_ISA_AVX2_GFNI,
        OCELOT_ISA_AVX2,
        OCELOT_ISA_SSSE3,
        OCELOT_ISA_NEON_PMULL,
        OCELOT_ISA_NEON_V80,
        OCELOT_ISA_WASM_SIMD128,
        OCELOT_ISA_SCALAR
    };
    for (ocelot_isa_t cand : kOrder) {
        if (const OcelotKernelTable* kt = try_get_compiled_isa(cand)) {
            if (status_out) *status_out = OCELOT_OK;
            return kt;
        }
    }
    if (status_out) *status_out = OCELOT_OK;
    return ocelot_get_kernels_scalar();
}

} // namespace ocelot
