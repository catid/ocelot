/*
 * Ocelot Runtime CPU Capability Detection, Kernel Vtable Dispatcher & Local Hash Salt CSPRNG
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Baseline compilation flags ONLY (zero SIMD intrinsics, zero .init_array static constructors, zero __cxa_guard).
 */

#include "ocelot_core_internal.hpp"
#if !(defined(__wasm__) && !defined(__wasi__) && !defined(__EMSCRIPTEN__))
#  define OCELOT_HAS_STDLIB_ENV 1
#  include <stdlib.h>
#else
#  define OCELOT_HAS_STDLIB_ENV 0
#endif

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#  if defined(_MSC_VER)
#    include <intrin.h>
#  elif defined(__x86_64__) || defined(__i386__)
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

#if !defined(_WIN32) && !defined(__wasm__) && !defined(__wasi__) && !defined(__EMSCRIPTEN__) && \
    (defined(__unix__) || defined(__unix) || defined(__APPLE__))
#  define OCELOT_HAS_POSIX_FORK 1
#  include <errno.h>
#  include <fcntl.h>
#  include <pthread.h>
#  include <time.h>
#  include <unistd.h>
#else
#  define OCELOT_HAS_POSIX_FORK 0
#endif

#if defined(__linux__)
#  include <sys/random.h>
#elif defined(__wasi__)
#  include <wasi/api.h>
#elif defined(__EMSCRIPTEN__)
#  include <sys/random.h>
#elif defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <bcrypt.h>
#endif

#if defined(__wasm__) && defined(OCELOT_WASM_HOST_ENTROPY_FN)
extern "C" int OCELOT_WASM_HOST_ENTROPY_FN(uint8_t* dst, size_t len) noexcept;
#endif

namespace ocelot {
namespace {

static inline void spin_pause() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ volatile("pause" ::: "memory");
#elif defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#endif
}

static uint64_t g_dispatch_lock_epoch = 0ULL;
static uint64_t g_salt_lock_epoch     = 0ULL;

#if OCELOT_HAS_POSIX_FORK
static uint64_t g_fork_epoch  = 1ULL;
/*
 * Fork-recoverable one-time pthread_atfork registration word [R3-P1-04, R3-P1-05]:
 *   - 0ULL                      : unregistered
 *   - kAtforkBusy | owner_pid   : registration in flight in `owner_pid`
 *   - kAtforkReady              : child handler verified installed in libc (`rc == 0`)
 *
 * Recoverability across concurrent `fork()` during registration:
 *   1. If `fork()` fires AFTER `pthread_atfork` installed `ocelot_atfork_child_handler` in libc
 *      but BEFORE the parent thread stored `kAtforkReady`, libc runs `ocelot_atfork_child_handler()`
 *      in the child, which advances `g_fork_epoch`, clears locks, and publishes `kAtforkReady` (`0` duplicate registrations).
 *   2. If `fork()` fires BEFORE `pthread_atfork` completed in the parent, the registering thread vanishes
 *      and `ocelot_atfork_child_handler` did not run; the child observes `owner_pid != child_pid`,
 *      takes over `kAtforkBusy | child_pid` via CAS, repairs `g_fork_epoch` and inherited locks once,
 *      and installs `pthread_atfork` with CAS-validated publication (`0` live same-process displacement [R5-P1-05]).
 */
static constexpr uint64_t kAtforkStateMask = 3ULL << 62;
static constexpr uint64_t kAtforkPidMask   = (1ULL << 62) - 1ULL;
static constexpr uint64_t kAtforkBusy      = 1ULL << 62;
static constexpr uint64_t kAtforkReady     = 2ULL << 62;
static uint64_t g_atfork_word = 0ULL;

static inline uint64_t current_atfork_pid_tag() noexcept {
    const uint64_t raw_pid = static_cast<uint64_t>(getpid()) & kAtforkPidMask;
    return (raw_pid != 0ULL) ? raw_pid : 1ULL;
}

static void ocelot_atfork_child_handler() noexcept {
    (void)__atomic_add_fetch(&g_fork_epoch, 1ULL, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_dispatch_lock_epoch, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_salt_lock_epoch, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_atfork_word, kAtforkReady, __ATOMIC_RELEASE);
}

static bool ensure_atfork_registered() noexcept {
    uint64_t w = __atomic_load_n(&g_atfork_word, __ATOMIC_ACQUIRE);
    if ((w & kAtforkStateMask) == kAtforkReady) return true;

    const uint64_t my_pid = current_atfork_pid_tag();
    const uint64_t my_busy = kAtforkBusy | my_pid;

    for (uint32_t spins = 0u; spins < 500000u; ++spins) {
        w = __atomic_load_n(&g_atfork_word, __ATOMIC_ACQUIRE);
        const uint64_t st = w & kAtforkStateMask;
        if (st == kAtforkReady) return true;

        if (st == 0ULL) {
            uint64_t expected = 0ULL;
            if (__atomic_compare_exchange_n(
                    &g_atfork_word, &expected, my_busy, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                const int rc = pthread_atfork(nullptr, nullptr, ocelot_atfork_child_handler);
                if (rc != 0) {
                    uint64_t exp_fail = my_busy;
                    (void)__atomic_compare_exchange_n(
                        &g_atfork_word, &exp_fail, 0ULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
                    return (exp_fail & kAtforkStateMask) == kAtforkReady;
                }
                uint64_t exp_done = my_busy;
                (void)__atomic_compare_exchange_n(
                    &g_atfork_word, &exp_done, kAtforkReady, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
                return true;
            }
            continue;
        }

        const uint64_t owner_pid = w & kAtforkPidMask;
        if (owner_pid != my_pid) {
            uint64_t expected = w;
            if (__atomic_compare_exchange_n(
                    &g_atfork_word, &expected, my_busy, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                /* Verified process transition across pre-install fork(): repair epoch/locks & install handler */
                (void)__atomic_add_fetch(&g_fork_epoch, 1ULL, __ATOMIC_SEQ_CST);
                __atomic_store_n(&g_dispatch_lock_epoch, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_salt_lock_epoch, 0ULL, __ATOMIC_RELEASE);
                const int rc = pthread_atfork(nullptr, nullptr, ocelot_atfork_child_handler);
                if (rc != 0) {
                    uint64_t exp_fail = my_busy;
                    (void)__atomic_compare_exchange_n(
                        &g_atfork_word, &exp_fail, 0ULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
                    return (exp_fail & kAtforkStateMask) == kAtforkReady;
                }
                uint64_t exp_done = my_busy;
                (void)__atomic_compare_exchange_n(
                    &g_atfork_word, &exp_done, kAtforkReady, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
                return true;
            }
            continue;
        }

        spin_pause();
    }
    return (__atomic_load_n(&g_atfork_word, __ATOMIC_ACQUIRE) & kAtforkStateMask) == kAtforkReady;
}
#endif

static inline bool try_current_fork_epoch(uint64_t& out_epoch) noexcept {
#if OCELOT_HAS_POSIX_FORK
    if (!ensure_atfork_registered()) {
        out_epoch = 0ULL;
        return false;
    }
    const uint64_t e = __atomic_load_n(&g_fork_epoch, __ATOMIC_ACQUIRE);
    out_epoch = (e != 0ULL) ? e : 1ULL;
    return true;
#else
    out_epoch = 1ULL;
    return true;
#endif
}

/*
 * Fork-epoch-tagged spinlock (`0` = unlocked, else owner `fork_epoch` >= 1).
 * Immune to numeric PID aliasing across intermediate forks or PID namespaces [R2-P1-04].
 */
static inline void acquire_epoch_spinlock(uint64_t* lock_var, uint64_t cur_epoch) noexcept {
    for (;;) {
        uint64_t cur = __atomic_load_n(lock_var, __ATOMIC_ACQUIRE);
        if (cur == 0ULL || cur != cur_epoch) {
            if (__atomic_compare_exchange_n(
                    lock_var, &cur, cur_epoch, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                return;
            }
        }
        spin_pause();
    }
}

static inline void release_epoch_spinlock(uint64_t* lock_var) noexcept {
    __atomic_store_n(lock_var, 0ULL, __ATOMIC_RELEASE);
}

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
[[maybe_unused]] static inline uint64_t xgetbv_u64(uint32_t idx) noexcept {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    return _xgetbv(idx);
#elif defined(__x86_64__) || defined(__i386__)
    uint32_t eax = 0, edx = 0;
    __asm__ volatile(".byte 0x0f, 0x01, 0xd0" : "=a"(eax), "=d"(edx) : "c"(idx));
    return (static_cast<uint64_t>(edx) << 32) | eax;
#else
    (void)idx;
    return 0ULL;
#endif
}

enum X86CapBits : uint32_t {
    kCapInitDone        = 1u << 0,
    kCapSsse3Pclmul     = 1u << 1,
    kCapAvx2Pclmul      = 1u << 2,
    kCapAvx2GfniVpclmul = 1u << 3,
    kCapAvx512Vpclmul   = 1u << 4,
    kCapAvx512GfniVaes  = 1u << 5,
    kCapSsse3Only       = 1u << 6
};

static uint32_t g_x86_caps_cache = 0u;

[[maybe_unused]] static uint32_t compute_x86_caps_raw() noexcept {
    uint32_t c = kCapInitDone;
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    int regs0[4] = {0, 0, 0, 0};
    __cpuid(regs0, 0);
    const unsigned max_leaf = static_cast<unsigned>(regs0[0]);
    if (max_leaf >= 1u) {
        int regs1[4] = {0, 0, 0, 0};
        __cpuid(regs1, 1);
        const unsigned ecx = static_cast<unsigned>(regs1[2]);
        const bool has_ssse3   = (ecx & (1u << 9))  != 0;
        const bool has_pclmul  = (ecx & (1u << 1))  != 0;
        const bool has_popcnt  = (ecx & (1u << 23)) != 0;
        const bool has_aesni   = (ecx & (1u << 25)) != 0;
        const bool has_osxsave = (ecx & (1u << 27)) != 0;
        const bool has_avx     = (ecx & (1u << 28)) != 0;
        if (has_ssse3) c |= kCapSsse3Only;
        if (has_ssse3 && has_pclmul) c |= kCapSsse3Pclmul;
        if (has_osxsave && has_avx && max_leaf >= 7u) {
            const uint64_t xcr0 = xgetbv_u64(0);
            const bool os_ymm = (xcr0 & 0x6ULL) == 0x6ULL;
            const bool os_zmm = (xcr0 & 0xE6ULL) == 0xE6ULL;
            if (os_ymm) {
                int regs7[4] = {0, 0, 0, 0};
                __cpuidex(regs7, 7, 0);
                const unsigned ebx7 = static_cast<unsigned>(regs7[1]);
                const unsigned ecx7 = static_cast<unsigned>(regs7[2]);
                const bool has_bmi1     = (ebx7 & (1u << 3))  != 0;
                const bool has_avx2     = (ebx7 & (1u << 5))  != 0;
                const bool has_bmi2     = (ebx7 & (1u << 8))  != 0;
                const bool has_gfni     = (ecx7 & (1u << 8))  != 0;
                const bool has_vaes     = (ecx7 & (1u << 9))  != 0;
                const bool has_vpclmul  = (ecx7 & (1u << 10)) != 0;
                const bool has_avx512f  = (ebx7 & (1u << 16)) != 0;
                const bool has_avx512dq = (ebx7 & (1u << 17)) != 0;
                const bool has_avx512bw = (ebx7 & (1u << 30)) != 0;
                const bool has_avx512vl = (ebx7 & (1u << 31)) != 0;
                bool has_lzcnt = false;
                int ext0[4] = {0, 0, 0, 0};
                __cpuid(ext0, static_cast<int>(0x80000000u));
                if (static_cast<unsigned>(ext0[0]) >= 0x80000001u) {
                    int ext1[4] = {0, 0, 0, 0};
                    __cpuid(ext1, static_cast<int>(0x80000001u));
                    has_lzcnt = (static_cast<unsigned>(ext1[2]) & (1u << 5)) != 0;
                }
                const bool base_avx2 = has_avx2 && has_pclmul && has_aesni &&
                                       has_bmi1 && has_bmi2 && has_lzcnt && has_popcnt;
                if (base_avx2) {
                    c |= kCapAvx2Pclmul;
                    if (has_gfni && has_vpclmul && has_vaes) {
                        c |= kCapAvx2GfniVpclmul;
                    }
                    if (os_zmm && has_avx512f && has_avx512bw && has_avx512vl &&
                        has_avx512dq && has_vpclmul) {
                        c |= kCapAvx512Vpclmul;
                        if (has_gfni && has_vaes) {
                            c |= kCapAvx512GfniVaes;
                        }
                    }
                }
            }
        }
    }
#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
    unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(0, &eax, &ebx, &ecx, &edx) && eax >= 1u) {
        const unsigned max_leaf = eax;
        __get_cpuid(1, &eax, &ebx, &ecx, &edx);
        const bool has_ssse3   = (ecx & (1u << 9))  != 0;
        const bool has_pclmul  = (ecx & (1u << 1))  != 0;
        const bool has_popcnt  = (ecx & (1u << 23)) != 0;
        const bool has_aesni   = (ecx & (1u << 25)) != 0;
        const bool has_osxsave = (ecx & (1u << 27)) != 0;
        const bool has_avx     = (ecx & (1u << 28)) != 0;
        if (has_ssse3) c |= kCapSsse3Only;
        if (has_ssse3 && has_pclmul) c |= kCapSsse3Pclmul;
        if (has_osxsave && has_avx && max_leaf >= 7u) {
            const uint64_t xcr0 = xgetbv_u64(0);
            const bool os_ymm = (xcr0 & 0x6ULL) == 0x6ULL;
            const bool os_zmm = (xcr0 & 0xE6ULL) == 0xE6ULL;
            if (os_ymm) {
                unsigned eax7 = 0, ebx7 = 0, ecx7 = 0, edx7 = 0;
                __get_cpuid_count(7, 0, &eax7, &ebx7, &ecx7, &edx7);
                const bool has_bmi1    = (ebx7 & (1u << 3))  != 0;
                const bool has_avx2    = (ebx7 & (1u << 5))  != 0;
                const bool has_bmi2    = (ebx7 & (1u << 8))  != 0;
                const bool has_gfni    = (ecx7 & (1u << 8))  != 0;
                const bool has_vaes    = (ecx7 & (1u << 9))  != 0;
                const bool has_vpclmul = (ecx7 & (1u << 10)) != 0;
                const bool has_avx512f  = (ebx7 & (1u << 16)) != 0;
                const bool has_avx512dq = (ebx7 & (1u << 17)) != 0;
                const bool has_avx512bw = (ebx7 & (1u << 30)) != 0;
                const bool has_avx512vl = (ebx7 & (1u << 31)) != 0;

                bool has_lzcnt = false;
                unsigned ext_max = 0, ext_b = 0, ext_c = 0, ext_d = 0;
                if (__get_cpuid(0x80000000u, &ext_max, &ext_b, &ext_c, &ext_d) &&
                    ext_max >= 0x80000001u) {
                    unsigned e1a = 0, e1b = 0, e1c = 0, e1d = 0;
                    __get_cpuid(0x80000001u, &e1a, &e1b, &e1c, &e1d);
                    has_lzcnt = (e1c & (1u << 5)) != 0;
                }

                const bool base_avx2 = has_avx2 && has_pclmul && has_aesni &&
                                       has_bmi1 && has_bmi2 && has_lzcnt && has_popcnt;
                if (base_avx2) {
                    c |= kCapAvx2Pclmul;
                    if (has_gfni && has_vpclmul && has_vaes) {
                        c |= kCapAvx2GfniVpclmul;
                    }
                    if (os_zmm && has_avx512f && has_avx512bw && has_avx512vl &&
                        has_avx512dq && has_vpclmul) {
                        c |= kCapAvx512Vpclmul;
                        if (has_gfni && has_vaes) {
                            c |= kCapAvx512GfniVaes;
                        }
                    }
                }
            }
        }
    }
#endif
    return c;
}

[[maybe_unused]] static uint32_t detect_x86_caps_once() noexcept {
    uint32_t cached = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_ACQUIRE);
    if ((cached & kCapInitDone) != 0u) return cached;

    uint64_t cur_epoch = 0ULL;
    if (!try_current_fork_epoch(cur_epoch)) {
        return compute_x86_caps_raw();
    }
    acquire_epoch_spinlock(&g_dispatch_lock_epoch, cur_epoch);
    cached = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_RELAXED);
    if ((cached & kCapInitDone) == 0u) {
        cached = compute_x86_caps_raw();
        __atomic_store_n(&g_x86_caps_cache, cached, __ATOMIC_RELEASE);
    }
    release_epoch_spinlock(&g_dispatch_lock_epoch);
    return cached;
}
#endif

#if defined(__aarch64__)
static uint32_t g_arm64_caps_cache = 0u; /* bit 0 = init, bit 1 = pmull+aes */

static bool compute_arm64_pmull_aes_raw() noexcept {
    bool ok = false;
#if defined(__linux__)
    const unsigned long hw = getauxval(AT_HWCAP);
    ok = ((hw & HWCAP_PMULL) != 0UL) && ((hw & HWCAP_AES) != 0UL);
#elif defined(__APPLE__)
    int pmull = 0;
    size_t sz_pmull = sizeof(pmull);
    if (sysctlbyname("hw.optional.arm.FEAT_PMULL", &pmull, &sz_pmull, nullptr, 0) == 0 && pmull != 0) {
        int aes = 0;
        size_t sz_aes = sizeof(aes);
        if (sysctlbyname("hw.optional.arm.FEAT_AES", &aes, &sz_aes, nullptr, 0) == 0 && aes != 0) {
            ok = true;
        }
    }
#endif
    return ok;
}

static bool detect_arm64_pmull_aes_once() noexcept {
    uint32_t cached = __atomic_load_n(&g_arm64_caps_cache, __ATOMIC_ACQUIRE);
    if ((cached & 1u) != 0u) return (cached & 2u) != 0u;

    uint64_t cur_epoch = 0ULL;
    if (!try_current_fork_epoch(cur_epoch)) {
        return compute_arm64_pmull_aes_raw();
    }
    acquire_epoch_spinlock(&g_dispatch_lock_epoch, cur_epoch);
    cached = __atomic_load_n(&g_arm64_caps_cache, __ATOMIC_RELAXED);
    if ((cached & 1u) == 0u) {
        const bool ok = compute_arm64_pmull_aes_raw();
        cached = 1u | (ok ? 2u : 0u);
        __atomic_store_n(&g_arm64_caps_cache, cached, __ATOMIC_RELEASE);
    }
    release_epoch_spinlock(&g_dispatch_lock_epoch);
    return (cached & 2u) != 0u;
}
#endif

/* Cached once per process under single-init lock to avoid repeated getenv() races and CPUID traps [C10, P2-02] */
static uint32_t g_env_isa_cache = 0u; /* bit 8 = init, bits 0..7 = ocelot_isa_t */

static ocelot_isa_t parse_env_isa_locked() noexcept {
    uint32_t cached = __atomic_load_n(&g_env_isa_cache, __ATOMIC_RELAXED);
    if ((cached & 0x100u) != 0u) {
        return static_cast<ocelot_isa_t>(cached & 0xFFu);
    }
    ocelot_isa_t parsed = OCELOT_ISA_AUTO;
#if OCELOT_HAS_STDLIB_ENV
    const char* env = getenv("OCELOT_FORCE_ISA");
    if (env && env[0]) {
        char* end = nullptr;
        const long v = strtol(env, &end, 10);
        if (end && *end == 0 && v >= 1 && v <= 9) {
            parsed = static_cast<ocelot_isa_t>(v);
        }
    }
#endif
    __atomic_store_n(&g_env_isa_cache, 0x100u | static_cast<uint32_t>(parsed), __ATOMIC_RELEASE);
    return parsed;
}

static const OcelotKernelTable* try_get_compiled_isa_unlocked(
    ocelot_isa_t req,
    bool already_holding_dispatch_lock) noexcept {
    switch (req) {
        case OCELOT_ISA_SCALAR:
            return ocelot_get_kernels_scalar();
        case OCELOT_ISA_SSSE3:
#if defined(OCELOT_HAS_KERNEL_SSSE3) && (defined(__x86_64__) || defined(_M_X64) || defined(__i386__))
        {
            uint32_t caps = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_ACQUIRE);
            if ((caps & kCapInitDone) == 0u) {
                if (already_holding_dispatch_lock) {
                    caps = compute_x86_caps_raw();
                    __atomic_store_n(&g_x86_caps_cache, caps, __ATOMIC_RELEASE);
                } else {
                    caps = detect_x86_caps_once();
                }
            }
            if ((caps & kCapSsse3Pclmul) != 0u) return ocelot_get_kernels_ssse3();
        }
#else
            (void)already_holding_dispatch_lock;
#endif
            return nullptr;
        case OCELOT_ISA_AVX2:
#if defined(OCELOT_HAS_KERNEL_AVX2) && (defined(__x86_64__) || defined(_M_X64))
        {
            uint32_t caps = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_ACQUIRE);
            if ((caps & kCapInitDone) == 0u) {
                if (already_holding_dispatch_lock) {
                    caps = compute_x86_caps_raw();
                    __atomic_store_n(&g_x86_caps_cache, caps, __ATOMIC_RELEASE);
                } else {
                    caps = detect_x86_caps_once();
                }
            }
            if ((caps & kCapAvx2Pclmul) != 0u) return ocelot_get_kernels_avx2();
        }
#endif
            return nullptr;
        case OCELOT_ISA_AVX2_GFNI:
#if defined(OCELOT_HAS_KERNEL_AVX2_GFNI) && (defined(__x86_64__) || defined(_M_X64))
        {
            uint32_t caps = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_ACQUIRE);
            if ((caps & kCapInitDone) == 0u) {
                if (already_holding_dispatch_lock) {
                    caps = compute_x86_caps_raw();
                    __atomic_store_n(&g_x86_caps_cache, caps, __ATOMIC_RELEASE);
                } else {
                    caps = detect_x86_caps_once();
                }
            }
            if ((caps & kCapAvx2GfniVpclmul) != 0u) return ocelot_get_kernels_avx2_gfni();
        }
#endif
            return nullptr;
        case OCELOT_ISA_AVX512:
#if defined(OCELOT_HAS_KERNEL_AVX512) && (defined(__x86_64__) || defined(_M_X64))
        {
            uint32_t caps = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_ACQUIRE);
            if ((caps & kCapInitDone) == 0u) {
                if (already_holding_dispatch_lock) {
                    caps = compute_x86_caps_raw();
                    __atomic_store_n(&g_x86_caps_cache, caps, __ATOMIC_RELEASE);
                } else {
                    caps = detect_x86_caps_once();
                }
            }
            if ((caps & kCapAvx512Vpclmul) != 0u) return ocelot_get_kernels_avx512();
        }
#endif
            return nullptr;
        case OCELOT_ISA_AVX512_GFNI_VAES:
#if defined(OCELOT_HAS_KERNEL_AVX512_GFNI_VAES) && (defined(__x86_64__) || defined(_M_X64))
        {
            uint32_t caps = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_ACQUIRE);
            if ((caps & kCapInitDone) == 0u) {
                if (already_holding_dispatch_lock) {
                    caps = compute_x86_caps_raw();
                    __atomic_store_n(&g_x86_caps_cache, caps, __ATOMIC_RELEASE);
                } else {
                    caps = detect_x86_caps_once();
                }
            }
            if ((caps & kCapAvx512GfniVaes) != 0u) return ocelot_get_kernels_avx512_gfni_vaes();
        }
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
        {
            uint32_t caps = __atomic_load_n(&g_arm64_caps_cache, __ATOMIC_ACQUIRE);
            if ((caps & 1u) == 0u) {
                if (already_holding_dispatch_lock) {
                    const bool ok = compute_arm64_pmull_aes_raw();
                    caps = 1u | (ok ? 2u : 0u);
                    __atomic_store_n(&g_arm64_caps_cache, caps, __ATOMIC_RELEASE);
                } else {
                    if (detect_arm64_pmull_aes_once()) return ocelot_get_kernels_neon_pmull();
                    return nullptr;
                }
            }
            if ((caps & 2u) != 0u) return ocelot_get_kernels_neon_pmull();
        }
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

static const OcelotKernelTable* g_auto_kt_cache = nullptr;
static uint32_t g_auto_status_cache = 0u; /* bit 8 = init, bits 0..7 = ocelot_status_t */

/* Fork-epoch-safe per-process CSPRNG base secret for internal ArenaKeySet tables [C1, R2-P1-04, N4] */
static uint64_t g_salt_ready_epoch = 0ULL;
static uint64_t g_salt_base_k0     = 0ULL;
static uint64_t g_salt_base_k1     = 0ULL;
static uint64_t g_salt_seq         = 0ULL;

static inline uint64_t mix64_salt(uint64_t z) noexcept {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

#if OCELOT_HAS_POSIX_FORK && !defined(__APPLE__) && !defined(__FreeBSD__) && !defined(__OpenBSD__) && !defined(__NetBSD__)
static size_t fill_from_dev_urandom(uint8_t* dst, size_t need) noexcept {
    int fd = -1;
    for (;;) {
#ifdef O_CLOEXEC
        fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
#else
        fd = open("/dev/urandom", O_RDONLY);
#endif
        if (fd >= 0 || errno != EINTR) break;
    }
    if (fd < 0) return 0u;
    size_t got = 0u;
    while (got < need) {
        const ssize_t nr = read(fd, dst + got, need - got);
        if (nr > 0) {
            got += static_cast<size_t>(nr);
            continue;
        }
        if (nr < 0 && errno == EINTR) continue;
        break;
    }
    close(fd);
    return got;
}
#endif

static bool fill_os_csprng_16b(uint8_t out[16], uint64_t& out_time_mix) noexcept {
    out_time_mix = 0x243F6A8885A308D3ULL;
#if defined(__linux__)
    size_t filled = 0u;
    while (filled < 16u) {
        const ssize_t got = getrandom(out + filled, 16u - filled, 0u);
        if (got > 0) {
            filled += static_cast<size_t>(got);
            continue;
        }
        if (got < 0 && errno == EINTR) continue;
        break;
    }
    if (filled < 16u) {
        filled += fill_from_dev_urandom(out + filled, 16u - filled);
    }
    struct timespec ts{};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    out_time_mix = (static_cast<uint64_t>(ts.tv_sec) << 32) ^
                   static_cast<uint64_t>(ts.tv_nsec) ^
                   static_cast<uint64_t>(getpid());
    return (filled == 16u);
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(out, 16u);
    out_time_mix = static_cast<uint64_t>(getpid());
    return true;
#elif OCELOT_HAS_POSIX_FORK
    /* Generic POSIX target: checked /dev/urandom entropy provider [R2-P2-07] */
    const size_t filled = fill_from_dev_urandom(out, 16u);
    out_time_mix = static_cast<uint64_t>(getpid());
    return (filled == 16u);
#elif defined(_WIN32)
    const NTSTATUS rc = BCryptGenRandom(nullptr, out, 16u, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    LARGE_INTEGER qpc{};
    QueryPerformanceCounter(&qpc);
    out_time_mix = static_cast<uint64_t>(qpc.QuadPart);
    return (rc == 0);
#elif defined(__wasi__)
    return (__wasi_random_get(out, 16u) == 0);
#elif defined(__EMSCRIPTEN__)
    return (getentropy(out, 16u) == 0);
#elif defined(__wasm__)
    /*
     * Freestanding wasm32-unknown-unknown (no WASI / Emscripten OS syscall table) [N4, P2-12]:
     *   - Embedding hosts processing untrusted collision-adversarial local keys on bare wasm32 may compile with
     *     `-DOCELOT_WASM_HOST_ENTROPY_FN=<import_fn>` (`extern "C" int import_fn(uint8_t* out16, size_t len)` -> 0 on success)
     *     to supply true host CSPRNG entropy without changing the frozen 31-symbol OCELOT_1.0 C99 ABI.
     *   - Without an imported host RNG, local `ArenaKeySet` salting falls back to per-session KDF mixing
     *     (`fallback_prf` in `ocelot_next_local_hash_salt`) + stack address mixing (reduced local-table DoS
     *     unpredictability when `session_id` is public; wire PRFs remain 100% keyed by `session_id` + `channel_exporter`).
     */
#  if defined(OCELOT_WASM_HOST_ENTROPY_FN)
    out_time_mix = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(out));
    return (::OCELOT_WASM_HOST_ENTROPY_FN(out, 16u) == 0);
#  else
    const uint64_t addr_mix = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(out));
    const uint64_t s0 = mix64_salt(addr_mix ^ 0x5741534D33325F30ULL);
    const uint64_t s1 = mix64_salt((addr_mix + 0x9E3779B97F4A7C15ULL) ^ 0x5741534D33325F31ULL);
    core_store_le64(out + 0, s0);
    core_store_le64(out + 8, s1);
    out_time_mix = addr_mix;
    return true;
#  endif
#else
    (void)out;
    return false;
#endif
}

static bool ensure_local_salt_for_current_process() noexcept {
    uint64_t cur_epoch = 0ULL;
    if (!try_current_fork_epoch(cur_epoch)) {
        return false;
    }
    if (__atomic_load_n(&g_salt_ready_epoch, __ATOMIC_ACQUIRE) == cur_epoch) {
        return true;
    }

    /* Fetch OS entropy OUTSIDE global spinlock so blocking syscalls never stall threads [Fable N4] */
    uint8_t entropy[16] = {};
    uint64_t t_mix = 0ULL;
    const bool ok = fill_os_csprng_16b(entropy, t_mix);
    if (!ok) {
        return (__atomic_load_n(&g_salt_ready_epoch, __ATOMIC_ACQUIRE) == cur_epoch);
    }

    acquire_epoch_spinlock(&g_salt_lock_epoch, cur_epoch);
    if (__atomic_load_n(&g_salt_ready_epoch, __ATOMIC_RELAXED) != cur_epoch) {
        const uint64_t aslr0 = static_cast<uint64_t>(
            reinterpret_cast<uintptr_t>(&ensure_local_salt_for_current_process));
        const uint64_t aslr1 = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(entropy));
        const uint64_t e0 = core_load_le64(entropy + 0) ^
                            mix64_salt(aslr0 ^ t_mix ^ (cur_epoch * 0x9E3779B97F4A7C15ULL));
        const uint64_t e1 = core_load_le64(entropy + 8) ^
                            mix64_salt(aslr1 ^ (t_mix * 0xBF58476D1CE4E5B9ULL) ^ cur_epoch);
        __atomic_store_n(&g_salt_base_k0, mix64_salt(e0), __ATOMIC_RELAXED);
        __atomic_store_n(&g_salt_base_k1, mix64_salt(e1 ^ 0x6A09E667F3BCC908ULL), __ATOMIC_RELAXED);
        __atomic_store_n(&g_salt_seq, 0ULL, __ATOMIC_RELAXED);
        __atomic_store_n(&g_salt_ready_epoch, cur_epoch, __ATOMIC_RELEASE);
    }
    release_epoch_spinlock(&g_salt_lock_epoch);
    return true;
}

} // namespace

bool ocelot_next_local_hash_salt(
    uint64_t& out_k0,
    uint64_t& out_k1,
    const OcelotPrfCtx* fallback_prf) noexcept {
    if (!ensure_local_salt_for_current_process()) {
        out_k0 = 0ULL;
        out_k1 = 0ULL;
        return false;
    }
    const uint64_t seq = __atomic_fetch_add(&g_salt_seq, 1ULL, __ATOMIC_RELAXED) + 1ULL;
    const uint64_t b0 = __atomic_load_n(&g_salt_base_k0, __ATOMIC_RELAXED);
    const uint64_t b1 = __atomic_load_n(&g_salt_base_k1, __ATOMIC_RELAXED);
    uint64_t p0 = 0ULL, p1 = 0ULL;
    if (fallback_prf) {
        p0 = fallback_prf->sip_item_k0 ^ fallback_prf->sip_mix_k0;
        p1 = fallback_prf->sip_item_k1 ^ fallback_prf->sip_mix_k1;
    }
    out_k0 = mix64_salt((b0 ^ p0) + seq * 0x9E3779B97F4A7C15ULL);
    out_k1 = mix64_salt((b1 ^ p1) + seq * 0xBF58476D1CE4E5B9ULL);
    return true;
}

const OcelotKernelTable* ocelot_resolve_kernels(
    ocelot_isa_t isa_override,
    ocelot_status_t* status_out) noexcept {
    if (isa_override == OCELOT_ISA_AUTO) {
        uint32_t st_cached = __atomic_load_n(&g_auto_status_cache, __ATOMIC_ACQUIRE);
        if ((st_cached & 0x100u) != 0u) {
            if (status_out) *status_out = static_cast<ocelot_status_t>(st_cached & 0xFFu);
            return __atomic_load_n(&g_auto_kt_cache, __ATOMIC_RELAXED);
        }

        uint64_t cur_epoch = 0ULL;
        const bool have_epoch = try_current_fork_epoch(cur_epoch);
        if (!have_epoch) {
            ocelot_isa_t env_req = OCELOT_ISA_AUTO;
#if OCELOT_HAS_STDLIB_ENV
            const char* env = getenv("OCELOT_FORCE_ISA");
            if (env && env[0]) {
                char* end = nullptr;
                const long v = strtol(env, &end, 10);
                if (end && *end == 0 && v >= 1 && v <= 9) {
                    env_req = static_cast<ocelot_isa_t>(v);
                }
            }
#endif
            const OcelotKernelTable* resolved = nullptr;
            ocelot_status_t resolved_st = OCELOT_OK;
            if (env_req != OCELOT_ISA_AUTO) {
                resolved = try_get_compiled_isa_unlocked(env_req, false);
                if (!resolved) resolved_st = OCELOT_UNSUPPORTED_ISA;
            } else {
                static const ocelot_isa_t kOrder[] = {
                    OCELOT_ISA_AVX512_GFNI_VAES, OCELOT_ISA_AVX512,
                    OCELOT_ISA_AVX2_GFNI, OCELOT_ISA_AVX2, OCELOT_ISA_SSSE3,
                    OCELOT_ISA_NEON_PMULL, OCELOT_ISA_NEON_V80,
                    OCELOT_ISA_WASM_SIMD128, OCELOT_ISA_SCALAR
                };
                for (ocelot_isa_t cand : kOrder) {
                    resolved = try_get_compiled_isa_unlocked(cand, false);
                    if (resolved) break;
                }
            }
            if (status_out) *status_out = resolved_st;
            return resolved;
        }
        acquire_epoch_spinlock(&g_dispatch_lock_epoch, cur_epoch);
        st_cached = __atomic_load_n(&g_auto_status_cache, __ATOMIC_RELAXED);
        if ((st_cached & 0x100u) == 0u) {
            const ocelot_isa_t env_req = parse_env_isa_locked();
            const OcelotKernelTable* resolved = nullptr;
            ocelot_status_t resolved_st = OCELOT_OK;

            if (env_req != OCELOT_ISA_AUTO) {
                if (env_req < OCELOT_ISA_SCALAR || env_req > OCELOT_ISA_WASM_SIMD128) {
                    resolved_st = OCELOT_UNSUPPORTED_ISA;
                } else {
                    resolved = try_get_compiled_isa_unlocked(env_req, true);
                    if (!resolved) resolved_st = OCELOT_UNSUPPORTED_ISA;
                }
            } else {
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
                    resolved = try_get_compiled_isa_unlocked(cand, true);
                    if (resolved) break;
                }
                if (!resolved) resolved = ocelot_get_kernels_scalar();
            }

            __atomic_store_n(&g_auto_kt_cache, resolved, __ATOMIC_RELAXED);
            st_cached = 0x100u | static_cast<uint32_t>(resolved_st);
            __atomic_store_n(&g_auto_status_cache, st_cached, __ATOMIC_RELEASE);
        }
        const OcelotKernelTable* out_kt = __atomic_load_n(&g_auto_kt_cache, __ATOMIC_RELAXED);
        release_epoch_spinlock(&g_dispatch_lock_epoch);
        if (status_out) *status_out = static_cast<ocelot_status_t>(st_cached & 0xFFu);
        return out_kt;
    }

    if (isa_override < OCELOT_ISA_SCALAR || isa_override > OCELOT_ISA_WASM_SIMD128) {
        if (status_out) *status_out = OCELOT_UNSUPPORTED_ISA;
        return nullptr;
    }
    const OcelotKernelTable* kt = try_get_compiled_isa_unlocked(isa_override, false);
    if (!kt) {
        if (status_out) *status_out = OCELOT_UNSUPPORTED_ISA;
        return nullptr;
    }
    if (status_out) *status_out = OCELOT_OK;
    return kt;
}


#if defined(OCELOT_HAS_KERNEL_SYNC_SSSE3) && (defined(__x86_64__) || defined(_M_X64) || defined(__i386__))
static const OcelotKernelTable* get_pure_ssse3_sync_kernels() noexcept {
    const uint32_t caps = detect_x86_caps_once();
    return ((caps & kCapSsse3Only) != 0u) ? ocelot_get_sync_kernels_ssse3_pure() : nullptr;
}
#endif

const OcelotKernelTable* ocelot_resolve_sync_kernels(
    ocelot_isa_t isa_override,
    ocelot_status_t* status_out) noexcept {
#if defined(OCELOT_HAS_KERNEL_SYNC_SSSE3) && (defined(__x86_64__) || defined(_M_X64) || defined(__i386__))
    if (isa_override == OCELOT_ISA_SSSE3) {
        const OcelotKernelTable* kt = get_pure_ssse3_sync_kernels();
        if (!kt) {
            if (status_out) *status_out = OCELOT_UNSUPPORTED_ISA;
            return nullptr;
        }
        if (status_out) *status_out = OCELOT_OK;
        return kt;
    }
#endif
    ocelot_status_t st = OCELOT_OK;
    const OcelotKernelTable* kt = ocelot_resolve_kernels(isa_override, &st);
#if defined(OCELOT_HAS_KERNEL_SYNC_SSSE3) && (defined(__x86_64__) || defined(_M_X64) || defined(__i386__))
    if (isa_override == OCELOT_ISA_AUTO) {
        uint64_t cur_epoch = 0ULL;
        ocelot_isa_t env_req = OCELOT_ISA_AUTO;
        if (try_current_fork_epoch(cur_epoch)) {
            acquire_epoch_spinlock(&g_dispatch_lock_epoch, cur_epoch);
            env_req = parse_env_isa_locked();
            release_epoch_spinlock(&g_dispatch_lock_epoch);
        }
        if (env_req == OCELOT_ISA_SSSE3) {
            const OcelotKernelTable* skt = get_pure_ssse3_sync_kernels();
            if (skt) {
                if (status_out) *status_out = OCELOT_OK;
                return skt;
            }
        } else if (env_req == OCELOT_ISA_AUTO && kt && kt->isa_id == OCELOT_ISA_SCALAR) {
            const OcelotKernelTable* skt = get_pure_ssse3_sync_kernels();
            if (skt) {
                if (status_out) *status_out = OCELOT_OK;
                return skt;
            }
        }
    }
#endif
    if (status_out) *status_out = st;
    return kt;
}

} // namespace ocelot
