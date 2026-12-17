/*
 * Ocelot Runtime CPU Capability Detection, Kernel Vtable Dispatcher & Local Hash Salt CSPRNG
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Baseline compilation flags ONLY (zero SIMD intrinsics, zero .init_array static constructors, zero __cxa_guard).
 */

#include "ocelot_core_internal.hpp"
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

#if defined(__linux__)
#  include <errno.h>
#  include <fcntl.h>
#  include <sys/random.h>
#  include <time.h>
#  include <unistd.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#  include <stdlib.h>
#  include <time.h>
#  include <unistd.h>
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

namespace ocelot {
namespace {

static inline void spin_pause() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ volatile("pause" ::: "memory");
#elif defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#endif
}

static inline uint32_t current_process_token() noexcept {
#if defined(_WIN32) || defined(__wasi__) || defined(__EMSCRIPTEN__)
    return 1u;
#else
    const uint32_t p = static_cast<uint32_t>(getpid());
    return (p != 0u) ? p : 1u;
#endif
}

/*
 * Fork-safe PID-tagged spinlock (`0` = unlocked, else owner `pid` token).
 * If a parent process forked while another thread held `lock_var == parent_pid`,
 * `cur_pid != parent_pid` in the child steals ownership cleanly instead of spinning
 * forever on a non-existent thread, while same-PID child threads still serialize!
 */
static inline void acquire_pid_spinlock(uint32_t* lock_var, uint32_t cur_pid) noexcept {
    for (;;) {
        uint32_t cur = __atomic_load_n(lock_var, __ATOMIC_ACQUIRE);
        if (cur == 0u || cur != cur_pid) {
            if (__atomic_compare_exchange_n(
                    lock_var, &cur, cur_pid, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                return;
            }
        }
        spin_pause();
    }
}

static inline void release_pid_spinlock(uint32_t* lock_var) noexcept {
    __atomic_store_n(lock_var, 0u, __ATOMIC_RELEASE);
}

static uint32_t g_dispatch_lock = 0u;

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

enum X86CapBits : uint32_t {
    kCapInitDone        = 1u << 0,
    kCapSsse3Pclmul     = 1u << 1,
    kCapAvx2Pclmul      = 1u << 2,
    kCapAvx2GfniVpclmul = 1u << 3,
    kCapAvx512Vpclmul   = 1u << 4,
    kCapAvx512GfniVaes  = 1u << 5
};

static uint32_t g_x86_caps_cache = 0u;

[[maybe_unused]] static uint32_t compute_x86_caps_raw() noexcept {
    uint32_t c = kCapInitDone;
#if defined(__GNUC__) || defined(__clang__)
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

    acquire_pid_spinlock(&g_dispatch_lock, current_process_token());
    cached = __atomic_load_n(&g_x86_caps_cache, __ATOMIC_RELAXED);
    if ((cached & kCapInitDone) == 0u) {
        cached = compute_x86_caps_raw();
        __atomic_store_n(&g_x86_caps_cache, cached, __ATOMIC_RELEASE);
    }
    release_pid_spinlock(&g_dispatch_lock);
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

    acquire_pid_spinlock(&g_dispatch_lock, current_process_token());
    cached = __atomic_load_n(&g_arm64_caps_cache, __ATOMIC_RELAXED);
    if ((cached & 1u) == 0u) {
        const bool ok = compute_arm64_pmull_aes_raw();
        cached = 1u | (ok ? 2u : 0u);
        __atomic_store_n(&g_arm64_caps_cache, cached, __ATOMIC_RELEASE);
    }
    release_pid_spinlock(&g_dispatch_lock);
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
    const char* env = getenv("OCELOT_FORCE_ISA");
    if (env && env[0]) {
        char* end = nullptr;
        const long v = strtol(env, &end, 10);
        if (end && *end == 0 && v >= 1 && v <= 9) {
            parsed = static_cast<ocelot_isa_t>(v);
        }
    }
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

/* Fork-safe per-process CSPRNG base secret for internal ArenaKeySet tables [C1, P1-05, P1-06] */
static uint32_t g_salt_lock      = 0u;
static uint32_t g_salt_ready_pid = 0u;
static uint32_t g_salt_entropy_ok = 0u;
static uint64_t g_salt_base_k0   = 0ULL;
static uint64_t g_salt_base_k1   = 0ULL;
static uint64_t g_salt_seq       = 0ULL;

static inline uint64_t mix64_salt(uint64_t z) noexcept {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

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
        const int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            while (filled < 16u) {
                const ssize_t nr = read(fd, out + filled, 16u - filled);
                if (nr > 0) {
                    filled += static_cast<size_t>(nr);
                    continue;
                }
                if (nr < 0 && errno == EINTR) continue;
                break;
            }
            close(fd);
        }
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
#else
    return false;
#endif
}

static bool ensure_local_salt_for_current_process() noexcept {
    const uint32_t cur_pid = current_process_token();
    if (__atomic_load_n(&g_salt_ready_pid, __ATOMIC_ACQUIRE) == cur_pid) {
        return (__atomic_load_n(&g_salt_entropy_ok, __ATOMIC_RELAXED) != 0u);
    }

    acquire_pid_spinlock(&g_salt_lock, cur_pid);
    if (__atomic_load_n(&g_salt_ready_pid, __ATOMIC_RELAXED) != cur_pid) {
        uint8_t entropy[16] = {};
        uint64_t t_mix = 0ULL;
        const bool ok = fill_os_csprng_16b(entropy, t_mix);
        if (ok) {
            const uint64_t aslr0 = static_cast<uint64_t>(
                reinterpret_cast<uintptr_t>(&ensure_local_salt_for_current_process));
            const uint64_t aslr1 = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(entropy));
            const uint64_t e0 = core_load_le64(entropy + 0) ^
                                mix64_salt(aslr0 ^ t_mix ^ 0x9E3779B97F4A7C15ULL);
            const uint64_t e1 = core_load_le64(entropy + 8) ^
                                mix64_salt(aslr1 ^ (t_mix * 0xBF58476D1CE4E5B9ULL));
            __atomic_store_n(&g_salt_base_k0, mix64_salt(e0), __ATOMIC_RELAXED);
            __atomic_store_n(&g_salt_base_k1, mix64_salt(e1 ^ 0x6A09E667F3BCC908ULL), __ATOMIC_RELAXED);
            __atomic_store_n(&g_salt_seq, 0ULL, __ATOMIC_RELAXED);
            __atomic_store_n(&g_salt_entropy_ok, 1u, __ATOMIC_RELAXED);
            __atomic_store_n(&g_salt_ready_pid, cur_pid, __ATOMIC_RELEASE);
        } else {
            __atomic_store_n(&g_salt_entropy_ok, 0u, __ATOMIC_RELAXED);
            release_pid_spinlock(&g_salt_lock);
            return false;
        }
    }
    const bool ready_ok = (__atomic_load_n(&g_salt_entropy_ok, __ATOMIC_RELAXED) != 0u);
    release_pid_spinlock(&g_salt_lock);
    return ready_ok;
}

} // namespace

bool ocelot_next_local_hash_salt(uint64_t& out_k0, uint64_t& out_k1) noexcept {
    if (!ensure_local_salt_for_current_process()) {
        out_k0 = 0ULL;
        out_k1 = 0ULL;
        return false;
    }
    const uint64_t seq = __atomic_fetch_add(&g_salt_seq, 1ULL, __ATOMIC_RELAXED) + 1ULL;
    const uint64_t b0 = __atomic_load_n(&g_salt_base_k0, __ATOMIC_RELAXED);
    const uint64_t b1 = __atomic_load_n(&g_salt_base_k1, __ATOMIC_RELAXED);
    out_k0 = mix64_salt(b0 + seq * 0x9E3779B97F4A7C15ULL);
    out_k1 = mix64_salt(b1 + seq * 0xBF58476D1CE4E5B9ULL);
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

        acquire_pid_spinlock(&g_dispatch_lock, current_process_token());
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
        release_pid_spinlock(&g_dispatch_lock);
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

} // namespace ocelot
