/*
 * Ocelot Portable Compiler Intrinsics & Atomics Shim (MSVC cl.exe / GCC / Clang)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * On GCC and Clang, this header defines nothing (+0 instruction delta).
 * On native Windows MSVC cl.exe, it provides C++20 equivalents for GCC/Clang
 * bit-scan, branch-hint, spin-pause, and __atomic_* builtins.
 */

#ifndef OCELOT_INTERNAL_PORTABILITY_HPP
#define OCELOT_INTERNAL_PORTABILITY_HPP

#if defined(_MSC_VER) && !defined(__clang__)
#include <atomic>
#include <intrin.h>
#include <stdint.h>

#ifndef __ATOMIC_RELAXED
#define __ATOMIC_RELAXED 0
#define __ATOMIC_CONSUME 1
#define __ATOMIC_ACQUIRE 2
#define __ATOMIC_RELEASE 3
#define __ATOMIC_ACQ_REL 4
#define __ATOMIC_SEQ_CST 5
#endif

static __forceinline long __builtin_expect(long exp_val, long /*c*/) noexcept {
    return exp_val;
}

static __forceinline int __builtin_clz(unsigned int x) noexcept {
    unsigned long idx = 0ul;
    _BitScanReverse(&idx, x);
    return static_cast<int>(31ul - idx);
}

static __forceinline int __builtin_clzll(unsigned long long x) noexcept {
#if defined(_M_X64) || defined(_M_ARM64)
    unsigned long idx = 0ul;
    _BitScanReverse64(&idx, x);
    return static_cast<int>(63ul - idx);
#else
    unsigned long idx = 0ul;
    const unsigned long hi = static_cast<unsigned long>(x >> 32u);
    if (hi != 0ul) {
        _BitScanReverse(&idx, hi);
        return static_cast<int>(31ul - idx);
    }
    _BitScanReverse(&idx, static_cast<unsigned long>(x));
    return static_cast<int>(63ul - idx);
#endif
}

static __forceinline int __builtin_ctz(unsigned int x) noexcept {
    unsigned long idx = 0ul;
    _BitScanForward(&idx, x);
    return static_cast<int>(idx);
}

static __forceinline int __builtin_ctzll(unsigned long long x) noexcept {
#if defined(_M_X64) || defined(_M_ARM64)
    unsigned long idx = 0ul;
    _BitScanForward64(&idx, x);
    return static_cast<int>(idx);
#else
    unsigned long idx = 0ul;
    const unsigned long lo = static_cast<unsigned long>(x);
    if (lo != 0ul) {
        _BitScanForward(&idx, lo);
        return static_cast<int>(idx);
    }
    _BitScanForward(&idx, static_cast<unsigned long>(x >> 32u));
    return static_cast<int>(32ul + idx);
#endif
}

#if defined(_M_IX86) || defined(_M_X64)
static __forceinline void __builtin_ia32_pause() noexcept {
    _mm_pause();
}
#endif

static constexpr std::memory_order ocelot_msvc_memorder(int mo) noexcept {
    switch (mo) {
        case __ATOMIC_RELAXED: return std::memory_order_relaxed;
        case __ATOMIC_CONSUME:
        case __ATOMIC_ACQUIRE: return std::memory_order_acquire;
        case __ATOMIC_RELEASE: return std::memory_order_release;
        case __ATOMIC_ACQ_REL: return std::memory_order_acq_rel;
        default:               return std::memory_order_seq_cst;
    }
}

template <typename T>
static __forceinline T __atomic_load_n(const T* ptr, int mo) noexcept {
    return std::atomic_ref<T>(*const_cast<T*>(ptr)).load(ocelot_msvc_memorder(mo));
}

template <typename T, typename V>
static __forceinline void __atomic_store_n(T* ptr, V val, int mo) noexcept {
    std::atomic_ref<T>(*ptr).store(static_cast<T>(val), ocelot_msvc_memorder(mo));
}

template <typename T, typename V>
static __forceinline T __atomic_fetch_add(T* ptr, V val, int mo) noexcept {
    return std::atomic_ref<T>(*ptr).fetch_add(static_cast<T>(val), ocelot_msvc_memorder(mo));
}

template <typename T, typename V>
static __forceinline T __atomic_fetch_or(T* ptr, V val, int mo) noexcept {
    return std::atomic_ref<T>(*ptr).fetch_or(static_cast<T>(val), ocelot_msvc_memorder(mo));
}

template <typename T, typename V>
static __forceinline bool __atomic_compare_exchange_n(
    T* ptr, T* expected, V desired, bool weak, int succ_mo, int fail_mo) noexcept
{
    std::atomic_ref<T> ref(*ptr);
    if (weak) {
        return ref.compare_exchange_weak(
            *expected, static_cast<T>(desired),
            ocelot_msvc_memorder(succ_mo), ocelot_msvc_memorder(fail_mo));
    }
    return ref.compare_exchange_strong(
        *expected, static_cast<T>(desired),
        ocelot_msvc_memorder(succ_mo), ocelot_msvc_memorder(fail_mo));
}

template <typename T, typename V>
static __forceinline T __atomic_fetch_sub(T* ptr, V val, int mo) noexcept {
    return std::atomic_ref<T>(*ptr).fetch_sub(static_cast<T>(val), ocelot_msvc_memorder(mo));
}

template <typename T, typename V>
static __forceinline T __atomic_add_fetch(T* ptr, V val, int mo) noexcept {
    const T step = static_cast<T>(val);
    return std::atomic_ref<T>(*ptr).fetch_add(step, ocelot_msvc_memorder(mo)) + step;
}

template <typename T, typename V>
static __forceinline T __atomic_exchange_n(T* ptr, V val, int mo) noexcept {
    return std::atomic_ref<T>(*ptr).exchange(static_cast<T>(val), ocelot_msvc_memorder(mo));
}

#endif /* defined(_MSC_VER) && !defined(__clang__) */

#if defined(_MSC_VER) && !defined(__clang__)
#  define OCELOT_PORTABLE_FORCE_INLINE __forceinline
#elif defined(__GNUC__) || defined(__clang__)
#  define OCELOT_PORTABLE_FORCE_INLINE __attribute__((always_inline)) inline
#else
#  define OCELOT_PORTABLE_FORCE_INLINE inline
#endif

#endif /* OCELOT_INTERNAL_PORTABILITY_HPP */
