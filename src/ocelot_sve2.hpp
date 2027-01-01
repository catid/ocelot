// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <sys/auxv.h>
#include <asm/hwcap.h>

namespace ocelot_sve2 {
static inline bool available() noexcept {
    constexpr unsigned long base = HWCAP_ASIMD | HWCAP_SHA3 | HWCAP_SVE | HWCAP_AES | HWCAP_PMULL;
    constexpr unsigned long ext = HWCAP2_SVE2 | HWCAP2_SVEAES | HWCAP2_SVEPMULL | HWCAP2_SVEBITPERM;
    return (getauxval(AT_HWCAP) & base) == base && (getauxval(AT_HWCAP2) & ext) == ext;
}
void product(const uint64_t*, const uint64_t*, uint64_t*, size_t) noexcept;
void odd(const uint64_t*, size_t, uint64_t*) noexcept;
void eliminate(uint64_t*, size_t, uint64_t, uint64_t) noexcept;
void prepare48(uint64_t*, uint64_t*, uint64_t*, uint64_t*, uint64_t*, uint64_t*, uint64_t*, uint64_t*) noexcept;
}
