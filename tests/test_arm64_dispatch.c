/* SPDX-License-Identifier: BSD-3-Clause */
#include "ocelot.h"
#include <string.h>
#include <sys/auxv.h>

/* Only the static library in this test sees the simulated Linux auxv.
 * Resolve the tables without executing instructions the host might lack. */
static unsigned long hwcap;
static unsigned calls;

unsigned long __wrap_getauxval(unsigned long type) {
    ++calls;
    if (type == AT_HWCAP) return hwcap;
    return 0;
}

int main(int argc, char **argv) {
    const unsigned long simd = 1UL << 1, aes = 1UL << 3, pmull = 1UL << 4, dot = 1UL << 20;
    ocelot_isa_t expected = OCELOT_ISA_NEON_V80, active = OCELOT_ISA_AUTO;
    if (argc != 2) return 1;
    if (!strcmp(argv[1], "pi34")) {
        hwcap = simd;
    } else if (!strcmp(argv[1], "pi5")) {
        hwcap = simd | aes | pmull | dot;
        expected = OCELOT_ISA_NEON_PMULL;
    } else if (!strcmp(argv[1], "aes_only")) {
        hwcap = simd | aes;
    } else if (!strcmp(argv[1], "pmull_only")) {
        hwcap = simd | pmull;
    } else if (!strcmp(argv[1], "no_simd")) {
        hwcap = 0;
        expected = OCELOT_ISA_SCALAR;
    } else {
        return 1;
    }
    if (ocelot_active_isa(OCELOT_ISA_AUTO, &active) != OCELOT_OK || active != expected) return 2;
    if (ocelot_active_isa(OCELOT_ISA_NEON_PMULL, &active) !=
        (expected == OCELOT_ISA_NEON_PMULL ? OCELOT_OK : OCELOT_UNSUPPORTED_ISA)) return 3;
    if (ocelot_active_isa(OCELOT_ISA_NEON_V80, &active) !=
        (hwcap & simd ? OCELOT_OK : OCELOT_UNSUPPORTED_ISA)) return 4;
    return calls == 2 ? 0 : 5;
}
