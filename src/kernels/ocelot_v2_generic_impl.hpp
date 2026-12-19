/*
 * OCELOT_2.0 (`OC20`) Shared Multi-ISA Kernel Skeleton (`Slots 10..13`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Stage-1 < 2 KiB self-reciprocal RS remainder constant-halving schedule:
 * Correspondence with Jeff Reid <jeffareid@jeffareid.net>
 */

static inline uint32_t tu_v2_rd_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8u) |
           (static_cast<uint32_t>(p[2]) << 16u) |
           (static_cast<uint32_t>(p[3]) << 24u);
}

static inline uint64_t tu_v2_rd_le64(const uint8_t* p) noexcept {
    return static_cast<uint64_t>(tu_v2_rd_le32(p)) |
           (static_cast<uint64_t>(tu_v2_rd_le32(p + 4)) << 32u);
}

static inline void tu_v2_wr_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8u);
    p[2] = static_cast<uint8_t>(v >> 16u);
    p[3] = static_cast<uint8_t>(v >> 24u);
}

static inline void tu_v2_wr_le64(uint8_t* p, uint64_t v) noexcept {
    tu_v2_wr_le32(p, static_cast<uint32_t>(v));
    tu_v2_wr_le32(p + 4, static_cast<uint32_t>(v >> 32u));
}

static inline void tu_v2_accum_dual_vtc(
    uint64_t& acc_lo,
    uint64_t& acc_hi,
    uint32_t& acc_g32,
    uint64_t hlo,
    uint64_t hhi,
    uint32_t h32,
    int32_t sign) noexcept {
    if (sign >= 0) {
        const uint64_t nlo = acc_lo + hlo;
        acc_hi += hhi + ((nlo < acc_lo) ? 1ULL : 0ULL);
        acc_lo = nlo;
        acc_g32 += h32;
    } else {
        const uint64_t borrow = (acc_lo < hlo) ? 1ULL : 0ULL;
        acc_lo -= hlo;
        acc_hi -= hhi + borrow;
        acc_g32 -= h32;
    }
}

static inline void tu_v2_aff_qword_to_nibble_luts(
    uint64_t A,
    uint8_t out_lo[16],
    uint8_t out_hi[16]) noexcept {
    uint8_t img[8] = {};
    for (unsigned in_b = 0u; in_b < 8u; ++in_b) {
        uint8_t col = 0u;
        for (unsigned out_b = 0u; out_b < 8u; ++out_b) {
            const uint8_t row = static_cast<uint8_t>(A >> (8u * (7u - out_b)));
            if ((row >> in_b) & 1u) {
                col |= static_cast<uint8_t>(1u << out_b);
            }
        }
        img[in_b] = col;
    }
    for (unsigned nib = 0u; nib < 16u; ++nib) {
        out_lo[nib] = static_cast<uint8_t>(
            ((nib & 1u) ? img[0] : 0u) ^
            ((nib & 2u) ? img[1] : 0u) ^
            ((nib & 4u) ? img[2] : 0u) ^
            ((nib & 8u) ? img[3] : 0u));
        out_hi[nib] = static_cast<uint8_t>(
            ((nib & 1u) ? img[4] : 0u) ^
            ((nib & 2u) ? img[5] : 0u) ^
            ((nib & 4u) ? img[6] : 0u) ^
            ((nib & 8u) ? img[7] : 0u));
    }
}

static void tu_v2_feistel_vtc_batch(
    const OcelotV2PrpCtx* prp,
    const void* in_buf,
    size_t count,
    uint32_t op_mode,
    void* out_buf,
    uint64_t* io_vtc_lo,
    uint64_t* io_vtc_hi,
    uint32_t* io_vtc_g32,
    int32_t vtc_sign) noexcept {
    if (!prp) return;
    if (op_mode == OCELOT_V2_PRP_AES2_MAC16) {
        if (!in_buf || !out_buf) return;
        const uint8_t* steps = static_cast<const uint8_t*>(in_buf);
        uint64_t st_lo = 0ULL;
        uint64_t st_hi = 0ULL;
        for (size_t s = 0u; s < count; ++s) {
            const uint8_t* pre_xor = steps + s * 32u;
            const uint8_t* rk_step = pre_xor + 16u;
            st_lo ^= tu_v2_rd_le64(pre_xor + 0u);
            st_hi ^= tu_v2_rd_le64(pre_xor + 8u);
            tu_v2_aesenc1_u64x2(st_lo, st_hi, tu_v2_rd_le64(rk_step + 0u), tu_v2_rd_le64(rk_step + 8u));
        }
        uint8_t* ob = static_cast<uint8_t*>(out_buf);
        tu_v2_wr_le64(ob + 0u, st_lo);
        tu_v2_wr_le64(ob + 8u, st_hi);
        return;
    }
    if (count == 0u || !in_buf) return;

    const bool want_vtc = (io_vtc_lo != nullptr && io_vtc_hi != nullptr && io_vtc_g32 != nullptr);
    uint64_t acc_lo = want_vtc ? *io_vtc_lo : 0ULL;
    uint64_t acc_hi = want_vtc ? *io_vtc_hi : 0ULL;
    uint32_t acc_g32 = want_vtc ? *io_vtc_g32 : 0u;
    const uint8_t* src = static_cast<const uint8_t*>(in_buf);
    uint8_t* dst = static_cast<uint8_t*>(out_buf);

    const uint64_t rk0_lo = tu_v2_rd_le64(prp->rk[0] + 0u), rk0_hi = tu_v2_rd_le64(prp->rk[0] + 8u);
    const uint64_t rk1_lo = tu_v2_rd_le64(prp->rk[1] + 0u), rk1_hi = tu_v2_rd_le64(prp->rk[1] + 8u);
    const uint64_t rk2_lo = tu_v2_rd_le64(prp->rk[2] + 0u), rk2_hi = tu_v2_rd_le64(prp->rk[2] + 8u);
    const uint64_t rk3_lo = tu_v2_rd_le64(prp->rk[3] + 0u), rk3_hi = tu_v2_rd_le64(prp->rk[3] + 8u);
    const uint64_t rk4_lo = tu_v2_rd_le64(prp->rk[4] + 0u), rk4_hi = tu_v2_rd_le64(prp->rk[4] + 8u);
    const uint64_t rk5_lo = tu_v2_rd_le64(prp->rk[5] + 0u), rk5_hi = tu_v2_rd_le64(prp->rk[5] + 8u);
    auto get_rk_lo = [&](unsigned idx) noexcept -> uint64_t {
        switch (idx) {
            case 0u: return rk0_lo;
            case 1u: return rk1_lo;
            case 2u: return rk2_lo;
            default: return rk3_lo;
        }
    };
    auto get_rk_hi = [&](unsigned idx) noexcept -> uint64_t {
        switch (idx) {
            case 0u: return rk0_hi;
            case 1u: return rk1_hi;
            case 2u: return rk2_hi;
            default: return rk3_hi;
        }
    };

    if (op_mode == OCELOT_V2_PRP_FWD8_VTC || op_mode == OCELOT_V2_PRP_INV8_VTC) {
        const bool is_fwd = (op_mode == OCELOT_V2_PRP_FWD8_VTC);
        for (size_t i = 0u; i < count; ++i) {
            const uint64_t in_w = tu_v2_rd_le64(src + i * 8u);
            uint32_t L = static_cast<uint32_t>(in_w);
            uint32_t R = static_cast<uint32_t>(in_w >> 32u);
            if (is_fwd) {
                for (unsigned r = 0u; r < 4u; ++r) {
                    uint64_t blo = static_cast<uint64_t>(R);
                    uint64_t bhi = 0ULL;
                    tu_v2_aesenc1_u64x2(blo, bhi, get_rk_lo(r), get_rk_hi(r));
                    tu_v2_aesenc1_u64x2(blo, bhi, get_rk_lo((r + 1u) & 3u), get_rk_hi((r + 1u) & 3u));
                    const uint32_t nR = L ^ static_cast<uint32_t>(blo);
                    L = R;
                    R = nR;
                }
            } else {
                for (int r = 3; r >= 0; --r) {
                    const unsigned ru = static_cast<unsigned>(r);
                    uint64_t blo = static_cast<uint64_t>(L);
                    uint64_t bhi = 0ULL;
                    tu_v2_aesenc1_u64x2(blo, bhi, get_rk_lo(ru), get_rk_hi(ru));
                    tu_v2_aesenc1_u64x2(blo, bhi, get_rk_lo((ru + 1u) & 3u), get_rk_hi((ru + 1u) & 3u));
                    const uint32_t oL = R ^ static_cast<uint32_t>(blo);
                    R = L;
                    L = oL;
                }
            }
            const uint64_t out_w = (static_cast<uint64_t>(R) << 32u) | static_cast<uint64_t>(L);
            if (dst) tu_v2_wr_le64(dst + i * 8u, out_w);
            if (want_vtc) {
                const uint64_t x_val = is_fwd ? in_w : out_w;
                const uint64_t y_val = is_fwd ? out_w : in_w;
                uint64_t vlo = y_val;
                uint64_t vhi = x_val;
                tu_v2_aesenc1_u64x2(vlo, vhi, rk4_lo, rk4_hi);
                tu_v2_aesenc1_u64x2(vlo, vhi, rk5_lo, rk5_hi);
                const uint64_t hlo = (vlo ^ y_val) | 1ULL;
                const uint64_t hhi = vhi ^ x_val;
                const uint32_t h32 = static_cast<uint32_t>((hlo ^ (hhi >> 32u)) | 1ULL);
                tu_v2_accum_dual_vtc(acc_lo, acc_hi, acc_g32, hlo, hhi, h32, vtc_sign);
            }
        }
    } else if (op_mode == OCELOT_V2_PRP_KEY32_WHITEN || op_mode == OCELOT_V2_PRP_KEY32_RAW_H0) {
        const bool do_whiten = (op_mode == OCELOT_V2_PRP_KEY32_WHITEN);
        for (size_t i = 0u; i < count; ++i) {
            const uint8_t* kp = src + i * 32u;
            const uint64_t kp0 = tu_v2_rd_le64(kp + 0u);
            const uint64_t kp1 = tu_v2_rd_le64(kp + 8u);
            const uint64_t kp2 = tu_v2_rd_le64(kp + 16u);
            const uint64_t kp3 = tu_v2_rd_le64(kp + 24u);
            if (want_vtc) {
                uint64_t h0_lo = kp0 ^ rk4_lo;
                uint64_t h0_hi = kp1 ^ rk4_hi;
                tu_v2_aesenc1_u64x2(h0_lo, h0_hi, kp2, kp3);
                tu_v2_aesenc1_u64x2(h0_lo, h0_hi, rk5_lo, rk5_hi);

                uint64_t h1_lo = kp2 ^ rk5_lo;
                uint64_t h1_hi = kp3 ^ rk5_hi;
                tu_v2_aesenc1_u64x2(h1_lo, h1_hi, kp0, kp1);
                tu_v2_aesenc1_u64x2(h1_lo, h1_hi, rk4_lo, rk4_hi);

                const uint64_t hlo = (h0_lo ^ h1_lo ^ kp0 ^ kp2) | 1ULL;
                const uint64_t hhi = h0_hi ^ h1_hi ^ kp1 ^ kp3;
                const uint32_t h32 = static_cast<uint32_t>(((hlo * 0x9E3779B97F4A7C15ULL) >> 32u) ^ hhi) | 1u;
                tu_v2_accum_dual_vtc(acc_lo, acc_hi, acc_g32, hlo, hhi, h32, vtc_sign);
            }
            if (dst) {
                uint64_t w0 = kp0;
                if (do_whiten) {
                    uint64_t m_lo = kp1;
                    uint64_t m_hi = kp2;
                    tu_v2_aesenc1_u64x2(m_lo, m_hi, rk2_lo, rk2_hi);
                    tu_v2_aesenc1_u64x2(m_lo, m_hi, kp3 ^ rk3_lo, rk3_hi);
                    w0 ^= m_lo ^ m_hi;
                }
                tu_v2_wr_le64(dst + i * 8u, w0);
            }
        }
    }

    if (want_vtc) {
        *io_vtc_lo = acc_lo;
        *io_vtc_hi = acc_hi;
        *io_vtc_g32 = acc_g32;
    }
}

#ifndef OCELOT_V2_CUSTOM_SR_IRS
static void tu_v2_sr_irs_encode_planes128(
    const uint8_t* planes_256x128,
    uint32_t m_checks,
    uint8_t* out_rem_256x128,
    uint8_t* scratch_44k) noexcept {
    if (m_checks == 0u || m_checks > 256u) return;
    if (m_checks == 1u) {
        memcpy(out_rem_256x128, planes_256x128, 128u);
        for (uint32_t u = 1u; u < 256u; ++u) {
            tu_v2_xor128(out_rem_256x128, planes_256x128 + u * 128u);
        }
        return;
    }
    if (m_checks == 256u) {
        memcpy(out_rem_256x128, planes_256x128, 256u * 128u);
        return;
    }
    if (m_checks >= kV2HybridLchMinM) {
        /* 33 <= m <= 255: Cantor/LCH-basis Pruned Transposed Additive FFT */
        uint8_t* work = scratch_44k;
        memcpy(work, planes_256x128, 256u * 128u);
        for (uint32_t k = 0u; k < 8u; ++k) {
            const uint32_t half = 1u << k;
            const uint32_t step = half << 1u;
            for (uint32_t base = 0u; base < 256u; base += step) {
                if (k == 7u && m_checks <= 128u) {
                    for (uint32_t i = 0u; i < m_checks; ++i) {
                        uint8_t* dst = out_rem_256x128 + i * 128u;
                        memcpy(dst, work + i * 128u, 128u);
                        tu_v2_xor128(dst, work + (128u + i) * 128u);
                    }
                    return;
                }
                if (k == 6u && m_checks <= 64u) {
                    for (uint32_t i = 0u; i < m_checks; ++i) {
                        tu_v2_xor128(work + (base + i) * 128u, work + (base + 64u + i) * 128u);
                    }
                    continue;
                }
                const uint8_t w = kV2Gf256.afft_skew[k][base];
                for (uint32_t i = 0u; i < half; ++i) {
                    uint8_t* lo_p = work + (base + i) * 128u;
                    uint8_t* hi_p = work + (base + half + i) * 128u;
                    tu_v2_xor128(lo_p, hi_p);
                    tu_v2_gf256_mul128_xor(hi_p, lo_p, w);
                }
            }
        }
        memcpy(out_rem_256x128, work, m_checks * 128u);
        return;
    }

    uint8_t* ring   = scratch_44k;            /* 256 * 128 = 32,768 B */
    uint8_t* e_acc  = scratch_44k + 32768u;   /* 128 B */
    uint8_t* fb_buf = scratch_44k + 32896u;   /* 128 B */
    uint8_t* gtmp   = scratch_44k + 33024u;   /* 256 B */

    uint8_t b_unused = 0u;
    uint8_t beta = 1u;
    const uint8_t* c = jr_sr_get_half_coefs(m_checks, gtmp, b_unused, beta);
    (void)b_unused;
    const uint32_t r = m_checks - 1u;

    if (r == 1u) {
        memcpy(out_rem_256x128 + 128u, planes_256x128 + 254u * 128u, 128u);
        memcpy(e_acc, planes_256x128 + 254u * 128u, 128u);
        for (int u = 253; u >= 0; --u) {
            const uint8_t* su = planes_256x128 + static_cast<uint32_t>(u) * 128u;
            tu_v2_xor128(out_rem_256x128 + 128u, su);
            tu_v2_gf256_scale128(e_acc, beta);
            tu_v2_xor128(e_acc, su);
        }
        memcpy(out_rem_256x128, e_acc, 128u);
        tu_v2_xor128(out_rem_256x128, planes_256x128 + 255u * 128u);
        return;
    }

    (void)fb_buf;
    const uint32_t H = r >> 1u;
    const uint32_t K = 255u - r;
    for (uint32_t u = 0u; u < r; ++u) {
        uint8_t* zslot = ring + u * 128u;
#if defined(__GNUC__) || defined(__clang__)
        __asm__ __volatile__("" : "+r"(zslot));
#endif
        memset(zslot, 0, 128u);
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" ::: "memory");
#endif

    uint32_t w = 0u;
    for (uint32_t j = 0u; j < K; ++j) {
        const uint8_t* dj = planes_256x128 + (254u - j) * 128u;
        uint8_t* fb_slot = ring + ((w + r) & 255u) * 128u;
        memcpy(fb_slot, dj, 128u);
        tu_v2_xor128(fb_slot, ring + (w & 255u) * 128u);

        for (uint32_t i = 0u; i + 1u < H; ++i) {
            tu_v2_gf256_mul128_dual_xor(
                ring + ((w + 1u + i) & 255u) * 128u,
                ring + ((w + r - 1u - i) & 255u) * 128u,
                fb_slot,
                c[i]);
        }
        if ((r & 1u) == 0u) {
            tu_v2_gf256_mul128_xor(
                ring + ((w + H) & 255u) * 128u,
                fb_slot,
                c[H - 1u]);
        } else {
            tu_v2_gf256_mul128_dual_xor(
                ring + ((w + H) & 255u) * 128u,
                ring + ((w + H + 1u) & 255u) * 128u,
                fb_slot,
                c[H - 1u]);
        }
        ++w;
    }

    for (int u = static_cast<int>(r) - 1; u >= 0; --u) {
        const uint8_t* su = planes_256x128 + static_cast<uint32_t>(u) * 128u;
        uint8_t* dst = out_rem_256x128 + static_cast<uint32_t>(1 + u) * 128u;
        memcpy(dst, ring + ((w + r - 1u - static_cast<uint32_t>(u)) & 255u) * 128u, 128u);
        tu_v2_xor128(dst, su);
    }

    /* Separate register-friendly Horner pass for out_rem[0] (avoids holding e_acc live across ring division). */
    memcpy(e_acc, planes_256x128 + 254u * 128u, 128u);
    for (int u = 253; u >= 0; --u) {
        tu_v2_gf256_scale128(e_acc, beta);
        tu_v2_xor128(e_acc, planes_256x128 + static_cast<uint32_t>(u) * 128u);
    }
    memcpy(out_rem_256x128, e_acc, 128u);
    tu_v2_xor128(out_rem_256x128, planes_256x128 + 255u * 128u);
}

#endif

static void tu_v2_gf256_mul_xor_batch(
    uint8_t coeff_gf256,
    const uint8_t* src,
    uint8_t* io_dst,
    size_t byte_count) noexcept {
    if (coeff_gf256 == 0u || byte_count == 0u) return;
    tu_v2_gf256_mul_xor_bytes(coeff_gf256, src, io_dst, byte_count);
}

static uint32_t tu_v2_gf4_nullspace_scan(
    const uint8_t* w8_window,
    const uint8_t stencil_offs[11],
    const uint8_t* const h_in_planes[5],
    const uint64_t aff_mat8x8[5],
    uint32_t count,
    uint16_t* out_hit_offsets,
    uint32_t max_hits) noexcept {
    if (count == 0u || max_hits == 0u) return 0u;
    return tu_v2_gf4_nullspace_scan_impl(
        w8_window, stencil_offs, h_in_planes, aff_mat8x8, count, out_hit_offsets, max_hits);
}
