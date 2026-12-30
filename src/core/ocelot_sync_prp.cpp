/*
 * Ocelot Wave 2 (`OCSY` 1.0) Immutable Rodata Table Definition & HKDF-SHA-256 Session Derivation
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Baseline C++20 ONLY: zero SIMD intrinsics, zero `.init_array` dynamic constructors, zero floats.
 */

#include "../internal/ocelot_sync_prp.hpp"

#include "../internal/ocelot_swiftpm_baseline.hpp"
OCELOT_SWIFTPM_BASELINE_BEGIN


namespace ocelot {

/* Single strong `.rodata` definition of all consteval GF(2^48), GF(256), and AES tables (`0` `.init_array`!) */
const OcelotSyncRodataTables g_sync_tbl = make_sync_rodata_tables();

namespace {

static constexpr uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, unsigned n) noexcept {
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t load_be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24u) |
           (static_cast<uint32_t>(p[1]) << 16u) |
           (static_cast<uint32_t>(p[2]) <<  8u) |
           static_cast<uint32_t>(p[3]);
}

static inline void store_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v >> 24u);
    p[1] = static_cast<uint8_t>(v >> 16u);
    p[2] = static_cast<uint8_t>(v >>  8u);
    p[3] = static_cast<uint8_t>(v);
}

struct Sha256Ctx {
    uint32_t state[8];
    uint64_t total_bytes;
    uint8_t  buf[64];
    uint32_t buf_len;
};

static void sha256_compress(uint32_t st[8], const uint8_t blk[64]) noexcept {
    uint32_t w[64];
    for (unsigned i = 0u; i < 16u; ++i) {
        w[i] = load_be32(blk + i * 4u);
    }
    for (unsigned i = 16u; i < 64u; ++i) {
        const uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        const uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], h = st[7];

    for (unsigned i = 0u; i < 64u; ++i) {
        const uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t t1 = h + S1 + ch + kSha256K[i] + w[i];
        const uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        const uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t t2 = S0 + mj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

static void sha256_init(Sha256Ctx& ctx) noexcept {
    ctx.state[0] = 0x6a09e667u; ctx.state[1] = 0xbb67ae85u;
    ctx.state[2] = 0x3c6ef372u; ctx.state[3] = 0xa54ff53au;
    ctx.state[4] = 0x510e527fu; ctx.state[5] = 0x9b05688cu;
    ctx.state[6] = 0x1f83d9abu; ctx.state[7] = 0x5be0cd19u;
    ctx.total_bytes = 0ULL;
    ctx.buf_len = 0u;
}

static void sha256_update(Sha256Ctx& ctx, const uint8_t* data, size_t len) noexcept {
    if (len == 0u) return;
    ctx.total_bytes += static_cast<uint64_t>(len);
    size_t off = 0u;
    if (ctx.buf_len > 0u) {
        const size_t need = 64u - ctx.buf_len;
        const size_t take = (len < need) ? len : need;
        memcpy(ctx.buf + ctx.buf_len, data, take);
        ctx.buf_len += static_cast<uint32_t>(take);
        off += take;
        if (ctx.buf_len == 64u) {
            sha256_compress(ctx.state, ctx.buf);
            ctx.buf_len = 0u;
        }
    }
    while (off + 64u <= len) {
        sha256_compress(ctx.state, data + off);
        off += 64u;
    }
    if (off < len) {
        ctx.buf_len = static_cast<uint32_t>(len - off);
        memcpy(ctx.buf, data + off, ctx.buf_len);
    }
}

static void sha256_final(Sha256Ctx& ctx, uint8_t out[32]) noexcept {
    const uint64_t bit_len = ctx.total_bytes << 3u;
    ctx.buf[ctx.buf_len++] = 0x80u;
    if (ctx.buf_len > 56u) {
        memset(ctx.buf + ctx.buf_len, 0, 64u - ctx.buf_len);
        sha256_compress(ctx.state, ctx.buf);
        ctx.buf_len = 0u;
    }
    memset(ctx.buf + ctx.buf_len, 0, 56u - ctx.buf_len);
    store_be32(ctx.buf + 56u, static_cast<uint32_t>(bit_len >> 32u));
    store_be32(ctx.buf + 60u, static_cast<uint32_t>(bit_len));
    sha256_compress(ctx.state, ctx.buf);
    for (unsigned i = 0u; i < 8u; ++i) {
        store_be32(out + i * 4u, ctx.state[i]);
    }
}

static void hmac_sha256(
    const uint8_t* key, size_t key_len,
    const uint8_t* m0, size_t m0_len,
    const uint8_t* m1, size_t m1_len,
    const uint8_t* m2, size_t m2_len,
    uint8_t out[32]) noexcept
{
    uint8_t kpad[64] = {0};
    if (key_len > 64u) {
        Sha256Ctx kc;
        sha256_init(kc);
        sha256_update(kc, key, key_len);
        sha256_final(kc, kpad);
    } else if (key_len > 0u) {
        memcpy(kpad, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (unsigned i = 0u; i < 64u; ++i) {
        ipad[i] = static_cast<uint8_t>(kpad[i] ^ 0x36u);
        opad[i] = static_cast<uint8_t>(kpad[i] ^ 0x5cu);
    }

    uint8_t inner[32];
    Sha256Ctx ictx;
    sha256_init(ictx);
    sha256_update(ictx, ipad, 64u);
    if (m0_len > 0u) sha256_update(ictx, m0, m0_len);
    if (m1_len > 0u) sha256_update(ictx, m1, m1_len);
    if (m2_len > 0u) sha256_update(ictx, m2, m2_len);
    sha256_final(ictx, inner);

    Sha256Ctx octx;
    sha256_init(octx);
    sha256_update(octx, opad, 64u);
    sha256_update(octx, inner, 32u);
    sha256_final(octx, out);
}

} // namespace

OCELOT_NOINLINE void sync_prp_init(
    OcelotSyncPrpCtx& prp,
    const ::ocelot_sync_config_t& cfg) noexcept
{
    const uint8_t zero_ikm[32] = {0};
    const bool has_exporter    = (cfg.exporter_32 != nullptr);
    const uint8_t* const ikm   = has_exporter ? cfg.exporter_32 : zero_ikm;
    const uint8_t mode_flags   = sync_wire_mode_flags(cfg);
    const uint32_t kb          = (cfg.key_bytes == 0u) ? 8u : static_cast<uint32_t>(cfg.key_bytes);
    const uint32_t hm          = (cfg.head_moments == 24u) ? 24u : 12u;

    /* HKDF-Extract(salt = session_id[16], IKM = 32 B) */
    uint8_t prk[32];
    hmac_sha256(cfg.session_id, 16u, ikm, 32u, nullptr, 0u, nullptr, 0u, prk);

    /* max_diff-free session transcript:
     * info = "OCSY" || U8(1) || U8(0) || U8(mode_flags) || U8(key_bytes) || U8(exporter_bytes) */
    uint8_t info[9];
    info[0] = 0x4Fu; /* O */
    info[1] = 0x43u; /* C */
    info[2] = 0x53u; /* S */
    info[3] = 0x59u; /* Y */
    info[4] = static_cast<uint8_t>(OCELOT_SYNC_WIRE_MAJOR);
    info[5] = static_cast<uint8_t>(OCELOT_SYNC_WIRE_MINOR);
    info[6] = mode_flags;
    info[7] = static_cast<uint8_t>(kb);
    info[8] = has_exporter ? 32u : 0u;

    /* HKDF-Expand(PRK, info, 320) -> 10 x 32 B = 320 B OKM (first 19 x 16 B = 304 B used) */
    uint8_t okm[320];
    uint8_t prev[32];
    for (uint8_t ctr = 1u; ctr <= 10u; ++ctr) {
        uint8_t* const dst = okm + static_cast<size_t>(ctr - 1u) * 32u;
        if (ctr == 1u) {
            hmac_sha256(prk, 32u, info, sizeof(info), &ctr, 1u, nullptr, 0u, dst);
        } else {
            hmac_sha256(prk, 32u, prev, 32u, info, sizeof(info), &ctr, 1u, dst);
        }
        memcpy(prev, dst, 32u);
    }

    memset(&prp, 0, sizeof(prp));
    memcpy(prp.feistel,     okm +   0u, 128u);
    memcpy(prp.vtc,         okm + 128u,  64u);
    memcpy(prp.coords,      okm + 192u,  48u);
    memcpy(prp.dense,       okm + 240u,  48u);
    memcpy(prp.session_tag, okm + 288u,  16u);

    prp.key_bytes = kb;
    prp.pv_bytes  = kb - 6u;
    prp.g_head    = hm;
    prp.stateless = (cfg.orientation == static_cast<uint8_t>(OCELOT_ORIENT_MOD4)) ? 1u : 0u;
}

} // namespace ocelot

OCELOT_SWIFTPM_BASELINE_END
