/*
 * Ocelot v2.0 (`OCELOT_2.0`) Structure-Aware Adversarial Fuzzer for `ocelot_kv_*` & `ocelot_page_*`
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {

static void* fuzz_aligned_alloc(void*, size_t sz, size_t al) {
    const size_t eff = (al < 64u) ? 64u : al;
    uint8_t* raw = static_cast<uint8_t*>(std::malloc(sz + eff + sizeof(void*)));
    if (!raw) return nullptr;
    const uintptr_t aligned = (reinterpret_cast<uintptr_t>(raw + sizeof(void*)) + (eff - 1u)) & ~uintptr_t(eff - 1u);
    reinterpret_cast<void**>(aligned)[-1] = raw;
    return reinterpret_cast<void*>(aligned);
}
static void fuzz_aligned_free(void*, void* p) {
    if (p) std::free(reinterpret_cast<void**>(p)[-1]);
}
static const ocelot_allocator_t kFuzzAlloc = {fuzz_aligned_alloc, fuzz_aligned_free, nullptr};

static void fuzz_sync_pool(void*, uint32_t num_workers, ocelot_task_fn_t cb, void* task_ctx) {
    for (uint32_t w = 0u; w < num_workers; ++w) {
        cb(task_ctx, w, num_workers);
    }
}

static inline uint32_t load_le32(const uint8_t* p) noexcept {
    uint32_t v = 0u;
    std::memcpy(&v, p, 4u);
    return v;
}
static inline uint64_t load_le64(const uint8_t* p) noexcept {
    uint64_t v = 0ULL;
    std::memcpy(&v, p, 8u);
    return v;
}
static inline void store_le32(uint8_t* p, uint32_t v) noexcept { std::memcpy(p, &v, 4u); }
static inline void store_le64(uint8_t* p, uint64_t v) noexcept { std::memcpy(p, &v, 8u); }

static inline uint64_t rotl64(uint64_t x, unsigned b) noexcept {
    return (x << b) | (x >> (64u - b));
}
static inline void sipround(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
    v0 += v1; v1 = rotl64(v1, 13u); v1 ^= v0; v0 = rotl64(v0, 32u);
    v2 += v3; v3 = rotl64(v3, 16u); v3 ^= v2;
    v0 += v3; v3 = rotl64(v3, 21u); v3 ^= v0;
    v2 += v1; v1 = rotl64(v1, 17u); v1 ^= v2; v2 = rotl64(v2, 32u);
}

static void siphash24_128_raw(uint64_t k0, uint64_t k1, const uint8_t* in, size_t inlen,
                              uint64_t& out_lo, uint64_t& out_hi) noexcept {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1 ^ 0xEEULL;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    size_t off = 0u;
    while (off + 8u <= inlen) {
        const uint64_t m = load_le64(in + off);
        v3 ^= m; sipround(v0, v1, v2, v3); sipround(v0, v1, v2, v3); v0 ^= m;
        off += 8u;
    }
    uint64_t b = static_cast<uint64_t>(inlen & 0xFFu) << 56u;
    for (size_t rem = off; rem < inlen; ++rem) {
        b |= static_cast<uint64_t>(in[rem]) << (8u * (rem - off));
    }
    v3 ^= b; sipround(v0, v1, v2, v3); sipround(v0, v1, v2, v3); v0 ^= b;
    v2 ^= 0xEEULL;
    for (unsigned r = 0u; r < 4u; ++r) sipround(v0, v1, v2, v3);
    out_lo = v0 ^ v1 ^ v2 ^ v3;
    v1 ^= 0xDDULL;
    for (unsigned r = 0u; r < 4u; ++r) sipround(v0, v1, v2, v3);
    out_hi = v0 ^ v1 ^ v2 ^ v3;
}

static void sign_public_ocpd_patch(const uint8_t session_id[16], uint32_t entry_count,
                                   uint8_t* buf, size_t body_len) noexcept {
    uint8_t val_sid[16];
    for (uint32_t i = 0u; i < 16u; ++i) val_sid[i] = static_cast<uint8_t>(session_id[i] ^ 0x9Du);
    const uint64_t mk0 = load_le64(val_sid + 0u) ^ 0x4F43454C4F543031ULL;
    const uint64_t mk1 = load_le64(val_sid + 8u) ^ 0x56315F4B44465F30ULL;
    uint8_t kdf[24] = {};
    std::memcpy(kdf, val_sid, 16u);
    store_le32(kdf + 16u, 4u);
    store_le32(kdf + 20u, 0x31435456u); /* "VTC1" */
    uint64_t vk0 = 0ULL, vk1 = 0ULL;
    siphash24_128_raw(mk0, mk1, kdf, 24u, vk0, vk1);

    uint64_t v0 = vk0 ^ 0x736f6d6570736575ULL;
    uint64_t v1 = vk1 ^ (0x646f72616e646f6dULL ^ 0xEEULL);
    uint64_t v2 = vk0 ^ 0x6c7967656e657261ULL;
    uint64_t v3 = vk1 ^ 0x7465646279746573ULL;
    const uint64_t hdr = (uint64_t(0x4F435044u) << 32u) | static_cast<uint64_t>(entry_count);
    v3 ^= hdr; sipround(v0, v1, v2, v3); sipround(v0, v1, v2, v3); v0 ^= hdr;
    size_t off = 0u;
    while (off + 8u <= body_len) {
        const uint64_t m = load_le64(buf + off);
        v3 ^= m; sipround(v0, v1, v2, v3); sipround(v0, v1, v2, v3); v0 ^= m;
        off += 8u;
    }
    uint64_t b = static_cast<uint64_t>(body_len & 0xFFu) << 56u;
    for (size_t rem = off; rem < body_len; ++rem) {
        b |= static_cast<uint64_t>(buf[rem]) << (8u * (rem - off));
    }
    v3 ^= b; sipround(v0, v1, v2, v3); sipround(v0, v1, v2, v3); v0 ^= b;
    v2 ^= 0xEEULL;
    for (unsigned r = 0u; r < 4u; ++r) sipround(v0, v1, v2, v3);
    const uint64_t mac_lo = v0 ^ v1 ^ v2 ^ v3;
    v1 ^= 0xDDULL;
    for (unsigned r = 0u; r < 4u; ++r) sipround(v0, v1, v2, v3);
    const uint64_t mac_hi = v0 ^ v1 ^ v2 ^ v3;
    store_le64(buf + body_len + 0u, mac_lo);
    store_le64(buf + body_len + 8u, mac_hi);
}

struct FuzzPageStore {
    const uint8_t* base;
    uint32_t       page_bytes;
    uint32_t       max_pno;
};

static ocelot_status_t fuzz_page_lookup(void* ctx, uint32_t page_no, const void** out_ptr) {
    const auto* st = static_cast<const FuzzPageStore*>(ctx);
    if (page_no < st->max_pno) {
        *out_ptr = st->base + static_cast<size_t>(page_no % 4u) * st->page_bytes;
        return OCELOT_OK;
    }
    *out_ptr = nullptr;
    return OCELOT_MISSING_KEY;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data || size < 12u) return 0;

    const uint8_t s0 = data[0];
    const uint8_t s1 = data[1];
    const uint8_t s2 = data[2];
    const uint8_t s3 = data[3];
    const uint8_t* payload = data + 4u;
    const size_t plen = size - 4u;

    static constexpr uint8_t kExporter[32] = {
        0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01,
        0x12,0x23,0x34,0x45,0x56,0x67,0x78,0x89,0x9A,0xAB,0xBC,0xCD,0xDE,0xEF,0xF0,0x02
    };

    if ((s0 & 1u) == 0u) {
        /* ==================== KV Engine Adversarial Fuzzing ==================== */
        static constexpr uint8_t kKbs[4] = {4u, 8u, 16u, 32u};
        static constexpr uint16_t kSlots[4] = {0u, 16u, 32u, 64u};
        ocelot_kv_config_t cfg{};
        cfg.key_bytes = kKbs[(s0 >> 1u) & 3u];
        cfg.mode = ((s0 & 0x08u) != 0u) ? OCELOT_KV_MODE_MULTISET : OCELOT_KV_MODE_MAP;
        cfg.value_kind = (cfg.mode == OCELOT_KV_MODE_MAP && (s0 & 0x10u) != 0u)
                             ? OCELOT_KV_VALUE_VARLEN
                             : OCELOT_KV_VALUE_FIXED;
        cfg.value_slot_bytes = (cfg.mode == OCELOT_KV_MODE_MULTISET)
                                   ? 0u
                                   : ((cfg.value_kind == OCELOT_KV_VALUE_VARLEN)
                                          ? static_cast<uint16_t>(16u + 16u * ((s1 >> 2u) & 3u))
                                          : kSlots[(s1 >> 2u) & 3u]);
        cfg.schedule = static_cast<uint8_t>(s1 & 3u);
        cfg.prf = ((s0 & 0x20u) != 0u) ? OCELOT_PRF_SIPHASH24 : OCELOT_PRF_AES128_MMO;
        const bool pub_sess = ((s0 & 0x40u) != 0u);
        const bool use_pin  = ((s0 & 0x80u) != 0u) && (cfg.key_bytes <= 8u);
        cfg.flags = static_cast<uint16_t>((pub_sess ? OCELOT_KV_FLAG_PUBLIC_SESSION : 0u) |
                                          (use_pin ? OCELOT_KV_FLAG_PINSKETCH_D32 : 0u));
        cfg.exporter_32 = pub_sess ? nullptr : kExporter;
        const bool stateless = ((s2 & 1u) != 0u) && (cfg.mode == OCELOT_KV_MODE_MULTISET || cfg.value_slot_bytes == 0u);
        cfg.max_records = stateless ? 0u : 80u;
        cfg.max_diff = 8u + static_cast<uint32_t>((s2 >> 1u) & 7u);
        cfg.max_cells = 0u;
        cfg.session_id[0] = 0xF1u;
        cfg.session_id[1] = static_cast<uint8_t>(s3 | 1u);

        ocelot_kv_wire_header_t wh{};
        size_t wh_bytes = 0u;
        (void)ocelot_kv_wire_header_decode(payload, plen, &wh, &wh_bytes);

        const uint32_t nt = ((s2 & 0x10u) != 0u) ? 2u : 1u;
        ocelot_kv_plan_t plan{};
        if (ocelot_kv_plan(&cfg, nt, &plan) != OCELOT_OK) return 0;

        void* sc_enc = (nt > 1u) ? fuzz_aligned_alloc(nullptr, plan.mt_worker_scratch_bytes, 64u) : nullptr;
        void* sc_dec = (nt > 1u) ? fuzz_aligned_alloc(nullptr, plan.mt_worker_scratch_bytes, 64u) : nullptr;
        ocelot_exec_t ex_enc{nt, (nt > 1u) ? fuzz_sync_pool : nullptr, nullptr, sc_enc, plan.mt_worker_scratch_bytes};
        ocelot_exec_t ex_dec{nt, (nt > 1u) ? fuzz_sync_pool : nullptr, nullptr, sc_dec, plan.mt_worker_scratch_bytes};

        ocelot_kv_encoder_t* enc = nullptr;
        ocelot_kv_decoder_t* dec = nullptr;
        if (ocelot_kv_encoder_create(&cfg, &kFuzzAlloc, (nt > 1u) ? &ex_enc : nullptr, &enc) == OCELOT_OK && enc &&
            ocelot_kv_decoder_create(&cfg, &kFuzzAlloc, (nt > 1u) ? &ex_dec : nullptr, &dec) == OCELOT_OK && dec) {
            const uint32_t rec_cnt = ((nt > 1u) && (s2 & 0x20u) != 0u) ? 66u : 6u;
            std::vector<uint8_t> k_rem(rec_cnt * cfg.key_bytes, 0u);
            std::vector<uint8_t> k_loc(rec_cnt * cfg.key_bytes, 0u);
            const size_t val_cap = (cfg.value_slot_bytes > 0u) ? (cfg.value_slot_bytes + 24u) : 8u;
            std::vector<uint8_t> v_rem(rec_cnt * val_cap, 0u);
            std::vector<uint8_t> v_loc(rec_cnt * val_cap, 0u);
            std::vector<uint32_t> l_rem(rec_cnt, 0u), l_loc(rec_cnt, 0u);
            std::vector<int32_t> m_rem(rec_cnt, 1), m_loc(rec_cnt, 1);

            for (uint32_t i = 0u; i < rec_cnt; ++i) {
                store_le32(k_rem.data() + i * cfg.key_bytes, i + 1u);
                store_le32(k_loc.data() + i * cfg.key_bytes, (i < rec_cnt - 2u) ? (i + 1u) : (1000u + i));
                const uint8_t fb = payload[i % plen];
                v_rem[i * val_cap] = fb;
                v_loc[i * val_cap] = (i == 0u) ? static_cast<uint8_t>(fb ^ 0x5Au) : fb;
                l_rem[i] = static_cast<uint32_t>(fb % (val_cap + 1u));
                l_loc[i] = static_cast<uint32_t>((fb ^ 3u) % (val_cap + 1u));
                if (cfg.mode == OCELOT_KV_MODE_MULTISET) {
                    m_rem[i] = ((fb & 1u) != 0u) ? static_cast<int32_t>((fb & 15u) + 1u) : -static_cast<int32_t>((fb & 15u) + 1u);
                    m_loc[i] = m_rem[i];
                    if (i == 0u) m_loc[i] += 3;
                }
            }

            ocelot_kv_batch_t rb{};
            rb.keys = k_rem.data();
            rb.values = (cfg.mode == OCELOT_KV_MODE_MAP && (cfg.value_slot_bytes > 0u || cfg.value_kind == OCELOT_KV_VALUE_VARLEN)) ? v_rem.data() : nullptr;
            rb.value_lengths = (cfg.value_kind == OCELOT_KV_VALUE_VARLEN) ? l_rem.data() : nullptr;
            rb.multiplicities = (cfg.mode == OCELOT_KV_MODE_MULTISET) ? m_rem.data() : nullptr;
            rb.count = rec_cnt;
            rb.value_stride = val_cap;
            (void)ocelot_kv_encoder_ingest_batch(enc, &rb);

            if (!stateless && (s2 & 0x40u) != 0u) {
                uint8_t uk[32] = {};
                uk[0] = 1u;
                (void)ocelot_kv_encoder_upsert(enc, uk, v_rem.data(), (cfg.value_kind == OCELOT_KV_VALUE_VARLEN) ? 5u : cfg.value_slot_bytes,
                                               (cfg.mode == OCELOT_KV_MODE_MAP && (s3 & 1u) != 0u) ? 0 : 1);
            } else if (stateless && (s2 & 0x40u) != 0u) {
                ocelot_kv_encoder_t* shard = nullptr;
                if (ocelot_kv_encoder_create(&cfg, &kFuzzAlloc, nullptr, &shard) == OCELOT_OK && shard) {
                    ocelot_kv_batch_t sb = rb;
                    sb.count = 2u;
                    (void)ocelot_kv_encoder_ingest_batch(shard, &sb);
                    (void)ocelot_kv_encoder_merge_partial(enc, shard);
                    ocelot_kv_encoder_destroy(shard);
                }
            }

            uint8_t cmt[32] = {};
            if ((s2 & 0x80u) != 0u && ocelot_kv_encoder_commitment(enc, cmt) == OCELOT_OK) {
                ocelot_kv_config_t dcfg = cfg;
                dcfg.remote_commitment_32 = cmt;
                (void)ocelot_kv_decoder_reset(dec, &dcfg, (nt > 1u) ? &ex_dec : nullptr, 0u);
            }

            ocelot_kv_batch_t lb = rb;
            lb.keys = k_loc.data();
            lb.values = rb.values ? v_loc.data() : nullptr;
            lb.value_lengths = (cfg.value_kind == OCELOT_KV_VALUE_VARLEN) ? l_loc.data() : nullptr;
            lb.multiplicities = (cfg.mode == OCELOT_KV_MODE_MULTISET) ? m_loc.data() : nullptr;
            (void)ocelot_kv_decoder_ingest_local_batch(dec, &lb);

            if ((s3 & 2u) == 0u) {
                /* Hostile raw wire frame fuzzing */
                (void)ocelot_kv_decoder_ingest_frame(dec, payload, plen);
            } else {
                /* Multi-frame anchor + continuation with fuzzer-controlled mutation */
                const uint32_t mc = plan.resolved_max_cells;
                const uint32_t c0 = (mc > 16u) ? 16u : mc;
                size_t fb0 = 0u, fb1 = 0u;
                (void)ocelot_kv_frame_bytes(&plan, use_pin ? 1u : 0u, 0u, c0, &fb0);
                std::vector<uint8_t> f0(fb0 ? fb0 : 1u);
                size_t w0 = 0u;
                if (ocelot_kv_encoder_emit_cells(enc, 0u, c0, f0.data(), f0.size(), &w0) == OCELOT_OK) {
                    if ((s3 & 4u) != 0u && w0 > 0u) {
                        const size_t idx = load_le32(payload) % w0;
                        f0[idx] ^= payload[4u % plen];
                    }
                    (void)ocelot_kv_decoder_ingest_frame(dec, f0.data(), w0);
                }
                if (mc > c0) {
                    const uint32_t c1 = mc - c0;
                    (void)ocelot_kv_frame_bytes(&plan, use_pin ? 1u : 0u, c0, c1, &fb1);
                    std::vector<uint8_t> f1(fb1 ? fb1 : 1u);
                    size_t w1 = 0u;
                    if (ocelot_kv_encoder_emit_cells(enc, c0, c1, f1.data(), f1.size(), &w1) == OCELOT_OK) {
                        if ((s3 & 8u) != 0u && w1 > 0u) {
                            const size_t idx = load_le32(payload + 2u) % w1;
                            f1[idx] ^= payload[5u % plen];
                        }
                        (void)ocelot_kv_decoder_ingest_frame(dec, f1.data(), w1);
                    }
                }
            }

            ocelot_progress_t prog{};
            (void)ocelot_kv_decoder_poll(dec, 128u, &prog);
            ocelot_kv_diff_view_t view{};
            if (ocelot_kv_decoder_diff_view(dec, &view) == OCELOT_OK) {
                for (size_t i = 0u; i < view.count; ++i) {
                    const auto& e = view.entries[i];
                    volatile uint8_t sink = view.key_arena[e.key_offset];
                    if (e.value_bytes > 0u && view.value_arena &&
                        (e.op == OCELOT_KV_OP_INSERT || e.op == OCELOT_KV_OP_MUTATE)) {
                        sink ^= view.value_arena[e.value_offset];
                    }
                    (void)sink;
                }
            }

            if (!stateless && (s3 & 0x10u) != 0u) {
                ocelot_kv_config_t rcfg = cfg;
                rcfg.session_id[0] ^= 0x33u;
                (void)ocelot_kv_encoder_reset(enc, &rcfg, (nt > 1u) ? &ex_enc : nullptr, (s3 >> 5u) & 1u);
                (void)ocelot_kv_decoder_reset(dec, &rcfg, (nt > 1u) ? &ex_dec : nullptr, (s3 >> 5u) & 1u);
            }
        }
        ocelot_kv_encoder_destroy(enc);
        ocelot_kv_decoder_destroy(dec);
        fuzz_aligned_free(nullptr, sc_enc);
        fuzz_aligned_free(nullptr, sc_dec);
    } else {
        /* ==================== Page Engine Adversarial Fuzzing ==================== */
        static constexpr uint16_t kPageSizes[3] = {4096u, 8192u, 16384u};
        static constexpr uint8_t kCorrectT0[4] = {1u, 2u, 4u, 8u};
        ocelot_page_config_t cfg{};
        cfg.page_bytes = kPageSizes[(s0 >> 1u) & 3u % 3u];
        if (cfg.page_bytes == 0u) cfg.page_bytes = 4096u;
        cfg.mode = ((s0 & 0x08u) != 0u) ? OCELOT_PAGE_MODE_ONEWAY_0RTT : OCELOT_PAGE_MODE_PATCH_1RTT;
        cfg.subpage_correct_t = (cfg.mode == OCELOT_PAGE_MODE_ONEWAY_0RTT)
                                    ? kCorrectT0[(s1 >> 2u) & 3u]
                                    : static_cast<uint8_t>(1u + ((s1 >> 2u) & 1u));
        cfg.schedule = static_cast<uint8_t>(s1 & 3u);
        cfg.prf = ((s0 & 0x10u) != 0u) ? OCELOT_PRF_SIPHASH24 : OCELOT_PRF_AES128_MMO;
        const bool pub_sess = ((s0 & 0x20u) != 0u);
        const bool dig_only = (cfg.mode == OCELOT_PAGE_MODE_PATCH_1RTT) && ((s0 & 0x40u) != 0u);
        cfg.flags = static_cast<uint8_t>((pub_sess ? OCELOT_PAGE_FLAG_PUBLIC_SESSION : 0u) |
                                         (dig_only ? OCELOT_PAGE_FLAG_DIGEST_ONLY : 0u));
        cfg.exporter_32 = pub_sess ? nullptr : kExporter;
        const uint32_t nt = ((s0 & 0x80u) != 0u) ? 2u : 1u;
        cfg.max_pages = (nt > 1u) ? 40u : 8u;
        cfg.max_dirty_pages = 6u;
        cfg.max_cells = 0u;
        cfg.session_id[0] = 0xF2u;
        cfg.session_id[1] = static_cast<uint8_t>(s3 | 1u);

        ocelot_page_plan_t plan{};
        if (ocelot_page_plan(&cfg, nt, &plan) != OCELOT_OK) return 0;

        void* sc = (nt > 1u) ? fuzz_aligned_alloc(nullptr, plan.mt_worker_scratch_bytes, 64u) : nullptr;
        ocelot_exec_t ex{nt, (nt > 1u) ? fuzz_sync_pool : nullptr, nullptr, sc, plan.mt_worker_scratch_bytes};

        alignas(64) static uint8_t s_pages_a[4u * 16384u];
        alignas(64) static uint8_t s_pages_b[4u * 16384u];
        for (size_t i = 0u; i < 4u * cfg.page_bytes; ++i) {
            const uint8_t v = static_cast<uint8_t>((i * 131u) ^ payload[i % plen]);
            s_pages_a[i] = v;
            s_pages_b[i] = v;
        }
        s_pages_a[0] ^= 0xFFu;
        s_pages_a[cfg.page_bytes + 64u] ^= 0x55u;

        FuzzPageStore store_a{s_pages_a, cfg.page_bytes, 36u};
        FuzzPageStore store_b{s_pages_b, cfg.page_bytes, 36u};

        ocelot_page_sync_t* pa = nullptr;
        ocelot_page_sync_t* pb = nullptr;
        if (ocelot_page_sync_create(&cfg, &kFuzzAlloc, (nt > 1u) ? &ex : nullptr, &pa) == OCELOT_OK && pa &&
            ocelot_page_sync_create(&cfg, &kFuzzAlloc, nullptr, &pb) == OCELOT_OK && pb) {
            const uint32_t cnt = (nt > 1u && (s2 & 1u) != 0u) ? 34u : 3u;
            uint32_t pnos_a[34], pnos_b[34];
            for (uint32_t i = 0u; i < cnt; ++i) {
                pnos_a[i] = i;
                pnos_b[i] = (i == cnt - 1u) ? (i + 1u) : i;
            }
            (void)ocelot_page_sync_ingest_pages(pa, pnos_a, nullptr, 0u, fuzz_page_lookup, &store_a, cnt);
            (void)ocelot_page_sync_ingest_pages(pb, pnos_b, nullptr, 0u, fuzz_page_lookup, &store_b, cnt);

            const uint8_t mode_sel = static_cast<uint8_t>((s2 >> 1u) & 3u);
            if (cfg.mode == OCELOT_PAGE_MODE_PATCH_1RTT && mode_sel == 0u) {
                /* Structure-aware valid-MAC PUBLIC_SESSION OCPD patch fuzzing */
                ocelot_page_config_t pub_cfg = cfg;
                pub_cfg.flags |= OCELOT_PAGE_FLAG_PUBLIC_SESSION;
                pub_cfg.exporter_32 = nullptr;
                (void)ocelot_page_sync_reset(pb, &pub_cfg, nullptr, 0u);

                const size_t body_len = 32u + plen;
                std::vector<uint8_t> forged(body_len + 16u, 0u);
                store_le32(forged.data() + 0u, OCELOT_PAGE_WIRE_MAGIC_PATCH);
                forged[4] = OCELOT_PAGE_WIRE_MAJOR;
                forged[5] = OCELOT_PAGE_WIRE_MINOR;
                const uint8_t wmf = static_cast<uint8_t>(
                    (pub_cfg.mode & 1u) |
                    ((pub_cfg.flags & OCELOT_PAGE_FLAG_DIGEST_ONLY) != 0u ? 0x02u : 0x00u) |
                    ((pub_cfg.prf == OCELOT_PRF_AES128_MMO) ? 0x04u : 0x00u) |
                    ((pub_cfg.schedule & 3u) << 4u));
                forged[6] = wmf;
                forged[7] = pub_cfg.subpage_correct_t;
                forged[8] = static_cast<uint8_t>(pub_cfg.page_bytes & 0xFFu);
                forged[9] = static_cast<uint8_t>((pub_cfg.page_bytes >> 8u) & 0xFFu);
                const uint32_t ecnt = static_cast<uint32_t>((s3 & 7u));
                store_le32(forged.data() + 12u, ecnt);
                std::memcpy(forged.data() + 16u, pub_cfg.session_id, 16u);
                std::memcpy(forged.data() + 32u, payload, plen);
                sign_public_ocpd_patch(pub_cfg.session_id, ecnt, forged.data(), body_len);

                ocelot_page_result_t res{};
                (void)ocelot_page_sync_apply(pb, forged.data(), forged.size(), fuzz_page_lookup, &store_b, &res);
            } else if (cfg.mode == OCELOT_PAGE_MODE_PATCH_1RTT && mode_sel == 1u) {
                /* Multi-frame OCPG sketch -> build_patch -> mutated OCPD apply */
                const uint32_t mc = plan.resolved_max_cells;
                const uint32_t c0 = (mc > 8u) ? 8u : mc;
                std::vector<uint8_t> sk0(48u + c0 * plan.sketch_cell_bytes);
                size_t sw0 = 0u;
                if (ocelot_page_sync_emit_sketch(pb, 0u, c0, sk0.data(), sk0.size(), &sw0) == OCELOT_OK) {
                    std::vector<uint8_t> concat(sk0.begin(), sk0.begin() + sw0);
                    size_t lens[2] = {sw0, 0u};
                    size_t nf = 1u;
                    if (mc > c0) {
                        std::vector<uint8_t> sk1(20u + (mc - c0) * plan.sketch_cell_bytes);
                        size_t sw1 = 0u;
                        if (ocelot_page_sync_emit_sketch(pb, c0, mc - c0, sk1.data(), sk1.size(), &sw1) == OCELOT_OK) {
                            concat.insert(concat.end(), sk1.begin(), sk1.begin() + sw1);
                            lens[1] = sw1;
                            nf = 2u;
                        }
                    }
                    if ((s3 & 1u) != 0u && !concat.empty()) {
                        concat[load_le32(payload) % concat.size()] ^= payload[4u % plen];
                    }
                    std::vector<uint8_t> patch(plan.max_patch_bytes);
                    size_t pw = 0u;
                    if (ocelot_page_sync_build_patch(pa, concat.data(), lens, nf, fuzz_page_lookup, &store_a,
                                                     patch.data(), patch.size(), &pw) == OCELOT_OK) {
                        if ((s3 & 2u) != 0u && pw > 0u) {
                            patch[load_le32(payload + 2u) % pw] ^= payload[5u % plen];
                        }
                        ocelot_page_result_t res{};
                        (void)ocelot_page_sync_apply(pb, patch.data(), pw, fuzz_page_lookup, &store_b, &res);
                    }
                }
            } else {
                /* Raw hostile wire frame to build_patch or apply (incl. ONEWAY_0RTT) */
                if (cfg.mode == OCELOT_PAGE_MODE_PATCH_1RTT && (s3 & 4u) != 0u) {
                    std::vector<uint8_t> patch(plan.max_patch_bytes);
                    size_t pw = 0u;
                    (void)ocelot_page_sync_build_patch(pa, payload, &plen, 1u, fuzz_page_lookup, &store_a,
                                                       patch.data(), patch.size(), &pw);
                } else {
                    ocelot_page_result_t res{};
                    (void)ocelot_page_sync_apply(pb, payload, plen, fuzz_page_lookup, &store_b, &res);
                }
            }

            if ((s3 & 0x20u) != 0u) {
                ocelot_page_config_t rcfg = cfg;
                rcfg.session_id[0] ^= 0x44u;
                (void)ocelot_page_sync_reset(pa, &rcfg, (nt > 1u) ? &ex : nullptr, (s3 >> 6u) & 1u);
            }
        }
        ocelot_page_sync_destroy(pa);
        ocelot_page_sync_destroy(pb);
        fuzz_aligned_free(nullptr, sc);
    }
    return 0;
}
