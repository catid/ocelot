/*
 * Ocelot C99 Public ABI Diagnostics, Planning & Wire Framing Entrypoints (`OCELOT_1.0`)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Strictly zero SIMD intrinsics, zero floating-point, zero heap allocations.
 */

#include "ocelot_core_internal.hpp"

static_assert(sizeof(ocelot_stream_wire_header_t) == 48, "ocelot_stream_wire_header_t must be 48 bytes");
static_assert(sizeof(ocelot_stream_wire_cont_header_t) == 20, "ocelot_stream_wire_cont_header_t must be 20 bytes");

namespace {

static inline uint16_t rd_le16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

static inline ocelot_status_t validate_wire_frame_fields(
    uint32_t raw_profile,
    uint32_t flags,
    uint32_t cell_start,
    uint32_t cell_count,
    bool is_wire_decode,
    ocelot::ProfileSpec& spec_out) noexcept
{
    if (!ocelot::get_profile_spec_raw(raw_profile, spec_out)) return OCELOT_UNSUPPORTED_PROFILE;
    if ((flags & ~OCELOT_STREAM_WIRE_FLAGS_VALID_MASK) != 0u) return OCELOT_UNSUPPORTED_FLAGS;
    if ((flags & ocelot::kStreamWireFlagPinsketchD32) != 0u && spec_out.key_bytes_max > 8u) {
        return OCELOT_UNSUPPORTED_FLAGS;
    }
    const ocelot_status_t sz_err = is_wire_decode ? OCELOT_CORRUPT : OCELOT_INVALID_SIZE;
    if (cell_count == 0u || cell_start > OCELOT_MAX_CELL) return sz_err;
    if (static_cast<uint64_t>(cell_start) + static_cast<uint64_t>(cell_count) - 1ULL > OCELOT_MAX_CELL) {
        return sz_err;
    }
    if (cell_start > 0u && cell_count > 65535u) return sz_err;
    return OCELOT_OK;
}

} // namespace

namespace ocelot {

ocelot_status_t stream_frame_bytes_internal(
    uint32_t raw_profile,
    uint32_t wire_flags,
    uint32_t cell_start,
    uint32_t cell_count,
    size_t* bytes_out) noexcept
{
    if (!bytes_out) return OCELOT_INVALID_INPUT;
    ProfileSpec spec{};
    const ocelot_status_t vst = validate_wire_frame_fields(
        raw_profile, wire_flags, cell_start, cell_count, /*is_wire_decode=*/false, spec);
    if (vst != OCELOT_OK) return vst;

    uint64_t total = (cell_start == 0u) ? OCELOT_STREAM_WIRE_HEADER_BYTES : OCELOT_STREAM_WIRE_CONT_HEADER_BYTES;
    if (cell_start == 0u) {
        if ((wire_flags & kStreamWireFlagPinsketchD32) != 0u) total += OCELOT_STREAM_PINSKETCH_BYTES;
        total += get_s3_trailer_bytes(spec, wire_flags);
    }
    total += static_cast<uint64_t>(cell_count) * static_cast<uint64_t>(spec.wire_cell_bytes);
    if (total > static_cast<uint64_t>(SIZE_MAX)) return OCELOT_INVALID_SIZE;
    *bytes_out = static_cast<size_t>(total);
    return OCELOT_OK;
}

} // namespace ocelot

extern "C" {

uint32_t ocelot_api_version(void) {
    return OCELOT_API_VERSION;
}

const char *ocelot_status_string(ocelot_status_t status) {
    switch (status) {
        case OCELOT_OK:                  return "OCELOT_OK";
        case OCELOT_NEED_MORE:           return "OCELOT_NEED_MORE";
        case OCELOT_INVALID_INPUT:       return "OCELOT_INVALID_INPUT";
        case OCELOT_INVALID_SIZE:        return "OCELOT_INVALID_SIZE";
        case OCELOT_UNSUPPORTED_VERSION: return "OCELOT_UNSUPPORTED_VERSION";
        case OCELOT_UNSUPPORTED_PROFILE: return "OCELOT_UNSUPPORTED_PROFILE";
        case OCELOT_RESERVED_NONZERO:    return "OCELOT_RESERVED_NONZERO";
        case OCELOT_BUFFER_TOO_SMALL:    return "OCELOT_BUFFER_TOO_SMALL";
        case OCELOT_UNALIGNED_ARENA:     return "OCELOT_UNALIGNED_ARENA";
        case OCELOT_CAPACITY:            return "OCELOT_CAPACITY";
        case OCELOT_DUPLICATE_KEY:       return "OCELOT_DUPLICATE_KEY";
        case OCELOT_MISSING_KEY:         return "OCELOT_MISSING_KEY";
        case OCELOT_BAD_STATE:           return "OCELOT_BAD_STATE";
        case OCELOT_UNSUPPORTED_ISA:     return "OCELOT_UNSUPPORTED_ISA";
        case OCELOT_UNSUPPORTED_FLAGS:   return "OCELOT_UNSUPPORTED_FLAGS";
        case OCELOT_INCOMPLETE:          return "OCELOT_INCOMPLETE";
        case OCELOT_CORRUPT:             return "OCELOT_CORRUPT";
        case OCELOT_OUT_OF_ORDER:        return "OCELOT_OUT_OF_ORDER";
        case OCELOT_SESSION_MISMATCH:    return "OCELOT_SESSION_MISMATCH";
        case OCELOT_EXHAUSTED:           return "OCELOT_EXHAUSTED";
        case OCELOT_MORE_WORK:           return "OCELOT_MORE_WORK";
        case OCELOT_STALLED:             return "OCELOT_STALLED";
        default:                         return "OCELOT_UNKNOWN_STATUS";
    }
}

ocelot_status_t ocelot_active_isa(ocelot_isa_t isa_override, ocelot_isa_t *isa_out) {
    if (!isa_out) return OCELOT_INVALID_INPUT;
    const uint32_t raw_isa = static_cast<uint32_t>(isa_override);
    if (!ocelot::is_valid_isa_raw(raw_isa)) return OCELOT_UNSUPPORTED_ISA;
    ocelot_status_t st = OCELOT_OK;
    const ocelot::OcelotKernelTable* kt = ocelot::ocelot_resolve_kernels(static_cast<ocelot_isa_t>(raw_isa), &st);
    if (!kt) return st;
    *isa_out = kt->isa_id;
    return OCELOT_OK;
}

size_t ocelot_workspace_alignment(void) {
    return OCELOT_WORKSPACE_ALIGNMENT;
}

ocelot_status_t ocelot_stream_plan(
    const ocelot_stream_config_t *config,
    uint32_t max_threads,
    ocelot_stream_plan_t *plan_out)
{
    if (!config || !plan_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(config, sizeof(*config), plan_out, sizeof(*plan_out))) {
        return OCELOT_INVALID_INPUT;
    }
    if (max_threads == 0u) max_threads = 1u;
    if (max_threads > OCELOT_SYNC_MAX_THREADS) return OCELOT_INVALID_SIZE;
    if (config->exporter_32 && ocelot::spans_overlap(config->exporter_32, 32u, plan_out, sizeof(*plan_out))) {
        return OCELOT_INVALID_INPUT;
    }
    if (config->remote_commitment_32 &&
        ocelot::spans_overlap(config->remote_commitment_32, 32u, plan_out, sizeof(*plan_out))) {
        return OCELOT_INVALID_INPUT;
    }

    ocelot::InternalStreamConfig icfg{};
    ocelot::ProfileSpec spec{};
    const ocelot::OcelotKernelTable* kt = nullptr;
    const ocelot_status_t vst = ocelot::resolve_public_stream_config(config, icfg, &spec, &kt);
    if (vst != OCELOT_OK) return vst;

    size_t enc_ws = 0u, enc_sc = 0u, dec_ws = 0u, dec_sc = 0u, pkt0_b = 0u;
    ocelot_status_t st = ocelot::stream_compute_encoder_sizes(icfg, spec, max_threads, enc_ws, enc_sc);
    if (st != OCELOT_OK) return st;
    st = ocelot::stream_compute_decoder_sizes(icfg, spec, max_threads, dec_ws, dec_sc);
    if (st != OCELOT_OK) return st;
    const uint32_t n0 = (icfg.max_cells < OCELOT_STREAM_PACKET0_CELLS) ? icfg.max_cells : OCELOT_STREAM_PACKET0_CELLS;
    st = ocelot::stream_frame_bytes_internal(icfg.profile, icfg.flags, 0u, n0, &pkt0_b);
    if (st != OCELOT_OK) return st;

    ocelot_stream_plan_t out{};
    out.encoder_workspace_bytes = enc_ws;
    out.decoder_workspace_bytes = dec_ws;
    out.encoder_scratch_bytes   = enc_sc;
    out.decoder_scratch_bytes   = dec_sc;
    out.alignment               = OCELOT_WORKSPACE_ALIGNMENT;
    out.packet0_frame_bytes     = pkt0_b;
    out.wire_cell_bytes         = spec.wire_cell_bytes;
    out.wire_profile            = static_cast<uint8_t>(icfg.profile);
    out.wire_flags              = static_cast<uint8_t>(icfg.flags);
    out.reserved_pad            = 0u;
    out.resolved_isa            = kt->isa_id;
    *plan_out = out;
    return OCELOT_OK;
}

ocelot_status_t ocelot_stream_frame_bytes(
    const ocelot_stream_plan_t *plan,
    uint32_t cell_start,
    uint32_t cell_count,
    size_t *bytes_out)
{
    if (!plan || !bytes_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(plan, sizeof(*plan), bytes_out, sizeof(*bytes_out))) {
        return OCELOT_INVALID_INPUT;
    }
    ocelot::ProfileSpec orig_spec{};
    const uint32_t orig_flags = static_cast<uint32_t>(plan->wire_flags);
    if (!ocelot::get_profile_spec_raw(plan->wire_profile, orig_spec)) return OCELOT_UNSUPPORTED_PROFILE;
    if ((orig_flags & ~OCELOT_STREAM_WIRE_FLAGS_VALID_MASK) != 0u) return OCELOT_UNSUPPORTED_FLAGS;
    if ((orig_flags & ocelot::kStreamWireFlagPinsketchD32) != 0u && orig_spec.key_bytes_max > 8u) {
        return OCELOT_UNSUPPORTED_FLAGS;
    }
    const uint32_t fflags = (cell_start == 0u)
                                ? orig_flags
                                : (orig_flags & ~ocelot::kStreamWireFlagPinsketchD32);
    return ocelot::stream_frame_bytes_internal(plan->wire_profile, fflags, cell_start, cell_count, bytes_out);
}

uint32_t ocelot_stream_estimated_wire_crossover(
    uint32_t set_cardinality,
    uint32_t key_bytes,
    ocelot_cell_kind_t cell_kind)
{
    if (set_cardinality == 0u) return 0u;
    const uint32_t kb = (key_bytes == 0u) ? 8u : key_bytes;
    if (kb != 4u && kb != 8u && kb != 16u && kb != 32u) return 0u;
    if (static_cast<uint32_t>(cell_kind) > static_cast<uint32_t>(OCELOT_CELL_SINGLETON)) return 0u;

    const bool is_pair3 = (cell_kind == OCELOT_CELL_PAIR3);
    uint32_t wire_cell_bytes = 21u;
    if (kb <= 8u) wire_cell_bytes = is_pair3 ? 21u : 13u;
    else if (kb == 16u) wire_cell_bytes = is_pair3 ? 37u : 24u;
    else wire_cell_bytes = is_pair3 ? 69u : 40u;

    const uint64_t mult_pct = is_pair3 ? 65ULL : 136ULL;
    const uint64_t b_per_diff_x100 = mult_pct * static_cast<uint64_t>(wire_cell_bytes);
    uint64_t hi = 0ULL, lo = 0ULL;
    ocelot::mul64x64_128(
        static_cast<uint64_t>(set_cardinality) * 100ULL,
        static_cast<uint64_t>(kb),
        hi,
        lo);
    if (hi >= b_per_diff_x100) return set_cardinality;
    const uint64_t d_max = ocelot::div128_by_64(hi, lo, b_per_diff_x100);
    return (d_max >= static_cast<uint64_t>(set_cardinality))
               ? set_cardinality
               : static_cast<uint32_t>(d_max);
}

ocelot_status_t ocelot_stream_wire_header_encode(
    const ocelot_stream_wire_header_t *header,
    void *dst,
    size_t dst_bytes,
    size_t *written_out)
{
    if (!header || !dst || !written_out) return OCELOT_INVALID_INPUT;
    if (ocelot::spans_overlap(header, sizeof(*header), written_out, sizeof(*written_out))) {
        return OCELOT_INVALID_INPUT;
    }
    const size_t req_hdr_bytes = (header->cell_start == 0u)
                                     ? OCELOT_STREAM_WIRE_HEADER_BYTES
                                     : OCELOT_STREAM_WIRE_CONT_HEADER_BYTES;
    const size_t dst_chk_bytes = (dst_bytes < req_hdr_bytes) ? dst_bytes : req_hdr_bytes;
    if (ocelot::spans_overlap(dst, dst_chk_bytes, header, sizeof(*header)) ||
        ocelot::spans_overlap(dst, dst_chk_bytes, written_out, sizeof(*written_out))) {
        return OCELOT_INVALID_INPUT;
    }
    uint8_t* out = static_cast<uint8_t*>(dst);

    if (header->cell_start == 0u) {
        if (header->magic != OCELOT_STREAM_WIRE_MAGIC_ANCHOR) return OCELOT_INVALID_INPUT;
        if (header->version_major != OCELOT_STREAM_WIRE_MAJOR ||
            header->version_minor != OCELOT_STREAM_WIRE_MINOR) {
            return OCELOT_UNSUPPORTED_VERSION;
        }
    } else {
        if (header->magic != 0u && header->magic != OCELOT_STREAM_WIRE_MAGIC_CONT) {
            return OCELOT_INVALID_INPUT;
        }
    }

    ocelot::ProfileSpec spec{};
    const ocelot_status_t vst = validate_wire_frame_fields(
        static_cast<uint32_t>(header->profile),
        header->flags,
        header->cell_start,
        header->cell_count,
        /*is_wire_decode=*/false,
        spec);
    if (vst != OCELOT_OK) return vst;

    if (header->cell_start == 0u) {
        if (dst_bytes < OCELOT_STREAM_WIRE_HEADER_BYTES) return OCELOT_BUFFER_TOO_SMALL;
        ocelot::core_store_le32(out + 0, OCELOT_STREAM_WIRE_MAGIC_ANCHOR);
        out[4] = header->version_major;
        out[5] = header->version_minor;
        out[6] = header->profile;
        out[7] = header->flags;
        ocelot::core_store_le32(out + 8, header->cell_start);
        ocelot::core_store_le32(out + 12, header->cell_count);
        memcpy(out + 16, header->session_id, 16);
        memcpy(out + 32, header->vtc_sum128, 16);
        *written_out = OCELOT_STREAM_WIRE_HEADER_BYTES;
        return OCELOT_OK;
    } else {
        if (dst_bytes < OCELOT_STREAM_WIRE_CONT_HEADER_BYTES) return OCELOT_BUFFER_TOO_SMALL;
        ocelot::core_store_le32(out + 0, OCELOT_STREAM_WIRE_MAGIC_CONT);
        out[4] = header->profile;
        out[5] = header->flags;
        ocelot::core_store_le16(out + 6, static_cast<uint16_t>(header->cell_count));
        ocelot::core_store_le32(out + 8, header->cell_start);
        memcpy(out + 12, header->session_id, 8);
        *written_out = OCELOT_STREAM_WIRE_CONT_HEADER_BYTES;
        return OCELOT_OK;
    }
}

ocelot_status_t ocelot_stream_wire_header_decode(
    const void *src,
    size_t src_bytes,
    ocelot_stream_wire_header_t *header_out,
    size_t *header_bytes_out)
{
    if (!src || !header_out || !header_bytes_out) return OCELOT_INVALID_INPUT;
    const size_t pre_chk = (src_bytes < 4u) ? src_bytes : 4u;
    if (ocelot::spans_overlap(header_out, sizeof(*header_out), header_bytes_out, sizeof(*header_bytes_out)) ||
        ocelot::spans_overlap(src, pre_chk, header_out, sizeof(*header_out)) ||
        ocelot::spans_overlap(src, pre_chk, header_bytes_out, sizeof(*header_bytes_out))) {
        return OCELOT_INVALID_INPUT;
    }
    if (src_bytes < 4u) return OCELOT_INCOMPLETE;
    const uint8_t* in = static_cast<const uint8_t*>(src);
    const uint32_t magic = ocelot::core_load_le32(in + 0);
    ocelot_stream_wire_header_t tmp{};
    ocelot::ProfileSpec spec{};

    if (magic == OCELOT_STREAM_WIRE_MAGIC_ANCHOR) {
        const size_t anch_chk = (src_bytes < OCELOT_STREAM_WIRE_HEADER_BYTES) ? src_bytes : OCELOT_STREAM_WIRE_HEADER_BYTES;
        if (ocelot::spans_overlap(src, anch_chk, header_out, sizeof(*header_out)) ||
            ocelot::spans_overlap(src, anch_chk, header_bytes_out, sizeof(*header_bytes_out))) {
            return OCELOT_INVALID_INPUT;
        }
        if (src_bytes < OCELOT_STREAM_WIRE_HEADER_BYTES) return OCELOT_INCOMPLETE;
        tmp.magic         = magic;
        tmp.version_major = in[4];
        tmp.version_minor = in[5];
        tmp.profile       = in[6];
        tmp.flags         = in[7];
        tmp.cell_start    = ocelot::core_load_le32(in + 8);
        tmp.cell_count    = ocelot::core_load_le32(in + 12);
        memcpy(tmp.session_id, in + 16, 16);
        memcpy(tmp.vtc_sum128, in + 32, 16);
        if (tmp.version_major != OCELOT_STREAM_WIRE_MAJOR ||
            tmp.version_minor != OCELOT_STREAM_WIRE_MINOR) {
            return OCELOT_UNSUPPORTED_VERSION;
        }
        if (tmp.cell_start != 0u) return OCELOT_CORRUPT;
        const ocelot_status_t vst = validate_wire_frame_fields(
            static_cast<uint32_t>(tmp.profile),
            tmp.flags,
            tmp.cell_start,
            tmp.cell_count,
            /*is_wire_decode=*/true,
            spec);
        if (vst != OCELOT_OK) return vst;
        *header_out = tmp;
        *header_bytes_out = OCELOT_STREAM_WIRE_HEADER_BYTES;
        return OCELOT_OK;
    } else if (magic == OCELOT_STREAM_WIRE_MAGIC_CONT) {
        const size_t cont_chk = (src_bytes < OCELOT_STREAM_WIRE_CONT_HEADER_BYTES) ? src_bytes : OCELOT_STREAM_WIRE_CONT_HEADER_BYTES;
        if (ocelot::spans_overlap(src, cont_chk, header_out, sizeof(*header_out)) ||
            ocelot::spans_overlap(src, cont_chk, header_bytes_out, sizeof(*header_bytes_out))) {
            return OCELOT_INVALID_INPUT;
        }
        if (src_bytes < OCELOT_STREAM_WIRE_CONT_HEADER_BYTES) return OCELOT_INCOMPLETE;
        tmp.magic         = magic;
        tmp.version_major = OCELOT_STREAM_WIRE_MAJOR;
        tmp.version_minor = OCELOT_STREAM_WIRE_MINOR;
        tmp.profile       = in[4];
        tmp.flags         = in[5];
        tmp.cell_count    = rd_le16(in + 6);
        tmp.cell_start    = ocelot::core_load_le32(in + 8);
        memcpy(tmp.session_id, in + 12, 8);
        if (tmp.cell_start == 0u) return OCELOT_CORRUPT;
        const ocelot_status_t vst = validate_wire_frame_fields(
            static_cast<uint32_t>(tmp.profile),
            tmp.flags,
            tmp.cell_start,
            tmp.cell_count,
            /*is_wire_decode=*/true,
            spec);
        if (vst != OCELOT_OK) return vst;
        *header_out = tmp;
        *header_bytes_out = OCELOT_STREAM_WIRE_CONT_HEADER_BYTES;
        return OCELOT_OK;
    }
    return OCELOT_CORRUPT;
}

} // extern "C"
