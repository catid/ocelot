/*
 * Ocelot C99 Public ABI Entrypoints (`OCELOT_1.0` — 30 Versioned Exports)
 * Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocelot.h"
#include "../internal/ocelot_kernels.hpp"
#include <stddef.h>
#include <string.h>

static_assert(sizeof(ocelot_config_t) == 128, "ocelot_config_t must be 128 bytes");
static_assert(sizeof(ocelot_wire_header_t) == 48, "ocelot_wire_header_t must be 48 bytes");
static_assert(sizeof(ocelot_wire_cont_header_t) == 16, "ocelot_wire_cont_header_t must be 16 bytes");
static_assert(offsetof(ocelot_config_t, session_id) == 48, "session_id offset");
static_assert(offsetof(ocelot_config_t, channel_exporter) == 64, "channel_exporter offset");
static_assert(offsetof(ocelot_config_t, remote_commitment) == 96, "remote_commitment offset");

namespace {

static inline uint16_t rd_le16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}
static inline uint32_t rd_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
static inline void wr_le16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}
static inline void wr_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

static uint32_t profile_wire_cell_bytes(ocelot_profile_t p) noexcept {
    switch (p) {
        case OCELOT_PROFILE_PAIR3_21B:     return 21u;
        case OCELOT_PROFILE_PAIR3_20B:     return 20u;
        case OCELOT_PROFILE_PAIR3_24B:     return 24u;
        case OCELOT_PROFILE_SINGLETON_13B: return 13u;
        case OCELOT_PROFILE_SINGLETON_16B: return 16u;
        case OCELOT_PROFILE_KEY128_24B:    return 24u;
        case OCELOT_PROFILE_KEY128_PAIR3:  return 37u;
        case OCELOT_PROFILE_KEY256_40B:    return 40u;
        case OCELOT_PROFILE_KEY256_PAIR3:  return 69u;
        default:                           return 0u;
    }
}

static bool profile_is_pair3(ocelot_profile_t p) noexcept {
    return p == OCELOT_PROFILE_PAIR3_21B || p == OCELOT_PROFILE_PAIR3_20B ||
           p == OCELOT_PROFILE_PAIR3_24B || p == OCELOT_PROFILE_KEY128_PAIR3 ||
           p == OCELOT_PROFILE_KEY256_PAIR3;
}

static uint32_t profile_s3_trailer_bytes(ocelot_profile_t p, uint32_t flags) noexcept {
    if ((flags & OCELOT_FLAG_S3_ESCAPE) == 0u || profile_is_pair3(p)) return 0u;
    if (p == OCELOT_PROFILE_KEY128_24B) return 16u;
    if (p == OCELOT_PROFILE_KEY256_40B) return 32u;
    return 8u;
}

} // namespace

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
    ocelot_status_t st = OCELOT_OK;
    const ocelot::OcelotKernelTable* kt = ocelot::ocelot_resolve_kernels(isa_override, &st);
    if (!kt) return st;
    *isa_out = kt->isa_id;
    return OCELOT_OK;
}

ocelot_status_t ocelot_config_init(ocelot_config_t *config_out, size_t config_bytes) {
    if (!config_out) return OCELOT_INVALID_INPUT;
    if (config_bytes != sizeof(ocelot_config_t)) return OCELOT_INVALID_SIZE;
    memset(config_out, 0, sizeof(*config_out));
    config_out->struct_bytes = static_cast<uint32_t>(sizeof(ocelot_config_t));
    config_out->api_version  = OCELOT_API_VERSION;
    config_out->profile      = OCELOT_PROFILE_PAIR3_21B;
    config_out->flags        = OCELOT_FLAG_S3_ESCAPE;
    config_out->isa_override = OCELOT_ISA_AUTO;
    config_out->key_bytes    = 8u;
    config_out->max_keys     = 1024u;
    config_out->max_cells    = 2048u;
    config_out->max_diff     = 1024u;
    return OCELOT_OK;
}

uint32_t ocelot_recommended_max_diff(uint32_t set_cardinality, uint32_t key_bytes, ocelot_profile_t profile) {
    const uint32_t cell_b = profile_wire_cell_bytes(profile);
    if (cell_b == 0u || key_bytes == 0u || set_cardinality == 0u) return 0u;
    /* Analytic raw-transfer crossover: (cells_per_diff * cell_b) * d <= set_cardinality * key_bytes */
    const double mult = profile_is_pair3(profile) ? 0.65 : 1.36;
    const double b_per_diff = mult * static_cast<double>(cell_b);
    const double raw_bytes = static_cast<double>(set_cardinality) * static_cast<double>(key_bytes);
    const double d_max = raw_bytes / b_per_diff;
    return (d_max >= static_cast<double>(set_cardinality)) ? set_cardinality : static_cast<uint32_t>(d_max);
}

size_t ocelot_workspace_alignment(void) {
    return OCELOT_WORKSPACE_ALIGNMENT;
}

ocelot_status_t ocelot_frame_bytes_bound(
    ocelot_profile_t profile,
    uint32_t flags,
    uint32_t cell_start,
    uint32_t cell_count,
    size_t *bytes_out) {
    if (!bytes_out) return OCELOT_INVALID_INPUT;
    const uint32_t cell_b = profile_wire_cell_bytes(profile);
    if (cell_b == 0u) return OCELOT_UNSUPPORTED_PROFILE;
    if ((flags & ~OCELOT_WIRE_FLAGS_VALID_MASK) != 0u) return OCELOT_UNSUPPORTED_FLAGS;
    if (cell_count == 0u || cell_start > OCELOT_MAX_CELL) return OCELOT_INVALID_SIZE;
    if (static_cast<uint64_t>(cell_start) + static_cast<uint64_t>(cell_count) - 1ULL > OCELOT_MAX_CELL) {
        return OCELOT_INVALID_SIZE;
    }
    if (cell_start > 0u && cell_count > 65535u) return OCELOT_INVALID_SIZE;
    if ((flags & OCELOT_FLAG_PINSKETCH_D32) != 0u) {
        if (cell_start != 0u) return OCELOT_UNSUPPORTED_FLAGS;
        if (profile >= OCELOT_PROFILE_KEY128_24B) return OCELOT_UNSUPPORTED_FLAGS;
    }

    uint64_t total = (cell_start == 0u) ? OCELOT_WIRE_HEADER_BYTES : OCELOT_WIRE_CONT_HEADER_BYTES;
    if (cell_start == 0u) {
        if (flags & OCELOT_FLAG_PINSKETCH_D32) total += OCELOT_PINSKETCH_BYTES;
        total += profile_s3_trailer_bytes(profile, flags);
    }
    total += static_cast<uint64_t>(cell_count) * static_cast<uint64_t>(cell_b);
    *bytes_out = static_cast<size_t>(total);
    return OCELOT_OK;
}

ocelot_status_t ocelot_wire_header_encode(
    const ocelot_wire_header_t *header,
    void *dst,
    size_t dst_bytes,
    size_t *written_out) {
    if (!header || !dst || !written_out) return OCELOT_INVALID_INPUT;
    uint8_t* out = static_cast<uint8_t*>(dst);
    if (header->cell_start == 0u) {
        if (header->magic != OCELOT_WIRE_MAGIC_ANCHOR) return OCELOT_INVALID_INPUT;
        if (dst_bytes < OCELOT_WIRE_HEADER_BYTES) return OCELOT_BUFFER_TOO_SMALL;
        wr_le32(out + 0, header->magic);
        out[4] = header->version_major;
        out[5] = header->version_minor;
        out[6] = header->profile;
        out[7] = header->flags;
        wr_le32(out + 8, header->cell_start);
        wr_le32(out + 12, header->cell_count);
        memcpy(out + 16, header->session_id, 16);
        memcpy(out + 32, header->vtc_sum128, 16);
        *written_out = OCELOT_WIRE_HEADER_BYTES;
        return OCELOT_OK;
    } else {
        if (header->cell_count == 0u || header->cell_count > 65535u) return OCELOT_INVALID_SIZE;
        if (dst_bytes < OCELOT_WIRE_CONT_HEADER_BYTES) return OCELOT_BUFFER_TOO_SMALL;
        wr_le32(out + 0, OCELOT_WIRE_MAGIC_CONT);
        out[4] = header->profile;
        out[5] = header->flags;
        wr_le16(out + 6, static_cast<uint16_t>(header->cell_count));
        memcpy(out + 8, header->session_id, 4);
        wr_le32(out + 12, header->cell_start);
        *written_out = OCELOT_WIRE_CONT_HEADER_BYTES;
        return OCELOT_OK;
    }
}

ocelot_status_t ocelot_wire_header_decode(
    const void *src,
    size_t src_bytes,
    ocelot_wire_header_t *header_out,
    size_t *header_bytes_out) {
    if (!src || !header_out || !header_bytes_out) return OCELOT_INVALID_INPUT;
    if (src_bytes < 4u) return OCELOT_INCOMPLETE;
    const uint8_t* in = static_cast<const uint8_t*>(src);
    const uint32_t magic = rd_le32(in + 0);
    memset(header_out, 0, sizeof(*header_out));
    if (magic == OCELOT_WIRE_MAGIC_ANCHOR) {
        if (src_bytes < OCELOT_WIRE_HEADER_BYTES) return OCELOT_INCOMPLETE;
        header_out->magic         = magic;
        header_out->version_major = in[4];
        header_out->version_minor = in[5];
        header_out->profile       = in[6];
        header_out->flags         = in[7];
        header_out->cell_start    = rd_le32(in + 8);
        header_out->cell_count    = rd_le32(in + 12);
        memcpy(header_out->session_id, in + 16, 16);
        memcpy(header_out->vtc_sum128, in + 32, 16);
        if (header_out->version_major != OCELOT_WIRE_MAJOR || header_out->version_minor != OCELOT_WIRE_MINOR) {
            return OCELOT_UNSUPPORTED_VERSION;
        }
        if (header_out->cell_start != 0u || header_out->cell_count == 0u) return OCELOT_CORRUPT;
        if (profile_wire_cell_bytes(static_cast<ocelot_profile_t>(header_out->profile)) == 0u) {
            return OCELOT_UNSUPPORTED_PROFILE;
        }
        if ((header_out->flags & ~OCELOT_WIRE_FLAGS_VALID_MASK) != 0u) return OCELOT_UNSUPPORTED_FLAGS;
        *header_bytes_out = OCELOT_WIRE_HEADER_BYTES;
        return OCELOT_OK;
    } else if (magic == OCELOT_WIRE_MAGIC_CONT) {
        if (src_bytes < OCELOT_WIRE_CONT_HEADER_BYTES) return OCELOT_INCOMPLETE;
        header_out->magic         = magic;
        header_out->version_major = OCELOT_WIRE_MAJOR;
        header_out->version_minor = OCELOT_WIRE_MINOR;
        header_out->profile       = in[4];
        header_out->flags         = in[5];
        header_out->cell_count    = rd_le16(in + 6);
        memcpy(header_out->session_id, in + 8, 4);
        header_out->cell_start    = rd_le32(in + 12);
        if (header_out->cell_start == 0u || header_out->cell_count == 0u) return OCELOT_CORRUPT;
        if (profile_wire_cell_bytes(static_cast<ocelot_profile_t>(header_out->profile)) == 0u) {
            return OCELOT_UNSUPPORTED_PROFILE;
        }
        if ((header_out->flags & ~OCELOT_WIRE_FLAGS_VALID_MASK) != 0u) return OCELOT_UNSUPPORTED_FLAGS;
        *header_bytes_out = OCELOT_WIRE_CONT_HEADER_BYTES;
        return OCELOT_OK;
    }
    return OCELOT_CORRUPT;
}

/* Temporary placeholders replaced in Track 1 Commit 2 (full L1D slab builder & PAIR3 peeler) */
ocelot_status_t ocelot_encoder_workspace_bytes(const ocelot_config_t *c, size_t *b) {
    if (!c || !b) return OCELOT_INVALID_INPUT;
    *b = 65536u;
    return OCELOT_OK;
}
ocelot_status_t ocelot_decoder_workspace_bytes(const ocelot_config_t *c, size_t *b) {
    if (!c || !b) return OCELOT_INVALID_INPUT;
    *b = 65536u;
    return OCELOT_OK;
}
ocelot_status_t ocelot_pinsketch_workspace_bytes(const ocelot_config_t *c, size_t *eb, size_t *db) {
    if (!c || !eb || !db) return OCELOT_INVALID_INPUT;
    *eb = 1024u; *db = 16384u;
    return OCELOT_OK;
}
ocelot_status_t ocelot_encoder_init(const ocelot_config_t *, void *, size_t, ocelot_encoder_t **) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_encoder_reset(ocelot_encoder_t *, const ocelot_config_t *, uint32_t) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_encoder_ingest_batch(ocelot_encoder_t *, const void *, size_t) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_encoder_ingest_batch_mt(ocelot_encoder_t *, const void *, size_t, uint32_t, ocelot_thread_fn_t, void *, void *, size_t) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_encoder_add_key(ocelot_encoder_t *, const void *) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_encoder_remove_key(ocelot_encoder_t *, const void *) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_encoder_merge_partial(ocelot_encoder_t *, const ocelot_encoder_t *) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_encoder_emit_cells(ocelot_encoder_t *, uint32_t, uint32_t, void *, size_t, size_t *) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_encoder_emit_packet0(ocelot_encoder_t *, void *, size_t, size_t *) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_decoder_init(const ocelot_config_t *, void *, size_t, ocelot_decoder_t **) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_decoder_reset(ocelot_decoder_t *, const ocelot_config_t *, uint32_t) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_decoder_ingest_local_batch(ocelot_decoder_t *, const void *, size_t) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_decoder_ingest_remote_frame(ocelot_decoder_t *, const void *, size_t) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_decoder_try_packet0(ocelot_decoder_t *) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_decoder_step_peel(ocelot_decoder_t *, uint32_t) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_decoder_try_s3_escape(ocelot_decoder_t *) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_decoder_diff_counts(const ocelot_decoder_t *, size_t *, size_t *) { return OCELOT_BAD_STATE; }
ocelot_status_t ocelot_decoder_extract_diff(const ocelot_decoder_t *, void *, size_t, void *, size_t) { return OCELOT_BAD_STATE; }

} // extern "C"
