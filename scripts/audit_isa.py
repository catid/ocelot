#!/usr/bin/env python3
"""Strict Per-TU 7-ISA Isolation, Pure-Binary GFNI, ARM64 NEON/PMULL, WASM SIMD128,
.su Stack Ceiling, -fno-lto, Hooks-OFF, Linked-ELF & Frozen 50-Symbol OCELOT_1.0 ABI Auditor."""

from __future__ import annotations

import argparse
import heapq
import platform
import json
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

# ============================================================================
# 1. Unified 50-Symbol OCELOT_1.0 C99 ABI Manifest
# ============================================================================

EXPECTED_ELF_VERSION_NODE = "OCELOT_2.0"
EXPECTED_ELF_ADDITIVE_NODE = "OCELOT_2.1"
EXPECTED_ELF_VERSION_NODES: Tuple[str, ...] = (EXPECTED_ELF_VERSION_NODE, EXPECTED_ELF_ADDITIVE_NODE)

FROZEN_OCELOT_2_0_EXPORTS: FrozenSet[str] = frozenset({
    "ocelot_active_isa",
    "ocelot_api_version",
    "ocelot_kv_decoder_create",
    "ocelot_kv_decoder_destroy",
    "ocelot_kv_decoder_diff_view",
    "ocelot_kv_decoder_ingest_frame",
    "ocelot_kv_decoder_ingest_local_batch",
    "ocelot_kv_decoder_init",
    "ocelot_kv_decoder_poll",
    "ocelot_kv_decoder_reset",
    "ocelot_kv_encoder_create",
    "ocelot_kv_encoder_destroy",
    "ocelot_kv_encoder_emit_cells",
    "ocelot_kv_encoder_ingest_batch",
    "ocelot_kv_encoder_init",
    "ocelot_kv_encoder_merge_partial",
    "ocelot_kv_encoder_reset",
    "ocelot_kv_encoder_upsert",
    "ocelot_kv_frame_bytes",
    "ocelot_kv_plan",
    "ocelot_kv_wire_header_decode",
    "ocelot_page_plan",
    "ocelot_page_sync_apply",
    "ocelot_page_sync_build_patch",
    "ocelot_page_sync_create",
    "ocelot_page_sync_destroy",
    "ocelot_page_sync_emit_sketch",
    "ocelot_page_sync_ingest_pages",
    "ocelot_page_sync_init",
    "ocelot_page_sync_reset",
    "ocelot_status_string",
    "ocelot_stream_burst_interleave32_frame",
    "ocelot_stream_decoder_contiguous_prefix_cells",
    "ocelot_stream_decoder_create",
    "ocelot_stream_decoder_destroy",
    "ocelot_stream_decoder_diff_view",
    "ocelot_stream_decoder_extract_diff",
    "ocelot_stream_decoder_has_anchor",
    "ocelot_stream_decoder_ingest_frame",
    "ocelot_stream_decoder_ingest_local_batch",
    "ocelot_stream_decoder_init",
    "ocelot_stream_decoder_poll",
    "ocelot_stream_decoder_reset",
    "ocelot_stream_encoder_add_key",
    "ocelot_stream_encoder_create",
    "ocelot_stream_encoder_destroy",
    "ocelot_stream_encoder_emit_cells",
    "ocelot_stream_encoder_ingest_batch",
    "ocelot_stream_encoder_init",
    "ocelot_stream_encoder_merge_partial",
    "ocelot_stream_encoder_remove_key",
    "ocelot_stream_encoder_reset",
    "ocelot_stream_estimated_wire_crossover",
    "ocelot_stream_frame_bytes",
    "ocelot_stream_plan",
    "ocelot_stream_schedule_tx_frame",
    "ocelot_stream_wire_header_decode",
    "ocelot_stream_wire_header_encode",
    "ocelot_sync_decoder_create",
    "ocelot_sync_decoder_destroy",
    "ocelot_sync_decoder_diff_view",
    "ocelot_sync_decoder_extract_diff",
    "ocelot_sync_decoder_ingest_frame",
    "ocelot_sync_decoder_ingest_local_batch",
    "ocelot_sync_decoder_init",
    "ocelot_sync_decoder_poll",
    "ocelot_sync_decoder_reset",
    "ocelot_sync_decoder_set_sorted_local",
    "ocelot_sync_encoder_create",
    "ocelot_sync_encoder_destroy",
    "ocelot_sync_encoder_emit_frame",
    "ocelot_sync_encoder_ingest_batch",
    "ocelot_sync_encoder_init",
    "ocelot_sync_encoder_merge_partial",
    "ocelot_sync_encoder_reset",
    "ocelot_sync_plan",
    "ocelot_sync_wire_header_decode",
    "ocelot_workspace_alignment",
})
FROZEN_OCELOT_2_1_EXPORTS: FrozenSet[str] = frozenset({
    "ocelot_kv_encoder_commitment",
    "ocelot_stream_encoder_commitment",
})
FROZEN_OCELOT_1_0_EXPORTS: FrozenSet[str] = FROZEN_OCELOT_2_0_EXPORTS

FROZEN_ALL_OCELOT_EXPORTS: FrozenSet[str] = FROZEN_OCELOT_2_0_EXPORTS | FROZEN_OCELOT_2_1_EXPORTS
EXPECTED_SYMBOL_VERSIONS: Dict[str, str] = {
    **{s: EXPECTED_ELF_VERSION_NODE for s in FROZEN_OCELOT_2_0_EXPORTS},
    **{s: EXPECTED_ELF_ADDITIVE_NODE for s in FROZEN_OCELOT_2_1_EXPORTS},
}

if len(FROZEN_OCELOT_2_0_EXPORTS) != 78 or len(FROZEN_OCELOT_2_1_EXPORTS) != 2 or len(FROZEN_ALL_OCELOT_EXPORTS) != 80:
    raise RuntimeError(f"Corrupted FROZEN_ALL_OCELOT_EXPORTS count: {len(FROZEN_ALL_OCELOT_EXPORTS)}")

# ============================================================================
# 2. Per-ISA Disassembly Patterns (x86-64, ARM64 v8.0 & PMULL, WASM SIMD128)
# ============================================================================

# Standalone AVX-512 opmask instructions (forbidden in AVX2_GFNI, AVX2, SSSE3, SCALAR, BASELINE)
FORBIDDEN_AVX512_OPMASK_MNEM = re.compile(
    r"^(?:kmov[bwdq]|kandn?[bwdq]|kor[bwdq]|kxor[bwdq]|kxnor[bwdq]|knot[bwdq]|"
    r"kshift[lr][bwdq]|kadd[bwdq]|ktest[bwdq]|kortest[bwdq]|kunpck(?:bw|wd|dq))$"
)

# AVX-512VL / EVEX-exclusive mnemonics that can run unmasked on %xmm/%ymm without %zmm or {%k}
FORBIDDEN_AVX512VL_MNEM = re.compile(
    r"^(?:vpternlog[dq]|vpxor[dq]|vpandn?[dq]|vpor[dq]|"
    r"vmovdqa(?:32|64)|vmovdqu(?:8|16|32|64)|"
    r"vprolv?[dq]|vprorv?[dq]|valign[dq]|vdbpsadbw|"
    r"vpermb|vperm[ti]2[bwdq]|vperm[ti]2p[sd]|vpmultishiftqb|vpshufbitqmb|"
    r"vpcompress[bwdq]|vpexpand[bwdq]|vpconflict[dq]|vplzcnt[dq]|vpopcnt[bwdq]|"
    r"vpshldv?[wdq]|vpshrdv?[wdq]|"
    r"vpmov(?:s|us)?[qd][bw]|vpmov[bwdq]2m|vpmovm2[bwdq]|vpcmpu?[bwdq]|"
    r"vpbroadcastm(?:b2q|w2d)|vscatter[dq][a-z0-9]*)$"
)

# Baseline / scalar x86-64 (strict -mno-mmx -mno-sse -mno-sse2) forbids ALL MMX/SSE/SSE2/
# SSE3/SSSE3/SSE4/AVX/AVX2/AVX-512/GFNI/PCLMUL/AES/VAES/SHA/BMI/BMI2/POPCNT/LZCNT/TZCNT/MOVBE/ADX/opmasks
FORBIDDEN_BASELINE_MNEMONIC_X86 = re.compile(
    r"^(?:v[a-z0-9]+|gf2p8[a-z0-9]*|pclmul[a-z0-9]*|aes[a-z0-9]*|sha(?:1|256|512)[a-z0-9]*|"
    r"pshufb|palignr|pabs[bwd]|pmaddubsw|phadd[wd]|phaddsw|phsub[wd]|phsubsw|psign[bwd]|pmulhrsw|"
    r"lddqu|movddup|movshdup|movsldup|addsubp[sd]|haddp[sd]|hsubp[sd]|"
    r"pinsr[bdq]|pextr[bdq]|pblend[a-z0-9]*|blendv?p[sd]|ptest|pmuldq|pmulld|"
    r"pmin(?:s[bd]|u[wd])|pmax(?:s[bd]|u[wd])|movntdqa|pcmp[ie]str[im]|"
    r"insertps|extractps|dpps|dppd|mpsadbw|phminposuw|round[ps][sd]|pcmpeqq|pcmpgtq|"
    r"pmovsxb[wdq]|pmovsxw[dq]|pmovsxdq|pmovzxb[wdq]|pmovzxw[dq]|pmovzxdq|packusdw|"
    r"popcnt[wlq]?|tzcnt[wlq]?|lzcnt[wlq]?|crc32[bwlq]?|movbe[wlq]?|"
    r"adcx[lq]?|adox[lq]?|mulx[lq]?|rorx[lq]?|sarx[lq]?|shlx[lq]?|shrx[lq]?|"
    r"bextr[lq]?|blsi[lq]?|blsmsk[lq]?|blsr[lq]?|andn[lq]?|pdep[lq]?|pext[lq]?|"
    r"kmov[bwdq]|kandn?[bwdq]|kor[bwdq]|kxor[bwdq]|kxnor[bwdq]|knot[bwdq]|"
    r"kshift[lr][bwdq]|kadd[bwdq]|ktest[bwdq]|kortest[bwdq]|kunpck(?:bw|wd|dq))$"
)

# Forbidden in SSSE3 (allows SSSE3 + 128-bit pclmulqdq; forbids SSE4/AES/SHA/BMI/POPCNT/LZCNT/TZCNT/AVX/GFNI/opmasks)
FORBIDDEN_SSSE3_EXTRA_MNEM = re.compile(
    r"^(?:v[a-z0-9]+|gf2p8[a-z0-9]*|aes[a-z0-9]*|sha(?:1|256|512)[a-z0-9]*|"
    r"pinsr[bdq]|pextr[bdq]|pblend[a-z0-9]*|blendv?p[sd]|ptest|pmuldq|pmulld|"
    r"pmin(?:s[bd]|u[wd])|pmax(?:s[bd]|u[wd])|movntdqa|pcmp[ie]str[im]|"
    r"insertps|extractps|dpps|dppd|mpsadbw|phminposuw|round[ps][sd]|pcmpeqq|pcmpgtq|"
    r"pmovsxb[wdq]|pmovsxw[dq]|pmovsxdq|pmovzxb[wdq]|pmovzxw[dq]|pmovzxdq|packusdw|"
    r"popcnt[wlq]?|tzcnt[wlq]?|lzcnt[wlq]?|crc32[bwlq]?|movbe[wlq]?|"
    r"adcx[lq]?|adox[lq]?|mulx[lq]?|rorx[lq]?|sarx[lq]?|shlx[lq]?|shrx[lq]?|"
    r"bextr[lq]?|blsi[lq]?|blsmsk[lq]?|blsr[lq]?|andn[lq]?|pdep[lq]?|pext[lq]?|"
    r"kmov[bwdq]|kandn?[bwdq]|kor[bwdq]|kxor[bwdq]|kxnor[bwdq]|knot[bwdq]|"
    r"kshift[lr][bwdq]|kadd[bwdq]|ktest[bwdq]|kortest[bwdq]|kunpck(?:bw|wd|dq))$"
)

FORBIDDEN_PCLMUL_ANY_MNEM = re.compile(r"^v?pclmul[a-z0-9]*$")
FORBIDDEN_GFNI_MNEMONIC = re.compile(r"^v?gf2p8[a-z0-9]*$")
# GFNI tiers allow v?gf2p8affineqb (GF(2) 8x8 bit-panels) and v?gf2p8mulb (OCELOT_2.0 GF(2^8) 0x11B); inverse S-box v?gf2p8affineinvqb is forbidden everywhere.
FORBIDDEN_GF8_GFNI_MNEMONIC = re.compile(r"^v?gf2p8affineinvqb$")
FORBIDDEN_AES_ANY_MNEM = re.compile(r"^v?aes[a-z0-9]*$")
FORBIDDEN_FMA_MNEM = re.compile(r"^vfn?m(?:add|sub)(?:add|sub)?(?:132|213|231)?[ps][sd]$")
FORBIDDEN_F16C_MNEM = re.compile(r"^vcvt(?:ph2ps|ps2ph)$")
FORBIDDEN_VNNI_MNEM = re.compile(r"^vpdp(?:busd|wssd|buud|bsud|bstd|wuud|wsud|wstd)s?$")
FORBIDDEN_SHA_MNEM = re.compile(r"^v?sha(?:1|256|512)[a-z0-9]*$")
X86_XMM_OR_MM_REG_RE = re.compile(r"%(?:xmm[0-9]+|mm[0-7])\b")
FORBIDDEN_VAES_256_512_RE = re.compile(r"^vaes[a-z0-9]*\s+.*%(ymm|zmm)")
FORBIDDEN_VPCLMUL_256_512_RE = re.compile(r"^vpclmul[a-z0-9]*\s+.*%(ymm|zmm)")
FORBIDDEN_VPCLMUL_512_RE = re.compile(r"^vpclmul[a-z0-9]*\s+.*%zmm")
FORBIDDEN_VAES_512_RE = re.compile(r"^vaes[a-z0-9]*\s+.*%zmm")

# Post-IceLake / post-Zen4 AVX-512 extensions forbidden even inside avx512_gfni
FORBIDDEN_POST_ICELAKE_AVX512 = re.compile(
    r"^(?:vp2intersect[qd]|vcvtne[a-z0-9]*|vdpbf16ps|vbcstne[a-z0-9]*|vpmadd52[hl]uq|"
    r"vexp2p[sd]|vrcp28[ps][sd]|vrsqrt28[ps][sd]|"
    r"vpermb|vperm[ti]2b|vpmultishiftqb|vpshufbitqmb|vpcompress[bw]|vpexpand[bw]|"
    r"vpshld[wdq]?|vpshrd[wdq]?|vpshldv[wdq]|vpshrdv[wdq]|vpopcnt[bwdq]|"
    r"v4fmadd[ps]s|v4fnmadd[ps]s|vp4dpwssd(?:s)?)$"
)
# AVX-512CD instructions (allowed ONLY when -mavx512cd is explicitly configured)
AVX512CD_MNEM = re.compile(r"^(?:vplzcnt[dq]|vpconflict[dq])$")

# ARM64 non-v8.0 mnemonics forbidden on ALL ARM64 TUs (even neon_pmull)
FORBIDDEN_ARM_COMMON_MNEMONIC = re.compile(
    r"^(?:"
    r"eor3|rax1|xar|bcax|sha1[a-z0-9]*|sha256[a-z0-9]*|"
    r"sha512[a-z0-9]*|sm3[a-z0-9]*|sm4[a-z0-9]*|crc32[a-z0-9]*|"
    r"ldapr[bh]?|ldapur(?:s?[bh]|sw)?|stlur[bh]?|"
    r"sqrdmlah|sqrdmlsh|fjcvtzs|fcmla|fcadd|fmlal2?|fmlsl2?|"
    r"cfinv|rmif|setf8|setf16|axflag|xaflag|"
    r"sdot|udot|usdot|sudot|bfdot|bfmmla|bfmlal[bt]|bfcvtn?2?|smmla|ummla|usmmla|"
    r"(?:ld|st)(?:add|clr|eor|set|smax|smin|umax|umin)[a-z]*|swp[a-z]*|cas[a-z]*|"
    r"whilel[teos]|whilewr|whilerw|ptrue|pfalse|"
    r"cnt[bhwdp]|inc[bhwdp]|dec[bhwdp]|sqinc[bhwdp]|uqinc[bhwdp]|sqdec[bhwdp]|uqdec[bhwdp]|"
    r"rdvl|addvl|addpl|rdsvl|addsvl|rdspl|addspl|smstart|smstop|ctermeq|ctermne|"
    r"frint32[xz]|frint64[xz]|wfet|wfit|sb|ld64b|st64b|st64bv0?|cpyfp[a-z]*|cpyp[a-z]*|setgp[a-z]*"
    r")$"
)
# ARM64 AES crypto instructions (forbidden on baseline ARMv8.0-A; permitted on runtime-gated neon_pmull)
ARM_AES_CRYPTO_MNEMONIC = re.compile(r"^(?:aese|aesd|aesmc|aesimc)$")

ARM_FP16_MNEM_RE = re.compile(
    r"^(?:"
    r"f(?:mov|add|sub|mul|mla|mls|mulx|nmul|madd|msub|nmadd|nmsub|div|abs|neg|sqrt|abd|"
    r"max(?:nm)?(?:p|v)?|min(?:nm)?(?:p|v)?|addp|recp[esx]|rsqrt[es]|"
    r"cmp|cmpe|ccmp|ccmpe|csel|cmeq|cmge|cmgt|cmle|cmlt|acge|acgt|"
    r"rint[aimnpxz]|cvt[amnpsz][su])|"
    r"[su]cvtf"
    r")$"
)
ARM_FP16_OPERAND_RE = re.compile(r"(?:\.(?:4|8)?h\b|\bh(?:[0-9]|[12][0-9]|3[01])\b)")
FORBIDDEN_ARM_SVE_REG_RE = re.compile(
    r"\b(?:z(?:[0-9]|[12][0-9]|3[01])(?:\.[bhsdq])?|p(?:[0-9]|1[0-5])(?:/[mz])?|za(?:\d+)?|zt0|ffr)\b"
)
# 128-bit NEON Q-register stack spills (str/stp/stnp/stur/ldr/ldp/ldnp/ldur q* or st/ld[1-4][.fmt] {v*} on sp/x29/fp)
ARM_Q_STACK_SPILL_RE = re.compile(
    r"^(?:(?:str|stp|stnp|stur|ldr|ldp|ldnp|ldur)\s+q[0-9]+\b|"
    r"(?:st|ld)[1-4](?:\.[0-9]*[bhsdq])?\s+\{\s*v[0-9]+).*\[(?:sp|x29|fp)\b"
)
# Any NEON/FP vector register operand (forbidden on -mgeneral-regs-only ARM64 baseline/scalar TUs)
ARM_SIMD_FP_REG_RE = re.compile(
    r"(?<![0-9a-zA-Z_.#<])[vqdsbh](?:[0-9]|[12][0-9]|3[01])(?:\.(?:16b|8b|8h|4h|4s|2s|2d|1d|1q|[bhsd]))?(?![0-9a-zA-Z_])"
)

# WASM SIMD128 vector opcodes
WASM_SIMD128_OP_RE = re.compile(
    r"^(?:v128\.|i8x16\.|i16x8\.|i32x4\.|i64x2\.|f32x4\.|f64x2\.)[a-z0-9_]+$"
)

ZMM_MOVE_MNEM_RE = re.compile(r"^vmov(?:dqa(?:32|64)|dqu(?:8|16|32|64)|ap[sd]|up[sd]|ntdq[a]?)\b")
RSP_STACK_OPERAND_RE = re.compile(r"\([^)]*%rsp[^)]*\)")
RBP_STACK_OPERAND_RE = re.compile(r"\([^)]*%rbp[^)]*\)")
AVX512_OPMASK_RE = re.compile(r"(?:\{%k[0-7]\}|\{z\}|\{1to\d+\}|\{(?:rn|rd|ru|rz)?-?sae\})")

# Greedy <(.+)> so C++ demangled templates never truncate!
X86_SYM_HDR_RE = re.compile(r"^(?:[0-9a-fA-F]+\s+)?<(.+)>:\s*$")
X86_SEC_HDR_RE = re.compile(r"^Disassembly of section\s+([^\s:]+):\s*$")
X86_INSN_GNU_RE = re.compile(r"^\s*([0-9a-fA-F]+):\t([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)\s*\t(.*)$")
X86_INSN_LLVM_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)\s*\t(.*)$")
X86_BRANCH_TARGET_RE = re.compile(r"^j[a-z0-9]+\s+(?:0x)?([0-9a-fA-F]+)(?:\s+<|$)")
X86_CALL_TARGET_RE = re.compile(r"^callq?\s+(?:0x)?[0-9a-fA-F]+\s+<(.+)>(?:\s|$)")
X86_CALL_OR_TAILJMP_TARGET_RE = re.compile(r"^(?:callq?|jmpq?|j[a-z0-9]+)\s+(?:0x)?[0-9a-fA-F]+\s+<(.+)>(?:\s|$)")

# Hooks-OFF forbidden test/fault-injection symbol pattern (including Mach-O leading '_' prefix)
HOOK_SYMBOL_RE = re.compile(r"(?:^|\b|_)(?:ocelot_test_hook|ocelot_inject_|ocelot_fault_hook|OCELOT_TEST_HOOK)", re.IGNORECASE)

# ELF dynamic symbol & GNU symbol version parsers (readelf --dyn-syms -W and readelf -V -W)
READELF_DYNSYM_RE = re.compile(
    r"^\s*(\d+):\s+[0-9a-fA-F]+\s+\d+\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$"
)
READELF_VERDEF_RE = re.compile(
    r"Rev:\s+\d+\s+Flags:\s+(\S+)\s+Index:\s+(\d+)\s+Cnt:\s+(\d+)\s+Name:\s+(\S+)"
)
READELF_VERSYM_ROW_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s*(.*)$")
READELF_VERSYM_ENTRY_RE = re.compile(r"([0-9a-fA-F]+)(h?)\s*\(([^)]*)\)")

ALLOWED_CXA_UNDEF = frozenset({"__cxa_finalize", "__cxa_atexit"})
FORBIDDEN_SHARED_UNDEF_EXACT = frozenset({
    "__gxx_personality_v0",
    "__gxx_personality_sj0",
    "_Unwind_Resume",
})
FORBIDDEN_SHARED_UNDEF_PREFIXES = ("_Znw", "_Znam", "_Zdl", "_Zda", "_ZTI", "_ZTS", "_ZTV")
FORBIDDEN_SHARED_UNDEF_SUBSTRINGS = ("atomic_wait", "atomic_notify", "__cxa_guard")
IGNORED_LINKER_DATA_DYNSYMS = frozenset({"__bss_start", "_edata", "_end", "_fini", "_init"})
LINKER_DATA_READELF_TYPES = frozenset({"NOTYPE", "OBJECT"})

ARM_INSN_WORD_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{8})\s*\t(.*)$")
ARM_OUTLINE_ATOMIC_SYM_RE = re.compile(r"^__aarch64_(?:cas|swp|ldadd|ldclr|ldeor|ldset)[0-9]+_[a-z_]+$")
ARM_ELF_MAPPING_SYM_RE = re.compile(r"^\$(?:x|d|v|t|a)(?:\..+)?$")

CRT_TEXT_SKIP_SYMS = frozenset({
    "_start",
    "deregister_tm_clones",
    "register_tm_clones",
    "__do_global_dtors_aux",
    "frame_dummy",
    "__libc_csu_init",
    "__libc_csu_fini",
    "call_weak_fn",
    "init_have_lse_atomics",
})

SINGLE_CLONE_SUFFIX_RE = re.compile(
    r"(?:\s*\[clone\s+\.(?:cold|warm|unlikely|part|isra|constprop|clone|lto_priv|avx[0-9a-z_]*)(?:\.[0-9]+)*\]"
    r"|\s*\(\.(?:cold|warm|unlikely|part|isra|constprop|clone|lto_priv|avx[0-9a-z_]*)(?:\.[0-9]+)*\)"
    r"|\.(?:cold|warm|unlikely|part|isra|constprop|clone|lto_priv|avx[0-9a-z_]*)(?:\.[0-9]+)*|\.[0-9]+)$"
)

# ============================================================================
# 3. Utility Helpers & Tier Classification
# ============================================================================

def pick_tool(*names: str) -> str:
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return names[-1]


def is_neon_sha3_symbol(sym: str) -> bool:
    return ("neon_sha3_impl" in sym) or bool(
        re.search(r"(?:^|[^A-Za-z0-9_]|[0-9])neon_sha3_[A-Za-z0-9_]+", sym)
    )



SVE2_LEAF_ALLOWED_OPS = frozenset((
    "add adds and b b.eq b.ne b.lo b.cc b.hs b.cs b.hi b.le b.lt b.ge b.gt b.ls "
    "cbz cbnz cmp cmplt cmpne cset eor eor3 eorv fmov incb inch incd index ld1b ld1h "
    "ld1d ld1rqb ldp ldr ldrb ldrh lsl lsr mov movprfx neg nop orr orv ptest ptrue "
    "ret smin sqsub st1b st1d st2b stp str sub subs sxtb sxtw tbl tbnz tbz trn1 trn2 "
    "whilelo cntb cnth cntd addvl rdvl ubfx uxtb uxth addpl dech pmullb pmullt"
).split())


def audit_sve2_leaf(obj: Path) -> List[str]:
    """Small Linux leaf only. Reject calls, stack traffic, unknown opcodes and SME."""
    text = subprocess.check_output(["objdump", "-d", str(obj)], text=True)
    if "file format elf64-littleaarch64" not in text:
        return [f"{obj}: expected Linux AArch64 object"]
    seen = set()
    for row in text.splitlines():
        match = re.match(r"^\s*[0-9a-f]+:\s+([0-9a-f]{8})\s+(\S+)(.*)", row)
        if not match:
            continue
        op, args = match[2], match[3].split("<", 1)[0]
        if op not in SVE2_LEAF_ALLOWED_OPS or re.search(r"\b(?:w?sp|fp|x29|za|zt0)\b", args):
            return [f"{obj}: forbidden SVE2 leaf instruction or stack access: {row.strip()}"]
        seen.add(op)
    required = set("eor3 ret pmullb pmullt".split())
    return [] if required <= seen else [f"{obj}: missing SVE2 operations {sorted(required - seen)}"]


def classify_tu_tier(tu_name: str) -> str:
    if tu_name in ("ocelot_sve2.cpp", "ocelot_sve2.cpp.o", "ocelot_sve2.cpp.obj"):
        return "SVE2"
    low = tu_name.lower()
    if "wasm_simd128" in low or "wasm" in low:
        return "WASM_SIMD128"
    if "neon_sha3" in low:
        return "NEON_SHA3"
    if "neon_pmull" in low or "pmull_aes" in low:
        return "NEON_PMULL"
    if "neon_v80" in low or "neon" in low:
        return "NEON_V80"
    if "avx512_gfni" in low:
        return "AVX512_GFNI"
    if "avx512" in low:
        return "AVX512"
    if "avx2_gfni" in low:
        return "AVX2_GFNI"
    if "avx2" in low:
        return "AVX2"
    if "sync_ssse3" in low or "ssse3_pure" in low:
        return "SSSE3_PURE"
    if "ssse3" in low:
        return "SSSE3_PCLMUL"
    if "kernels_scalar" in low or "_scalar." in low:
        return "SCALAR"
    return "BASELINE"


def normalize_clone_name(sym: str) -> str:
    cur = sym
    while True:
        nxt = SINGLE_CLONE_SUFFIX_RE.sub("", cur)
        if nxt == cur:
            return cur
        cur = nxt


def resolve_symbol_tier(
    sym: str,
    sym_to_tier: Dict[str, str],
    norm_to_tier: Dict[str, str],
    ambiguous_norms: Set[str],
    default_tier: str,
) -> str:
    cand = sym
    while True:
        tier = sym_to_tier.get(cand)
        if tier is not None:
            return tier
        ncand = normalize_clone_name(cand)
        if ncand in ambiguous_norms:
            return default_tier
        tier = norm_to_tier.get(ncand)
        if tier is not None:
            return tier
        stripped = SINGLE_CLONE_SUFFIX_RE.sub("", cand)
        if stripped == cand:
            return default_tier
        cand = stripped


def _expand_response_files(tokens: Sequence[str], base_dir: Path) -> Tuple[List[str], List[str]]:
    """Expand @response_file compiler arguments recursively."""
    out: List[str] = []
    errs: List[str] = []
    seen: Set[Path] = set()

    def _walk(toks: Sequence[str]) -> None:
        for tok in toks:
            if tok.startswith("@") and len(tok) > 1:
                rsp_p = Path(tok[1:])
                if not rsp_p.is_absolute():
                    rsp_p = (base_dir / rsp_p).resolve()
                if not rsp_p.is_file():
                    errs.append(f"Missing compiler response file '{tok}' (resolved: {rsp_p})")
                    continue
                if rsp_p in seen:
                    continue
                seen.add(rsp_p)
                _walk(shlex.split(rsp_p.read_text(encoding="utf-8")))
            else:
                out.append(tok)

    _walk(tokens)
    return out, errs


# ============================================================================
# 4. Disassembly Parsing & Per-TU ISA Checking
# ============================================================================

def parse_x86_disassembly_funcs_with_sections(
    text: str,
) -> List[Tuple[str, str, List[Tuple[int, str, str, str, str, str]]]]:
    """Parse BOTH GNU objdump -d -C AND llvm-objdump -d -C x86 disassembly into
    (section_name, fn_name, insns) where each insn is
    (addr, mnem, code_no_comment, raw_code, orig_line, hex_bytes)."""
    funcs: List[Tuple[str, str, List[Tuple[int, str, str, str, str, str]]]] = []
    cur_sec = ".text"
    cur_fn: Optional[str] = None
    cur_ins: List[Tuple[int, str, str, str, str, str]] = []
    for raw in text.splitlines():
        msec = X86_SEC_HDR_RE.match(raw.strip())
        if msec and "\t" not in raw:
            if cur_fn is not None:
                funcs.append((cur_sec, cur_fn, cur_ins))
                cur_fn = None
                cur_ins = []
            cur_sec = msec.group(1)
            continue
        ms = X86_SYM_HDR_RE.match(raw.strip())
        if ms and "\t" not in raw:
            if cur_fn is not None:
                funcs.append((cur_sec, cur_fn, cur_ins))
            cur_fn = ms.group(1)
            cur_ins = []
            continue
        mi = X86_INSN_GNU_RE.match(raw) or X86_INSN_LLVM_RE.match(raw)
        if mi and cur_fn is not None:
            addr = int(mi.group(1), 16)
            hex_bytes = mi.group(2).strip().lower()
            raw_code = mi.group(3).strip()
            code = re.split(r"\s*(?:#|//)\s*", raw_code, maxsplit=1)[0].strip()
            code = " ".join(code.split())
            mnem = code.split()[0].lower() if code else ""
            cur_ins.append((addr, mnem, code, raw_code, raw.strip(), hex_bytes))
    if cur_fn is not None:
        funcs.append((cur_sec, cur_fn, cur_ins))
    return funcs


def parse_x86_disassembly_funcs(
    text: str,
) -> List[Tuple[str, List[Tuple[int, str, str, str, str, str]]]]:
    """Parse BOTH GNU objdump -d -C AND llvm-objdump -d -C x86 disassembly into
    per-function instruction tuples: (addr, mnem, code_no_comment, raw_code, orig_line, hex_bytes)."""
    return [(fn, ins) for _sec, fn, ins in parse_x86_disassembly_funcs_with_sections(text)]


X86_GPR64_SET: FrozenSet[str] = frozenset({
    "%rsp", "%rbp", "%rax", "%rbx", "%rcx", "%rdx", "%rsi", "%rdi",
    *(f"%r{i}" for i in range(8, 16)),
})

X86_ANY_GPR_TO_64: Dict[str, str] = {
    "%rsp": "%rsp", "%esp": "%rsp", "%sp": "%rsp", "%spl": "%rsp",
    "%rbp": "%rbp", "%ebp": "%rbp", "%bp": "%rbp", "%bpl": "%rbp",
    "%rax": "%rax", "%eax": "%rax", "%ax": "%rax", "%al": "%rax", "%ah": "%rax",
    "%rbx": "%rbx", "%ebx": "%rbx", "%bx": "%rbx", "%bl": "%rbx", "%bh": "%rbx",
    "%rcx": "%rcx", "%ecx": "%rcx", "%cx": "%rcx", "%cl": "%rcx", "%ch": "%rcx",
    "%rdx": "%rdx", "%edx": "%rdx", "%dx": "%rdx", "%dl": "%rdx", "%dh": "%rdx",
    "%rsi": "%rsi", "%esi": "%rsi", "%si": "%rsi", "%sil": "%rsi",
    "%rdi": "%rdi", "%edi": "%rdi", "%di": "%rdi", "%dil": "%rdi",
    **{
        sub_r: f"%r{i}"
        for i in range(8, 16)
        for sub_r in (f"%r{i}", f"%r{i}d", f"%r{i}w", f"%r{i}b")
    },
}

X86_GPR_BYTE_WIDTH: Dict[str, int] = {
    "%rsp": 8, "%rbp": 8, "%rax": 8, "%rbx": 8, "%rcx": 8, "%rdx": 8, "%rsi": 8, "%rdi": 8,
    **{f"%r{i}": 8 for i in range(8, 16)},
    "%esp": 4, "%ebp": 4, "%eax": 4, "%ebx": 4, "%ecx": 4, "%edx": 4, "%esi": 4, "%edi": 4,
    **{f"%r{i}d": 4 for i in range(8, 16)},
    "%sp": 2, "%bp": 2, "%ax": 2, "%bx": 2, "%cx": 2, "%dx": 2, "%si": 2, "%di": 2,
    **{f"%r{i}w": 2 for i in range(8, 16)},
    "%spl": 1, "%bpl": 1, "%sil": 1, "%dil": 1,
    "%al": 1, "%ah": 1, "%bl": 1, "%bh": 1, "%cl": 1, "%ch": 1, "%dl": 1, "%dh": 1,
    **{f"%r{i}b": 1 for i in range(8, 16)},
}

X86_GPR_TOKEN_RE = re.compile(r"%[a-z0-9]+")
X86_RIP_MEM_OP_RE = re.compile(r"^\*?(-?(?:0x[0-9a-fA-F]+|\d+)?)\(%rip\)$", re.I)


def _extract_gprs_in_expr(expr: str) -> Set[str]:
    out: Set[str] = set()
    for tok in X86_GPR_TOKEN_RE.findall(expr.lower()):
        g64 = X86_ANY_GPR_TO_64.get(tok)
        if g64 is not None:
            out.add(g64)
    return out


def _select_x86_mem_table_base_tags(
    expr: str,
    pin: Dict[str, FrozenSet[Tuple[object, ...]]],
) -> FrozenSet[Tuple[object, ...]]:
    """For a memory operand `disp(base, index, scale)`, extract provenance from the unscaled
    table-base register without letting the integer array index register pollute table provenance,
    while preserving `('UNK',)` if the table-base register itself has mixed/unknown provenance."""
    lpar = expr.find("(")
    rpar = expr.find(")", lpar + 1) if lpar != -1 else -1
    if lpar == -1 or rpar == -1:
        return frozenset({("UNK",)})
    inner = [p.strip().lower() for p in expr[lpar + 1 : rpar].split(",")]
    cand_gprs: List[str] = []
    if inner and inner[0]:
        g0 = X86_ANY_GPR_TO_64.get(inner[0])
        if g0 is not None:
            cand_gprs.append(g0)
    if len(inner) >= 2 and inner[1] and (len(inner) < 3 or inner[2] in ("", "1")):
        g1 = X86_ANY_GPR_TO_64.get(inner[1])
        if g1 is not None and g1 not in cand_gprs:
            cand_gprs.append(g1)
    for cg in cand_gprs:
        ctags = pin.get(cg, frozenset({("UNK",)}))
        if any(t[0] == "TBL" for t in ctags):
            return frozenset(t if t[0] == "TBL" else ("UNK",) for t in ctags)
    return frozenset({("UNK",)})


def _extract_x86_elf_per_jmp_targets_by_fn_idx(
    obj_path: Path,
    sec_funcs: Sequence[Tuple[str, str, Sequence[Tuple[int, str, str, str, str, str]]]],
) -> Dict[int, Dict[int, Set[int]]]:
    """Parse ELF64 ET_REL (.o) relocations and attribute jump-table target sets, inline `.text`
    pointer slots, local RIP-relative code pointers, nested PIC dispatches, and proven external
    GOT/PLT tail-call transfers to each INDIVIDUAL indirect `jmp` instruction index `u`
    (`fi -> {u: Set[target_addr]}`), preserving `u not in out[fi]` fallback whenever any
    incoming path carries unresolved `('UNK',)` provenance (R8-P1-02..R10-P2-01)."""
    if not obj_path.is_file() or not sec_funcs:
        return {}
    raw = obj_path.read_bytes()
    if len(raw) < 64 or raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        return {}
    (
        e_type, e_machine, _ev, _ee, _ephoff, e_shoff, _efl,
        _eehsz, _ephentsz, _ephnum, e_shentsize, e_shnum, e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
    if e_type != 1 or e_machine != 62 or e_shoff == 0 or e_shentsize < 64:
        return {}
    if e_shnum == 0:
        if e_shoff + 64 > len(raw):
            return {}
        e_shnum = struct.unpack_from("<Q", raw, e_shoff + 32)[0]
    if e_shstrndx == 0xFFFF:
        if e_shoff + 64 > len(raw):
            return {}
        e_shstrndx = struct.unpack_from("<I", raw, e_shoff + 40)[0]
    if e_shnum == 0 or e_shoff + e_shnum * e_shentsize > len(raw) or e_shstrndx >= e_shnum:
        return {}

    shdrs: List[Tuple[int, int, int, int, int, int, int, int]] = []
    for si in range(e_shnum):
        soff = e_shoff + si * e_shentsize
        sh_name, sh_type, sh_flags, _sh_addr, sh_offset, sh_size, sh_link, sh_info, _sh_align, sh_entsize = (
            struct.unpack_from("<IIQQQQIIQQ", raw, soff)
        )
        shdrs.append((sh_name, sh_type, sh_flags, sh_offset, sh_size, sh_link, sh_info, sh_entsize))

    shstr_off, shstr_sz = shdrs[e_shstrndx][3], shdrs[e_shstrndx][4]
    if shstr_off + shstr_sz > len(raw):
        return {}
    shstr = raw[shstr_off : shstr_off + shstr_sz]

    def _cstr(buf: bytes, off: int) -> str:
        if off < 0 or off >= len(buf):
            return ""
        end = buf.find(b"\x00", off)
        return buf[off : (end if end != -1 else len(buf))].decode("utf-8", errors="replace")

    sec_names = [_cstr(shstr, s[0]) for s in shdrs]
    sym_cache: Dict[int, List[Tuple[int, int]]] = {}

    def _get_syms(symtab_idx: int) -> List[Tuple[int, int]]:
        if symtab_idx in sym_cache:
            return sym_cache[symtab_idx]
        if symtab_idx <= 0 or symtab_idx >= len(shdrs):
            return []
        _sn, st_type, _sfl, st_off, st_sz, _slnk, _sinf, st_entsz = shdrs[symtab_idx]
        entsz = st_entsz if st_entsz >= 24 else 24
        if st_type != 2 or st_off + st_sz > len(raw):
            return []
        out_s: List[Tuple[int, int]] = []
        for pos in range(st_off, st_off + st_sz - entsz + 1, entsz):
            _st_name, _st_info, _st_other, st_shndx, st_val, _st_size = struct.unpack_from("<IBBHQQ", raw, pos)
            out_s.append((st_shndx, st_val))
        sym_cache[symtab_idx] = out_s
        return out_s

    def _is_data_sec(shndx: int) -> bool:
        if shndx <= 0 or shndx >= len(shdrs):
            return False
        fl = shdrs[shndx][2]
        nm = sec_names[shndx]
        if (fl & 0x4) != 0 or (fl & 0x2) == 0:
            return False
        return not nm.startswith((".eh_frame", ".gcc_except_table", ".debug", ".note", ".comment"))

    funcs_by_sec: Dict[str, List[Tuple[int, int, int, Sequence[Tuple[int, str, str, str, str, str]]]]] = {}
    for fi, (sname, _fn, insns) in enumerate(sec_funcs):
        if not insns:
            continue
        last_len = max(1, len(insns[-1][5].split()))
        funcs_by_sec.setdefault(sname, []).append((fi, insns[0][0], insns[-1][0] + last_len, insns))

    ins_data_refs: Dict[int, Dict[int, Set[Tuple[int, int]]]] = {}
    ins_code_refs: Dict[int, Dict[int, Set[Tuple[str, int]]]] = {}
    ins_exec_slot_refs: Dict[int, Dict[int, Set[Tuple[str, int]]]] = {}
    exec_slot_code_relocs: Dict[Tuple[str, int], Set[Tuple[str, int]]] = {}
    ext_reloc_insns: Dict[int, Set[int]] = {}
    all_ro_tbs: Dict[int, Set[int]] = {}

    for _si, (_sn, sh_type, _sfl, sh_off, sh_sz, sh_link, sh_info, sh_entsz) in enumerate(shdrs):
        if sh_type != 4 or sh_info <= 0 or sh_info >= len(shdrs):
            continue
        if (shdrs[sh_info][2] & 0x4) == 0:
            continue
        sec_nm = sec_names[sh_info]
        if sh_off + sh_sz > len(raw):
            continue
        syms = _get_syms(sh_link)
        entsz = sh_entsz if sh_entsz >= 24 else 24
        cand_fns = funcs_by_sec.get(sec_nm, ())
        for pos in range(sh_off, sh_off + sh_sz - entsz + 1, entsz):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, pos)
            sym_i = r_info >> 32
            r_type = r_info & 0xFFFFFFFF
            if sym_i >= len(syms):
                continue
            st_shndx, st_val = syms[sym_i]
            # Record executable-target pointer slots emitted inline inside `.text*` (R10-P1-01)
            if 0 < st_shndx < len(shdrs) and (shdrs[st_shndx][2] & 0x4) != 0 and r_type in (1, 2, 10, 11):
                slot_tgt = st_val + r_addend
                if slot_tgt >= 0:
                    exec_slot_code_relocs.setdefault((sec_nm, r_offset), set()).add((sec_names[st_shndx], slot_tgt))
            if not cand_fns:
                continue
            for fi, f_lo, f_hi, insns in cand_fns:
                if not (f_lo <= r_offset < f_hi):
                    continue
                matched_idx: Optional[int] = None
                rip_delta = 4
                for ins_idx, ins in enumerate(insns):
                    i_lo = ins[0]
                    i_hi = insns[ins_idx + 1][0] if (ins_idx + 1) < len(insns) else f_hi
                    if i_lo <= r_offset < i_hi:
                        matched_idx = ins_idx
                        rip_delta = i_hi - r_offset
                        break
                if matched_idx is None:
                    break
                if st_shndx == 0:  # SHN_UNDEF external symbol (e.g. external@GOTPCREL / PLT)
                    ext_reloc_insns.setdefault(fi, set()).add(matched_idx)
                    break
                if 0 < st_shndx < len(shdrs) and (shdrs[st_shndx][2] & 0x4) != 0:
                    if r_type in (2, 4, 9, 41, 42):
                        ctb = st_val + r_addend + rip_delta
                    elif r_type in (1, 10, 11):
                        ctb = st_val + r_addend
                    else:
                        break
                    if ctb >= 0:
                        ins_code_refs.setdefault(fi, {}).setdefault(matched_idx, set()).add((sec_names[st_shndx], ctb))
                        ins_exec_slot_refs.setdefault(fi, {}).setdefault(matched_idx, set()).add((sec_names[st_shndx], ctb))
                    break
                if not _is_data_sec(st_shndx):
                    break
                if r_type in (2, 4, 9, 41, 42):  # PC32 / PLT32 / GOTPCREL*
                    tb = st_val + r_addend + rip_delta
                elif r_type in (1, 10, 11):  # R_X86_64_64 / 32 / 32S
                    tb = st_val + r_addend
                else:
                    break
                if tb >= 0:
                    ins_data_refs.setdefault(fi, {}).setdefault(matched_idx, set()).add((st_shndx, tb))
                    all_ro_tbs.setdefault(st_shndx, set()).add(tb)
                break

    # 1-hop pointer dereference (e.g. `.data.rel.ro` pointer `.quad .Ljtab` -> `.rodata` jump table -> `.text`, R9-P1-02)
    ptr_forward: Dict[Tuple[int, int], Set[Tuple[int, int]]] = {}
    if all_ro_tbs:
        for _hop in range(2):
            added_hop = False
            for _si, (_sn, sh_type, _sfl, sh_off, sh_sz, sh_link, sh_info, sh_entsz) in enumerate(shdrs):
                if sh_type != 4 or sh_info not in all_ro_tbs or sh_off + sh_sz > len(raw):
                    continue
                known_tbs = set(all_ro_tbs[sh_info])
                syms = _get_syms(sh_link)
                entsz = sh_entsz if sh_entsz >= 24 else 24
                for pos in range(sh_off, sh_off + sh_sz - entsz + 1, entsz):
                    ro_off, r_info, r_addend = struct.unpack_from("<QQq", raw, pos)
                    if ro_off not in known_tbs:
                        continue
                    sym_i = r_info >> 32
                    r_type = r_info & 0xFFFFFFFF
                    if sym_i >= len(syms) or r_type not in (1, 10, 11):
                        continue
                    tgt_shndx, tgt_val = syms[sym_i]
                    if _is_data_sec(tgt_shndx):
                        tb2 = tgt_val + r_addend
                        if tb2 >= 0 and (tgt_shndx, tb2) not in ptr_forward.get((sh_info, ro_off), ()):
                            ptr_forward.setdefault((sh_info, ro_off), set()).add((tgt_shndx, tb2))
                            if tb2 not in all_ro_tbs.setdefault(tgt_shndx, set()):
                                all_ro_tbs[tgt_shndx].add(tb2)
                                added_hop = True
            if not added_hop:
                break

    targets_of_table: Dict[Tuple[int, int], Set[Tuple[str, int]]] = {}
    for _si, (_sn, sh_type, _sfl, sh_off, sh_sz, sh_link, sh_info, sh_entsz) in enumerate(shdrs):
        if sh_type != 4 or sh_info not in all_ro_tbs or sh_off + sh_sz > len(raw):
            continue
        tbs_sorted = sorted(all_ro_tbs[sh_info])
        syms = _get_syms(sh_link)
        entsz = sh_entsz if sh_entsz >= 24 else 24
        for pos in range(sh_off, sh_off + sh_sz - entsz + 1, entsz):
            ro_off, r_info, r_addend = struct.unpack_from("<QQq", raw, pos)
            # Do not let a 1-hop pointer cell at `ro_off` swallow subsequent table entries
            tb_candidates = [t for t in tbs_sorted if t <= ro_off]
            if not tb_candidates:
                continue
            tb = tb_candidates[-1]
            if (sh_info, tb) in ptr_forward and ro_off >= tb + 8:
                continue
            sym_i = r_info >> 32
            r_type = r_info & 0xFFFFFFFF
            if sym_i >= len(syms):
                continue
            tgt_shndx, tgt_val = syms[sym_i]
            if tgt_shndx <= 0 or tgt_shndx >= len(shdrs) or (shdrs[tgt_shndx][2] & 0x4) == 0:
                continue
            if r_type in (1, 10, 11):
                tgt_addr = tgt_val + r_addend
            elif r_type == 2:
                tgt_addr = tgt_val + r_addend - (ro_off - tb)
            else:
                continue
            targets_of_table.setdefault((sh_info, tb), set()).add((sec_names[tgt_shndx], tgt_addr))

    for _hop in range(2):
        for src_k, dst_ks in ptr_forward.items():
            for dk in dst_ks:
                if dk in targets_of_table:
                    targets_of_table.setdefault(src_k, set()).update(targets_of_table[dk])

    # Only data symbols that actually resolve to >= 1 executable target are code jump tables (R9-P1-02)!
    resolved_code_tables = frozenset(k for k, v in targets_of_table.items() if v)

    unk_tag_set: FrozenSet[Tuple[object, ...]] = frozenset({("UNK",)})
    entry_prov: Dict[str, FrozenSet[Tuple[object, ...]]] = {
        reg_nm: unk_tag_set for reg_nm in X86_GPR64_SET if reg_nm != "%rsp"
    }

    out_per_fn: Dict[int, Dict[int, Set[int]]] = {}
    for fi, (f_sec, _f_nm, insns) in enumerate(sec_funcs):
        n_ins = len(insns)
        if n_ins == 0:
            continue
        f_lo = insns[0][0]
        f_hi_end = insns[-1][0] + max(1, len(insns[-1][5].split()))
        f_hi = insns[-1][0]
        addr_to_idx = {ins[0]: idx for idx, ins in enumerate(insns)}
        direct_succs: List[List[int]] = [[] for _ in range(n_ins)]
        ind_jmps: List[int] = []
        for idx, ins in enumerate(insns):
            eff_raw = re.sub(r"^(?:notrack|bnd)\s+", "", ins[3].strip(), flags=re.I)
            eff_mnem = eff_raw.split()[0].lower() if eff_raw else ins[1].lower()
            uncond = False
            if eff_mnem.startswith("j"):
                mb = X86_BRANCH_TARGET_RE.match(eff_raw)
                if mb:
                    t_i = addr_to_idx.get(int(mb.group(1), 16))
                    if t_i is not None:
                        direct_succs[idx].append(t_i)
                    if eff_mnem in ("jmp", "jmpq"):
                        uncond = True
                elif eff_mnem in ("jmp", "jmpq"):
                    uncond = True
                    if "@plt" not in eff_raw.lower():
                        ind_jmps.append(idx)
            if not (eff_mnem in ("ret", "retq", "ud2", "hlt") or uncond) and (idx + 1) < n_ins:
                direct_succs[idx].append(idx + 1)

        if not ind_jmps:
            continue

        f_drefs = ins_data_refs.get(fi, {})
        f_crefs = ins_code_refs.get(fi, {})
        f_eslots = ins_exec_slot_refs.get(fi, {})
        f_ext = ext_reloc_insns.get(fi, set())

        def _next_rip_of(u_idx: int) -> int:
            if (u_idx + 1) < n_ins:
                return insns[u_idx + 1][0]
            return f_hi_end

        def _step_prov(u: int, pin: Dict[str, FrozenSet[Tuple[object, ...]]]) -> Dict[str, FrozenSet[Tuple[object, ...]]]:
            pout = dict(pin)
            ins_u = insns[u]
            mn_u = ins_u[1].lower()
            code_u = ins_u[2]
            if mn_u in ("notrack", "bnd"):
                sp_u = code_u.split(None, 1)
                code_u = sp_u[1].strip() if len(sp_u) > 1 else ""
                mn_u = code_u.split()[0].lower() if code_u else ""

            u_tbl_tags: Set[Tuple[object, ...]] = {
                ("TBL", rs, tb)
                for (rs, tb) in f_drefs.get(u, ())
                if (rs, tb) in resolved_code_tables
            }
            u_code_tags: Set[Tuple[object, ...]] = {
                ("CODE", csec, caddr)
                for (csec, caddr) in f_crefs.get(u, ())
                if csec == f_sec and caddr in addr_to_idx
            }
            u_is_ext = u in f_ext

            if mn_u in ("call", "callq"):
                for cs_r in ("%rax", "%rcx", "%rdx", "%rsi", "%rdi", "%r8", "%r9", "%r10", "%r11"):
                    pout[cs_r] = unk_tag_set
            elif "," in code_u and not mn_u.startswith(("cmp", "test")):
                if mn_u.startswith("xchg") and not _is_x86_alignment_padding_insn(ins_u):
                    lr_u = code_u.split(None, 1)[1] if len(code_u.split(None, 1)) > 1 else ""
                    for xt in lr_u.split(","):
                        xg = X86_ANY_GPR_TO_64.get(xt.strip().lower())
                        if xg is not None and xg != "%rsp":
                            pout[xg] = unk_tag_set
                    return pout
                src_part, dst_part = code_u.rsplit(",", 1)
                dst_g = X86_ANY_GPR_TO_64.get(dst_part.strip().lower())
                if dst_g is not None and dst_g != "%rsp":
                    src_expr = src_part.split(None, 1)[1].strip() if len(src_part.split(None, 1)) > 1 else ""
                    has_mem_deref = "(" in src_expr and not mn_u.startswith("lea")
                    if u_tbl_tags and mn_u.startswith(("mov", "lea")):
                        pout[dst_g] = frozenset(u_tbl_tags)
                    elif u_is_ext and mn_u.startswith(("mov", "lea")):
                        pout[dst_g] = frozenset({("EXT",)})
                    elif u_code_tags and mn_u.startswith("lea") and not f_drefs.get(u):
                        pout[dst_g] = frozenset(u_code_tags)
                    elif u_code_tags and mn_u.startswith("mov") and not has_mem_deref and not f_drefs.get(u):
                        pout[dst_g] = frozenset(u_code_tags)
                    elif mn_u.startswith("lea"):
                        m_rip = X86_RIP_MEM_OP_RE.match(src_expr)
                        if m_rip and not f_drefs.get(u) and not u_is_ext:
                            disp_s = m_rip.group(1)
                            disp_v = int(disp_s, 0) if disp_s not in ("", "-", None) else 0
                            cand_addr = _next_rip_of(u) + disp_v
                            if cand_addr in addr_to_idx:
                                pout[dst_g] = frozenset({("CODE", f_sec, cand_addr)})
                            else:
                                pout[dst_g] = unk_tag_set
                        else:
                            pout[dst_g] = unk_tag_set
                    elif mn_u.startswith("mov"):
                        if has_mem_deref:
                            m_rip_m = X86_RIP_MEM_OP_RE.match(src_expr)
                            if m_rip_m and not f_drefs.get(u) and not u_is_ext:
                                disp_s = m_rip_m.group(1)
                                disp_v = int(disp_s, 0) if disp_s not in ("", "-", None) else 0
                                slot_off = _next_rip_of(u) + disp_v
                                slot_tgts = {
                                    ("CODE", s_sec, s_addr)
                                    for (s_sec, s_addr) in exec_slot_code_relocs.get((f_sec, slot_off), ())
                                    if s_sec == f_sec and s_addr in addr_to_idx
                                }
                                pout[dst_g] = frozenset(slot_tgts) if slot_tgts else unk_tag_set
                            else:
                                pout[dst_g] = _select_x86_mem_table_base_tags(src_expr, pin)
                        else:
                            s_g = X86_ANY_GPR_TO_64.get(src_expr.lower())
                            if s_g is not None and s_g != "%rsp" and src_expr.lower() == s_g:
                                pout[dst_g] = pin.get(s_g, unk_tag_set)
                            else:
                                pout[dst_g] = unk_tag_set
                    elif mn_u.startswith("add"):
                        s_g = X86_ANY_GPR_TO_64.get(src_expr.lower())
                        if s_g is not None and s_g != "%rsp" and "(" not in src_expr:
                            s_tags = pin.get(s_g, unk_tag_set)
                            d_tags = pin.get(dst_g, unk_tag_set)
                            if (
                                s_tags
                                and d_tags
                                and all(t[0] == "TBL" for t in s_tags)
                                and all(t[0] == "TBL" for t in d_tags)
                            ):
                                pout[dst_g] = s_tags | d_tags
                            else:
                                pout[dst_g] = unk_tag_set
                        elif src_expr.startswith("$") and all(t[0] == "TBL" for t in pin.get(dst_g, unk_tag_set)):
                            pout[dst_g] = pin.get(dst_g, unk_tag_set)
                        else:
                            pout[dst_g] = unk_tag_set
                    else:
                        pout[dst_g] = unk_tag_set
            elif mn_u in ("pop", "popq", "inc", "incq", "dec", "decq", "neg", "negq", "not", "notq"):
                op_p = code_u.split(None, 1)[1].strip().lower() if len(code_u.split(None, 1)) > 1 else ""
                dg = X86_ANY_GPR_TO_64.get(op_p)
                if dg is not None and dg != "%rsp":
                    pout[dg] = unk_tag_set
            return pout

        # Joint CFG-provenance fixed point (R10-P1-01, R10-P1-02, R10-P2-01):
        # Resolve indirect jump tables/slots and feed confirmed table edges into `cfg_succs`
        # so nested PIC dispatch blocks reached only via an outer jump table receive exact provenance!
        cfg_succs: List[List[int]] = [list(s) for s in direct_succs]
        fn_jmp_map: Dict[int, Set[int]] = {}
        for _outer_round in range(len(ind_jmps) + 1):
            prov_in: List[Optional[Dict[str, FrozenSet[Tuple[object, ...]]]]] = [None] * n_ins
            prov_in[0] = dict(entry_prov)
            wl: List[int] = [0]
            while wl:
                u = wl.pop()
                pin = prov_in[u]
                if pin is None:
                    continue
                pout = _step_prov(u, pin)
                for v in cfg_succs[u]:
                    pv = prov_in[v]
                    if pv is None:
                        prov_in[v] = dict(pout)
                        wl.append(v)
                    else:
                        m_pv: Dict[str, FrozenSet[Tuple[object, ...]]] = {
                            rk: pv.get(rk, unk_tag_set) | pout.get(rk, unk_tag_set)
                            for rk in entry_prov
                        }
                        if m_pv != pv:
                            prov_in[v] = m_pv
                            wl.append(v)

            new_jmp_map: Dict[int, Set[int]] = {}
            added_cfg_edge = False
            for u in ind_jmps:
                if u in f_ext:
                    new_jmp_map[u] = set()
                    continue
                direct_tbls = [
                    (rs, tb) for (rs, tb) in f_drefs.get(u, ()) if (rs, tb) in resolved_code_tables
                ]
                if direct_tbls:
                    new_jmp_map[u] = {
                        addr
                        for key in direct_tbls
                        for (t_sec, addr) in targets_of_table.get(key, ())
                        if t_sec == f_sec and f_lo <= addr <= f_hi
                    }
                else:
                    eff_u = re.sub(r"^(?:notrack|bnd)\s+", "", insns[u][2].strip(), flags=re.I)
                    jmp_op = eff_u.split(None, 1)[1].strip() if len(eff_u.split(None, 1)) > 1 else ""
                    m_rip_j = X86_RIP_MEM_OP_RE.match(jmp_op)
                    if m_rip_j and not f_drefs.get(u):
                        slot_candidates: Set[Tuple[str, int]] = set(f_eslots.get(u, ()))
                        if not slot_candidates:
                            disp_s = m_rip_j.group(1)
                            disp_v = int(disp_s, 0) if disp_s not in ("", "-", None) else 0
                            slot_candidates.add((f_sec, _next_rip_of(u) + disp_v))
                        slot_addrs: Set[int] = set()
                        all_slots_resolved = True
                        for s_sec, s_off in slot_candidates:
                            rel_tgts = exec_slot_code_relocs.get((s_sec, s_off))
                            if not rel_tgts:
                                all_slots_resolved = False
                                break
                            for t_sec, t_addr in rel_tgts:
                                if t_sec == f_sec and t_addr in addr_to_idx:
                                    slot_addrs.add(t_addr)
                        if all_slots_resolved and slot_addrs:
                            new_jmp_map[u] = slot_addrs
                    elif prov_in[u] is not None:
                        u_pin = prov_in[u]
                        if u_pin is not None:
                            if "(" in jmp_op:
                                reg_tags = set(_select_x86_mem_table_base_tags(jmp_op, u_pin))
                            else:
                                u_regs = _extract_gprs_in_expr(jmp_op)
                                reg_tags = set()
                                for ur in u_regs:
                                    reg_tags.update(u_pin.get(ur, unk_tag_set))
                            if reg_tags and ("UNK",) not in reg_tags:
                                resolved_addrs: Set[int] = set()
                                for tg in reg_tags:
                                    if tg[0] == "TBL":
                                        t_key = (int(tg[1]), int(tg[2]))  # type: ignore[arg-type]
                                        for t_sec, addr in targets_of_table.get(t_key, ()):
                                            if t_sec == f_sec and f_lo <= addr <= f_hi:
                                                resolved_addrs.add(addr)
                                    elif tg[0] == "CODE":
                                        if tg[1] == f_sec and int(tg[2]) in addr_to_idx:  # type: ignore[arg-type]
                                            resolved_addrs.add(int(tg[2]))  # type: ignore[arg-type]
                                if resolved_addrs:
                                    new_jmp_map[u] = resolved_addrs
                                elif reg_tags == {("EXT",)} and "(" not in jmp_op:
                                    new_jmp_map[u] = set()
                for tgt_a in sorted(new_jmp_map.get(u, ())):
                    t_idx = addr_to_idx.get(tgt_a)
                    if t_idx is not None and t_idx != u and t_idx not in cfg_succs[u]:
                        cfg_succs[u].append(t_idx)
                        added_cfg_edge = True

            fn_jmp_map = new_jmp_map
            if not added_cfg_edge:
                break

        if fn_jmp_map:
            out_per_fn[fi] = fn_jmp_map
    return out_per_fn

def parse_disassembly_text(text: str) -> Tuple[List[str], str, Dict[str, List[str]]]:
    """Parse both 3-column GNU objdump and 4-column ELF/Mach-O llvm-objdump -d output."""
    mnemonics: List[str] = []
    operands_lines: List[str] = []
    fn_mnemonics: Dict[str, List[str]] = {}
    cur_fn = "<top>"
    fn_hdr_re = re.compile(r"^(?:[0-9a-fA-F]+\s+)?<?([A-Za-z0-9_$.:@~<>(), *&\[\]-]+)>?:\s*$")
    addr_line_re = re.compile(r"^\s*[0-9a-fA-F]+:")
    raw_bytes_re = re.compile(r"^(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)$")

    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("Disassembly of section"):
            continue
        if not addr_line_re.match(raw):
            m_hdr = fn_hdr_re.match(stripped)
            if m_hdr and "\t" not in raw:
                cur_fn = m_hdr.group(1).strip()
                fn_mnemonics.setdefault(cur_fn, [])
            continue
        if "\t" not in raw:
            continue
        parts = [p.strip() for p in raw.split("\t") if p.strip()]
        has_inline_bytes = not parts[0].endswith(":")
        idx = 1 if has_inline_bytes else (2 if (len(parts) >= 3 and raw_bytes_re.match(parts[1])) else 1)
        if idx >= len(parts):
            continue
        inst = " ".join(" ".join(parts[idx:]).split())
        inst_no_comment = re.split(r"\s+(?://|;)\s*", inst, maxsplit=1)[0].strip()
        if not inst_no_comment:
            continue
        first_tok = inst_no_comment.split()[0]
        first_low = first_tok.lower()
        if first_low in ("<unknown>", "(bad)") or first_low.startswith("."):
            base_mnem = first_low
            inst_clean = inst_no_comment
        else:
            inst_clean = re.sub(r"\s*<.*>\s*$", "", inst_no_comment).strip()
            if not inst_clean:
                continue
            toks = inst_clean.split()
            raw_mnem = toks[0]
            base_mnem = raw_mnem.split(".")[0]
        mnemonics.append(base_mnem)
        operands_lines.append(inst_clean)
        fn_mnemonics.setdefault(cur_fn, []).append(base_mnem)
    return mnemonics, "\n".join(operands_lines), fn_mnemonics


STACK_SLOT_DISP_RE = re.compile(r"(-?(?:0x[0-9a-fA-F]+|\d+)?)\(%r([sb])p(?:,([^)]*))?\)")
X86_LEA_STACK_ALIAS_RE = re.compile(
    r"^leaq?\s+(-?(?:0x[0-9a-fA-F]+|\d+)?)\((%r(?:sp|bp|ax|bx|cx|dx|si|di|8|9|1[0-5]))\)\s*,\s*(%r(?:sp|bp|ax|bx|cx|dx|si|di|8|9|1[0-5]))$"
)
X86_MOV_STACK_ALIAS_RE = re.compile(
    r"^movq?\s+(%r(?:sp|bp|ax|bx|cx|dx|si|di|8|9|1[0-5]))\s*,\s*(%r(?:sp|bp|ax|bx|cx|dx|si|di|8|9|1[0-5]))$"
)
X86_ADD_IMM_GPR_RE = re.compile(
    r"^(add|sub)q?\s+\$(-?(?:0x[0-9a-fA-F]+|\d+))\s*,\s*(%r(?:sp|bp|ax|bx|cx|dx|si|di|8|9|1[0-5]))$"
)
X86_MEM_GPR_BASE_RE = re.compile(
    r"(-?(?:0x[0-9a-fA-F]+|\d+)?)\((%r(?:ax|bx|cx|dx|si|di|bp|8|9|1[0-5]))(?:,([^)]*))?\)"
)
X86_GPR64_TO_32: Dict[str, str] = {
    "%rax": "%eax", "%rbx": "%ebx", "%rcx": "%ecx", "%rdx": "%edx",
    "%rsi": "%esi", "%rdi": "%edi", "%rbp": "%ebp",
    **{f"%r{i}": f"%r{i}d" for i in range(8, 16)},
}


def _extract_stack_slot_key(
    code: str,
    has_rbp_frame: bool,
    alias_offsets: Optional[Dict[str, Tuple[str, int]]] = None,
) -> Optional[str]:
    for m in STACK_SLOT_DISP_RE.finditer(code):
        disp_raw, base_ch, idx_part = m.group(1), m.group(2), m.group(3)
        if idx_part:
            # Indexed stack array access disp(%rsp,%rax,8) is an explicit C++ array, not an allocator fixed-slot spill
            continue
        disp = int(disp_raw, 0) if disp_raw not in ("", "-", None) else 0
        if base_ch == "s":
            if alias_offsets and "%rsp" in alias_offsets:
                rtag, boff = alias_offsets["%rsp"]
                return f"{rtag}:{boff + disp}"
            return f"cfa:{disp}"
        if alias_offsets and "%rbp" in alias_offsets:
            rtag, boff = alias_offsets["%rbp"]
            return f"{rtag}:{boff + disp}"
        if has_rbp_frame:
            return f"rbp:{disp}"
    if alias_offsets:
        for ma in X86_MEM_GPR_BASE_RE.finditer(code):
            disp_raw, base_reg, idx_part = ma.group(1), ma.group(2), ma.group(3)
            if idx_part or base_reg not in alias_offsets:
                continue
            root_tag, base_off = alias_offsets[base_reg]
            disp = int(disp_raw, 0) if disp_raw not in ("", "-", None) else 0
            return f"{root_tag}:{base_off + disp}"
    return None


X86_MOV_REG_TO_MEM_RE = re.compile(
    r"^movq?\s+(%r(?:sp|bp|ax|bx|cx|dx|si|di|8|9|1[0-5]))\s*,\s*(-?(?:0x[0-9a-fA-F]+|\d+)?\(%r(?:sp|bp|ax|bx|cx|dx|si|di|8|9|1[0-5])\))$"
)
X86_MOV_MEM_TO_REG_RE = re.compile(
    r"^movq?\s+(-?(?:0x[0-9a-fA-F]+|\d+)?\(%r(?:sp|bp|ax|bx|cx|dx|si|di|8|9|1[0-5])\))\s*,\s*(%r(?:bp|ax|bx|cx|dx|si|di|8|9|1[0-5]))$"
)
X86_SHIFT_ROT_MNEM_RE = re.compile(r"^(?:shl|shr|sal|sar|rol|ror|rcl|rcr)([bwlq])?$")
X86_MAX_TRACKED_SAVED_MEM_SLOTS = 4096


def _x86_mem_store_width(mnem: str, code: str, operands: Sequence[str] = ()) -> int:
    if "%zmm" in code:
        return 64
    if "%ymm" in code:
        return 32
    if "%xmm" in code:
        return 16
    if re.search(r"%mm[0-7]\b", code):
        return 8
    ml = mnem.lower()
    if ml.startswith("set"):
        return 1
    m_sr = X86_SHIFT_ROT_MNEM_RE.match(ml)
    if m_sr:
        sfx = m_sr.group(1) or "q"
        return {"b": 1, "w": 2, "l": 4, "q": 8}[sfx]
    for op in operands:
        op_clean = op.strip().lower()
        if "(" not in op_clean and op_clean in X86_GPR_BYTE_WIDTH:
            return X86_GPR_BYTE_WIDTH[op_clean]
    if ml in ("fstpt", "fbstp"):
        return 10
    if ml in ("fstps", "fsts", "fistps", "fistl", "fisttps", "fisttpl"):
        return 4
    if ml.endswith("b") and ml not in ("sub", "sbb"):
        return 1
    if ml.endswith("w"):
        return 2
    if ml.endswith("l") and ml not in ("mul", "imul", "call"):
        return 4
    return 8


def _invalidate_x86_saved_mem_range(
    cur: Dict[str, Tuple[str, int]],
    slot_key: str,
    width_bytes: int,
) -> None:
    if ":" not in slot_key:
        return
    rtag, boff_s = slot_key.rsplit(":", 1)
    try:
        boff = int(boff_s)
    except ValueError:
        return
    prefix = f"@mem:{rtag}:"
    for mk in [k for k in cur if k.startswith(prefix)]:
        try:
            moff = int(mk[len(prefix):])
        except ValueError:
            continue
        if (boff - 8) < moff < (boff + width_bytes):
            cur.pop(mk, None)


def _step_x86_stack_alias_insn(
    cur_in: Dict[str, Tuple[str, int]],
    ins: Tuple[int, str, str, str, str, str],
    has_rbp_frame: bool,
) -> Dict[str, Tuple[str, int]]:
    """Canonicalize every stack pointer and stack-derived GPR alias against stable frame origins
    (`"cfa"`, dynamic realignment `"rsp@<addr>"`, or join-epoch `"spj@<idx>"`), while tracking
    saved/restored stack-slot GPR provenance across balanced `pushq`/`popq` and 64-bit `movq`
    spills (R8-P1-04, R8-P1-05, R9-P1-03, R9-P1-04)."""
    cur = dict(cur_in)
    mnem, code = ins[1].lower(), ins[2]
    if mnem in ("notrack", "bnd"):
        parts_p = code.split(None, 1)
        code = parts_p[1].strip() if len(parts_p) > 1 else ""
        mnem = code.split()[0].lower() if code else ""
    ml = X86_LEA_STACK_ALIAS_RE.match(code)
    if ml:
        disp_raw, base_reg, dst = ml.groups()
        disp = int(disp_raw, 0) if disp_raw not in ("", "-", None) else 0
        if base_reg in cur:
            rtag, boff = cur[base_reg]
            cur[dst] = (rtag, boff + disp)
        elif base_reg == "%rbp" and has_rbp_frame:
            cur[dst] = ("rbp", disp)
        elif dst == "%rsp":
            cur["%rsp"] = (f"rsp@{ins[0]:x}", 0)
        else:
            cur.pop(dst, None)
        return cur
    mm = X86_MOV_STACK_ALIAS_RE.match(code)
    if mm:
        src, dst = mm.groups()
        if src in cur:
            cur[dst] = cur[src]
        elif src == "%rbp" and has_rbp_frame:
            cur[dst] = ("rbp", 0)
        elif dst == "%rsp":
            cur["%rsp"] = (f"rsp@{ins[0]:x}", 0)
        else:
            cur.pop(dst, None)
        return cur
    m_r2m = X86_MOV_REG_TO_MEM_RE.match(code)
    if m_r2m:
        src_r, dst_mem = m_r2m.groups()
        sk = _extract_stack_slot_key(dst_mem, has_rbp_frame, cur)
        if sk is not None:
            _invalidate_x86_saved_mem_range(cur, sk, 8)
            if src_r in cur and sum(1 for k in cur if k.startswith("@mem:")) < X86_MAX_TRACKED_SAVED_MEM_SLOTS:
                cur[f"@mem:{sk}"] = cur[src_r]
        return cur
    m_m2r = X86_MOV_MEM_TO_REG_RE.match(code)
    if m_m2r:
        src_mem, dst_r = m_m2r.groups()
        sk = _extract_stack_slot_key(src_mem, has_rbp_frame, cur)
        mem_k = f"@mem:{sk}" if sk is not None else ""
        if mem_k and mem_k in cur:
            cur[dst_r] = cur[mem_k]
        else:
            cur.pop(dst_r, None)
        return cur
    mad = X86_ADD_IMM_GPR_RE.match(code)
    if mad:
        op, imm_s, dst = mad.groups()
        imm = int(imm_s, 0)
        if dst in cur:
            rtag, boff = cur[dst]
            cur[dst] = (rtag, boff + (imm if op == "add" else -imm))
        return cur
    if mnem in ("push", "pushq"):
        op_part = code.split(None, 1)[1].strip().lower() if len(code.split(None, 1)) > 1 else ""
        src_g64 = X86_ANY_GPR_TO_64.get(op_part)
        if "%rsp" in cur:
            rtag, boff = cur["%rsp"]
            saved_val = cur.get(src_g64) if (src_g64 is not None and op_part == src_g64) else None
            new_off = boff - 8
            cur["%rsp"] = (rtag, new_off)
            _invalidate_x86_saved_mem_range(cur, f"{rtag}:{new_off}", 8)
            if saved_val is not None and sum(1 for k in cur if k.startswith("@mem:")) < X86_MAX_TRACKED_SAVED_MEM_SLOTS:
                cur[f"@mem:{rtag}:{new_off}"] = saved_val
        return cur
    if mnem in ("call", "callq"):
        for caller_saved in ("%rax", "%rcx", "%rdx", "%rsi", "%rdi", "%r8", "%r9", "%r10", "%r11"):
            cur.pop(caller_saved, None)
        return cur
    if mnem in ("pop", "popq"):
        op_part = code.split(None, 1)[1].strip().lower() if len(code.split(None, 1)) > 1 else ""
        dst_g64 = X86_ANY_GPR_TO_64.get(op_part)
        restored_val: Optional[Tuple[str, int]] = None
        if "%rsp" in cur:
            rtag, boff = cur["%rsp"]
            restored_val = cur.pop(f"@mem:{rtag}:{boff}", None)
            cur["%rsp"] = (rtag, boff + 8)
        if dst_g64 == "%rsp":
            cur["%rsp"] = restored_val if (restored_val is not None and op_part == "%rsp") else (f"rsp@{ins[0]:x}", 0)
        elif dst_g64 is not None:
            if restored_val is not None and op_part == dst_g64:
                cur[dst_g64] = restored_val
            else:
                cur.pop(dst_g64, None)
        return cur
    if mnem.startswith(("inc", "dec")):
        op_raw_id = code.split(None, 1)[1].strip() if len(code.split(None, 1)) > 1 else ""
        op_part = op_raw_id.lower()
        if "(" in op_raw_id:
            sk_id = _extract_stack_slot_key(op_raw_id, has_rbp_frame, cur)
            if sk_id is not None:
                _invalidate_x86_saved_mem_range(cur, sk_id, _x86_mem_store_width(mnem, code, (op_raw_id,)))
            return cur
        delta = 1 if mnem.startswith("inc") else -1
        g64 = X86_ANY_GPR_TO_64.get(op_part)
        if g64 == "%rsp":
            if op_part == "%rsp" and "%rsp" in cur:
                rtag, boff = cur["%rsp"]
                cur["%rsp"] = (rtag, boff + delta)
            else:
                cur["%rsp"] = (f"rsp@{ins[0]:x}", 0)
        elif g64 is not None:
            if op_part == g64 and g64 in cur:
                rtag, boff = cur[g64]
                cur[g64] = (rtag, boff + delta)
            else:
                cur.pop(g64, None)
        return cur
    if mnem in ("leave", "leaveq"):
        if "%rbp" in cur:
            rtag, boff = cur["%rbp"]
            cur["%rsp"] = (rtag, boff + 8)
        else:
            cur["%rsp"] = (f"rsp@{ins[0]:x}", 0)
        cur.pop("%rbp", None)
        return cur
    if "," in code and not mnem.startswith(("cmp", "test")):
        if mnem.startswith("xchg") and not _is_x86_alignment_padding_insn(ins):
            lhs_rhs = code.split(None, 1)[1] if len(code.split(None, 1)) > 1 else ""
            x_ops = [t.strip() for t in lhs_rhs.split(",")]
            x_w = _x86_mem_store_width(mnem, code, x_ops)
            for op_raw in x_ops:
                if "(" in op_raw:
                    sk_x = _extract_stack_slot_key(op_raw, has_rbp_frame, cur)
                    if sk_x is not None:
                        _invalidate_x86_saved_mem_range(cur, sk_x, x_w)
            for op_raw in x_ops:
                op_tok = op_raw.lower()
                g64 = X86_ANY_GPR_TO_64.get(op_tok)
                if g64 == "%rsp":
                    cur["%rsp"] = (f"rsp@{ins[0]:x}", 0)
                elif g64 is not None:
                    cur.pop(g64, None)
            return cur
        src_lhs, dst_rhs = code.rsplit(",", 1)
        src_op = src_lhs.split(None, 1)[1].strip() if len(src_lhs.split(None, 1)) > 1 else ""
        dst_op = dst_rhs.strip()
        if "(" in dst_op:
            sk_d = _extract_stack_slot_key(dst_op, has_rbp_frame, cur)
            if sk_d is not None:
                w_b = _x86_mem_store_width(mnem, code, (src_op, dst_op))
                _invalidate_x86_saved_mem_range(cur, sk_d, w_b)
            return cur
        dst_g64 = X86_ANY_GPR_TO_64.get(dst_op.lower())
        if dst_g64 == "%rsp":
            cur["%rsp"] = (f"rsp@{ins[0]:x}", 0)
            return cur
        if dst_g64 is not None:
            cur.pop(dst_g64, None)
        return cur
    if "(" in code and (mnem.startswith(("neg", "not", "set")) or bool(X86_SHIFT_ROT_MNEM_RE.match(mnem))):
        op_u = code.split(None, 1)[1].strip() if len(code.split(None, 1)) > 1 else ""
        sk_u = _extract_stack_slot_key(op_u, has_rbp_frame, cur)
        if sk_u is not None:
            _invalidate_x86_saved_mem_range(cur, sk_u, _x86_mem_store_width(mnem, code, (op_u,)))
    return cur


def _is_x86_alignment_padding_insn(ins: Tuple[int, str, str, str, str, str]) -> bool:
    mnem, code = ins[1].lower(), " ".join(ins[2].lower().split())
    if mnem in ("nop", "nopl", "nopw", "int3", "data16"):
        return True
    if mnem in ("cs", "ds") and "nop" in code:
        return True
    if code in ("xchg %ax,%ax", "xchg %ax, %ax", "xchgw %ax,%ax", "xchgw %ax, %ax"):
        return True
    return False


def _is_x86_raw_external_tail_jmp(
    insns: Sequence[Tuple[int, str, str, str, str, str]],
    u: int,
) -> bool:
    """Detect proven external GOT/PLT indirect tail transfers in raw disassembly ONLY when
    positive external relocation/symbol evidence (`@plt`, `@gotpcrel`, `@got`, `_global_offset_table_`)
    is present — never classifying bare `*disp(%rip)` local slots as external (R9-P2-01, R10-P1-01)."""
    eff_raw = re.sub(r"^(?:notrack|bnd)\s+", "", insns[u][3].strip(), flags=re.I)
    low_raw = eff_raw.lower()
    if any(tok in low_raw for tok in ("@plt", "@gotpcrel", "@got", "_global_offset_table_")):
        return True
    eff_code = re.sub(r"^(?:notrack|bnd)\s+", "", insns[u][2].strip(), flags=re.I)
    jmp_op = eff_code.split(None, 1)[1].strip() if len(eff_code.split(None, 1)) > 1 else ""
    if jmp_op.startswith("*%") and "(" not in jmp_op:
        treg = X86_ANY_GPR_TO_64.get(jmp_op[1:].strip().lower())
        if treg is not None:
            for k in range(u - 1, max(-1, u - 8), -1):
                k_raw = insns[k][3].lower()
                k_code = insns[k][2]
                if insns[k][1].lower().startswith("j") or insns[k][1].lower() in ("ret", "retq", "call", "callq"):
                    break
                if "," in k_code:
                    d_op = X86_ANY_GPR_TO_64.get(k_code.rsplit(",", 1)[-1].strip().lower())
                    if d_op == treg:
                        return any(tok in k_raw for tok in ("@gotpcrel", "@got", "@plt", "_global_offset_table_"))
    return False


def _build_x86_cfg_with_speculative(
    insns: Sequence[Tuple[int, str, str, str, str, str]],
    per_jmp_exact_addrs: Optional[Dict[int, Set[int]]] = None,
) -> Tuple[List[List[int]], List[List[int]], List[List[int]], List[Tuple[int, int]]]:
    """Build shared intra-function x86-64 CFG honoring non-fallthrough barriers, CET `notrack jmp`,
    per-dispatch ELF jump-table relocation targets (`per_jmp_exact_addrs`), proven external tail-call
    exclusions (R9-P2-01), and per-dispatch fallback for unresolved indirect jumps (R9-P1-01 & R9-P1-02)."""
    n_ins = len(insns)
    if n_ins == 0:
        return [], [], [], []
    addr_to_idx = {ins[0]: idx for idx, ins in enumerate(insns)}
    succs: List[List[int]] = [[] for _ in range(n_ins)]
    preds: List[List[int]] = [[] for _ in range(n_ins)]
    confirmed_succs: List[List[int]] = [[] for _ in range(n_ins)]
    speculative_edges: List[Tuple[int, int]] = []
    barrier_idxs: List[int] = []
    indirect_jmp_idxs: List[int] = []
    direct_branch_targets: List[int] = []

    for i, ins in enumerate(insns):
        eff_raw = re.sub(r"^(?:notrack|bnd)\s+", "", ins[3].strip(), flags=re.I)
        eff_mnem = eff_raw.split()[0].lower() if eff_raw else ins[1].lower()
        uncond_jmp = False
        if eff_mnem.startswith("j"):
            mb = X86_BRANCH_TARGET_RE.match(eff_raw)
            if mb:
                tgt_idx = addr_to_idx.get(int(mb.group(1), 16))
                if tgt_idx is not None:
                    succs[i].append(tgt_idx)
                    preds[tgt_idx].append(i)
                    confirmed_succs[i].append(tgt_idx)
                    if tgt_idx > 0 and tgt_idx not in direct_branch_targets:
                        direct_branch_targets.append(tgt_idx)
                if eff_mnem in ("jmp", "jmpq"):
                    uncond_jmp = True
            elif eff_mnem in ("jmp", "jmpq"):
                uncond_jmp = True
                if "@plt" not in eff_raw.lower():
                    indirect_jmp_idxs.append(i)
        if eff_mnem in ("ret", "retq", "ud2", "hlt") or uncond_jmp:
            barrier_idxs.append(i)
        elif (i + 1) < n_ins:
            succs[i].append(i + 1)
            preds[i + 1].append(i)
            confirmed_succs[i].append(i + 1)

    if indirect_jmp_idxs:
        heuristic_leaders: Optional[List[int]] = None
        for u in indirect_jmp_idxs:
            if per_jmp_exact_addrs is not None and u in per_jmp_exact_addrs:
                exact_leaders = sorted(
                    addr_to_idx[a] for a in per_jmp_exact_addrs[u] if a in addr_to_idx
                )
                for k in exact_leaders:
                    if k != u and k not in succs[u]:
                        succs[u].append(k)
                        preds[k].append(u)
                        confirmed_succs[u].append(k)
            else:
                if _is_x86_raw_external_tail_jmp(insns, u):
                    continue
                if heuristic_leaders is None:
                    heuristic_leaders = []
                    for b in barrier_idxs:
                        k = b + 1
                        while k < n_ins and _is_x86_alignment_padding_insn(insns[k]):
                            k += 1
                        if k < n_ins and not _is_x86_alignment_padding_insn(insns[k]):
                            if k not in heuristic_leaders:
                                heuristic_leaders.append(k)
                    for dt in direct_branch_targets:
                        if not _is_x86_alignment_padding_insn(insns[dt]) and dt not in heuristic_leaders:
                            heuristic_leaders.append(dt)
                for k in heuristic_leaders:
                    if k != u and k not in succs[u]:
                        succs[u].append(k)
                        preds[k].append(u)
                        speculative_edges.append((u, k))

    return succs, preds, confirmed_succs, speculative_edges


def _build_x86_cfg(
    insns: Sequence[Tuple[int, str, str, str, str, str]],
    per_jmp_exact_addrs: Optional[Dict[int, Set[int]]] = None,
) -> Tuple[List[List[int]], List[List[int]]]:
    succs, preds, _csuccs, _spec = _build_x86_cfg_with_speculative(insns, per_jmp_exact_addrs)
    return succs, preds


def _compute_x86_rpo_ranks(n_ins: int, succs: Sequence[Sequence[int]]) -> List[int]:
    visited = [False] * n_ins
    post: List[int] = []
    for root in range(n_ins):
        if visited[root]:
            continue
        st: List[Tuple[int, int]] = [(root, 0)]
        visited[root] = True
        while st:
            u, ei = st[-1]
            if ei < len(succs[u]):
                st[-1] = (u, ei + 1)
                v = succs[u][ei]
                if not visited[v]:
                    visited[v] = True
                    st.append((v, 0))
            else:
                post.append(u)
                st.pop()
    ranks = [n_ins] * n_ins
    for r_i, node in enumerate(reversed(post)):
        ranks[node] = r_i
    return ranks


def _compute_x86_stack_alias_at_insns(
    insns: Sequence[Tuple[int, str, str, str, str, str]],
    has_rbp_frame: bool,
    per_jmp_exact_addrs: Optional[Dict[int, Set[int]]] = None,
) -> List[Dict[str, Tuple[str, int]]]:
    """CFG-aware monotone dataflow tracker for fixed-offset stack-derived GPR aliases (%rsp/%rbp -> %rN)."""
    n_ins = len(insns)
    if n_ins == 0:
        return []
    full_succs, _preds, confirmed_succs, speculative_edges = _build_x86_cfg_with_speculative(
        insns, per_jmp_exact_addrs
    )
    rpo_ranks = _compute_x86_rpo_ranks(n_ins, full_succs)

    def _tag_level(rtag: str) -> int:
        if rtag in ("cfa", "rbp"):
            return 0
        if rtag.startswith("rsp@"):
            return 1
        if rtag.startswith("spj@"):
            try:
                jv = int(rtag[4:])
                return 2 + (n_ins - rpo_ranks[jv])
            except (ValueError, IndexError):
                return 2
        return 0

    in_maps: List[Optional[Dict[str, Tuple[str, int]]]] = [None] * n_ins
    in_maps[0] = {"%rsp": ("cfa", 0)}
    heap_wl: List[Tuple[int, int]] = [(rpo_ranks[0], 0)]
    in_wl: Set[int] = {0}

    def _push_wl(node: int) -> None:
        if node not in in_wl:
            in_wl.add(node)
            heapq.heappush(heap_wl, (rpo_ranks[node], node))

    def _merge_into(prev_v: Dict[str, Tuple[str, int]], cur_out: Dict[str, Tuple[str, int]], v: int) -> Dict[str, Tuple[str, int]]:
        merged: Dict[str, Tuple[str, int]] = {}
        for k, pval in prev_v.items():
            cval = cur_out.get(k)
            if cval is None:
                continue
            if cval == pval:
                merged[k] = pval
                continue
            plev, clev = _tag_level(pval[0]), _tag_level(cval[0])
            if k == "%rsp":
                # R9-P1-03: Preserve stack-pointer provenance when incoming %rsp offsets differ!
                jtag = f"spj@{v}"
                jlev = _tag_level(jtag)
                best_tag = jtag
                best_lev = jlev
                if plev > best_lev:
                    best_tag, best_lev = pval[0], plev
                if clev > best_lev:
                    best_tag, best_lev = cval[0], clev
                merged[k] = (best_tag, 0)
            elif not k.startswith("@mem:") and plev != clev:
                # Upgrade stale pre-widening origin to coarser enclosing join-epoch origin
                merged[k] = cval if clev > plev else pval
        return merged

    def _drain_confirmed() -> None:
        while heap_wl:
            _rk, u = heapq.heappop(heap_wl)
            in_wl.discard(u)
            cur_in = in_maps[u]
            if cur_in is None:
                continue
            cur_out = _step_x86_stack_alias_insn(cur_in, insns[u], has_rbp_frame)
            for v in confirmed_succs[u]:
                prev_v = in_maps[v]
                if prev_v is None:
                    in_maps[v] = dict(cur_out)
                    _push_wl(v)
                else:
                    merged = _merge_into(prev_v, cur_out, v)
                    if merged != prev_v:
                        in_maps[v] = merged
                        _push_wl(v)

    _drain_confirmed()
    if speculative_edges:
        progressed = True
        while progressed:
            progressed = False
            for u, v in sorted(speculative_edges, key=lambda uv: rpo_ranks[uv[1]]):
                u_in = in_maps[u]
                if u_in is not None and in_maps[v] is None:
                    in_maps[v] = dict(_step_x86_stack_alias_insn(u_in, insns[u], has_rbp_frame))
                    _push_wl(v)
                    _drain_confirmed()
                    progressed = True
                    break

    return [
        {k: val for k, val in m.items() if not k.startswith("@mem:")} if m is not None else {}
        for m in in_maps
    ]


def _find_natural_loops(
    insns: Sequence[Tuple[int, str, str, str, str, str]],
    per_jmp_exact_addrs: Optional[Dict[int, Set[int]]] = None,
) -> List[FrozenSet[int]]:
    """Construct exact intra-function CFG natural-loop instruction-index sets
    L(h, t) = {v in B(h, t) : h ->* v inside B(h, t)} over the shared indirect-target-aware
    CFG (R6-P1-02..R9-P1-02), excluding one-shot prologues and ret/exit epilogues."""
    n_ins = len(insns)
    if n_ins == 0:
        return []
    succs, preds = _build_x86_cfg(insns, per_jmp_exact_addrs)
    back_edges_set: Set[Tuple[int, int]] = set()
    for u in range(n_ins):
        for v in succs[u]:
            if v <= u:
                back_edges_set.add((v, u))

    # Also capture DFS back-edges from entry 0 in case a loop header sits at a higher address than its latch
    color = [0] * n_ins
    dfs_stack: List[Tuple[int, int]] = [(0, 0)]
    color[0] = 1
    while dfs_stack:
        u, ei = dfs_stack[-1]
        if ei < len(succs[u]):
            dfs_stack[-1] = (u, ei + 1)
            v = succs[u][ei]
            if color[v] == 0:
                color[v] = 1
                dfs_stack.append((v, 0))
            elif color[v] == 1:
                back_edges_set.add((v, u))
        else:
            color[u] = 2
            dfs_stack.pop()

    back_edges = sorted(back_edges_set)
    if not back_edges:
        return []

    by_hdr: Dict[int, Set[int]] = {}
    for hdr, tail in back_edges:
        bwd: Set[int] = {hdr, tail}
        st = [tail] if tail != hdr else []
        while st:
            u = st.pop()
            for pr in preds[u]:
                if pr not in bwd:
                    bwd.add(pr)
                    st.append(pr)
        fwd: Set[int] = {hdr}
        st = [hdr]
        while st:
            u = st.pop()
            for nx in succs[u]:
                if nx in bwd and nx not in fwd:
                    fwd.add(nx)
                    st.append(nx)
        if tail in fwd:
            by_hdr.setdefault(hdr, set()).update(fwd)

    return [frozenset(nodes) for _hdr, nodes in sorted(by_hdr.items())]


def _collect_x86_loop_called_intra_tu_fns(
    func_insns: Sequence[Tuple[str, Sequence[Tuple[int, str, str, str, str, str]]]],
    jtab_targets_by_fn_idx: Optional[Dict[int, Dict[int, Set[int]]]] = None,
) -> Set[str]:
    """Return transitive closure of intra-TU functions called or tail-jumped inside any natural loop."""
    fn_map = {fn: insns for fn, insns in func_insns}
    seed_callees: Set[str] = set()
    all_calls_by_fn: Dict[str, Set[str]] = {fn: set() for fn, _ in func_insns}
    for fi, (fn, insns) in enumerate(func_insns):
        exact_ind = jtab_targets_by_fn_idx.get(fi) if jtab_targets_by_fn_idx is not None else None
        loops = _find_natural_loops(insns, exact_ind)
        in_loop_idxs: Set[int] = set().union(*loops) if loops else set()
        for idx, ins in enumerate(insns):
            mc = X86_CALL_OR_TAILJMP_TARGET_RE.match(ins[3])
            if not mc:
                continue
            raw_tgt = mc.group(1).strip()
            tgt = re.sub(r"\+0x[0-9a-fA-F]+$", "", raw_tgt)
            if tgt in fn_map and tgt != fn:
                all_calls_by_fn[fn].add(tgt)
                if idx in in_loop_idxs:
                    seed_callees.add(tgt)
    visited: Set[str] = set(seed_callees)
    stack = list(seed_callees)
    while stack:
        cur = stack.pop()
        for nxt in all_calls_by_fn.get(cur, ()):
            if nxt not in visited:
                visited.add(nxt)
                stack.append(nxt)
    return visited


def _collect_x86_kt_slot_callees(
    func_insns: Sequence[Tuple[str, Sequence[Tuple[int, str, str, str, str, str]]]],
) -> Tuple[Set[str], Set[str]]:
    """Return `(kt_whole_callees, kt_stream_callees)` reachable via intra-TU call or tail-jmp from
    OcelotKernelTable slot entrypoints:
    - `kt_whole_callees`: helpers reachable from per-step/per-tile slots (`_batch`, `_tile`, `_factor`,
      `_backsub`, `_homomorphic`, `_accum_d32`), scanned across their ENTIRE function body even when
      they also contain inner loops (R4-S1-P1-01).
    - `kt_stream_callees`: helpers reachable from outer stream-batch `_stream` entrypoints, scanned
      whole-function when completely unrolled (`not natural_loops`)."""
    fn_map = {fn: insns for fn, insns in func_insns}
    whole_seeds: Set[str] = set()
    stream_seeds: Set[str] = set()
    all_calls_by_fn: Dict[str, Set[str]] = {fn: set() for fn, _ in func_insns}
    for fn, insns in func_insns:
        is_step_kt_slot = bool(
            re.search(
                r"(?:_batch|_tile|_factor|_backsub|_homomorphic|_accum_d32)(?:$|[^A-Za-z0-9_])",
                fn,
            )
        )
        is_stream_kt_slot = bool(
            re.search(r"_stream(?:$|[^A-Za-z0-9_])", fn)
        )
        for ins in insns:
            mc = X86_CALL_OR_TAILJMP_TARGET_RE.match(ins[3])
            if not mc:
                continue
            tgt = re.sub(r"\+0x[0-9a-fA-F]+$", "", mc.group(1).strip())
            if tgt in fn_map and tgt != fn:
                all_calls_by_fn[fn].add(tgt)
                if is_step_kt_slot:
                    whole_seeds.add(tgt)
                elif is_stream_kt_slot:
                    stream_seeds.add(tgt)

    def _closure(seeds: Set[str]) -> Set[str]:
        vis = set(seeds)
        st = list(seeds)
        while st:
            cur = st.pop()
            for nxt in all_calls_by_fn.get(cur, ()):
                if nxt not in vis:
                    vis.add(nxt)
                    st.append(nxt)
        return vis

    return _closure(whole_seeds), _closure(stream_seeds)


def scan_avx512_hot_loop_zmm_spills(
    func_insns: Sequence[Tuple[str, Sequence[Tuple[int, str, str, str, str, str]]]],
    jtab_targets_by_fn_idx: Optional[Dict[int, Dict[int, Set[int]]]] = None,
) -> List[Tuple[str, str]]:
    """Detect 64-byte %zmm stack spills/reloads (%rsp/%rbp and stack-derived GPR aliases)
    across ALL loop nesting levels AND transitive intra-TU loop-called helpers."""
    spills: List[Tuple[str, str]] = []
    loop_callees = _collect_x86_loop_called_intra_tu_fns(func_insns, jtab_targets_by_fn_idx)
    kt_whole_callees, kt_stream_callees = _collect_x86_kt_slot_callees(func_insns)
    for fi, (fn_name, insns) in enumerate(func_insns):
        if not insns:
            continue
        has_rbp_frame = any(
            bool(re.match(r"^(?:movq?\s+%rsp\s*,\s*%rbp|leaq?\s+[^,]*\(%rsp\)[^,]*,\s*%rbp)$", ins[2]))
            for ins in insns[:24]
        )
        exact_ind = jtab_targets_by_fn_idx.get(fi) if jtab_targets_by_fn_idx is not None else None
        aliases_at = _compute_x86_stack_alias_at_insns(insns, has_rbp_frame, exact_ind)
        natural_loops = _find_natural_loops(insns, exact_ind)
        is_whole_callee = (
            (fn_name in loop_callees)
            or (fn_name in kt_whole_callees)
            or ((not natural_loops) and (fn_name in kt_stream_callees))
        )
        if not natural_loops and not is_whole_callee:
            continue

        zmm_store_slots: Set[str] = set()
        any_vec_store_ranges: Set[Tuple[str, int, int]] = set()
        for idx, ins in enumerate(insns):
            mnem, code = ins[1], ins[2]
            parts = [p.strip() for p in code.split(",")]
            if len(parts) < 2:
                continue
            src_w = 0
            if "%zmm" in parts[0] and ZMM_MOVE_MNEM_RE.match(mnem):
                src_w = 64
            elif "%ymm" in parts[0] and YMM_MOVE_MNEM_RE.match(mnem):
                src_w = 32
            elif "%xmm" in parts[0] and XMM_MOVE_MNEM_RE.match(mnem):
                src_w = 16
            if src_w > 0:
                sk = _extract_stack_slot_key(parts[-1], has_rbp_frame, aliases_at[idx])
                if sk is not None:
                    zmm_store_slots.add(sk)
                    bo_s = _parse_stack_slot_base_off(sk)
                    if bo_s is not None:
                        any_vec_store_ranges.add((bo_s[0], bo_s[1], src_w))

        def _zmm_overlaps_any_vec_store(sk_chk: str) -> bool:
            if sk_chk in zmm_store_slots:
                return True
            bo_c = _parse_stack_slot_base_off(sk_chk)
            if bo_c is None:
                return False
            b_c, o_c = bo_c
            return any(
                b_s == b_c and not (o_s + w_s <= o_c or o_c + 64 <= o_s)
                for (b_s, o_s, w_s) in any_vec_store_ranges
            )

        regions: List[Tuple[FrozenSet[int], bool]] = []
        if natural_loops:
            innermost = {
                lp for lp in natural_loops
                if not any((lp2 < lp) for lp2 in natural_loops)
            }
            for lp in natural_loops:
                regions.append((lp, lp in innermost))
        if is_whole_callee:
            regions.append((frozenset(range(len(insns))), False))

        seen_addrs: Set[int] = set()
        for lp, is_inner in regions:
            body_idxs = sorted(lp)
            body = [insns[idx] for idx in body_idxs]
            has_call = any(ins[1] in ("call", "callq") for ins in body)
            zmm_compute_ops = sum(
                1 for ins in body if ("%zmm" in ins[2] and not ZMM_MOVE_MNEM_RE.match(ins[1]))
            )
            is_nat_loop = lp in natural_loops
            has_zmm_work = (zmm_compute_ops >= 1) or has_call
            loop_store_ranges: Set[Tuple[str, int]] = set()
            loop_load_slots: Set[str] = set()
            for idx in body_idxs:
                mnem, code = insns[idx][1], insns[idx][2]
                parts = [p.strip() for p in code.split(",")]
                # R3-P1-7: Track ALL vector stores (XMM 16B / YMM 32B / ZMM 64B) for mixed-width helper overlap!
                if len(parts) >= 2:
                    sw = 0
                    if "%zmm" in parts[0] and ZMM_MOVE_MNEM_RE.match(mnem):
                        sw = 64
                    elif "%ymm" in parts[0] and YMM_MOVE_MNEM_RE.match(mnem):
                        sw = 32
                    elif "%xmm" in parts[0] and XMM_MOVE_MNEM_RE.match(mnem):
                        sw = 16
                    if sw > 0:
                        sk_st = _extract_stack_slot_key(parts[-1], has_rbp_frame, aliases_at[idx])
                        if sk_st is not None:
                            loop_store_ranges.add((sk_st, sw))
                            continue
                if "%zmm" not in code:
                    continue
                sk = _extract_stack_slot_key(code, has_rbp_frame, aliases_at[idx])
                if sk is None:
                    continue
                if _zmm_overlaps_any_vec_store(sk):
                    loop_load_slots.add(sk)
            if is_nat_loop:
                if not has_zmm_work and not loop_load_slots:
                    continue
                active_spill_slots = loop_load_slots
            else:
                # R3-P1-6 + R3-P1-7: Proven overlapping vector store/ZMM reload activates whole-function helpers even without ALU/calls.
                def _zmm_overlaps_body_store(sk_l: str) -> bool:
                    bo_l = _parse_stack_slot_base_off(sk_l)
                    for (sk_s, sw) in loop_store_ranges:
                        if sk_s == sk_l:
                            return True
                        if bo_l is not None:
                            bo_s = _parse_stack_slot_base_off(sk_s)
                            if bo_s is not None and bo_s[0] == bo_l[0]:
                                if not (bo_s[1] + sw <= bo_l[1] or bo_l[1] + 64 <= bo_s[1]):
                                    return True
                    return False
                active_spill_slots = {sk_l for sk_l in loop_load_slots if _zmm_overlaps_body_store(sk_l)}
                if not active_spill_slots and not has_zmm_work:
                    continue
            for idx in body_idxs:
                addr, mnem, code, _raw_code, orig = insns[idx][0], insns[idx][1], insns[idx][2], insns[idx][3], insns[idx][4]
                if addr in seen_addrs or "%zmm" not in code:
                    continue
                sk = _extract_stack_slot_key(code, has_rbp_frame, aliases_at[idx])
                if sk is None:
                    continue
                if (is_inner and has_zmm_work and (ZMM_MOVE_MNEM_RE.match(mnem) or _zmm_overlaps_any_vec_store(sk))) or (sk in active_spill_slots):
                    seen_addrs.add(addr)
                    spills.append((fn_name, orig))
    return spills


YMM_MOVE_MNEM_RE = re.compile(r"^vmov(?:dqa(?:32|64)?|dqu(?:8|16|32|64)?|ap[sd]|up[sd]|ntdq[a]?)$")
XMM_MOVE_MNEM_RE = re.compile(r"^v?mov(?:dqa(?:32|64)?|dqu(?:8|16|32|64)?|ap[sd]|up[sd]|ntdq[a]?)$")


def _parse_stack_slot_base_off(sk: str) -> Optional[Tuple[str, int]]:
    m = re.match(r"^(cfa|rsp|rbp):(-?\d+)$", sk)
    if not m:
        return None
    base = "rsp" if m.group(1) == "cfa" else m.group(1)
    return (base, int(m.group(2)))


def _infer_x86_gpr_store_bytes(mnem: str, src_op: str) -> int:
    if mnem.endswith("b"):
        return 1
    if mnem.endswith("w"):
        return 2
    if mnem.endswith("l"):
        return 4
    if mnem.endswith("q"):
        return 8
    # R3-P1-5: Strip leading mnemonic from AT&T first operand (e.g., "mov %eax" -> "%eax")
    tok = src_op.strip()
    if tok:
        tok = tok.split()[-1]
    if re.match(r"^%(?:r(?:ax|bx|cx|dx|si|di|bp|sp)|r(?:[89]|1[0-5]))$", tok):
        return 8
    if re.match(r"^%(?:e(?:ax|bx|cx|dx|si|di|bp|sp)|r(?:[89]|1[0-5])d)$", tok):
        return 4
    if re.match(r"^%(?:(?:ax|bx|cx|dx|si|di|bp|sp)|r(?:[89]|1[0-5])w)$", tok):
        return 2
    if re.match(r"^%(?:[abcd][lh]|(?:si|di|bp|sp)l|r(?:[89]|1[0-5])b)$", tok):
        return 1
    return 8


def _subtract_stack_interval(
    live_set: Set[Tuple[str, int]], k_sk: str, k_w: int
) -> Set[Tuple[str, int]]:
    bo_k = _parse_stack_slot_base_off(k_sk)
    out: Set[Tuple[str, int]] = set()
    for (s_sk, s_w) in live_set:
        if bo_k is not None:
            bo_s = _parse_stack_slot_base_off(s_sk)
            if bo_s is not None and bo_s[0] == bo_k[0]:
                s_lo, s_hi = bo_s[1], bo_s[1] + s_w
                k_lo, k_hi = bo_k[1], bo_k[1] + k_w
                if k_hi <= s_lo or k_lo >= s_hi:
                    out.add((s_sk, s_w))
                else:
                    if k_lo > s_lo:
                        out.add((f"{bo_s[0]}:{s_lo}", k_lo - s_lo))
                    if k_hi < s_hi:
                        out.add((f"{bo_s[0]}:{k_hi}", s_hi - k_hi))
                continue
        if s_sk != k_sk:
            out.add((s_sk, s_w))
    return out


def _scan_x86_hot_loop_vec_spills_common(
    func_insns: Sequence[Tuple[str, Sequence[Tuple[int, str, str, str, str, str]]]],
    jtab_targets_by_fn_idx: Optional[Dict[int, Dict[int, Set[int]]]],
    reg_tok: str,
    move_mnem_re: Pattern[str],
    vec_bytes: int,
) -> List[Tuple[str, str]]:
    """Forward-CFG reaching-store + isolated hot-loop store-only vector spill detector.

    - Tracks CFG block reachability (`visited`) independently of live-store state so ordinary
      prologues (`endbr64`, `push %rbp`, `sub $N, %rsp`) never halt worklist propagation.
    - Detects preheader vector stores feeding loop reloads, including call-only loops.
    - Tracks GPR overwrites (`kill_slot`) via forward reaching-stores so subsequent GPR reuse
      of a stack slot after a vector reload never masks an earlier vector spill/reload pair.
    - Detects store-only compiler `%sfp` vector spill stores (`v?mov... %vec, disp(%rsp/%rbp)`)
      inside natural loops even without a matching vector reload, while distinguishing explicit
      multi-slot C++ buffers (`slot +/- vec_bytes`), GPR-indexed local arrays (`(%rsp,%reg)`),
      and SysV ABI outgoing stack call arguments (`0 <= disp < 32` on `%rsp` before `call`).
    """
    spills: List[Tuple[str, str]] = []
    loop_callees = _collect_x86_loop_called_intra_tu_fns(func_insns, jtab_targets_by_fn_idx)
    kt_whole_callees, kt_stream_callees = _collect_x86_kt_slot_callees(func_insns)
    for fi, (fn_name, insns) in enumerate(func_insns):
        if not insns:
            continue
        has_rbp_frame = any(
            bool(re.match(r"^(?:movq?\s+%rsp\s*,\s*%rbp|leaq?\s+[^,]*\(%rsp\)[^,]*,\s*%rbp)$", ins[2]))
            for ins in insns[:24]
        )
        exact_ind = jtab_targets_by_fn_idx.get(fi) if jtab_targets_by_fn_idx is not None else None
        aliases_at = _compute_x86_stack_alias_at_insns(insns, has_rbp_frame, exact_ind)
        natural_loops = _find_natural_loops(insns, exact_ind)
        is_whole_callee = (
            (fn_name in loop_callees)
            or (fn_name in kt_whole_callees)
            or ((not natural_loops) and (fn_name in kt_stream_callees))
        )
        if not natural_loops and not is_whole_callee:
            continue

        n_ins = len(insns)
        gen_slot: List[Optional[Tuple[str, int]]] = [None] * n_ins
        same_width_store_slot: List[Optional[str]] = [None] * n_ins
        direct_store_slot: List[Optional[str]] = [None] * n_ins
        kill_slot: List[Optional[Tuple[str, int]]] = [None] * n_ins
        all_direct_store_slots: Set[str] = set()
        has_any_vec_store = False
        for idx, ins in enumerate(insns):
            mnem, code = ins[1], ins[2]
            parts = [pt.strip() for pt in code.split(",")]
            store_w = 0
            if len(parts) >= 2:
                if "%zmm" in parts[0] and ZMM_MOVE_MNEM_RE.match(mnem):
                    store_w = 64
                elif "%ymm" in parts[0] and YMM_MOVE_MNEM_RE.match(mnem):
                    store_w = 32
                elif "%xmm" in parts[0] and XMM_MOVE_MNEM_RE.match(mnem):
                    store_w = 16
            if store_w > 0:
                sk = _extract_stack_slot_key(parts[-1], has_rbp_frame, aliases_at[idx])
                if sk is not None:
                    gen_slot[idx] = (sk, store_w)
                    has_any_vec_store = True
                    if reg_tok in parts[0] and move_mnem_re.match(mnem):
                        same_width_store_slot[idx] = sk
                if reg_tok in parts[0] and move_mnem_re.match(mnem):
                    dsk_raw = _extract_stack_slot_key(parts[-1], has_rbp_frame, None)
                    if dsk_raw is not None:
                        bo_d = _parse_stack_slot_base_off(dsk_raw)
                        dsk = f"{bo_d[0]}:{bo_d[1]}" if bo_d is not None else dsk_raw
                        direct_store_slot[idx] = dsk
                        all_direct_store_slots.add(dsk)
            elif "%xmm" not in code and "%ymm" not in code and "%zmm" not in code:
                if len(parts) >= 2 and mnem.startswith("mov"):
                    sk = _extract_stack_slot_key(parts[-1], has_rbp_frame, aliases_at[idx])
                    if sk is not None:
                        kill_slot[idx] = (sk, _infer_x86_gpr_store_bytes(mnem, parts[0]))
        if not has_any_vec_store:
            continue

        def _reach_matches(sk_load: str, live_set: Set[Tuple[str, int]]) -> bool:
            bo_l = _parse_stack_slot_base_off(sk_load)
            for (s_sk, s_w) in live_set:
                if s_sk == sk_load:
                    return True
                if bo_l is not None:
                    bo_s = _parse_stack_slot_base_off(s_sk)
                    if bo_s is not None and bo_s[0] == bo_l[0]:
                        if not (bo_s[1] + s_w <= bo_l[1] or bo_l[1] + vec_bytes <= bo_s[1]):
                            return True
            return False

        succs, _preds = _build_x86_cfg(insns, exact_ind)
        reach_in: List[Set[Tuple[str, int]]] = [set() for _ in range(n_ins)]
        visited: List[bool] = [False] * n_ins
        wl: List[int] = []
        in_wl: Set[int] = set()
        for seed in [0] + [i for i, g in enumerate(gen_slot) if g is not None]:
            if not visited[seed]:
                visited[seed] = True
                wl.append(seed)
                in_wl.add(seed)
        while wl:
            u = wl.pop()
            in_wl.discard(u)
            out_u = set(reach_in[u])
            ks = kill_slot[u]
            if ks is not None:
                out_u = _subtract_stack_interval(out_u, ks[0], ks[1])
            gs = gen_slot[u]
            if gs is not None:
                out_u.add(gs)
            for v in succs[u]:
                changed = not out_u.issubset(reach_in[v])
                if (not visited[v]) or changed:
                    visited[v] = True
                    if changed:
                        reach_in[v].update(out_u)
                    if v not in in_wl:
                        in_wl.add(v)
                        wl.append(v)

        def is_isolated_non_arg_store(idx_store: int, dsk: str) -> bool:
            bo = _parse_stack_slot_base_off(dsk)
            if bo is None:
                return False
            base, off = bo
            if (
                f"{base}:{off - vec_bytes}" in all_direct_store_slots
                or f"{base}:{off + vec_bytes}" in all_direct_store_slots
            ):
                return False
            if base == "rsp" and 0 <= off < 32:
                for k in range(idx_store + 1, min(n_ins, idx_store + 16)):
                    mk = insns[k][1]
                    if mk in ("call", "callq"):
                        return False
                    if mk.startswith("j") or mk.startswith("ret"):
                        break
            return True

        regions: List[FrozenSet[int]] = list(natural_loops)
        if is_whole_callee:
            regions.append(frozenset(range(n_ins)))

        seen_addrs: Set[int] = set()
        for lp in regions:
            body_idxs = sorted(lp)
            has_vec_work = any(
                (reg_tok in insns[idx][2] and not move_mnem_re.match(insns[idx][1]))
                or (insns[idx][1] in ("call", "callq"))
                for idx in body_idxs
            )
            body_loads: Set[str] = set()
            body_store_ranges: Set[Tuple[str, int]] = set()
            body_iso_stores: Set[str] = set()
            is_nat = lp in natural_loops
            for idx in body_idxs:
                gs = gen_slot[idx]
                if gs is not None:
                    body_store_ranges.add(gs)
                code = insns[idx][2]
                if reg_tok not in code:
                    continue
                sk = _extract_stack_slot_key(code, has_rbp_frame, aliases_at[idx])
                if sk is None:
                    continue
                if same_width_store_slot[idx] == sk:
                    dsk = direct_store_slot[idx]
                    if is_nat and has_vec_work and dsk is not None and is_isolated_non_arg_store(idx, dsk):
                        body_iso_stores.add(sk)
                elif _reach_matches(sk, reach_in[idx]):
                    body_loads.add(sk)
            if is_nat:
                if not has_vec_work and not body_loads:
                    continue
                active_slots = body_loads | body_iso_stores
            else:
                # R3-P1-6: Proven overlapping stack store/reload activates move-only whole-function helpers too!
                active_slots = {sk for sk in body_loads if _reach_matches(sk, body_store_ranges)}
            if not active_slots:
                continue
            for idx in body_idxs:
                addr, _mnem, code, _raw_code, orig = insns[idx][0], insns[idx][1], insns[idx][2], insns[idx][3], insns[idx][4]
                if addr in seen_addrs:
                    continue
                if reg_tok in code:
                    sk = _extract_stack_slot_key(code, has_rbp_frame, aliases_at[idx])
                    if sk is not None and sk in active_slots:
                        seen_addrs.add(addr)
                        spills.append((fn_name, orig))
                elif (not is_nat) and gen_slot[idx] is not None:
                    # Also report mixed-width vector store in whole-function helper overlapping active reload slot
                    s_sk, s_w = gen_slot[idx]
                    if any(_reach_matches(l_sk, {(s_sk, s_w)}) for l_sk in active_slots):
                        seen_addrs.add(addr)
                        spills.append((fn_name, orig))
    return spills


def scan_avx2_hot_loop_ymm_spills(
    func_insns: Sequence[Tuple[str, Sequence[Tuple[int, str, str, str, str, str]]]],
    jtab_targets_by_fn_idx: Optional[Dict[int, Dict[int, Set[int]]]] = None,
) -> List[Tuple[str, str]]:
    """Detect 32-byte %ymm allocator stack spills, folded reloads, call-only preheader reloads,
    and isolated %sfp spill stores across ALL functions, loop levels, and transitive loop callees."""
    return _scan_x86_hot_loop_vec_spills_common(
        func_insns, jtab_targets_by_fn_idx, "%ymm", YMM_MOVE_MNEM_RE, 32
    )


def scan_x86_hot_loop_xmm_spills(
    func_insns: Sequence[Tuple[str, Sequence[Tuple[int, str, str, str, str, str]]]],
    jtab_targets_by_fn_idx: Optional[Dict[int, Dict[int, Set[int]]]] = None,
) -> List[Tuple[str, str]]:
    """Detect 16-byte %xmm allocator stack spills, folded reloads, preheader reloads,
    and isolated %sfp spill stores across ALL functions, loop levels, and transitive loop callees."""
    return _scan_x86_hot_loop_vec_spills_common(
        func_insns, jtab_targets_by_fn_idx, "%xmm", XMM_MOVE_MNEM_RE, 16
    )


scan_sync_hot_loop_xmm_spills = scan_x86_hot_loop_xmm_spills


def audit_pure_binary_gfni(label: str, fn_mnemonics: Dict[str, List[str]]) -> List[str]:
    """GFNI tiers allow only v?gf2p8affineqb and v?gf2p8mulb (v?gf2p8affineinvqb is forbidden)."""
    errors: List[str] = []
    for fn, mnems in fn_mnemonics.items():
        bad = next((m for m in mnems if FORBIDDEN_GF8_GFNI_MNEMONIC.match(m)), None)
        if bad:
            errors.append(f"{label}:{fn}: forbidden GFNI inverse instruction '{bad}'")
    return errors


def check_x86_single_insn(
    tier: str,
    mnem: str,
    code: str,
    hex_bytes: str,
    *,
    is_x86_64: bool = True,
    allow_avx2_aesni: bool = False,
    allow_avx512_aesni: bool = False,
    allow_avx512_vpclmul: bool = True,
    allow_avx512_cd: bool = True,
    allow_fma: bool = False,
    allow_avx512_vnni: bool = False,
) -> Optional[str]:
    """Check one x86 instruction against its assigned ISA tier."""
    ml = mnem.lower()
    if ml in ("(bad)", "<unknown>", ".byte"):
        return f"invalid/undefined x86 instruction '{mnem}'"

    hb = hex_bytes.split()
    has_evex = is_x86_64 and bool(hb) and hb[0] == "62"
    has_vex = is_x86_64 and bool(hb) and hb[0] in ("c4", "c5")

    if tier == "AVX512_GFNI":
        if FORBIDDEN_GF8_GFNI_MNEMONIC.match(ml):
            return f"forbidden GF(2^8) GFNI instruction '{ml}' in AVX512_GFNI"
        if FORBIDDEN_POST_ICELAKE_AVX512.match(ml):
            return f"post-IceLake/Zen4 instruction '{ml}' in AVX512_GFNI"
        if not allow_avx512_vnni and FORBIDDEN_VNNI_MNEM.match(ml):
            return f"AVX-512VNNI instruction '{ml}' without -mavx512vnni in AVX512_GFNI"
        if not allow_fma and FORBIDDEN_FMA_MNEM.match(ml):
            return f"FMA instruction '{ml}' without -mfma in AVX512_GFNI"
        if FORBIDDEN_F16C_MNEM.match(ml) or FORBIDDEN_SHA_MNEM.match(ml):
            return f"unconfigured F16C/SHA instruction '{ml}' in AVX512_GFNI"
        if not allow_avx512_cd and AVX512CD_MNEM.match(ml):
            return f"AVX-512CD instruction '{ml}' without -mavx512cd in AVX512_GFNI"
        return None

    if tier == "AVX512":
        if FORBIDDEN_GFNI_MNEMONIC.match(ml):
            return f"GFNI leak '{ml}' in AVX512 TU"
        if FORBIDDEN_VAES_256_512_RE.match(code):
            return f"256/512-bit VAES leak '{code}' in AVX512 TU"
        if not allow_avx512_aesni and FORBIDDEN_AES_ANY_MNEM.match(ml):
            return f"AES-NI/VAES leak '{ml}' without -maes in AVX512 TU"
        if FORBIDDEN_POST_ICELAKE_AVX512.match(ml):
            return f"post-IceLake/Zen4 instruction '{ml}' in AVX512 TU"
        if not allow_avx512_vnni and FORBIDDEN_VNNI_MNEM.match(ml):
            return f"AVX-512VNNI instruction '{ml}' without -mavx512vnni in AVX512 TU"
        if not allow_fma and FORBIDDEN_FMA_MNEM.match(ml):
            return f"FMA instruction '{ml}' without -mfma in AVX512 TU"
        if FORBIDDEN_F16C_MNEM.match(ml) or FORBIDDEN_SHA_MNEM.match(ml):
            return f"unconfigured F16C/SHA instruction '{ml}' in AVX512 TU"
        if not allow_avx512_cd and AVX512CD_MNEM.match(ml):
            return f"AVX-512CD instruction '{ml}' without -mavx512cd in AVX512 TU"
        if not allow_avx512_vpclmul and FORBIDDEN_VPCLMUL_256_512_RE.match(code):
            return f"256/512-bit VPCLMULQDQ leak '{code}' without -mvpclmulqdq in AVX512 TU"
        return None

    if tier == "AVX2_GFNI":
        if FORBIDDEN_GF8_GFNI_MNEMONIC.match(ml):
            return f"forbidden GF(2^8) GFNI instruction '{ml}' in AVX2_GFNI"
        if FORBIDDEN_AVX512VL_MNEM.match(ml) or FORBIDDEN_AVX512_OPMASK_MNEM.match(ml):
            return f"AVX-512/AVX-512VL/opmask leak '{ml}' in AVX2_GFNI"
        if not allow_fma and FORBIDDEN_FMA_MNEM.match(ml):
            return f"FMA leak '{ml}' without -mfma in AVX2_GFNI"
        if FORBIDDEN_VNNI_MNEM.match(ml) or FORBIDDEN_F16C_MNEM.match(ml) or FORBIDDEN_SHA_MNEM.match(ml):
            return f"unconfigured VNNI/F16C/SHA leak '{ml}' in AVX2_GFNI"
        if "%zmm" in code or AVX512_OPMASK_RE.search(code):
            return f"AVX-512 %zmm/opmask leak '{code}' in AVX2_GFNI"
        if has_evex:
            return f"EVEX-encoded (AVX-512) instruction leak '{code}' ({hex_bytes}) in AVX2_GFNI"
        if FORBIDDEN_VPCLMUL_512_RE.match(code) or FORBIDDEN_VAES_512_RE.match(code):
            return f"512-bit VPCLMUL/VAES leak '{code}' in AVX2_GFNI"
        return None

    if tier == "AVX2":
        if FORBIDDEN_GFNI_MNEMONIC.match(ml):
            return f"GFNI leak '{ml}' in AVX2 TU"
        if FORBIDDEN_AVX512VL_MNEM.match(ml) or FORBIDDEN_AVX512_OPMASK_MNEM.match(ml):
            return f"AVX-512/AVX-512VL/opmask leak '{ml}' in AVX2 TU"
        if not allow_fma and FORBIDDEN_FMA_MNEM.match(ml):
            return f"FMA leak '{ml}' without -mfma in AVX2 TU"
        if FORBIDDEN_VNNI_MNEM.match(ml) or FORBIDDEN_F16C_MNEM.match(ml) or FORBIDDEN_SHA_MNEM.match(ml):
            return f"unconfigured VNNI/F16C/SHA leak '{ml}' in AVX2 TU"
        if "%zmm" in code or AVX512_OPMASK_RE.search(code):
            return f"AVX-512 %zmm/opmask leak '{code}' in AVX2 TU"
        if has_evex:
            return f"EVEX-encoded (AVX-512) instruction leak '{code}' ({hex_bytes}) in AVX2 TU"
        if FORBIDDEN_VPCLMUL_256_512_RE.match(code):
            return f"256/512-bit VPCLMULQDQ leak '{code}' in AVX2 TU"
        if FORBIDDEN_VAES_256_512_RE.match(code):
            return f"256/512-bit VAES leak '{code}' in AVX2 TU"
        if not allow_avx2_aesni and FORBIDDEN_AES_ANY_MNEM.match(ml):
            return f"AES-NI/VAES leak '{ml}' without -maes in AVX2 TU"
        return None

    if tier == "SSSE3_PURE":
        if FORBIDDEN_PCLMUL_ANY_MNEM.match(ml):
            return f"PCLMUL instruction '{ml}' forbidden in pure-SSSE3 sync TU"
        if FORBIDDEN_SSSE3_EXTRA_MNEM.match(ml):
            return f"non-SSSE3 instruction '{ml}' in SSSE3_PURE TU"
        if "%ymm" in code or "%zmm" in code or AVX512_OPMASK_RE.search(code):
            return f"AVX/AVX-512 register/opmask leak '{code}' in SSSE3_PURE TU"
        if has_vex or has_evex:
            return f"VEX/EVEX instruction leak '{code}' ({hex_bytes}) in SSSE3_PURE TU"
        return None

    if tier in ("SSSE3", "SSSE3_PCLMUL"):
        if FORBIDDEN_SSSE3_EXTRA_MNEM.match(ml):
            return f"non-SSSE3/PCLMUL instruction '{ml}' in {tier} TU"
        if "%ymm" in code or "%zmm" in code or AVX512_OPMASK_RE.search(code):
            return f"AVX/AVX-512 register/opmask leak '{code}' in {tier} TU"
        if has_vex or has_evex:
            return f"VEX/EVEX instruction leak '{code}' ({hex_bytes}) in {tier} TU"
        return None

    if tier == "HOST_BASELINE":
        # Non-library test executable glue (e.g. main() in test binaries)
        return None

    # BASELINE & SCALAR: strict -mno-mmx -mno-sse -mno-sse2 (0 XMM/MMX/YMM/ZMM/opmask/VEX/EVEX)
    if FORBIDDEN_BASELINE_MNEMONIC_X86.match(ml):
        return f"SIMD/ISA leak '{ml}' in {tier} TU"
    if X86_XMM_OR_MM_REG_RE.search(code):
        return f"SSE/MMX register leak '{code}' in {tier} TU"
    if "%ymm" in code or "%zmm" in code or AVX512_OPMASK_RE.search(code):
        return f"SIMD register/opmask leak '{code}' in {tier} TU"
    if has_vex or has_evex:
        return f"VEX/EVEX instruction leak '{code}' ({hex_bytes}) in {tier} TU"
    return None


def check_x86_tu_isa_rules(
    label: str,
    tu_name: str,
    mnemonics: Sequence[str],
    asm: str,
    fn_mnemonics: Dict[str, List[str]],
    parsed_funcs: Optional[Sequence[Tuple[str, Sequence[Tuple[int, str, str, str, str, str]]]]] = None,
    *,
    is_x86_64: bool = True,
    allow_avx2_aesni: bool = False,
    allow_avx512_aesni: bool = False,
    allow_avx512_vpclmul: bool = True,
    allow_avx512_cd: bool = True,
    allow_fma: bool = False,
    allow_avx512_vnni: bool = False,
    check_zmm_spills: bool = True,
    jtab_targets_by_fn_idx: Optional[Dict[int, Dict[int, Set[int]]]] = None,
) -> List[str]:
    errors: List[str] = []
    if not mnemonics:
        return [f"{label}: disassembly produced 0 instructions"]
    tier = classify_tu_tier(tu_name)

    if parsed_funcs is not None:
        for fn, insns in parsed_funcs:
            for ins in insns:
                reason = check_x86_single_insn(
                    tier,
                    ins[1],
                    ins[2],
                    ins[5],
                    is_x86_64=is_x86_64,
                    allow_avx2_aesni=allow_avx2_aesni,
                    allow_avx512_aesni=allow_avx512_aesni,
                    allow_avx512_vpclmul=allow_avx512_vpclmul,
                    allow_avx512_cd=allow_avx512_cd,
                    allow_fma=allow_fma,
                    allow_avx512_vnni=allow_avx512_vnni,
                )
                if reason is not None:
                    errors.append(f"{label}:{fn}: {reason}")
                    break
            if len(errors) >= 8:
                break
        if check_zmm_spills and tier in ("AVX512", "AVX512_GFNI"):
            for fn_sp, ln_sp in scan_avx512_hot_loop_zmm_spills(parsed_funcs, jtab_targets_by_fn_idx):
                errors.append(f"{label}: hot-loop ZMM stack spill in '{fn_sp}': '{ln_sp}'")
        if check_zmm_spills and tier in ("AVX2", "AVX2_GFNI", "AVX512", "AVX512_GFNI"):
            for fn_sp, ln_sp in scan_avx2_hot_loop_ymm_spills(parsed_funcs, jtab_targets_by_fn_idx):
                errors.append(f"{label}: hot-loop YMM stack spill in '{fn_sp}': '{ln_sp}'")
        if check_zmm_spills and tier in ("SSSE3_PURE", "SSSE3", "SSSE3_PCLMUL", "AVX2", "AVX2_GFNI", "AVX512", "AVX512_GFNI"):
            for fn_sp, ln_sp in scan_x86_hot_loop_xmm_spills(parsed_funcs, jtab_targets_by_fn_idx):
                errors.append(f"{label}: hot-loop XMM stack spill in '{fn_sp}': '{ln_sp}'")
    else:
        for line in asm.splitlines():
            toks = line.split()
            if not toks:
                continue
            reason = check_x86_single_insn(
                tier,
                toks[0],
                line,
                "",
                is_x86_64=is_x86_64,
                allow_avx2_aesni=allow_avx2_aesni,
                allow_avx512_aesni=allow_avx512_aesni,
                allow_avx512_vpclmul=allow_avx512_vpclmul,
                allow_avx512_cd=allow_avx512_cd,
                allow_fma=allow_fma,
                allow_avx512_vnni=allow_avx512_vnni,
            )
            if reason is not None:
                errors.append(f"{label}: {reason}")
                break

    if tier in ("AVX512_GFNI", "AVX2_GFNI") and fn_mnemonics:
        errors.extend(audit_pure_binary_gfni(label, fn_mnemonics))
    return errors


def _arm64_ops_without_pc_target(raw_m: str, base_m: str, ops: str) -> str:
    """Strip unprefixed hex PC-relative target addresses on ARM64 branch/address/literal-load
    instructions so hex targets like 'b28' or 'd18' are not misclassified as SIMD registers."""
    if base_m in ("b", "bl", "bc") or raw_m.startswith(("b.", "bc.")) or base_m in ("adr", "adrp"):
        return ""
    if base_m in ("cbz", "cbnz", "tbz", "tbnz") and "," in ops:
        return ops.rsplit(",", 1)[0]
    if base_m in ("ldr", "ldrsw", "prfm") and "," in ops and "[" not in ops.split(",", 1)[1]:
        return ops.split(",", 1)[0]
    return ops


def check_arm64_single_insn(
    raw_line: str,
    *,
    allow_crypto_pmull_aes: bool = False,
    allow_sha3_eor3: bool = False,
    check_q_spills: bool = True,
    forbid_all_simd: bool = False,
) -> Optional[str]:
    line = re.sub(r"\s*<.*>\s*$", "", raw_line.lower()).strip()
    if not line:
        return None
    toks = line.split(None, 1)
    if not toks:
        return None
    raw_m = toks[0]
    base_m = raw_m if (raw_m in ("(bad)", "<unknown>") or raw_m.startswith(".")) else raw_m.split(".")[0]
    ops = toks[1] if len(toks) > 1 else ""

    if base_m in ("(bad)", "<unknown>", "udf") or base_m.startswith(
        (".inst", ".word", ".byte", ".short", ".long", ".quad", ".2byte", ".4byte", ".8byte")
    ):
        return f"invalid/undefined ARM64 instruction '{raw_m}'"
    if FORBIDDEN_ARM_COMMON_MNEMONIC.match(base_m):
        if not (allow_sha3_eor3 and allow_crypto_pmull_aes and base_m in ("eor3", "rax1", "xar", "bcax")):
            return f"forbidden post-ARMv8.0-A instruction '{base_m}'"
    if not allow_crypto_pmull_aes and ARM_AES_CRYPTO_MNEMONIC.match(base_m):
        return f"forbidden Crypto AES instruction '{base_m}' in baseline ARMv8.0-A TU"

    ops_reg = _arm64_ops_without_pc_target(raw_m, base_m, ops)
    if forbid_all_simd and ARM_SIMD_FP_REG_RE.search(ops_reg):
        return f"forbidden SIMD/FP register in -mgeneral-regs-only ARM64 baseline TU: '{raw_line}'"

    if not allow_crypto_pmull_aes and base_m in ("pmull", "pmull2"):
        if "." in raw_m:
            if not raw_m.endswith(".8h"):
                return f"forbidden 64-bit Crypto PMULL (Mach-O): '{raw_line}'"
        else:
            expected_src = ".8b" if base_m == "pmull" else ".16b"
            op_parts = [p.strip() for p in ops.split(",")]
            if (
                len(op_parts) != 3
                or not op_parts[0].endswith(".8h")
                or not op_parts[1].endswith(expected_src)
                or not op_parts[2].endswith(expected_src)
            ):
                return f"forbidden 64-bit Crypto PMULL (.1q/.2d): '{raw_line}'"

    if ARM_FP16_MNEM_RE.match(base_m) and (
        ARM_FP16_OPERAND_RE.search(ops_reg) or raw_m.endswith((".4h", ".8h"))
    ):
        return f"forbidden FP16 instruction: '{raw_line}'"
    if FORBIDDEN_ARM_SVE_REG_RE.search(ops_reg):
        return f"forbidden SVE/SME register leak: '{raw_line}'"
    if check_q_spills and ARM_Q_STACK_SPILL_RE.match(line):
        return f"128-bit NEON q-register stack spill detected: '{raw_line}'"
    return None



ARM_ADD_SUB_IMM_ALIAS_RE = re.compile(
    r"^(add|sub)\s+(x[0-9]+|sp),\s*(sp|x29|fp|x[0-9]+),\s*#(0x[0-9a-f]+|\d+)(?:,\s*lsl\s*#(0x[0-9a-f]+|\d+))?$"
)
ARM_MOV_ALIAS_RE = re.compile(r"^mov\s+(x[0-9]+),\s*(sp|x29|fp|x[0-9]+)$")
ARM_BRANCH_REL_RE = re.compile(
    r"^(?:b(?:\.[a-z]+)?|bc(?:\.[a-z]+)?|cbn?z|tbn?z)\s+(?:[wx][0-9]+,\s*(?:#[0-9xa-f]+,\s*)?)?(?:0x)?([0-9a-f]+)(?:\s+<|$)"
)
ARM_BL_TARGET_RE = re.compile(r"^[Bb][Ll]\s+(?:0x)?[0-9a-fA-F]+\s+<([^+>]+)(?:\+0x[0-9a-fA-F]+)?>$")
ARM_Q_SINGLE_ALIAS_RE = re.compile(
    r"^(str|stur|ldr|ldur)\s+q[0-9]+,\s*\[([a-z0-9]+)(?:,\s*#(-?0x[0-9a-f]+|-?\d+))?\]$"
)
ARM_Q_PAIR_ALIAS_RE = re.compile(
    r"^(stp|stnp|ldp|ldnp)\s+q[0-9]+,\s*q[0-9]+,\s*\[([a-z0-9]+)(?:,\s*#(-?0x[0-9a-f]+|-?\d+))?\]$"
)


def scan_arm64_stack_alias_q_spills(raw_dis_text: str) -> Tuple[List[Tuple[str, str]], int]:
    """Audit ARM64 functions & transitive intra-TU loop-called helpers for 128-bit Q-register
    allocator spills through stack-derived GPR pointer aliases (`add xN, sp/x29, #imm`), while
    classifying explicit multi-element C++ local arrays / post-indexed / GPR-bridged buffers separately."""
    arm_hdr_re = re.compile(r"^(?:[0-9a-fA-F]+\s+)?<(.+)>:\s*$|^(_[A-Za-z0-9_.$]+):\s*$")
    arm_ins_re = re.compile(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{8}|(?:[0-9a-fA-F]{2}\s+){3}[0-9a-fA-F]{2})\s+(.*)$")

    funcs: List[Tuple[str, List[Tuple[int, str, str, str]]]] = []
    cur_fn: Optional[str] = None
    cur_ins: List[Tuple[int, str, str, str]] = []
    for rline in raw_dis_text.splitlines():
        sline = rline.strip()
        mh = arm_hdr_re.match(sline)
        if mh and "\t" not in rline:
            if cur_fn is not None:
                funcs.append((cur_fn, cur_ins))
            cur_fn = mh.group(1) or mh.group(2) or "<unknown>"
            cur_ins = []
            continue
        mi = arm_ins_re.match(rline)
        if mi and cur_fn is not None:
            addr = int(mi.group(1), 16)
            raw_body = mi.group(2).strip()
            clean = re.split(r"\s*(?://|;|@)\s*", raw_body, maxsplit=1)[0].strip()
            norm = " ".join(clean.lower().split())
            cur_ins.append((addr, norm, raw_body, sline))
    if cur_fn is not None:
        funcs.append((cur_fn, cur_ins))

    fn_map = {fn: ins for fn, ins in funcs}
    addr_counts: Dict[int, int] = {}
    for _fn, ins in funcs:
        if ins:
            addr_counts[ins[0][0]] = addr_counts.get(ins[0][0], 0) + 1
    addr_to_fn = {ins[0][0]: fn for fn, ins in funcs if ins and addr_counts.get(ins[0][0], 0) == 1}

    def find_arm_loops(ins_list: Sequence[Tuple[int, str, str, str]]) -> List[FrozenSet[int]]:
        n = len(ins_list)
        if n == 0:
            return []
        a2i = {ins[0]: i for i, ins in enumerate(ins_list)}
        succs: List[List[int]] = [[] for _ in range(n)]
        preds: List[List[int]] = [[] for _ in range(n)]
        backs: List[Tuple[int, int]] = []
        for i, (_a, norm, raw_b, _orig) in enumerate(ins_list):
            mn = norm.split()[0] if norm else ""
            uncond = False
            mb = ARM_BRANCH_REL_RE.match(raw_b.lower())
            if mb:
                ti = a2i.get(int(mb.group(1), 16))
                if ti is not None:
                    succs[i].append(ti)
                    preds[ti].append(i)
                    if mn == "b":
                        uncond = True
                    if ti <= i:
                        backs.append((ti, i))
            if mn not in ("ret", "udf", "brk") and not uncond and (i + 1) < n:
                succs[i].append(i + 1)
                preds[i + 1].append(i)
        by_hdr: Dict[int, Set[int]] = {}
        for hdr, tail in backs:
            bwd: Set[int] = {hdr, tail}
            st = [tail] if tail != hdr else []
            while st:
                u = st.pop()
                for pr in preds[u]:
                    if pr not in bwd:
                        bwd.add(pr)
                        st.append(pr)
            fwd: Set[int] = {hdr}
            st = [hdr]
            while st:
                u = st.pop()
                for nx in succs[u]:
                    if nx in bwd and nx not in fwd:
                        fwd.add(nx)
                        st.append(nx)
            if tail in fwd:
                by_hdr.setdefault(hdr, set()).update(fwd)
        return [frozenset(v) for _, v in sorted(by_hdr.items())]

    loops_by_fn: Dict[str, List[FrozenSet[int]]] = {fn: find_arm_loops(ins) for fn, ins in funcs}
    all_calls: Dict[str, Set[str]] = {fn: set() for fn, _ in funcs}
    seed_callees: Set[str] = set()
    for fn, ins in funcs:
        in_lp: Set[int] = set().union(*loops_by_fn[fn]) if loops_by_fn[fn] else set()
        for idx, (_a, _norm, raw_b, _orig) in enumerate(ins):
            resolved_tgt: Optional[str] = None
            mbl = ARM_BL_TARGET_RE.match(raw_b)
            if mbl:
                raw_sym = re.sub(r"\+0x[0-9a-fA-F]+$", "", mbl.group(1).strip())
                if raw_sym in fn_map:
                    resolved_tgt = raw_sym
            if resolved_tgt is None:
                m_addr = re.match(r"^[Bb][Ll]\s+(?:0x)?([0-9a-fA-F]+)\b", raw_b)
                if m_addr:
                    resolved_tgt = addr_to_fn.get(int(m_addr.group(1), 16))
            if resolved_tgt is not None and resolved_tgt != fn:
                all_calls[fn].add(resolved_tgt)
                if idx in in_lp:
                    seed_callees.add(resolved_tgt)
    loop_callees: Set[str] = set(seed_callees)
    st_c = list(seed_callees)
    while st_c:
        u = st_c.pop()
        for v in all_calls.get(u, ()):
            if v not in loop_callees:
                loop_callees.add(v)
                st_c.append(v)

    def _arm64_scalar_reg_width(reg_tok: str) -> int:
        rtk = reg_tok.strip().lower()
        if rtk.startswith("q") and rtk[1:].isdigit():
            return 16
        if rtk in ("xzr", "sp") or ((rtk.startswith("x") or rtk.startswith("d")) and rtk[1:].isdigit()):
            return 8
        if rtk == "wzr" or ((rtk.startswith("w") or rtk.startswith("s")) and rtk[1:].isdigit()):
            return 4
        if rtk.startswith("h") and rtk[1:].isdigit():
            return 2
        if rtk.startswith("b") and rtk[1:].isdigit():
            return 1
        return 8

    def _arm64_mem_transfer_width(norm_ins: str) -> int:
        # R5-P1-03: Parse strictly before '[' so base/index address registers (e.g. x8 in [x8, #0xf8]) are NEVER counted!
        pre_mem = norm_ins.split("[", 1)[0].strip()
        if not pre_mem:
            return 8
        parts = pre_mem.split(None, 1)
        mn0 = parts[0]
        ops_str = parts[1].strip() if len(parts) > 1 else ""
        if mn0 == "ldpsw":
            return 8
        if mn0 in ("ldp", "stp", "ldnp", "stnp"):
            dregs = [p.strip() for p in ops_str.split(",") if p.strip()]
            if len(dregs) >= 2:
                return _arm64_scalar_reg_width(dregs[0]) + _arm64_scalar_reg_width(dregs[1])
            return 8
        mn_base, _mn_dot, mn_arr = mn0.lower().partition(".")
        if mn_base in ("ld1r", "ld2r", "ld3r", "ld4r"):
            # R6-P1-04 & R7-P1-04: Replicate loads transfer 1 scalar element per structure register
            # on BOTH ELF (`ld1r {v4.4s}`) and Mach-O (`ld1r.4s { v4 }`)!
            elem_bytes = {"b": 1, "h": 2, "s": 4, "d": 8, "q": 16}
            if mn_arr in ("16b", "8b", "8h", "4h", "4s", "2s", "2d", "1d", "1q", "b", "h", "s", "d", "q"):
                spec = mn_arr
            else:
                arrs = re.findall(r"\bv[0-9]+\.(16b|8b|8h|4h|4s|2s|2d|1d|1q|b|h|s|d|q)\b", pre_mem.lower())
                spec = arrs[0] if arrs else "4s"
            return int(mn_base[2]) * elem_bytes[spec[-1]]
        if mn_base in ("ld1", "st1", "ld2", "st2", "ld3", "st3", "ld4", "st4"):
            arr_bytes = {
                "16b": 16, "8h": 16, "4s": 16, "2d": 16, "1q": 16, "q": 16,
                "8b": 8, "4h": 8, "2s": 8, "1d": 8, "d": 8,
                "s": 4, "h": 2, "b": 1,
            }
            if mn_arr in arr_bytes:
                m_br = re.search(r"\{([^}]*)\}", pre_mem.lower())
                reg_body = m_br.group(1) if m_br else pre_mem.lower()
                m_mrng = re.search(r"\bv([0-9]+)(?:\.[0-9a-z]+)?\s*-\s*v([0-9]+)\b", reg_body)
                if m_mrng:
                    cnt = ((int(m_mrng.group(2)) - int(m_mrng.group(1))) % 32) + 1
                else:
                    cnt = max(1, len(re.findall(r"\bv[0-9]+\b", reg_body)))
                return cnt * arr_bytes[mn_arr]
            m_rng = re.search(
                r"\bv([0-9]+)\.(16b|8b|8h|4h|4s|2s|2d|1d|1q|b|h|s|d)\s*-\s*v([0-9]+)\.(16b|8b|8h|4h|4s|2s|2d|1d|1q|b|h|s|d)\b",
                pre_mem.lower(),
            )
            if m_rng:
                r_lo, spec, r_hi = int(m_rng.group(1)), m_rng.group(2), int(m_rng.group(3))
                cnt = ((r_hi - r_lo) % 32) + 1
                return cnt * arr_bytes[spec]
            arrs = re.findall(r"\bv[0-9]+\.(16b|8b|8h|4h|4s|2s|2d|1d|1q|b|h|s|d)\b", pre_mem.lower())
            if arrs:
                return sum(arr_bytes[a] for a in arrs)
            return 16
        if mn0 in ("ldrb", "ldrsb", "ldarb", "ldurb", "ldursb", "ldtrb", "ldtrsb", "strb", "stlrb", "sturb", "sttrb"):
            return 1
        if mn0 in ("ldrh", "ldrsh", "ldarh", "ldurh", "ldursh", "ldtrh", "ldtrsh", "strh", "stlrh", "sturh", "sttrh"):
            return 2
        if mn0 in ("ldrsw", "ldursw", "ldtrsw"):
            return 4
        dregs = [p.strip() for p in ops_str.split(",") if p.strip()]
        if dregs:
            return _arm64_scalar_reg_width(dregs[0])
        return 8

    def _step_arm64_reg_off(
        cur_in: Dict[str, Tuple[str, int, int]],
        norm_ins: str,
    ) -> Dict[str, Tuple[str, int, int]]:
        cur = dict(cur_in)
        ma = ARM_ADD_SUB_IMM_ALIAS_RE.match(norm_ins)
        if ma:
            op, dst, src, imm_s, sh_s = ma.groups()
            imm = int(imm_s, 0) << (int(sh_s, 0) if sh_s else 0)
            if dst != "sp":
                if src in cur:
                    rtag, cur_off, anc = cur[src]
                    noff = cur_off + (imm if op == "add" else -imm)
                    nanc = noff if src in ("sp", "x29", "fp") else anc
                    cur[dst] = (rtag, noff, nanc)
                else:
                    cur.pop(dst, None)
            return cur
        mm = ARM_MOV_ALIAS_RE.match(norm_ins)
        if mm:
            dst, src = mm.groups()
            if src in cur:
                cur[dst] = cur[src]
            else:
                cur.pop(dst, None)
            return cur
        m_post = re.search(r"\[(x[0-9]+)\],\s*([^,\s]+)$", norm_ins)
        if m_post:
            breg, post_op = m_post.group(1), m_post.group(2).strip()
            m_pimm = re.match(r"^#(-?0x[0-9a-f]+|-?\d+)$", post_op)
            if breg in cur and m_pimm:
                rt, boff, anc = cur[breg]
                cur[breg] = (rt, boff + int(m_pimm.group(1), 0), anc)
            else:
                cur.pop(breg, None)
        else:
            m_pre = re.search(r"\[(x[0-9]+),\s*#(-?0x[0-9a-f]+|-?\d+)\]!$", norm_ins)
            if m_pre:
                breg, pimm_s = m_pre.group(1), m_pre.group(2)
                if breg in cur:
                    rt, boff, anc = cur[breg]
                    cur[breg] = (rt, boff + int(pimm_s, 0), anc)
                else:
                    cur.pop(breg, None)
        toks = norm_ins.split(None, 1)
        if len(toks) == 2 and toks[0] in ("bl", "blr"):
            for cs in [f"x{i}" for i in range(18)]:
                cur.pop(cs, None)
        elif len(toks) == 2 and not toks[0].startswith(("str", "stp", "stur", "stnp", "stlr", "sttr", "st1", "st2", "st3", "st4")) and toks[0] not in ("cmp", "cmn", "tst", "cbz", "cbnz", "tbz", "tbnz"):
            pre_b = toks[1].split("[", 1)[0]
            ops = [p.strip() for p in pre_b.split(",") if p.strip()]
            if ops:
                clob_ops = ops[:2] if toks[0] in ("ldp", "ldnp", "ldpsw") else ops[:1]
                for op0 in clob_ops:
                    if op0.startswith("w") and op0[1:].isdigit():
                        cur.pop("x" + op0[1:], None)
                    elif op0.startswith("x") and op0[1:].isdigit():
                        cur.pop(op0, None)
        return cur

    def _compute_arm64_reg_off_at_insns(
        ins_list: Sequence[Tuple[int, str, str, str]]
    ) -> List[Dict[str, Tuple[str, int, int]]]:
        n = len(ins_list)
        if n == 0:
            return []
        a2i = {ins[0]: i for i, ins in enumerate(ins_list)}
        succs: List[List[int]] = [[] for _ in range(n)]
        for i, (_a, norm_i, _rb, _or) in enumerate(ins_list):
            uncond = False
            mbr = ARM_BRANCH_REL_RE.match(norm_i)
            if mbr:
                ti = a2i.get(int(mbr.group(1), 16))
                if ti is not None:
                    succs[i].append(ti)
                if norm_i.startswith("b ") or norm_i.startswith("b\t"):
                    uncond = True
            elif norm_i == "ret" or norm_i.startswith(("ret ", "br ")):
                uncond = True
            if not uncond and (i + 1) < n:
                succs[i].append(i + 1)
        init_map: Dict[str, Tuple[str, int, int]] = {"sp": ("sp", 0, 0), "x29": ("fp", 0, 0), "fp": ("fp", 0, 0)}
        in_maps: List[Optional[Dict[str, Tuple[str, int, int]]]] = [None] * n
        in_maps[0] = dict(init_map)
        wl = [0]
        while wl:
            u = wl.pop()
            cin = in_maps[u]
            if cin is None:
                continue
            cout = _step_arm64_reg_off(cin, ins_list[u][1])
            for v in succs[u]:
                pv = in_maps[v]
                if pv is None:
                    in_maps[v] = dict(cout)
                    wl.append(v)
                else:
                    merged = {k: val for k, val in pv.items() if cout.get(k) == val}
                    if merged != pv:
                        in_maps[v] = merged
                        wl.append(v)
        return [dict(m) if m is not None else {} for m in in_maps]

    spills: List[Tuple[str, str]] = []
    explicit_scratch_ops = 0
    for fn, ins in funcs:
        if not ins or ARM_ELF_MAPPING_SYM_RE.match(fn):
            continue
        reg_off_at = _compute_arm64_reg_off_at_insns(ins)
        # Track per-(root, base_anchor) contiguous 16B-adjacent array spans & proven scratch byte intervals (R5-P1-03)
        store_by_slot: Dict[Tuple[str, int], List[Tuple[int, int, str]]] = {}
        load_by_slot: Dict[Tuple[str, int], List[Tuple[int, int, str]]] = {}
        slots_by_anchor: Dict[Tuple[str, int], Set[int]] = {}
        gpr_or_struct_ranges: List[Tuple[str, int, int]] = []

        for idx, (_a, norm, _raw_b, orig) in enumerate(ins):
            reg_off = reg_off_at[idx]
            if ARM_ADD_SUB_IMM_ALIAS_RE.match(norm) or ARM_MOV_ALIAS_RE.match(norm):
                continue

            # Post-indexed `[xBase], #imm` / `[xBase], xIdx` -> record ONLY the proven accessed byte span `[boff, boff + width)`!
            m_post = re.search(r"\[(x[0-9]+)\],\s*([^,\s]+)$", norm)
            if m_post:
                breg = m_post.group(1)
                if breg not in ("sp", "x29", "fp") and breg in reg_off:
                    rt, boff, _anc = reg_off[breg]
                    width = _arm64_mem_transfer_width(norm)
                    gpr_or_struct_ranges.append((rt, boff, boff + width))
                    explicit_scratch_ops += 1
                continue

            # Pre-indexed `[xBase, #imm]!` -> record ONLY the proven accessed byte span `[boff + imm, boff + imm + width)`!
            m_pre = re.search(r"\[(x[0-9]+),\s*#(-?0x[0-9a-f]+|-?\d+)\]!$", norm)
            if m_pre:
                breg, pimm_s = m_pre.group(1), m_pre.group(2)
                if breg not in ("sp", "x29", "fp") and breg in reg_off:
                    rt, boff, _anc = reg_off[breg]
                    acc_off = boff + int(pimm_s, 0)
                    width = _arm64_mem_transfer_width(norm)
                    gpr_or_struct_ranges.append((rt, acc_off, acc_off + width))
                    explicit_scratch_ops += 1
                continue

            mq1 = ARM_Q_SINGLE_ALIAS_RE.match(norm)
            if mq1:
                mn, base, disp_s = mq1.groups()
                if base not in ("sp", "x29", "fp") and base in reg_off:
                    rt, boff, anc = reg_off[base]
                    off = boff + (int(disp_s, 0) if disp_s else 0)
                    slots_by_anchor.setdefault((rt, anc), set()).add(off)
                    tgt_d = store_by_slot if mn.startswith("st") else load_by_slot
                    tgt_d.setdefault((rt, off), []).append((idx, anc, orig))
                continue

            mqp = ARM_Q_PAIR_ALIAS_RE.match(norm)
            if mqp:
                mn, base, disp_s = mqp.groups()
                if base not in ("sp", "x29", "fp") and base in reg_off:
                    rt, boff, anc = reg_off[base]
                    off = boff + (int(disp_s, 0) if disp_s else 0)
                    slots_by_anchor.setdefault((rt, anc), set()).update((off, off + 16))
                    tgt_d = store_by_slot if mn.startswith("st") else load_by_slot
                    tgt_d.setdefault((rt, off), []).append((idx, anc, orig))
                    tgt_d.setdefault((rt, off + 16), []).append((idx, anc, orig))
                continue

            # R5-P1-03: Constrain constant-offset GPR / scalar FP / NEON-struct exemptions strictly to proven byte spans!
            m_mem_op = re.search(r"\[(x[0-9]+)(?:,\s*([^\]]+))?\]", norm)
            if m_mem_op and m_mem_op.group(1) in reg_off and m_mem_op.group(1) not in ("sp", "x29", "fp"):
                rt, boff, _anc = reg_off[m_mem_op.group(1)]
                disp_part = (m_mem_op.group(2) or "").strip()
                m_imm = re.match(r"^#(-?0x[0-9a-f]+|-?\d+)$", disp_part) if disp_part else None
                if disp_part == "" or m_imm is not None:
                    acc_off = boff + (int(m_imm.group(1), 0) if m_imm else 0)
                    width = _arm64_mem_transfer_width(norm)
                    gpr_or_struct_ranges.append((rt, acc_off, acc_off + width))
                    explicit_scratch_ops += 1

        fn_loops = loops_by_fn[fn]
        regions: List[FrozenSet[int]] = list(fn_loops)
        if fn in loop_callees:
            regions.append(frozenset(range(len(ins))))
        if not regions:
            continue

        seen_idx: Set[int] = set()
        for sk in sorted(set(store_by_slot) & set(load_by_slot)):
            rt, off = sk
            st_entries = store_by_slot[sk]
            ld_entries = load_by_slot[sk]
            anc = st_entries[0][1]
            s_offs = slots_by_anchor.get((rt, anc), set())
            overlaps_gpr_or_struct = any(
                (r2 == rt and lo < off + 16 and off < hi) for (r2, lo, hi) in gpr_or_struct_ranges
            )
            if ((off - 16) in s_offs or (off + 16) in s_offs) or overlaps_gpr_or_struct:
                explicit_scratch_ops += len(st_entries) + len(ld_entries)
                continue
            for lp in regions:
                in_lp_lds = [e for e in ld_entries if e[0] in lp]
                in_lp_sts = [e for e in st_entries if e[0] in lp]
                if in_lp_lds and (lp in fn_loops or in_lp_sts):
                    for e in in_lp_sts + in_lp_lds:
                        if e[0] not in seen_idx:
                            seen_idx.add(e[0])
                            spills.append((fn, e[2]))
    return spills, explicit_scratch_ops


def check_arm64_disassembly_rules(
    label: str,
    mnemonics: Sequence[str],
    asm: str,
    *,
    allow_crypto_pmull_aes: bool = False,
    allow_sha3_eor3: bool = False,
    allow_sha3_per_symbol: bool = False,
    fn_mnemonics: Optional[Dict[str, List[str]]] = None,
    check_q_spills: bool = True,
    forbid_all_simd: bool = False,
    raw_dis_text: str = "",
) -> List[str]:
    """Audit ARM64 disassembly for strict baseline ARMv8.0-A (NEON or -mgeneral-regs-only),
    runtime-gated FEAT_PMULL + FEAT_AES, or per-symbol FEAT_SHA3 (`eor3`), plus 0 Q-spills."""
    errors: List[str] = []
    if not mnemonics:
        return [f"{label}: disassembly produced 0 instructions"]

    eff_fn_mnems: Optional[Dict[str, List[str]]] = fn_mnemonics
    if allow_sha3_per_symbol and eff_fn_mnems is None and raw_dis_text:
        _, _, parsed_fn_m = parse_disassembly_text(raw_dis_text)
        if parsed_fn_m:
            eff_fn_mnems = parsed_fn_m

    per_sym_verified = False
    if allow_sha3_per_symbol and allow_crypto_pmull_aes and eff_fn_mnems:
        per_sym_verified = True
        for fn_nm, fn_ms in eff_fn_mnems.items():
            if not is_neon_sha3_symbol(fn_nm):
                for fm in fn_ms:
                    if fm.lower() in ("eor3", "rax1", "xar", "bcax"):
                        errors.append(
                            f"{label}:{fn_nm}: forbidden FEAT_SHA3 instruction '{fm.lower()}' in non-NEON_SHA3 symbol"
                        )
                        break

    eff_allow_eor3 = bool(allow_crypto_pmull_aes and (allow_sha3_eor3 or per_sym_verified))

    for m in mnemonics:
        ml = m.lower()
        if ml in ("(bad)", "<unknown>", "udf") or ml.startswith(
            (".inst", ".word", ".byte", ".short", ".long", ".quad", ".2byte", ".4byte", ".8byte")
        ):
            errors.append(f"{label}: invalid/undefined ARM64 instruction '{m}'")
            break
        if FORBIDDEN_ARM_COMMON_MNEMONIC.match(ml):
            if not (eff_allow_eor3 and ml in ("eor3", "rax1", "xar", "bcax")):
                errors.append(f"{label}: forbidden post-ARMv8.0-A instruction '{m}'")
                break
        if not allow_crypto_pmull_aes and ARM_AES_CRYPTO_MNEMONIC.match(ml):
            errors.append(f"{label}: forbidden Crypto AES instruction '{m}' in baseline ARMv8.0-A TU")
            break

    if errors:
        return errors

    def _arm64_fn_uses_x29_as_non_fp_gpr(clean_insns: Sequence[str]) -> bool:
        sets_fp_from_sp = False
        defs_x29_non_sp = False
        fp_from_sp_re = re.compile(r"^(?:mov|add|sub)\s+(?:x29|fp),\s*sp\b")
        gpr_def_x29_re = re.compile(r"^(?:mov\s+(?:x29|fp),\s*(x(?:[0-9]|[12][0-8]|30))\b|(?:add|sub)\s+(?:x29|fp),\s*(x(?:[0-9]|[12][0-8]|30))\b)")
        for ci in clean_insns:
            if fp_from_sp_re.match(ci):
                sets_fp_from_sp = True
                break
            if gpr_def_x29_re.match(ci):
                defs_x29_non_sp = True
        return (not sets_fp_from_sp) and defs_x29_non_sp

    arm_sp_only_spill_re = re.compile(
        r"^(?:(?:str|stp|stnp|stur|ldr|ldp|ldnp|ldur)\s+q[0-9]+\b|"
        r"(?:st|ld)[1-4](?:\.[0-9]*[bhsdq])?\s+\{\s*v[0-9]+).*\[sp\b"
    )
    single_fn_x29_gpr = False
    if check_q_spills and not raw_dis_text:
        cleaned_single = [
            re.split(r"\s*(?://|;|@)\s*", re.sub(r"\s*<.*>\s*$", "", ln.lower()).strip(), maxsplit=1)[0].strip()
            for ln in asm.splitlines()
            if ln.strip()
        ]
        single_fn_x29_gpr = _arm64_fn_uses_x29_as_non_fp_gpr(cleaned_single)

    for raw_line in asm.splitlines():
        reason = check_arm64_single_insn(
            raw_line,
            allow_crypto_pmull_aes=allow_crypto_pmull_aes,
            allow_sha3_eor3=eff_allow_eor3,
            check_q_spills=(check_q_spills and not raw_dis_text and not single_fn_x29_gpr),
            forbid_all_simd=forbid_all_simd,
        )
        if reason is None and check_q_spills and not raw_dis_text and single_fn_x29_gpr:
            cl_single = re.split(r"\s*(?://|;|@)\s*", re.sub(r"\s*<.*>\s*$", "", raw_line.lower()).strip(), maxsplit=1)[0].strip()
            if arm_sp_only_spill_re.match(cl_single):
                reason = f"128-bit NEON q-register stack spill detected: '{raw_line}'"
        if reason is not None:
            errors.append(f"{label}: {reason}")
            break

    if check_q_spills and raw_dis_text:
        cur_arm_fn = "<unknown>"
        arm_hdr_re = re.compile(r"^(?:[0-9a-fA-F]+\s+)?<(.+)>:\s*$|^(_[A-Za-z0-9_.$]+):\s*$")
        arm_ins_re = re.compile(r"^\s*[0-9a-fA-F]+:\s+(?:[0-9a-fA-F]{8}|(?:[0-9a-fA-F]{2}\s+){3}[0-9a-fA-F]{2})\s+(.*)$")
        fn_blocks: List[Tuple[str, List[Tuple[str, str]]]] = []
        cur_entries: List[Tuple[str, str]] = []
        for rline in raw_dis_text.splitlines():
            sline = rline.strip()
            m_hdr = arm_hdr_re.match(sline)
            if m_hdr:
                if cur_entries:
                    fn_blocks.append((cur_arm_fn, cur_entries))
                    cur_entries = []
                cur_arm_fn = m_hdr.group(1) or m_hdr.group(2) or "<unknown>"
                continue
            m_ins = arm_ins_re.match(rline)
            cand = m_ins.group(1).strip() if m_ins else sline
            cand_clean = re.split(r"\s*(?://|;|@)\s*", cand, maxsplit=1)[0].strip().lower()
            if cand_clean:
                cur_entries.append((sline, cand_clean))
        if cur_entries:
            fn_blocks.append((cur_arm_fn, cur_entries))
        for fn_nm_q, entries_q in fn_blocks:
            x29_is_gpr = _arm64_fn_uses_x29_as_non_fp_gpr([c for _, c in entries_q])
            spill_re = arm_sp_only_spill_re if x29_is_gpr else ARM_Q_STACK_SPILL_RE
            for sline_q, cand_q in entries_q:
                if spill_re.match(cand_q):
                    errors.append(f"{label}:{fn_nm_q}: 128-bit NEON q-register stack spill detected: '{sline_q}'")
        alias_spills, _ = scan_arm64_stack_alias_q_spills(raw_dis_text)
        for fn_sp, ln_sp in alias_spills:
            errors.append(f"{label}:{fn_sp}: stack-alias 128-bit NEON q-register spill detected: '{ln_sp}'")
    return errors


WASM_RELAXED_OP_RE = re.compile(r"(?:\.relaxed_|_relaxed$)")
WASM_FORBIDDEN_FLOAT_OP_RE = re.compile(
    r"^(?:f32\.|f64\.|f32x4\.|f64x2\.|"
    r"i(?:32|64)\.trunc_(?:sat_)?f(?:32|64)_[su]|"
    r"i(?:32|64)\.reinterpret_f(?:32|64)|"
    r"(?:i32x4|i64x2)\.trunc_sat_f(?:32x4|64x2)_[su])"
)
WASM_FORBIDDEN_ATOMIC_OP_RE = re.compile(r"^(?:memory\.atomic\.|atomic\.fence$|i(?:32|64)\.atomic\.)")
WASM_FORBIDDEN_EH_OP_RE = re.compile(r"^(?:try|try_table|catch|catch_all|throw|throw_ref|rethrow|delegate)$")

WASM_RELAXED_FD_SUBOPS: Dict[int, str] = {
    0x100: "i8x16.relaxed_swizzle",
    0x101: "i32x4.relaxed_trunc_f32x4_s",
    0x102: "i32x4.relaxed_trunc_f32x4_u",
    0x103: "i32x4.relaxed_trunc_f64x2_s_zero",
    0x104: "i32x4.relaxed_trunc_f64x2_u_zero",
    0x105: "f32x4.relaxed_madd",
    0x106: "f32x4.relaxed_nmadd",
    0x107: "f64x2.relaxed_madd",
    0x108: "f64x2.relaxed_nmadd",
    0x109: "i8x16.relaxed_laneselect",
    0x10A: "i16x8.relaxed_laneselect",
    0x10B: "i32x4.relaxed_laneselect",
    0x10C: "i64x2.relaxed_laneselect",
    0x10D: "f32x4.relaxed_min",
    0x10E: "f32x4.relaxed_max",
    0x10F: "f64x2.relaxed_min",
    0x110: "f64x2.relaxed_max",
    0x111: "i16x8.relaxed_q15mulr_s",
    0x112: "i16x8.relaxed_dot_i8x16_i7x16_s",
    0x113: "i32x4.relaxed_dot_i8x16_i7x16_add_s",
}


def _wasm_uleb(buf: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    return val, pos


def parse_wasm_disassembly(text: str) -> Tuple[List[str], int, List[str], List[str]]:
    ops: List[str] = []
    simd_count = 0
    relaxed_ops: List[str] = []
    forbidden_ops: List[str] = []
    wasm_insn_re = re.compile(
        r"^\s*[0-9a-fA-F]+:\s+([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)\s+(<unknown>|[a-z][a-z0-9_.]*)"
    )
    for raw in text.splitlines():
        m = wasm_insn_re.match(raw)
        if not m:
            continue
        hex_bytes = m.group(1).strip().lower().split()
        op = m.group(2).lower()
        if op == "f32.select" and hex_bytes and hex_bytes[0] == "1b":
            op = "select"
        elif op == "<unknown>" and hex_bytes:
            b_arr = bytes(int(h, 16) for h in hex_bytes)
            if b_arr[0] == 0xFD and len(b_arr) >= 2:
                subop, _ = _wasm_uleb(b_arr, 1)
                op = WASM_RELAXED_FD_SUBOPS.get(subop, f"v128.unknown_0x{subop:x}")
            elif b_arr[0] == 0xFE:
                op = "memory.atomic.unknown"
        ops.append(op)
        if WASM_RELAXED_OP_RE.search(op):
            relaxed_ops.append(op)
        if (
            op == "<unknown>"
            or "unknown" in op
            or "relaxed_trunc_f" in op
            or WASM_FORBIDDEN_FLOAT_OP_RE.match(op)
            or WASM_FORBIDDEN_ATOMIC_OP_RE.match(op)
            or WASM_FORBIDDEN_EH_OP_RE.match(op)
        ):
            forbidden_ops.append(op)
        if WASM_SIMD128_OP_RE.match(op):
            simd_count += 1
    return ops, simd_count, relaxed_ops, forbidden_ops


def check_wasm_simd128_disassembly_rules(
    label: str,
    text: str,
    require_simd_ops: bool = True,
    *,
    allow_relaxed_simd: bool = False,
) -> List[str]:
    ops, simd_count, relaxed_ops, forbidden_ops = parse_wasm_disassembly(text)
    errors: List[str] = []
    if not ops:
        return [f"{label}: WASM disassembly produced 0 instructions"]
    if forbidden_ops:
        uniq = sorted(set(forbidden_ops))[:6]
        errors.append(
            f"{label}: WASM artifact contains {len(forbidden_ops)} forbidden float/atomic/EH instruction(s): {uniq}"
        )
    if relaxed_ops and not allow_relaxed_simd:
        uniq = sorted(set(relaxed_ops))[:6]
        errors.append(
            f"{label}: WASM artifact contains {len(relaxed_ops)} non-portable Relaxed-SIMD instruction(s) "
            f"without --allow-wasm-relaxed-simd: {uniq}"
        )
    if require_simd_ops and simd_count == 0:
        errors.append(f"{label}: WASM SIMD128 object contains 0 v128/i*x* SIMD instructions")
    if not require_simd_ops and simd_count > 0:
        errors.append(f"{label}: baseline non-SIMD WASM object contains {simd_count} forbidden v128/i*x* SIMD instruction(s)")
    return errors

# ============================================================================
# 5. Object Hygiene, Stack Usage (.su), Compile Commands & Hooks-OFF
# ============================================================================

def _find_forbidden_elf_group_line(readelf_g_text: str) -> Optional[str]:
    for line in readelf_g_text.splitlines():
        sline = line.strip()
        if re.match(r"^(?:COMDAT\s+|\([^)]+\)\s+)?group section\s+\[", sline, re.IGNORECASE):
            return sline
    return None


def audit_obj_hygiene(obj_path: Path, use_llvm: bool = False) -> List[str]:
    errors: List[str] = []
    objdump_bin = pick_tool("llvm-objdump-20", "llvm-objdump", "aarch64-linux-gnu-objdump", "objdump") if use_llvm else "objdump"
    nm_bin = pick_tool("llvm-nm-20", "llvm-nm", "aarch64-linux-gnu-nm", "nm") if use_llvm else "nm"

    sec = subprocess.run([objdump_bin, "-h", str(obj_path)], check=True, capture_output=True, text=True)
    if any(s in sec.stdout for s in (".init_array", ".ctors", "__mod_init_func")):
        errors.append(f"{obj_path}: forbidden static constructor section (.init_array/.ctors/__mod_init_func)")
    if any(s in sec.stdout for s in (".gnu.lto_", ".llvm.lto")):
        errors.append(f"{obj_path}: forbidden LTO bitcode section (.gnu.lto_/.llvm.lto)")

    raw_magic = obj_path.read_bytes()[:4]
    if raw_magic == b"\x7fELF":
        readelf_bin = (shutil.which("readelf") or shutil.which("llvm-readelf-20") or shutil.which("llvm-readelf") or shutil.which("aarch64-linux-gnu-readelf"))
        if not readelf_bin:
            errors.append(f"{obj_path}: 'readelf' tool not found; cannot verify ELF COMDAT / weak-FUNC hygiene")
        else:
            grp = subprocess.run([readelf_bin, "-gW", str(obj_path)], check=True, capture_output=True, text=True)
            bad_grp = _find_forbidden_elf_group_line(grp.stdout)
            if bad_grp is not None:
                errors.append(f"{obj_path}: forbidden ELF section group: '{bad_grp}'")
            else:
                shdr = subprocess.run([readelf_bin, "-SW", str(obj_path)], check=True, capture_output=True, text=True)
                for line in shdr.stdout.splitlines():
                    sline = line.strip()
                    if re.search(r"\[\s*\d+\]\s+\S+\s+GROUP\b", sline):
                        errors.append(f"{obj_path}: forbidden ELF SHT_GROUP section: '{sline}'")
                        break
            syms = subprocess.run([readelf_bin, "-Ws", str(obj_path)], check=True, capture_output=True, text=True)
            for line in syms.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 8 and parts[3] == "FUNC" and parts[4] in ("WEAK", "UNIQUE") and parts[6] != "UND":
                    errors.append(f"{obj_path}: forbidden weak/unique FUNC symbol: '{line.strip()}'")
                    break

    undef = subprocess.run([nm_bin, "-u", str(obj_path)], check=True, capture_output=True, text=True)
    for line in undef.stdout.splitlines():
        if any(sym in line for sym in ("__cxa_", "__gxx_personality", "_Znw", "_Znam", "_Zdl", "_Zda")):
            errors.append(f"{obj_path}: forbidden C++ runtime symbol dependency '{line.strip()}'")
    return errors


def parse_su_text(
    label: str,
    text: str,
    max_stack_bytes: int = 12288,
    *,
    allow_size_overflow: bool = False,
) -> List[str]:
    """Parse GCC/Clang -fstack-usage (.su) file and fail-closed on empty/unbounded/oversized frames."""
    errors: List[str] = []
    valid_records = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            parts = line.rsplit(None, 2)
        if len(parts) < 3:
            errors.append(f"{label}: unparseable .su line '{line}'")
            continue
        fn_desc, sz_s, qual = parts[0].strip(), parts[1].strip(), parts[2].strip().lower()
        try:
            sz = int(sz_s)
        except ValueError:
            errors.append(f"{label}: non-integer stack size '{sz_s}' for '{fn_desc}'")
            continue
        if sz < 0:
            errors.append(f"{label}: negative stack size {sz} B for '{fn_desc}'")
            continue
        valid_records += 1
        qual_toks = {t.strip() for t in qual.split(",") if t.strip()}
        if (
            not qual_toks
            or "unbounded" in qual_toks
            or not (qual_toks == {"static"} or qual_toks == {"dynamic", "bounded"})
        ):
            errors.append(f"{label}: forbidden unbounded/unknown dynamic stack frame ({sz} B {qual}) in '{fn_desc}'")
        elif not allow_size_overflow and sz > max_stack_bytes:
            errors.append(f"{label}: stack frame {sz} B > {max_stack_bytes} B ceiling ({qual}) in '{fn_desc}'")
    if valid_records == 0 and not errors:
        errors.append(f"{label}: empty .su stack-usage file (0 function records)")
    return errors


def audit_su_for_obj(
    obj_path: Path,
    max_stack_bytes: int = 12288,
    *,
    require_su: bool = True,
    allow_size_overflow: bool = False,
) -> List[str]:
    cands = [obj_path.with_suffix(".su"), Path(str(obj_path) + ".su")]
    for c in cands:
        if c.is_file():
            return parse_su_text(
                str(c),
                c.read_text(encoding="utf-8", errors="replace"),
                max_stack_bytes,
                allow_size_overflow=allow_size_overflow,
            )
    if require_su:
        return [f"{obj_path}: missing .su stack-usage file (compile with -fstack-usage)"]
    return []


def extract_objdump_file_format(hdr_text: str) -> str:
    fmt_m = re.search(r"file format\s+([^\r\n]+)", hdr_text, re.IGNORECASE)
    return fmt_m.group(1).strip().lower() if fmt_m else ""


def audit_arm64_obj(
    obj_path: Path,
    *,
    allow_crypto_pmull_aes: bool = False,
    allow_sha3_eor3: bool = False,
    allow_sha3_per_symbol: bool = False,
    check_q_spills: bool = True,
    forbid_all_simd: bool = False,
    max_stack_bytes: int = 12288,
    require_su: bool = True,
) -> List[str]:
    errors: List[str] = []
    if not obj_path.exists():
        return [f"Missing ARM64 object {obj_path}"]
    objdump_bin = pick_tool("llvm-objdump-20", "llvm-objdump", "aarch64-linux-gnu-objdump", "objdump")
    hdr = subprocess.run([objdump_bin, "-h", str(obj_path)], check=True, capture_output=True, text=True)
    fmt_str = extract_objdump_file_format(hdr.stdout)
    if not any(k in fmt_str for k in ("aarch64", "arm64")):
        return [f"{obj_path}: expected AArch64/arm64 object format, got '{fmt_str or '?'}'"]
    errors.extend(audit_su_for_obj(obj_path, max_stack_bytes=max_stack_bytes, require_su=require_su))
    errors.extend(audit_obj_hygiene(obj_path, use_llvm=True))
    res = subprocess.run([objdump_bin, "-d", "-C", str(obj_path)], check=True, capture_output=True, text=True)
    mnemonics, asm, fn_mnemonics = parse_disassembly_text(res.stdout)
    errors.extend(
        check_arm64_disassembly_rules(
            str(obj_path),
            mnemonics,
            asm,
            allow_crypto_pmull_aes=allow_crypto_pmull_aes,
            allow_sha3_eor3=allow_sha3_eor3,
            allow_sha3_per_symbol=allow_sha3_per_symbol,
            fn_mnemonics=fn_mnemonics,
            check_q_spills=check_q_spills,
            forbid_all_simd=forbid_all_simd,
            raw_dis_text=res.stdout,
        )
    )
    return errors


def scan_wasm_comdat_groups(wasm_bytes: bytes) -> List[str]:
    """Parse WebAssembly binary custom 'linking' section for WASM_COMDAT_INFO (subsection 7)."""
    if len(wasm_bytes) < 8 or wasm_bytes[:8] != b"\x00asm\x01\x00\x00\x00":
        return []

    def read_uleb(buf: bytes, pos: int) -> Tuple[int, int]:
        val = 0
        shift = 0
        while pos < len(buf):
            b = buf[pos]
            pos += 1
            val |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return val, pos
            shift += 7
        return val, pos

    comdats: List[str] = []
    pos = 8
    n = len(wasm_bytes)
    while pos < n:
        sec_id = wasm_bytes[pos]
        pos += 1
        sec_len, pos = read_uleb(wasm_bytes, pos)
        sec_end = min(n, pos + sec_len)
        if sec_id == 0 and pos < sec_end:
            name_len, p2 = read_uleb(wasm_bytes, pos)
            sec_name = wasm_bytes[p2 : p2 + name_len].decode("utf-8", errors="replace")
            p2 += name_len
            if sec_name == "linking" and p2 < sec_end:
                _ver, p2 = read_uleb(wasm_bytes, p2)
                while p2 < sec_end:
                    sub_ty = wasm_bytes[p2]
                    p2 += 1
                    sub_len, p2 = read_uleb(wasm_bytes, p2)
                    sub_end = min(sec_end, p2 + sub_len)
                    if sub_ty == 7:  # WASM_COMDAT_INFO (subsection 7; 5 is WASM_SEGMENT_INFO)
                        before_n = len(comdats)
                        if p2 < sub_end:
                            cnt, p3 = read_uleb(wasm_bytes, p2)
                            for _ in range(cnt):
                                if p3 >= sub_end:
                                    break
                                clen, p3 = read_uleb(wasm_bytes, p3)
                                cname = wasm_bytes[p3 : p3 + clen].decode("utf-8", errors="replace")
                                p3 += clen
                                _flags, p3 = read_uleb(wasm_bytes, p3)
                                scnt, p3 = read_uleb(wasm_bytes, p3)
                                for _ in range(scnt):
                                    if p3 >= sub_end:
                                        break
                                    p3 += 1  # kind
                                    _idx, p3 = read_uleb(wasm_bytes, p3)
                                comdats.append(cname or "<unnamed-wasm-comdat>")
                        if len(comdats) == before_n:
                            comdats.append("<empty-WASM_COMDAT_INFO-subsection-7>")
                    p2 = sub_end
        pos = sec_end
    return comdats


def scan_wasm_init_funcs(wasm_bytes: bytes) -> int:
    """Parse WebAssembly custom 'linking' section subsection 6 (WASM_INIT_FUNCS -> static constructors)."""
    if len(wasm_bytes) < 8 or wasm_bytes[:8] != b"\x00asm\x01\x00\x00\x00":
        return 0
    total = 0
    pos = 8
    n = len(wasm_bytes)
    while pos < n:
        sec_id = wasm_bytes[pos]
        pos += 1
        sec_len, pos = _wasm_uleb(wasm_bytes, pos)
        sec_end = min(n, pos + sec_len)
        if sec_id == 0 and pos < sec_end:
            name_len, p2 = _wasm_uleb(wasm_bytes, pos)
            sec_name = wasm_bytes[p2 : p2 + name_len].decode("utf-8", errors="replace")
            p2 += name_len
            if sec_name == "linking" and p2 < sec_end:
                _ver, p2 = _wasm_uleb(wasm_bytes, p2)
                while p2 < sec_end:
                    sub_ty = wasm_bytes[p2]
                    p2 += 1
                    sub_len, p2 = _wasm_uleb(wasm_bytes, p2)
                    sub_end = min(sec_end, p2 + sub_len)
                    if sub_ty == 6 and p2 < sub_end:  # WASM_INIT_FUNCS
                        cnt, _ = _wasm_uleb(wasm_bytes, p2)
                        total += cnt
                    p2 = sub_end
        pos = sec_end
    return total


def scan_wasm_sections_and_features(
    wasm_bytes: bytes,
) -> Tuple[Set[str], bool, bool, bool, List[Tuple[str, str, int]], Dict[str, int]]:
    """Scan WASM binary for (+enabled target_features, has_start, has_tag, has_bad_mem, imports, exports)."""
    enabled_features: Set[str] = set()
    has_start = False
    has_tag = False
    has_bad_mem = False
    imports: List[Tuple[str, str, int]] = []
    exports: Dict[str, int] = {}
    if len(wasm_bytes) < 8 or wasm_bytes[:8] != b"\x00asm\x01\x00\x00\x00":
        return enabled_features, has_start, has_tag, has_bad_mem, imports, exports
    pos = 8
    n = len(wasm_bytes)
    while pos < n:
        sec_id = wasm_bytes[pos]
        pos += 1
        sec_len, pos = _wasm_uleb(wasm_bytes, pos)
        sec_end = min(n, pos + sec_len)
        if sec_id == 0 and pos < sec_end:
            name_len, p2 = _wasm_uleb(wasm_bytes, pos)
            sec_name = wasm_bytes[p2 : p2 + name_len].decode("utf-8", errors="replace")
            p2 += name_len
            if sec_name == "target_features" and p2 < sec_end:
                cnt, p2 = _wasm_uleb(wasm_bytes, p2)
                for _ in range(cnt):
                    if p2 >= sec_end:
                        break
                    prefix = wasm_bytes[p2]
                    p2 += 1
                    flen, p2 = _wasm_uleb(wasm_bytes, p2)
                    fname = wasm_bytes[p2 : p2 + flen].decode("utf-8", errors="replace")
                    p2 += flen
                    if prefix == 0x2B:  # '+'
                        enabled_features.add(fname)
        elif sec_id == 2 and pos < sec_end:  # IMPORT
            cnt, p2 = _wasm_uleb(wasm_bytes, pos)
            for _ in range(cnt):
                if p2 >= sec_end:
                    break
                mlen, p2 = _wasm_uleb(wasm_bytes, p2)
                mname = wasm_bytes[p2 : p2 + mlen].decode("utf-8", errors="replace")
                p2 += mlen
                flen, p2 = _wasm_uleb(wasm_bytes, p2)
                fname = wasm_bytes[p2 : p2 + flen].decode("utf-8", errors="replace")
                p2 += flen
                if p2 >= sec_end:
                    break
                kind = wasm_bytes[p2]
                p2 += 1
                if kind == 0:
                    _, p2 = _wasm_uleb(wasm_bytes, p2)
                elif kind == 1:
                    p2 += 1
                    lim_flags, p2 = _wasm_uleb(wasm_bytes, p2)
                    _, p2 = _wasm_uleb(wasm_bytes, p2)
                    if lim_flags & 1:
                        _, p2 = _wasm_uleb(wasm_bytes, p2)
                elif kind == 2:
                    lim_flags, p2 = _wasm_uleb(wasm_bytes, p2)
                    if lim_flags & 0x06:
                        has_bad_mem = True
                    _, p2 = _wasm_uleb(wasm_bytes, p2)
                    if lim_flags & 1:
                        _, p2 = _wasm_uleb(wasm_bytes, p2)
                elif kind == 3:
                    p2 += 2
                imports.append((mname, fname, kind))
        elif sec_id == 5 and pos < sec_end:  # MEMORY
            cnt, p2 = _wasm_uleb(wasm_bytes, pos)
            for _ in range(cnt):
                if p2 >= sec_end:
                    break
                lim_flags, p2 = _wasm_uleb(wasm_bytes, p2)
                if lim_flags & 0x06:
                    has_bad_mem = True
                _, p2 = _wasm_uleb(wasm_bytes, p2)
                if lim_flags & 1:
                    _, p2 = _wasm_uleb(wasm_bytes, p2)
        elif sec_id == 7 and pos < sec_end:  # EXPORT
            cnt, p2 = _wasm_uleb(wasm_bytes, pos)
            for _ in range(cnt):
                if p2 >= sec_end:
                    break
                elen, p2 = _wasm_uleb(wasm_bytes, p2)
                ename = wasm_bytes[p2 : p2 + elen].decode("utf-8", errors="replace")
                p2 += elen
                ekind = wasm_bytes[p2]
                p2 += 1
                _, p2 = _wasm_uleb(wasm_bytes, p2)
                exports[ename] = ekind
        elif sec_id == 8:  # START
            has_start = True
        elif sec_id == 13:  # TAG
            has_tag = True
        pos = sec_end
    return enabled_features, has_start, has_tag, has_bad_mem, imports, exports


ALLOWED_WASM_REACTOR_IMPORTS: FrozenSet[Tuple[str, str, int]] = frozenset({
    ("wasi_snapshot_preview1", "random_get", 0),
    ("env", "ocelot_host_entropy", 0),
})


def check_wasm_module_abi(label: str, wasm_bytes: bytes) -> List[str]:
    errors: List[str] = []
    if len(wasm_bytes) < 8 or wasm_bytes[:8] != b"\x00asm\x01\x00\x00\x00":
        return [f"{label}: invalid WebAssembly module header"]
    comdats = scan_wasm_comdat_groups(wasm_bytes)
    if comdats:
        errors.append(f"{label}: forbidden WASM COMDAT group(s): {comdats[:4]}")
    init_fns = scan_wasm_init_funcs(wasm_bytes)
    if init_fns > 0:
        errors.append(f"{label}: forbidden WASM static global constructor(s) (WASM_INIT_FUNCS={init_fns})")
    _feats, has_start, has_tag, has_bad_mem, imports, exports = scan_wasm_sections_and_features(wasm_bytes)
    if has_start:
        errors.append(f"{label}: forbidden WASM start section (id=8) in freestanding reactor module")
    if has_tag:
        errors.append(f"{label}: forbidden WASM exception tag section (id=13)")
    if has_bad_mem:
        errors.append(f"{label}: forbidden shared or memory64 WASM linear memory flags")
    bad_imports = [imp for imp in imports if imp not in ALLOWED_WASM_REACTOR_IMPORTS]
    if bad_imports:
        errors.append(f"{label}: forbidden WASM host import(s): {bad_imports}")
    fn_exports = {k for k, kind in exports.items() if kind == 0}
    oc_exports = {k for k in fn_exports if k.startswith("ocelot_")}
    if oc_exports != FROZEN_ALL_OCELOT_EXPORTS:
        errors.append(
            f"{label}: OCELOT_2.0 WASM export drift! "
            f"missing={sorted(FROZEN_ALL_OCELOT_EXPORTS - oc_exports)}, "
            f"extra={sorted(oc_exports - FROZEN_ALL_OCELOT_EXPORTS)}"
        )
    for req_sym in ("malloc", "free"):
        if req_sym not in fn_exports:
            errors.append(f"{label}: missing required WASM function export '{req_sym}'")
    allowed_fns = set(FROZEN_ALL_OCELOT_EXPORTS) | {"malloc", "free", "_initialize"}
    extra_fns = sorted(fn_exports - allowed_fns)
    if extra_fns:
        errors.append(f"{label}: unexpected extra WASM function export(s): {extra_fns}")
    if exports.get("memory") != 2:
        errors.append(f"{label}: missing required WASM linear memory export 'memory'")
    non_fn_exports = {k: kind for k, kind in exports.items() if kind != 0 and k != "memory"}
    if non_fn_exports:
        errors.append(f"{label}: unexpected non-function WASM export(s): {non_fn_exports}")
    return errors


def audit_wasm_obj(
    obj_path: Path,
    require_simd_ops: bool = True,
    *,
    max_stack_bytes: int = 12288,
    require_su: bool = True,
    allow_relaxed_simd: bool = False,
) -> List[str]:
    errors: List[str] = []
    if not obj_path.exists():
        return [f"Missing WASM object {obj_path}"]
    wasm_bytes = obj_path.read_bytes()
    raw_magic = wasm_bytes[:4]
    if raw_magic != b"\x00asm":
        return [f"{obj_path}: expected WebAssembly magic \\0asm, got {raw_magic!r}"]
    wasm_comdats = scan_wasm_comdat_groups(wasm_bytes)
    if wasm_comdats:
        errors.append(f"{obj_path}: forbidden WASM COMDAT group(s): {wasm_comdats[:4]}")
    init_fns = scan_wasm_init_funcs(wasm_bytes)
    if init_fns > 0:
        errors.append(f"{obj_path}: forbidden WASM static global constructor(s) (WASM_INIT_FUNCS={init_fns})")
    enabled_feats, has_start, has_tag, has_bad_mem, _imps, _exps = scan_wasm_sections_and_features(wasm_bytes)
    if "relaxed-simd" in enabled_feats and not allow_relaxed_simd:
        errors.append(f"{obj_path}: WASM target_features enables +relaxed-simd without --allow-wasm-relaxed-simd")
    if not require_simd_ops and ("simd128" in enabled_feats or "relaxed-simd" in enabled_feats):
        errors.append(f"{obj_path}: baseline/scalar WASM target_features leaks SIMD feature(s): {sorted(enabled_feats)}")
    if has_start:
        errors.append(f"{obj_path}: unexpected WASM start section in relocatable object")
    if has_tag:
        errors.append(f"{obj_path}: forbidden WASM exception tag section (id=13)")
    if has_bad_mem:
        errors.append(f"{obj_path}: forbidden shared or memory64 WASM linear memory flags")
    objdump_bin = pick_tool("llvm-objdump-20", "llvm-objdump")
    hdr = subprocess.run([objdump_bin, "-h", str(obj_path)], check=True, capture_output=True, text=True)
    if "wasm" not in hdr.stdout.lower():
        return [f"{obj_path}: expected wasm object format from {objdump_bin} -h"]
    errors.extend(audit_su_for_obj(obj_path, max_stack_bytes=max_stack_bytes, require_su=require_su))
    errors.extend(audit_obj_hygiene(obj_path, use_llvm=True))
    res = subprocess.run([objdump_bin, "-d", str(obj_path)], check=True, capture_output=True, text=True)
    errors.extend(
        check_wasm_simd128_disassembly_rules(
            str(obj_path),
            res.stdout,
            require_simd_ops=require_simd_ops,
            allow_relaxed_simd=allow_relaxed_simd,
        )
    )
    return errors


def audit_wasm_module(
    mod_path: Path,
    *,
    require_simd_ops: bool = True,
    allow_relaxed_simd: bool = False,
) -> List[str]:
    if not mod_path.exists():
        return [f"Missing WASM module {mod_path}"]
    wasm_bytes = mod_path.read_bytes()
    errors = check_wasm_module_abi(str(mod_path), wasm_bytes)
    enabled_feats, _, _, _, _, _ = scan_wasm_sections_and_features(wasm_bytes)
    if "relaxed-simd" in enabled_feats and not allow_relaxed_simd:
        errors.append(f"{mod_path}: WASM target_features enables +relaxed-simd without --allow-wasm-relaxed-simd")
    if not require_simd_ops and ("simd128" in enabled_feats or "relaxed-simd" in enabled_feats):
        errors.append(f"{mod_path}: scalar WASM target_features leaks SIMD feature(s): {sorted(enabled_feats)}")
    objdump_bin = pick_tool("llvm-objdump-20", "llvm-objdump")
    res = subprocess.run([objdump_bin, "-d", str(mod_path)], check=True, capture_output=True, text=True)
    errors.extend(
        check_wasm_simd128_disassembly_rules(
            str(mod_path),
            res.stdout,
            require_simd_ops=require_simd_ops,
            allow_relaxed_simd=allow_relaxed_simd,
        )
    )
    return errors


def audit_compile_commands(build_dir: Path, *, expected_opt_flag: Optional[str] = None, allow_relaxed_simd: bool = False) -> Tuple[List[Path], Dict[Path, Set[str]], List[str]]:
    """Verify compile_commands.json flags across all src/ Ocelot library translation units."""
    errors: List[str] = []
    expected_objs: List[Path] = []
    obj_flags: Dict[Path, Set[str]] = {}
    cc_path = build_dir / "compile_commands.json"
    if not cc_path.exists():
        return [], {}, [f"Missing {cc_path}"]
    entries = json.loads(cc_path.read_text(encoding="utf-8"))
    lib_entries = [
        e for e in entries
        if "/src/" in e.get("file", "").replace("\\", "/")
        and "/tests/" not in e.get("file", "").replace("\\", "/")
        and "/bench/" not in e.get("file", "").replace("\\", "/")
        and "/examples/" not in e.get("file", "").replace("\\", "/")
    ]
    if not lib_entries:
        return [], {}, ["No src/ Ocelot library translation units found in compile_commands.json"]

    for entry in lib_entries:
        f = entry["file"]
        bdir = Path(entry.get("directory", str(build_dir)))
        out_field = entry.get("output")
        raw_tokens = entry.get("arguments") or shlex.split(entry.get("command", ""))
        tokens, rsp_errs = _expand_response_files(raw_tokens, bdir)
        errors.extend(f"{f}: {e}" for e in rsp_errs)

        out_tok = None
        for idx, tok in enumerate(tokens):
            if tok == "-o" and idx + 1 < len(tokens):
                out_tok = tokens[idx + 1]
                break
            if tok.startswith("-o") and len(tok) > 2:
                out_tok = tok[2:]
                break
        op: Optional[Path] = None
        if out_tok:
            op = Path(out_tok)
            if not op.is_absolute():
                op = (bdir / op).resolve()
        elif out_field:
            op = Path(out_field)
            if not op.is_absolute():
                cand = (bdir / op).resolve()
                op = cand if cand.exists() else (build_dir / op).resolve()
        else:
            errors.append(f"{f}: missing output object (-o) in compile_commands.json")

        if op is not None:
            expected_objs.append(op)
            obj_flags[op] = set(tokens)

        is_cpp = f.endswith((".cpp", ".cc", ".cxx"))
        if is_cpp:
            exc_flags = [t for t in tokens if t in ("-fexceptions", "-fno-exceptions")]
            rtti_flags = [t for t in tokens if t in ("-frtti", "-fno-rtti")]
            std_flags = [t for t in tokens if t.startswith("-std=") or t.startswith("/std:")]
            if not exc_flags or exc_flags[-1] != "-fno-exceptions":
                errors.append(f"{f}: effective exception flag is not -fno-exceptions ({exc_flags})")
            if not rtti_flags or rtti_flags[-1] != "-fno-rtti":
                errors.append(f"{f}: effective RTTI flag is not -fno-rtti ({rtti_flags})")
            if not std_flags or ("c++20" not in std_flags[-1] and "gnu++20" not in std_flags[-1]):
                errors.append(f"{f}: effective C++ standard flag is not C++20 ({std_flags})")

        lto_flags = [t for t in tokens if t == "-fno-lto" or t.startswith("-flto")]
        if not lto_flags or lto_flags[-1] != "-fno-lto":
            errors.append(f"{f}: effective LTO flag is not -fno-lto ({lto_flags})")

        if "-fstack-usage" not in tokens:
            errors.append(f"{f}: missing required -fstack-usage flag in compile_commands.json")

        if expected_opt_flag is not None:
            opt_seq = [t for t in tokens if re.fullmatch(r"-O(?:0|1|2|3|s|z|fast|g)", t)]
            if not opt_seq or opt_seq[-1] != expected_opt_flag:
                errors.append(
                    f"{f}: effective optimization flag is {opt_seq[-1] if opt_seq else '<none>'} "
                    f"(expected {expected_opt_flag}; full sequence={opt_seq})"
                )

        native_flags = [t for t in tokens if t.lower() in ("-march=native", "-mcpu=native")]
        if native_flags:
            errors.append(f"{f}: forbidden host-dependent flag {native_flags} (breaks per-TU ISA isolation)")

        tier = classify_tu_tier(Path(f).name)
        if tier == "SVE2":
            march = [t for t in tokens if t.startswith(("-march=", "-mcpu="))]
            if march != ["-march=armv8-a+sve2+sha3+sve2-aes+sve2-bitperm"] or "-msve-vector-bits=scalable" not in tokens:
                errors.append(f"{f}: SVE2 leaf needs exact extension flags and scalable vectors")
        if tier == "SSSE3_PURE":
            bad_pure = [t for t in tokens if t in ("-mpclmul", "-mvpclmulqdq", "-maes", "-mvaes") or t.startswith(("-mavx", "-msse4", "-mgfni"))]
            if bad_pure:
                errors.append(f"{f}: forbidden PCLMUL/AES/SSE4/AVX compiler flags on SSSE3_PURE TU: {bad_pure}")
        if tier in ("BASELINE", "SCALAR"):
            bad_isa_flags = [
                t for t in tokens
                if t.startswith((
                    "-mavx", "-msse3", "-mssse3", "-msse4", "-mgfni", "-mfma", "-mf16c",
                    "-mpclmul", "-mvpclmul", "-maes", "-mvaes", "-mpopcnt", "-mbmi", "-mlzcnt", "-madx",
                    "-msimd128", "-mrelaxed-simd",
                ))
                or (
                    t.startswith("-march=")
                    and any(ext in t.lower() for ext in ("+sve", "+sha3", "+crypto", "+fp16", "+dotprod", "+lse", "+bf16", "+i8mm"))
                )
            ]
            if bad_isa_flags:
                errors.append(f"{f}: forbidden SIMD compiler flags on {tier} TU: {bad_isa_flags}")

        if not allow_relaxed_simd:
            rel_flags = [t for t in tokens if t.startswith("-mrelaxed-simd")]
            if rel_flags:
                errors.append(f"{f}: forbidden -mrelaxed-simd flag without --allow-wasm-relaxed-simd: {rel_flags}")
        if "msse2avx" in " ".join(tokens):
            errors.append(f"{f}: forbidden -Wa,-msse2avx flag found")
    return expected_objs, obj_flags, errors


def audit_hooks_off_symbols(artifacts: Iterable[Path]) -> Tuple[int, List[str]]:
    errors: List[str] = []
    checked = 0
    nm_bin = pick_tool("llvm-nm-20", "llvm-nm", "nm", "aarch64-linux-gnu-nm")
    for art in artifacts:
        if not art.is_file():
            continue
        checked += 1
        out = subprocess.run([nm_bin, "-C", str(art)], check=True, capture_output=True, text=True).stdout
        if art.suffix == ".so" or ".so." in art.name:
            out += "\n" + subprocess.run([nm_bin, "-D", "-C", str(art)], check=True, capture_output=True, text=True).stdout
        hits = [ln.strip() for ln in out.splitlines() if HOOK_SYMBOL_RE.search(ln)]
        for h in hits[:5]:
            errors.append(f"Hooks-OFF violation in {art.name}: {h}")
    return checked, errors


# ============================================================================
# 6. Unified 50-Symbol OCELOT_1.0 Shared-Library & Header/Map ABI Verification
# ============================================================================

def _strip_version_map_comments(text: str) -> str:
    no_c = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return "\n".join(ln.split("#", 1)[0] for ln in no_c.splitlines())


def parse_expected_map_versioned_symbols(map_path: Path) -> Tuple[Dict[str, Set[str]], List[str]]:
    errors: List[str] = []
    raw_text = map_path.read_text(encoding="utf-8")
    clean = _strip_version_map_comments(raw_text)
    by_ver: Dict[str, Set[str]] = {}
    if re.search(r"\bOCELOT_1\.0\b", clean):
        errors.append(f"{map_path}: forbidden legacy OCELOT_1.0 block")
    if clean.count("{") != 2 or clean.count("}") != 2:
        errors.append(f"{map_path}: expected strictly 2 version blocks (OCELOT_2.0 + OCELOT_2.1), found {clean.count('{')} block(s)")
    all_blks = list(re.finditer(r"([A-Za-z0-9_.]*)\s*\{([^}]*)\}\s*([^;]*);", clean, re.S))
    blk_by_name: Dict[str, re.Match[str]] = {}
    if len(all_blks) != 2:
        errors.append(f"{map_path}: expected strictly 2 version blocks (OCELOT_2.0 and OCELOT_2.1)")
    else:
        h0, p0 = all_blks[0].group(1).strip(), all_blks[0].group(3).strip()
        h1, p1 = all_blks[1].group(1).strip(), all_blks[1].group(3).strip()
        if (h0, p0) != (EXPECTED_ELF_VERSION_NODE, ""):
            errors.append(f"{map_path}: first block must be standalone {EXPECTED_ELF_VERSION_NODE}, found ({h0!r}, {p0!r})")
        if (h1, p1) != (EXPECTED_ELF_ADDITIVE_NODE, EXPECTED_ELF_VERSION_NODE):
            errors.append(f"{map_path}: second block must be {EXPECTED_ELF_ADDITIVE_NODE} inheriting {EXPECTED_ELF_VERSION_NODE}, found ({h1!r}, {p1!r})")
        outside = (clean[:all_blks[0].start()] + clean[all_blks[0].end():all_blks[1].start()] + clean[all_blks[1].end():]).strip()
        if outside:
            errors.append(f"{map_path}: unexpected tokens outside version blocks: {outside!r}")
        blk_by_name[h0] = all_blks[0]
        blk_by_name[h1] = all_blks[1]
    for vnode in EXPECTED_ELF_VERSION_NODES:
        blk_m = blk_by_name.get(vnode)
        if not blk_m:
            if not errors:
                errors.append(f"{map_path}: missing or malformed {vnode} version block")
            by_ver[vnode] = set()
            continue
        syms: Set[str] = set()
        in_global = False
        for raw in blk_m.group(2).splitlines():
            s = raw.split("#", 1)[0].strip()
            if not s:
                continue
            if s == "global:":
                in_global = True
                continue
            if s == "local:":
                in_global = False
                continue
            if in_global:
                if "*" in s or "?" in s:
                    errors.append(f"{map_path}: forbidden wildcard in {vnode} global section: '{s}'")
                    continue
                if s.endswith(";"):
                    name = s[:-1].strip()
                    if name:
                        syms.add(name)
        by_ver[vnode] = syms
    return by_ver, errors


def parse_expected_map_symbols(map_path: Path) -> Tuple[Set[str], List[str]]:
    by_ver, errors = parse_expected_map_versioned_symbols(map_path)
    merged: Set[str] = set()
    for sset in by_ver.values():
        merged |= sset
    return merged, errors


def parse_header_c_exports(header_path: Path) -> Set[str]:
    text = header_path.read_text(encoding="utf-8")
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    syms = re.findall(
        r"\bOCELOT_(?:API|EXPORT)\b[^;{}]*?\b(ocelot_[A-Za-z0-9_]+)\s*\(",
        text,
        flags=re.S,
    )
    return set(syms)


def parse_macho_nm_exports(nm_stdout: str) -> Tuple[Set[str], List[str]]:
    syms: Set[str] = set()
    errs: List[str] = []
    for raw in nm_stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        sym_type = parts[-2]
        raw_name = parts[-1]
        if not raw_name.startswith("_"):
            errs.append(f"Mach-O exported symbol '{raw_name}' lacks canonical '_' C ABI prefix")
            sym_name = raw_name
        else:
            sym_name = raw_name[1:]
        if sym_type != "T":
            errs.append(f"Mach-O exported symbol '{raw_name}' has non-text type '{sym_type}' (expected 'T')")
        syms.add(sym_name)
    return syms, errs


def parse_shared_readelf(
    dynsym_text: str,
    version_text: str,
    *,
    expected_soname: str = "libocelot.so.2",
) -> Tuple[Set[str], List[str], List[str], bool, List[str]]:
    """Fail-closed ELF dynamic export & GNU symbol-version parser using readelf --dyn-syms -W and -V -W."""
    ver_section = ""
    verdefs: Dict[str, List[Tuple[int, str]]] = {}
    verdef_parents: Dict[str, List[str]] = {}
    last_verdef_name: Optional[str] = None
    versym: Dict[int, Tuple[int, bool, str]] = {}
    saw_verdef = False
    saw_versym = False

    for line in version_text.splitlines():
        if "Version definition section '.gnu.version_d'" in line:
            ver_section = "verdef"
            saw_verdef = True
            last_verdef_name = None
            continue
        if "Version symbols section '.gnu.version'" in line:
            ver_section = "versym"
            saw_versym = True
            last_verdef_name = None
            continue
        if "Version needs section" in line:
            ver_section = "verneed"
            last_verdef_name = None
            continue

        if ver_section == "verdef":
            mv = READELF_VERDEF_RE.search(line)
            if mv:
                flags, idx_s, _, vname = mv.groups()
                verdefs.setdefault(vname, []).append((int(idx_s), flags))
                last_verdef_name = vname
                continue
            mp = re.search(r"Parent\s+\d+:\s+(\S+)", line)
            if mp and last_verdef_name is not None:
                verdef_parents.setdefault(last_verdef_name, []).append(mp.group(1).strip())
        elif ver_section == "versym":
            mr = READELF_VERSYM_ROW_RE.match(line)
            if mr:
                base_idx = int(mr.group(1), 16)
                for offset, me in enumerate(READELF_VERSYM_ENTRY_RE.finditer(mr.group(2))):
                    versym[base_idx + offset] = (
                        int(me.group(1), 16),
                        me.group(2) == "h",
                        me.group(3).strip(),
                    )

    version_errors: List[str] = []
    ver_idx_by_node: Dict[str, int] = {}
    if not saw_verdef:
        version_errors.append("missing ELF '.gnu.version_d' section")
    if not saw_versym:
        version_errors.append("missing ELF '.gnu.version' section")

    for vnode in EXPECTED_ELF_VERSION_NODES:
        matching_verdefs = [
            (idx, flags)
            for idx, flags in verdefs.get(vnode, [])
            if flags != "BASE" and idx >= 2
        ]
        if len(matching_verdefs) == 1:
            ver_idx_by_node[vnode] = matching_verdefs[0][0]
        else:
            version_errors.append(
                f"expected unique non-BASE '.gnu.version_d' entry for '{vnode}' "
                f"(index >= 2), found {matching_verdefs}"
            )
    if len(set(ver_idx_by_node.values())) != len(ver_idx_by_node):
        version_errors.append(f"colliding '.gnu.version_d' indices across version nodes: {ver_idx_by_node}")
    extra_vnodes = [nm for nm, entries in verdefs.items() if nm not in EXPECTED_ELF_VERSION_NODES and any(fl != "BASE" for _, fl in entries)]
    if EXPECTED_ELF_ADDITIVE_NODE in ver_idx_by_node and verdef_parents.get(EXPECTED_ELF_ADDITIVE_NODE) != [EXPECTED_ELF_VERSION_NODE]:
        version_errors.append(f"'{EXPECTED_ELF_ADDITIVE_NODE}' must inherit parent '{EXPECTED_ELF_VERSION_NODE}', found {verdef_parents.get(EXPECTED_ELF_ADDITIVE_NODE)}")
    if extra_vnodes:
        version_errors.append(f"unexpected extra ELF version definition nodes: {extra_vnodes}")
    base_sonames = [nm for nm, entries in verdefs.items() if any(fl == "BASE" for _, fl in entries)]
    if base_sonames and expected_soname not in base_sonames:
        version_errors.append(f"BASE '.gnu.version_d' entry must be '{expected_soname}' (found {base_sonames})")

    allowed_abs_markers: Dict[str, str] = {}
    for vnode in EXPECTED_ELF_VERSION_NODES:
        allowed_abs_markers[vnode] = vnode
        allowed_abs_markers[f"{vnode}@@{vnode}"] = vnode

    defined_ocelot: Set[str] = set()
    non_ocelot: List[str] = []
    bad_undef: List[str] = []

    for line in dynsym_text.splitlines():
        m = READELF_DYNSYM_RE.match(line)
        if not m:
            continue
        sym_num = int(m.group(1))
        sym_type, bind, vis, ndx = m.group(2), m.group(3), m.group(4), m.group(5)
        rest = (m.group(6) or "").strip()
        raw_name = rest.split()[0] if rest else ""

        if sym_num == 0 and ndx == "UND" and not raw_name:
            continue

        if ndx == "UND":
            undef_base = raw_name.split("@")[0]
            if (
                (undef_base.startswith("__cxa_") and undef_base not in ALLOWED_CXA_UNDEF)
                or undef_base in FORBIDDEN_SHARED_UNDEF_EXACT
                or any(undef_base.startswith(pfx) for pfx in FORBIDDEN_SHARED_UNDEF_PREFIXES)
                or any(sub in undef_base for sub in FORBIDDEN_SHARED_UNDEF_SUBSTRINGS)
            ):
                bad_undef.append(undef_base)
            continue

        if sym_type == "SECTION" and bind == "LOCAL":
            continue

        if sym_type in LINKER_DATA_READELF_TYPES and raw_name in IGNORED_LINKER_DATA_DYNSYMS:
            continue

        # Accept ELF version definition marker symbols ONLY as OBJECT GLOBAL DEFAULT ABS OCELOT_1.0 / OCELOT_2.0
        if (
            ndx == "ABS"
            and sym_type == "OBJECT"
            and bind == "GLOBAL"
            and vis == "DEFAULT"
            and raw_name in allowed_abs_markers
        ):
            vnode = allowed_abs_markers[raw_name]
            exp_vidx = ver_idx_by_node.get(vnode)
            vs = versym.get(sym_num)
            if exp_vidx is not None and vs is not None:
                if vs[1] or vs[0] not in (1, exp_vidx):
                    non_ocelot.append(f"{sym_type} {bind} {vis} {ndx} {raw_name} [versym={vs}]")
            continue

        # Every exported API symbol must be FUNC GLOBAL DEFAULT with numeric section index and exact @@OCELOT_{1.0,2.0}
        if "@@" in raw_name:
            base, vtag = raw_name.split("@@", 1)
            exp_vnode = EXPECTED_SYMBOL_VERSIONS.get(base)
            exp_vidx = ver_idx_by_node.get(exp_vnode) if exp_vnode else None
            vs = versym.get(sym_num)
            versym_ok = (
                exp_vnode is not None
                and vtag == exp_vnode
                and exp_vidx is not None
                and vs is not None
                and vs[0] == exp_vidx
                and not vs[1]
                and vs[2] == exp_vnode
            )
            if (
                base.startswith("ocelot_")
                and sym_type == "FUNC"
                and bind == "GLOBAL"
                and vis == "DEFAULT"
                and ndx.isdigit()
                and versym_ok
            ):
                defined_ocelot.add(base)
            else:
                non_ocelot.append(f"{sym_type} {bind} {vis} {ndx} {raw_name} [versym={vs}]")
        else:
            non_ocelot.append(f"{sym_type} {bind} {vis} {ndx} {raw_name}")

    has_valid_verdef = (len(ver_idx_by_node) == len(EXPECTED_ELF_VERSION_NODES)) and not version_errors
    return defined_ocelot, non_ocelot, sorted(set(bad_undef)), has_valid_verdef, version_errors


def audit_shared_lib(so_path: Path, source_dir: Path) -> Tuple[int, List[str]]:
    errors: List[str] = []
    if not so_path.exists():
        return 0, [f"Shared library {so_path} does not exist"]
    map_path = source_dir / "cmake" / "ocelot.map"
    hdr_path = source_dir / "include" / "ocelot.h"
    if not map_path.is_file():
        return 0, [f"Missing version map {map_path}"]
    if not hdr_path.is_file():
        return 0, [f"Missing public header {hdr_path}"]

    by_ver, map_errs = parse_expected_map_versioned_symbols(map_path)
    errors.extend(map_errs)
    if by_ver.get(EXPECTED_ELF_VERSION_NODE) != FROZEN_OCELOT_2_0_EXPORTS:
        got1 = by_ver.get(EXPECTED_ELF_VERSION_NODE, set())
        errors.append(
            f"{map_path}: OCELOT_2.0 manifest drift vs frozen 78-symbol ABI! "
            f"missing={sorted(FROZEN_OCELOT_2_0_EXPORTS - got1)}, "
            f"extra={sorted(got1 - FROZEN_OCELOT_2_0_EXPORTS)}"
        )
    if by_ver.get(EXPECTED_ELF_ADDITIVE_NODE) != FROZEN_OCELOT_2_1_EXPORTS:
        got2 = by_ver.get(EXPECTED_ELF_ADDITIVE_NODE, set())
        errors.append(
            f"{map_path}: OCELOT_2.1 manifest drift vs frozen 2-symbol additive ABI! "
            f"missing={sorted(FROZEN_OCELOT_2_1_EXPORTS - got2)}, "
            f"extra={sorted(got2 - FROZEN_OCELOT_2_1_EXPORTS)}"
        )

    macho_list = source_dir / "cmake" / "ocelot.exports"
    if not macho_list.is_file():
        errors.append(f"Missing Mach-O export list {macho_list}")
    else:
        exports = macho_list.read_text(encoding="utf-8").splitlines()
        if sorted(exports) != sorted("_" + name for name in FROZEN_ALL_OCELOT_EXPORTS):
            errors.append(f"{macho_list}: expected exactly the 50 underscored OCELOT_1.0 symbols")

    hdr_syms = parse_header_c_exports(hdr_path)
    if hdr_syms != FROZEN_ALL_OCELOT_EXPORTS:
        errors.append(
            f"{hdr_path}: header drift vs frozen 50-symbol (78 OCELOT_2.0) ABI! "
            f"missing={sorted(FROZEN_ALL_OCELOT_EXPORTS - hdr_syms)}, "
            f"extra={sorted(hdr_syms - FROZEN_ALL_OCELOT_EXPORTS)}"
        )

    raw_magic = so_path.read_bytes()[:4]
    is_macho = raw_magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe")
    if is_macho:
        nm_bin = pick_tool("llvm-nm-20", "llvm-nm", "aarch64-linux-gnu-nm", "nm")
        res = subprocess.run([nm_bin, "-gU", str(so_path)], check=True, capture_output=True, text=True)
        got_all, mo_errs = parse_macho_nm_exports(res.stdout)
        errors.extend(f"{so_path}: {e}" for e in mo_errs)
        if got_all != FROZEN_ALL_OCELOT_EXPORTS:
            errors.append(
                f"{so_path}: Mach-O export mismatch: missing={sorted(FROZEN_ALL_OCELOT_EXPORTS - got_all)}, "
                f"extra={sorted(got_all - FROZEN_ALL_OCELOT_EXPORTS)}"
            )
        return len(got_all), errors

    readelf_bin = (shutil.which("readelf") or shutil.which("llvm-readelf-20") or shutil.which("llvm-readelf") or shutil.which("aarch64-linux-gnu-readelf"))
    if not readelf_bin:
        return 0, [f"{so_path}: 'readelf' tool not found; cannot verify ELF dynamic ABI"]
    sec_out = subprocess.run([readelf_bin, "-S", "-W", str(so_path)], check=True, capture_output=True, text=True).stdout
    is_android_elf = ".note.android.ident" in sec_out
    expected_soname = "libocelot.so" if is_android_elf else "libocelot.so.2"
    dyn_out = subprocess.run([readelf_bin, "-d", "-W", str(so_path)], check=True, capture_output=True, text=True).stdout
    m_soname = re.search(r"\(SONAME\)\s+Library soname:\s*\[([^\]]+)\]", dyn_out)
    if not m_soname or m_soname.group(1).strip() != expected_soname:
        got_sn = m_soname.group(1).strip() if m_soname else "<missing>"
        errors.append(f"{so_path}: ELF DT_SONAME mismatch: expected '{expected_soname}', got '{got_sn}'")
    dynsym_out = subprocess.run([readelf_bin, "--dyn-syms", "-W", str(so_path)], check=True, capture_output=True, text=True).stdout
    ver_out = subprocess.run([readelf_bin, "-V", "-W", str(so_path)], check=True, capture_output=True, text=True).stdout
    got_syms, non_ocelot, bad_undef, has_verdef, ver_errs = parse_shared_readelf(dynsym_out, ver_out, expected_soname=expected_soname)
    for ve in ver_errs:
        errors.append(f"{so_path}: ELF version metadata error: {ve}")
    if not has_verdef and not ver_errs:
        errors.append(f"{so_path}: missing valid OCELOT_1.0 / OCELOT_2.0 version definitions")
    if non_ocelot:
        errors.append(f"{so_path}: unexpected/malformed dynamic exports: {non_ocelot[:8]}")
    if bad_undef:
        errors.append(f"{so_path}: forbidden undefined C++ runtime imports: {bad_undef}")
    if got_syms != FROZEN_ALL_OCELOT_EXPORTS:
        errors.append(
            f"{so_path}: OCELOT_1.0/2.0 symbol set mismatch: "
            f"missing={sorted(FROZEN_ALL_OCELOT_EXPORTS - got_syms)}, "
            f"extra={sorted(got_syms - FROZEN_ALL_OCELOT_EXPORTS)}"
        )
    return len(got_syms), errors


def parse_consumer_obj_nm_undef(nm_stdout: str, *, macho: bool = False) -> Tuple[Set[str], List[str]]:
    """Extract normalized strong-undefined ('U') ocelot* imports from `nm -u <consumer.o>`,
    rejecting weak ('w'/'v'), `@`-suffixed, or missing-underscore Mach-O ocelot* references
    (R5-P2-02, R7-P2-01, R8-P2-01)."""
    strong_ocelot: Set[str] = set()
    bad_entries: List[str] = []
    for raw in nm_stdout.splitlines():
        parts = raw.strip().split()
        if not parts:
            continue
        if len(parts) == 1:
            # Bare 1-column `nm -u` output is Mach-O format: require canonical single leading `_` and zero `@`!
            rname = parts[0]
            if not rname.lstrip("_").lower().startswith("ocelot"):
                continue
            if not rname.startswith("_ocelot") or "@" in rname:
                bad_entries.append(raw.strip())
                continue
            strong_ocelot.add(rname[1:])
            continue
        stype, rname = parts[-2], parts[-1]
        if not rname.lstrip("_").lower().startswith("ocelot"):
            continue
        if macho:
            if stype != "U" or not rname.startswith("_ocelot") or "@" in rname:
                bad_entries.append(f"{stype} {rname}")
                continue
            strong_ocelot.add(rname[1:])
        else:
            if stype != "U" or not rname.lower().startswith("ocelot") or "@" in rname:
                bad_entries.append(f"{stype} {rname}")
                continue
            strong_ocelot.add(rname)
    return strong_ocelot, bad_entries


def parse_consumer_macho_nm_imports(nm_stdout: str) -> Tuple[Set[str], List[str]]:
    """Parse Mach-O `nm -m` output, requiring canonical single leading `_` underscore and
    preserving the complete symbol spelling without stripping `@...` suffixes (R7-P2-01, R8-P2-01)."""
    if "(undefined)" not in nm_stdout and "(__" not in nm_stdout:
        return parse_consumer_obj_nm_undef(nm_stdout, macho=True)
    strong_ocelot: Set[str] = set()
    bad_entries: List[str] = []
    for raw in nm_stdout.splitlines():
        cleaned = re.sub(r"\s*\(from [^)]*\)\s*$", "", raw.strip())
        cleaned = cleaned.replace("[referenced dynamically]", " ").strip()
        if not cleaned:
            continue
        parts = cleaned.split()
        if not parts:
            continue
        rname = parts[-1]
        if not rname.lstrip("_").lower().startswith("ocelot"):
            continue
        if not rname.startswith("_ocelot") or "@" in rname:
            bad_entries.append(raw.strip())
            continue
        base = rname[1:]
        if "(undefined)" in parts:
            meta = parts[:-1]
            if "weak" in meta or "external" not in meta:
                bad_entries.append(raw.strip())
            else:
                strong_ocelot.add(base)
        elif any(p.startswith("(__") for p in parts):
            if base in FROZEN_ALL_OCELOT_EXPORTS:
                bad_entries.append(f"defined-locally {raw.strip()}")
    return strong_ocelot, bad_entries


def parse_consumer_elf_dynsym_imports(dynsym_stdout: str) -> Tuple[Dict[str, str], List[str]]:
    """Extract strong GLOBAL DEFAULT UND `ocelot*` imports with exact `@OCELOT_1.0` / `@OCELOT_2.0`
    version tags from `readelf --dyn-syms -W <consumer_exe>`, rejecting weak or unversioned imports (R5-P2-02)."""
    ver_by_sym: Dict[str, str] = {}
    bad_entries: List[str] = []
    for line in dynsym_stdout.splitlines():
        m = READELF_DYNSYM_RE.match(line)
        if not m:
            continue
        _num_s, sym_type, bind, vis, ndx, rest = m.groups()
        if ndx != "UND" or not rest.strip():
            continue
        raw_tok = rest.strip().split()[0]
        base = raw_tok.split("@", 1)[0]
        if not base.lower().startswith("ocelot"):
            continue
        if bind != "GLOBAL" or vis != "DEFAULT" or sym_type not in ("FUNC", "NOTYPE") or "@@" in raw_tok or "@" not in raw_tok:
            bad_entries.append(f"{sym_type} {bind} {vis} {ndx} {raw_tok}")
            continue
        sym_name, vnode = raw_tok.split("@", 1)
        if sym_name in ver_by_sym and ver_by_sym[sym_name] != vnode:
            bad_entries.append(f"conflicting versions for {sym_name}: {ver_by_sym[sym_name]} vs {vnode}")
            continue
        ver_by_sym[sym_name] = vnode
    return ver_by_sym, bad_entries


def _parse_version_map_manifest(map_path: Path) -> Tuple[Dict[str, str], List[str]]:
    """Parse independent `cmake/ocelot.map` symbol->version manifest for R5-P2-02 cross-verification."""
    if not map_path.is_file():
        return {}, [f"missing version script {map_path}"]
    txt = _strip_version_map_comments(map_path.read_text(encoding="utf-8"))
    manifest: Dict[str, str] = {}
    errs: List[str] = []
    all_blks = list(re.finditer(r"([A-Za-z0-9_.]*)\s*\{([^}]*)\}\s*([^;]*);", txt, re.S))
    if (
        txt.count("{") != 2 or txt.count("}") != 2 or len(all_blks) != 2
        or (all_blks[0].group(1).strip(), all_blks[0].group(3).strip()) != (EXPECTED_ELF_VERSION_NODE, "")
        or (all_blks[1].group(1).strip(), all_blks[1].group(3).strip()) != (EXPECTED_ELF_ADDITIVE_NODE, EXPECTED_ELF_VERSION_NODE)
    ):
        errs.append(f"{map_path}: version script must contain OCELOT_2.0 and OCELOT_2.1 : OCELOT_2.0 blocks")
    elif (txt[:all_blks[0].start()] + txt[all_blks[0].end():all_blks[1].start()] + txt[all_blks[1].end():]).strip():
        errs.append(f"{map_path}: unexpected tokens outside OCELOT_2.0/2.1 blocks")
    for m_blk in all_blks:
        vnode, body = m_blk.group(1), m_blk.group(2)
        g_sec = body.split("local:", 1)[0]
        if "global:" in g_sec:
            g_sec = g_sec.split("global:", 1)[1]
        for tok in g_sec.split(";"):
            s = tok.strip()
            if not s:
                continue
            if "*" in s or s in manifest:
                errs.append(f"{map_path}: invalid or duplicate map entry '{s}'")
            else:
                manifest[s] = vnode
    return manifest, errs


def audit_consumer_abi_imports(build_dir: Path, source_dir: Path) -> List[str]:
    """Enforce exact normalized 78-symbol OCELOT_2.0 import set
    and linked ELF symbol versions on test_c99_abi."""
    errs: List[str] = []
    map_manifest, map_errs = _parse_version_map_manifest(source_dir / "cmake" / "ocelot.map")
    errs.extend(map_errs)
    if map_manifest and map_manifest != EXPECTED_SYMBOL_VERSIONS:
        errs.append("cmake/ocelot.map manifest diverges from frozen EXPECTED_SYMBOL_VERSIONS")

    exp_v1_vers = {s: EXPECTED_ELF_VERSION_NODE for s in FROZEN_OCELOT_1_0_EXPORTS}
    exp_all_vers = dict(EXPECTED_SYMBOL_VERSIONS)

    nm_bin = (
        shutil.which("nm")
        or shutil.which("llvm-nm-20")
        or shutil.which("llvm-nm")
        or shutil.which("aarch64-linux-gnu-nm")
    )
    readelf_bin = (
        shutil.which("readelf")
        or shutil.which("llvm-readelf-20")
        or shutil.which("llvm-readelf")
        or shutil.which("aarch64-linux-gnu-readelf")
    )
    if not nm_bin:
        return [f"{build_dir}: 'nm' tool not found for --check-consumer-imports"]

    specs = (
        (
            "test_c99_abi",
            list(build_dir.glob("CMakeFiles/test_c99_abi.dir/**/test_c99_abi.c.o")),
            build_dir / "test_c99_abi",
            FROZEN_ALL_OCELOT_EXPORTS,
            exp_all_vers,
        ),
    )

    for label, obj_cands, exe_path, exp_set, exp_vers in specs:
        obj_is_macho = (len(obj_cands) == 1 and obj_cands[0].is_file() and is_any_macho(obj_cands[0]))
        obj_is_elf = (len(obj_cands) == 1 and obj_cands[0].is_file() and obj_cands[0].read_bytes()[:4] == b"\x7fELF")
        build_has_dylib = bool(list(build_dir.glob("libocelot*.dylib")))
        build_has_so = bool(list(build_dir.glob("libocelot.so*")))
        expect_macho = obj_is_macho or (not obj_is_elf and build_has_dylib and not build_has_so)
        macho_nm_bin = pick_tool("llvm-nm-20", "llvm-nm", "nm") if (obj_is_macho or expect_macho) else nm_bin

        if len(obj_cands) != 1 or not obj_cands[0].is_file():
            errs.append(f"{build_dir}: expected unique {label}.c.o consumer object, found {obj_cands}")
        elif obj_is_macho:
            r_mnm = subprocess.run([macho_nm_bin, "-m", str(obj_cands[0])], capture_output=True, text=True)
            if r_mnm.returncode == 0:
                got_obj, bad_obj = parse_consumer_macho_nm_imports(r_mnm.stdout)
            else:
                nm_out = subprocess.run([macho_nm_bin, str(obj_cands[0])], check=True, capture_output=True, text=True).stdout
                got_obj, bad_obj = parse_consumer_obj_nm_undef(nm_out, macho=True)
            if bad_obj:
                errs.append(f"{obj_cands[0]}: forbidden weak/non-standard ocelot imports: {bad_obj}")
            if got_obj != exp_set:
                errs.append(
                    f"{obj_cands[0]}: consumer object import set mismatch: "
                    f"missing={sorted(exp_set - got_obj)}, extra={sorted(got_obj - exp_set)}"
                )
        else:
            nm_out = subprocess.run([nm_bin, "-u", str(obj_cands[0])], check=True, capture_output=True, text=True).stdout
            got_obj, bad_obj = parse_consumer_obj_nm_undef(nm_out)
            if bad_obj:
                errs.append(f"{obj_cands[0]}: forbidden weak/non-standard ocelot imports: {bad_obj}")
            if got_obj != exp_set:
                errs.append(
                    f"{obj_cands[0]}: consumer object import set mismatch: "
                    f"missing={sorted(exp_set - got_obj)}, extra={sorted(got_obj - exp_set)}"
                )

        if not exe_path.is_file():
            errs.append(f"{exe_path}: consumer executable missing")
        elif not expect_macho:
            hdr4 = exe_path.read_bytes()[:4]
            if hdr4 != b"\x7fELF":
                errs.append(
                    f"{exe_path}: expected linked ELF consumer executable on ELF build (got non-ELF header {hdr4!r})"
                )
            else:
                elf_exe_err, _ = verify_linked_elf_arch(exe_path, is_library=False)
                if elf_exe_err is not None:
                    errs.append(
                        f"{exe_path}: expected linked ELF consumer executable on ELF build ({elf_exe_err})"
                    )
                elif not readelf_bin:
                    errs.append(f"{exe_path}: 'readelf' tool not found for ELF consumer version check")
                else:
                    dyn_out = subprocess.run([readelf_bin, "--dyn-syms", "-W", str(exe_path)], check=True, capture_output=True, text=True).stdout
                    got_vers, bad_dyn = parse_consumer_elf_dynsym_imports(dyn_out)
                    if bad_dyn:
                        errs.append(f"{exe_path}: forbidden weak/unversioned ELF ocelot imports: {bad_dyn}")
                    if got_vers != exp_vers:
                        missing_k = sorted(set(exp_vers) - set(got_vers))
                        extra_k = sorted(set(got_vers) - set(exp_vers))
                        wrong_v = sorted(
                            f"{k}: got @{got_vers[k]}, expected @{exp_vers[k]}"
                            for k in (set(exp_vers) & set(got_vers))
                            if got_vers[k] != exp_vers[k]
                        )
                        errs.append(
                            f"{exe_path}: linked ELF consumer import/version mismatch: "
                            f"missing={missing_k}, extra={extra_k}, wrong_version={wrong_v}"
                        )
        else:
            if not is_macho_filetype(exe_path, 2):
                errs.append(
                    f"{exe_path}: expected linked Mach-O consumer executable (MH_EXECUTE) on Mach-O build (got header {exe_path.read_bytes()[:16]!r})"
                )
            else:
                r_enm = subprocess.run([macho_nm_bin, "-m", str(exe_path)], capture_output=True, text=True)
                if r_enm.returncode == 0:
                    got_exe, bad_exe = parse_consumer_macho_nm_imports(r_enm.stdout)
                else:
                    exe_nm = subprocess.run([macho_nm_bin, str(exe_path)], check=True, capture_output=True, text=True).stdout
                    got_exe, bad_exe = parse_consumer_obj_nm_undef(exe_nm, macho=True)
                if bad_exe:
                    errs.append(f"{exe_path}: forbidden weak/non-standard Mach-O ocelot imports: {bad_exe}")
                if got_exe != exp_set:
                    errs.append(
                        f"{exe_path}: linked Mach-O consumer import set mismatch: "
                        f"missing={sorted(exp_set - got_exe)}, extra={sorted(got_exe - exp_set)}"
                    )
    return errs


# ============================================================================
# 7. Build Object Discovery & Linked-ELF Per-Symbol Tier Verification
# ============================================================================

def audit_objects(
    build_dir: Path,
    expected_objs: Sequence[Path],
    obj_flags: Dict[Path, Set[str]],
    *,
    max_stack_bytes: int = 12288,
    allow_o0_debug: bool = False,
    allow_relaxed_simd: bool = False,
) -> Tuple[int, Dict[str, List[Path]], Dict[str, Set[str]], List[str]]:
    errors: List[str] = []
    discovered: Set[Path] = set()
    for exp in expected_objs:
        if not exp.exists():
            errors.append(f"Missing compiled object {exp} listed in compile_commands.json (partial build?)")
        else:
            discovered.add(exp.resolve())

    if not discovered:
        for p in build_dir.rglob("ocelot*.o"):
            if "CMakeFiles" in p.parts:
                discovered.add(p.resolve())

    objs = sorted(discovered)
    if not objs:
        return 0, {}, {}, [f"No compiled Ocelot object files found under {build_dir}"]

    objdump_hdr_bin = pick_tool("llvm-objdump-20", "llvm-objdump", "aarch64-linux-gnu-objdump", "objdump")
    objs_by_tier: Dict[str, List[Path]] = {}
    tier_flags: Dict[str, Set[str]] = {}

    for obj in objs:
        name = obj.name
        tier = classify_tu_tier(name)
        objs_by_tier.setdefault(tier, []).append(obj)
        flags = obj_flags.get(obj, set())
        tier_flags.setdefault(tier, set()).update(flags)

        opt_flags = {f for f in flags if f in ("-O1", "-O2", "-O3", "-Os", "-Oz", "-Ofast")}
        if allow_o0_debug and opt_flags:
            errors.append(f"{obj}: --allow-o0-debug cannot be used on optimized build ({sorted(opt_flags)})")
        is_o0_relaxed = allow_o0_debug and not opt_flags

        errors.extend(
            audit_su_for_obj(
                obj,
                max_stack_bytes=max_stack_bytes,
                require_su=True,
                allow_size_overflow=is_o0_relaxed,
            )
        )

        if tier == "SVE2":
            errors.extend(audit_obj_hygiene(obj, use_llvm=True))
            errors.extend(audit_sve2_leaf(obj))
            continue

        raw_magic = obj.read_bytes()[:4]
        if raw_magic == b"\x00asm" or tier == "WASM_SIMD128":
            errors.extend(
                audit_wasm_obj(
                    obj,
                    require_simd_ops=(tier == "WASM_SIMD128"),
                    max_stack_bytes=max_stack_bytes,
                    require_su=False,  # already checked above
                    allow_relaxed_simd=(allow_relaxed_simd and tier == "WASM_SIMD128"),
                )
            )
            continue

        obj_hdr = subprocess.run([objdump_hdr_bin, "-h", str(obj)], check=True, capture_output=True, text=True)
        fmt_tok = extract_objdump_file_format(obj_hdr.stdout)
        if any(k in fmt_tok for k in ("aarch64", "arm64")) or tier in ("NEON_V80", "NEON_PMULL", "NEON_SHA3"):
            errors.extend(
                audit_arm64_obj(
                    obj,
                    allow_crypto_pmull_aes=(tier in ("NEON_PMULL", "NEON_SHA3")),
                    allow_sha3_eor3=(tier == "NEON_SHA3"),
                    allow_sha3_per_symbol=(tier == "NEON_PMULL"),
                    check_q_spills=(not is_o0_relaxed),
                    forbid_all_simd=(tier in ("BASELINE", "SCALAR")),
                    max_stack_bytes=max_stack_bytes,
                    require_su=False,  # already checked above
                )
            )
            continue

        is_arm32_obj = any(k in fmt_tok for k in ("elf32-littlearm", "elf32-arm"))
        if is_arm32_obj:
            errors.extend(audit_obj_hygiene(obj, use_llvm=True))
            objdump_arm32 = pick_tool("llvm-objdump-20", "llvm-objdump", "arm-linux-gnueabihf-objdump", "objdump")
            dis_raw = subprocess.run([objdump_arm32, "-d", "-C", str(obj)], check=True, capture_output=True, text=True).stdout
            mnemonics, _, _ = parse_disassembly_text(dis_raw)
            if not mnemonics:
                errors.append(f"{obj}: 32-bit ARM disassembly produced 0 instructions")
            bad_undef = next((m for m in mnemonics if m.lower() in ("(bad)", "<unknown>", "udf")), None)
            if bad_undef:
                errors.append(f"{obj}: invalid/undefined 32-bit ARM instruction '{bad_undef}'")
            continue

        is_x86_64 = any(k in fmt_tok for k in ("x86-64", "x86_64", "amd64"))
        errors.extend(audit_obj_hygiene(obj))
        objdump_x86 = (
            pick_tool("objdump", "llvm-objdump-20", "llvm-objdump")
            if platform.machine().lower() in ("x86_64", "amd64")
            else pick_tool("llvm-objdump-20", "llvm-objdump", "x86_64-linux-gnu-objdump", "objdump")
        )
        dis_raw = subprocess.run([objdump_x86, "-d", "-C", str(obj)], check=True, capture_output=True, text=True).stdout
        mnemonics, asm, fn_mnemonics = parse_disassembly_text(dis_raw)
        sec_funcs = parse_x86_disassembly_funcs_with_sections(dis_raw)
        parsed_funcs = [(fn, ins) for _sec, fn, ins in sec_funcs]
        jtab_by_fi = _extract_x86_elf_per_jmp_targets_by_fn_idx(obj, sec_funcs) if is_x86_64 else {}
        errors.extend(
            check_x86_tu_isa_rules(
                str(obj),
                name,
                mnemonics,
                asm,
                fn_mnemonics,
                parsed_funcs,
                is_x86_64=is_x86_64,
                allow_avx2_aesni=("-maes" in flags),
                allow_avx512_aesni=("-maes" in flags),
                allow_avx512_vpclmul=("-mvpclmulqdq" in flags),
                allow_avx512_cd=("-mavx512cd" in flags),
                allow_fma=("-mfma" in flags),
                allow_avx512_vnni=("-mavx512vnni" in flags),
                check_zmm_spills=(not is_o0_relaxed),
                jtab_targets_by_fn_idx=jtab_by_fi,
            )
        )
    return len(objs), objs_by_tier, tier_flags, errors


def build_symbol_tier_map(
    objs_by_tier: Dict[str, List[Path]], errors: List[str], *, macho: bool = False,
) -> Dict[str, str]:
    sym_to_tier: Dict[str, str] = {}
    norm_to_tier: Dict[str, str] = {}
    nm_bin = pick_tool("nm", "llvm-nm-20", "llvm-nm", "aarch64-linux-gnu-nm")
    llvm_nm_bin = pick_tool("llvm-nm-20", "llvm-nm", "aarch64-linux-gnu-nm", "nm")
    macho_nm_bin = pick_tool("llvm-nm-20", "llvm-nm", "nm")
    for tier, objs in objs_by_tier.items():
        if tier == "WASM_SIMD128":
            continue
        for obj in objs:
            hdr20 = obj.read_bytes()[:20] if obj.is_file() else b""
            if macho or is_any_macho(obj):
                use_nm = macho_nm_bin
            elif len(hdr20) >= 20 and hdr20[:4] == b"\x7fELF" and struct.unpack_from("<H", hdr20, 18)[0] == 183:
                use_nm = llvm_nm_bin
            else:
                use_nm = nm_bin
            nm_opts = ["-U"] if macho else ["-C", "--defined-only"]
            nm_out = subprocess.run([use_nm, *nm_opts, str(obj)], check=True, capture_output=True, text=True).stdout
            for line in nm_out.splitlines():
                parts = line.split(None, 2)
                if len(parts) == 3 and parts[1] in ("T", "t", "W", "w"):
                    sym = parts[2]
                    if sym.startswith(".L") or ARM_ELF_MAPPING_SYM_RE.match(sym) or (macho and re.fullmatch(r"ltmp[0-9]+", sym)):
                        continue
                    eff_tier = "NEON_SHA3" if (tier == "NEON_PMULL" and is_neon_sha3_symbol(sym)) else tier
                    prev = sym_to_tier.get(sym)
                    if prev is not None and prev != eff_tier:
                        errors.append(f"Symbol '{sym}' defined in conflicting ISA tiers: {prev} vs {eff_tier}")
                        continue
                    nsym = normalize_clone_name(sym)
                    nprev = norm_to_tier.get(nsym)
                    if nprev is not None and nprev != eff_tier:
                        errors.append(f"Symbol '{sym}' (canonical '{nsym}') defined in conflicting ISA tiers: {nprev} vs {eff_tier}")
                        continue
                    sym_to_tier[sym] = eff_tier
                    norm_to_tier[nsym] = eff_tier
    return sym_to_tier


def is_any_macho(path: Path) -> bool:
    if not path.is_file():
        return False
    with path.open("rb") as f:
        hdr = f.read(4)
    if len(hdr) < 4:
        return False
    (magic,) = struct.unpack("<I", hdr)
    return magic in (0xFEEDFACF, 0xFEEDFACE, 0xCAFEBABE, 0xBEBAFECA, 0xCFFAEDFE, 0xCEFAEDFE)


def is_macho_filetype(path: Path, expected_filetype: int) -> bool:
    """Verify single-arch (32/64-bit, LE/BE) Mach-O filetype (e.g. MH_EXECUTE=2, MH_DYLIB=6 — R7-P2-02)."""
    if not path.is_file():
        return False
    with path.open("rb") as f:
        hdr = f.read(16)
    if len(hdr) < 16:
        return False
    (magic_le,) = struct.unpack("<I", hdr[:4])
    if magic_le in (0xFEEDFACF, 0xFEEDFACE):
        _m, _cpu, _sub, filetype = struct.unpack("<IIII", hdr)
        return filetype == expected_filetype
    if magic_le in (0xCFFAEDFE, 0xCEFAEDFE):
        _m, _cpu, _sub, filetype = struct.unpack(">IIII", hdr)
        return filetype == expected_filetype
    return False


def get_linked_macho_cputype(path: Path) -> Optional[int]:
    if not path.is_file():
        return None
    with path.open("rb") as f:
        hdr = f.read(16)
    if len(hdr) < 16:
        return None
    magic, cputype, _cpusubtype, filetype = struct.unpack("<IIII", hdr)
    # MH_EXECUTE = 2, MH_DYLIB = 6; CPU_TYPE_ARM64 = 0x0100000C, CPU_TYPE_X86_64 = 0x01000007
    if magic == 0xFEEDFACF and cputype in (0x0100000C, 0x01000007) and filetype in (2, 6):
        return cputype
    return None


def is_arm64_macho(path: Path) -> bool:
    return get_linked_macho_cputype(path) == 0x0100000C


def is_supported_linked_macho(path: Path) -> bool:
    return get_linked_macho_cputype(path) is not None


def audit_linked_macho(
    path: Path,
    tiers: Dict[str, str],
    errors: List[str],
    *,
    library: bool,
    tier_flags: Optional[Dict[str, Set[str]]] = None,
) -> None:
    """Check every dylib function and the Ocelot code statically linked into tests (arm64 & x86_64 Mach-O)."""
    exp_ft = 6 if library else 2
    if not is_macho_filetype(path, exp_ft):
        errors.append(
            f"{path}: expected Mach-O {'MH_DYLIB (6)' if library else 'MH_EXECUTE (2)'} for {'shared library' if library else 'executable'}"
        )
        return
    cputype = get_linked_macho_cputype(path)
    if cputype is None:
        errors.append(f"{path}: expected arm64 or x86_64 64-bit Mach-O")
        return
    tool = pick_tool("llvm-objdump-20", "llvm-objdump", "objdump")
    if cputype == 0x01000007:
        dis = subprocess.check_output(
            [tool, "-d", "-C", "--show-raw-insn", "--section=__text", str(path)],
            text=True,
        )
        default_tier = "BASELINE" if library else "HOST_BASELINE"
        insn_count, _ = audit_disassembly_by_symbol_tier(
            path.name,
            dis,
            tiers,
            errors,
            default_unmapped_tier=default_tier,
            tier_flags=tier_flags or {},
            is_arm64=False,
        )
        if insn_count == 0:
            errors.append(f"{path}: decoded 0 machine instructions in x86_64 Mach-O")
        return
    dis = subprocess.check_output([tool, "-d", "--section=__text", str(path)], text=True)
    matched = 0
    for block in re.split(r"(?m)^(?=[0-9a-fA-F]+ <)", dis):
        header = X86_SYM_HDR_RE.match(block.partition("\n")[0])
        if not header:
            continue
        sym = header.group(1)
        tier = tiers.get(sym)
        if tier is None:
            # Tests also contain host code and the C99 smoke test links dynamically.
            if not library and not sym.startswith(("_ocelot_", "__ZN6ocelot")):
                continue
            tier = "BASELINE"
        else:
            matched += 1
        ops, asm, _ = parse_disassembly_text(block)
        errors.extend(check_arm64_disassembly_rules(
            f"{path.name} <{sym}>", ops, asm,
            allow_crypto_pmull_aes=(tier in ("NEON_PMULL", "NEON_SHA3")),
            allow_sha3_eor3=(tier == "NEON_SHA3"),
            forbid_all_simd=(tier in ("BASELINE", "SCALAR")),
        ))
    if not matched and not library and path.name == "test_c99_abi":
        nm = pick_tool("llvm-nm-20", "llvm-nm", "nm")
        imports = subprocess.check_output([nm, "-u", str(path)], text=True)
        if "_ocelot_api_version" in imports.split() and parse_disassembly_text(dis)[0]:
            return
    if not matched:
        errors.append(f"{path}: no Ocelot symbol mapped to a compiled object")


def verify_linked_elf_arch(elf_path: Path, *, is_library: bool = False) -> Tuple[Optional[str], int]:
    if not elf_path.is_file():
        return f"linked ELF does not exist: {elf_path}", 0
    raw = elf_path.read_bytes()
    if len(raw) < 52 or raw[:4] != b"\x7fELF":
        return f"not an ELF file: {elf_path}", 0
    elf_class = raw[4]
    if elf_class not in (1, 2) or raw[5] != 1:
        return f"expected 32/64-bit little-endian ELF: {elf_path}", 0
    if elf_class == 2:
        if len(raw) < 64:
            return f"truncated 64-bit ELF header: {elf_path}", 0
        e_type, e_machine, _ev, e_entry, e_phoff, _eshoff, _efl, _eehsz, e_phentsize, e_phnum = (
            struct.unpack_from("<HHIQQQIHHH", raw, 16)
        )
        valid_machines = (62, 183)  # EM_X86_64=62, EM_AARCH64=183
    else:
        e_type, e_machine, _ev, e_entry, e_phoff, _eshoff, _efl, _eehsz, e_phentsize, e_phnum = (
            struct.unpack_from("<HHIIIIIHHHH", raw, 16)
        )
        valid_machines = (40,)  # EM_ARM=40 (`armeabi-v7a`)
    if e_type not in (2, 3):  # ET_EXEC=2, ET_DYN=3
        return f"expected ET_EXEC/ET_DYN linked ELF, got e_type={e_type} (ET_REL rejected)", 0
    if e_machine not in valid_machines:
        return f"expected x86-64 (62), AArch64 (183), or 32-bit ARM (40) linked ELF, got class={elf_class} e_machine={e_machine}", 0
    if is_library:
        if e_type != 3:
            return f"expected ET_DYN (3) shared library ELF, got e_type={e_type}", 0
    else:
        # R7-P2-02: Distinguish linked executables (ET_EXEC or PIE ET_DYN) from zero-entry shared objects!
        if e_entry == 0:
            return f"expected non-zero e_entry for linked ELF executable, got zero-entry shared object (e_type={e_type})", 0
        min_phent = 56 if elf_class == 2 else 32
        if e_type == 3 and e_phoff > 0 and e_phentsize >= min_phent and e_phnum > 0:
            ph_types: Set[int] = set()
            has_df_1_pie = False
            for pi in range(e_phnum):
                poff = e_phoff + pi * e_phentsize
                if elf_class == 2 and poff + 56 <= len(raw):
                    p_type, _p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = (
                        struct.unpack_from("<IIQQQQQQ", raw, poff)
                    )
                    ph_types.add(p_type)
                    if p_type == 2 and p_filesz >= 16 and p_offset + 16 <= len(raw):  # PT_DYNAMIC
                        dyn_end = min(len(raw), p_offset + p_filesz)
                        for doff in range(p_offset, dyn_end - 15, 16):
                            d_tag, d_val = struct.unpack_from("<QQ", raw, doff)
                            if d_tag == 0:
                                break
                            if d_tag == 0x6FFFFFFB and (d_val & 0x08000000) != 0:
                                has_df_1_pie = True
                                break
                elif elf_class == 1 and poff + 32 <= len(raw):
                    p_type, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_flags, _p_align = (
                        struct.unpack_from("<IIIIIIII", raw, poff)
                    )
                    ph_types.add(p_type)
                    if p_type == 2 and p_filesz >= 8 and p_offset + 8 <= len(raw):  # PT_DYNAMIC
                        dyn_end = min(len(raw), p_offset + p_filesz)
                        for doff in range(p_offset, dyn_end - 7, 8):
                            d_tag, d_val = struct.unpack_from("<II", raw, doff)
                            if d_tag == 0:
                                break
                            if d_tag == 0x6FFFFFFB and (d_val & 0x08000000) != 0:
                                has_df_1_pie = True
                                break
                elif poff + 4 <= len(raw):
                    ph_types.add(struct.unpack_from("<I", raw, poff)[0])
            if 2 in ph_types and 3 not in ph_types and not has_df_1_pie:
                return "expected PT_INTERP or DF_1_PIE static-PIE flag in ET_DYN ELF executable, got shared library ET_DYN", 0
    return None, e_machine


def verify_x86_64_linked_elf(elf_path: Path) -> Optional[str]:
    err, e_machine = verify_linked_elf_arch(elf_path)
    if err is not None:
        return err
    if e_machine != 62:
        return f"expected x86-64 linked ELF (EM_X86_64=62), got e_machine={e_machine}"
    return None


def audit_disassembly_by_symbol_tier(
    label: str,
    dis_text: str,
    sym_to_tier: Dict[str, str],
    errors: List[str],
    *,
    default_unmapped_tier: str = "BASELINE",
    tier_flags: Optional[Dict[str, Set[str]]] = None,
    is_arm64: Optional[bool] = None,
) -> Tuple[int, int]:
    norm_to_tier: Dict[str, str] = {}
    ambiguous_norms: Set[str] = set()
    for k, t in sym_to_tier.items():
        nk = normalize_clone_name(k)
        prev = norm_to_tier.get(nk)
        if prev is not None and prev != t:
            ambiguous_norms.add(nk)
            errors.append(f"{label}: ambiguous canonical symbol ownership for '{nk}': {prev} vs {t}")
        else:
            norm_to_tier[nk] = t

    tf = tier_flags or {}
    allow_avx2_aesni = "-maes" in tf.get("AVX2", set())
    allow_avx512_aesni = "-maes" in tf.get("AVX512", set())
    allow_avx512_vpclmul = "-mvpclmulqdq" in tf.get("AVX512", set())
    allow_avx512_cd = "-mavx512cd" in (tf.get("AVX512", set()) | tf.get("AVX512_GFNI", set()))
    allow_fma_by_tier = {t: ("-mfma" in fl) for t, fl in tf.items()}
    allow_vnni = "-mavx512vnni" in (tf.get("AVX512", set()) | tf.get("AVX512_GFNI", set()))

    if is_arm64 is None:
        header_low = "\n".join(dis_text.splitlines()[:8]).lower()
        arch_is_arm64 = bool(
            re.search(r"file format\s+(?:elf64-(?:little|big)aarch64|mach-o[- ]arm64)", header_low)
        )
    else:
        arch_is_arm64 = is_arm64

    cur_sec = ".text"
    cur_sym = ""
    insn_count = 0
    leaks = 0
    for line in dis_text.splitlines():
        ms = X86_SEC_HDR_RE.match(line.strip())
        if ms:
            cur_sec = ms.group(1)
            cur_sym = ""
            continue
        mh = X86_SYM_HDR_RE.match(line.strip())
        if mh and "\t" not in line:
            if not ARM_ELF_MAPPING_SYM_RE.match(mh.group(1)):
                cur_sym = mh.group(1)
            continue
        if cur_sec.startswith(".plt") and (cur_sym.endswith("@plt") or cur_sym == ".plt"):
            continue
        if cur_sym not in sym_to_tier:
            if (cur_sym == "_init" and cur_sec == ".init") or (cur_sym == "_fini" and cur_sec == ".fini"):
                continue
            if cur_sym in CRT_TEXT_SKIP_SYMS and cur_sec == ".text":
                continue
            if ARM_OUTLINE_ATOMIC_SYM_RE.match(cur_sym) and cur_sec == ".text":
                continue

        if arch_is_arm64:
            ma = ARM_INSN_WORD_RE.match(line)
            mi = None if ma else (X86_INSN_GNU_RE.match(line) or X86_INSN_LLVM_RE.match(line))
            if not ma and not mi:
                continue
        else:
            ma = None
            mi = X86_INSN_GNU_RE.match(line) or X86_INSN_LLVM_RE.match(line)
            if not mi:
                continue

        if arch_is_arm64:
            raw_code = (ma.group(3) if ma else mi.group(3)).strip()
            inst_no_comment = re.split(r"\s*(?://|;)\s*", raw_code, maxsplit=1)[0].strip()
            if not inst_no_comment:
                continue
            first_low = inst_no_comment.split()[0].lower()
            if first_low in ("<unknown>", "(bad)") or first_low.startswith("."):
                code = " ".join(inst_no_comment.split())
            else:
                code = " ".join(re.sub(r"<[^>]*>", "", inst_no_comment).split())
            if not code:
                continue
            insn_count += 1
            tier = resolve_symbol_tier(cur_sym, sym_to_tier, norm_to_tier, ambiguous_norms, default_unmapped_tier)
            if tier == "HOST_BASELINE":
                tok0 = code.split()[0].lower()
                base0 = tok0 if (tok0 in ("(bad)", "<unknown>") or tok0.startswith(".")) else tok0.split(".")[0]
                reason = (
                    f"invalid/undefined ARM64 instruction '{tok0}'"
                    if (base0 in ("(bad)", "<unknown>", "udf") or base0.startswith((".inst", ".word", ".byte")))
                    else None
                )
            elif tier == "NEON_PMULL":
                reason = check_arm64_single_insn(code, allow_crypto_pmull_aes=True, check_q_spills=True, forbid_all_simd=False)
            elif tier == "NEON_V80":
                reason = check_arm64_single_insn(code, allow_crypto_pmull_aes=False, check_q_spills=True, forbid_all_simd=False)
            else:
                reason = check_arm64_single_insn(code, allow_crypto_pmull_aes=False, check_q_spills=True, forbid_all_simd=True)
            if reason is not None:
                leaks += 1
                if leaks <= 5:
                    errors.append(f"{label}: {reason} in <{cur_sym}>: {line.strip()}")
            continue

        hex_bytes = mi.group(2).strip().lower()
        raw_code = mi.group(3).strip()
        code = re.split(r"\s*(?:#|//)\s*", raw_code, maxsplit=1)[0].strip()
        code = " ".join(code.split())
        if not code:
            continue
        mnem = code.split()[0].lower()
        insn_count += 1
        tier = resolve_symbol_tier(cur_sym, sym_to_tier, norm_to_tier, ambiguous_norms, default_unmapped_tier)
        reason = check_x86_single_insn(
            tier,
            mnem,
            code,
            hex_bytes,
            is_x86_64=True,
            allow_avx2_aesni=allow_avx2_aesni,
            allow_avx512_aesni=allow_avx512_aesni,
            allow_avx512_vpclmul=allow_avx512_vpclmul,
            allow_avx512_cd=allow_avx512_cd,
            allow_fma=allow_fma_by_tier.get(tier, False),
            allow_avx512_vnni=allow_vnni,
        )
        if reason is not None:
            leaks += 1
            if leaks <= 5:
                errors.append(f"{label}: {reason} in <{cur_sym}>: {line.strip()}")
    return insn_count, leaks


def read_elf_func_end_addrs(elf_path: Path) -> Dict[int, int]:
    readelf_bin = pick_tool("llvm-readelf-20", "llvm-readelf", "aarch64-linux-gnu-readelf", "readelf")
    out = subprocess.run(
        [readelf_bin, "-sW", str(elf_path)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    end_addrs: Dict[int, int] = {}
    sym_re = re.compile(r"^\s*\d+:\s+([0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+|\d+)\s+FUNC\b")
    for ln in out.splitlines():
        m = sym_re.match(ln)
        if not m:
            continue
        val = int(m.group(1), 16)
        sz = int(m.group(2), 0)
        if val > 0 and sz > 0:
            prev = end_addrs.get(val, 0)
            if val + sz > prev:
                end_addrs[val] = val + sz
    return end_addrs


def audit_arm64_disassembly_by_symbol_tier(
    label: str,
    dis_text: str,
    sym_to_tier: Dict[str, str],
    errors: List[str],
    *,
    default_unmapped_tier: str = "BASELINE",
    sym_end_addrs: Optional[Dict[int, int]] = None,
) -> int:
    norm_to_tier: Dict[str, str] = {}
    ambiguous_norms: Set[str] = set()
    for k, t in sym_to_tier.items():
        nk = normalize_clone_name(k)
        prev = norm_to_tier.get(nk)
        if prev is not None and prev != t:
            ambiguous_norms.add(nk)
            errors.append(f"{label}: ambiguous canonical symbol ownership for '{nk}': {prev} vs {t}")
        else:
            norm_to_tier[nk] = t

    cur_sec = ".text"
    cur_sym = ""
    cur_sym_end = 0
    fn_lines: Dict[str, List[str]] = {}
    fn_tier: Dict[str, str] = {}
    insn_count = 0
    arm_sym_hdr_re = re.compile(r"^(?:([0-9a-fA-F]+)\s+)?<(.+)>:\s*$")
    arm_ins_re = re.compile(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{8}|(?:[0-9a-fA-F]{2}\s+){3}[0-9a-fA-F]{2})\s+(.*)$")
    for line in dis_text.splitlines():
        ms = X86_SEC_HDR_RE.match(line.strip())
        if ms:
            cur_sec = ms.group(1)
            cur_sym = ""
            cur_sym_end = 0
            continue
        mh = arm_sym_hdr_re.match(line.strip())
        if mh and "\t" not in line:
            if not ARM_ELF_MAPPING_SYM_RE.match(mh.group(2)):
                cur_sym = mh.group(2)
                sym_start = int(mh.group(1), 16) if mh.group(1) else 0
                cur_sym_end = sym_end_addrs.get(sym_start, 0) if (sym_end_addrs and sym_start > 0) else 0
            continue
        if cur_sec.startswith(".plt") or cur_sym.endswith("@plt"):
            continue
        if cur_sym not in sym_to_tier:
            if cur_sec in (".init", ".fini") or cur_sym in CRT_TEXT_SKIP_SYMS:
                continue
        mi = arm_ins_re.match(line)
        if not mi:
            continue
        ins_addr = int(mi.group(1), 16)
        cand = re.split(r"\s*(?://|;|@)\s*", mi.group(2).strip(), maxsplit=1)[0].strip()
        if cur_sym_end > 0 and ins_addr >= cur_sym_end:
            ptoks = cand.split()
            if ptoks and (
                ptoks[0].lower() == "nop"
                or (len(ptoks) == 2 and ptoks[0].lower() == "udf" and ptoks[1].lower() in ("#0x0", "#0"))
            ):
                continue
        if not cand:
            continue
        insn_count += 1
        tier = resolve_symbol_tier(cur_sym, sym_to_tier, norm_to_tier, ambiguous_norms, default_unmapped_tier)
        if tier == "HOST_BASELINE":
            continue
        fn_tier[cur_sym] = tier
        fn_lines.setdefault(cur_sym, []).append(cand)

    for fn, lines in fn_lines.items():
        tier = fn_tier[fn]
        if tier == "SVE2":
            for ln in lines:
                parts = ln.split(None, 1)
                if not parts:
                    continue
                op = parts[0].lower()
                args = (parts[1] if len(parts) > 1 else "").split("<", 1)[0]
                if op not in SVE2_LEAF_ALLOWED_OPS or re.search(r"\b(?:w?sp|fp|x29|za|zt0)\b", args, re.IGNORECASE):
                    errors.append(f"{label}:{fn}: forbidden SVE2 leaf instruction or stack access: {ln}")
                    break
            continue
        mnems = [ln.split()[0].split(".")[0] for ln in lines if ln.split()]
        errs = check_arm64_disassembly_rules(
            f"{label}:{fn}",
            mnems,
            "\n".join(lines),
            allow_crypto_pmull_aes=(tier in ("NEON_PMULL", "NEON_SHA3")),
            allow_sha3_eor3=(tier == "NEON_SHA3"),
            check_q_spills=True,
            forbid_all_simd=(tier in ("BASELINE", "SCALAR")),
        )
        errors.extend(errs)
    return insn_count


def _audit_linked_targets(
    linked_targets: Sequence[Tuple[Path, bool]],
    objs_by_tier: Dict[str, List[Path]],
    tier_flags: Dict[str, Set[str]],
    errs: List[str],
) -> Tuple[int, int]:
    """Audit linked ELF/Mach-O targets deduplicated strictly by `(resolved_path, is_so)` so
    executable aliases to a shared library are never skipped after library auditing (R8-P2-03)."""
    verified_linked = 0
    verified_macho = 0
    has_macho = any(is_supported_linked_macho(lp) for lp, _ in linked_targets if lp.is_file())
    has_elf = any(not is_any_macho(lp) for lp, _ in linked_targets)
    sym_to_tier_elf = build_symbol_tier_map(objs_by_tier, errs, macho=False) if has_elf else {}
    sym_to_tier_macho = build_symbol_tier_map(objs_by_tier, errs, macho=True) if has_macho else {}
    seen_lnk: Set[Tuple[Path, bool]] = set()
    for lp, is_so in linked_targets:
        lnk_key = (lp.resolve(), is_so)
        if lnk_key in seen_lnk:
            continue
        seen_lnk.add(lnk_key)
        if is_any_macho(lp):
            if not is_supported_linked_macho(lp):
                errs.append(f"{lp}: expected arm64 or x86_64 Mach-O (MH_EXECUTE/MH_DYLIB)")
                continue
            audit_linked_macho(lp, sym_to_tier_macho, errs, library=is_so, tier_flags=tier_flags)
            verified_macho += 1
            continue
        audit_linked_elf(lp, sym_to_tier_elf, tier_flags, errs, is_library_so=is_so)
        verified_linked += 1
    return verified_linked, verified_macho


def audit_linked_elf(
    elf_path: Path,
    sym_to_tier: Dict[str, str],
    tier_flags: Dict[str, Set[str]],
    errors: List[str],
    *,
    is_library_so: bool,
) -> int:
    elf_err, e_machine = verify_linked_elf_arch(elf_path, is_library=is_library_so)
    if elf_err is not None:
        errors.append(f"{elf_path.name}: {elf_err}")
        return 0
    if e_machine == 40:
        objdump_bin = pick_tool("llvm-objdump-20", "llvm-objdump", "arm-linux-gnueabihf-objdump", "objdump")
        dis = subprocess.run(
            [objdump_bin, "-d", "-C", str(elf_path)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        arm32_insns = 0
        cur_sym = ""
        arm32_crypto_re = re.compile(r"^(?:aese|aesd|aesmc|aesimc|sha1[a-z0-9]*|sha256[a-z0-9]*|vmull\.p64)\b", re.IGNORECASE)
        for line in dis.splitlines():
            mh = X86_SYM_HDR_RE.match(line.strip())
            if mh and "\t" not in line:
                cur_sym = mh.group(1)
                continue
            if re.match(r"^\s*[0-9a-fA-F]+:\s+[0-9a-fA-F]+\s+", line):
                arm32_insns += 1
                parts = line.split("\t")
                if len(parts) >= 2:
                    mnem = parts[-1].strip().split()[0] if parts[-1].strip() else ""
                    if arm32_crypto_re.match(mnem):
                        errors.append(f"{elf_path.name} <{cur_sym}>: forbidden ARMv8 Crypto instruction {mnem!r} in 32-bit ARM ELF")
        if arm32_insns == 0:
            errors.append(f"{elf_path.name}: decoded 0 machine instructions in linked 32-bit ARM ELF")
        return arm32_insns
    if e_machine == 183:
        objdump_bin = pick_tool("llvm-objdump-20", "llvm-objdump", "aarch64-linux-gnu-objdump", "objdump")
        dis = subprocess.run(
            [objdump_bin, "-d", "-C", str(elf_path)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        default_tier = "BASELINE" if is_library_so else "HOST_BASELINE"
        sym_ends = read_elf_func_end_addrs(elf_path)
        insn_count = audit_arm64_disassembly_by_symbol_tier(
            elf_path.name,
            dis,
            sym_to_tier,
            errors,
            default_unmapped_tier=default_tier,
            sym_end_addrs=sym_ends,
        )
        if insn_count == 0:
            errors.append(f"{elf_path.name}: decoded 0 machine instructions in linked ARM64 ELF")
        return insn_count
    objdump_bin = pick_tool("objdump", "llvm-objdump-20", "llvm-objdump")
    dis = subprocess.run(
        [objdump_bin, "-d", "-C", "--show-raw-insn", "--insn-width=16", str(elf_path)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    default_tier = "BASELINE" if is_library_so else "HOST_BASELINE"
    insn_count, _ = audit_disassembly_by_symbol_tier(
        elf_path.name,
        dis,
        sym_to_tier,
        errors,
        default_unmapped_tier=default_tier,
        tier_flags=tier_flags,
        is_arm64=(e_machine == 183),
    )
    if insn_count == 0:
        errors.append(f"{elf_path.name}: decoded 0 machine instructions in linked ELF")
    return insn_count


# ============================================================================
# 8. Assert-Free Built-In Self-Test Suite (Runs 100% Under python3 -O!)
# ============================================================================

def run_selftest() -> None:
    failures: List[str] = []

    def expect(cond: bool, msg: str) -> None:
        if not cond:
            failures.append(msg)

    # 1. ARM64 baseline v8.0 vs runtime-gated neon_pmull fixtures
    good_v80 = (
        "0000000000000000 <neon_v80_ok>:\n"
        "       0:\t0e210400\teor\tv0.16b, v0.16b, v1.16b\n"
        "       4:\t0ee1e000\tpmull\tv0.8h, v0.8b, v1.8b\n"
        "       8:\t4ee1e000\tpmull2\tv0.8h, v0.16b, v1.16b\n"
        "       c:\t6dba7bfd\tstp\td8, d9, [sp, #-16]!\n"
        "      10:\td65f03c0\tret\n"
    )
    m_ok, a_ok, _ = parse_disassembly_text(good_v80)
    expect(not check_arm64_disassembly_rules("good_v80", m_ok, a_ok, allow_crypto_pmull_aes=False),
           "good_v80 falsely rejected")

    good_macho_v80 = (
        "_neon_v80_macho_ok:\n"
        "       0:\t0e210400\teor.16b\tv0, v0, v1\n"
        "       4:\t0ee1e000\tpmull.8h\tv0, v0, v1\n"
        "       8:\td65f03c0\tret\n"
    )
    m_mo, a_mo, _ = parse_disassembly_text(good_macho_v80)
    expect(not check_arm64_disassembly_rules("good_macho_v80", m_mo, a_mo, allow_crypto_pmull_aes=False),
           "good_macho_v80 falsely rejected")

    # Crypto PMULL64 + AESE/AESMC must FAIL on neon_v80 and PASS on neon_pmull!
    crypto_pmull_aes = (
        "0000000000000000 <neon_pmull_ok>:\n"
        "       0:\t0ee1e000\tpmull\tv0.1q, v0.1d, v1.1d\n"
        "       4:\t4ee1e000\tpmull2\tv0.1q, v0.2d, v1.2d\n"
        "       8:\t4e284820\taese\tv0.16b, v1.16b\n"
        "       c:\t4e286800\taesmc\tv0.16b, v0.16b\n"
        "      10:\td65f03c0\tret\n"
    )
    m_cr, a_cr, _ = parse_disassembly_text(crypto_pmull_aes)
    expect(bool(check_arm64_disassembly_rules("v80_rejects_crypto", m_cr, a_cr, allow_crypto_pmull_aes=False)),
           "neon_v80 failed to reject Crypto pmull.1q / aese")
    expect(not check_arm64_disassembly_rules("pmull_allows_crypto", m_cr, a_cr, allow_crypto_pmull_aes=True),
           "neon_pmull falsely rejected legitimate Crypto pmull.1q / aese / aesmc")

    bad_arm_common = [
        ("q_spill_fp", "0000000000000000 <f>:\n   0:\tadbf6fbc\tstp\tq28, q27, [x29, #-192]\n"),
        ("q_spill_sp", "0000000000000000 <f>:\n   0:\t3d8007e0\tstr\tq0, [sp, #16]\n"),
        ("q_spill_stnp", "0000000000000000 <f>:\n   0:\tac0007e0\tstnp\tq0, q1, [sp]\n"),
        ("q_spill_st1", "0000000000000000 <f>:\n   0:\t4c007fe0\tst1\t{ v0.16b }, [sp]\n"),
        ("q_spill_macho_st1", "_f:\n       0:\t4c007fe0\tst1.16b\t{ v0 }, [sp]\n"),
        ("q_spill_macho_ld1", "_f:\n       0:\t4c407fe1\tld1.16b\t{ v1 }, [sp]\n"),
        ("macho_eor3", "_f:\n       0:\tce020820\teor3.16b\tv0, v1, v2, v3\n"),
        ("sha3_xar", "0000000000000000 <f>:\n   0:\tce821c20\txar\tv0.2d, v1.2d, v2.2d, #7\n"),
        ("fp16_vec", "0000000000000000 <f>:\n   0:\t0e411400\tfadd\tv0.8h, v0.8h, v1.8h\n"),
        ("fp16_scalar_h", "0000000000000000 <f>:\n   0:\t1e612800\tfadd\th0, h1, h2\n"),
        ("sve_zreg", "0000000000000000 <f>:\n   0:\t04a13000\teor\tz0.d, z0.d, z1.d\n"),
        ("sme_addsvl", "0000000000000000 <f>:\n   0:\t04215820\taddsvl\tx0, x1, #1\n"),
        ("lse_cas", "0000000000000000 <f>:\n   0:\t88a17c02\tcas\tw1, w2, [x0]\n"),
        ("llvm_unknown", "0000000000000000 <f>:\n       0: 00000000     \t<unknown>\n"),
        ("gnu_dot_inst", "0000000000000000 <f>:\n   0:\t00000000\t.inst\t0x00000000\n"),
    ]
    for name, txt in bad_arm_common:
        mn, asmt, _ = parse_disassembly_text(txt)
        expect(bool(check_arm64_disassembly_rules(name, mn, asmt, allow_crypto_pmull_aes=False)),
               f"neon_v80 missed forbidden fixture '{name}'")
        expect(bool(check_arm64_disassembly_rules(name, mn, asmt, allow_crypto_pmull_aes=True)),
               f"neon_pmull missed forbidden fixture '{name}'")

    # Baseline -mgeneral-regs-only ARM64 must reject NEON vector arithmetic while accepting GPRs
    arm_base_bad = "0000000000000000 <f>:\n   0:\t0e210400\teor\tv0.16b, v0.16b, v1.16b\n"
    m_ab, a_ab, _ = parse_disassembly_text(arm_base_bad)
    expect(bool(check_arm64_disassembly_rules("arm_base_bad", m_ab, a_ab, forbid_all_simd=True)),
           "ARM64 baseline failed to reject NEON eor v0.16b")
    arm_base_ok = (
        "0000000000000000 <f>:\n"
        "   0:\tca010000\teor\tx0, x0, x1\n"
        "   4:\t14000002\tb\t0xc <f+0xc>\n"
        "   8:\td65f03c0\tret\n"
    )
    m_ao, a_ao, _ = parse_disassembly_text(arm_base_ok)
    expect(not check_arm64_disassembly_rules("arm_base_ok", m_ao, a_ao, forbid_all_simd=True),
           "ARM64 baseline falsely rejected pure GPR eor/b/ret")

    # 2. x86-64 per-tier isolation (BASELINE, SCALAR, SSSE3, AVX2, AVX2_GFNI, AVX512, AVX512_GFNI)
    expect(check_x86_single_insn("BASELINE", "pshufb", "pshufb %xmm1, %xmm0", "66 0f 38 00 c1") is not None,
           "BASELINE missed pshufb")
    expect(check_x86_single_insn("BASELINE", "pxor", "pxor %xmm0, %xmm0", "66 0f ef c0") is not None,
           "BASELINE missed SSE2 pxor %xmm0")
    expect(check_x86_single_insn("SCALAR", "pxor", "pxor %xmm0, %xmm0", "66 0f ef c0") is not None,
           "SCALAR missed SSE2 pxor %xmm0")
    expect(check_x86_single_insn("SCALAR", "popcntq", "popcntq %rax, %rbx", "f3 48 0f b8 d8") is not None,
           "SCALAR missed popcntq")
    expect(check_x86_single_insn("SCALAR", "movq", "movq %rax, %rbx", "48 89 c3") is None,
           "SCALAR falsely rejected movq")
    expect(check_x86_single_insn("SSSE3_PCLMUL", "pclmulqdq", "pclmulqdq $0x0, %xmm1, %xmm0", "66 0f 3a 44 c1 00") is None,
           "SSSE3_PCLMUL falsely rejected 128b pclmulqdq")
    expect(check_x86_single_insn("SSSE3_PURE", "pclmulqdq", "pclmulqdq $0x0, %xmm1, %xmm0", "66 0f 3a 44 c1 00") is not None,
           "SSSE3_PURE missed forbidden pclmulqdq")
    expect(check_x86_single_insn("SSSE3_PURE", "aesenc", "aesenc %xmm1, %xmm0", "66 0f 38 dc c1") is not None,
           "SSSE3_PURE missed forbidden aesenc")
    expect(classify_tu_tier("ocelot_sync_ssse3.cpp") == "SSSE3_PURE", "ocelot_sync_ssse3.cpp not classified as SSSE3_PURE")
    expect(classify_tu_tier("ocelot_kernels_ssse3.cpp") == "SSSE3_PCLMUL", "ocelot_kernels_ssse3.cpp not classified as SSSE3_PCLMUL")
    expect(check_x86_single_insn("SSSE3", "pclmulqdq", "pclmulqdq $0x0, %xmm1, %xmm0", "66 0f 3a 44 c1 00") is None,
           "SSSE3 falsely rejected 128b pclmulqdq")
    expect(check_x86_single_insn("SSSE3", "blendps", "blendps $0x5, %xmm1, %xmm0", "66 0f 3a 0c c1 05") is not None,
           "SSSE3 missed SSE4.1 blendps")
    expect(check_x86_single_insn("SSSE3", "blendvpd", "blendvpd %xmm0, %xmm2, %xmm1", "66 0f 38 15 ca") is not None,
           "SSSE3 missed SSE4.1 blendvpd")
    expect(check_x86_single_insn("SSSE3", "aesenc", "aesenc %xmm1, %xmm0", "66 0f 38 dc c1") is not None,
           "SSSE3 missed aesenc")
    expect(check_x86_single_insn("SSSE3", "vpxor", "vpxor %xmm1, %xmm0, %xmm0", "c5 f9 ef c1") is not None,
           "SSSE3 missed VEX vpxor")
    expect(check_x86_single_insn("AVX2", "vpclmulqdq", "vpclmulqdq $0x0, %xmm1, %xmm0, %xmm2", "c4 e3 79 44 d1 00") is None,
           "AVX2 falsely rejected 128b vpclmulqdq")
    expect(check_x86_single_insn("AVX2", "vfmadd132ps", "vfmadd132ps %ymm2, %ymm1, %ymm0", "c4 e2 75 98 c2", allow_fma=False) is not None,
           "AVX2(-no-fma) missed FMA vfmadd132ps")
    expect(check_x86_single_insn("AVX2_GFNI", "vfmadd231pd", "vfmadd231pd %ymm2, %ymm1, %ymm0", "c4 e2 f5 b8 c2", allow_fma=False) is not None,
           "AVX2_GFNI(-no-fma) missed FMA vfmadd231pd")
    expect(check_x86_single_insn("AVX2", "vpdpbusd", "vpdpbusd %ymm2, %ymm1, %ymm0", "c4 e2 75 50 c2") is not None,
           "AVX2 missed VNNI vpdpbusd")
    expect(check_x86_single_insn("AVX2", "vpclmulqdq", "vpclmulqdq $0x0, %ymm1, %ymm0, %ymm2", "c4 e3 7d 44 d1 00") is not None,
           "AVX2 missed 256b vpclmulqdq")
    expect(check_x86_single_insn("AVX2", "vaesenc", "vaesenc %xmm1, %xmm0, %xmm0", "c4 e2 79 dc c1", allow_avx2_aesni=True) is None,
           "AVX2+aes falsely rejected 128b vaesenc")
    expect(check_x86_single_insn("AVX2", "vaesenc", "vaesenc %xmm1, %xmm0, %xmm0", "c4 e2 79 dc c1", allow_avx2_aesni=False) is not None,
           "AVX2(-no-aes) missed 128b vaesenc")
    expect(check_x86_single_insn("AVX2", "vaesenc", "vaesenc %ymm1, %ymm0, %ymm0", "c4 e2 7d dc c1", allow_avx2_aesni=True) is not None,
           "AVX2+aes missed 256b VAES")
    expect(check_x86_single_insn("AVX2", "vpternlogd", "vpternlogd $0x96, %ymm2, %ymm1, %ymm0", "62 f3 75 28 25 c2 96") is not None,
           "AVX2 missed EVEX vpternlogd")
    expect(check_x86_single_insn("AVX2_GFNI", "vgf2p8affineqb", "vgf2p8affineqb $0x0, %ymm1, %ymm0, %ymm2", "c4 e3 fd ce d1 00") is None,
           "AVX2_GFNI falsely rejected 256b vgf2p8affineqb")
    expect(check_x86_single_insn("AVX2_GFNI", "vaesenc", "vaesenc %ymm1, %ymm0, %ymm0", "c4 e2 7d dc c1") is None,
           "AVX2_GFNI falsely rejected 256b vaesenc")
    expect(check_x86_single_insn("AVX2_GFNI", "vgf2p8mulb", "vgf2p8mulb %ymm1, %ymm0, %ymm2", "c4 e2 7d cf d1") is None,
           "AVX2_GFNI falsely rejected 256b vgf2p8mulb")
    expect(check_x86_single_insn("AVX2_GFNI", "vgf2p8affineinvqb", "vgf2p8affineinvqb $0x0, %ymm1, %ymm0, %ymm2", "c4 e3 fd cf d1 00") is not None,
           "AVX2_GFNI missed forbidden vgf2p8affineinvqb")
    expect(check_x86_single_insn("AVX2", "vgf2p8mulb", "vgf2p8mulb %ymm1, %ymm0, %ymm2", "c4 e2 7d cf d1") is not None,
           "AVX2 missed GFNI vgf2p8mulb leak")
    expect(check_x86_single_insn("AVX512", "vgf2p8mulb", "vgf2p8mulb %zmm1, %zmm0, %zmm2", "62 f2 7d 48 cf d1") is not None,
           "AVX512 missed GFNI vgf2p8mulb leak")
    expect(check_x86_single_insn("AVX512_GFNI", "vgf2p8mulb", "vgf2p8mulb %zmm1, %zmm0, %zmm2", "62 f2 7d 48 cf d1") is None,
           "AVX512_GFNI falsely rejected 512b vgf2p8mulb")
    expect(check_x86_single_insn("AVX2_GFNI", "kmovw", "kmovw %eax, %k1", "c5 f8 92 c8") is not None,
           "AVX2_GFNI missed standalone kmovw")
    expect(check_x86_single_insn("AVX512", "vgf2p8affineqb", "vgf2p8affineqb $0x0, %zmm1, %zmm0, %zmm2", "62 f3 fd 48 ce d1 00") is not None,
           "AVX512 missed GFNI leak")
    expect(check_x86_single_insn("AVX512", "vaesenc", "vaesenc %zmm1, %zmm0, %zmm0", "62 f2 7d 48 dc c1", allow_avx512_aesni=True) is not None,
           "AVX512 missed 512b VAES leak")
    expect(check_x86_single_insn("AVX512", "vaesenc", "vaesenc %xmm1, %xmm0, %xmm0", "c4 e2 79 dc c1", allow_avx512_aesni=True) is None,
           "AVX512+aes falsely rejected 128b AES-NI vaesenc")
    expect(check_x86_single_insn("AVX512", "vaesenc", "vaesenc %xmm1, %xmm0, %xmm0", "c4 e2 79 dc c1", allow_avx512_aesni=False) is not None,
           "AVX512(-no-aes) missed 128b vaesenc")
    expect(check_x86_single_insn("AVX512", "vplzcntq", "vplzcntq %zmm0, %zmm1", "62 f2 fd 48 44 c8", allow_avx512_cd=False) is not None,
           "AVX512(-no-cd) missed vplzcntq")
    expect(check_x86_single_insn("AVX512", "vplzcntq", "vplzcntq %zmm0, %zmm1", "62 f2 fd 48 44 c8", allow_avx512_cd=True) is None,
           "AVX512+cd falsely rejected vplzcntq")
    expect(check_x86_single_insn("AVX512", "vpdpbusd", "vpdpbusd %zmm2, %zmm1, %zmm0", "62 f2 75 48 50 c2", allow_avx512_vnni=False) is not None,
           "AVX512(-no-vnni) missed AVX-512VNNI vpdpbusd")
    expect(check_x86_single_insn("AVX512_GFNI", "vpdpbusd", "vpdpbusd %zmm2, %zmm1, %zmm0", "62 f2 75 48 50 c2", allow_avx512_vnni=False) is not None,
           "AVX512_GFNI(-no-vnni) missed AVX-512VNNI vpdpbusd")
    expect(check_x86_single_insn("AVX512", "vfmadd231pd", "vfmadd231pd %zmm2, %zmm1, %zmm0", "62 f2 f5 48 b8 c2", allow_fma=False) is not None,
           "AVX512(-no-fma) missed FMA vfmadd231pd")
    expect(check_x86_single_insn("AVX512_GFNI", "vgf2p8affineinvqb", "vgf2p8affineinvqb $0x0, %zmm1, %zmm0, %zmm2", "62 f3 fd 48 cf d1 00") is not None,
           "AVX512_GFNI missed vgf2p8affineinvqb")
    expect(check_x86_single_insn("AVX512_GFNI", "vp2intersectd", "vp2intersectd %zmm1, %zmm0, %k0", "62 f2 7f 48 68 c1") is not None,
           "AVX512_GFNI missed post-IceLake vp2intersectd")

    # 3. Greedy C++ template symbol header + hot-loop ZMM stack spill fixtures
    tmpl_dis = (
        "0000000000000000 <ocelot::detail::gf64_mul_batch<8u>(unsigned long*)>:\n"
        "       0:\t48 89 e5\tmovq %rsp,%rbp\n"
        "      10:\t62 f1 7d 48 ef c1\tvpxorq %zmm1,%zmm2,%zmm0\n"
        "      18:\t62 f1 6d 48 ef eb\tvpxorq %zmm3,%zmm4,%zmm5\n"
        "      20:\t62 f1 fd 48 7f 6c 24 01\tvmovdqa64 %zmm5,0x40(%rsp)\n"
        "      28:\t75 e6\tjne 10 <ocelot::detail::gf64_mul_batch<8u>(unsigned long*)+0x10>\n"
    )
    pf_tmpl = parse_x86_disassembly_funcs(tmpl_dis)
    expect(len(pf_tmpl) == 1 and pf_tmpl[0][0] == "ocelot::detail::gf64_mul_batch<8u>(unsigned long*)",
           f"template header truncated: {pf_tmpl[0][0] if pf_tmpl else None}")
    expect(len(scan_avx512_hot_loop_zmm_spills(pf_tmpl)) == 1, "missed ZMM stack spill in template function")

    non_fp_rbp_dis = (
        "0000000000000000 <clang_rbp_ptr>:\n"
        "       0:\t48 89 6c 24 c8\tmovq %rbp,-0x38(%rsp)\n"
        "       5:\t48 8b 6c 24 38\tmov 0x38(%rsp),%rbp\n"
        "      10:\t62 f1 7d 48 ef c1\tvpxorq %zmm1,%zmm2,%zmm0\n"
        "      18:\t62 f1 6d 48 ef eb\tvpxorq %zmm3,%zmm4,%zmm5\n"
        "      20:\t62 f1 fd 48 7f 45 00\tvmovdqa64 %zmm0,0x0(%rbp)\n"
        "      28:\t75 e6\tjne 10 <clang_rbp_ptr+0x10>\n"
    )
    expect(not scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(non_fp_rbp_dis)),
           "callee-save rbp stack-arg pointer store falsely flagged as ZMM spill")

    one_op_zmm_loop = (
        "0000000000000000 <one_op_zmm_spill>:\n"
        "      10:\t62 f1 fe 48 7f 44 24 ff\tvmovdqu64 %zmm0,-0x40(%rsp)\n"
        "      18:\t62 f1 fd 48 d4 c1\tvpaddq %zmm1,%zmm0,%zmm0\n"
        "      20:\t62 f1 fe 48 6f 44 24 ff\tvmovdqu64 -0x40(%rsp),%zmm0\n"
        "      28:\t75 e6\tjne 10 <one_op_zmm_spill+0x10>\n"
    )
    expect(len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(one_op_zmm_loop))) == 2,
           "missed 1-compute-op ZMM loop spill/reload")

    # 4. WASM SIMD128 & baseline WASM parser fixtures
    good_wasm = (
        "00000001 <wasm_gf64_mul>:\n"
        "       2: 20 00        \tlocal.get\t0\n"
        "       4: fd 00 00 00  \tv128.load\t0\n"
        "       8: fd 16        \ti8x16.swizzle\n"
        "       a: fd 51        \tv128.xor\n"
        "       c: 0b           \tend\n"
    )
    expect(not check_wasm_simd128_disassembly_rules("good_wasm", good_wasm, require_simd_ops=True),
           "good_wasm falsely rejected")
    expect(bool(check_wasm_simd128_disassembly_rules("bad_wasm_base", good_wasm, require_simd_ops=False)),
           "baseline non-SIMD WASM failed to reject v128.xor")
    no_simd_wasm = "00000001 <f>:\n   2: 20 00 \tlocal.get\t0\n   4: 85 \ti64.xor\n   5: 0b \tend\n"
    expect(bool(check_wasm_simd128_disassembly_rules("no_simd_wasm", no_simd_wasm, require_simd_ops=True)),
           "no_simd_wasm not caught for SIMD128 TU")
    expect(not check_wasm_simd128_disassembly_rules("good_wasm_base", no_simd_wasm, require_simd_ops=False),
           "baseline non-SIMD WASM falsely rejected pure scalar i64.xor")
    wasm_relaxed_dis = "00000001 <f>:\n   2: fd 80 02 \t<unknown>\n   5: 1b \tf32.select\n   6: 0b \tend\n"
    expect(bool(check_wasm_simd128_disassembly_rules("rel_def_bad", wasm_relaxed_dis, require_simd_ops=True)),
           "default WASM disassembly failed to reject relaxed_swizzle")
    expect(not check_wasm_simd128_disassembly_rules("rel_opt_ok", wasm_relaxed_dis, require_simd_ops=True, allow_relaxed_simd=True),
           "--allow-wasm-relaxed-simd failed to accept relaxed_swizzle + 0x1b select")
    wasm_float_dis = "00000001 <f>:\n   2: 43 00 00 00 00 \tf32.const 0.0\n   7: 0b \tend\n"
    expect(bool(check_wasm_simd128_disassembly_rules("flt_bad", wasm_float_dis, require_simd_ops=False)),
           "WASM disassembly failed to reject f32.const")
    wasm_init_sub = b"\x07linking\x02\x06\x03\x01\x00\x00"
    expect(scan_wasm_init_funcs(b"\x00asm\x01\x00\x00\x00\x00" + bytes([len(wasm_init_sub)]) + wasm_init_sub) == 1,
           "scan_wasm_init_funcs failed")
    expect(any("start section" in e for e in check_wasm_module_abi("bad_start", b"\x00asm\x01\x00\x00\x00\x08\x01\x00")),
           "check_wasm_module_abi failed to reject start section")
    expect(any("shared" in e for e in check_wasm_module_abi("bad_shared", b"\x00asm\x01\x00\x00\x00\x05\x04\x01\x03\x01\x10")),
           "check_wasm_module_abi failed to reject shared memory")

    # 5. Stack-usage (.su) parser fixtures (fail-closed on empty/missing/dynamic,unbounded)
    expect(not parse_su_text("ok.su", "src/a.cpp:10:1:void f()\t4096\tstatic\n", 12288), "4096 B .su falsely rejected")
    expect(not parse_su_text("ok_b.su", "src/a.cpp:10:1:void f()\t512\tdynamic,bounded\n", 12288), "512 B dynamic,bounded .su falsely rejected")
    expect(bool(parse_su_text("big.su", "src/a.cpp:10:1:void f()\t16384\tstatic\n", 12288)), "16384 B .su not caught")
    expect(bool(parse_su_text("big_b.su", "src/a.cpp:10:1:void f()\t16384\tdynamic,bounded\n", 12288)), "16384 B dynamic,bounded .su not caught")
    expect(bool(parse_su_text("dyn.su", "src/a.cpp:10:1:void f()\t128\tdynamic\n", 12288)), "unbounded dynamic .su not caught")
    expect(bool(parse_su_text("dyn_unb.su", "src/a.cpp:10:1:void f()\t128\tdynamic,unbounded\n", 12288)), "dynamic,unbounded .su not caught")
    expect(bool(parse_su_text("empty.su", "   \n\n", 12288)), "empty .su not caught")

    # 6. Unified 50-export @@OCELOT_1.0 ELF readelf + Mach-O + ocelot.map fixtures
    sorted_59 = sorted(FROZEN_ALL_OCELOT_EXPORTS)
    dynsym_lines = ["   0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND "]
    versym_entries = ["0 (*local*)"]
    for idx, s in enumerate(sorted_59, start=1):
        vt = EXPECTED_SYMBOL_VERSIONS[s]
        vi = 3 if vt == EXPECTED_ELF_ADDITIVE_NODE else 2
        dynsym_lines.append(f"   {idx}: 0000000000001000    64 FUNC    GLOBAL DEFAULT   12 {s}@@{vt}")
        versym_entries.append(f"{vi} ({vt})")
    ver_lines = [
        f"Version symbols section '.gnu.version' contains {len(versym_entries)} entries:",
        " Addr: 0x0000000000000500  Offset: 0x000500  Link: 4 (.dynsym)",
    ]
    for off in range(0, len(versym_entries), 4):
        ver_lines.append(f"  {off:03x}:   " + "   ".join(versym_entries[off:off + 4]))
    ver_lines.extend([
        "Version definition section '.gnu.version_d' contains 3 entries:",
        "  000000: Rev: 1  Flags: BASE  Index: 1  Cnt: 1  Name: libocelot.so.2",
        "  0x001c: Rev: 1  Flags: none  Index: 2  Cnt: 1  Name: OCELOT_2.0",
        "  0x0038: Rev: 1  Flags: none  Index: 3  Cnt: 2  Name: OCELOT_2.1",
        "  0x0054: Parent 1: OCELOT_2.0",
    ])
    got, non_oc, bad_u, ok_vd, v_errs = parse_shared_readelf("\n".join(dynsym_lines), "\n".join(ver_lines))
    expect(got == FROZEN_ALL_OCELOT_EXPORTS and not non_oc and not bad_u and ok_vd and not v_errs,
           f"valid 50-export ELF fixture failed: non_oc={non_oc}, bad_u={bad_u}, ok_vd={ok_vd}, v_errs={v_errs}")

    # Wrong version symbol tag (@@OCELOT_2.0 on OCELOT_1.0 symbol) must fail
    wrong_ver_dynsym = list(dynsym_lines)
    wrong_ver_dynsym[-1] = f"   {len(sorted_59)}: 0000000000002000    64 FUNC    GLOBAL DEFAULT   12 {sorted_59[-1]}@@OCELOT_1.0"
    _, non_oc_wv, _, _, _ = parse_shared_readelf("\n".join(wrong_ver_dynsym), "\n".join(ver_lines))
    expect(bool(non_oc_wv), "wrong @@OCELOT_2.0 tag on OCELOT_1.0 symbol was not rejected")

    # Unexpected extra ELF version node in .gnu.version_d must fail
    extra_ver_lines = list(ver_lines) + ["  0x0070: Rev: 1  Flags: none  Index: 4  Cnt: 1  Name: OCELOT_3.0"]
    _, _, _, ok_vd_ex, v_errs_ex = parse_shared_readelf("\n".join(dynsym_lines), "\n".join(extra_ver_lines))
    expect(not ok_vd_ex and any("unexpected extra ELF version" in e for e in v_errs_ex),
           f"unexpected OCELOT_2.0 version definition node not rejected: {v_errs_ex}")

    # Multi-function ARM64 Q-spill reporting must report ALL hits with function names (R1-P1-15)
    multi_q_arm = (
        "0000000000000000 <fn_alpha>:\n"
        "       0:\t3dc003e0\tldr\tq0, [sp]\n"
        "       4:\td65f03c0\tret\n"
        "0000000000000008 <fn_beta>:\n"
        "       8:\t3d8007e1\tstr\tq1, [sp, #16]\n"
        "       c:\td65f03c0\tret\n"
    )
    m_mq, a_mq, _ = parse_disassembly_text(multi_q_arm)
    mq_errs = check_arm64_disassembly_rules("arm_multi.o", m_mq, a_mq, raw_dis_text=multi_q_arm)
    expect(len(mq_errs) == 2 and any("fn_alpha" in e for e in mq_errs) and any("fn_beta" in e for e in mq_errs),
           f"multi-spill ARM64 disassembly did not report all function-tagged spills: {mq_errs}")

    # Outer-loop folded YMM reload (`vpand 0x40(%rsp), %ymm1, %ymm2`) in v2 AVX2 kernel must fail (R1-P1-15)
    avx2_outer_ymm = (
        "0000000000000000 <tu_sync_outer_ymm_fixture>:\n"
        "       0:\tc5 fd 7f 44 24 40\tvmovdqa %ymm0,0x40(%rsp)\n"
        "      10:\tc5 f5 db 54 24 40\tvpand 0x40(%rsp),%ymm1,%ymm2\n"
        "      20:\tc5 ed ef db\tvpxor %ymm3,%ymm2,%ymm3\n"
        "      24:\t75 fa\tjne 20 <tu_sync_outer_ymm_fixture+0x20>\n"
        "      28:\t75 e6\tjne 10 <tu_sync_outer_ymm_fixture+0x10>\n"
    )
    expect(len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(avx2_outer_ymm))) == 1,
           "missed outer-loop folded vpand YMM spill in tu_sync_outer_ymm_fixture")
    sync_xmm_spill_asm = (
        "0000000000000000 <tu_sync_ingest_tile>:\n"
        "       0:\t66 0f 7f 44 24 30\tmovdqa %xmm0,0x30(%rsp)\n"
        "      10:\t66 0f ef 4c 24 30\tpxor 0x30(%rsp),%xmm1\n"
        "      16:\t75 f8\tjne 10 <tu_sync_ingest_tile+0x10>\n"
    )
    expect(len(scan_sync_hot_loop_xmm_spills(parse_x86_disassembly_funcs(sync_xmm_spill_asm))) == 1,
           "missed sync XMM hot-loop folded spill in tu_sync_ingest_tile")

    # Missing verdef must fail
    _, _, _, ok_vd_no, v_errs_no = parse_shared_readelf("\n".join(dynsym_lines), "")
    expect(not ok_vd_no and bool(v_errs_no), "missing .gnu.version_d was not rejected")

    # Hidden @OCELOT_1.0 + forbidden __cxa_throw must fail
    bad_dynsym = "\n".join(dynsym_lines) + (
        "\n  92: 0000000000002000    16 FUNC    GLOBAL DEFAULT   12 ocelot_extra@OCELOT_2.0"
        "\n  63: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND __cxa_throw"
    )
    _, non_oc_b, bad_u_b, _, _ = parse_shared_readelf(bad_dynsym, "\n".join(ver_lines))
    expect(bool(non_oc_b) and "__cxa_throw" in bad_u_b, "hidden export / __cxa_throw not rejected")

    # Mach-O nm -gU + HOOK_SYMBOL_RE leading '_' check
    macho_txt = "\n".join(f"0000000000001000 T _{s}" for s in sorted_59)
    mo_syms, mo_errs = parse_macho_nm_exports(macho_txt)
    expect(not mo_errs and mo_syms == FROZEN_ALL_OCELOT_EXPORTS, f"Mach-O export parser failed: {mo_errs}")
    _, mo_bad_errs = parse_macho_nm_exports(macho_txt + "\n0000000000002000 S _ocelot_data\n0000000000002010 T ocelot_nopfx")
    expect(len(mo_bad_errs) == 2, f"Mach-O non-T / unprefixed export not rejected: {mo_bad_errs}")
    expect(bool(HOOK_SYMBOL_RE.search("0000000000001000 T _ocelot_test_hook_inject")),
           "Mach-O _ocelot_test_hook symbol missed by HOOK_SYMBOL_RE")

    # ocelot.map wildcard & drift check + @rsp -march=native check
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        wild_map = td_p / "wild.map"
        wild_map.write_text("OCELOT_2.0 {\n  global:\n    ocelot_*;\n  local:\n    *;\n};\n", encoding="utf-8")
        _, w_errs = parse_expected_map_symbols(wild_map)
        expect(bool(w_errs), "wildcard in ocelot.map global: was not rejected")

        real_map = Path(__file__).resolve().parent.parent / "cmake" / "ocelot.map"
        if real_map.is_file():
            _, ok_errs = parse_expected_map_symbols(real_map)
            expect(not ok_errs, f"valid single-node ocelot.map rejected: {ok_errs}")
            _, ok_m_errs = _parse_version_map_manifest(real_map)
            expect(not ok_m_errs, f"valid single-node ocelot.map manifest rejected: {ok_m_errs}")
            extra_map = td_p / "extra_v11.map"
            extra_map.write_text(real_map.read_text(encoding="utf-8") + "\nOCELOT_1.1 { } OCELOT_1.0;\n", encoding="utf-8")
            _, ex_errs = parse_expected_map_symbols(extra_map)
            expect(bool(ex_errs), "appended OCELOT_1.1 { } OCELOT_1.0; block was not rejected by parse_expected_map_symbols")
            _, ex_m_errs = _parse_version_map_manifest(extra_map)
            expect(bool(ex_m_errs), "appended OCELOT_1.1 { } OCELOT_1.0; block was not rejected by _parse_version_map_manifest")

        rsp_f = td_p / "flags.rsp"
        rsp_f.write_text("-std=c++20 -fno-exceptions -fno-rtti -fno-lto -march=native\n", encoding="utf-8")
        cc_f = td_p / "compile_commands.json"
        cc_f.write_text(
            json.dumps([{
                "directory": td,
                "file": "/repo/src/ocelot_api.cpp",
                "command": "clang++ @flags.rsp -o ocelot_api.cpp.o -c /repo/src/ocelot_api.cpp",
            }]),
            encoding="utf-8",
        )
        _, _, cc_errs = audit_compile_commands(td_p)
        expect(any("-march=native" in e for e in cc_errs), f"missed -march=native inside @rsp: {cc_errs}")
        expect(any("-fstack-usage" in e for e in cc_errs), f"missed missing -fstack-usage in compile_commands: {cc_errs}")
        expect(bool(audit_su_for_obj(td_p / "missing_su.o", 12288, require_su=True)),
               "audit_su_for_obj did not fail closed on missing .su")

    # 7. Linked-ELF clone-suffix tier resolution fixture
    dis_linked = (
        "/tmp/aarch64_named_dir/test.so:     file format elf64-x86-64\n"
        "Disassembly of section .text:\n"
        "0000000000001000 <ocelot_api_version>:\n"
        "    1000:\t48 89 c0\tmovq %rax,%rax\n"
        "0000000000001100 <ocelot_avx2_gf64.cold>:\n"
        "    1100:\tc5 f9 ef c1\tvpxor %xmm1,%xmm0,%xmm0\n"
        "0000000000001200 <ocelot_api_version.part.0>:\n"
        "    1200:\tc5 f9 ef c1\tvpxor %xmm1,%xmm0,%xmm0\n"
    )
    lnk_errs: List[str] = []
    audit_disassembly_by_symbol_tier(
        "test.so",
        dis_linked,
        {"ocelot_api_version": "BASELINE", "ocelot_avx2_gf64": "AVX2"},
        lnk_errs,
        default_unmapped_tier="BASELINE",
        is_arm64=False,
    )
    expect(len(lnk_errs) == 1 and "ocelot_api_version.part.0" in lnk_errs[0],
           f"linked-ELF clone resolution unexpected errors: {lnk_errs}")

    # 8. Real encoded EM_AARCH64 ELF negative fixture via llvm-objdump (when installed)
    if shutil.which("llvm-objdump-20") or shutil.which("llvm-objdump"):
        with tempfile.TemporaryDirectory() as td_arm:
            for idx_op, word in enumerate((0x04215820, 0x04BF5820, 0x1EE70000, 0x1E68C020)):
                text_bytes = struct.pack("<I", word)
                shstrtab = b"\x00.text\x00.shstrtab\x00.symtab\x00.strtab\x00"
                shstrtab_pad = shstrtab + (b"\x00" * ((8 - (len(shstrtab) % 8)) % 8))
                strtab = b"\x00bad_post_v80\x00"
                strtab_pad = strtab + (b"\x00" * ((8 - (len(strtab) % 8)) % 8))
                symtab = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0, 4)
                off_text = 64
                off_shstr = off_text + 4
                off_str = off_shstr + len(shstrtab_pad)
                off_sym = off_str + len(strtab_pad)
                off_shdr = off_sym + len(symtab)
                e_ident = b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 8)
                ehdr = e_ident + struct.pack("<HHIQQQIHHHHHH", 1, 183, 1, 0, 0, off_shdr, 0, 64, 0, 0, 64, 5, 2)

                def shdr(name: int, stype: int, flags: int, addr: int, offset: int, size: int,
                         link: int, info: int, align: int, entsize: int) -> bytes:
                    return struct.pack("<IIQQQQIIQQ", name, stype, flags, addr, offset, size, link, info, align, entsize)

                shdrs = (
                    shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
                    + shdr(1, 1, 6, 0, off_text, 4, 0, 0, 4, 0)
                    + shdr(7, 3, 0, 0, off_shstr, len(shstrtab), 0, 0, 1, 0)
                    + shdr(25, 3, 0, 0, off_str, len(strtab), 0, 0, 1, 0)
                    + shdr(17, 2, 0, 0, off_sym, len(symtab), 3, 1, 8, 24)
                )
                elf_p = Path(td_arm) / f"post_v80_neg_{idx_op}.o"
                elf_p.write_bytes(ehdr + text_bytes + shstrtab_pad + strtab_pad + symtab + shdrs)
                errs_elf = audit_arm64_obj(elf_p, allow_crypto_pmull_aes=False, require_su=False)
                expect(bool(errs_elf), f"Encoded AArch64 ELF negative fixture #{idx_op} (0x{word:08x}) was NOT caught!")

    # 9. ARM64 baseline hex branch-target, SECTION LOCAL .dynsym & linked-ELF tier fixtures
    arm_hex_branch = (
        "0000000000000000 <core_fn>:\n"
        "     b20:\t54000048\tb.hi\tb28 <core_fn+0xb28>\n"
        "     b24:\tb4000f60\tcbz\tx0, d10 <core_fn+0xd10>\n"
        "     b28:\t90000001\tadrp\tx1, b0 <core_fn+0xb0>\n"
        "     b2c:\td65f03c0\tret\n"
    )
    m_hb, a_hb, _ = parse_disassembly_text(arm_hex_branch)
    expect(not check_arm64_disassembly_rules("arm_hex_branch", m_hb, a_hb, forbid_all_simd=True),
           "ARM64 hex branch targets b28/d10/b0 falsely flagged as SIMD registers")

    arm_real_simd_leak = (
        "0000000000000000 <core_leak>:\n"
        "       0:\t9e660000\tfmov\tx0, d0\n"
    )
    m_rl, a_rl, _ = parse_disassembly_text(arm_real_simd_leak)
    expect(bool(check_arm64_disassembly_rules("arm_real_simd_leak", m_rl, a_rl, forbid_all_simd=True)),
           "ARM64 real SIMD register leak fmov x0, d0 was not caught")

    expect(
        "arm64" in extract_objdump_file_format("core.o:\tfile format mach-o arm64\nSections:\n")
        and "arm64" not in extract_objdump_file_format("/tmp/build-arm64-opt/core.o:\tfile format elf64-x86-64\n"),
        "extract_objdump_file_format failed on 'file format mach-o arm64' or arm64-named x86 path",
    )
    with tempfile.TemporaryDirectory() as td_mo:
        mo_arm_exec = Path(td_mo) / "test_arm"
        mo_x86_exec = Path(td_mo) / "test_x86"
        mo_univ_exec = Path(td_mo) / "test_univ"
        mo_arm_obj = Path(td_mo) / "obj.o"
        mo_arm_exec.write_bytes(struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 2))
        mo_x86_exec.write_bytes(struct.pack("<IIII", 0xFEEDFACF, 0x01000007, 0, 2))
        mo_univ_exec.write_bytes(struct.pack("<IIII", 0xBEBAFECA, 2, 0, 0))
        mo_arm_obj.write_bytes(struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 1))
        expect(is_any_macho(mo_arm_exec) and is_arm64_macho(mo_arm_exec), "arm64 MH_EXECUTE rejected")
        expect(is_any_macho(mo_x86_exec) and not is_arm64_macho(mo_x86_exec), "x86_64 Mach-O falsely accepted as arm64")
        expect(is_any_macho(mo_univ_exec) and not is_arm64_macho(mo_univ_exec), "universal Mach-O falsely accepted as arm64")
        expect(is_any_macho(mo_arm_obj) and not is_arm64_macho(mo_arm_obj), "MH_OBJECT falsely accepted as linked arm64 Mach-O")

    arm_linked_dis = (
        "libocelot.so:     file format elf64-littleaarch64\n"
        "Disassembly of section .text:\n"
        "0000000000001000 <ocelot_api_version>:\n"
        "    1000:\t54000048 \tb.hi\tb28 <ocelot_api_version+0x8>\n"
        "0000000000001100 <neon_pmull_fn>:\n"
        "    1100:\t4e284820 \taese\tv0.16b, v1.16b\n"
        "0000000000001200 <ocelot_api_version.part.0>:\n"
        "    1200:\t4e201c00 \teor\tv0.16b, v0.16b, v0.16b\n"
    )
    arm_lnk_errs: List[str] = []
    arm_cnt, arm_bad = audit_disassembly_by_symbol_tier(
        "libocelot.so",
        arm_linked_dis,
        {"ocelot_api_version": "BASELINE", "neon_pmull_fn": "NEON_PMULL"},
        arm_lnk_errs,
        default_unmapped_tier="BASELINE",
        is_arm64=True,
    )
    expect(arm_cnt == 3 and arm_bad == 1 and len(arm_lnk_errs) == 1 and "ocelot_api_version.part.0" in arm_lnk_errs[0],
           f"ARM64 linked-ELF tier resolution failed: cnt={arm_cnt} bad={arm_bad} errs={arm_lnk_errs}")

    dynsym_with_sec_local = "\n".join(dynsym_lines) + "\n  60: 0000000000001000     0 SECTION LOCAL  DEFAULT    9 .init"
    got_sl, non_oc_sl, bad_u_sl, ok_vd_sl, v_errs_sl = parse_shared_readelf(dynsym_with_sec_local, "\n".join(ver_lines))
    expect(got_sl == FROZEN_ALL_OCELOT_EXPORTS and not non_oc_sl and not bad_u_sl and ok_vd_sl and not v_errs_sl,
           f"SECTION LOCAL .dynsym anchor falsely rejected: {non_oc_sl}")


    # 10. R2-P1-02 & R2-P2-03 self-tests:
    # 10a. Stream AVX2 function YMM spill MUST be caught (no function-name filter!)
    stream_avx2_spill = (
        "0000000000000000 <avx2_prf_eval_batch>:\n"
        "       0:\tc5 fd 7f 44 24 20\tvmovdqa %ymm0,0x20(%rsp)\n"
        "      10:\tc5 f5 ef 54 24 20\tvpxor 0x20(%rsp),%ymm1,%ymm2\n"
        "      18:\t75 f6\tjne 10 <avx2_prf_eval_batch+0x10>\n"
        "      1a:\tc3\tretq\n"
    )
    expect(len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(stream_avx2_spill))) == 1,
           "missed YMM hot-loop spill in non-v2 function avx2_prf_eval_batch")

    # 10b. Intra-TU loop-called helper YMM spill + stack-derived GPR alias (%r12 = %rsp + 0x40) MUST be caught!
    callee_alias_ymm_spill = (
        "0000000000000000 <helper_chunk4>:\n"
        "       0:\t48 8d 64 24 40\tleaq 0x40(%rsp),%r12\n"
        "       5:\tc5 fd 7f 04 24\tvmovdqa %ymm0,(%r12)\n"
        "       a:\tc5 f5 d4 c9\tvpaddq %ymm1,%ymm1,%ymm1\n"
        "       e:\tc5 fd 6f 14 24\tvmovdqa (%r12),%ymm2\n"
        "      13:\tc3\tretq\n"
        "0000000000000020 <outer_hot_loop>:\n"
        "      20:\te8 db ff ff ff\tcallq 0 <helper_chunk4>\n"
        "      25:\t75 f9\tjne 20 <outer_hot_loop>\n"
        "      27:\tc3\tretq\n"
    )
    expect(len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(callee_alias_ymm_spill))) >= 1,
           "missed YMM stack-alias spill inside loop-called intra-TU helper_chunk4")

    # 10c. Explicit indexed C++ stack array `0x40(%rsp,%rax,8)` or GPR-filled buffer (no YMM store) MUST NOT false-positive!
    indexed_avx2_ok = (
        "0000000000000000 <avx2_explicit_array_ok>:\n"
        "      10:\tc5 fd 6f 44 c4 40\tvmovdqa 0x40(%rsp,%rax,8),%ymm0\n"
        "      16:\tc5 f5 ef c1\tvpxor %ymm1,%ymm0,%ymm0\n"
        "      1a:\t75 f4\tjne 10 <avx2_explicit_array_ok+0x10>\n"
        "      1c:\tc3\tretq\n"
    )
    expect(not scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(indexed_avx2_ok)),
           "explicit indexed stack array 0x40(%rsp,%rax,8) falsely flagged as YMM spill")

    # 10d. ARM64 stack-derived GPR pointer alias single-slot Q-register loop spill MUST be caught,
    #      while multi-element explicit C++ array (`stp q0, q1` = 32B) is classified separately!
    arm_alias_spill = (
        "0000000000000000 <neon_alias_spill>:\n"
        "       0:\t910103e8\tadd\tx8, sp, #0x40\n"
        "       4:\t3d800100\tstr\tq0, [x8]\n"
        "       8:\t4e218400\teor\tv0.16b, v0.16b, v1.16b\n"
        "       c:\t3dc00102\tldr\tq2, [x8]\n"
        "      10:\t54ffffc1\tb.ne\t8 <neon_alias_spill+0x8>\n"
        "      14:\td65f03c0\tret\n"
    )
    m_as, a_as, _ = parse_disassembly_text(arm_alias_spill)
    expect(bool(check_arm64_disassembly_rules("arm_alias_spill.o", m_as, a_as, raw_dis_text=arm_alias_spill)),
           "ARM64 stack-derived x8=sp+0x40 single-slot Q-spill was not caught")

    arm_explicit_arr = (
        "0000000000000000 <neon_explicit_buf64>:\n"
        "       0:\t910103e8\tadd\tx8, sp, #0x40\n"
        "       4:\tad000500\tstp\tq0, q1, [x8]\n"
        "       8:\t4e218400\teor\tv0.16b, v0.16b, v1.16b\n"
        "       c:\tad400502\tldp\tq2, q3, [x8]\n"
        "      10:\t54ffffc1\tb.ne\t8 <neon_explicit_buf64+0x8>\n"
        "      14:\td65f03c0\tret\n"
    )
    sp_arr, scr_cnt = scan_arm64_stack_alias_q_spills(arm_explicit_arr)
    expect(not sp_arr and scr_cnt > 0, f"ARM64 explicit 32B array falsely flagged as spill: {sp_arr}, scr={scr_cnt}")

    # 10d2. NEON_SHA3 per-symbol `eor3` ceiling: allowed in `neon_sha3_impl::` / `neon_sha3_*`,
    #       strictly forbidden in `neon_pmull_impl::` / `NEON_V80` / `BASELINE`, and `udot`/`cas`/`ptrue`/Q-spills
    #       remain strictly forbidden even inside `neon_sha3_impl::`!
    arm_mixed_sha3_ok = (
        "0000000000000000 <ocelot::(anonymous namespace)::neon_pmull_impl::neon_pmull_fn()>:\n"
        "       0:\t4e284820\taese\tv0.16b, v1.16b\n"
        "       4:\t6e221c00\teor\tv0.16b, v0.16b, v2.16b\n"
        "       8:\td65f03c0\tret\n"
        "0000000000000010 <ocelot::(anonymous namespace)::neon_sha3_impl::neon_sha3_fn()>:\n"
        "      10:\t4e284820\taese\tv0.16b, v1.16b\n"
        "      14:\tce010800\teor3\tv0.16b, v0.16b, v1.16b, v2.16b\n"
        "      18:\td65f03c0\tret\n"
    )
    m_s3ok, a_s3ok, fn_s3ok = parse_disassembly_text(arm_mixed_sha3_ok)
    expect(
        not check_arm64_disassembly_rules(
            "pmull_sha3_ok.o", m_s3ok, a_s3ok,
            allow_crypto_pmull_aes=True, allow_sha3_per_symbol=True,
            fn_mnemonics=fn_s3ok, raw_dis_text=arm_mixed_sha3_ok,
        ),
        "valid per-symbol neon_sha3_impl eor3 rejected",
    )
    expect(
        bool(check_arm64_disassembly_rules(
            "v80_reject_eor3.o", m_s3ok, a_s3ok,
            allow_crypto_pmull_aes=False, allow_sha3_per_symbol=False,
            fn_mnemonics=fn_s3ok, raw_dis_text=arm_mixed_sha3_ok,
        )),
        "eor3/aese accepted in NEON_V80 mode",
    )

    arm_mixed_pmull_leak = (
        "0000000000000000 <ocelot::(anonymous namespace)::neon_pmull_impl::neon_pmull_fn()>:\n"
        "       0:\tce010800\teor3\tv0.16b, v0.16b, v1.16b, v2.16b\n"
        "       4:\td65f03c0\tret\n"
    )
    m_s3bad, a_s3bad, fn_s3bad = parse_disassembly_text(arm_mixed_pmull_leak)
    expect(
        bool(check_arm64_disassembly_rules(
            "pmull_eor3_leak.o", m_s3bad, a_s3bad,
            allow_crypto_pmull_aes=True, allow_sha3_per_symbol=True,
            fn_mnemonics=fn_s3bad, raw_dis_text=arm_mixed_pmull_leak,
        )),
        "eor3 leak inside non-neon_sha3 symbol was not rejected!",
    )

    # Verify all 4 FEAT_SHA3 instructions (eor3, bcax, xar, rax1) are permitted inside neon_sha3_impl::*
    # and strictly rejected inside neon_pmull_impl::*
    arm_sha3_all4 = (
        "0000000000000000 <ocelot::(anonymous namespace)::neon_sha3_impl::neon_sha3_all4()>:\n"
        "       0:\tce010800\teor3\tv0.16b, v0.16b, v1.16b, v2.16b\n"
        "       4:\tce210800\tbcax\tv0.16b, v0.16b, v1.16b, v2.16b\n"
        "       8:\tce812000\txar\tv0.2d, v0.2d, v1.2d, #8\n"
        "       c:\tce618c00\trax1\tv0.2d, v0.2d, v1.2d\n"
        "      10:\td65f03c0\tret\n"
    )
    m_s4, a_s4, fn_s4 = parse_disassembly_text(arm_sha3_all4)
    expect(
        not check_arm64_disassembly_rules(
            "sha3_all4.o", m_s4, a_s4,
            allow_crypto_pmull_aes=True, allow_sha3_per_symbol=True,
            fn_mnemonics=fn_s4, raw_dis_text=arm_sha3_all4,
        ),
        "FEAT_SHA3 {eor3, bcax, xar, rax1} inside neon_sha3_impl rejected!",
    )
    for leak_mnem, leak_asm in (
        ("bcax", "ce210800\tbcax\tv0.16b, v0.16b, v1.16b, v2.16b"),
        ("xar",  "ce812000\txar\tv0.2d, v0.2d, v1.2d, #8"),
        ("rax1", "ce618c00\trax1\tv0.2d, v0.2d, v1.2d"),
    ):
        arm_pmull_leak4 = (
            "0000000000000000 <ocelot::(anonymous namespace)::neon_pmull_impl::neon_pmull_fn()>:\n"
            f"       0:\t{leak_asm}\n"
            "       4:\td65f03c0\tret\n"
        )
        m_pl4, a_pl4, fn_pl4 = parse_disassembly_text(arm_pmull_leak4)
        expect(
            bool(check_arm64_disassembly_rules(
                "pmull_sha3_leak.o", m_pl4, a_pl4,
                allow_crypto_pmull_aes=True, allow_sha3_per_symbol=True,
                fn_mnemonics=fn_pl4, raw_dis_text=arm_pmull_leak4,
            )),
            f"FEAT_SHA3 '{leak_mnem}' leak inside non-neon_sha3 symbol was not rejected!",
        )

    for bad_mnem, bad_asm in (
        ("udot",    "4e819400\tudot\tv0.4s, v0.16b, v1.16b"),
        ("sha512h", "ce618000\tsha512h\tq0, q0, v1.2d"),
        ("cas",     "c8a17c40\tcas\tx1, x0, [x2]"),
    ):
        arm_sha3_over = (
            "0000000000000000 <neon_sha3_impl::neon_sha3_over()>:\n"
            f"       0:\t{bad_asm}\n"
            "       4:\td65f03c0\tret\n"
        )
        m_ov, a_ov, fn_ov = parse_disassembly_text(arm_sha3_over)
        expect(
            bool(check_arm64_disassembly_rules(
                "sha3_over.o", m_ov, a_ov,
                allow_crypto_pmull_aes=True, allow_sha3_eor3=True,
                fn_mnemonics=fn_ov, raw_dis_text=arm_sha3_over,
            )),
            f"forbidden '{bad_mnem}' inside NEON_SHA3 was not rejected!",
        )

    # Verify -fomit-frame-pointer x29 output pointer (`mov x29, x3; str q1, [x29]`) is accepted,
    # whereas frame-pointer x29 (`add x29, sp, #32; str q1, [x29]`) is rejected as a Q-spill.
    arm_x29_gpr_ok = (
        "0000000000000000 <void neon_v80_impl::out_ptr_fn<16u>(unsigned long*)>:\n"
        "       0:\ta9027bfd\tstp\tx29, x30, [sp, #32]\n"
        "       4:\taa0303fd\tmov\tx29, x3\n"
        "       8:\t3d8003a1\tstr\tq1, [x29]\n"
        "       c:\ta9427bfd\tldp\tx29, x30, [sp, #32]\n"
        "      10:\td65f03c0\tret\n"
    )
    m_xg, a_xg, fn_xg = parse_disassembly_text(arm_x29_gpr_ok)
    expect(
        not check_arm64_disassembly_rules(
            "x29_gpr_ok.o", m_xg, a_xg,
            allow_crypto_pmull_aes=False, fn_mnemonics=fn_xg, raw_dis_text=arm_x29_gpr_ok,
        ),
        "-fomit-frame-pointer x29 output-pointer store falsely flagged as stack spill!",
    )
    arm_x29_fp_bad = (
        "0000000000000000 <void neon_v80_impl::fp_spill_fn<16u>()>:\n"
        "       0:\ta9027bfd\tstp\tx29, x30, [sp, #32]\n"
        "       4:\t910083fd\tadd\tx29, sp, #32\n"
        "       8:\t3d8003a1\tstr\tq1, [x29]\n"
        "       c:\td65f03c0\tret\n"
    )
    m_xf, a_xf, fn_xf = parse_disassembly_text(arm_x29_fp_bad)
    expect(
        bool(check_arm64_disassembly_rules(
            "x29_fp_bad.o", m_xf, a_xf,
            allow_crypto_pmull_aes=False, fn_mnemonics=fn_xf, raw_dis_text=arm_x29_fp_bad,
        )),
        "frame-pointer x29 Q-register stack spill was not rejected!",
    )

    arm_sha3_qspill = (
        "0000000000000000 <neon_sha3_impl::neon_sha3_spill()>:\n"
        "       0:\t3d8007e0\tstr\tq0, [sp, #16]\n"
        "       4:\tce010800\teor3\tv0.16b, v0.16b, v1.16b, v2.16b\n"
        "       8:\td65f03c0\tret\n"
    )
    m_sq, a_sq, fn_sq = parse_disassembly_text(arm_sha3_qspill)
    expect(
        bool(check_arm64_disassembly_rules(
            "sha3_spill.o", m_sq, a_sq,
            allow_crypto_pmull_aes=True, allow_sha3_eor3=True,
            fn_mnemonics=fn_sq, raw_dis_text=arm_sha3_qspill,
        )),
        "Q-register stack spill inside NEON_SHA3 was not rejected!",
    )

    arm_lnk_sha3_errs: List[str] = []
    audit_arm64_disassembly_by_symbol_tier(
        "libocelot.so",
        arm_mixed_sha3_ok,
        {
            "ocelot::(anonymous namespace)::neon_pmull_impl::neon_pmull_fn()": "NEON_PMULL",
            "ocelot::(anonymous namespace)::neon_sha3_impl::neon_sha3_fn()": "NEON_SHA3",
        },
        arm_lnk_sha3_errs,
    )
    expect(not arm_lnk_sha3_errs, f"linked-ELF per-symbol NEON_PMULL + NEON_SHA3 audit failed: {arm_lnk_sha3_errs}")

    # 10e. ARM ELF mapping symbols ($x, $x.1, $d, $d.0) must not pollute symbol tier resolution (R2-P2-03)
    expect(bool(ARM_ELF_MAPPING_SYM_RE.match("$x")) and bool(ARM_ELF_MAPPING_SYM_RE.match("$x.12"))
           and bool(ARM_ELF_MAPPING_SYM_RE.match("$d.0")) and not ARM_ELF_MAPPING_SYM_RE.match("ocelot_api_version"),
           "ARM_ELF_MAPPING_SYM_RE mismatch")

    # 10f. --verify-opt-flag must reject -O2 overridden by trailing -O3!
    with tempfile.TemporaryDirectory() as td_opt:
        td_op = Path(td_opt)
        (td_op / "compile_commands.json").write_text(
            json.dumps([{
                "directory": td_opt,
                "file": "/repo/src/core/ocelot_api.cpp",
                "command": "g++ -std=c++20 -O2 -O3 -fno-exceptions -fno-rtti -fno-lto -fstack-usage -o a.o -c /repo/src/core/ocelot_api.cpp",
            }]),
            encoding="utf-8",
        )
        _, _, opt_errs_bad = audit_compile_commands(td_op, expected_opt_flag="-O2")
        _, _, opt_errs_ok = audit_compile_commands(td_op, expected_opt_flag="-O3")
        expect(any("effective optimization flag" in e for e in opt_errs_bad) and not opt_errs_ok,
               f"--verify-opt-flag failed to detect trailing -O3 override: bad={opt_errs_bad}, ok={opt_errs_ok}")

    # 10g. R3-P1-01: Mixed-case demangled ARM64 loop-called helper (`prf_aes_hw_item_chunk(OcelotPrfCtx const*)`)
    #      AND non-contiguous `{0, 0x100}` two-slot alias Q-spills MUST both be caught!
    arm_mixed_case_callee_spill = (
        "0000000000000000 <prf_aes_hw_item_chunk(OcelotPrfCtx const*)>:\n"
        "       0:\t910103e8\tadd\tx8, sp, #0x40\n"
        "       4:\t3d800100\tstr\tq0, [x8]\n"
        "       8:\t4e218400\teor\tv0.16b, v0.16b, v1.16b\n"
        "       c:\t3dc00102\tldr\tq2, [x8]\n"
        "      10:\td65f03c0\tret\n"
        "0000000000000020 <outer_neon_loop>:\n"
        "      20:\t97fffff8\tbl\t0 <prf_aes_hw_item_chunk(OcelotPrfCtx const*)>\n"
        "      24:\t54ffffe1\tb.ne\t20 <outer_neon_loop>\n"
        "      28:\td65f03c0\tret\n"
    )
    sp_mc, _ = scan_arm64_stack_alias_q_spills(arm_mixed_case_callee_spill)
    expect(len(sp_mc) >= 2, f"R3-P1-01: mixed-case ARM64 loop-called helper Q-spill missed: {sp_mc}")

    # Unlinked multi-section .o (`bl 0 <lowercase_helper>` when another function also starts at 0) + numeric Mach-O `bl 0x40`
    arm_reloc_and_numeric_spill = (
        "0000000000000000 <innocent_first_section>:\n"
        "       0:\td65f03c0\tret\n"
        "0000000000000000 <lowercase_reloc_helper>:\n"
        "       0:\t910103e8\tadd\tx8, sp, #0x40\n"
        "       4:\t3d800100\tstr\tq0, [x8]\n"
        "       8:\t3dc00102\tldr\tq2, [x8]\n"
        "       c:\td65f03c0\tret\n"
        "0000000000000040 <macho_numeric_helper>:\n"
        "      40:\t910103e9\tadd\tx9, sp, #0x40\n"
        "      44:\t3d800120\tstr\tq0, [x9]\n"
        "      48:\t3dc00122\tldr\tq2, [x9]\n"
        "      4c:\td65f03c0\tret\n"
        "0000000000000080 <caller_loop>:\n"
        "      80:\t94000000\tbl\t0 <lowercase_reloc_helper>\n"
        "      84:\t97ffffef\tbl\t0x40\n"
        "      88:\t54ffffc1\tb.ne\t80 <caller_loop>\n"
        "      8c:\td65f03c0\tret\n"
    )
    sp_rn, _ = scan_arm64_stack_alias_q_spills(arm_reloc_and_numeric_spill)
    expect(len(sp_rn) >= 4, f"R3-P1-01: unlinked bl 0 <lowercase_helper> or numeric bl 0x40 missed: {sp_rn}")

    arm_noncontig_two_spills = (
        "0000000000000000 <neon_noncontig_spills>:\n"
        "       0:\t910103e8\tadd\tx8, sp, #0x40\n"
        "       4:\t3d800100\tstr\tq0, [x8]\n"
        "       8:\t3d804101\tstr\tq1, [x8, #0x100]\n"
        "       c:\t4e218400\teor\tv0.16b, v0.16b, v1.16b\n"
        "      10:\t3dc00102\tldr\tq2, [x8]\n"
        "      14:\t3dc04103\tldr\tq3, [x8, #0x100]\n"
        "      18:\t54ffffa1\tb.ne\tc <neon_noncontig_spills+0xc>\n"
        "      1c:\td65f03c0\tret\n"
    )
    sp_nc, _ = scan_arm64_stack_alias_q_spills(arm_noncontig_two_spills)
    expect(len(sp_nc) >= 2, f"R3-P1-01: non-contiguous {{0, 0x100}} ARM64 Q-spills falsely exempted as array: {sp_nc}")

    # 10h. R3-P2-02: x86 stack alias in a block ending with unconditional `jmp` MUST NOT leak into following non-fallthrough block!
    x86_nonfallthrough_ok = (
        "0000000000000000 <avx2_bookworm_cfg_ok>:\n"
        "       0:\t48 89 fb\tmov %rdi,%rbx\n"
        "       3:\t78 0a\tjs f <avx2_bookworm_cfg_ok+0xf>\n"
        "       5:\t48 8d 5c 24 40\tleaq 0x40(%rsp),%rbx\n"
        "       a:\tc3\tretq\n"
        "       f:\tc5 fd 6f 03\tvmovdqa (%rbx),%ymm0\n"
        "      13:\tc5 f5 ef c1\tvpxor %ymm1,%ymm0,%ymm0\n"
        "      17:\tc5 fd 7f 03\tvmovdqa %ymm0,(%rbx)\n"
        "      1b:\t75 f2\tjne f <avx2_bookworm_cfg_ok+0xf>\n"
        "      1d:\tc3\tretq\n"
    )
    expect(not scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(x86_nonfallthrough_ok)),
           "R3-P2-02: dead fall-through across retq/jmp falsely flagged caller pointer (%rbx) as stack spill")

    # 10i. R4-P1-02: Aligned-loop YMM & ZMM stack-alias spills following unconditional jmp + unreachable NOP padding
    #      MUST produce 2 detections each in both unpadded and padded forms (GNU + LLVM objdump syntax)!
    for pad_tag, pad_ins_gnu, pad_ins_llvm, loop_off, y_offs, z_offs in (
        ("unpadded", "", "", "7", ("b", "f", "13", "15"), ("d", "13", "19", "1b")),
        ("padded", "       7:\t66 90\txchg %ax,%ax\n", "       7: 66 90\tnop\n", "9", ("d", "11", "15", "17"), ("f", "15", "1b", "1d")),
    ):
        y_xor, y_ld, y_jne, y_ret = y_offs
        z_xor, z_ld, z_jne, z_ret = z_offs
        ymm_gnu = (
            f"0000000000000000 <avx2_loop_{pad_tag}>:\n"
            f"       0:\t48 8d 44 24 20\tleaq 0x20(%rsp),%rax\n"
            f"       5:\teb {'00' if pad_tag == 'unpadded' else '02'}\tjmp {loop_off} <avx2_loop_{pad_tag}+0x{loop_off}>\n"
            f"{pad_ins_gnu}"
            f"       {loop_off}:\tc5 fd 7f 00\tvmovdqa %ymm0,(%rax)\n"
            f"       {y_xor}:\tc5 f5 ef c1\tvpxor %ymm1,%ymm0,%ymm0\n"
            f"      {y_ld:>2}:\tc5 fd 6f 10\tvmovdqa (%rax),%ymm2\n"
            f"      {y_jne}:\t75 f2\tjne {loop_off} <avx2_loop_{pad_tag}+0x{loop_off}>\n"
            f"      {y_ret}:\tc3\tretq\n"
        )
        ymm_llvm = (
            f"0000000000000000 <avx2_loop_llvm_{pad_tag}>:\n"
            f"       0: 48 8d 44 24 20\tleaq\t0x20(%rsp), %rax\n"
            f"       5: eb {'00' if pad_tag == 'unpadded' else '02'}\tjmp\t0x{loop_off} <avx2_loop_llvm_{pad_tag}+0x{loop_off}>\n"
            f"{pad_ins_llvm}"
            f"       {loop_off}: c5 fd 7f 00\tvmovdqa\t%ymm0, (%rax)\n"
            f"       {y_xor}: c5 f5 ef c1\tvpxor\t%ymm1, %ymm0, %ymm0\n"
            f"      {y_ld:>2}: c5 fd 6f 10\tvmovdqa\t(%rax), %ymm2\n"
            f"      {y_jne}: 75 f2\tjne\t0x{loop_off} <avx2_loop_llvm_{pad_tag}+0x{loop_off}>\n"
            f"      {y_ret}: c3\tretq\n"
        )
        expect(len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(ymm_gnu))) == 2,
               f"R4-P1-02: GNU YMM {pad_tag} aligned-loop spill detection count != 2")
        expect(len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(ymm_llvm))) == 2,
               f"R4-P1-02: LLVM YMM {pad_tag} aligned-loop spill detection count != 2")

        zmm_gnu = (
            f"0000000000000000 <avx512_loop_{pad_tag}>:\n"
            f"       0:\t48 8d 44 24 40\tleaq 0x40(%rsp),%rax\n"
            f"       5:\teb {'00' if pad_tag == 'unpadded' else '02'}\tjmp {loop_off} <avx512_loop_{pad_tag}+0x{loop_off}>\n"
            f"{pad_ins_gnu}"
            f"       {loop_off}:\t62 f1 7d 48 7f 00\tvmovdqa64 %zmm0,(%rax)\n"
            f"       {z_xor}:\t62 f1 7d 48 ef c1\tvpxord %zmm1,%zmm0,%zmm0\n"
            f"      {z_ld}:\t62 f1 7d 48 6f 10\tvmovdqa64 (%rax),%zmm2\n"
            f"      {z_jne}:\t75 ec\tjne {loop_off} <avx512_loop_{pad_tag}+0x{loop_off}>\n"
            f"      {z_ret}:\tc3\tretq\n"
        )
        zmm_llvm = (
            f"0000000000000000 <avx512_loop_llvm_{pad_tag}>:\n"
            f"       0: 48 8d 44 24 40\tleaq\t0x40(%rsp), %rax\n"
            f"       5: eb {'00' if pad_tag == 'unpadded' else '02'}\tjmp\t0x{loop_off} <avx512_loop_llvm_{pad_tag}+0x{loop_off}>\n"
            f"{pad_ins_llvm}"
            f"       {loop_off}: 62 f1 7d 48 7f 00\tvmovdqa64\t%zmm0, (%rax)\n"
            f"       {z_xor}: 62 f1 7d 48 ef c1\tvpxord\t%zmm1, %zmm0, %zmm0\n"
            f"      {z_ld}: 62 f1 7d 48 6f 10\tvmovdqa64\t(%rax), %zmm2\n"
            f"      {z_jne}: 75 ec\tjne\t0x{loop_off} <avx512_loop_llvm_{pad_tag}+0x{loop_off}>\n"
            f"      {z_ret}: c3\tretq\n"
        )
        expect(len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(zmm_gnu))) == 2,
               f"R4-P1-02: GNU ZMM {pad_tag} aligned-loop spill detection count != 2")
        expect(len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(zmm_llvm))) == 2,
               f"R4-P1-02: LLVM ZMM {pad_tag} aligned-loop spill detection count != 2")

    # 10j. R4-P1-03: Distinct lowercase `mixedhelper` alongside called `MixedHelper` AND unrelated `str x2, [x8, #0x80]`
    #      between separated Q-slots `{0, 0x100}` MUST each report all 4 Q-spill instructions!
    arm_case_collide_4 = (
        "0000000000000000 <MixedHelper>:\n"
        "       0:\t910103e8\tadd\tx8, sp, #0x40\n"
        "       4:\t3d800100\tstr\tq0, [x8]\n"
        "       8:\t3d804101\tstr\tq1, [x8, #0x100]\n"
        "       c:\t3dc00102\tldr\tq2, [x8]\n"
        "      10:\t3dc04103\tldr\tq3, [x8, #0x100]\n"
        "      14:\td65f03c0\tret\n"
        "0000000000000020 <mixedhelper>:\n"
        "      20:\td65f03c0\tret\n"
        "0000000000000030 <caller_mixed_case>:\n"
        "      30:\t94000000\tbl\t0 <MixedHelper>\n"
        "      34:\t54ffffe1\tb.ne\t30 <caller_mixed_case>\n"
        "      38:\td65f03c0\tret\n"
    )
    sp_cc4, _ = scan_arm64_stack_alias_q_spills(arm_case_collide_4)
    expect(len(sp_cc4) == 4, f"R4-P1-03: MixedHelper vs mixedhelper failed to report 4 Q-spills: {sp_cc4}")

    arm_unrelated_gpr_4 = (
        "0000000000000000 <neon_unrelated_gpr_mid>:\n"
        "       0:\t910103e8\tadd\tx8, sp, #0x40\n"
        "       4:\t3d800100\tstr\tq0, [x8]\n"
        "       8:\t3d804101\tstr\tq1, [x8, #0x100]\n"
        "       c:\tf9004102\tstr\tx2, [x8, #0x80]\n"
        "      10:\t4e218400\teor\tv0.16b, v0.16b, v1.16b\n"
        "      14:\t3dc00102\tldr\tq2, [x8]\n"
        "      18:\t3dc04103\tldr\tq3, [x8, #0x100]\n"
        "      1c:\t54ffffa1\tb.ne\t4 <neon_unrelated_gpr_mid+0x4>\n"
        "      20:\td65f03c0\tret\n"
    )
    sp_ug4, _ = scan_arm64_stack_alias_q_spills(arm_unrelated_gpr_4)
    expect(len(sp_ug4) == 4, f"R4-P1-03: unrelated str x2,[x8,#0x80] suppressed {4 - len(sp_ug4)} of 4 Q-spills: {sp_ug4}")

    # 10k. R5-P1-02: Indirect jump-table targets (with NOP alignment padding) establishing their own stack alias
    #      MUST produce 2 detections each for YMM and ZMM under BOTH GNU and LLVM objdump!
    ymm_ind_gnu = (
        "0000000000000000 <avx2_switch_indirect>:\n"
        "       0:\tff 24 f7\tjmpq *(%rdi,%rsi,8)\n"
        "       3:\t66 90\txchg %ax,%ax\n"
        "       5:\t48 8d 44 24 20\tleaq 0x20(%rsp),%rax\n"
        "       a:\tc5 fd 7f 00\tvmovdqa %ymm0,(%rax)\n"
        "       e:\tc5 f5 ef c1\tvpxor %ymm1,%ymm0,%ymm0\n"
        "      12:\tc5 fd 6f 10\tvmovdqa (%rax),%ymm2\n"
        "      16:\t75 f2\tjne a <avx2_switch_indirect+0xa>\n"
        "      18:\tc3\tretq\n"
    )
    ymm_ind_llvm = (
        "0000000000000000 <avx2_switch_indirect_llvm>:\n"
        "       0: ff 24 f7\tjmpq\t*(%rdi,%rsi,8)\n"
        "       3: 66 90\tnop\n"
        "       5: 48 8d 44 24 20\tleaq\t0x20(%rsp), %rax\n"
        "       a: c5 fd 7f 00\tvmovdqa\t%ymm0, (%rax)\n"
        "       e: c5 f5 ef c1\tvpxor\t%ymm1, %ymm0, %ymm0\n"
        "      12: c5 fd 6f 10\tvmovdqa\t(%rax), %ymm2\n"
        "      16: 75 f2\tjne\t0xa <avx2_switch_indirect_llvm+0xa>\n"
        "      18: c3\tretq\n"
    )
    expect(len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(ymm_ind_gnu))) == 2,
           "R5-P1-02: GNU YMM indirect-target loop spill detection count != 2")
    expect(len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(ymm_ind_llvm))) == 2,
           "R5-P1-02: LLVM YMM indirect-target loop spill detection count != 2")

    zmm_ind_gnu = (
        "0000000000000000 <avx512_switch_indirect>:\n"
        "       0:\tff 24 f7\tjmpq *(%rdi,%rsi,8)\n"
        "       3:\t66 90\txchg %ax,%ax\n"
        "       5:\t48 8d 44 24 40\tleaq 0x40(%rsp),%rax\n"
        "       a:\t62 f1 7d 48 7f 00\tvmovdqa64 %zmm0,(%rax)\n"
        "      10:\t62 f1 7d 48 ef c1\tvpxord %zmm1,%zmm0,%zmm0\n"
        "      16:\t62 f1 7d 48 6f 10\tvmovdqa64 (%rax),%zmm2\n"
        "      1c:\t75 ec\tjne a <avx512_switch_indirect+0xa>\n"
        "      1e:\tc3\tretq\n"
    )
    zmm_ind_llvm = (
        "0000000000000000 <avx512_switch_indirect_llvm>:\n"
        "       0: ff 24 f7\tjmpq\t*(%rdi,%rsi,8)\n"
        "       3: 66 90\tnop\n"
        "       5: 48 8d 44 24 40\tleaq\t0x40(%rsp), %rax\n"
        "       a: 62 f1 7d 48 7f 00\tvmovdqa64\t%zmm0, (%rax)\n"
        "      10: 62 f1 7d 48 ef c1\tvpxord\t%zmm1, %zmm0, %zmm0\n"
        "      16: 62 f1 7d 48 6f 10\tvmovdqa64\t(%rax), %zmm2\n"
        "      1c: 75 ec\tjne\t0xa <avx512_switch_indirect_llvm+0xa>\n"
        "      1e: c3\tretq\n"
    )
    expect(len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(zmm_ind_gnu))) == 2,
           "R5-P1-02: GNU ZMM indirect-target loop spill detection count != 2")
    expect(len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(zmm_ind_llvm))) == 2,
           "R5-P1-02: LLVM ZMM indirect-target loop spill detection count != 2")

    # 10l. R5-P1-03: Exact ARM64 byte-span & post-index alias negative controls between separated Q-slots {0, 0x100} -> ALL 4 hits each!
    for tag_arm, mid_insns in (
        ("str_x2_0xf8", "       c:\tf9007d02\tstr\tx2, [x8, #0xf8]\n"),
        ("stp_w2_w3_0xf8", "       c:\t291f0d02\tstp\tw2, w3, [x8, #0xf8]\n"),
        ("str_s2_0xfc", "       c:\tbd00fd02\tstr\ts2, [x8, #0xfc]\n"),
        (
            "derived_alias_post_idx",
            "       c:\t91020109\tadd\tx9, x8, #0x80\n"
            "      10:\tf8008522\tstr\tx2, [x9], #8\n",
        ),
    ):
        arm_span_neg = (
            f"0000000000000000 <neon_span_{tag_arm}>:\n"
            "       0:\t910103e8\tadd\tx8, sp, #0x40\n"
            "       4:\t3d800100\tstr\tq0, [x8]\n"
            "       8:\t3d804101\tstr\tq1, [x8, #0x100]\n"
            f"{mid_insns}"
            "      14:\t4e218400\teor\tv0.16b, v0.16b, v1.16b\n"
            "      18:\t3dc00102\tldr\tq2, [x8]\n"
            "      1c:\t3dc04103\tldr\tq3, [x8, #0x100]\n"
            f"      20:\t54ffff21\tb.ne\t4 <neon_span_{tag_arm}+0x4>\n"
            "      24:\td65f03c0\tret\n"
        )
        sp_s4, _ = scan_arm64_stack_alias_q_spills(arm_span_neg)
        expect(len(sp_s4) == 4, f"R5-P1-03 ({tag_arm}): expected 4 Q-spills, got {len(sp_s4)}: {sp_s4}")

    # 10m. R5-P2-02: Consumer ABI import-set & ELF version-tag parser negative self-tests!
    all_list = sorted(FROZEN_ALL_OCELOT_EXPORTS)
    mut_sub_nm = "\n".join(f"                 U {s}" for s in (all_list[:-1] + ["ocelot_extra_fake"])) + "\n"
    got_m1, bad_m1 = parse_consumer_obj_nm_undef(mut_sub_nm)
    expect(not bad_m1 and got_m1 != FROZEN_ALL_OCELOT_EXPORTS, "R5-P2-02: 50-symbol substitution not caught on object nm")
    mut_sub_dyn = "\n".join(
        f"    {i+1}: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND {s}@OCELOT_2.0 (2)"
        for i, s in enumerate(all_list[:-1] + ["ocelot_extra_fake"])
    )
    got_d1, bad_d1 = parse_consumer_elf_dynsym_imports(mut_sub_dyn)
    expect(not bad_d1 and got_d1 != EXPECTED_SYMBOL_VERSIONS,
           "R5-P2-02: 50-symbol substitution not caught on linked ELF dynsyms")
    mut_50_nm = "\n".join(f"                 U {s}" for s in all_list[:-1]) + "\n                 w ocelot_optional\n"
    got_m2, bad_m2 = parse_consumer_obj_nm_undef(mut_50_nm)
    expect(bool(bad_m2) and got_m2 != FROZEN_ALL_OCELOT_EXPORTS, "R5-P2-02: 49+weak ocelot_optional not caught on object nm")
    mut_50_dyn = "\n".join(
        f"    {i+1}: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND {s}@{EXPECTED_SYMBOL_VERSIONS[s]} (2)"
        for i, s in enumerate(all_list[:-1])
    ) + "\n   51: 0000000000000000     0 NOTYPE  WEAK   DEFAULT  UND ocelot_optional\n"
    got_d2, bad_d2 = parse_consumer_elf_dynsym_imports(mut_50_dyn)
    expect(bool(bad_d2) and got_d2 != EXPECTED_SYMBOL_VERSIONS, "R5-P2-02: 49+WEAK ocelot_optional not caught on linked ELF dynsyms")

    # 10m2. Wave 4 P1-17: Mixed-width ymm->xmm preheader spill & move-only loop preheader reload MUST be caught!
    mixed_ymm_to_xmm = (
        "0000000000000000 <mixed_ymm_xmm_spill>:\n"
        "   0:\tc5 fe 7f 44 24 40    \tvmovdqu %ymm0,0x40(%rsp)\n"
        "   6:\tc5 fa 6f 4c 24 50    \tvmovdqu 0x50(%rsp),%xmm1\n"
        "   c:\tc5 f1 ef c9          \tvpxor  %xmm1,%xmm1,%xmm1\n"
        "  10:\t48 ff c9             \tdec    %rcx\n"
        "  13:\t75 f1                \tjne    6 <mixed_ymm_xmm_spill+0x6>\n"
        "  15:\tc3                   \tret\n"
    )
    expect(len(scan_x86_hot_loop_xmm_spills(parse_x86_disassembly_funcs(mixed_ymm_to_xmm))) == 1,
           "Wave 4 P1-17: mixed-width ymm preheader store -> xmm loop reload (+0x10) not caught")
    move_only_reload = (
        "0000000000000000 <move_only_spill_loop>:\n"
        "   0:\tc5 fa 7f 44 24 40    \tvmovdqu %xmm0,0x40(%rsp)\n"
        "   6:\tc5 fa 6f 4c 24 40    \tvmovdqu 0x40(%rsp),%xmm1\n"
        "   c:\tc5 fa 7f 0f          \tvmovdqu %xmm1,(%rdi)\n"
        "  10:\t48 ff c9             \tdec    %rcx\n"
        "  13:\t75 f1                \tjne    6 <move_only_spill_loop+0x6>\n"
        "  15:\tc3                   \tret\n"
    )
    expect(len(scan_x86_hot_loop_xmm_spills(parse_x86_disassembly_funcs(move_only_reload))) == 1,
           "Wave 4 P1-17: move-only loop preheader reload not caught")

    # 10n. R6-P1-02: Indirect jump-table dispatch with intervening return & backedge to dispatch -> 2/2 YMM & 2/2 ZMM spills!
    jtab_zmm_dump = (
        "0000000000000000 <jtab_zmm_fn>:\n"
        "   0:\t4c 8d 5c 24 40       \tlea    0x40(%rsp),%r11\n"
        "   5:\t41 ff 24 c0          \tjmpq   *(%r8,%rax,8)\n"
        "   9:\tc3                   \tretq\n"
        "   a:\t62 d1 fe 48 7f 03    \tvmovdqu64 %zmm0,(%r11)\n"
        "  10:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
        "  16:\t62 d1 fe 48 6f 0b    \tvmovdqu64 (%r11),%zmm1\n"
        "  1c:\teb e7                \tjmp    5 <jtab_zmm_fn+0x5>\n"
    )
    jtab_zmm_fns = parse_x86_disassembly_funcs(jtab_zmm_dump)
    sp_jtab_z = scan_avx512_hot_loop_zmm_spills(jtab_zmm_fns)
    expect(len(sp_jtab_z) == 2, f"R6-P1-02 (ZMM jump-table loop): expected 2 spills, got {len(sp_jtab_z)}: {sp_jtab_z}")

    jtab_ymm_dump = (
        "0000000000000000 <jtab_ymm_fn>:\n"
        "   0:\t4c 8d 5c 24 40       \tlea    0x40(%rsp),%r11\n"
        "   5:\t41 ff 24 c0          \tjmpq   *(%r8,%rax,8)\n"
        "   9:\tc3                   \tretq\n"
        "   a:\tc4 c1 7e 7f 03       \tvmovdqu %ymm0,(%r11)\n"
        "   f:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
        "  13:\tc4 c1 7e 6f 0b       \tvmovdqu (%r11),%ymm1\n"
        "  18:\teb eb                \tjmp    5 <jtab_ymm_fn+0x5>\n"
    )
    jtab_ymm_fns = parse_x86_disassembly_funcs(jtab_ymm_dump)
    sp_jtab_y = scan_avx2_hot_loop_ymm_spills(jtab_ymm_fns)
    expect(len(sp_jtab_y) == 2, f"R6-P1-02 (YMM jump-table loop): expected 2 spills, got {len(sp_jtab_y)}: {sp_jtab_y}")

    # 10o. R6-P1-03: Chained LEA stack provenance (`leaq 32(%rsp), %r11; leaq 32(%r11), %r12`) -> 2/2 ZMM & 2/2 YMM spills!
    chain_zmm_dump = (
        "0000000000000000 <chain_lea_zmm_fn>:\n"
        "   0:\t4c 8d 5c 24 20       \tleaq   0x20(%rsp),%r11\n"
        "   5:\t4d 8d 63 20          \tleaq   0x20(%r11),%r12\n"
        "   9:\t62 d1 fe 48 7f 04 24 \tvmovdqu64 %zmm0,(%r12)\n"
        "  10:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
        "  16:\t62 d1 fe 48 6f 0c 24 \tvmovdqu64 (%r12),%zmm1\n"
        "  1d:\t48 ff c9             \tdec    %rcx\n"
        "  20:\t75 e7                \tjne    9 <chain_lea_zmm_fn+0x9>\n"
        "  22:\tc3                   \tretq\n"
    )
    chain_zmm_fns = parse_x86_disassembly_funcs(chain_zmm_dump)
    sp_chain_z = scan_avx512_hot_loop_zmm_spills(chain_zmm_fns)
    expect(len(sp_chain_z) == 2, f"R6-P1-03 (ZMM chained LEA): expected 2 spills, got {len(sp_chain_z)}: {sp_chain_z}")

    chain_ymm_dump = (
        "0000000000000000 <chain_lea_ymm_fn>:\n"
        "   0:\t4c 8d 5c 24 20       \tleaq   0x20(%rsp),%r11\n"
        "   5:\t4d 8d 63 20          \tleaq   0x20(%r11),%r12\n"
        "   9:\tc4 c1 7e 7f 04 24    \tvmovdqu %ymm0,(%r12)\n"
        "   f:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
        "  13:\tc4 c1 7e 6f 0c 24    \tvmovdqu (%r12),%ymm1\n"
        "  19:\t48 ff c9             \tdec    %rcx\n"
        "  1c:\t75 eb                \tjne    9 <chain_lea_ymm_fn+0x9>\n"
        "  1e:\tc3                   \tretq\n"
    )
    chain_ymm_fns = parse_x86_disassembly_funcs(chain_ymm_dump)
    sp_chain_y = scan_avx2_hot_loop_ymm_spills(chain_ymm_fns)
    expect(len(sp_chain_y) == 2, f"R6-P1-03 (YMM chained LEA): expected 2 spills, got {len(sp_chain_y)}: {sp_chain_y}")

    # 10n-2. R7-P1-02: Conditional direct entry (`je`) into shared indirect jump-table case leader -> 2/2 YMM & 2/2 ZMM spills!
    jtab_cond_zmm_dump = (
        "0000000000000000 <jtab_cond_zmm_fn>:\n"
        "   0:\t4c 8d 5c 24 40       \tlea    0x40(%rsp),%r11\n"
        "   5:\t85 ff                \ttest   %edi,%edi\n"
        "   7:\t74 05                \tje     e <jtab_cond_zmm_fn+0xe>\n"
        "   9:\t41 ff 24 c0          \tjmpq   *(%r8,%rax,8)\n"
        "   d:\tc3                   \tretq\n"
        "   e:\t62 d1 fe 48 7f 03    \tvmovdqu64 %zmm0,(%r11)\n"
        "  14:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
        "  1a:\t62 d1 fe 48 6f 0b    \tvmovdqu64 (%r11),%zmm1\n"
        "  20:\teb e7                \tjmp    9 <jtab_cond_zmm_fn+0x9>\n"
    )
    expect(
        len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(jtab_cond_zmm_dump))) == 2,
        "R7-P1-02 (ZMM shared jump-table case with conditional entry): expected 2 spills",
    )
    jtab_cond_ymm_dump = (
        "0000000000000000 <jtab_cond_ymm_fn>:\n"
        "   0:\t4c 8d 5c 24 40       \tlea    0x40(%rsp),%r11\n"
        "   5:\t85 ff                \ttest   %edi,%edi\n"
        "   7:\t74 05                \tje     e <jtab_cond_ymm_fn+0xe>\n"
        "   9:\t41 ff 24 c0          \tjmpq   *(%r8,%rax,8)\n"
        "   d:\tc3                   \tretq\n"
        "   e:\tc4 c1 7e 7f 03       \tvmovdqu %ymm0,(%r11)\n"
        "  13:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
        "  17:\tc4 c1 7e 6f 0b       \tvmovdqu (%r11),%ymm1\n"
        "  1c:\teb eb                \tjmp    9 <jtab_cond_ymm_fn+0x9>\n"
    )
    expect(
        len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(jtab_cond_ymm_dump))) == 2,
        "R7-P1-02 (YMM shared jump-table case with conditional entry): expected 2 spills",
    )

    # 10o-2. R7-P1-03: Nested-loop frame-pointer LEA chain (`leaq 0x20(%rsp), %rbp; leaq 0x20(%rbp), %r12`
    # AND `%r11` control) storing via `(%r12)` and reloading from `0x40(%rsp)` -> 2/2 ZMM & 2/2 YMM spills!
    for mid_reg, lea1_hex, lea2_hex in (
        ("%rbp", "48 8d 6c 24 20", "4c 8d 65 20"),
        ("%r11", "4c 8d 5c 24 20", "4d 8d 63 20"),
    ):
        nested_fp_zmm = (
            f"0000000000000000 <nested_fp_zmm_{mid_reg[1:]}>:\n"
            f"   0:\t{lea1_hex}       \tleaq   0x20(%rsp),{mid_reg}\n"
            f"   5:\t{lea2_hex}          \tleaq   0x20({mid_reg}),%r12\n"
            "   9:\t62 d1 fe 48 7f 04 24 \tvmovdqu64 %zmm0,(%r12)\n"
            "  10:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
            "  16:\t48 ff c8             \tdec    %rax\n"
            "  19:\t75 f5                \tjne    10 <nested_fp_zmm+0x10>\n"
            "  1b:\t62 f1 fe 48 6f 4c 24 01 \tvmovdqu64 0x40(%rsp),%zmm1\n"
            "  23:\t48 ff c9             \tdec    %rcx\n"
            "  26:\t75 e1                \tjne    9 <nested_fp_zmm+0x9>\n"
            "  28:\tc3                   \tretq\n"
        )
        sp_nfz = scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(nested_fp_zmm))
        expect(len(sp_nfz) == 2, f"R7-P1-03 (ZMM {mid_reg}->%r12 vs 0x40(%rsp)): expected 2 spills, got {sp_nfz}")

        nested_fp_ymm = (
            f"0000000000000000 <nested_fp_ymm_{mid_reg[1:]}>:\n"
            f"   0:\t{lea1_hex}       \tleaq   0x20(%rsp),{mid_reg}\n"
            f"   5:\t{lea2_hex}          \tleaq   0x20({mid_reg}),%r12\n"
            "   9:\tc4 c1 7e 7f 04 24    \tvmovdqu %ymm0,(%r12)\n"
            "   f:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
            "  13:\t48 ff c8             \tdec    %rax\n"
            "  16:\t75 f7                \tjne    f <nested_fp_ymm+0xf>\n"
            "  18:\tc5 fe 6f 4c 24 40    \tvmovdqu 0x40(%rsp),%ymm1\n"
            "  1e:\t48 ff c9             \tdec    %rcx\n"
            "  21:\t75 e6                \tjne    9 <nested_fp_ymm+0x9>\n"
            "  23:\tc3                   \tretq\n"
        )
        sp_nfy = scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(nested_fp_ymm))
        expect(len(sp_nfy) == 2, f"R7-P1-03 (YMM {mid_reg}->%r12 vs 0x40(%rsp)): expected 2 spills, got {sp_nfy}")

    # 10p. R6-P1-04, R7-P1-04 & R7-Nit-01: ARM64 replicate loads across ALL 32 variants (ld1r..ld4r x 8 arrangements)
    # on BOTH ELF (`ld1r {v4.4s}`) AND Mach-O (`ld1r.4s { v4 }`) syntaxes!
    for rep_tag, rep_mid in (
        ("ld1r_4s_0xfc", "       c:\t9103f269\tadd\tx9, x19, #0xfc\n      10:\t4ddfc924\tld1r\t{v4.4s}, [x9], #4\n"),
        ("ld2r_4s_0xf8", "       c:\t9103e269\tadd\tx9, x19, #0xf8\n      10:\t4dffc924\tld2r\t{v4.4s, v5.4s}, [x9], #8\n"),
    ):
        arm_rep_neg = (
            f"0000000000000000 <neon_rep_{rep_tag}>:\n"
            "       0:\t910103f3\tadd\tx19, sp, #0x40\n"
            "       4:\t3d800260\tstr\tq0, [x19]\n"
            "       8:\t3d804261\tstr\tq1, [x19, #0x100]\n"
            f"{rep_mid}"
            "      14:\t6e211c00\teor\tv0.16b, v0.16b, v1.16b\n"
            "      18:\t3dc00262\tldr\tq2, [x19]\n"
            "      1c:\t3dc04263\tldr\tq3, [x19, #0x100]\n"
            f"      20:\t54ffff21\tb.ne\t4 <neon_rep_{rep_tag}+0x4>\n"
            "      24:\td65f03c0\tret\n"
        )
        sp_rep, _ = scan_arm64_stack_alias_q_spills(arm_rep_neg)
        expect(len(sp_rep) == 4, f"R6-P1-04 ({rep_tag}): expected 4 Q-spills (2/2 on x19+0x100), got {len(sp_rep)}: {sp_rep}")

    for n_st in (1, 2, 3, 4):
        for arr_sp, eb_sp in (("8b", 1), ("16b", 1), ("4h", 2), ("8h", 2), ("2s", 4), ("4s", 4), ("1d", 8), ("2d", 8)):
            tr_w = n_st * eb_sp
            adj_off = 0x100 - tr_w
            ovl_off = adj_off + 1
            add_w_adj = 0x9100026A | ((adj_off & 0xFFF) << 10)
            add_w_ovl = 0x9100026A | ((ovl_off & 0xFFF) << 10)
            q_bit = 1 if arr_sp in ("16b", "8h", "4s", "2d") else 0
            r_bit = (n_st - 1) & 1
            op3 = 6 if n_st in (1, 2) else 7
            sz2 = {"b": 0, "h": 1, "s": 2, "d": 3}[arr_sp[-1]]
            ld_w = (q_bit << 30) | (0b00110111 << 22) | (r_bit << 21) | (0x1F << 16) | (op3 << 13) | (sz2 << 10) | (10 << 5) | 4
            expect(
                ((add_w_adj >> 10) & 0xFFF) == adj_off and (add_w_adj & 0x3FF) == ((19 << 5) | 10),
                f"R8-Nit-01: ADD encoding mismatch for {hex(adj_off)}: {add_w_adj:08x}",
            )
            expect(
                ((ld_w >> 30) & 1) == q_bit and ((ld_w >> 21) & 1) == r_bit and ((ld_w >> 13) & 7) == op3 and ((ld_w >> 10) & 3) == sz2,
                f"R8-Nit-01: LD{n_st}R.{arr_sp} encoding mismatch: {ld_w:08x}",
            )
            elf_regs = ", ".join(f"v{4 + r}.{arr_sp}" for r in range(n_st))
            macho_regs = ", ".join(f"v{4 + r}" for r in range(n_st))
            for syn_tag, ld_line in (
                ("elf", f"ld{n_st}r\t{{{elf_regs}}}, [x10], #{tr_w}"),
                ("macho", f"ld{n_st}r.{arr_sp}\t{{ {macho_regs} }}, [x10], #{tr_w}"),
            ):
                rep32_dis = (
                    f"0000000000000000 <rep32_{syn_tag}_{n_st}_{arr_sp}>:\n"
                    "       0:\t910103f3\tadd\tx19, sp, #0x40\n"
                    "       4:\t3d800260\tstr\tq0, [x19]\n"
                    "       8:\t3d804261\tstr\tq1, [x19, #0x100]\n"
                    f"       c:\t{add_w_adj:08x}\tadd\tx10, x19, #{hex(adj_off)}\n"
                    f"      10:\t{ld_w:08x}\t{ld_line}\n"
                    "      14:\t6e211c00\teor\tv0.16b, v0.16b, v1.16b\n"
                    "      18:\t3dc00262\tldr\tq2, [x19]\n"
                    "      1c:\t3dc04263\tldr\tq3, [x19, #0x100]\n"
                    f"      20:\t54ffff21\tb.ne\t4 <rep32_{syn_tag}_{n_st}_{arr_sp}+0x4>\n"
                    "      24:\td65f03c0\tret\n"
                )
                sp32, _ = scan_arm64_stack_alias_q_spills(rep32_dis)
                expect(
                    len(sp32) == 4,
                    f"R7-P1-04/R8-Nit-01 ({syn_tag} ld{n_st}r.{arr_sp} at {hex(adj_off)}, width={tr_w}): expected 4 spills, got {len(sp32)}",
                )
                ovl32_dis = (
                    f"0000000000000000 <ovl32_{syn_tag}_{n_st}_{arr_sp}>:\n"
                    "       0:\t910103f3\tadd\tx19, sp, #0x40\n"
                    "       4:\t3d800260\tstr\tq0, [x19]\n"
                    "       8:\t3d804261\tstr\tq1, [x19, #0x100]\n"
                    f"       c:\t{add_w_ovl:08x}\tadd\tx10, x19, #{hex(ovl_off)}\n"
                    f"      10:\t{ld_w:08x}\t{ld_line}\n"
                    "      14:\t6e211c00\teor\tv0.16b, v0.16b, v1.16b\n"
                    "      18:\t3dc00262\tldr\tq2, [x19]\n"
                    "      1c:\t3dc04263\tldr\tq3, [x19, #0x100]\n"
                    f"      20:\t54ffff21\tb.ne\t4 <ovl32_{syn_tag}_{n_st}_{arr_sp}+0x4>\n"
                    "      24:\td65f03c0\tret\n"
                )
                sp32_ovl, _ = scan_arm64_stack_alias_q_spills(ovl32_dis)
                expect(
                    len(sp32_ovl) == 2,
                    f"R7-P1-04/R8-Nit-01 ({syn_tag} 1B-overlap ld{n_st}r.{arr_sp} at {hex(ovl_off)}): expected 2 spills, got {len(sp32_ovl)}",
                )

    # 10q. R7-P1-05, R7-P2-01 & R7-P2-02: Mach-O import parsing (`nm -m` & 1-col `nm -u`), format-specific
    # shell-substitution diagnostics on BOTH ELF and Mach-O, and shared-object vs PIE executable role validation!
    for exp_syms in (FROZEN_ALL_OCELOT_EXPORTS,):
        s_list = sorted(exp_syms)
        bare_u = "\n".join(f"_{s}" for s in s_list) + "\n"
        got_bu, bad_bu = parse_consumer_obj_nm_undef(bare_u)
        expect(not bad_bu and got_bu == exp_syms, f"R7-P2-01: bare Mach-O nm -u failed for {len(s_list)} imports")

        macho_m_obj = "\n".join(f"                 (undefined) external _{s}" for s in s_list) + "\n"
        got_mo, bad_mo = parse_consumer_macho_nm_imports(macho_m_obj)
        expect(not bad_mo and got_mo == exp_syms, f"R7-P2-01: Mach-O nm -m object failed for {len(s_list)} imports")

        macho_m_exe = "\n".join(f"                 (undefined) external _{s} (from libocelot)" for s in s_list) + "\n"
        got_me, bad_me = parse_consumer_macho_nm_imports(macho_m_exe)
        expect(not bad_me and got_me == exp_syms, f"R7-P2-01: Mach-O nm -m executable failed for {len(s_list)} imports")

        macho_m_weak = (
            "\n".join(f"                 (undefined) external _{s} (from libocelot)" for s in s_list[:-1])
            + f"\n                 (undefined) weak external _{s_list[-1]} (from libocelot)\n"
        )
        got_mw, bad_mw = parse_consumer_macho_nm_imports(macho_m_weak)
        expect(bool(bad_mw) and got_mw != exp_syms, "R7-P2-01: Mach-O weak external import not rejected")

    with tempfile.TemporaryDirectory() as td_role:
        td_rp = Path(td_role)
        ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, 0, 0, 0, 0, 0, 8)
        ph_interp = struct.pack("<IIQQQQQQ", 3, 4, 0, 0, 0, 0, 0, 1)
        elf_ident = b"\x7fELF\x02\x01\x01" + (b"\x00" * 9)
        so_zero_entry = td_rp / "fake_consumer_so"
        so_zero_entry.write_bytes(
            elf_ident + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0) + ph_dyn
        )
        pie_valid = td_rp / "valid_pie_exe"
        pie_valid.write_bytes(
            elf_ident + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0x1040, 64, 0, 0, 64, 56, 2, 64, 0, 0) + ph_interp + ph_dyn
        )
        err_so_as_exe, _ = verify_linked_elf_arch(so_zero_entry, is_library=False)
        err_so_as_lib, _ = verify_linked_elf_arch(so_zero_entry, is_library=True)
        err_pie_as_exe, _ = verify_linked_elf_arch(pie_valid, is_library=False)
        expect(err_so_as_exe is not None, "R7-P2-02: zero-entry ET_DYN shared object accepted as executable")
        expect(err_so_as_lib is None, f"R7-P2-02: valid ET_DYN library rejected: {err_so_as_lib}")
        expect(err_pie_as_exe is None, f"R7-P2-02: valid PIE ET_DYN executable rejected: {err_pie_as_exe}")

        # Exercise BOTH format-specific substitution diagnostics (`non-ELF` AND `expected linked Mach-O consumer executable`)!
        td_elf_sub = td_rp / "elf_sub"
        td_mo_sub = td_rp / "mo_sub"
        td_elf_sub.mkdir()
        td_mo_sub.mkdir()
        (td_elf_sub / "libocelot.so").write_bytes(so_zero_entry.read_bytes())
        (td_mo_sub / "libocelot.dylib").write_bytes(struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 6))
        for cname in ("test_c99_abi",):
            sh_e = td_elf_sub / cname
            sh_e.write_text("#!/bin/sh\nexit 0\n")
            sh_e.chmod(0o755)
            sh_m = td_mo_sub / cname
            sh_m.write_text("#!/bin/sh\nexit 0\n")
            sh_m.chmod(0o755)
        repo_root_st = Path(__file__).resolve().parent.parent
        errs_elf_sh = audit_consumer_abi_imports(td_elf_sub, repo_root_st)
        errs_mo_sh = audit_consumer_abi_imports(td_mo_sub, repo_root_st)
        expect(
            any("test_c99_abi" in e and "non-ELF" in e for e in errs_elf_sh),
            f"R7-P1-05 (ELF shell substitution): expected non-ELF diagnostic on both consumers: {errs_elf_sh}",
        )
        expect(
            any("test_c99_abi" in e and "expected linked Mach-O consumer executable" in e for e in errs_mo_sh),
            f"R7-P1-05 (Mach-O shell substitution): expected Mach-O executable diagnostic on both consumers: {errs_mo_sh}",
        )
        for cname in ("test_c99_abi",):
            (td_elf_sub / cname).write_bytes(so_zero_entry.read_bytes())
            (td_mo_sub / cname).write_bytes(struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 6))
        errs_elf_so_sub = audit_consumer_abi_imports(td_elf_sub, repo_root_st)
        errs_mo_dylib = audit_consumer_abi_imports(td_mo_sub, repo_root_st)
        expect(
            any("test_c99_abi" in e and "expected linked ELF consumer executable" in e for e in errs_elf_so_sub),
            f"R7-P2-02 (ELF zero-entry shared-object consumer substitute): not rejected: {errs_elf_so_sub}",
        )
        expect(
            any("test_c99_abi" in e and "expected linked Mach-O consumer executable" in e for e in errs_mo_dylib),
            f"R7-P2-02 (Mach-O MH_DYLIB consumer substitute): not rejected: {errs_mo_dylib}",
        )

    # Real cross-compiled ARM64 Mach-O 50/50 MH_OBJECT + MH_EXECUTE + MH_DYLIB test when clang + ld64.lld exist!
    clang_mo = shutil.which("clang-20") or shutil.which("clang")
    ld64_mo = shutil.which("ld64.lld-20") or shutil.which("ld64.lld")
    if clang_mo and ld64_mo:
        with tempfile.TemporaryDirectory() as td_real_mo:
            trm = Path(td_real_mo)
            lib_c = trm / "libocelot_stub.c"
            lib_o = trm / "libocelot_stub.o"
            lib_dylib = trm / "libocelot.dylib"
            lib_c.write_text("\n".join(f"void {s}(void) {{}}" for s in sorted(FROZEN_ALL_OCELOT_EXPORTS)) + "\n")
            if subprocess.run([clang_mo, "--target=arm64-apple-darwin", "-c", str(lib_c), "-o", str(lib_o)], capture_output=True).returncode == 0:
                subprocess.run(
                    [ld64_mo, "-arch", "arm64", "-platform_version", "macos", "14.0", "14.0", "-dylib",
                     "-install_name", "@rpath/libocelot.dylib", str(lib_o), "-o", str(lib_dylib)],
                    check=True,
                )
                for cname, syms in (
                    ("test_c99_abi", sorted(FROZEN_ALL_OCELOT_EXPORTS)),
                ):
                    odir = trm / f"CMakeFiles/{cname}.dir/tests"
                    odir.mkdir(parents=True, exist_ok=True)
                    csrc = trm / f"{cname}.c"
                    cobj = odir / f"{cname}.c.o"
                    cexe = trm / cname
                    decls = "\n".join(f"extern void {s}(void);" for s in syms)
                    uses = "\n".join(f"    {s}();" for s in syms)
                    csrc.write_text(f"{decls}\nint main(void) {{\n{uses}\n    return 0;\n}}\n")
                    subprocess.run([clang_mo, "--target=arm64-apple-darwin", "-c", str(csrc), "-o", str(cobj)], check=True)
                    subprocess.run(
                        [ld64_mo, "-arch", "arm64", "-platform_version", "macos", "14.0", "14.0", "-e", "_main",
                         str(cobj), str(lib_dylib), "-o", str(cexe)],
                        check=True,
                    )
                mo_live_errs = audit_consumer_abi_imports(trm, Path(__file__).resolve().parent.parent)
                expect(not mo_live_errs, f"R7-P2-01: live ARM64 Mach-O 50/50 consumer check failed: {mo_live_errs}")
                mo_alias_exe = trm / "test_scalar_core"
                mo_alias_exe.symlink_to(lib_dylib)
                mo_two_role_errs: List[str] = []
                _audit_linked_targets([(lib_dylib, True), (mo_alias_exe, False)], {"BASELINE": [lib_o]}, {}, mo_two_role_errs)
                expect(
                    any("test_scalar_core:" in e and "expected Mach-O MH_EXECUTE (2) for executable" in e for e in mo_two_role_errs)
                    and not any("libocelot.dylib:" in e for e in mo_two_role_errs),
                    f"R10-P2-03: live two-role ARM64 Mach-O _audit_linked_targets failed library=OK + symlinked executable=REJECT: {mo_two_role_errs}",
                )

    cc_host = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if cc_host:
        with tempfile.TemporaryDirectory() as td_cons:
            td_cp = Path(td_cons)
            host_is_macho = False
            for cname, syms in (
                ("test_c99_abi", sorted(FROZEN_ALL_OCELOT_EXPORTS)),
            ):
                odir = td_cp / f"CMakeFiles/{cname}.dir/tests"
                odir.mkdir(parents=True, exist_ok=True)
                csrc = td_cp / f"{cname}.c"
                decls = "\n".join(f"extern void {s}(void);" for s in syms)
                uses = "\n".join(f"    {s}();" for s in syms)
                csrc.write_text(f"{decls}\nint call_all(void) {{\n{uses}\n    return 0;\n}}\n")
                obj_out = odir / f"{cname}.c.o"
                subprocess.run([cc_host, "-c", str(csrc), "-o", str(obj_out)], check=True)
                if is_any_macho(obj_out):
                    host_is_macho = True
                sh_exe = td_cp / cname
                sh_exe.write_text("#!/bin/sh\nexit 0\n")
                sh_exe.chmod(0o755)
            cons_errs = audit_consumer_abi_imports(td_cp, Path(__file__).resolve().parent.parent)
            exp_host_diag = "expected linked Mach-O consumer executable" if host_is_macho else "non-ELF"
            expect(
                not any("consumer object import set mismatch" in e for e in cons_errs),
                f"R7-P2-01: host consumer .c.o 31/59 import parsing failed: {cons_errs}",
            )
            expect(
                any("test_c99_abi" in e and exp_host_diag in e for e in cons_errs),
                f"R7-P1-05: host shell-substituted consumer executables not both rejected with {exp_host_diag!r}: {cons_errs}",
            )

    # 10r. R8-P1-02..05, R9-P2-02 & R9-Nit-01: Byte-exact assembled synthetic x86 fixtures
    # (including discriminating `jmp .Llp` barrier before loop in R8-P1-02)!
    for disp_reg, lea_tbl_hex, jmp_tbl_hex in (
        ("%r11", "4c 8d 1d 00 00 00 00", "41 ff 24 c3"),
        ("%r10", "4c 8d 15 00 00 00 00", "41 ff 24 c2"),
    ):
        r8_p1_02_zmm = (
            f"0000000000000000 <r8_p1_02_zmm_{disp_reg[1:]}>:\n"
            "   0:\t85 ff                \ttest   %edi,%edi\n"
            f"   2:\t74 1f                \tje     23 <r8_p1_02_zmm_{disp_reg[1:]}+0x23>\n"
            "   4:\t4c 8d 5c 24 40       \tlea    0x40(%rsp),%r11\n"
            f"   9:\teb 00                \tjmp    b <r8_p1_02_zmm_{disp_reg[1:]}+0xb>\n"
            "   b:\t62 d1 fe 48 7f 03    \tvmovdqu64 %zmm0,(%r11)\n"
            "  11:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
            "  17:\t62 d1 fe 48 6f 0b    \tvmovdqu64 (%r11),%zmm1\n"
            "  1d:\t48 ff c9             \tdec    %rcx\n"
            f"  20:\t75 e9                \tjne    b <r8_p1_02_zmm_{disp_reg[1:]}+0xb>\n"
            "  22:\tc3                   \tret\n"
            f"  23:\t{lea_tbl_hex} \tlea    0x0(%rip),{disp_reg}\n"
            f"  2a:\t{jmp_tbl_hex}          \tjmp    *({disp_reg},%rax,8)\n"
            "  2e:\t31 c0                \txor    %eax,%eax\n"
            "  30:\tc3                   \tret\n"
        )
        r8_p1_02_ymm = (
            f"0000000000000000 <r8_p1_02_ymm_{disp_reg[1:]}>:\n"
            "   0:\t85 ff                \ttest   %edi,%edi\n"
            f"   2:\t74 1b                \tje     1f <r8_p1_02_ymm_{disp_reg[1:]}+0x1f>\n"
            "   4:\t4c 8d 5c 24 40       \tlea    0x40(%rsp),%r11\n"
            f"   9:\teb 00                \tjmp    b <r8_p1_02_ymm_{disp_reg[1:]}+0xb>\n"
            "   b:\tc4 c1 7e 7f 03       \tvmovdqu %ymm0,(%r11)\n"
            "  10:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
            "  14:\tc4 c1 7e 6f 0b       \tvmovdqu (%r11),%ymm1\n"
            "  19:\t48 ff c9             \tdec    %rcx\n"
            f"  1c:\t75 ed                \tjne    b <r8_p1_02_ymm_{disp_reg[1:]}+0xb>\n"
            "  1e:\tc3                   \tret\n"
            f"  1f:\t{lea_tbl_hex} \tlea    0x0(%rip),{disp_reg}\n"
            f"  26:\t{jmp_tbl_hex}          \tjmp    *({disp_reg},%rax,8)\n"
            "  2a:\t31 c0                \txor    %eax,%eax\n"
            "  2c:\tc3                   \tret\n"
        )
        expect(
            len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(r8_p1_02_zmm))) == 2,
            f"R8-P1-02/R9-P2-02 (ZMM direct-loop %r11 with jmp barrier & {disp_reg} dispatch): expected 2 spills",
        )
        expect(
            len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(r8_p1_02_ymm))) == 2,
            f"R8-P1-02/R9-P2-02 (YMM direct-loop %r11 with jmp barrier & {disp_reg} dispatch): expected 2 spills",
        )

    # R8-P1-03: Shared fall-through `je` target after `inc %rcx` (both without and with preceding jmp; byte-exact R9-Nit-01)
    for has_pre_jmp, r8_p1_03_zmm, r8_p1_03_ymm in (
        (
            False,
            "0000000000000000 <r8_p1_03_zmm_0>:\n"
            "   0:\t4c 8d 5c 24 40       \tlea    0x40(%rsp),%r11\n"
            "   5:\t74 03                \tje     a <r8_p1_03_zmm_0+0xa>\n"
            "   7:\t48 ff c1             \tinc    %rcx\n"
            "   a:\t62 d1 fe 48 7f 03    \tvmovdqu64 %zmm0,(%r11)\n"
            "  10:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
            "  16:\t62 d1 fe 48 6f 0b    \tvmovdqu64 (%r11),%zmm1\n"
            "  1c:\teb 01                \tjmp    1f <r8_p1_03_zmm_0+0x1f>\n"
            "  1e:\t90                   \tnop\n"
            "  1f:\t41 ff 24 c0          \tjmp    *(%r8,%rax,8)\n"
            "  23:\tc3                   \tret\n",
            "0000000000000000 <r8_p1_03_ymm_0>:\n"
            "   0:\t4c 8d 5c 24 40       \tlea    0x40(%rsp),%r11\n"
            "   5:\t74 03                \tje     a <r8_p1_03_ymm_0+0xa>\n"
            "   7:\t48 ff c1             \tinc    %rcx\n"
            "   a:\tc4 c1 7e 7f 03       \tvmovdqu %ymm0,(%r11)\n"
            "   f:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
            "  13:\tc4 c1 7e 6f 0b       \tvmovdqu (%r11),%ymm1\n"
            "  18:\teb 01                \tjmp    1b <r8_p1_03_ymm_0+0x1b>\n"
            "  1a:\t90                   \tnop\n"
            "  1b:\t41 ff 24 c0          \tjmp    *(%r8,%rax,8)\n"
            "  1f:\tc3                   \tret\n",
        ),
        (
            True,
            "0000000000000000 <r8_p1_03_zmm_1>:\n"
            "   0:\t4c 8d 5c 24 40       \tlea    0x40(%rsp),%r11\n"
            "   5:\t74 05                \tje     c <r8_p1_03_zmm_1+0xc>\n"
            "   7:\t48 ff c1             \tinc    %rcx\n"
            "   a:\teb 00                \tjmp    c <r8_p1_03_zmm_1+0xc>\n"
            "   c:\t62 d1 fe 48 7f 03    \tvmovdqu64 %zmm0,(%r11)\n"
            "  12:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
            "  18:\t62 d1 fe 48 6f 0b    \tvmovdqu64 (%r11),%zmm1\n"
            "  1e:\teb 01                \tjmp    21 <r8_p1_03_zmm_1+0x21>\n"
            "  20:\t90                   \tnop\n"
            "  21:\t41 ff 24 c0          \tjmp    *(%r8,%rax,8)\n"
            "  25:\tc3                   \tret\n",
            "0000000000000000 <r8_p1_03_ymm_1>:\n"
            "   0:\t4c 8d 5c 24 40       \tlea    0x40(%rsp),%r11\n"
            "   5:\t74 05                \tje     c <r8_p1_03_ymm_1+0xc>\n"
            "   7:\t48 ff c1             \tinc    %rcx\n"
            "   a:\teb 00                \tjmp    c <r8_p1_03_ymm_1+0xc>\n"
            "   c:\tc4 c1 7e 7f 03       \tvmovdqu %ymm0,(%r11)\n"
            "  11:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
            "  15:\tc4 c1 7e 6f 0b       \tvmovdqu (%r11),%ymm1\n"
            "  1a:\teb 01                \tjmp    1d <r8_p1_03_ymm_1+0x1d>\n"
            "  1c:\t90                   \tnop\n"
            "  1d:\t41 ff 24 c0          \tjmp    *(%r8,%rax,8)\n"
            "  21:\tc3                   \tret\n",
        ),
    ):
        expect(
            len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(r8_p1_03_zmm))) == 2,
            f"R8-P1-03 (ZMM fall-through je case, pre_jmp={has_pre_jmp}): expected 2 spills",
        )
        expect(
            len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(r8_p1_03_ymm))) == 2,
            f"R8-P1-03 (YMM fall-through je case, pre_jmp={has_pre_jmp}): expected 2 spills",
        )

    # R8-P1-04: `%rsp` destinations in LEA and MOV matchers (byte-exact R9-Nit-01)
    for sp_adj_tag, r8_p1_04_z, r8_p1_04_y in (
        (
            "lea_chain",
            "0000000000000000 <r8_p1_04_z_lea_chain>:\n"
            "   0:\t48 8d 6c 24 10       \tlea    0x10(%rsp),%rbp\n"
            "   5:\t48 8d 64 24 e0       \tlea    -0x20(%rsp),%rsp\n"
            "   a:\t4c 8d 65 10          \tlea    0x10(%rbp),%r12\n"
            "   e:\t62 d1 fe 48 7f 04 24 \tvmovdqu64 %zmm0,(%r12)\n"
            "  15:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
            "  1b:\t62 f1 fe 48 6f 4c 24 01 \tvmovdqu64 0x40(%rsp),%zmm1\n"
            "  23:\t48 ff c9             \tdec    %rcx\n"
            "  26:\t75 e6                \tjne    e <r8_p1_04_z_lea_chain+0xe>\n"
            "  28:\tc3                   \tret\n",
            "0000000000000000 <r8_p1_04_y_lea_chain>:\n"
            "   0:\t48 8d 6c 24 10       \tlea    0x10(%rsp),%rbp\n"
            "   5:\t48 8d 64 24 e0       \tlea    -0x20(%rsp),%rsp\n"
            "   a:\t4c 8d 65 10          \tlea    0x10(%rbp),%r12\n"
            "   e:\tc4 c1 7e 7f 04 24    \tvmovdqu %ymm0,(%r12)\n"
            "  14:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
            "  18:\tc5 fe 6f 4c 24 40    \tvmovdqu 0x40(%rsp),%ymm1\n"
            "  1e:\t48 ff c9             \tdec    %rcx\n"
            "  21:\t75 eb                \tjne    e <r8_p1_04_y_lea_chain+0xe>\n"
            "  23:\tc3                   \tret\n",
        ),
        (
            "pre_r12_lea_rsp",
            "0000000000000000 <r8_p1_04_z_pre_r12_lea_rsp>:\n"
            "   0:\t4c 8d 64 24 20       \tlea    0x20(%rsp),%r12\n"
            "   5:\t48 8d 64 24 e0       \tlea    -0x20(%rsp),%rsp\n"
            "   a:\t62 d1 fe 48 7f 04 24 \tvmovdqu64 %zmm0,(%r12)\n"
            "  11:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
            "  17:\t62 f1 fe 48 6f 4c 24 01 \tvmovdqu64 0x40(%rsp),%zmm1\n"
            "  1f:\t48 ff c9             \tdec    %rcx\n"
            "  22:\t75 e6                \tjne    a <r8_p1_04_z_pre_r12_lea_rsp+0xa>\n"
            "  24:\tc3                   \tret\n",
            "0000000000000000 <r8_p1_04_y_pre_r12_lea_rsp>:\n"
            "   0:\t4c 8d 64 24 20       \tlea    0x20(%rsp),%r12\n"
            "   5:\t48 8d 64 24 e0       \tlea    -0x20(%rsp),%rsp\n"
            "   a:\tc4 c1 7e 7f 04 24    \tvmovdqu %ymm0,(%r12)\n"
            "  10:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
            "  14:\tc5 fe 6f 4c 24 40    \tvmovdqu 0x40(%rsp),%ymm1\n"
            "  1a:\t48 ff c9             \tdec    %rcx\n"
            "  1d:\t75 eb                \tjne    a <r8_p1_04_y_pre_r12_lea_rsp+0xa>\n"
            "  1f:\tc3                   \tret\n",
        ),
        (
            "mov_rsp",
            "0000000000000000 <r8_p1_04_z_mov_rsp>:\n"
            "   0:\t4c 8d 64 24 20       \tlea    0x20(%rsp),%r12\n"
            "   5:\t4c 8d 5c 24 e0       \tlea    -0x20(%rsp),%r11\n"
            "   a:\t4c 89 dc             \tmov    %r11,%rsp\n"
            "   d:\t62 d1 fe 48 7f 04 24 \tvmovdqu64 %zmm0,(%r12)\n"
            "  14:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
            "  1a:\t62 f1 fe 48 6f 4c 24 01 \tvmovdqu64 0x40(%rsp),%zmm1\n"
            "  22:\t48 ff c9             \tdec    %rcx\n"
            "  25:\t75 e6                \tjne    d <r8_p1_04_z_mov_rsp+0xd>\n"
            "  27:\tc3                   \tret\n",
            "0000000000000000 <r8_p1_04_y_mov_rsp>:\n"
            "   0:\t4c 8d 64 24 20       \tlea    0x20(%rsp),%r12\n"
            "   5:\t4c 8d 5c 24 e0       \tlea    -0x20(%rsp),%r11\n"
            "   a:\t4c 89 dc             \tmov    %r11,%rsp\n"
            "   d:\tc4 c1 7e 7f 04 24    \tvmovdqu %ymm0,(%r12)\n"
            "  13:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
            "  17:\tc5 fe 6f 4c 24 40    \tvmovdqu 0x40(%rsp),%ymm1\n"
            "  1d:\t48 ff c9             \tdec    %rcx\n"
            "  20:\t75 eb                \tjne    d <r8_p1_04_y_mov_rsp+0xd>\n"
            "  22:\tc3                   \tret\n",
        ),
        (
            "sub_ctrl",
            "0000000000000000 <r8_p1_04_z_sub_ctrl>:\n"
            "   0:\t48 8d 6c 24 10       \tlea    0x10(%rsp),%rbp\n"
            "   5:\t48 83 ec 20          \tsub    $0x20,%rsp\n"
            "   9:\t4c 8d 65 10          \tlea    0x10(%rbp),%r12\n"
            "   d:\t62 d1 fe 48 7f 04 24 \tvmovdqu64 %zmm0,(%r12)\n"
            "  14:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
            "  1a:\t62 f1 fe 48 6f 4c 24 01 \tvmovdqu64 0x40(%rsp),%zmm1\n"
            "  22:\t48 ff c9             \tdec    %rcx\n"
            "  25:\t75 e6                \tjne    d <r8_p1_04_z_sub_ctrl+0xd>\n"
            "  27:\tc3                   \tret\n",
            "0000000000000000 <r8_p1_04_y_sub_ctrl>:\n"
            "   0:\t48 8d 6c 24 10       \tlea    0x10(%rsp),%rbp\n"
            "   5:\t48 83 ec 20          \tsub    $0x20,%rsp\n"
            "   9:\t4c 8d 65 10          \tlea    0x10(%rbp),%r12\n"
            "   d:\tc4 c1 7e 7f 04 24    \tvmovdqu %ymm0,(%r12)\n"
            "  13:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
            "  17:\tc5 fe 6f 4c 24 40    \tvmovdqu 0x40(%rsp),%ymm1\n"
            "  1d:\t48 ff c9             \tdec    %rcx\n"
            "  20:\t75 eb                \tjne    d <r8_p1_04_y_sub_ctrl+0xd>\n"
            "  22:\tc3                   \tret\n",
        ),
    ):
        expect(
            len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(r8_p1_04_z))) == 2,
            f"R8-P1-04 (ZMM {sp_adj_tag}): expected 2 spills",
        )
        expect(
            len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(r8_p1_04_y))) == 2,
            f"R8-P1-04 (YMM {sp_adj_tag}): expected 2 spills",
        )

    # R8-P1-05: Stable `"cfa"` frame origin across nested-loop `push %rdi`/`pop %rdi` & `sub`/`add` (byte-exact R9-Nit-01)
    for bal_tag, r8_p1_05_z, r8_p1_05_y in (
        (
            "push_pop",
            "0000000000000000 <r8_p1_05_z_push_pop>:\n"
            "   0:\t4c 8d 64 24 40       \tlea    0x40(%rsp),%r12\n"
            "   5:\t62 d1 fe 48 7f 04 24 \tvmovdqu64 %zmm0,(%r12)\n"
            "   c:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
            "  12:\t48 ff c8             \tdec    %rax\n"
            "  15:\t75 f5                \tjne    c <r8_p1_05_z_push_pop+0xc>\n"
            "  17:\t57                   \tpush   %rdi\n"
            "  18:\t62 d1 fe 48 6f 0c 24 \tvmovdqu64 (%r12),%zmm1\n"
            "  1f:\t5f                   \tpop    %rdi\n"
            "  20:\t48 ff c9             \tdec    %rcx\n"
            "  23:\t75 e0                \tjne    5 <r8_p1_05_z_push_pop+0x5>\n"
            "  25:\tc3                   \tret\n",
            "0000000000000000 <r8_p1_05_y_push_pop>:\n"
            "   0:\t4c 8d 64 24 40       \tlea    0x40(%rsp),%r12\n"
            "   5:\tc4 c1 7e 7f 04 24    \tvmovdqu %ymm0,(%r12)\n"
            "   b:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
            "   f:\t48 ff c8             \tdec    %rax\n"
            "  12:\t75 f7                \tjne    b <r8_p1_05_y_push_pop+0xb>\n"
            "  14:\t57                   \tpush   %rdi\n"
            "  15:\tc4 c1 7e 6f 0c 24    \tvmovdqu (%r12),%ymm1\n"
            "  1b:\t5f                   \tpop    %rdi\n"
            "  1c:\t48 ff c9             \tdec    %rcx\n"
            "  1f:\t75 e4                \tjne    5 <r8_p1_05_y_push_pop+0x5>\n"
            "  21:\tc3                   \tret\n",
        ),
        (
            "sub_add",
            "0000000000000000 <r8_p1_05_z_sub_add>:\n"
            "   0:\t4c 8d 64 24 40       \tlea    0x40(%rsp),%r12\n"
            "   5:\t62 d1 fe 48 7f 04 24 \tvmovdqu64 %zmm0,(%r12)\n"
            "   c:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
            "  12:\t48 ff c8             \tdec    %rax\n"
            "  15:\t75 f5                \tjne    c <r8_p1_05_z_sub_add+0xc>\n"
            "  17:\t48 83 ec 20          \tsub    $0x20,%rsp\n"
            "  1b:\t62 d1 fe 48 6f 0c 24 \tvmovdqu64 (%r12),%zmm1\n"
            "  22:\t48 83 c4 20          \tadd    $0x20,%rsp\n"
            "  26:\t48 ff c9             \tdec    %rcx\n"
            "  29:\t75 da                \tjne    5 <r8_p1_05_z_sub_add+0x5>\n"
            "  2b:\tc3                   \tret\n",
            "0000000000000000 <r8_p1_05_y_sub_add>:\n"
            "   0:\t4c 8d 64 24 40       \tlea    0x40(%rsp),%r12\n"
            "   5:\tc4 c1 7e 7f 04 24    \tvmovdqu %ymm0,(%r12)\n"
            "   b:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
            "   f:\t48 ff c8             \tdec    %rax\n"
            "  12:\t75 f7                \tjne    b <r8_p1_05_y_sub_add+0xb>\n"
            "  14:\t48 83 ec 20          \tsub    $0x20,%rsp\n"
            "  18:\tc4 c1 7e 6f 0c 24    \tvmovdqu (%r12),%ymm1\n"
            "  1e:\t48 83 c4 20          \tadd    $0x20,%rsp\n"
            "  22:\t48 ff c9             \tdec    %rcx\n"
            "  25:\t75 de                \tjne    5 <r8_p1_05_y_sub_add+0x5>\n"
            "  27:\tc3                   \tret\n",
        ),
    ):
        expect(
            len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(r8_p1_05_z))) == 2,
            f"R8-P1-05 (ZMM nested-loop {bal_tag}): expected 2 spills",
        )
        expect(
            len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(r8_p1_05_y))) == 2,
            f"R8-P1-05 (YMM nested-loop {bal_tag}): expected 2 spills",
        )

    # 10r-2. R9-P1-03, R9-P1-04 & R9-P2-01 pure-Python byte-exact text fixtures (run unconditionally on ALL hosts!):
    for join_tag, r9_03_z, r9_03_y in (
        (
            "lea32",
            "0000000000000000 <r9_p1_03_z_lea>:\n"
            "   0:\t85 ff                \ttest   %edi,%edi\n"
            "   2:\t74 04                \tje     8 <r9_p1_03_z_lea+0x8>\n"
            "   4:\t48 83 ec 20          \tsub    $0x20,%rsp\n"
            "   8:\t4c 8d 5c 24 20       \tlea    0x20(%rsp),%r11\n"
            "   d:\t62 d1 fe 48 7f 03    \tvmovdqu64 %zmm0,(%r11)\n"
            "  13:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
            "  19:\t62 d1 fe 48 6f 0b    \tvmovdqu64 (%r11),%zmm1\n"
            "  1f:\t48 ff c9             \tdec    %rcx\n"
            "  22:\t75 e9                \tjne    d <r9_p1_03_z_lea+0xd>\n"
            "  24:\tc3                   \tret\n",
            "0000000000000000 <r9_p1_03_y_lea>:\n"
            "   0:\t85 ff                \ttest   %edi,%edi\n"
            "   2:\t74 04                \tje     8 <r9_p1_03_y_lea+0x8>\n"
            "   4:\t48 83 ec 20          \tsub    $0x20,%rsp\n"
            "   8:\t4c 8d 5c 24 20       \tlea    0x20(%rsp),%r11\n"
            "   d:\tc4 c1 7e 7f 03       \tvmovdqu %ymm0,(%r11)\n"
            "  12:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
            "  16:\tc4 c1 7e 6f 0b       \tvmovdqu (%r11),%ymm1\n"
            "  1b:\t48 ff c9             \tdec    %rcx\n"
            "  1e:\t75 ed                \tjne    d <r9_p1_03_y_lea+0xd>\n"
            "  20:\tc3                   \tret\n",
        ),
        (
            "mov_rsp",
            "0000000000000000 <r9_p1_03_z_mov>:\n"
            "   0:\t85 ff                \ttest   %edi,%edi\n"
            "   2:\t74 04                \tje     8 <r9_p1_03_z_mov+0x8>\n"
            "   4:\t48 83 ec 20          \tsub    $0x20,%rsp\n"
            "   8:\t49 89 e3             \tmov    %rsp,%r11\n"
            "   b:\t62 d1 fe 48 7f 03    \tvmovdqu64 %zmm0,(%r11)\n"
            "  11:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
            "  17:\t62 d1 fe 48 6f 0b    \tvmovdqu64 (%r11),%zmm1\n"
            "  1d:\t48 ff c9             \tdec    %rcx\n"
            "  20:\t75 e9                \tjne    b <r9_p1_03_z_mov+0xb>\n"
            "  22:\tc3                   \tret\n",
            "0000000000000000 <r9_p1_03_y_mov>:\n"
            "   0:\t85 ff                \ttest   %edi,%edi\n"
            "   2:\t74 04                \tje     8 <r9_p1_03_y_mov+0x8>\n"
            "   4:\t48 83 ec 20          \tsub    $0x20,%rsp\n"
            "   8:\t49 89 e3             \tmov    %rsp,%r11\n"
            "   b:\tc4 c1 7e 7f 03       \tvmovdqu %ymm0,(%r11)\n"
            "  10:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
            "  14:\tc4 c1 7e 6f 0b       \tvmovdqu (%r11),%ymm1\n"
            "  19:\t48 ff c9             \tdec    %rcx\n"
            "  1c:\t75 ed                \tjne    b <r9_p1_03_y_mov+0xb>\n"
            "  1e:\tc3                   \tret\n",
        ),
    ):
        expect(
            len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(r9_03_z))) == 2,
            f"R9-P1-03 (ZMM divergent %rsp join {join_tag}): expected 2 spills",
        )
        expect(
            len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(r9_03_y))) == 2,
            f"R9-P1-03 (YMM divergent %rsp join {join_tag}): expected 2 spills",
        )

    r9_p1_04_z_txt = (
        "0000000000000000 <r9_p1_04_z>:\n"
        "   0:\t4c 8d 64 24 40       \tlea    0x40(%rsp),%r12\n"
        "   5:\t62 d1 fe 48 7f 04 24 \tvmovdqu64 %zmm0,(%r12)\n"
        "   c:\t41 54                \tpush   %r12\n"
        "   e:\t45 31 e4             \txor    %r12d,%r12d\n"
        "  11:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
        "  17:\t41 5c                \tpop    %r12\n"
        "  19:\t62 d1 fe 48 6f 0c 24 \tvmovdqu64 (%r12),%zmm1\n"
        "  20:\t48 ff c9             \tdec    %rcx\n"
        "  23:\t75 e0                \tjne    5 <r9_p1_04_z+0x5>\n"
        "  25:\tc3                   \tret\n"
    )
    r9_p1_04_y_txt = (
        "0000000000000000 <r9_p1_04_y>:\n"
        "   0:\t4c 8d 64 24 40       \tlea    0x40(%rsp),%r12\n"
        "   5:\tc4 c1 7e 7f 04 24    \tvmovdqu %ymm0,(%r12)\n"
        "   b:\t41 54                \tpush   %r12\n"
        "   d:\t45 31 e4             \txor    %r12d,%r12d\n"
        "  10:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
        "  14:\t41 5c                \tpop    %r12\n"
        "  16:\tc4 c1 7e 6f 0c 24    \tvmovdqu (%r12),%ymm1\n"
        "  1c:\t48 ff c9             \tdec    %rcx\n"
        "  1f:\t75 e4                \tjne    5 <r9_p1_04_y+0x5>\n"
        "  21:\tc3                   \tret\n"
    )
    expect(
        len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(r9_p1_04_z_txt))) == 2,
        "R9-P1-04 (ZMM pushq/popq %r12 loop restoration): expected 2 spills",
    )
    expect(
        len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(r9_p1_04_y_txt))) == 2,
        "R9-P1-04 (YMM pushq/popq %r12 loop restoration): expected 2 spills",
    )

    r9_p2_01_z_txt = (
        "0000000000000000 <r9_p2_01_z>:\n"
        "   0:\t4c 8d 5c 24 40       \tlea    0x40(%rsp),%r11\n"
        "   5:\t85 ff                \ttest   %edi,%edi\n"
        "   7:\t74 03                \tje     c <r9_p2_01_z+0xc>\n"
        "   9:\t48 ff c1             \tinc    %rcx\n"
        "   c:\t62 d1 fe 48 7f 03    \tvmovdqu64 %zmm0,(%r11)\n"
        "  12:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
        "  18:\t62 d1 fe 48 6f 0b    \tvmovdqu64 (%r11),%zmm1\n"
        "  1e:\tff 25 00 00 00 00    \tjmp    *0x0(%rip)        # 24 <ext_callee@GOTPCREL>\n"
    )
    r9_p2_01_y_txt = (
        "0000000000000000 <r9_p2_01_y>:\n"
        "   0:\t4c 8d 5c 24 40       \tlea    0x40(%rsp),%r11\n"
        "   5:\t85 ff                \ttest   %edi,%edi\n"
        "   7:\t74 03                \tje     c <r9_p2_01_y+0xc>\n"
        "   9:\t48 ff c1             \tinc    %rcx\n"
        "   c:\tc4 c1 7e 7f 03       \tvmovdqu %ymm0,(%r11)\n"
        "  11:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
        "  15:\tc4 c1 7e 6f 0b       \tvmovdqu (%r11),%ymm1\n"
        "  1a:\tff 25 00 00 00 00    \tjmp    *0x0(%rip)        # 20 <ext_callee@GOTPCREL>\n"
    )
    expect(
        len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(r9_p2_01_z_txt))) == 0,
        "R9-P2-01 (ZMM acyclic shared je + external GOTPCREL tail jump): expected 0 spills",
    )
    expect(
        len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(r9_p2_01_y_txt))) == 0,
        "R9-P2-01 (YMM acyclic shared je + external GOTPCREL tail jump): expected 0 spills",
    )

    # R10-P1-01 (raw text): Local RIP-relative indirect jump `*0x1(%rip)` without external symbol MUST NOT suppress fallback!
    r10_p1_01_z_txt = (
        "0000000000000000 <r10_p1_01_z>:\n"
        "   0:\t4c 8d 64 24 40       \tlea    0x40(%rsp),%r12\n"
        "   5:\t85 ff                \ttest   %edi,%edi\n"
        "   7:\t74 03                \tje     c <r10_p1_01_z+0xc>\n"
        "   9:\t48 ff c1             \tinc    %rcx\n"
        "   c:\t62 d1 fe 48 7f 04 24 \tvmovdqu64 %zmm0,(%r12)\n"
        "  13:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
        "  19:\t62 d1 fe 48 6f 0c 24 \tvmovdqu64 (%r12),%zmm1\n"
        "  20:\t48 ff c9             \tdec    %rcx\n"
        "  23:\t74 06                \tje     2b <r10_p1_01_z+0x2b>\n"
        "  25:\tff 25 01 00 00 00    \tjmp    *0x1(%rip)        # 2c <r10_p1_01_z+0x2c>\n"
        "  2b:\tc3                   \tret\n"
    )
    r10_p1_01_y_txt = (
        "0000000000000000 <r10_p1_01_y>:\n"
        "   0:\t4c 8d 64 24 40       \tlea    0x40(%rsp),%r12\n"
        "   5:\t85 ff                \ttest   %edi,%edi\n"
        "   7:\t74 03                \tje     c <r10_p1_01_y+0xc>\n"
        "   9:\t48 ff c1             \tinc    %rcx\n"
        "   c:\tc4 c1 7e 7f 04 24    \tvmovdqu %ymm0,(%r12)\n"
        "  12:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
        "  16:\tc4 c1 7e 6f 0c 24    \tvmovdqu (%r12),%ymm1\n"
        "  1c:\t48 ff c9             \tdec    %rcx\n"
        "  1f:\t74 06                \tje     27 <r10_p1_01_y+0x27>\n"
        "  21:\tff 25 01 00 00 00    \tjmp    *0x1(%rip)        # 28 <r10_p1_01_y+0x28>\n"
        "  27:\tc3                   \tret\n"
    )
    expect(
        len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(r10_p1_01_z_txt))) == 2,
        "R10-P1-01 (ZMM raw local *disp(%rip) loop): expected 2 spills",
    )
    expect(
        len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(r10_p1_01_y_txt))) == 2,
        "R10-P1-01 (YMM raw local *disp(%rip) loop): expected 2 spills",
    )

    # R10-P1-03 (raw text, GNU `mov %edi,-0x4(%rsp)` & LLVM `movl %edi, -4(%rsp)`):
    # Disjoint 4-byte store below saved 8-byte `%r12` slot MUST NOT invalidate `@mem:cfa:-8`!
    for mov32_mnem in ("mov", "movl"):
        r10_p1_03_z_txt = (
            "0000000000000000 <r10_p1_03_z>:\n"
            "   0:\t4c 8d 64 24 40       \tlea    0x40(%rsp),%r12\n"
            "   5:\t62 d1 fe 48 7f 04 24 \tvmovdqu64 %zmm0,(%r12)\n"
            "   c:\t41 54                \tpush   %r12\n"
            "   e:\t45 31 e4             \txor    %r12d,%r12d\n"
            f"  11:\t89 7c 24 fc          \t{mov32_mnem}   %edi,-0x4(%rsp)\n"
            "  15:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
            "  1b:\t41 5c                \tpop    %r12\n"
            "  1d:\t62 d1 fe 48 6f 0c 24 \tvmovdqu64 (%r12),%zmm1\n"
            "  24:\t48 ff c9             \tdec    %rcx\n"
            "  27:\t75 dc                \tjne    5 <r10_p1_03_z+0x5>\n"
            "  29:\tc3                   \tret\n"
        )
        r10_p1_03_y_txt = (
            "0000000000000000 <r10_p1_03_y>:\n"
            "   0:\t4c 8d 64 24 40       \tlea    0x40(%rsp),%r12\n"
            "   5:\tc4 c1 7e 7f 04 24    \tvmovdqu %ymm0,(%r12)\n"
            "   b:\t41 54                \tpush   %r12\n"
            "   d:\t45 31 e4             \txor    %r12d,%r12d\n"
            f"  10:\t89 7c 24 fc          \t{mov32_mnem}   %edi,-0x4(%rsp)\n"
            "  14:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
            "  18:\t41 5c                \tpop    %r12\n"
            "  1a:\tc4 c1 7e 6f 0c 24    \tvmovdqu (%r12),%ymm1\n"
            "  20:\t48 ff c9             \tdec    %rcx\n"
            "  23:\t75 e0                \tjne    5 <r10_p1_03_y+0x5>\n"
            "  25:\tc3                   \tret\n"
        )
        expect(
            len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(r10_p1_03_z_txt))) == 2,
            f"R10-P1-03 (ZMM disjoint 4B {mov32_mnem} below saved %r12): expected 2 spills",
        )
        expect(
            len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(r10_p1_03_y_txt))) == 2,
            f"R10-P1-03 (YMM disjoint 4B {mov32_mnem} below saved %r12): expected 2 spills",
        )

    # R10-P1-04 (raw text): 20 saved stack slots before `push %r12` / `pop %r12` MUST preserve `%r12`!
    r10_04_hdr = "   0:\t4c 8d 5c 24 40       \tlea    0x40(%rsp),%r11\n"
    r10_04_off = 5
    for slot_k in range(1, 21):
        disp_b = 8 * slot_k
        if disp_b < 0x80:
            r10_04_hdr += f"  {r10_04_off:2x}:\t4c 89 5c 24 {disp_b:02x}       \tmov    %r11,0x{disp_b:x}(%rsp)\n"
            r10_04_off += 5
        else:
            b0, b1 = disp_b & 0xFF, (disp_b >> 8) & 0xFF
            r10_04_hdr += f"  {r10_04_off:2x}:\t4c 89 9c 24 {b0:02x} {b1:02x} 00 00 \tmov    %r11,0x{disp_b:x}(%rsp)\n"
            r10_04_off += 8
    r10_04_z_lp = r10_04_off + 5
    r10_p1_04_z_txt = (
        "0000000000000000 <r10_p1_04_z>:\n"
        + r10_04_hdr
        + f"  {r10_04_off:2x}:\t4c 8d 64 24 20       \tlea    0x20(%rsp),%r12\n"
        + f"  {r10_04_z_lp:2x}:\t62 d1 fe 48 7f 04 24 \tvmovdqu64 %zmm0,(%r12)\n"
        + f"  {r10_04_z_lp + 7:2x}:\t41 54                \tpush   %r12\n"
        + f"  {r10_04_z_lp + 9:2x}:\t45 31 e4             \txor    %r12d,%r12d\n"
        + f"  {r10_04_z_lp + 12:2x}:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
        + f"  {r10_04_z_lp + 18:2x}:\t41 5c                \tpop    %r12\n"
        + f"  {r10_04_z_lp + 20:2x}:\t62 d1 fe 48 6f 0c 24 \tvmovdqu64 (%r12),%zmm1\n"
        + f"  {r10_04_z_lp + 27:2x}:\t48 ff c9             \tdec    %rcx\n"
        + f"  {r10_04_z_lp + 30:2x}:\t75 e0                \tjne    {r10_04_z_lp:x} <r10_p1_04_z+0x{r10_04_z_lp:x}>\n"
        + f"  {r10_04_z_lp + 32:2x}:\tc3                   \tret\n"
    )
    r10_p1_04_y_txt = (
        "0000000000000000 <r10_p1_04_y>:\n"
        + r10_04_hdr
        + f"  {r10_04_off:2x}:\t4c 8d 64 24 20       \tlea    0x20(%rsp),%r12\n"
        + f"  {r10_04_z_lp:2x}:\tc4 c1 7e 7f 04 24    \tvmovdqu %ymm0,(%r12)\n"
        + f"  {r10_04_z_lp + 6:2x}:\t41 54                \tpush   %r12\n"
        + f"  {r10_04_z_lp + 8:2x}:\t45 31 e4             \txor    %r12d,%r12d\n"
        + f"  {r10_04_z_lp + 11:2x}:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
        + f"  {r10_04_z_lp + 15:2x}:\t41 5c                \tpop    %r12\n"
        + f"  {r10_04_z_lp + 17:2x}:\tc4 c1 7e 6f 0c 24    \tvmovdqu (%r12),%ymm1\n"
        + f"  {r10_04_z_lp + 23:2x}:\t48 ff c9             \tdec    %rcx\n"
        + f"  {r10_04_z_lp + 26:2x}:\t75 e4                \tjne    {r10_04_z_lp:x} <r10_p1_04_y+0x{r10_04_z_lp:x}>\n"
        + f"  {r10_04_z_lp + 28:2x}:\tc3                   \tret\n"
    )
    expect(
        len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(r10_p1_04_z_txt))) == 2,
        "R10-P1-04 (ZMM 20+ saved @mem: slots): expected 2 spills",
    )
    expect(
        len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(r10_p1_04_y_txt))) == 2,
        "R10-P1-04 (YMM 20+ saved @mem: slots): expected 2 spills",
    )

    # R10-P2-02 (raw text): `xchg %rdi,(%rsp)` overwriting saved `%r12` slot MUST invalidate `@mem:cfa:-8`!
    r10_p2_02_z_txt = (
        "0000000000000000 <r10_p2_02_z>:\n"
        "   0:\t4c 8d 64 24 40       \tlea    0x40(%rsp),%r12\n"
        "   5:\t41 54                \tpush   %r12\n"
        "   7:\t48 87 3c 24          \txchg   %rdi,(%rsp)\n"
        "   b:\t41 5c                \tpop    %r12\n"
        "   d:\t62 d1 fe 48 7f 04 24 \tvmovdqu64 %zmm0,(%r12)\n"
        "  14:\t62 f1 7d 48 ef c1    \tvpxord %zmm1,%zmm0,%zmm0\n"
        "  1a:\t62 d1 fe 48 6f 0c 24 \tvmovdqu64 (%r12),%zmm1\n"
        "  21:\t48 ff c9             \tdec    %rcx\n"
        "  24:\t75 e7                \tjne    d <r10_p2_02_z+0xd>\n"
        "  26:\tc3                   \tret\n"
    )
    r10_p2_02_y_txt = (
        "0000000000000000 <r10_p2_02_y>:\n"
        "   0:\t4c 8d 64 24 40       \tlea    0x40(%rsp),%r12\n"
        "   5:\t41 54                \tpush   %r12\n"
        "   7:\t48 87 3c 24          \txchg   %rdi,(%rsp)\n"
        "   b:\t41 5c                \tpop    %r12\n"
        "   d:\tc4 c1 7e 7f 04 24    \tvmovdqu %ymm0,(%r12)\n"
        "  13:\tc5 fd ef c1          \tvpxor  %ymm1,%ymm0,%ymm0\n"
        "  17:\tc4 c1 7e 6f 0c 24    \tvmovdqu (%r12),%ymm1\n"
        "  1d:\t48 ff c9             \tdec    %rcx\n"
        "  20:\t75 eb                \tjne    d <r10_p2_02_y+0xd>\n"
        "  22:\tc3                   \tret\n"
    )
    expect(
        len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(r10_p2_02_z_txt))) == 0,
        "R10-P2-02 (ZMM xchg stack slot invalidation): expected 0 spills",
    )
    expect(
        len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(r10_p2_02_y_txt))) == 0,
        "R10-P2-02 (YMM xchg stack slot invalidation): expected 0 spills",
    )

    # 10r-3. R9-P1-05: Target-gated x86-64 ELF assembled probes (`check_x86_tu_isa_rules` / `audit_objects`)
    # covering R8-P1-02 (with jmp barrier), R8-P1-03 (PIC & non-PIC), R9-P1-01 (two dispatches PIC & abs),
    # R9-P1-02 (.data.rel.ro pointer & unrelated constant), R9-P1-03, R9-P1-04, and R9-P2-01!
    def _find_x86_64_elf_asm_cmd() -> Optional[List[str]]:
        cands: List[List[str]] = []
        for cl_nm in ("clang-20", "clang"):
            cl_p = shutil.which(cl_nm)
            if cl_p:
                cands.append([cl_p, "--target=x86_64-unknown-linux-gnu"])
        for gc_nm in ("x86_64-linux-gnu-gcc-13", "x86_64-linux-gnu-gcc", "gcc-13", "gcc", "cc"):
            gc_p = shutil.which(gc_nm)
            if gc_p:
                cands.append([gc_p])
        if not cands:
            return None
        with tempfile.TemporaryDirectory() as td_prb:
            tp_p = Path(td_prb)
            s_prb = tp_p / "prb_avx512.s"
            o_prb = tp_p / "prb_avx512.cpp.o"
            s_prb.write_text(
                ".text\n.globl prb_fn\n.type prb_fn,@function\nprb_fn:\n"
                "  vpxord %zmm1, %zmm0, %zmm0\n  retq\n"
            )
            (tp_p / "prb_avx512.cpp.o.su").write_text("prb.s:1:1:prb_fn\t16\tstatic\n")
            for cmd_prefix in cands:
                try:
                    r_p = subprocess.run([*cmd_prefix, "-c", str(s_prb), "-o", str(o_prb)], capture_output=True)
                    if r_p.returncode != 0 or not o_prb.is_file():
                        continue
                    ob = o_prb.read_bytes()
                    if len(ob) < 64 or ob[:4] != b"\x7fELF" or ob[4] != 2 or ob[5] != 1:
                        continue
                    if struct.unpack_from("<HH", ob, 16) != (1, 62):
                        continue
                    _, _, _, prb_errs = audit_objects(
                        tp_p, [o_prb], {o_prb.resolve(): {"-mavx512f", "-mavx512bw", "-mavx512vl"}}
                    )
                    if not prb_errs:
                        return cmd_prefix
                except (OSError, subprocess.CalledProcessError):
                    continue
        return None

    x86_elf_asm_cmd = _find_x86_64_elf_asm_cmd()
    if sys.platform == "linux" and platform.machine().lower() in ("x86_64", "amd64") and (shutil.which("clang-20") or shutil.which("gcc-13") or shutil.which("gcc")):
        expect(x86_elf_asm_cmd is not None, "R9-P1-05: native Linux x86-64 failed to enable assembled x86-64 ELF probes")

    if x86_elf_asm_cmd is not None:
        with tempfile.TemporaryDirectory() as td_x86_probes:
            txp = Path(td_x86_probes)
            x86_probe_flags = {"-mavx2", "-mavx512f", "-mavx512bw", "-mavx512vl"}

            def _run_x86_asm_probe(stem: str, tu_nm: str, asm_body: str, exp_spills: int, label: str) -> None:
                s_f = txp / f"{stem}.s"
                o_f = txp / f"{stem}_{tu_nm}"
                s_f.write_text(asm_body)
                subprocess.run([*x86_elf_asm_cmd, "-c", str(s_f), "-o", str(o_f)], check=True)
                (txp / f"{stem}_{tu_nm}.su").write_text(f"{stem}.s:1:1:{stem}\t128\tstatic\n")
                _, _, _, p_errs = audit_objects(txp, [o_f], {o_f.resolve(): x86_probe_flags})
                sp_list = [e for e in p_errs if "stack spill" in e]
                non_sp = [e for e in p_errs if "stack spill" not in e]
                expect(
                    len(sp_list) == exp_spills and not non_sp,
                    f"{label}: expected {exp_spills} spills and 0 other errors, got {p_errs}",
                )

            for tier_tag, tu_nm, vec_reg, vmov_op, vxor_op in (
                ("ymm", "probe_avx2.cpp.o", "%ymm", "vmovdqu", "vpxor"),
                ("zmm", "probe_avx512.cpp.o", "%zmm", "vmovdqu64", "vpxord"),
            ):
                # R8-P1-02 + R9-P2-02 (discriminating `jmp .Llp` barrier immediately before loop)
                _run_x86_asm_probe(
                    f"p102_{tier_tag}", tu_nm,
                    ".text\n.globl probe_p102\n.type probe_p102,@function\nprobe_p102:\n"
                    "  testl %edi, %edi\n  je .Lsw\n"
                    "  leaq 64(%rsp), %r11\n  jmp .Llp\n"
                    ".Llp:\n"
                    f"  {vmov_op} {vec_reg}0, (%r11)\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    f"  {vmov_op} (%r11), {vec_reg}1\n"
                    "  decq %rcx\n  jne .Llp\n  retq\n"
                    ".Lsw:\n"
                    "  leaq .Ljtab(%rip), %r11\n"
                    "  movslq (%r11,%rax,4), %rax\n"
                    "  addq %r11, %rax\n  jmpq *%rax\n"
                    ".Lc0:\n  xorl %eax, %eax\n  retq\n"
                    ".Lc1:\n  movl $1, %eax\n  retq\n"
                    ".section .rodata\n.p2align 2\n.Ljtab:\n"
                    "  .long .Lc0 - .Ljtab\n  .long .Lc1 - .Ljtab\n",
                    2, f"R8-P1-02/R9-P2-02 assembled ELF ({tier_tag})",
                )

                # R8-P1-03 PIC & non-PIC ffunction-sections
                _run_x86_asm_probe(
                    f"p103_pic_{tier_tag}", tu_nm,
                    ".text\n.globl probe_p103\n.type probe_p103,@function\nprobe_p103:\n"
                    "  leaq 64(%rsp), %r12\n  testl %edi, %edi\n  je .Lcase_ft\n"
                    ".Lcase0:\n  incq %rcx\n"
                    ".Lcase_ft:\n"
                    f"  {vmov_op} {vec_reg}0, (%r12)\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    f"  {vmov_op} (%r12), {vec_reg}1\n"
                    "  jmp .Ldisp\n.Lexit:\n  retq\n.Ldisp:\n"
                    "  cmpl $1, %eax\n  ja .Lexit\n"
                    "  leaq .Ljtab103(%rip), %r11\n"
                    "  movslq (%r11,%rax,4), %rdx\n"
                    "  addq %r11, %rdx\n  jmpq *%rdx\n"
                    ".section .rodata\n.p2align 2\n.Ljtab103:\n"
                    "  .long .Lcase0 - .Ljtab103\n  .long .Lcase_ft - .Ljtab103\n",
                    2, f"R8-P1-03 assembled PIC ELF ({tier_tag})",
                )
                _run_x86_asm_probe(
                    f"p103_abs_{tier_tag}", tu_nm,
                    '.section .text.probe_p103_abs,"ax",@progbits\n'
                    ".globl probe_p103_abs\n.type probe_p103_abs,@function\nprobe_p103_abs:\n"
                    "  leaq 64(%rsp), %r12\n  testl %edi, %edi\n  je .Lcase_ft2\n"
                    ".Lcase0_2:\n  incq %rcx\n"
                    ".Lcase_ft2:\n"
                    f"  {vmov_op} {vec_reg}0, (%r12)\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    f"  {vmov_op} (%r12), {vec_reg}1\n"
                    "  jmp .Ldisp2\n.Lexit2:\n  retq\n.Ldisp2:\n"
                    "  cmpl $1, %eax\n  ja .Lexit2\n"
                    "  jmpq *.Ljtab103_abs(,%rax,8)\n"
                    '.section .rodata.jtab103_abs,"a",@progbits\n.p2align 3\n.Ljtab103_abs:\n'
                    "  .quad .Lcase0_2\n  .quad .Lcase_ft2\n",
                    2, f"R8-P1-03 assembled non-PIC ELF ({tier_tag})",
                )

                # R9-P1-01: Two dispatches in one function (table A reaches spill loop; table B overwrites %r11) — PIC & absolute!
                _run_x86_asm_probe(
                    f"r9_p101_pic_{tier_tag}", tu_nm,
                    ".text\n.globl probe_r9_101_pic\n.type probe_r9_101_pic,@function\nprobe_r9_101_pic:\n"
                    "  testl %edi, %edi\n  je .LswB\n"
                    "  leaq 64(%rsp), %r11\n"
                    "  leaq .LtblA(%rip), %r10\n"
                    "  movslq (%r10,%rax,4), %rdx\n"
                    "  addq %r10, %rdx\n  jmpq *%rdx\n"
                    ".LlpA:\n"
                    f"  {vmov_op} {vec_reg}0, (%r11)\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    f"  {vmov_op} (%r11), {vec_reg}1\n"
                    "  decq %rcx\n  jne .LlpA\n  retq\n"
                    ".Lca1:\n  retq\n"
                    ".LswB:\n"
                    "  leaq .LtblB(%rip), %r11\n"
                    "  movslq (%r11,%rax,4), %rdx\n"
                    "  addq %r11, %rdx\n  jmpq *%rdx\n"
                    ".Lcb0:\n  xorl %eax, %eax\n  retq\n"
                    ".Lcb1:\n  movl $2, %eax\n  retq\n"
                    ".section .rodata\n.p2align 2\n"
                    ".LtblA:\n  .long .LlpA - .LtblA\n  .long .Lca1 - .LtblA\n"
                    ".LtblB:\n  .long .Lcb0 - .LtblB\n  .long .Lcb1 - .LtblB\n",
                    2, f"R9-P1-01 two-dispatch PIC ELF ({tier_tag})",
                )
                _run_x86_asm_probe(
                    f"r9_p101_abs_{tier_tag}", tu_nm,
                    ".text\n.globl probe_r9_101_abs\n.type probe_r9_101_abs,@function\nprobe_r9_101_abs:\n"
                    "  testl %edi, %edi\n  je .LswB2\n"
                    "  leaq 64(%rsp), %r11\n"
                    "  jmpq *.LtblA2(,%rax,8)\n"
                    ".LlpA2:\n"
                    f"  {vmov_op} {vec_reg}0, (%r11)\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    f"  {vmov_op} (%r11), {vec_reg}1\n"
                    "  decq %rcx\n  jne .LlpA2\n  retq\n"
                    ".Lca2:\n  retq\n"
                    ".LswB2:\n"
                    "  xorl %r11d, %r11d\n"
                    "  jmpq *.LtblB2(,%rax,8)\n"
                    ".Lcb2_0:\n  xorl %eax, %eax\n  retq\n"
                    ".Lcb2_1:\n  movl $2, %eax\n  retq\n"
                    ".section .rodata\n.p2align 3\n"
                    ".LtblA2:\n  .quad .LlpA2\n  .quad .Lca2\n"
                    ".LtblB2:\n  .quad .Lcb2_0\n  .quad .Lcb2_1\n",
                    2, f"R9-P1-01 two-dispatch absolute ELF ({tier_tag})",
                )

                # R9-P1-02: (a) Jump-table pointer loaded through .data.rel.ro, and (b) unrelated .rodata constant in register-dispatch loop!
                _run_x86_asm_probe(
                    f"r9_p102_datarel_{tier_tag}", tu_nm,
                    ".text\n.globl probe_r9_102_dr\n.type probe_r9_102_dr,@function\nprobe_r9_102_dr:\n"
                    "  leaq 64(%rsp), %r11\n"
                    ".Ldisp_dr:\n"
                    "  movq .Ljptr(%rip), %r8\n"
                    "  jmpq *(%r8,%rax,8)\n"
                    ".Lret_dr:\n  retq\n"
                    ".Lcase_dr:\n"
                    f"  {vmov_op} {vec_reg}0, (%r11)\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    f"  {vmov_op} (%r11), {vec_reg}1\n"
                    "  jmp .Ldisp_dr\n"
                    '.section .data.rel.ro,"aw",@progbits\n.p2align 3\n.Ljptr:\n  .quad .Ljtab_dr\n'
                    ".section .rodata\n.p2align 3\n.Ljtab_dr:\n  .quad .Lret_dr\n  .quad .Lcase_dr\n",
                    2, f"R9-P1-02 .data.rel.ro table pointer ELF ({tier_tag})",
                )
                _run_x86_asm_probe(
                    f"r9_p102_const_{tier_tag}", tu_nm,
                    ".text\n.globl probe_r9_102_c\n.type probe_r9_102_c,@function\nprobe_r9_102_c:\n"
                    "  leaq 64(%rsp), %r11\n"
                    "  movq .Lkconst(%rip), %rdx\n"
                    ".Ldisp_c:\n"
                    "  jmpq *(%r8,%rax,8)\n"
                    ".Lret_c:\n  retq\n"
                    ".Lcase_c:\n"
                    f"  {vmov_op} {vec_reg}0, (%r11)\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    f"  {vmov_op} (%r11), {vec_reg}1\n"
                    "  jmp .Ldisp_c\n"
                    ".section .rodata\n.p2align 3\n.Lkconst:\n  .quad 0x0102030405060708\n",
                    2, f"R9-P1-02 unrelated .rodata constant + register dispatch ELF ({tier_tag})",
                )

                # R9-P1-03: Conditional `subq $32, %rsp` before join -> `leaq 32(%rsp), %r11` AND `movq %rsp, %r11`
                for j_tag, j_ins in (("lea", "leaq 32(%rsp), %r11"), ("mov", "movq %rsp, %r11")):
                    _run_x86_asm_probe(
                        f"r9_p103_{j_tag}_{tier_tag}", tu_nm,
                        ".text\n.globl probe_r9_103\n.type probe_r9_103,@function\nprobe_r9_103:\n"
                        "  testl %edi, %edi\n  je .Lj103\n  subq $32, %rsp\n"
                        f".Lj103:\n  {j_ins}\n"
                        ".Llp103:\n"
                        f"  {vmov_op} {vec_reg}0, (%r11)\n"
                        f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                        f"  {vmov_op} (%r11), {vec_reg}1\n"
                        "  decq %rcx\n  jne .Llp103\n  retq\n",
                        2, f"R9-P1-03 assembled ELF ({j_tag}, {tier_tag})",
                    )

                # R9-P1-04: Store (%r12), pushq %r12, clobber + vector compute, popq %r12, reload (%r12)
                _run_x86_asm_probe(
                    f"r9_p104_{tier_tag}", tu_nm,
                    ".text\n.globl probe_r9_104\n.type probe_r9_104,@function\nprobe_r9_104:\n"
                    "  leaq 64(%rsp), %r12\n"
                    ".Llp104:\n"
                    f"  {vmov_op} {vec_reg}0, (%r12)\n"
                    "  pushq %r12\n  xorl %r12d, %r12d\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    "  popq %r12\n"
                    f"  {vmov_op} (%r12), {vec_reg}1\n"
                    "  decq %rcx\n  jne .Llp104\n  retq\n",
                    2, f"R9-P1-04 assembled ELF ({tier_tag})",
                )

                # R9-P2-01: Acyclic shared `je` target followed by `jmp *external@GOTPCREL(%rip)` -> 0 false spills!
                _run_x86_asm_probe(
                    f"r9_p201_{tier_tag}", tu_nm,
                    ".text\n.globl probe_r9_201\n.type probe_r9_201,@function\nprobe_r9_201:\n"
                    "  leaq 64(%rsp), %r11\n  testl %edi, %edi\n  je .Lsh201\n  incq %rcx\n"
                    ".Lsh201:\n"
                    f"  {vmov_op} {vec_reg}0, (%r11)\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    f"  {vmov_op} (%r11), {vec_reg}1\n"
                    "  jmpq *external_fn@GOTPCREL(%rip)\n",
                    0, f"R9-P2-01 assembled external GOTPCREL tail jump ({tier_tag})",
                )

                # R10-P1-01: Local RIP-relative indirect dispatch `jmpq *.Lslot(%rip)` with inline `.text` `.quad .Lbody`
                # (including `.Lbody` reached solely by fall-through without any prior direct branch or barrier!)
                _run_x86_asm_probe(
                    f"r10_p101_ft_{tier_tag}", tu_nm,
                    ".text\n.globl probe_r10_p101\n.type probe_r10_p101,@function\nprobe_r10_p101:\n"
                    "  leaq 64(%rsp), %r12\n"
                    ".Lbody:\n"
                    f"  {vmov_op} {vec_reg}0, (%r12)\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    f"  {vmov_op} (%r12), {vec_reg}1\n"
                    "  decq %rcx\n  je .Ldone\n"
                    "  jmpq *.Lslot(%rip)\n"
                    ".Ldone:\n  retq\n"
                    ".p2align 3\n.Lslot:\n  .quad .Lbody\n",
                    2, f"R10-P1-01 assembled inline .text *disp(%rip) loop ({tier_tag})",
                )

                # R10-P1-02: Mixed local (`leaq .Lbody(%rip), %rax` AND unknown `%rdi`) + external (`ext@GOTPCREL`) into shared `jmpq *%rax`
                _run_x86_asm_probe(
                    f"r10_p102_lea_{tier_tag}", tu_nm,
                    ".text\n.globl probe_r10_p102\n.type probe_r10_p102,@function\nprobe_r10_p102:\n"
                    "  leaq 64(%rsp), %r12\n"
                    ".Lbody:\n"
                    f"  {vmov_op} {vec_reg}0, (%r12)\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    f"  {vmov_op} (%r12), {vec_reg}1\n"
                    "  decq %rcx\n  je .Lext\n"
                    "  leaq .Lbody(%rip), %rax\n  jmp .Ltail\n"
                    ".Lext:\n  movq ext_callee@GOTPCREL(%rip), %rax\n"
                    ".Ltail:\n  jmpq *%rax\n",
                    2, f"R10-P1-02 assembled mixed leaq+GOTPCREL shared jmp *%rax ({tier_tag})",
                )
                _run_x86_asm_probe(
                    f"r10_p102_unk_{tier_tag}", tu_nm,
                    ".text\n.globl probe_r10_p102u\n.type probe_r10_p102u,@function\nprobe_r10_p102u:\n"
                    "  leaq 64(%rsp), %r12\n  testl %esi, %esi\n  je .Lbodyu\n  incq %rcx\n"
                    ".Lbodyu:\n"
                    f"  {vmov_op} {vec_reg}0, (%r12)\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    f"  {vmov_op} (%r12), {vec_reg}1\n"
                    "  decq %rcx\n  je .Lextu\n"
                    "  movq %rdi, %rax\n  jmp .Ltailu\n"
                    ".Lextu:\n  movq ext_callee@GOTPCREL(%rip), %rax\n"
                    ".Ltailu:\n  jmpq *%rax\n",
                    2, f"R10-P1-02 assembled mixed UNK+GOTPCREL shared jmp *%rax ({tier_tag})",
                )

                # R10-P1-03: Disjoint 4-byte `movl %edi, -4(%rsp)` below saved `%r12`
                _run_x86_asm_probe(
                    f"r10_p103_disj_{tier_tag}", tu_nm,
                    ".text\n.globl probe_r10_p103\n.type probe_r10_p103,@function\nprobe_r10_p103:\n"
                    "  leaq 64(%rsp), %r12\n"
                    ".Llp103:\n"
                    f"  {vmov_op} {vec_reg}0, (%r12)\n"
                    "  pushq %r12\n  xorl %r12d, %r12d\n  movl %edi, -4(%rsp)\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    "  popq %r12\n"
                    f"  {vmov_op} (%r12), {vec_reg}1\n"
                    "  decq %rcx\n  jne .Llp103\n  retq\n",
                    2, f"R10-P1-03 assembled disjoint movl -4(%rsp) ({tier_tag})",
                )

                # R10-P1-04: >= 20 saved stack slots before hot-loop `pushq %r12` / `popq %r12`
                pre_saves_20 = "".join(f"  movq %r11, {8 * k}(%rsp)\n" for k in range(1, 21))
                _run_x86_asm_probe(
                    f"r10_p104_20slots_{tier_tag}", tu_nm,
                    ".text\n.globl probe_r10_p104\n.type probe_r10_p104,@function\nprobe_r10_p104:\n"
                    "  leaq 256(%rsp), %r11\n"
                    + pre_saves_20
                    + "  leaq 320(%rsp), %r12\n"
                    ".Llp104:\n"
                    f"  {vmov_op} {vec_reg}0, (%r12)\n"
                    "  pushq %r12\n  xorl %r12d, %r12d\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    "  popq %r12\n"
                    f"  {vmov_op} (%r12), {vec_reg}1\n"
                    "  decq %rcx\n  jne .Llp104\n  retq\n",
                    2, f"R10-P1-04 assembled 20+ saved @mem: slots ({tier_tag})",
                )

                # R10-P2-01: Acyclic nested PIC dispatch B reached EXCLUSIVELY via outer PIC Table A
                _run_x86_asm_probe(
                    f"r10_p201_nested_{tier_tag}", tu_nm,
                    ".text\n.globl probe_r10_p201\n.type probe_r10_p201,@function\nprobe_r10_p201:\n"
                    "  leaq 64(%rsp), %r12\n  testl %edi, %edi\n  je .Lafter_p201\n  incq %rcx\n"
                    ".Lafter_p201:\n"
                    f"  {vmov_op} {vec_reg}0, (%r12)\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    f"  {vmov_op} (%r12), {vec_reg}1\n"
                    "  leaq .LtblA_p201(%rip), %r11\n"
                    "  movslq (%r11,%rsi,4), %rax\n"
                    "  addq %r11, %rax\n  jmpq *%rax\n"
                    ".La0_p201:\n  retq\n"
                    ".La1_p201:\n"
                    "  leaq .LtblB_p201(%rip), %r10\n"
                    "  movslq (%r10,%rdx,4), %rcx\n"
                    "  addq %r10, %rcx\n  jmpq *%rcx\n"
                    ".Lb0_p201:\n  xorl %eax, %eax\n  retq\n"
                    ".Lb1_p201:\n  movl $1, %eax\n  retq\n"
                    ".section .rodata\n.p2align 2\n.LtblA_p201:\n"
                    "  .long .La0_p201 - .LtblA_p201\n  .long .La1_p201 - .LtblA_p201\n"
                    ".LtblB_p201:\n"
                    "  .long .Lb0_p201 - .LtblB_p201\n  .long .Lb1_p201 - .LtblB_p201\n",
                    0, f"R10-P2-01 assembled nested PIC Table A -> Table B ({tier_tag})",
                )

                # R10-P2-02: `xchgq %rdi, (%rsp)` overwriting saved stack slot MUST invalidate `@mem:` provenance
                _run_x86_asm_probe(
                    f"r10_p202_xchg_{tier_tag}", tu_nm,
                    ".text\n.globl probe_r10_p202\n.type probe_r10_p202,@function\nprobe_r10_p202:\n"
                    "  leaq 64(%rsp), %r12\n  pushq %r12\n  xchgq %rdi, (%rsp)\n  popq %r12\n"
                    ".Llp202:\n"
                    f"  {vmov_op} {vec_reg}0, (%r12)\n"
                    f"  {vxor_op} {vec_reg}1, {vec_reg}0, {vec_reg}0\n"
                    f"  {vmov_op} (%r12), {vec_reg}1\n"
                    "  decq %rcx\n  jne .Llp202\n  retq\n",
                    0, f"R10-P2-02 assembled xchgq (%rsp) slot invalidation ({tier_tag})",
                )

    # 10s. R8-P2-01..03 & R9-P1-05: Mach-O canonical underscore & `@alt` rejection, static PIE (`DF_1_PIE`) recognition,
    # and architecture- & format-aware `(resolved_path, is_so)` deduplication on BOTH ELF and Mach-O!
    for exp_syms in (FROZEN_ALL_OCELOT_EXPORTS,):
        s_rest = [s for s in sorted(exp_syms) if s != "ocelot_api_version"]
        for bad_rep in ("ocelot_api_version", "_ocelot_api_version@alt"):
            bare_mut = "\n".join([f"_{s}" for s in s_rest] + [bad_rep]) + "\n"
            got_bm, bad_bm = parse_consumer_obj_nm_undef(bare_mut)
            expect(
                bool(bad_bm) and got_bm != exp_syms,
                f"R8-P2-01: bare Mach-O nm -u failed to reject {bad_rep!r} on {len(exp_syms)}-sym set",
            )
            two_col_mut = "\n".join([f"                 U _{s}" for s in s_rest] + [f"                 U {bad_rep}"]) + "\n"
            got_2m, bad_2m = parse_consumer_obj_nm_undef(two_col_mut, macho=True)
            expect(
                bool(bad_2m) and got_2m != exp_syms,
                f"R8-P2-01: 2-col Mach-O nm failed to reject {bad_rep!r} on {len(exp_syms)}-sym set",
            )
            for suffix in ("", " (from libocelot)"):
                mm_mut = (
                    "\n".join(f"                 (undefined) external _{s}{suffix}" for s in s_rest)
                    + f"\n                 (undefined) external {bad_rep}{suffix}\n"
                )
                got_mm, bad_mm = parse_consumer_macho_nm_imports(mm_mut)
                expect(
                    bool(bad_mm) and got_mm != exp_syms,
                    f"R8-P2-01: Mach-O nm -m{suffix} failed to reject {bad_rep!r} on {len(exp_syms)}-sym set",
                )

    with tempfile.TemporaryDirectory() as td_r8_elf:
        tr8 = Path(td_r8_elf)
        elf_id = b"\x7fELF\x02\x01\x01" + (b"\x00" * 9)
        dyn_payload = struct.pack("<QQQQ", 0x6FFFFFFB, 0x08000000, 0, 0)  # DT_FLAGS_1=DF_1_PIE, DT_NULL
        ph_dyn_pie = struct.pack("<IIQQQQQQ", 2, 6, 120, 0x4000, 0x4000, len(dyn_payload), len(dyn_payload), 8)
        static_pie_p = tr8 / "static_pie_exe"
        static_pie_p.write_bytes(
            elf_id + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0x23E0, 64, 0, 0, 64, 56, 1, 64, 0, 0) + ph_dyn_pie + dyn_payload
        )
        err_spie, mach_spie = verify_linked_elf_arch(static_pie_p, is_library=False)
        expect(err_spie is None and mach_spie == 62, f"R8-P2-02: static PIE rejected: {err_spie}")

        dyn_non_pie = struct.pack("<QQQQ", 0x6FFFFFFB, 0x0, 0, 0)  # DT_FLAGS_1 without DF_1_PIE
        ph_dyn_so = struct.pack("<IIQQQQQQ", 2, 6, 120, 0x4000, 0x4000, len(dyn_non_pie), len(dyn_non_pie), 8)
        fake_nonzero_so = tr8 / "libocelot.so"
        fake_nonzero_so.write_bytes(
            elf_id + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0x23E0, 64, 0, 0, 64, 56, 1, 64, 0, 0) + ph_dyn_so + dyn_non_pie
        )
        err_fnz_so, _ = verify_linked_elf_arch(fake_nonzero_so, is_library=False)
        expect(err_fnz_so is not None, "R8-P2-02: non-PIE shared object with non-zero e_entry accepted as executable")

        ldcfg = Path("/sbin/ldconfig.real")
        if ldcfg.is_file() and ldcfg.read_bytes()[:5] == b"\x7fELF\x02":
            err_ldcfg, _ = verify_linked_elf_arch(ldcfg, is_library=False)
            expect(err_ldcfg is None, f"R8-P2-02: host /sbin/ldconfig.real rejected: {err_ldcfg}")

        # R8-P2-03 & R9-P1-05: Architecture- and format-aware `_audit_linked_targets` deduplication test!
        # Always test the Mach-O MH_DYLIB -> MH_EXECUTE rejection path directly via `_audit_linked_targets`
        # (and via live compiled host library/executable alias across x86-64 ELF, ARM64 ELF, and macOS Mach-O)!
        fake_arm64_dylib = tr8 / "libocelot_fake.dylib"
        fake_arm64_dylib.write_bytes(struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 6))
        alias_macho_exe = tr8 / "test_scalar_core_macho"
        alias_macho_exe.symlink_to(fake_arm64_dylib)
        mo_dedup_errs: List[str] = []
        _audit_linked_targets([(alias_macho_exe, False)], {}, {}, mo_dedup_errs)
        expect(
            any("test_scalar_core_macho:" in e and "expected Mach-O MH_EXECUTE (2) for executable" in e for e in mo_dedup_errs),
            f"R8-P2-03/R9-P1-05 (Mach-O executable role check): unexpected diagnostics: {mo_dedup_errs}",
        )

        host_cc_dedup = (
            shutil.which("cc")
            or shutil.which("clang-20")
            or shutil.which("clang")
            or shutil.which("gcc-13")
            or shutil.which("gcc")
            or shutil.which("aarch64-linux-gnu-gcc-13")
            or shutil.which("aarch64-linux-gnu-gcc")
            or shutil.which("x86_64-linux-gnu-gcc-13")
            or shutil.which("x86_64-linux-gnu-gcc")
        )
        if host_cc_dedup:
            real_so_c = tr8 / "stub_so.c"
            probe_o = tr8 / "probe_arch.c.o"
            real_so_c.write_text("int ocelot_api_version(void) { return 2; }\n")
            subprocess.run([host_cc_dedup, "-O2", "-fPIC", "-c", str(real_so_c), "-o", str(probe_o)], check=True)
            p_bytes = probe_o.read_bytes()
            obj_is_mo = is_any_macho(probe_o)
            elf_mach = struct.unpack_from("<H", p_bytes, 18)[0] if (len(p_bytes) >= 20 and p_bytes[:4] == b"\x7fELF") else 0
            extra_cflags: List[str] = []
            if not obj_is_mo and elf_mach == 62:
                extra_cflags = ["-mno-mmx", "-mno-sse", "-mno-sse2"]
            elif elf_mach == 183 or obj_is_mo:
                extra_cflags = ["-mgeneral-regs-only"]
            real_so_o = tr8 / "stub_so.c.o"
            c_res = subprocess.run([host_cc_dedup, "-O2", "-fPIC", *extra_cflags, "-c", str(real_so_c), "-o", str(real_so_o)], capture_output=True)
            if c_res.returncode != 0:
                subprocess.run([host_cc_dedup, "-O2", "-fPIC", "-c", str(real_so_c), "-o", str(real_so_o)], check=True)
            lib_ext = ".dylib" if obj_is_mo else ".so"
            link_flag = "-dynamiclib" if obj_is_mo else "-shared"
            real_so_p = tr8 / f"libocelot_real{lib_ext}"
            subprocess.run([host_cc_dedup, link_flag, str(real_so_o), "-o", str(real_so_p)], check=True)
            alias_exe = tr8 / "test_scalar_core"
            alias_exe.symlink_to(real_so_p)
            dedup_errs: List[str] = []
            _audit_linked_targets([(real_so_p, True), (alias_exe, False)], {"BASELINE": [real_so_o]}, {}, dedup_errs)
            expect(
                any(
                    "test_scalar_core:" in e
                    and (
                        "shared library ET_DYN" in e
                        or "zero-entry" in e
                        or "expected Mach-O MH_EXECUTE (2) for executable" in e
                    )
                    for e in dedup_errs
                )
                and not any(f"libocelot_real{lib_ext}:" in e for e in dedup_errs),
                f"R8-P2-03/R10-P2-03: _audit_linked_targets failed library=OK + symlinked executable=REJECT: {dedup_errs}",
            )

    # R2 negative fixtures: preheader ZMM store -> outer loop reload (SB-P0-01),
    # GPR-reused stack slot XMM spill (SB-P0-02), stream-function XMM spill across call (SB-P0-03),
    # and WASM linking COMDAT group (SB-P0-05).
    prehdr_zmm_outer = (
        "0000000000000000 <tu_sync_ingest_tile>:\n"
        "   0:\t62 f1 fe 48 7f 84 24 c0 00 00 00\tvmovdqu64 %zmm0,0xc0(%rsp)\n"
        "  10:\t62 f1 fe 48 6f 8c 24 c0 00 00 00\tvmovdqu64 0xc0(%rsp),%zmm1\n"
        "  1b:\t62 f1 f5 48 ef d1\tvpxorq %zmm1,%zmm1,%zmm2\n"
        "  20:\t48 ff c0\tinc    %rax\n"
        "  23:\t75 fb\tjne    20 <tu_sync_ingest_tile+0x20>\n"
        "  25:\t75 e9\tjne    10 <tu_sync_ingest_tile+0x10>\n"
        "  27:\tc3\tret\n"
    )
    expect(
        len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(prehdr_zmm_outer))) >= 1,
        "SB-P0-01: missed preheader ZMM store feeding outer-loop reload",
    )

    gpr_reused_xmm_spill = (
        "0000000000000000 <tu_sync_binary_backsub>:\n"
        "  10:\tc5 f9 7f 44 24 30\tvmovdqa %xmm0,0x30(%rsp)\n"
        "  16:\tc5 f9 ef 4c 24 30\tvpxor  0x30(%rsp),%xmm0,%xmm1\n"
        "  1c:\t48 89 44 24 30\tmov    %rax,0x30(%rsp)\n"
        "  21:\t75 ed\tjne    10 <tu_sync_binary_backsub+0x10>\n"
        "  23:\tc3\tret\n"
    )
    expect(
        len(scan_x86_hot_loop_xmm_spills(parse_x86_disassembly_funcs(gpr_reused_xmm_spill))) >= 1,
        "SB-P0-02: missed XMM spill on stack slot later reused by GPR store",
    )

    stream_call_xmm_spill = (
        "0000000000000000 <ssse3_prf_eval_batch>:\n"
        "  10:\t66 0f 7f 4c 24 30\tmovdqa %xmm1,0x30(%rsp)\n"
        "  16:\te8 00 01 00 00\tcall   11b <aes128_mmo_ssse3>\n"
        "  1b:\t66 0f 6f 4c 24 30\tmovdqa 0x30(%rsp),%xmm1\n"
        "  21:\t75 ed\tjne    10 <ssse3_prf_eval_batch+0x10>\n"
        "  23:\tc3\tret\n"
    )
    expect(
        len(scan_x86_hot_loop_xmm_spills(parse_x86_disassembly_funcs(stream_call_xmm_spill))) >= 1,
        "SB-P0-03: missed stream PRF XMM spill across call",
    )

    # Synthetic WASM custom 'linking' section with WASM_SEGMENT_INFO (5, allowed) + WASM_COMDAT_INFO (7, forbidden)
    wasm_seg_sub = b"\x01\x0e.rodata..L.str\x00\x00"
    wasm_seg_only_payload = b"\x07linking\x02\x05" + bytes([len(wasm_seg_sub)]) + wasm_seg_sub
    wasm_seg_only_bin = b"\x00asm\x01\x00\x00\x00\x00" + bytes([len(wasm_seg_only_payload)]) + wasm_seg_only_payload
    expect(
        scan_wasm_comdat_groups(wasm_seg_only_bin) == [],
        "SB-P0-05: WASM_SEGMENT_INFO (subsection 5) falsely flagged as COMDAT",
    )
    wasm_comdat_sub = b"\x01\x04kFoo\x00\x01\x00\x00"
    wasm_linking_payload = (
        b"\x07linking\x02\x05" + bytes([len(wasm_seg_sub)]) + wasm_seg_sub
        + b"\x07" + bytes([len(wasm_comdat_sub)]) + wasm_comdat_sub
    )
    wasm_comdat_bin = b"\x00asm\x01\x00\x00\x00\x00" + bytes([len(wasm_linking_payload)]) + wasm_linking_payload
    expect(
        scan_wasm_comdat_groups(wasm_comdat_bin) == ["kFoo"],
        "SB-P0-05: missed WASM linking WASM_COMDAT_INFO (subsection 7) group",
    )

    # R3 self-test fixtures (R2-SB-P0-01, R2-SB-P0-04, R2-SB-P2-01):
    # 1. Realistic prologue (endbr64 + push %rbp + mov %rsp,%rbp + sub $0x80,%rsp) before:
    #    (a) GPR-reused XMM slot, (b) stream XMM spill across call, (c) XMM preheader store -> loop reload,
    #    (d) YMM preheader store -> call-only loop reload, (e) store-only hot-loop %sfp spill, plus negative controls.
    prologue_hdr = (
        "   0:\tf3 0f 1e fa\tendbr64\n"
        "   4:\t55\tpush   %rbp\n"
        "   5:\t48 89 e5\tmov    %rsp,%rbp\n"
        "   8:\t48 81 ec 80 00 00 00\tsub    $0x80,%rsp\n"
    )
    pro_gpr_reused_xmm = (
        "0000000000000000 <tu_sync_binary_backsub>:\n"
        + prologue_hdr +
        "  10:\tc5 f9 7f 45 d0\tvmovdqa %xmm0,-0x30(%rbp)\n"
        "  15:\tc5 f9 ef 4d d0\tvpxor  -0x30(%rbp),%xmm0,%xmm1\n"
        "  1a:\t48 89 45 d0\tmov    %rax,-0x30(%rbp)\n"
        "  1e:\t75 f0\tjne    10 <tu_sync_binary_backsub+0x10>\n"
        "  20:\tc9\tleave\n"
        "  21:\tc3\tret\n"
    )
    expect(
        len(scan_x86_hot_loop_xmm_spills(parse_x86_disassembly_funcs(pro_gpr_reused_xmm))) >= 1,
        "R2-SB-P0-01: missed prologue + GPR-reused XMM spill",
    )

    pro_gpr_filled_neg = (
        "0000000000000000 <gpr_filled_xmm_load_ok>:\n"
        + prologue_hdr +
        "  10:\t48 89 45 d0\tmov    %rax,-0x30(%rbp)\n"
        "  14:\t48 89 55 d8\tmov    %rdx,-0x28(%rbp)\n"
        "  18:\tc5 f9 6f 45 d0\tvmovdqa -0x30(%rbp),%xmm0\n"
        "  1d:\tc5 f9 ef c0\tvpxor  %xmm0,%xmm0,%xmm0\n"
        "  21:\t75 ed\tjne    10 <gpr_filled_xmm_load_ok+0x10>\n"
        "  23:\tc9\tleave\n"
        "  24:\tc3\tret\n"
    )
    expect(
        len(scan_x86_hot_loop_xmm_spills(parse_x86_disassembly_funcs(pro_gpr_filled_neg))) == 0,
        "R2-SB-P0-01: falsely flagged GPR-filled XMM stack load without reaching XMM store",
    )

    pro_stream_call_xmm = (
        "0000000000000000 <ssse3_prf_eval_batch>:\n"
        + prologue_hdr +
        "  10:\t66 0f 7f 4d d0\tmovdqa %xmm1,-0x30(%rbp)\n"
        "  15:\te8 00 01 00 00\tcall   11a <aes128_mmo_ssse3>\n"
        "  1a:\t66 0f 6f 4d d0\tmovdqa -0x30(%rbp),%xmm1\n"
        "  1f:\t75 ef\tjne    10 <ssse3_prf_eval_batch+0x10>\n"
        "  21:\tc9\tleave\n"
        "  22:\tc3\tret\n"
    )
    expect(
        len(scan_x86_hot_loop_xmm_spills(parse_x86_disassembly_funcs(pro_stream_call_xmm))) >= 1,
        "R2-SB-P0-01: missed prologue + stream XMM spill across call",
    )

    pro_prehdr_xmm = (
        "0000000000000000 <avx2_prf_eval_batch>:\n"
        + prologue_hdr +
        "  10:\tc5 f9 7f 55 a0\tvmovdqa %xmm2,-0x60(%rbp)\n"
        "  20:\tc5 e9 ef 65 a0\tvpxor  -0x60(%rbp),%xmm2,%xmm4\n"
        "  25:\t48 ff c0\tinc    %rax\n"
        "  28:\t75 f6\tjne    20 <avx2_prf_eval_batch+0x20>\n"
        "  2a:\tc9\tleave\n"
        "  2b:\tc3\tret\n"
    )
    expect(
        len(scan_x86_hot_loop_xmm_spills(parse_x86_disassembly_funcs(pro_prehdr_xmm))) >= 1,
        "R2-SB-P0-01: missed prologue + preheader XMM store feeding loop reload",
    )

    pro_call_only_ymm = (
        "0000000000000000 <avx2_call_only_loop>:\n"
        + prologue_hdr +
        "  10:\tc5 fd 7f 45 a0\tvmovdqa %ymm0,-0x60(%rbp)\n"
        "  20:\tc5 fd 6f 45 a0\tvmovdqa -0x60(%rbp),%ymm0\n"
        "  25:\te8 d6 00 00 00\tcall   100 <helper_fn>\n"
        "  2a:\t75 f4\tjne    20 <avx2_call_only_loop+0x20>\n"
        "  2c:\tc9\tleave\n"
        "  2d:\tc3\tret\n"
    )
    expect(
        len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(pro_call_only_ymm))) >= 1,
        "R2-SB-P0-01: missed prologue + YMM preheader store feeding call-only loop reload",
    )

    pro_store_only_ymm = (
        "0000000000000000 <ingest_chunk_step_avx2>:\n"
        + prologue_hdr +
        "  20:\tc5 fd 7f 5d b8\tvmovdqa %ymm3,-0x48(%rbp)\n"
        "  25:\tc5 e5 ef c9\tvpxor  %ymm1,%ymm3,%ymm1\n"
        "  29:\t75 f5\tjne    20 <ingest_chunk_step_avx2+0x20>\n"
        "  2b:\tc9\tleave\n"
        "  2c:\tc3\tret\n"
    )
    expect(
        len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(pro_store_only_ymm))) >= 1,
        "R2-SB-P0-04: missed isolated store-only hot-loop YMM %sfp spill",
    )

    pro_multislot_arr_neg = (
        "0000000000000000 <explicit_u_arr8_ok>:\n"
        + prologue_hdr +
        "  20:\tc5 fd 7f 45 a0\tvmovdqa %ymm0,-0x60(%rbp)\n"
        "  25:\tc5 fd 7f 4d c0\tvmovdqa %ymm1,-0x40(%rbp)\n"
        "  2a:\tc5 fd ef d2\tvpxor  %ymm2,%ymm0,%ymm2\n"
        "  2e:\t48 8b 44 c5 a0\tmov    -0x60(%rbp,%rax,8),%rax\n"
        "  33:\t75 eb\tjne    20 <explicit_u_arr8_ok+0x20>\n"
        "  35:\tc9\tleave\n"
        "  36:\tc3\tret\n"
    )
    expect(
        len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(pro_multislot_arr_neg))) == 0,
        "R2-SB-P0-04: falsely flagged explicit multi-slot GPR-indexed C++ local array",
    )

    # Zero-entry WASM_COMDAT_INFO (subsection 7) must fail closed
    wasm_empty_comdat_payload = b"\x07linking\x02\x07\x01\x00"
    wasm_empty_comdat_bin = b"\x00asm\x01\x00\x00\x00\x00" + bytes([len(wasm_empty_comdat_payload)]) + wasm_empty_comdat_payload
    expect(
        len(scan_wasm_comdat_groups(wasm_empty_comdat_bin)) >= 1,
        "R2-SB-P2-01: missed zero-entry WASM_COMDAT_INFO subsection 7",
    )

    # Assembled non-COMDAT ELF .group containing only .rodata.X must fail closed
    host_cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if host_cc and platform.system() == "Linux":
        with tempfile.TemporaryDirectory() as td_grp:
            asm_p = Path(td_grp) / "noncomdat_rodata_grp.s"
            obj_p = Path(td_grp) / "noncomdat_rodata_grp.o"
            asm_p.write_text(
                '''.section .rodata.kTestGrp,"aG",@progbits,my_noncomdat_grp
.align 4
.long 0x12345678
''',
                encoding="utf-8",
            )
            if subprocess.run([host_cc, "-c", str(asm_p), "-o", str(obj_p)], capture_output=True).returncode == 0:
                hyg_errs = audit_obj_hygiene(obj_p)
                expect(
                    any("forbidden ELF section group" in e for e in hyg_errs),
                    f"R2-SB-P2-01: missed non-COMDAT ELF .rodata section group: {hyg_errs}",
                )

    # ARM64 ld.lld inter-section 0x00000000 (udf #0x0) alignment padding past st_value+st_size vs in-function udf
    arm_lld_pad_dis = """Disassembly of section .text:

0000000000103f8c <neon_v80_fn>:
  103f8c: d65f03c0 	ret
  103f90: 00000000 	udf	#0x0
"""
    lld_ok_errs: List[str] = []
    audit_arm64_disassembly_by_symbol_tier(
        "selftest_lld_pad", arm_lld_pad_dis, {"neon_v80_fn": "NEON_V80"}, lld_ok_errs, sym_end_addrs={0x103F8C: 0x103F90}
    )
    expect(not lld_ok_errs, f"ld.lld inter-section udf #0x0 padding past st_size falsely rejected: {lld_ok_errs}")

    lld_inbody_errs: List[str] = []
    audit_arm64_disassembly_by_symbol_tier(
        "selftest_lld_inbody", arm_lld_pad_dis, {"neon_v80_fn": "NEON_V80"}, lld_inbody_errs, sym_end_addrs={0x103F8C: 0x103F94}
    )
    expect(
        any("invalid/undefined ARM64 instruction" in e for e in lld_inbody_errs),
        f"in-function ARM64 udf inside st_size missed: {lld_inbody_errs}",
    )

    arm_lld_rogue_dis = """Disassembly of section .text:

0000000000103f8c <neon_v80_fn>:
  103f8c: d65f03c0 	ret
  103f90: 4e284820 	aese	v0.16b, v1.16b
"""
    lld_rogue_errs: List[str] = []
    audit_arm64_disassembly_by_symbol_tier(
        "selftest_lld_rogue", arm_lld_rogue_dis, {"neon_v80_fn": "NEON_V80"}, lld_rogue_errs, sym_end_addrs={0x103F8C: 0x103F90}
    )
    expect(
        any("forbidden Crypto AES" in e for e in lld_rogue_errs),
        f"rogue AES instruction past st_size missed: {lld_rogue_errs}",
    )

    # R4 self-tests: R3-SB-P0-01 (%rsp store-only spills via assembled objects + negative controls),
    # R3-SB-P0-02 (loop-free unrolled cross-TU SIMD helper spill/reload), and R3-SB-P2-01 (LLVM readelf (unknown) group section).
    expect(
        _find_forbidden_elf_group_line("group section [    1] `.group' [my_noncomdat_grp] contains 1 sections:") is not None,
        "R3-SB-P2-01: missed GNU readelf non-COMDAT group section line",
    )
    expect(
        _find_forbidden_elf_group_line("(unknown) group section [    1] `.group' [my_noncomdat_grp] contains 1 sections:") is not None,
        "R3-SB-P2-01: missed LLVM readelf (unknown) non-COMDAT group section line",
    )
    expect(
        _find_forbidden_elf_group_line("There are no section groups in this file.") is None,
        "R3-SB-P2-01: falsely matched no-group readelf line",
    )

    unrolled_inv8_xmm = (
        "0000000000000000 <tu_gf64_inv8_batch>:\n"
        "   0:\t66 0f 7f 4c 24 e8\tmovdqa %xmm1,-0x18(%rsp)\n"
        "   6:\t66 0f ef c2\tpxor   %xmm2,%xmm0\n"
        "   a:\t66 0f 6f 6c 24 e8\tmovdqa -0x18(%rsp),%xmm5\n"
        "  10:\tc3\tret\n"
        "\n"
        "0000000000000020 <ssse3_gf64_mul_batch>:\n"
        "  20:\t48 85 f6\ttest   %rsi,%rsi\n"
        "  23:\t75 06\tjne    2b <ssse3_gf64_mul_batch+0xb>\n"
        "  25:\te8 d6 ff ff ff\tcall   0 <tu_gf64_inv8_batch>\n"
        "  2a:\tc3\tret\n"
        "  2b:\tc3\tret\n"
    )
    expect(
        len(scan_x86_hot_loop_xmm_spills(parse_x86_disassembly_funcs(unrolled_inv8_xmm))) >= 1,
        "R3-SB-P0-02: missed loop-free unrolled SIMD helper XMM spill/reload pair",
    )

    rsp_multislot_neg = (
        "0000000000000000 <explicit_rsp_arr_ok>:\n"
        "   0:\t48 81 ec 80 00 00 00\tsub    $0x80,%rsp\n"
        "  10:\tc5 fd 7f 44 24 20\tvmovdqa %ymm0,0x20(%rsp)\n"
        "  16:\tc5 fd 7f 4c 24 40\tvmovdqa %ymm1,0x40(%rsp)\n"
        "  1c:\tc5 fd ef d2\tvpxor  %ymm2,%ymm0,%ymm2\n"
        "  20:\t48 8b 44 c4 20\tmov    0x20(%rsp,%rax,8),%rax\n"
        "  25:\t75 e9\tjne    10 <explicit_rsp_arr_ok+0x10>\n"
        "  27:\t48 81 c4 80 00 00 00\tadd    $0x80,%rsp\n"
        "  2e:\tc3\tret\n"
    )
    expect(
        len(scan_avx2_hot_loop_ymm_spills(parse_x86_disassembly_funcs(rsp_multislot_neg))) == 0,
        "R3-SB-P0-01: falsely flagged explicit multi-slot %rsp C++ local array",
    )

    rsp_call_arg_neg = (
        "0000000000000000 <sysv_rsp_arg_ok>:\n"
        "   0:\t48 83 ec 40\tsub    $0x40,%rsp\n"
        "  10:\tc5 f9 7f 04 24\tvmovdqa %xmm0,(%rsp)\n"
        "  15:\tc5 f9 ef c9\tvpxor  %xmm1,%xmm0,%xmm1\n"
        "  19:\te8 e2 00 00 00\tcall   100 <callee_fn>\n"
        "  1e:\t75 f0\tjne    10 <sysv_rsp_arg_ok+0x10>\n"
        "  20:\t48 83 c4 40\tadd    $0x40,%rsp\n"
        "  24:\tc3\tret\n"
    )
    expect(
        len(scan_x86_hot_loop_xmm_spills(parse_x86_disassembly_funcs(rsp_call_arg_neg))) == 0,
        "R3-SB-P0-01: falsely flagged SysV outgoing %rsp stack call argument",
    )

    if host_cc and platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"):
        with tempfile.TemporaryDirectory() as td_rsp:
            asm_rsp = Path(td_rsp) / "rsp_store_only.s"
            obj_rsp = Path(td_rsp) / "rsp_store_only.o"
            asm_rsp_lines = [
                ".text",
                ".globl rsp_xmm_store_only",
                ".type rsp_xmm_store_only, @function",
                "rsp_xmm_store_only:",
                "    subq $128, %rsp",
                ".Lloop_xmm:",
                "    vmovdqa %xmm3, 0x58(%rsp)",
                "    vpxor %xmm1, %xmm3, %xmm1",
                "    decq %rdi",
                "    jne .Lloop_xmm",
                "    addq $128, %rsp",
                "    ret",
                ".size rsp_xmm_store_only, .-rsp_xmm_store_only",
                "",
                ".globl rsp_ymm_store_only",
                ".type rsp_ymm_store_only, @function",
                "rsp_ymm_store_only:",
                "    subq $128, %rsp",
                ".Lloop_ymm:",
                "    vmovdqa %ymm3, 0x48(%rsp)",
                "    vpxor %ymm1, %ymm3, %ymm1",
                "    decq %rdi",
                "    jne .Lloop_ymm",
                "    addq $128, %rsp",
                "    ret",
                ".size rsp_ymm_store_only, .-rsp_ymm_store_only",
                "",
                '.section .rodata.kTestGrpLlvm,"aG",@progbits,my_noncomdat_grp_llvm',
                ".align 4",
                ".long 0x12345678",
                "",
            ]
            asm_rsp.write_text("\n".join(asm_rsp_lines), encoding="utf-8")
            if subprocess.run([host_cc, "-c", str(asm_rsp), "-o", str(obj_rsp)], capture_output=True).returncode == 0:
                dis_tools = [t for t in (shutil.which("objdump"), shutil.which("llvm-objdump-20"), shutil.which("llvm-objdump")) if t]
                for dt in dict.fromkeys(dis_tools):
                    dis_txt = subprocess.run([dt, "-d", str(obj_rsp)], check=True, capture_output=True, text=True).stdout
                    p_funcs = parse_x86_disassembly_funcs(dis_txt)
                    expect(
                        any(fn == "rsp_xmm_store_only" for fn, _ in scan_x86_hot_loop_xmm_spills(p_funcs)),
                        f"R3-SB-P0-01 ({Path(dt).name}): missed assembled %rsp store-only XMM spill",
                    )
                    expect(
                        any(fn == "rsp_ymm_store_only" for fn, _ in scan_avx2_hot_loop_ymm_spills(p_funcs)),
                        f"R3-SB-P0-01 ({Path(dt).name}): missed assembled %rsp store-only YMM spill",
                    )
                for re_cand in ("readelf", "llvm-readelf-20", "llvm-readelf"):
                    re_bin = shutil.which(re_cand)
                    if re_bin:
                        g_out = subprocess.run([re_bin, "-gW", str(obj_rsp)], check=True, capture_output=True, text=True).stdout
                        expect(
                            _find_forbidden_elf_group_line(g_out) is not None,
                            f"R3-SB-P2-01 ({re_cand}): missed assembled non-COMDAT ELF section group",
                        )

            # R4-S1-P1-01 & R4-S1-P2-01 assembled regression fixtures:
            # (a) Clang tail-jmp from ssse3_gf64_mul_batch into tu_gf64_inv8_batch containing an inner squaring loop
            #     plus an outer -0x18(%rsp) XMM spill/reload pair outside the inner loop body!
            # (b) Directly called loop-free AVX-512 helper with vmovdqu64 store/reload and vpxorq!
            asm_r5 = Path(td_rsp) / "r5_tailjmp_and_zmm.s"
            obj_r5 = Path(td_rsp) / "r5_tailjmp_and_zmm.o"
            asm_r5_lines = [
                ".text",
                ".globl ssse3_gf64_mul_batch",
                ".type ssse3_gf64_mul_batch, @function",
                "ssse3_gf64_mul_batch:",
                "    testq %rsi, %rsi",
                "    jne .Lmul_ret",
                "    jmp tu_gf64_inv8_batch",
                ".Lmul_ret:",
                "    ret",
                ".size ssse3_gf64_mul_batch, .-ssse3_gf64_mul_batch",
                "",
                ".type tu_gf64_inv8_batch, @function",
                "tu_gf64_inv8_batch:",
                "    movdqa %xmm1, -0x18(%rsp)",
                "    movl $14, %eax",
                ".Lsq14:",
                "    pxor %xmm2, %xmm0",
                "    decl %eax",
                "    jne .Lsq14",
                "    movdqa -0x18(%rsp), %xmm5",
                "    pxor %xmm5, %xmm0",
                "    ret",
                ".size tu_gf64_inv8_batch, .-tu_gf64_inv8_batch",
                "",
                ".globl avx512_gf64_mul_batch",
                ".type avx512_gf64_mul_batch, @function",
                "avx512_gf64_mul_batch:",
                "    subq $128, %rsp",
                "    call tu_zmm_unrolled_helper",
                "    addq $128, %rsp",
                "    ret",
                ".size avx512_gf64_mul_batch, .-avx512_gf64_mul_batch",
                "",
                ".type tu_zmm_unrolled_helper, @function",
                "tu_zmm_unrolled_helper:",
                "    vmovdqu64 %zmm0, 0x40(%rsp)",
                "    vpxorq %zmm1, %zmm0, %zmm2",
                "    vmovdqu64 0x40(%rsp), %zmm3",
                "    ret",
                ".size tu_zmm_unrolled_helper, .-tu_zmm_unrolled_helper",
                "",
            ]
            asm_r5.write_text("\n".join(asm_r5_lines), encoding="utf-8")
            if subprocess.run([host_cc, "-c", str(asm_r5), "-o", str(obj_r5)], capture_output=True).returncode == 0:
                dis_tools = [t for t in (shutil.which("objdump"), shutil.which("llvm-objdump-20"), shutil.which("llvm-objdump")) if t]
                for dt in dict.fromkeys(dis_tools):
                    dis_r5 = subprocess.run([dt, "-d", str(obj_r5)], check=True, capture_output=True, text=True).stdout
                    pf_r5 = parse_x86_disassembly_funcs(dis_r5)
                    xmm_hits = [orig for fn, orig in scan_x86_hot_loop_xmm_spills(pf_r5) if fn == "tu_gf64_inv8_batch"]
                    zmm_hits = [orig for fn, orig in scan_avx512_hot_loop_zmm_spills(pf_r5) if fn == "tu_zmm_unrolled_helper"]
                    expect(
                        len(xmm_hits) == 2,
                        f"R4-S1-P1-01 ({Path(dt).name}): expected 2 XMM spill/reload hits in tail-jumped looped helper, got {xmm_hits}",
                    )
                    expect(
                        len(zmm_hits) == 2,
                        f"R4-S1-P2-01 ({Path(dt).name}): expected 2 ZMM spill/reload hits in unrolled ZMM helper, got {zmm_hits}",
                    )

    # R2-P1-17(a): 8-byte GPR store at 0x40(%rsp) must subtract [0x40, 0x48) from a 32-byte YMM store at 0x40..0x60,
    # leaving 0x48..0x60 live so an XMM reload at 0x50(%rsp) inside the loop is STILL caught!
    r2_partial_gpr_kill_xmm = (
        "0000000000000000 <tu_r2_partial_gpr_kill>:\n"
        "   0:\t48 83 ec 68\tsub    $0x68,%rsp\n"
        "   4:\tc5 fe 7f 44 24 40\tvmovdqu %ymm0,0x40(%rsp)\n"
        "   a:\t48 89 44 24 40\tmovq   %rax,0x40(%rsp)\n"
        "   f:\tc5 fa 6f 4c 24 50\tvmovdqu 0x50(%rsp),%xmm1\n"
        "  15:\tc5 f1 ef c9\tvpxor  %xmm1,%xmm1,%xmm1\n"
        "  19:\t48 ff c8\tdec    %rax\n"
        "  1c:\t75 f1\tjne    f <tu_r2_partial_gpr_kill+0xf>\n"
        "  1e:\t48 83 c4 68\tadd    $0x68,%rsp\n"
        "  22:\tc3\tret\n"
    )
    expect(
        len(scan_x86_hot_loop_xmm_spills(parse_x86_disassembly_funcs(r2_partial_gpr_kill_xmm))) >= 1,
        "R2-P1-17(a): 8B GPR store at 0x40(%rsp) erased entire 32B YMM store, hiding XMM reload at 0x50(%rsp)",
    )

    # R2-P1-17(b): Loop-called whole-function helper storing YMM at 0x40(%rsp) and reloading XMM at 0x50(%rsp)
    # must be caught via byte-range overlap (not exact-key intersection)!
    r2_helper_mixed_width = (
        "0000000000000000 <tu_r2_helper_callee>:\n"
        "   0:\t48 83 ec 68\tsub    $0x68,%rsp\n"
        "   4:\tc5 fe 7f 44 24 40\tvmovdqu %ymm0,0x40(%rsp)\n"
        "   a:\tc5 fa 6f 4c 24 50\tvmovdqu 0x50(%rsp),%xmm1\n"
        "  10:\tc5 f1 ef c9\tvpxor  %xmm1,%xmm1,%xmm1\n"
        "  14:\t48 83 c4 68\tadd    $0x68,%rsp\n"
        "  18:\tc3\tret\n"
        "0000000000000020 <tu_r2_helper_caller>:\n"
        "  20:\te8 db ff ff ff\tcall   0 <tu_r2_helper_callee>\n"
        "  25:\t48 ff c8\tdec    %rax\n"
        "  28:\t75 f6\tjne    20 <tu_r2_helper_caller+0x0>\n"
        "  2a:\tc3\tret\n"
    )
    expect(
        len(scan_x86_hot_loop_xmm_spills(parse_x86_disassembly_funcs(r2_helper_mixed_width))) >= 1,
        "R2-P1-17(b): missed mixed-width YMM->XMM spill/reload in loop-called whole-function helper",
    )

    # R3-P1-5: Unsuffixed 32-bit `mov %eax, 0x40(%rsp)` + `mov %edx, 0x48(%rsp)` must only kill 4B each,
    # leaving [0x44, 0x48) and [0x4c, 0x50) live so an XMM reload at 0x40(%rsp) is STILL caught!
    r3_unsuffixed_gpr_kill_xmm = (
        "0000000000000000 <tu_r3_unsuffixed_gpr_kill>:\n"
        "   0:\t48 83 ec 68\tsub    $0x68,%rsp\n"
        "   4:\tc5 fa 7f 44 24 40\tvmovdqu %xmm0,0x40(%rsp)\n"
        "   a:\t89 44 24 40\tmov    %eax,0x40(%rsp)\n"
        "   e:\t89 54 24 48\tmov    %edx,0x48(%rsp)\n"
        "  12:\tc5 fa 6f 4c 24 40\tvmovdqu 0x40(%rsp),%xmm1\n"
        "  18:\t48 ff c8\tdec    %rax\n"
        "  1b:\t75 f5\tjne    12 <tu_r3_unsuffixed_gpr_kill+0x12>\n"
        "  1d:\t48 83 c4 68\tadd    $0x68,%rsp\n"
        "  21:\tc3\tret\n"
    )
    expect(
        len(scan_x86_hot_loop_xmm_spills(parse_x86_disassembly_funcs(r3_unsuffixed_gpr_kill_xmm))) >= 1,
        "R3-P1-5: unsuffixed 32-bit `mov %eax` misinferred as 8B store and hid XMM reload",
    )

    # R3-P1-6: Move-only whole-function helper (no ALU op, no call) with overlapping YMM->XMM stack spill/reload
    r3_move_only_helper_xmm = (
        "0000000000000000 <tu_r3_move_only_callee>:\n"
        "   0:\t48 83 ec 68\tsub    $0x68,%rsp\n"
        "   4:\tc5 fe 7f 44 24 40\tvmovdqu %ymm0,0x40(%rsp)\n"
        "   a:\tc5 fa 6f 4c 24 50\tvmovdqu 0x50(%rsp),%xmm1\n"
        "  10:\t48 83 c4 68\tadd    $0x68,%rsp\n"
        "  14:\tc3\tret\n"
        "0000000000000020 <tu_r3_move_only_caller>:\n"
        "  20:\te8 db ff ff ff\tcall   0 <tu_r3_move_only_callee>\n"
        "  25:\t48 ff c8\tdec    %rax\n"
        "  28:\t75 f6\tjne    20 <tu_r3_move_only_caller+0x0>\n"
        "  2a:\tc3\tret\n"
    )
    expect(
        len(scan_x86_hot_loop_xmm_spills(parse_x86_disassembly_funcs(r3_move_only_helper_xmm))) >= 1,
        "R3-P1-6: missed move-only whole-function helper YMM->XMM spill/reload",
    )

    # R3-P1-6 + R3-P1-7: Move-only whole-function helper storing YMM at 0x50(%rsp) and reloading ZMM at 0x40(%rsp)
    r3_helper_ymm_to_zmm = (
        "0000000000000000 <tu_r3_ymm_zmm_callee>:\n"
        "   0:\t48 83 ec 98\tsub    $0x98,%rsp\n"
        "   4:\tc5 fe 7f 44 24 50\tvmovdqu %ymm0,0x50(%rsp)\n"
        "   a:\t62 f1 fe 48 6f 4c 24 01\tvmovdqu64 0x40(%rsp),%zmm1\n"
        "  12:\t48 83 c4 98\tadd    $0x98,%rsp\n"
        "  16:\tc3\tret\n"
        "0000000000000020 <tu_r3_ymm_zmm_caller>:\n"
        "  20:\te8 db ff ff ff\tcall   0 <tu_r3_ymm_zmm_callee>\n"
        "  25:\t48 ff c8\tdec    %rax\n"
        "  28:\t75 f6\tjne    20 <tu_r3_ymm_zmm_caller+0x0>\n"
        "  2a:\tc3\tret\n"
    )
    expect(
        len(scan_avx512_hot_loop_zmm_spills(parse_x86_disassembly_funcs(r3_helper_ymm_to_zmm))) >= 1,
        "R3-P1-7: missed mixed-width YMM->ZMM spill/reload in move-only whole-function helper",
    )

    if failures:
        raise RuntimeError("audit_isa.py selftest failed:\n  - " + "\n  - ".join(failures))


# ============================================================================
# 9. CLI Entrypoint
# ============================================================================

def main(argv: Optional[Sequence[str]] = None) -> int:
    run_selftest()

    ap = argparse.ArgumentParser(
        description="Audit Ocelot 7-ISA per-TU isolation, .su stack ceiling, Hooks-OFF, linked ELFs & 78-symbol OCELOT_2.0 ABI."
    )
    ap.add_argument("build_dir_pos", nargs="?", type=Path, help="Optional positional CMake build directory.")
    ap.add_argument("--build-dir", default=None, type=Path, help="CMake build directory (default: build).")
    ap.add_argument(
        "--source-dir",
        default=Path(__file__).resolve().parent.parent,
        type=Path,
        help="Ocelot repository root (default: parent of script directory).",
    )
    ap.add_argument("--shared-lib", default=None, type=Path, help="Explicit libocelot.so / .dylib path.")
    ap.add_argument("--require-shared", action="store_true", help="Fail if shared library is missing.")
    ap.add_argument("--hooks-off", action="store_true", help="Fail if any test-hook symbol exists in library artifacts.")
    ap.add_argument("--check-linked-elfs", action="store_true", help="Audit linked x86-64/AArch64 ELF or arm64 Mach-O library and tests per symbol tier.")
    ap.add_argument("--check-consumer-imports", action="store_true", help="Audit exact 78-symbol OCELOT_2.0 consumer object & linked-ELF imports on test_c99_abi.")
    ap.add_argument("--linked-elf", action="append", default=[], type=Path, help="Extra linked ELF to audit (implies --check-linked-elfs).")
    ap.add_argument("--arm64-obj", action="append", default=[], type=Path, help="Baseline ARMv8.0-A NEON .o to audit.")
    ap.add_argument("--arm64-baseline-obj", action="append", default=[], type=Path, help="Baseline ARMv8.0-A core/scalar .o to audit.")
    ap.add_argument("--arm64-pmull-obj", action="append", default=[], type=Path, help="Runtime-gated ARM64 +crypto PMULL/AES (+ per-symbol NEON_SHA3 eor3) .o to audit.")
    ap.add_argument("--arm64-sha3-obj", action="append", default=[], type=Path, help="Runtime-gated ARM64 +crypto+sha3 (eor3) .o to audit.")
    ap.add_argument("--wasm-obj", action="append", default=[], type=Path, help="Cross-compiled wasm32 SIMD128 .o to audit.")
    ap.add_argument("--wasm-baseline-obj", action="append", default=[], type=Path, help="Cross-compiled baseline non-SIMD wasm32 .o to audit.")
    ap.add_argument("--wasm-module", action="append", default=[], type=Path, help="Linked freestanding SIMD128 reactor .wasm to audit.")
    ap.add_argument("--wasm-scalar-module", action="append", default=[], type=Path, help="Linked freestanding scalar non-SIMD reactor .wasm to audit.")
    ap.add_argument("--allow-wasm-relaxed-simd", action="store_true", help="Permit opt-in Relaxed-SIMD opcodes in --wasm-obj / --wasm-module.")
    ap.add_argument("--plain-obj", action="append", default=[], type=Path, help="Standalone native/binding .o to audit by filename ISA tier + .su stack limit.")
    ap.add_argument("--verify-opt-flag", default=None, type=str, help="Require exact effective last optimization flag (e.g. -O2 or -O3) across all compile_commands.json TUs.")
    ap.add_argument("--max-stack-bytes", default=12288, type=int, help="Maximum allowed .su stack frame bytes (default 12288).")
    ap.add_argument(
        "--allow-o0-debug",
        action="store_true",
        help="Allow -O0 Debug register-allocation stack/ZMM-spill relaxation (rejected if -O1/-O2/-O3/-Os/-Oz present; still enforces all ISA/COMDAT/ABI/non-empty-.su gates).",
    )
    ap.add_argument("--selftest-only", "--self-test", dest="selftest_only", action="store_true", help="Run built-in self-tests only.")
    args = ap.parse_args(argv)

    if args.selftest_only:
        print(
            "PASS: audit_isa.py 7-ISA (x86-64/ARMv8.0-A/ARM64-PMULL/WASM-SIMD128), EVEX/VEX/opmask, "
            "ZMM/Q-spill, GFNI isolation, .su stack ceiling, linked-ELF, @rsp/-march=native & "
            "frozen 50-export (78 OCELOT_2.0) ELF/Mach-O ABI self-tests passed."
        )
        return 0

    build_dir = args.build_dir or args.build_dir_pos
    if (
        build_dir is None
        and not args.arm64_obj
        and not args.arm64_baseline_obj
        and not args.arm64_pmull_obj
        and not args.arm64_sha3_obj
        and not args.wasm_obj
        and not args.wasm_baseline_obj
        and not args.wasm_module
        and not args.wasm_scalar_module
        and not args.plain_obj
        and args.shared_lib is None
    ):
        build_dir = Path("build")

    errs: List[str] = []
    n_objs = 0
    verified_cc = False
    verified_shared = False
    verified_hooks = 0
    verified_linked = 0
    verified_macho = 0
    n_exports = 0
    objs_by_tier: Dict[str, List[Path]] = {}
    tier_flags: Dict[str, Set[str]] = {}
    so_path: Optional[Path] = args.shared_lib

    if build_dir is not None:
        exp_objs, obj_flags, cc_errs = audit_compile_commands(build_dir, expected_opt_flag=args.verify_opt_flag, allow_relaxed_simd=args.allow_wasm_relaxed_simd)
        errs.extend(cc_errs)
        verified_cc = not cc_errs
        n_b, objs_by_tier, tier_flags, obj_errs = audit_objects(
            build_dir,
            exp_objs,
            obj_flags,
            max_stack_bytes=args.max_stack_bytes,
            allow_o0_debug=args.allow_o0_debug,
            allow_relaxed_simd=args.allow_wasm_relaxed_simd,
        )
        n_objs += n_b
        errs.extend(obj_errs)

        if so_path is None:
            cands = [
                p for p in (
                    list(sorted(build_dir.glob("libocelot.so*")))
                    + list(sorted(build_dir.glob("libocelot*.dylib")))
                )
                if p.is_file() or p.is_symlink()
            ]
            if cands:
                so_path = cands[0]

        if args.hooks_off:
            hook_arts: List[Path] = []
            for p in list(sorted(build_dir.glob("libocelot*.a"))) + ([so_path] if so_path else []):
                if p and p.exists():
                    hook_arts.append(p)
            n_h, h_errs = audit_hooks_off_symbols(hook_arts)
            verified_hooks += n_h
            errs.extend(h_errs)

    if so_path is not None:
        if not so_path.exists():
            errs.append(f"Explicit --shared-lib {so_path} does not exist")
        else:
            n_exports, s_errs = audit_shared_lib(so_path, args.source_dir)
            errs.extend(s_errs)
            verified_shared = True
    elif args.require_shared:
        errs.append(f"--require-shared specified, but no libocelot.so* / .dylib found in {build_dir}")

    if args.check_consumer_imports:
        if build_dir is None:
            errs.append("--check-consumer-imports requires --build-dir")
        else:
            errs.extend(audit_consumer_abi_imports(build_dir, args.source_dir))

    if args.check_linked_elfs or args.linked_elf:
        linked_targets: List[Tuple[Path, bool]] = []
        if so_path is not None and so_path.exists() and (is_any_macho(so_path) or so_path.read_bytes()[:4] == b"\x7fELF"):
            linked_targets.append((so_path, True))
        if build_dir is not None:
            for cand in sorted(build_dir.glob("test_*")):
                if cand.is_file() and cand.stat().st_mode & 0o111:
                    if is_any_macho(cand) or cand.read_bytes()[:4] == b"\x7fELF":
                        linked_targets.append((cand, False))
                    elif cand.suffix == "":
                        errs.append(
                            f"{cand}: executable test_* file in build_dir has unexpected non-ELF/non-Mach-O header {cand.read_bytes()[:4]!r}"
                        )
        for extra in args.linked_elf:
            is_extra_so = extra.suffix in (".so", ".dylib") or ".so." in extra.name
            linked_targets.append((extra, is_extra_so))
        if not linked_targets:
            errs.append("--check-linked-elfs specified, but 0 linked ELF/Mach-O binaries were discovered")
        else:
            v_elf, v_macho = _audit_linked_targets(linked_targets, objs_by_tier, tier_flags, errs)
            verified_linked += v_elf
            verified_macho += v_macho

    for arm_obj in args.arm64_obj:
        n_objs += 1
        errs.extend(
            audit_arm64_obj(
                arm_obj,
                allow_crypto_pmull_aes=False,
                check_q_spills=True,
                forbid_all_simd=False,
                max_stack_bytes=args.max_stack_bytes,
                require_su=True,
            )
        )
    for arm_base in args.arm64_baseline_obj:
        n_objs += 1
        errs.extend(
            audit_arm64_obj(
                arm_base,
                allow_crypto_pmull_aes=False,
                check_q_spills=True,
                forbid_all_simd=True,
                max_stack_bytes=args.max_stack_bytes,
                require_su=True,
            )
        )
    for arm_pmull in args.arm64_pmull_obj:
        n_objs += 1
        errs.extend(
            audit_arm64_obj(
                arm_pmull,
                allow_crypto_pmull_aes=True,
                allow_sha3_per_symbol=True,
                check_q_spills=True,
                forbid_all_simd=False,
                max_stack_bytes=args.max_stack_bytes,
                require_su=True,
            )
        )
    for arm_sha3 in args.arm64_sha3_obj:
        n_objs += 1
        errs.extend(
            audit_arm64_obj(
                arm_sha3,
                allow_crypto_pmull_aes=True,
                allow_sha3_eor3=True,
                check_q_spills=True,
                forbid_all_simd=False,
                max_stack_bytes=args.max_stack_bytes,
                require_su=True,
            )
        )
    for wasm_obj in args.wasm_obj:
        n_objs += 1
        errs.extend(
            audit_wasm_obj(
                wasm_obj,
                require_simd_ops=True,
                max_stack_bytes=args.max_stack_bytes,
                require_su=True,
                allow_relaxed_simd=args.allow_wasm_relaxed_simd,
            )
        )
    for wasm_mod in args.wasm_module:
        n_objs += 1
        errs.extend(audit_wasm_module(wasm_mod, require_simd_ops=True, allow_relaxed_simd=args.allow_wasm_relaxed_simd))
    for wasm_smod in args.wasm_scalar_module:
        n_objs += 1
        errs.extend(audit_wasm_module(wasm_smod, require_simd_ops=False, allow_relaxed_simd=False))
    for wasm_base in args.wasm_baseline_obj:
        n_objs += 1
        errs.extend(
            audit_wasm_obj(
                wasm_base,
                require_simd_ops=False,
                max_stack_bytes=args.max_stack_bytes,
                require_su=True,
            )
        )

    for plain_obj in args.plain_obj:
        n_objs += 1
        if not plain_obj.is_file():
            errs.append(f"Missing --plain-obj {plain_obj}")
            continue
        tier = classify_tu_tier(plain_obj.name)
        pflags: Set[str] = set()
        if tier in ("AVX2", "AVX512"):
            pflags.add("-maes")
        if tier in ("AVX2_GFNI", "AVX512", "AVX512_GFNI"):
            pflags.add("-mvpclmulqdq")
        _, _, _, p_errs = audit_objects(
            plain_obj.parent,
            [plain_obj],
            {plain_obj.resolve(): pflags},
            max_stack_bytes=args.max_stack_bytes,
            allow_o0_debug=args.allow_o0_debug,
        )
        errs.extend(p_errs)

    if args.require_shared and not verified_shared:
        errs.append("--require-shared specified, but no shared library was audited")

    if errs:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1

    parts: List[str] = []
    if n_objs > 0:
        parts.append(f"audited {n_objs} object(s) (0 ISA/VEX/EVEX/opmask leaks, 0 ZMM/YMM/XMM/Q spills, 0 non-GFNI/inv leaks, 0 .init_array/COMDAT-groups/weak-FUNC, .su <= {args.max_stack_bytes} B)")
    if verified_cc:
        parts.append("compile_commands verified (-fno-exceptions -fno-rtti -fno-lto, 0 -march=native)")
    if verified_hooks > 0:
        parts.append(f"hooks-off verified ({verified_hooks} artifact(s))")
    if verified_shared:
        if so_path and is_arm64_macho(so_path):
            parts.append(f"shared-lib ABI verified ({n_exports}/{len(FROZEN_ALL_OCELOT_EXPORTS)} Mach-O exports)")
        else:
            parts.append(f"shared-lib ABI verified ({n_exports}/{len(FROZEN_ALL_OCELOT_EXPORTS)} @@OCELOT_2.0/2.1 exports)")
    if verified_macho:
        parts.append(f"linked Mach-O per-symbol ISA verified ({verified_macho} binaries)")
    if verified_linked > 0:
        parts.append(f"linked-ELF per-symbol ISA verified ({verified_linked} binary/binaries)")

    print("PASS: " + "; ".join(parts) + ".")
    return 0


if __name__ == "__main__":
    sys.exit(main())
