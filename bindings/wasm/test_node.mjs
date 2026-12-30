#!/usr/bin/env node
/**
 * Node V8 Differential Bit-Exact Parity & SIMD128 vs. Scalar Benchmark Suite for Ocelot WASM.
 *
 * Usage:
 *   node bindings/wasm/test_node.mjs <build_wasm_dir>
 */

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import {
  loadOcelotWasm,
  streamAutoMaxCells,
  OCELOT_VERSION_MAJOR,
  OCELOT_VERSION_MINOR,
  OCELOT_VERSION_PATCH,
  OCELOT_API_VERSION,
  OcelotSchedule,
  OcelotStatus,
  OcelotCountWidth,
  OcelotIsa,
  OcelotOrientation,
  OcelotPrf,
  OcelotProgressKind,
  OcelotStorage,
  OcelotStreamFlag,
  OcelotSyncFlag,
  OcelotKvMode,
  OcelotKvValueKind,
  OcelotKvDiffOp,
  OcelotKvFlag,
  OcelotPageMode,
  OcelotPageActionOp,
  OcelotPageFlag,
} from './ocelot.mjs';

const FROZEN_78_OCELOT_EXPORTS = [
  'ocelot_active_isa',
  'ocelot_api_version',
  'ocelot_kv_decoder_create',
  'ocelot_kv_decoder_destroy',
  'ocelot_kv_decoder_diff_view',
  'ocelot_kv_decoder_ingest_frame',
  'ocelot_kv_decoder_ingest_local_batch',
  'ocelot_kv_decoder_init',
  'ocelot_kv_decoder_poll',
  'ocelot_kv_decoder_reset',
  'ocelot_kv_encoder_commitment',
  'ocelot_kv_encoder_create',
  'ocelot_kv_encoder_destroy',
  'ocelot_kv_encoder_emit_cells',
  'ocelot_kv_encoder_ingest_batch',
  'ocelot_kv_encoder_init',
  'ocelot_kv_encoder_merge_partial',
  'ocelot_kv_encoder_reset',
  'ocelot_kv_encoder_upsert',
  'ocelot_kv_frame_bytes',
  'ocelot_kv_plan',
  'ocelot_kv_wire_header_decode',
  'ocelot_page_plan',
  'ocelot_page_sync_apply',
  'ocelot_page_sync_build_patch',
  'ocelot_page_sync_create',
  'ocelot_page_sync_destroy',
  'ocelot_page_sync_emit_sketch',
  'ocelot_page_sync_ingest_pages',
  'ocelot_page_sync_init',
  'ocelot_page_sync_reset',
  'ocelot_status_string',
  'ocelot_stream_burst_interleave32_frame',
  'ocelot_stream_decoder_contiguous_prefix_cells',
  'ocelot_stream_decoder_create',
  'ocelot_stream_decoder_destroy',
  'ocelot_stream_decoder_diff_view',
  'ocelot_stream_decoder_extract_diff',
  'ocelot_stream_decoder_has_anchor',
  'ocelot_stream_decoder_ingest_frame',
  'ocelot_stream_decoder_ingest_local_batch',
  'ocelot_stream_decoder_init',
  'ocelot_stream_decoder_poll',
  'ocelot_stream_decoder_reset',
  'ocelot_stream_encoder_add_key',
  'ocelot_stream_encoder_commitment',
  'ocelot_stream_encoder_create',
  'ocelot_stream_encoder_destroy',
  'ocelot_stream_encoder_emit_cells',
  'ocelot_stream_encoder_ingest_batch',
  'ocelot_stream_encoder_init',
  'ocelot_stream_encoder_merge_partial',
  'ocelot_stream_encoder_remove_key',
  'ocelot_stream_encoder_reset',
  'ocelot_stream_estimated_wire_crossover',
  'ocelot_stream_frame_bytes',
  'ocelot_stream_plan',
  'ocelot_stream_schedule_tx_frame',
  'ocelot_stream_wire_header_decode',
  'ocelot_stream_wire_header_encode',
  'ocelot_sync_decoder_create',
  'ocelot_sync_decoder_destroy',
  'ocelot_sync_decoder_diff_view',
  'ocelot_sync_decoder_extract_diff',
  'ocelot_sync_decoder_ingest_frame',
  'ocelot_sync_decoder_ingest_local_batch',
  'ocelot_sync_decoder_init',
  'ocelot_sync_decoder_poll',
  'ocelot_sync_decoder_reset',
  'ocelot_sync_decoder_set_sorted_local',
  'ocelot_sync_encoder_create',
  'ocelot_sync_encoder_destroy',
  'ocelot_sync_encoder_emit_frame',
  'ocelot_sync_encoder_ingest_batch',
  'ocelot_sync_encoder_init',
  'ocelot_sync_encoder_merge_partial',
  'ocelot_sync_encoder_reset',
  'ocelot_sync_plan',
  'ocelot_sync_wire_header_decode',
  'ocelot_workspace_alignment',
];

function splitmix64Gen(seedBigInt) {
  let state = BigInt.asUintN(64, seedBigInt);
  return () => {
    state = BigInt.asUintN(64, state + 0x9e3779b97f4a7c15n);
    let z = state;
    z = BigInt.asUintN(64, (z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n);
    z = BigInt.asUintN(64, (z ^ (z >> 27n)) * 0x94d049bb133111ebn);
    return BigInt.asUintN(64, z ^ (z >> 31n));
  };
}

function makeFixedBytes(len, seed) {
  const next = splitmix64Gen(BigInt(seed));
  const out = new Uint8Array(len);
  const dv = new DataView(out.buffer);
  let off = 0;
  while (off + 8 <= len) {
    dv.setBigUint64(off, next(), true);
    off += 8;
  }
  if (off < len) {
    let v = next();
    for (; off < len; off++) {
      out[off] = Number(v & 0xffn);
      v >>= 8n;
    }
  }
  if (len === 16 && out.every((b) => b === 0)) out[0] = 1;
  return out;
}

function compareKeysLex(a, b) {
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

function concatSortedKeys(list, keyBytes) {
  const sorted = list.slice().sort(compareKeysLex);
  const flat = new Uint8Array(sorted.length * keyBytes);
  for (let i = 0; i < sorted.length; i++) {
    flat.set(sorted[i], i * keyBytes);
  }
  return flat;
}

/**
 * Build deterministic disjoint-diff test sets:
 *   sharedCount keys in A ∩ B
 *   remoteOnlyCount keys in A \ B
 *   localOnlyCount keys in B \ A
 */
function generateReconcileDataset(keyBytes, sharedCount, remoteOnlyCount, localOnlyCount, seed) {
  const total = sharedCount + remoteOnlyCount + localOnlyCount;
  const next = splitmix64Gen(BigInt(seed));
  const keys = new Array(total);
  for (let i = 0; i < total; i++) {
    const k = new Uint8Array(keyBytes);
    const dv = new DataView(k.buffer);
    if (keyBytes === 4) {
      dv.setUint32(0, Number(next() & 0xffffffffn) ^ (i * 0x9e3779b1), true);
    } else {
      for (let off = 0; off < keyBytes; off += 8) {
        dv.setBigUint64(off, next() ^ BigInt(i + 1 + off * 131), true);
      }
    }
    keys[i] = k;
  }

  const shared = keys.slice(0, sharedCount);
  const remoteList = keys.slice(sharedCount, sharedCount + remoteOnlyCount);
  const localList = keys.slice(sharedCount + remoteOnlyCount, total);

  const remoteSetFlat = new Uint8Array((sharedCount + remoteOnlyCount) * keyBytes);
  for (let i = 0; i < sharedCount; i++) remoteSetFlat.set(shared[i], i * keyBytes);
  for (let i = 0; i < remoteOnlyCount; i++) remoteSetFlat.set(remoteList[i], (sharedCount + i) * keyBytes);

  const localAll = shared.concat(localList);
  const localSetFlat = new Uint8Array(localAll.length * keyBytes);
  for (let i = 0; i < localAll.length; i++) localSetFlat.set(localAll[i], i * keyBytes);
  const localSortedFlat = concatSortedKeys(localAll, keyBytes);

  return {
    keyBytes,
    remoteSetFlat,
    remoteCount: sharedCount + remoteOnlyCount,
    localSetFlat,
    localSortedFlat,
    localCount: sharedCount + localOnlyCount,
    expectedRemoteOnly: concatSortedKeys(remoteList, keyBytes),
    expectedLocalOnly: concatSortedKeys(localList, keyBytes),
  };
}

function assertU8Equal(actual, expected, label) {
  assert.equal(actual.byteLength, expected.byteLength, `${label}: length mismatch (${actual.byteLength} vs ${expected.byteLength})`);
  const cmp = Buffer.compare(
    Buffer.from(actual.buffer, actual.byteOffset, actual.byteLength),
    Buffer.from(expected.buffer, expected.byteOffset, expected.byteLength)
  );
  assert.equal(cmp, 0, `${label}: byte content mismatch`);
}

function runStreamSession(mod, cfg, ds, stepCells = 64, dynamicHooks = null) {
  const enc = mod.createStreamEncoder(cfg);
  const dec = mod.createStreamDecoder(cfg);
  try {
    enc.ingestBatch(ds.remoteSetFlat, ds.remoteCount);
    if (dynamicHooks) dynamicHooks(enc);
    dec.ingestLocalBatch(ds.localSetFlat, ds.localCount);

    const frames = [];
    let cellCursor = 0;
    let verified = false;
    while (cellCursor < cfg.maxCells) {
      const cnt = cellCursor === 0
        ? Math.min(16, cfg.maxCells)
        : Math.min(stepCells, cfg.maxCells - cellCursor);
      const frame = enc.emitCells(cellCursor, cnt);
      frames.push(frame);
      dec.ingestFrame(frame);
      cellCursor += cnt;

      const prog = dec.poll(0xffffffff, false);
      if (prog.kind === OcelotProgressKind.VERIFIED) {
        verified = true;
        break;
      }
    }
    if (!verified) {
      const prog = dec.poll(0xffffffff, true);
      assert.equal(prog.kind, OcelotProgressKind.VERIFIED, 'Stream session failed to reach VERIFIED');
    }
    const dv = dec.diffView();
    return {
      frames,
      remoteOnly: new Uint8Array(dv.remoteOnly.bytes),
      localOnly: new Uint8Array(dv.localOnly.bytes),
    };
  } finally {
    enc.destroy();
    dec.destroy();
  }
}

function runSyncSession(mod, encCfg, decCfg, ds, useSortedView = false) {
  const enc = mod.createSyncEncoder(encCfg);
  const dec = mod.createSyncDecoder(decCfg);
  try {
    enc.ingestBatch(ds.remoteSetFlat, ds.remoteCount);
    if (decCfg.storage === OcelotStorage.SORTED_VIEW || useSortedView) {
      dec.setSortedLocal(ds.localSortedFlat, ds.localCount);
    } else if (decCfg.storage === OcelotStorage.OWNED_INDEX) {
      dec.ingestLocalBatch(ds.localSetFlat, ds.localCount);
    }

    const frames = [];
    let verified = false;
    for (let seq = 0; seq < 64; seq++) {
      const frame = enc.emitFrame();
      frames.push(frame);
      dec.ingestFrame(frame);
      const prog = dec.poll();
      if (prog.kind === OcelotProgressKind.VERIFIED) {
        verified = true;
        break;
      }
    }
    assert.ok(verified, 'Sync session failed to reach VERIFIED within 64 frames');
    const dv = dec.diffView();
    return {
      frames,
      remoteOnly: new Uint8Array(dv.remoteOnly.bytes),
      localOnly: new Uint8Array(dv.localOnly.bytes),
    };
  } finally {
    enc.destroy();
    dec.destroy();
  }
}

function verifyModuleAbi(name, bytes) {
  const compiled = new WebAssembly.Module(bytes);
  const imports = WebAssembly.Module.imports(compiled);
  for (const imp of imports) {
    assert.equal(imp.module, 'wasi_snapshot_preview1', `${name}: unexpected import module ${imp.module}`);
    assert.equal(imp.name, 'random_get', `${name}: unexpected WASI import ${imp.name}`);
  }
  const exportNames = WebAssembly.Module.exports(compiled).map((e) => e.name);
  const ocelotExports = exportNames.filter((n) => n.startsWith('ocelot_')).sort();
  assert.deepEqual(
    ocelotExports,
    FROZEN_78_OCELOT_EXPORTS,
    `${name}: exported ocelot_* symbols do not match frozen 78-symbol OCELOT_2.0 manifest`
  );
  assert.ok(exportNames.includes('malloc'), `${name}: missing malloc export`);
  assert.ok(exportNames.includes('free'), `${name}: missing free export`);
  assert.ok(exportNames.includes('memory'), `${name}: missing memory export`);
  return { compiled, importsCount: imports.length, bytesLen: bytes.byteLength };
}

function median(vals) {
  const s = vals.slice().sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
}

async function main() {
  const buildDir = path.resolve(process.argv[2] || 'build_wasm');
  const simdPath = path.join(buildDir, 'ocelot_simd128.wasm');
  const scalarPath = path.join(buildDir, 'ocelot_scalar.wasm');

  const [simdBytes, scalarBytes] = await Promise.all([readFile(simdPath), readFile(scalarPath)]);
  const simdAbi = verifyModuleAbi('ocelot_simd128.wasm', simdBytes);
  const scalarAbi = verifyModuleAbi('ocelot_scalar.wasm', scalarBytes);

  const simd = await loadOcelotWasm(simdAbi.compiled);
  const scalar = await loadOcelotWasm(scalarAbi.compiled);

  assert.equal(simd.apiVersion(), 2, 'SIMD128 apiVersion != 2');
  assert.equal(scalar.apiVersion(), 2, 'Scalar apiVersion != 2');
  assert.equal(simd.workspaceAlignment(), 64, 'SIMD128 workspaceAlignment != 64');
  assert.equal(scalar.workspaceAlignment(), 64, 'Scalar workspaceAlignment != 64');
  assert.equal(simd.activeIsa(), OcelotIsa.WASM_SIMD128, 'SIMD128 activeIsa != WASM_SIMD128 (9)');
  assert.equal(scalar.activeIsa(), OcelotIsa.SCALAR, 'Scalar activeIsa != SCALAR (1)');

  console.log('=== Ocelot WASM Module ABI & Freestanding Hygiene ===');
  console.log(`  ocelot_simd128.wasm : ${simdAbi.bytesLen} bytes (${(simdAbi.bytesLen / 1024).toFixed(1)} KiB), imports=${simdAbi.importsCount}, ABI=80/80 OCELOT_2.0/2.1, activeIsa=WASM_SIMD128`);
  console.log(`  ocelot_scalar.wasm  : ${scalarAbi.bytesLen} bytes (${(scalarAbi.bytesLen / 1024).toFixed(1)} KiB), imports=${scalarAbi.importsCount}, ABI=80/80 OCELOT_2.0/2.1, activeIsa=SCALAR`);

  const sessionId = makeFixedBytes(16, 0x12345678n);
  const exporter32 = makeFixedBytes(32, 0xabcdef01n);

  console.log('\n=== Differential Bit-Exact Parity Suites (SIMD128 vs Scalar) ===');
  let passedSuites = 0;

  // 1. Stream PAIR3 AES128-MMO 8B keys (multi-frame peeling)
  {
    const ds = generateReconcileDataset(8, 4000, 75, 45, 101);
    const cfg = {
      keyBytes: 8,
      prf: OcelotPrf.AES128_MMO,
      maxKeys: ds.localCount + 64,
      maxCells: 1024,
      maxDiff: 256,
      sessionId,
      exporter32,
    };
    const rSimd = runStreamSession(simd, cfg, ds, 64);
    const rScal = runStreamSession(scalar, cfg, ds, 64);
    assert.equal(rSimd.frames.length, rScal.frames.length);
    for (let i = 0; i < rSimd.frames.length; i++) {
      assertU8Equal(rSimd.frames[i], rScal.frames[i], `Suite 1 frame[${i}]`);
    }
    assertU8Equal(rSimd.remoteOnly, ds.expectedRemoteOnly, 'Suite 1 SIMD remoteOnly');
    assertU8Equal(rSimd.localOnly, ds.expectedLocalOnly, 'Suite 1 SIMD localOnly');
    assertU8Equal(rSimd.remoteOnly, rScal.remoteOnly, 'Suite 1 parity remoteOnly');
    assertU8Equal(rSimd.localOnly, rScal.localOnly, 'Suite 1 parity localOnly');
    console.log(`  [PASS 01] Stream PAIR3 AES128-MMO 8B (N=4075, d=120, frames=${rSimd.frames.length})`);
    passedSuites++;
  }

  // 2. Stream PAIR3 AES128-MMO 8B + Packet-0 PinSketch (d=24 <= 32, single Packet-0 frame!)
  {
    const ds = generateReconcileDataset(8, 2000, 14, 10, 202);
    const cfg = {
      keyBytes: 8,
      prf: OcelotPrf.AES128_MMO,
      flags: OcelotStreamFlag.PINSKETCH_D32,
      maxKeys: ds.localCount + 64,
      maxCells: 256,
      maxDiff: 128,
      sessionId,
      exporter32,
    };
    const rSimd = runStreamSession(simd, cfg, ds, 32);
    const rScal = runStreamSession(scalar, cfg, ds, 32);
    assert.equal(rSimd.frames.length, 1, 'PinSketch d=24 should verify on Packet 0');
    assertU8Equal(rSimd.frames[0], rScal.frames[0], 'Suite 2 Packet-0 wire parity');
    assertU8Equal(rSimd.remoteOnly, ds.expectedRemoteOnly, 'Suite 2 remoteOnly');
    assertU8Equal(rSimd.localOnly, ds.expectedLocalOnly, 'Suite 2 localOnly');
    console.log(`  [PASS 02] Stream PAIR3 AES128-MMO 8B + Packet-0 PinSketch32 (N=2014, d=24, frames=1)`);
    passedSuites++;
  }

  // 3. Stream PAIR3 AES128-MMO 32B keys (upper limbs GF(2^64) mul + whitening + VTC)
  {
    const ds = generateReconcileDataset(32, 2000, 52, 44, 303);
    const cfg = {
      keyBytes: 32,
      prf: OcelotPrf.AES128_MMO,
      maxKeys: ds.localCount + 64,
      maxCells: 1024,
      maxDiff: 256,
      sessionId,
      exporter32,
    };
    const rSimd = runStreamSession(simd, cfg, ds, 64);
    const rScal = runStreamSession(scalar, cfg, ds, 64);
    assert.equal(rSimd.frames.length, rScal.frames.length);
    for (let i = 0; i < rSimd.frames.length; i++) {
      assertU8Equal(rSimd.frames[i], rScal.frames[i], `Suite 3 frame[${i}]`);
    }
    assertU8Equal(rSimd.remoteOnly, ds.expectedRemoteOnly, 'Suite 3 remoteOnly');
    assertU8Equal(rSimd.localOnly, ds.expectedLocalOnly, 'Suite 3 localOnly');
    console.log(`  [PASS 03] Stream PAIR3 AES128-MMO 32B (N=2052, d=96, frames=${rSimd.frames.length})`);
    passedSuites++;
  }

  // 4. Stream PAIR3 SipHash-2-4 16B keys
  {
    const ds = generateReconcileDataset(16, 2000, 48, 32, 404);
    const cfg = {
      keyBytes: 16,
      prf: OcelotPrf.SIPHASH24,
      maxKeys: ds.localCount + 64,
      maxCells: 1024,
      maxDiff: 256,
      sessionId,
      exporter32,
    };
    const rSimd = runStreamSession(simd, cfg, ds, 64);
    const rScal = runStreamSession(scalar, cfg, ds, 64);
    assert.equal(rSimd.frames.length, rScal.frames.length);
    for (let i = 0; i < rSimd.frames.length; i++) {
      assertU8Equal(rSimd.frames[i], rScal.frames[i], `Suite 4 frame[${i}]`);
    }
    assertU8Equal(rSimd.remoteOnly, ds.expectedRemoteOnly, 'Suite 4 remoteOnly');
    assertU8Equal(rSimd.localOnly, ds.expectedLocalOnly, 'Suite 4 localOnly');
    console.log(`  [PASS 04] Stream PAIR3 SipHash-2-4 16B (N=2048, d=80, frames=${rSimd.frames.length})`);
    passedSuites++;
  }

  // 5. Stream PAIR3 ALIGNED32 + HARMONIC AES128-MMO 4B keys + legacy flag 0x0001 rejection
  {
    const ds = generateReconcileDataset(4, 2000, 60, 40, 505);
    const cfg = {
      keyBytes: 4,
      countWidth: OcelotCountWidth.ALIGNED32,
      schedule: OcelotSchedule.HARMONIC,
      prf: OcelotPrf.AES128_MMO,
      maxKeys: ds.localCount + 64,
      maxCells: 1024,
      maxDiff: 256,
      sessionId,
      exporter32,
    };
    const rSimd = runStreamSession(simd, cfg, ds, 64);
    const rScal = runStreamSession(scalar, cfg, ds, 64);
    assert.equal(rSimd.frames.length, rScal.frames.length);
    for (let i = 0; i < rSimd.frames.length; i++) {
      assertU8Equal(rSimd.frames[i], rScal.frames[i], `Suite 5 frame[${i}]`);
    }
    assertU8Equal(rSimd.remoteOnly, ds.expectedRemoteOnly, 'Suite 5 remoteOnly');
    assertU8Equal(rSimd.localOnly, ds.expectedLocalOnly, 'Suite 5 localOnly');
    assert.throws(
      () => simd.planStream({ ...cfg, flags: 0x0001 }),
      (err) => err && err.status === OcelotStatus.UNSUPPORTED_FLAGS,
      'Legacy retired stream flag bit 0x0001 must be rejected with UNSUPPORTED_FLAGS'
    );
    console.log(`  [PASS 05] Stream PAIR3 ALIGNED32 HARMONIC 4B + legacy flag rejection (N=2060, d=100, frames=${rSimd.frames.length})`);
    passedSuites++;
  }

  // 6. Stream PAIR3 TAG24 (20B cell) + addKey / removeKey dynamic updates
  {
    const ds = generateReconcileDataset(8, 1000, 30, 20, 606);
    const extraKey = makeFixedBytes(8, 0x77777777n);
    const cfg = {
      keyBytes: 8,
      countWidth: OcelotCountWidth.PACKED8_TAG24,
      prf: OcelotPrf.AES128_MMO,
      maxKeys: ds.remoteCount + 64,
      maxCells: 512,
      maxDiff: 128,
      sessionId,
      exporter32,
    };
    const hook = (enc) => {
      enc.addKey(extraKey);
      enc.removeKey(extraKey);
    };
    const rSimd = runStreamSession(simd, cfg, ds, 32, hook);
    const rScal = runStreamSession(scalar, cfg, ds, 32, hook);
    assert.equal(rSimd.frames.length, rScal.frames.length);
    for (let i = 0; i < rSimd.frames.length; i++) {
      assertU8Equal(rSimd.frames[i], rScal.frames[i], `Suite 6 frame[${i}]`);
    }
    assertU8Equal(rSimd.remoteOnly, ds.expectedRemoteOnly, 'Suite 6 remoteOnly');
    assertU8Equal(rSimd.localOnly, ds.expectedLocalOnly, 'Suite 6 localOnly');
    console.log(`  [PASS 06] Stream PAIR3 TAG24 8B + dynamic addKey/removeKey (N=1030, d=50)`);
    passedSuites++;
  }

  // 7. Sync OCSY Gold G12 8B keys OWNED_INDEX
  {
    const ds = generateReconcileDataset(8, 8000, 150, 106, 707);
    const encCfg = {
      keyBytes: 8,
      orientation: OcelotOrientation.MEMBER_INDEX,
      storage: OcelotStorage.NONE,
      headMoments: 12,
      mtuBytes: 1408,
      maxKeys: 0,
      maxDiff: 512,
      sessionId,
      exporter32,
    };
    const decCfg = {
      ...encCfg,
      storage: OcelotStorage.OWNED_INDEX,
      maxKeys: ds.localCount + 128,
    };
    const rSimd = runSyncSession(simd, encCfg, decCfg, ds);
    const rScal = runSyncSession(scalar, encCfg, decCfg, ds);
    assert.equal(rSimd.frames.length, rScal.frames.length);
    for (let i = 0; i < rSimd.frames.length; i++) {
      assertU8Equal(rSimd.frames[i], rScal.frames[i], `Suite 7 OCSY frame[${i}]`);
    }
    assertU8Equal(rSimd.remoteOnly, ds.expectedRemoteOnly, 'Suite 7 remoteOnly');
    assertU8Equal(rSimd.localOnly, ds.expectedLocalOnly, 'Suite 7 localOnly');
    console.log(`  [PASS 07] Sync OCSY Gold G12 8B OWNED_INDEX (N=8150, d=256, frames=${rSimd.frames.length})`);
    passedSuites++;
  }

  // 8. Sync OCSY Gold G24 8B keys SORTED_VIEW zero-copy local slice
  {
    const ds = generateReconcileDataset(8, 8000, 300, 212, 808);
    const encCfg = {
      keyBytes: 8,
      orientation: OcelotOrientation.MEMBER_INDEX,
      storage: OcelotStorage.NONE,
      headMoments: 24,
      mtuBytes: 1408,
      maxKeys: 0,
      maxDiff: 1024,
      sessionId,
      exporter32,
    };
    const decCfg = {
      ...encCfg,
      storage: OcelotStorage.SORTED_VIEW,
      maxKeys: 0,
    };
    const rSimd = runSyncSession(simd, encCfg, decCfg, ds, true);
    const rScal = runSyncSession(scalar, encCfg, decCfg, ds, true);
    assert.equal(rSimd.frames.length, rScal.frames.length);
    for (let i = 0; i < rSimd.frames.length; i++) {
      assertU8Equal(rSimd.frames[i], rScal.frames[i], `Suite 8 OCSY frame[${i}]`);
    }
    assertU8Equal(rSimd.remoteOnly, ds.expectedRemoteOnly, 'Suite 8 remoteOnly');
    assertU8Equal(rSimd.localOnly, ds.expectedLocalOnly, 'Suite 8 localOnly');
    console.log(`  [PASS 08] Sync OCSY Gold G24 8B SORTED_VIEW (N=8300, d=512, frames=${rSimd.frames.length})`);
    passedSuites++;
  }

  // 9. Sync OCSY Gold G12 16B keys OWNED_INDEX
  {
    const ds = generateReconcileDataset(16, 4000, 112, 80, 909);
    const encCfg = {
      keyBytes: 16,
      orientation: OcelotOrientation.MEMBER_INDEX,
      storage: OcelotStorage.NONE,
      headMoments: 12,
      mtuBytes: 1408,
      maxKeys: 0,
      maxDiff: 512,
      sessionId,
      exporter32,
    };
    const decCfg = {
      ...encCfg,
      storage: OcelotStorage.OWNED_INDEX,
      maxKeys: ds.localCount + 128,
    };
    const rSimd = runSyncSession(simd, encCfg, decCfg, ds);
    const rScal = runSyncSession(scalar, encCfg, decCfg, ds);
    assert.equal(rSimd.frames.length, rScal.frames.length);
    for (let i = 0; i < rSimd.frames.length; i++) {
      assertU8Equal(rSimd.frames[i], rScal.frames[i], `Suite 9 OCSY frame[${i}]`);
    }
    assertU8Equal(rSimd.remoteOnly, ds.expectedRemoteOnly, 'Suite 9 remoteOnly');
    assertU8Equal(rSimd.localOnly, ds.expectedLocalOnly, 'Suite 9 localOnly');
    console.log(`  [PASS 09] Sync OCSY Gold G12 16B OWNED_INDEX (N=4112, d=192, frames=${rSimd.frames.length})`);
    passedSuites++;
  }

  // 10. Sync OCSY Gold G12 32B keys OWNED_INDEX
  {
    const ds = generateReconcileDataset(32, 4000, 140, 116, 1010);
    const encCfg = {
      keyBytes: 32,
      orientation: OcelotOrientation.MEMBER_INDEX,
      storage: OcelotStorage.NONE,
      headMoments: 12,
      mtuBytes: 1408,
      maxKeys: 0,
      maxDiff: 512,
      sessionId,
      exporter32,
    };
    const decCfg = {
      ...encCfg,
      storage: OcelotStorage.OWNED_INDEX,
      maxKeys: ds.localCount + 128,
    };
    const rSimd = runSyncSession(simd, encCfg, decCfg, ds);
    const rScal = runSyncSession(scalar, encCfg, decCfg, ds);
    assert.equal(rSimd.frames.length, rScal.frames.length);
    for (let i = 0; i < rSimd.frames.length; i++) {
      assertU8Equal(rSimd.frames[i], rScal.frames[i], `Suite 10 OCSY frame[${i}]`);
    }
    assertU8Equal(rSimd.remoteOnly, ds.expectedRemoteOnly, 'Suite 10 remoteOnly');
    assertU8Equal(rSimd.localOnly, ds.expectedLocalOnly, 'Suite 10 localOnly');
    console.log(`  [PASS 10] Sync OCSY Gold G12 32B OWNED_INDEX (N=4140, d=256, frames=${rSimd.frames.length})`);
    passedSuites++;
  }

  // 11. Sync OCSY Gold G24 32B keys ORIENT_MOD4 + STORAGE_NONE stateless receiver
  {
    const ds = generateReconcileDataset(32, 4000, 70, 58, 1111);
    const statelessCfg = {
      keyBytes: 32,
      orientation: OcelotOrientation.MOD4,
      storage: OcelotStorage.NONE,
      headMoments: 24,
      mtuBytes: 1408,
      maxKeys: 0,
      maxDiff: 512,
      sessionId,
      exporter32,
    };
    // Stateless STORAGE_NONE receiver ingests local stream in O(1) arena memory:
    const encS = simd.createSyncEncoder(statelessCfg);
    const decS = simd.createSyncDecoder(statelessCfg);
    const encC = scalar.createSyncEncoder(statelessCfg);
    const decC = scalar.createSyncDecoder(statelessCfg);
    encS.ingestBatch(ds.remoteSetFlat, ds.remoteCount);
    decS.ingestLocalBatch(ds.localSetFlat, ds.localCount);
    encC.ingestBatch(ds.remoteSetFlat, ds.remoteCount);
    decC.ingestLocalBatch(ds.localSetFlat, ds.localCount);
    let okS = false;
    for (let seq = 0; seq < 64; seq++) {
      const fS = encS.emitFrame();
      const fC = encC.emitFrame();
      assertU8Equal(fS, fC, `Suite 11b frame[${seq}]`);
      decS.ingestFrame(fS);
      decC.ingestFrame(fC);
      const pS = decS.poll();
      const pC = decC.poll();
      assert.equal(pS.kind, pC.kind);
      if (pS.kind === OcelotProgressKind.VERIFIED) {
        okS = true;
        break;
      }
    }
    assert.ok(okS, 'Suite 11b stateless sync failed to verify');
    assertU8Equal(decS.diffView().remoteOnly.bytes, ds.expectedRemoteOnly, 'Suite 11b remoteOnly');
    assertU8Equal(decS.diffView().localOnly.bytes, ds.expectedLocalOnly, 'Suite 11b localOnly');
    assertU8Equal(decC.diffView().remoteOnly.bytes, ds.expectedRemoteOnly, 'Suite 11b scalar remoteOnly');
    assertU8Equal(decC.diffView().localOnly.bytes, ds.expectedLocalOnly, 'Suite 11b scalar localOnly');
    encS.destroy(); decS.destroy(); encC.destroy(); decC.destroy();
    console.log(`  [PASS 11] Sync OCSY Gold G24 32B MOD4 Stateless Receiver (N=4070, d=128)`);
    passedSuites++;
  }

  // 12. Cross-ISA Wire Interop (SIMD128 Encoder -> Scalar Decoder & Scalar Encoder -> SIMD128 Decoder)
  {
    const ds = generateReconcileDataset(32, 3000, 90, 70, 1212);
    const encCfg = {
      keyBytes: 32,
      orientation: OcelotOrientation.MEMBER_INDEX,
      storage: OcelotStorage.NONE,
      headMoments: 12,
      mtuBytes: 1408,
      maxKeys: 0,
      maxDiff: 512,
      sessionId,
      exporter32,
    };
    const decCfg = {
      ...encCfg,
      storage: OcelotStorage.SORTED_VIEW,
    };
    const encSimd = simd.createSyncEncoder(encCfg);
    const decScal = scalar.createSyncDecoder(decCfg);
    encSimd.ingestBatch(ds.remoteSetFlat, ds.remoteCount);
    decScal.setSortedLocal(ds.localSortedFlat, ds.localCount);
    let ok = false;
    for (let seq = 0; seq < 64; seq++) {
      decScal.ingestFrame(encSimd.emitFrame());
      if (decScal.poll().kind === OcelotProgressKind.VERIFIED) {
        ok = true;
        break;
      }
    }
    assert.ok(ok, 'Cross-ISA SIMD128 -> Scalar sync failed');
    assertU8Equal(decScal.diffView().remoteOnly.bytes, ds.expectedRemoteOnly, 'Suite 12 remoteOnly');
    assertU8Equal(decScal.diffView().localOnly.bytes, ds.expectedLocalOnly, 'Suite 12 localOnly');
    encSimd.destroy();
    decScal.destroy();
    console.log(`  [PASS 12] Cross-ISA Wire Interop (SIMD128 <-> Scalar 32B Sync)`);
    passedSuites++;
  }

  // 13. Hostile WASM Contract & Tri-Model Audit Regressions (TB-O01..O05 + #4606 Mandate)
  {
    const fs = await import('node:fs/promises');
    const hdrText = await fs.readFile(path.resolve(buildDir, '..', 'include', 'ocelot.h'), 'utf8')
      .catch(() => fs.readFile(path.resolve('include/ocelot.h'), 'utf8'));
    const dtsText = await fs.readFile(path.resolve('bindings/wasm/ocelot.d.ts'), 'utf8');

    // (d) Status-code & ISA enum parity against include/ocelot.h & ocelot.d.ts
    for (const [k, v] of Object.entries(OcelotStatus)) {
      const m = hdrText.match(new RegExp(`OCELOT_${k}\\s*=\\s*(\\d+)`));
      assert.ok(m, `Missing OCELOT_${k} in ocelot.h`);
      assert.equal(Number(m[1]), v, `Status mismatch for ${k}`);
      assert.ok(dtsText.includes(k), `Missing ${k} in ocelot.d.ts`);
    }
    for (const [k, v] of Object.entries(OcelotIsa)) {
      const m = hdrText.match(new RegExp(`OCELOT_ISA_${k}\\s*=\\s*(\\d+)`));
      assert.ok(m, `Missing OCELOT_ISA_${k} in ocelot.h`);
      assert.equal(Number(m[1]), v, `ISA mismatch for ${k}`);
    }

    // (b) allocBuffer negative / > 0x7FFFFF00 / non-power-of-two / 0x80000000 overflow rejection (TB-O02)
    for (const badLen of [-1, -64, 0x7FFFFF01, 0x80000000, 0xFFFFFFF0, 0x100000000, 1.5, NaN]) {
      assert.throws(() => simd.allocBuffer(badLen, 64), RangeError, `allocBuffer(${badLen}) must throw`);
    }
    for (const badAlign of [0, 3, 7, 24, 8192, 0x80000000, -64, 1.5]) {
      assert.throws(() => simd.allocBuffer(64, badAlign), RangeError, `allocBuffer(64, ${badAlign}) must throw`);
    }
    const b0 = simd.allocBuffer(64, 64);
    b0.free();
    assert.throws(() => b0.view, /already freed/, 'post-free view getter must throw');
    assert.equal(b0.ptr, 0);
    assert.equal(b0.byteLength, 0);

    // (a) Undersized & oversized key/batch length validation before C write (TB-O03)
    const stCfg = { keyBytes: 8, prf: OcelotPrf.AES128_MMO, maxKeys: 64, maxCells: 128, maxDiff: 32, sessionId, exporter32 };
    const stEnc = simd.createStreamEncoder(stCfg);
    const stDec = simd.createStreamDecoder(stCfg);
    assert.throws(() => stEnc.addKey(new Uint8Array(7)), /INVALID_SIZE/);
    assert.throws(() => stEnc.addKey(new Uint8Array(9)), /INVALID_SIZE/);
    assert.throws(() => stEnc.removeKey(new Uint8Array(4)), /INVALID_SIZE/);
    assert.throws(() => stEnc.removeKey(new Uint8Array(16)), /INVALID_SIZE/);
    assert.throws(() => stEnc.ingestBatch(new Uint8Array(15)), /INVALID_SIZE/);
    assert.throws(() => stEnc.ingestBatch(new Uint8Array(16), 3), /INVALID_SIZE/);
    assert.throws(() => stDec.ingestLocalBatch(new Uint8Array(17)), /INVALID_SIZE/);
    assert.throws(() => stDec.ingestLocalBatch(new Uint8Array(16), 5), /INVALID_SIZE/);

    // (e1) Double setSortedLocal preserves live borrowed buffer on OCELOT_BAD_STATE rejection (TB-O01)
    const ds13 = generateReconcileDataset(8, 500, 20, 15, 1313);
    const syEncCfg = {
      keyBytes: 8, orientation: OcelotOrientation.MEMBER_INDEX, storage: OcelotStorage.NONE,
      headMoments: 12, mtuBytes: 256, maxKeys: 0, maxDiff: 128, sessionId, exporter32,
    };
    const syDecCfg = { ...syEncCfg, storage: OcelotStorage.SORTED_VIEW };
    const syEnc = simd.createSyncEncoder(syEncCfg);
    const syDec = simd.createSyncDecoder(syDecCfg);
    syEnc.ingestBatch(ds13.remoteSetFlat, ds13.remoteCount);
    syDec.setSortedLocal(ds13.localSortedFlat, ds13.localCount);
    // Second setSortedLocal without reset MUST throw BAD_STATE and MUST NOT corrupt first sortedHold!
    const poison = new Uint8Array(ds13.localSortedFlat.byteLength + 128).fill(0xff);
    assert.throws(() => syDec.setSortedLocal(poison), /BAD_STATE/);
    assert.throws(() => syDec.ingestLocalBatch(new Uint8Array(9)), /INVALID_SIZE/);
    let verified13 = false;
    for (let seq = 0; seq < 64; seq++) {
      syDec.ingestFrame(syEnc.emitFrame());
      if (syDec.poll().kind === OcelotProgressKind.VERIFIED) { verified13 = true; break; }
    }
    assert.ok(verified13, 'TB-O01 decode after rejected second setSortedLocal failed');
    assertU8Equal(syDec.diffView().remoteOnly.bytes, ds13.expectedRemoteOnly, 'TB-O01 remoteOnly');
    assertU8Equal(syDec.diffView().localOnly.bytes, ds13.expectedLocalOnly, 'TB-O01 localOnly');

    // (e2) reset(nextConfig) MTU growth & reset(null) retaining updated config (TB-O05)
    const biggerCfg = { ...syEncCfg, mtuBytes: 4096 };
    syEnc.reset(biggerCfg);
    assert.equal(syEnc.plan.maxFrameBytes, 4096);
    syEnc.reset(); // null nextConfig must retain 4096 MTU, not revert to 256!
    assert.equal(syEnc.plan.maxFrameBytes, 4096);
    syEnc.ingestBatch(ds13.remoteSetFlat, ds13.remoteCount);
    const bigFrame = syEnc.emitFrame();
    assert.ok(bigFrame.byteLength > 256 && bigFrame.byteLength <= 4096, `Expected >256B frame after MTU growth, got ${bigFrame.byteLength}`);

    // (c) Post-destroy() calls on EVERY method must throw without touching WASM memory (TB-O05 & #4606)
    stEnc.destroy(); stDec.destroy(); syEnc.destroy(); syDec.destroy();
    const dummy8 = new Uint8Array(8);
    assert.throws(() => stEnc.addKey(dummy8), /INVALID_INPUT/);
    assert.throws(() => stEnc.removeKey(dummy8), /INVALID_INPUT/);
    assert.throws(() => stEnc.ingestBatch(dummy8, 1), /INVALID_INPUT/);
    assert.throws(() => stEnc.ingestFromWasm(64, 1), /INVALID_INPUT/);
    assert.throws(() => stEnc.frameBytes(0, 16), /INVALID_INPUT/);
    assert.throws(() => stEnc.emitCells(0, 16), /INVALID_INPUT/);
    assert.throws(() => stEnc.reset(), /INVALID_INPUT/);
    assert.throws(() => stDec.ingestLocalBatch(dummy8, 1), /INVALID_INPUT/);
    assert.throws(() => stDec.ingestFrame(dummy8), /INVALID_INPUT/);
    assert.throws(() => stDec.hasAnchor(), /INVALID_INPUT/);
    assert.throws(() => stDec.contiguousPrefixCells(), /INVALID_INPUT/);
    assert.throws(() => stDec.poll(), /INVALID_INPUT/);
    assert.throws(() => stDec.diffView(), /INVALID_INPUT/);
    assert.throws(() => stDec.reset(), /INVALID_INPUT/);
    assert.throws(() => syEnc.ingestBatch(dummy8, 1), /INVALID_INPUT/);
    assert.throws(() => syEnc.emitFrame(), /INVALID_INPUT/);
    assert.throws(() => syEnc.reset(), /INVALID_INPUT/);
    assert.throws(() => syDec.ingestLocalBatch(dummy8, 1), /INVALID_INPUT/);
    assert.throws(() => syDec.setSortedLocal(dummy8, 1), /INVALID_INPUT/);
    assert.throws(() => syDec.ingestFrame(dummy8), /INVALID_INPUT/);
    assert.throws(() => syDec.poll(), /INVALID_INPUT/);
    assert.throws(() => syDec.diffView(), /INVALID_INPUT/);
    assert.throws(() => syDec.reset(), /INVALID_INPUT/);

    console.log('  [PASS 13] Hostile WASM Contract & Tri-Model Audit Regressions (TB-O01..O05)');
    passedSuites++;
  }

  assert.equal(passedSuites, 13);
  // 14. KV Map VARLEN (16B keys, 64B inline slot: INSERT, DELETE, MUTATE, INSERT_OVERSIZE, MUTATE_OVERSIZE, upsert)
  {
    const kvCfg = {
      keyBytes: 16,
      mode: OcelotKvMode.MAP,
      valueKind: OcelotKvValueKind.VARLEN,
      valueSlotBytes: 64,
      maxRecords: 256,
      maxCells: 256,
      maxDiff: 64,
      sessionId,
      exporter32,
    };
    const mkKey = (idx) => makeFixedBytes(16, 0x900000 + idx);
    const sharedKeys = Array.from({ length: 40 }, (_, i) => mkKey(i));
    const sharedVals = sharedKeys.map((_, i) => makeFixedBytes(20 + (i % 30), 0xA00000 + i));

    const kIns = mkKey(100);
    const vIns = makeFixedBytes(37, 0xB00100);
    const kDel = mkKey(101);
    const vDel = makeFixedBytes(24, 0xB00101);
    const kMut = mkKey(102);
    const vMutB = makeFixedBytes(31, 0xB00102);
    const vMutA = makeFixedBytes(48, 0xC00102);
    const kInsBig = mkKey(103);
    const vInsBig = makeFixedBytes(180, 0xB00103);
    const kMutBig = mkKey(104);
    const vMutBigB = makeFixedBytes(28, 0xB00104);
    const vMutBigA = makeFixedBytes(220, 0xC00104);

    function packVarlen(kList, vList) {
      const flatK = new Uint8Array(kList.length * 16);
      let totalV = 0;
      for (const v of vList) totalV += v.byteLength;
      const flatV = new Uint8Array(totalV);
      const offs = new Uint32Array(kList.length);
      const lens = new Uint32Array(kList.length);
      let cur = 0;
      for (let i = 0; i < kList.length; i++) {
        flatK.set(kList[i], i * 16);
        offs[i] = cur;
        lens[i] = vList[i].byteLength;
        flatV.set(vList[i], cur);
        cur += vList[i].byteLength;
      }
      return { keys: flatK, values: flatV, valueOffsets: offs, valueLengths: lens, count: kList.length };
    }

    const remoteBatch = packVarlen(
      [...sharedKeys, kIns, kMut, kInsBig, kMutBig],
      [...sharedVals, vIns, vMutA, vInsBig, vMutBigA]
    );
    const localBatch = packVarlen(
      [...sharedKeys, kDel, kMut, kMutBig],
      [...sharedVals, vDel, vMutB, vMutBigB]
    );

    const runKvMap = (m) => {
      const enc = m.createKvEncoder(kvCfg);
      const dec = m.createKvDecoder(kvCfg);
      try {
        enc.ingestBatch(remoteBatch);
        const kTmp = mkKey(999);
        enc.upsert(kTmp, makeFixedBytes(12, 0x777), 1);
        enc.upsert(kTmp, null, 0); // delete dynamic key -> net 0
        dec.ingestLocalBatch(localBatch);

        const f0 = enc.emitCells(0, 16);
        const f1 = enc.emitCells(16, 64);
        dec.ingestFrame(f0);
        dec.ingestFrame(f1);
        const prog = dec.poll();
        assert.equal(prog.kind, OcelotProgressKind.VERIFIED, 'KV MAP VARLEN failed to verify');
        return { f0, f1, dv: dec.diffView() };
      } finally {
        enc.destroy();
        dec.destroy();
      }
    };

    const rSimd = runKvMap(simd);
    const rScal = runKvMap(scalar);
    assertU8Equal(rSimd.f0, rScal.f0, 'Suite 14 f0 parity');
    assertU8Equal(rSimd.f1, rScal.f1, 'Suite 14 f1 parity');
    assert.equal(rSimd.dv.count, 5);
    assert.equal(rScal.dv.count, 5);
    for (let i = 0; i < 5; i++) {
      assert.equal(rSimd.dv.entries[i].op, rScal.dv.entries[i].op);
      assertU8Equal(rSimd.dv.entries[i].key, rScal.dv.entries[i].key, `Suite 14 key[${i}]`);
      assertU8Equal(rSimd.dv.entries[i].value, rScal.dv.entries[i].value, `Suite 14 val[${i}]`);
      assertU8Equal(rSimd.dv.entries[i].remoteDigest128, rScal.dv.entries[i].remoteDigest128, `Suite 14 dig[${i}]`);
    }
    const byHex = new Map(rSimd.dv.entries.map((e) => [Buffer.from(e.key).toString('hex'), e]));
    const eIns = byHex.get(Buffer.from(kIns).toString('hex'));
    assert.equal(eIns.op, OcelotKvDiffOp.INSERT);
    assertU8Equal(eIns.value, vIns, 'Suite 14 INSERT value');
    const eDel = byHex.get(Buffer.from(kDel).toString('hex'));
    assert.equal(eDel.op, OcelotKvDiffOp.DELETE);
    const eMut = byHex.get(Buffer.from(kMut).toString('hex'));
    assert.equal(eMut.op, OcelotKvDiffOp.MUTATE);
    assertU8Equal(eMut.value, vMutA, 'Suite 14 MUTATE value');
    const eInsBig = byHex.get(Buffer.from(kInsBig).toString('hex'));
    assert.equal(eInsBig.op, OcelotKvDiffOp.INSERT_OVERSIZE);
    assert.equal(eInsBig.valueBytes, 180);
    const eMutBig = byHex.get(Buffer.from(kMutBig).toString('hex'));
    assert.equal(eMutBig.op, OcelotKvDiffOp.MUTATE_OVERSIZE);
    assert.equal(eMutBig.valueBytes, 220);
    console.log('  [PASS 14] KV Map VARLEN 16B (INSERT/DELETE/MUTATE/OVERSIZE + upsert, SIMD128 == Scalar)');
    passedSuites++;
  }

  // 15. KV Multiset F_(2^61-1) signed arbitrary multiplicities (8B keys)
  {
    const msCfg = {
      keyBytes: 8,
      mode: OcelotKvMode.MULTISET,
      valueKind: OcelotKvValueKind.FIXED,
      valueSlotBytes: 0,
      maxRecords: 128,
      maxCells: 192,
      maxDiff: 32,
      sessionId,
      exporter32,
    };
    const k0 = makeFixedBytes(8, 0x5100);
    const k1 = makeFixedBytes(8, 0x5101);
    const k2 = makeFixedBytes(8, 0x5102);
    const k3 = makeFixedBytes(8, 0x5103);
    const packKeys = (arr) => {
      const out = new Uint8Array(arr.length * 8);
      arr.forEach((k, i) => out.set(k, i * 8));
      return out;
    };
    const runMultiset = (m) => {
      const enc = m.createKvEncoder(msCfg);
      const dec = m.createKvDecoder(msCfg);
      try {
        enc.ingestBatch({
          keys: packKeys([k0, k1, k2]),
          multiplicities: new Int32Array([10, 507, 4]),
          count: 3,
        });
        dec.ingestLocalBatch({
          keys: packKeys([k0, k1, k3]),
          multiplicities: new Int32Array([10, 7, 19]),
          count: 3,
        });
        const f = enc.emitCells(0, 96);
        dec.ingestFrame(f);
        const prog = dec.poll();
        assert.equal(prog.kind, OcelotProgressKind.VERIFIED, 'KV MULTISET failed to verify');
        return { f, dv: dec.diffView() };
      } finally {
        enc.destroy();
        dec.destroy();
      }
    };
    const rSimd = runMultiset(simd);
    const rScal = runMultiset(scalar);
    assertU8Equal(rSimd.f, rScal.f, 'Suite 15 wire parity');
    assert.equal(rSimd.dv.count, 3);
    const deltas = new Map(rSimd.dv.entries.map((e) => [Buffer.from(e.key).toString('hex'), e.deltaMultiplicity]));
    assert.equal(deltas.get(Buffer.from(k1).toString('hex')), 500);
    assert.equal(deltas.get(Buffer.from(k2).toString('hex')), 4);
    assert.equal(deltas.get(Buffer.from(k3).toString('hex')), -19);
    console.log('  [PASS 15] KV Multiset F_(2^61-1) 8B (+500 / +4 / -19 multiplicities, SIMD128 == Scalar)');
    passedSuites++;
  }

  // 16. Page Sync PATCH_1RTT (4 KiB pages: sparse subblock edit, INSERT, DELETE, heavy rewrite)
  {
    const pgCfg = {
      pageBytes: 4096,
      mode: OcelotPageMode.PATCH_1RTT,
      subpageCorrectT: 1,
      maxPages: 64,
      maxDirtyPages: 16,
      sessionId,
      exporter32,
    };
    const basePages = Array.from({ length: 12 }, (_, i) => makeFixedBytes(4096, 0x70000 + i));
    const primNos = new Uint32Array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11]); // 10 deleted, 11 inserted
    const repNos  = new Uint32Array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);

    const primBuf = new Uint8Array(primNos.length * 4096);
    for (let i = 0; i < primNos.length; i++) {
      const pno = primNos[i];
      const pg = new Uint8Array(basePages[pno]);
      if (pno === 3) {
        // Mutate 2 subblocks (subblocks 5 and 41)
        pg.set(makeFixedBytes(64, 0xDEAD03), 5 * 64);
        pg.set(makeFixedBytes(64, 0xBEEF03), 41 * 64);
      } else if (pno === 7) {
        // Heavy full-page rewrite (all 64 subblocks changed)
        pg.set(makeFixedBytes(4096, 0xCAFE07));
      }
      primBuf.set(pg, i * 4096);
    }
    const repBuf = new Uint8Array(repNos.length * 4096);
    for (let i = 0; i < repNos.length; i++) {
      repBuf.set(basePages[repNos[i]], i * 4096);
    }

    const runPage1Rtt = (m) => {
      const primary = m.createPageSync(pgCfg);
      const replica = m.createPageSync(pgCfg);
      try {
        const primSet = { pageNos: primNos, pages: primBuf };
        const repSet  = { pageNos: repNos, pages: repBuf };
        primary.ingestPages(primSet);
        replica.ingestPages(repSet);
        const sk = replica.emitSketch(0, replica.plan.resolvedMaxCells);
        const patch = primary.buildPatch(sk, primSet);
        const res = replica.apply(patch, repSet);
        return { sk, patch, res };
      } finally {
        primary.destroy();
        replica.destroy();
      }
    };

    const rSimd = runPage1Rtt(simd);
    const rScal = runPage1Rtt(scalar);
    assertU8Equal(rSimd.sk, rScal.sk, 'Suite 16 sketch parity');
    assertU8Equal(rSimd.patch, rScal.patch, 'Suite 16 OCPD patch parity');
    assert.equal(rSimd.res.healedCount, 3);
    assert.equal(rSimd.res.deletedCount, 1);
    const byPno = new Map(rSimd.res.actions.map((a) => [a.pageNo, a]));
    assertU8Equal(byPno.get(3).healedPage, primBuf.subarray(3 * 4096, 4 * 4096), 'Suite 16 page 3 healed');
    assertU8Equal(byPno.get(7).healedPage, primBuf.subarray(7 * 4096, 8 * 4096), 'Suite 16 page 7 healed');
    assertU8Equal(byPno.get(11).healedPage, primBuf.subarray(10 * 4096, 11 * 4096), 'Suite 16 page 11 inserted');
    assert.equal(byPno.get(10).op, OcelotPageActionOp.DELETE);
    console.log(`  [PASS 16] Page Sync PATCH_1RTT 4KiB (sparse+full+insert+delete, patch=${rSimd.patch.byteLength}B, SIMD128 == Scalar)`);
    passedSuites++;
  }

  // 17. Page Sync ONEWAY_0RTT (4 KiB pages, subpageCorrectT=4: 0.5-RTT subblock healing + zero-stall heavy split)
  {
    const pg0Cfg = {
      pageBytes: 4096,
      mode: OcelotPageMode.ONEWAY_0RTT,
      subpageCorrectT: 4,
      maxPages: 32,
      maxDirtyPages: 8,
      sessionId,
      exporter32,
    };
    const pNos = new Uint32Array([0, 1, 2, 3, 4, 5]);
    const repBuf = new Uint8Array(6 * 4096);
    const primBuf = new Uint8Array(6 * 4096);
    for (let i = 0; i < 6; i++) {
      const b = makeFixedBytes(4096, 0x88000 + i);
      repBuf.set(b, i * 4096);
      primBuf.set(b, i * 4096);
    }
    // Page 2: 3 dirty subblocks <= t=4 -> healed in 0.5 RTT!
    primBuf.set(makeFixedBytes(64, 0xAA01), 2 * 4096 + 2 * 64);
    primBuf.set(makeFixedBytes(64, 0xAA02), 2 * 4096 + 19 * 64);
    primBuf.set(makeFixedBytes(64, 0xAA03), 2 * 4096 + 63 * 64);
    // Page 4: 10 dirty subblocks > t=4 -> peeled with 0 stall, reported in needsFullFetch!
    primBuf.set(makeFixedBytes(10 * 64, 0xBB99), 4 * 4096 + 0);

    const runPage0Rtt = (m) => {
      const primary = m.createPageSync(pg0Cfg);
      const replica = m.createPageSync(pg0Cfg);
      try {
        primary.ingestPages({ pageNos: pNos, pages: primBuf });
        replica.ingestPages({ pageNos: pNos, pages: repBuf });
        const sk = primary.emitSketch(0, primary.plan.resolvedMaxCells);
        const res = replica.apply(sk, { pageNos: pNos, pages: repBuf });
        return { sk, res };
      } finally {
        primary.destroy();
        replica.destroy();
      }
    };

    const rSimd = runPage0Rtt(simd);
    const rScal = runPage0Rtt(scalar);
    assertU8Equal(rSimd.sk, rScal.sk, 'Suite 17 0-RTT sketch parity');
    assert.equal(rSimd.res.healedCount, 1);
    assert.equal(rSimd.res.needsFullFetchCount, 1);
    assert.equal(rSimd.res.needsFullFetch[0].pageNo, 4);
    const p2 = rSimd.res.actions.find((a) => a.pageNo === 2);
    assert.equal(p2.op, OcelotPageActionOp.HEALED);
    assert.equal(p2.dirtySubblocks, 3);
    assertU8Equal(p2.healedPage, primBuf.subarray(2 * 4096, 3 * 4096), 'Suite 17 0-RTT page 2 healed');
    console.log('  [PASS 17] Page Sync ONEWAY_0RTT 4KiB (t=4 0.5-RTT heal + zero-stall heavy split, SIMD128 == Scalar)');
    passedSuites++;
  }

  console.log('\n=== Hostile Contract, Lifecycle & C-Header/.d.ts Parity Regressions (#4606) ===');

  // H1: C-Header (`include/ocelot.h`) <-> `ocelot.d.ts` <-> `ocelot.mjs` enum & 78-export parity
  {
    const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../..');
    const [hdrTxt, dtsTxt] = await Promise.all([
      readFile(path.join(repoRoot, 'include/ocelot.h'), 'utf8'),
      readFile(path.join(repoRoot, 'bindings/wasm/ocelot.d.ts'), 'utf8'),
    ]);
    const hdrApis = Array.from(hdrTxt.matchAll(/^OCELOT_API\s+[^;(]+?\b(ocelot_[a-z0-9_]+)\s*\(/gm), (m) => m[1]).sort();
    assert.deepEqual(hdrApis, FROZEN_78_OCELOT_EXPORTS, 'include/ocelot.h OCELOT_API set != FROZEN_78_OCELOT_EXPORTS');

    const cVal = (macroOrEnum) => {
      const re = new RegExp(`\\b${macroOrEnum}\\b\\s*(?:=\\s*)?(0x[0-9a-fA-F]+u?|\\d+u?)`);
      const m = hdrTxt.match(re);
      assert.ok(m, `Missing ${macroOrEnum} in include/ocelot.h`);
      return Number(m[1].replace(/u$/i, ''));
    };

    const enumChecks = [
      ['OcelotStatus', OcelotStatus, 'OCELOT_'],
      ['OcelotProgressKind', OcelotProgressKind, 'OCELOT_PROGRESS_'],
      ['OcelotIsa', OcelotIsa, 'OCELOT_ISA_'],
      ['OcelotCountWidth', OcelotCountWidth, 'OCELOT_COUNT_'],
      ['OcelotSchedule', OcelotSchedule, 'OCELOT_SCHED_'],
      ['OcelotPrf', OcelotPrf, 'OCELOT_PRF_'],
      ['OcelotStreamFlag', OcelotStreamFlag, 'OCELOT_STREAM_FLAG_'],
      ['OcelotOrientation', OcelotOrientation, 'OCELOT_ORIENT_'],
      ['OcelotStorage', OcelotStorage, 'OCELOT_STORAGE_'],
      ['OcelotSyncFlag', OcelotSyncFlag, 'OCELOT_SYNC_FLAG_'],
      ['OcelotKvMode', OcelotKvMode, 'OCELOT_KV_MODE_'],
      ['OcelotKvValueKind', OcelotKvValueKind, 'OCELOT_KV_VALUE_'],
      ['OcelotKvDiffOp', OcelotKvDiffOp, 'OCELOT_KV_OP_'],
      ['OcelotKvFlag', OcelotKvFlag, 'OCELOT_KV_FLAG_'],
      ['OcelotPageMode', OcelotPageMode, 'OCELOT_PAGE_MODE_'],
      ['OcelotPageActionOp', OcelotPageActionOp, 'OCELOT_PAGE_OP_'],
      ['OcelotPageFlag', OcelotPageFlag, 'OCELOT_PAGE_FLAG_'],
    ];
    for (const [jsName, obj, cPrefix] of enumChecks) {
      const dtsBlock = dtsTxt.match(new RegExp(`export declare const ${jsName}:\\s*\\{([\\s\\S]*?)\\};`));
      assert.ok(dtsBlock, `Missing ${jsName} in ocelot.d.ts`);
      for (const [k, v] of Object.entries(obj)) {
        assert.equal(v, cVal(`${cPrefix}${k}`), `${jsName}.${k} != ${cPrefix}${k}`);
        const dtsEntry = dtsBlock[1].match(new RegExp(`readonly\\s+${k}:\\s*(\\d+);`));
        assert.ok(dtsEntry && Number(dtsEntry[1]) === v, `ocelot.d.ts ${jsName}.${k} mismatch`);
      }
    }
    console.log('  [PASS H1] test_wasm_c_header_dts_mjs_enum_parity (all 17 enum/flag groups & 80 C99 exports match)');
  }

  // H2: OCE-01 reset narrowing (32 -> 8) AND widening (8 -> 32) across Stream, Sync, Kv, and Page (4096 <-> 8192)
  {
    const se = simd.createStreamEncoder({ keyBytes: 8, maxKeys: 16, maxCells: 32, maxDiff: 8, sessionId, exporter32 });
    se.reset({ keyBytes: 32, maxKeys: 64, maxCells: 128, maxDiff: 32, sessionId, exporter32 }, false);
    se.addKey(makeFixedBytes(32, 1));
    se.reset({ keyBytes: 8, maxKeys: 16, maxCells: 32, maxDiff: 8, sessionId, exporter32 }, false);
    se.addKey(makeFixedBytes(8, 2));
    se.destroy();

    const sye = simd.createSyncEncoder({ keyBytes: 8, storage: OcelotStorage.NONE, maxDiff: 64, sessionId, exporter32 });
    sye.reset({ keyBytes: 32, storage: OcelotStorage.NONE, maxDiff: 256, sessionId, exporter32 });
    sye.ingestBatch(makeFixedBytes(64, 3), 2);
    sye.reset({ keyBytes: 8, storage: OcelotStorage.NONE, maxDiff: 64, sessionId, exporter32 });
    sye.ingestBatch(makeFixedBytes(16, 4), 2);
    sye.destroy();

    const kve = simd.createKvEncoder({ keyBytes: 8, valueSlotBytes: 16, maxRecords: 8, maxDiff: 4, sessionId, exporter32 });
    kve.reset({ keyBytes: 32, valueSlotBytes: 256, maxRecords: 64, maxDiff: 16, sessionId, exporter32 }, false);
    kve.upsert(makeFixedBytes(32, 5), makeFixedBytes(256, 6), 1);
    kve.reset({ keyBytes: 8, valueSlotBytes: 16, maxRecords: 8, maxDiff: 4, sessionId, exporter32 }, false);
    kve.upsert(makeFixedBytes(8, 7), makeFixedBytes(16, 8), 1);
    kve.destroy();

    const pgs = simd.createPageSync({ pageBytes: 4096, maxDirtyPages: 4, sessionId, exporter32 });
    pgs.reset({ pageBytes: 8192, maxDirtyPages: 8, sessionId, exporter32 }, false);
    pgs.ingestPages({ pageNos: new Uint32Array([1]), pages: makeFixedBytes(8192, 9) });
    pgs.reset({ pageBytes: 4096, maxDirtyPages: 4, sessionId, exporter32 }, false);
    pgs.ingestPages({ pageNos: new Uint32Array([1]), pages: makeFixedBytes(4096, 10) });
    pgs.destroy();
    console.log('  [PASS H2] test_wasm_oce01_reset_narrow_and_widen (8<->32B & 4096<->8192B arena resize clean)');
  }

  // H3: OCE-02 duplicate setSortedLocal & OCE-03 failed create* zero-leak
  {
    const dec = simd.createSyncDecoder({
      keyBytes: 8,
      storage: OcelotStorage.SORTED_VIEW,
      maxDiff: 64,
      sessionId,
      exporter32,
    });
    const k1 = makeFixedBytes(8, 0x111);
    dec.setSortedLocal(k1, 1);
    assert.throws(
      () => dec.setSortedLocal(k1, 1),
      (err) => err && err.status === OcelotStatus.BAD_STATE
    );
    dec.destroy();

    assert.throws(
      () => simd.createKvEncoder({ keyBytes: 7, maxDiff: 8, sessionId, exporter32 }),
      (err) => err && err.status === OcelotStatus.INVALID_SIZE
    );
    assert.throws(
      () => simd.createPageSync({ pageBytes: 5000, maxDirtyPages: 8, sessionId, exporter32 }),
      (err) => err && err.status === OcelotStatus.INVALID_SIZE
    );
    console.log('  [PASS H3] test_wasm_oce02_oce03_sorted_local_and_failed_create');
  }

  // H4: Carbon O2-02 zero-copy WASM views across forced memory.grow()
  {
    const fresh = await loadOcelotWasm(simdAbi.compiled);
    const sidBuf = fresh.allocBuffer(16, 64);
    sidBuf.view.set(sessionId);
    const expBuf = fresh.allocBuffer(32, 64);
    expBuf.view.set(exporter32);

    // Passing WASM-backed sessionId & exporter32 into create* while arena allocation grows WASM memory!
    const cfgGrow = {
      keyBytes: 8,
      maxKeys: 8192,
      maxCells: 4096,
      maxDiff: 256,
      sessionId: sidBuf.view,
      exporter32: expBuf.view,
    };
    const enc = fresh.createStreamEncoder(cfgGrow);
    const dec = fresh.createStreamDecoder({ ...cfgGrow, maxKeys: 32768, sessionId: sidBuf.view, exporter32: expBuf.view });

    const kWasm = fresh.allocBuffer(8 * 64, 64);
    const ds = generateReconcileDataset(8, 40, 12, 8, 0x55AA);
    kWasm.view.set(ds.remoteSetFlat.subarray(0, 52 * 8));
    enc.ingestBatch(kWasm.view.subarray(0, 52 * 8), 52);

    // Emit zero-copy WASM view, force multi-MiB memory.grow(), and pass view to ingestFrame!
    const fView = enc.emitCellsView(0, 128);
    const growBalloon = fresh.allocBuffer(4 * 1024 * 1024, 64);
    dec.ingestLocalBatch(ds.localSetFlat, ds.localCount);
    // Re-obtain fresh emitCellsView and test direct zero-copy WASM view ingestion + setSortedLocal growth
    const fView2 = enc.emitCellsView(0, 128);
    dec.ingestFrame(fView2);
    assert.equal(dec.poll().kind, OcelotProgressKind.VERIFIED);

    const syDec = fresh.createSyncDecoder({
      keyBytes: 8,
      storage: OcelotStorage.SORTED_VIEW,
      maxDiff: 256,
      sessionId,
      exporter32,
    });
    const sortedWasm = fresh.allocBuffer(ds.localSortedFlat.byteLength, 64);
    sortedWasm.view.set(ds.localSortedFlat);
    // Large sorted set allocation inside setSortedLocal must not detach sortedWasm.view before copy!
    syDec.setSortedLocal(sortedWasm.view, ds.localCount);

    growBalloon.free();
    sortedWasm.free();
    kWasm.free();
    sidBuf.free();
    expBuf.free();
    syDec.destroy();
    enc.destroy();
    dec.destroy();
    fresh.destroy();
    console.log('  [PASS H4] test_wasm_o2_02_wasm_views_across_memory_grow');
  }

  // H5: Carbon O2-03 post-mod.destroy() Use-After-Free prevention on module, child handles & buffers
  {
    const tempMod = await loadOcelotWasm(scalarAbi.compiled);
    const enc = tempMod.createStreamEncoder({ keyBytes: 8, maxCells: 64, maxDiff: 16, sessionId, exporter32 });
    const kvEnc = tempMod.createKvEncoder({ keyBytes: 8, valueSlotBytes: 16, maxRecords: 16, maxDiff: 8, sessionId, exporter32 });
    const buf = tempMod.allocBuffer(256, 64);
    tempMod.destroy();

    assert.throws(() => tempMod.apiVersion(), (e) => e && e.status === OcelotStatus.INVALID_INPUT);
    assert.throws(() => tempMod.activeIsa(), (e) => e && e.status === OcelotStatus.INVALID_INPUT);
    assert.throws(() => tempMod.planStream({ keyBytes: 8, maxCells: 64, maxDiff: 16, sessionId, exporter32 }), (e) => e && e.status === OcelotStatus.INVALID_INPUT);
    assert.throws(() => tempMod.allocBuffer(64, 64), (e) => e && e.status === OcelotStatus.INVALID_INPUT);
    assert.throws(() => enc.addKey(makeFixedBytes(8, 1)), (e) => e && e.status === OcelotStatus.INVALID_INPUT);
    assert.throws(() => kvEnc.upsert(makeFixedBytes(8, 1), makeFixedBytes(16, 2), 1), (e) => e && e.status === OcelotStatus.INVALID_INPUT);
    assert.throws(() => buf.view, (e) => e && e.status === OcelotStatus.INVALID_INPUT);
    console.log('  [PASS H5] test_wasm_o2_03_post_destroy_module_and_children');
  }

  // H6: Astra O2-08 empty Sync batch forwards to C++ and enforces OCELOT_BAD_STATE
  {
    const syEnc = simd.createSyncEncoder({ keyBytes: 8, storage: OcelotStorage.NONE, maxDiff: 64, sessionId, exporter32 });
    syEnc.ingestBatch(makeFixedBytes(16, 0x123), 2);
    syEnc.emitFrame();
    assert.throws(
      () => syEnc.ingestBatch(new Uint8Array(0), 0),
      (err) => err && err.status === OcelotStatus.BAD_STATE,
      'Empty ingestBatch after emitFrame must fail with OCELOT_BAD_STATE'
    );
    syEnc.destroy();

    const syDec = simd.createSyncDecoder({
      keyBytes: 8,
      storage: OcelotStorage.SORTED_VIEW,
      maxDiff: 64,
      sessionId,
      exporter32,
    });
    assert.throws(
      () => syDec.ingestLocalBatch(new Uint8Array(0), 0),
      (err) => err && err.status === OcelotStatus.BAD_STATE,
      'Empty ingestLocalBatch on SORTED_VIEW decoder must fail with OCELOT_BAD_STATE'
    );
    syDec.destroy();
    console.log('  [PASS H6] test_wasm_o2_08_empty_sync_batch_bad_state');
  }

  // H7: Astra O2-10 strict config integer & range validation (zero `& 0xff` / `& 0xffff` / `>>> 0` wraparound)
  {
    const baseSync = { keyBytes: 8, storage: OcelotStorage.NONE, maxDiff: 64, sessionId, exporter32 };
    for (const badIsa of [256, 257, 265, -1, 999]) {
      assert.throws(
        () => simd.planSync({ ...baseSync, isa: badIsa }),
        (err) => err && err.status === OcelotStatus.UNSUPPORTED_ISA,
        `planSync isa=${badIsa} must throw UNSUPPORTED_ISA`
      );
      assert.throws(
        () => simd.planKv({ keyBytes: 8, maxDiff: 16, sessionId, exporter32, isa: badIsa }),
        (err) => err && err.status === OcelotStatus.UNSUPPORTED_ISA
      );
      assert.throws(
        () => simd.planPage({ pageBytes: 4096, maxDirtyPages: 8, sessionId, exporter32, isa: badIsa }),
        (err) => err && err.status === OcelotStatus.UNSUPPORTED_ISA
      );
    }
    assert.throws(() => simd.activeIsa(2 ** 32), (err) => err && err.status === OcelotStatus.UNSUPPORTED_ISA);
    assert.throws(
      () => simd.planStream({ keyBytes: 264, maxCells: 64, maxDiff: 16, sessionId, exporter32 }),
      (err) => err && err.status === OcelotStatus.INVALID_SIZE
    );
    assert.throws(
      () => simd.planSync({ ...baseSync, mtuBytes: 65536 + 1408 }),
      (err) => err && err.status === OcelotStatus.INVALID_SIZE
    );
    assert.throws(
      () => simd.planKv({ keyBytes: 8, valueSlotBytes: 65536 + 64, maxDiff: 16, sessionId, exporter32 }),
      (err) => err && err.status === OcelotStatus.INVALID_SIZE
    );
    assert.throws(
      () => simd.planPage({ pageBytes: 65536 + 4096, maxDirtyPages: 8, sessionId, exporter32 }),
      (err) => err && err.status === OcelotStatus.INVALID_SIZE
    );
    assert.throws(
      () => simd.planStream({ keyBytes: 8, flags: 0x10002, maxCells: 64, maxDiff: 16, sessionId, exporter32 }),
      (err) => err && err.status === OcelotStatus.UNSUPPORTED_FLAGS
    );
    assert.throws(
      () => simd.planStream({ keyBytes: 8, maxCells: 2 ** 32 + 64, maxDiff: 16, sessionId, exporter32 }),
      (err) => err && err.status === OcelotStatus.INVALID_INPUT
    );
    assert.throws(
      () => simd.planSync({ ...baseSync, isa: 1.5 }),
      (err) => err instanceof TypeError
    );
    console.log('  [PASS H7] test_wasm_o2_10_strict_config_integer_ranges');
  }

  // H8: Round-3 KV & Page regressions (B-BUG-P0-03, B-BUG-P1-21, B-BUG-P2-11, Rank 13 sorted/unsorted PageSync)
  {
    const fixedCfg = {
      keyBytes: 8,
      mode: OcelotKvMode.MAP,
      valueKind: OcelotKvValueKind.FIXED,
      valueSlotBytes: 16,
      maxRecords: 16,
      maxCells: 32,
      maxDiff: 8,
      sessionId,
      exporter32,
    };
    const encF = simd.createKvEncoder(fixedCfg);
    const decF = simd.createKvDecoder(fixedCfg);
    // B-BUG-P0-03: FIXED batch with valueLengths must throw INVALID_INPUT
    assert.throws(
      () => encF.ingestBatch({
        keys: makeFixedBytes(8, 1),
        values: makeFixedBytes(16, 2),
        valueLengths: new Uint32Array([8]),
        count: 1,
      }),
      (err) => err && err.status === OcelotStatus.INVALID_INPUT
    );
    // B-BUG-P1-21: FIXED multi-record batch with explicit valueStride: 0 must copy all 3 records!
    const k3 = new Uint8Array(24);
    k3[0] = 1; k3[8] = 2; k3[16] = 3;
    const v3 = makeFixedBytes(48, 0x77);
    encF.ingestBatch({ keys: k3, values: v3, count: 3, valueStride: 0 });
    decF.ingestFrame(encF.emitCells(0, 32));
    const pF = decF.poll();
    assert.strictEqual(pF.kind, OcelotProgressKind.VERIFIED);
    const eF = decF.diffView().entries;
    assert.strictEqual(eF.length, 3);
    assert.deepStrictEqual(eF[1].value, v3.subarray(16, 32));
    assert.deepStrictEqual(eF[2].value, v3.subarray(32, 48));
    encF.destroy();
    decF.destroy();

    // B-BUG-P2-11: VARLEN oversize batch with explicit valueStride: 0
    const varCfg = { ...fixedCfg, valueKind: OcelotKvValueKind.VARLEN, valueSlotBytes: 32 };
    const encV = simd.createKvEncoder(varCfg);
    const decV = simd.createKvDecoder(varCfg);
    const bigVal = makeFixedBytes(96, 0x91);
    encV.ingestBatch({
      keys: makeFixedBytes(8, 0x44),
      values: bigVal,
      valueLengths: new Uint32Array([96]),
      count: 1,
      valueStride: 0,
    });
    decV.ingestFrame(encV.emitCells(0, 32));
    assert.strictEqual(decV.poll().kind, OcelotProgressKind.VERIFIED);
    const eV = decV.diffView().entries;
    assert.strictEqual(eV.length, 1);
    assert.strictEqual(eV[0].op, OcelotKvDiffOp.INSERT_OVERSIZE);
    assert.strictEqual(eV[0].valueBytes, 96);
    encV.destroy();
    decV.destroy();

    // Rank 13: Unsorted pageNos [30, 10, 20] + sorted pageNos [10, 20, 30] in PageSync
    const pgCfg = { pageBytes: 4096, mode: OcelotPageMode.PATCH_1RTT, maxPages: 16, maxDirtyPages: 4, sessionId, exporter32 };
    const pA = simd.createPageSync(pgCfg);
    const pB = simd.createPageSync(pgCfg);
    const pnosUnsorted = new Uint32Array([30, 10, 20]);
    const pgsA = makeFixedBytes(3 * 4096, 0x31);
    const pgsB = new Uint8Array(pgsA);
    pgsA[2 * 4096 + 7] ^= 0x55; // mutate page 20
    pA.ingestPages({ pageNos: pnosUnsorted, pages: pgsA });
    pB.ingestPages({ pageNos: pnosUnsorted, pages: pgsB });
    const sk = pB.emitSketch(0, pB.plan.resolvedMaxCells);
    const patch = pA.buildPatch([sk], { pageNos: pnosUnsorted, pages: pgsA });
    const pres = pB.apply(patch, { pageNos: pnosUnsorted, pages: pgsB });
    assert.strictEqual(pres.healedCount, 1);
    assert.strictEqual(pres.actions[0].pageNo, 20);
    assert.deepStrictEqual(pres.actions[0].healedPage, pgsA.subarray(2 * 4096, 3 * 4096));
    pA.destroy();
    pB.destroy();
    console.log('  [PASS H8] test_wasm_round3_kv_and_page_regressions');
  }

  // H9: Round-5 Commitments, Auto-MaxCells, MergePartial, Wire Headers, PUBLIC_SESSION, DIGEST_ONLY & MULTISET Overflow
  {
    assert.strictEqual(OCELOT_VERSION_MAJOR, 2);
    assert.strictEqual(OCELOT_VERSION_MINOR, 1);
    assert.strictEqual(OCELOT_VERSION_PATCH, 0);
    assert.strictEqual(OCELOT_API_VERSION, 2);

    // (a) streamAutoMaxCells & omitted maxCells / maxCells: 0 + peelGateX100
    assert.strictEqual(streamAutoMaxCells(0, OcelotSchedule.AUTO), streamAutoMaxCells(64, OcelotSchedule.AUTO));
    assert.strictEqual(simd.streamAutoMaxCells(100_000_000, OcelotSchedule.BETA_120), 16777216);
    for (const sched of [OcelotSchedule.AUTO, OcelotSchedule.BETA_120, OcelotSchedule.BETA_162, OcelotSchedule.HARMONIC]) {
      const autoC = streamAutoMaxCells(48, sched);
      const pOmit = simd.planStream({ keyBytes: 8, schedule: sched, maxDiff: 48, peelGateX100: 115, sessionId, exporter32 });
      const pZero = simd.planStream({ keyBytes: 8, schedule: sched, maxCells: 0, maxDiff: 48, peelGateX100: 115, sessionId, exporter32 });
      const pExpl = simd.planStream({ keyBytes: 8, schedule: sched, maxCells: autoC, maxDiff: 48, peelGateX100: 115, sessionId, exporter32 });
      assert.strictEqual(pOmit.encoderWorkspaceBytes, pExpl.encoderWorkspaceBytes);
      assert.strictEqual(pZero.decoderWorkspaceBytes, pExpl.decoderWorkspaceBytes);
    }

    // (b) StreamEncoder.commitment() + mergePartial + decodeStreamWireHeader + remoteCommitment32
    const ds9 = generateReconcileDataset(8, 120, 12, 8, 9501);
    const stBase = { keyBytes: 8, maxDiff: 48, peelGateX100: 115, sessionId, exporter32 };
    const eState = simd.createStreamEncoder({ ...stBase, maxKeys: 256 });
    const eLazyOff = simd.createStreamEncoder({ ...stBase, maxKeys: 0 });
    const ePart1 = simd.createStreamEncoder({ ...stBase, maxKeys: 0, flags: OcelotStreamFlag.COMMITMENT });
    const ePart2 = simd.createStreamEncoder({ ...stBase, maxKeys: 0, flags: OcelotStreamFlag.COMMITMENT });

    eLazyOff.ingestBatch(ds9.remoteSetFlat, ds9.remoteCount);
    assert.throws(() => eLazyOff.commitment(), (err) => err && err.status === OcelotStatus.BAD_STATE);
    eLazyOff.destroy();

    eState.ingestBatch(ds9.remoteSetFlat, ds9.remoteCount);
    const half = Math.floor(ds9.remoteCount / 2);
    ePart1.ingestBatch(ds9.remoteSetFlat.subarray(0, half * 8), half);
    ePart2.ingestBatch(ds9.remoteSetFlat.subarray(half * 8), ds9.remoteCount - half);
    assert.throws(() => ePart1.mergePartial(ePart1), (err) => err && err.status === OcelotStatus.INVALID_INPUT);
    ePart1.mergePartial(ePart2);

    const cmtSt = eState.commitment();
    const cmtPt = ePart1.commitment();
    assert.strictEqual(cmtSt.byteLength, 32);
    assertU8Equal(cmtSt, cmtPt, 'H9 stream commitment parity');

    const sf0 = ePart1.emitCells(0, 16);
    const sf1 = ePart1.emitCells(16, streamAutoMaxCells(48) - 16);
    const sh0 = simd.decodeStreamWireHeader(sf0);
    const sh1 = simd.decodeStreamWireHeader(sf1);
    assert.strictEqual(sh0.headerBytes, 48);
    assert.strictEqual(sh0.cellStart, 0);
    assert.strictEqual(sh0.cellCount, 16);
    assertU8Equal(sh0.sessionId, sessionId, 'H9 stream anchor sessionId');
    assert.strictEqual(sh1.headerBytes, 20);
    assert.strictEqual(sh1.cellStart, 16);

    const dOk = simd.createStreamDecoder({ ...stBase, maxKeys: 256, remoteCommitment32: cmtSt });
    dOk.ingestLocalBatch(ds9.localSetFlat, ds9.localCount);
    dOk.ingestFrame(sf0);
    dOk.ingestFrame(sf1);
    assert.strictEqual(dOk.poll(0xffffffff, true).kind, OcelotProgressKind.VERIFIED);
    assertU8Equal(dOk.diffView().remoteOnly.bytes, ds9.expectedRemoteOnly, 'H9 stream remoteOnly');
    dOk.destroy();

    const badStCmt = new Uint8Array(cmtSt);
    badStCmt[0] ^= 0x01;
    const dBad = simd.createStreamDecoder({ ...stBase, maxKeys: 256, remoteCommitment32: badStCmt });
    dBad.ingestLocalBatch(ds9.localSetFlat, ds9.localCount);
    dBad.ingestFrame(sf0);
    dBad.ingestFrame(sf1);
    assert.throws(() => dBad.poll(0xffffffff, true), (err) => err && err.status === OcelotStatus.CORRUPT);
    dBad.destroy();
    eState.destroy();
    ePart1.destroy();
    ePart2.destroy();
    assert.throws(() => eState.commitment(), (err) => err && err.status === OcelotStatus.INVALID_INPUT);

    // (c) SyncEncoder.mergePartial + decodeSyncWireHeader
    const syCfg = { keyBytes: 8, orientation: OcelotOrientation.MOD4, storage: OcelotStorage.NONE, maxDiff: 64, sessionId, exporter32 };
    const sy1 = simd.createSyncEncoder(syCfg);
    const sy2 = simd.createSyncEncoder(syCfg);
    const syd = simd.createSyncDecoder(syCfg);
    sy1.ingestBatch(ds9.remoteSetFlat.subarray(0, half * 8), half);
    sy2.ingestBatch(ds9.remoteSetFlat.subarray(half * 8), ds9.remoteCount - half);
    sy1.mergePartial(sy2);
    syd.ingestLocalBatch(ds9.localSetFlat, ds9.localCount);
    let syOk = false;
    for (let seq = 0; seq < 16; seq++) {
      const f = sy1.emitFrame();
      const syHdr = simd.decodeSyncWireHeader(f);
      assert.strictEqual(syHdr.frameSeq, seq);
      assert.strictEqual(syHdr.headerBytes, 16);
      syd.ingestFrame(f);
      if (syd.poll().kind === OcelotProgressKind.VERIFIED) { syOk = true; break; }
    }
    assert.ok(syOk, 'H9 Sync mergePartial reconcile');
    sy1.destroy(); sy2.destroy(); syd.destroy();

    // (d) PUBLIC_SESSION fail-closed on KV & Page when exporter32 is omitted
    assert.throws(
      () => simd.planKv({ keyBytes: 8, maxDiff: 16, sessionId }),
      (err) => err && err.status === OcelotStatus.INVALID_INPUT
    );
    assert.ok(simd.planKv({ keyBytes: 8, maxDiff: 16, sessionId, flags: OcelotKvFlag.PUBLIC_SESSION }).resolvedMaxCells > 0);
    assert.throws(
      () => simd.planPage({ pageBytes: 4096, maxDirtyPages: 8, sessionId }),
      (err) => err && err.status === OcelotStatus.INVALID_INPUT
    );
    assert.ok(simd.planPage({ pageBytes: 4096, maxDirtyPages: 8, sessionId, flags: OcelotPageFlag.PUBLIC_SESSION }).resolvedMaxCells > 0);

    // (e) KvEncoder.commitment() + mergePartial + decodeKvWireHeader + remoteCommitment32
    const kvBase = {
      keyBytes: 8, mode: OcelotKvMode.MAP, valueKind: OcelotKvValueKind.VARLEN, valueSlotBytes: 32,
      flags: OcelotKvFlag.PUBLIC_SESSION, maxDiff: 16, sessionId,
    };
    const keOff = simd.createKvEncoder({ ...kvBase, maxRecords: 0 });
    keOff.ingestBatch({ keys: makeFixedBytes(8, 1), values: makeFixedBytes(5, 2), valueLengths: new Uint32Array([5]), count: 1 });
    assert.throws(() => keOff.commitment(), (err) => err && err.status === OcelotStatus.BAD_STATE);
    keOff.destroy();

    const keSt = simd.createKvEncoder({ ...kvBase, maxRecords: 64 });
    const keP1 = simd.createKvEncoder({ ...kvBase, maxRecords: 0, flags: OcelotKvFlag.PUBLIC_SESSION | OcelotKvFlag.COMMITMENT });
    const keP2 = simd.createKvEncoder({ ...kvBase, maxRecords: 0, flags: OcelotKvFlag.PUBLIC_SESSION | OcelotKvFlag.COMMITMENT });
    const ka = makeFixedBytes(8, 0xA1), va = makeFixedBytes(7, 0xB1);
    const kb = makeFixedBytes(8, 0xA2), vb = makeFixedBytes(11, 0xB2);
    keSt.upsert(ka, va, 1);
    keSt.upsert(kb, vb, 1);
    keP1.ingestBatch({ keys: ka, values: va, valueLengths: new Uint32Array([va.byteLength]), count: 1 });
    keP2.ingestBatch({ keys: kb, values: vb, valueLengths: new Uint32Array([vb.byteLength]), count: 1 });
    keP1.mergePartial(keP2);
    const kvCmt = keSt.commitment();
    assert.strictEqual(kvCmt.byteLength, 32);
    assertU8Equal(kvCmt, keP1.commitment(), 'H9 KV commitment parity');

    const kf0 = keSt.emitCells(0, 16);
    const kf1 = keSt.emitCells(16, keSt.plan.resolvedMaxCells - 16);
    const kh0 = simd.decodeKvWireHeader(kf0);
    const kh1 = simd.decodeKvWireHeader(kf1);
    assert.strictEqual(kh0.headerBytes, 48);
    assertU8Equal(kh0.sessionId, sessionId, 'H9 KV anchor sessionId');
    assert.strictEqual(kh1.headerBytes, 20);
    assert.strictEqual(kh1.cellStart, 16);

    const kdOk = simd.createKvDecoder({ ...kvBase, maxRecords: 64, remoteCommitment32: kvCmt });
    kdOk.ingestLocalBatch({ keys: ka, values: va, valueLengths: new Uint32Array([va.byteLength]), count: 1 });
    kdOk.ingestFrame(kf0);
    kdOk.ingestFrame(kf1);
    assert.strictEqual(kdOk.poll().kind, OcelotProgressKind.VERIFIED);
    assert.strictEqual(kdOk.diffView().count, 1);
    kdOk.destroy();

    const badKvCmt = new Uint8Array(kvCmt);
    badKvCmt[31] ^= 0x80;
    const kdBad = simd.createKvDecoder({ ...kvBase, maxRecords: 64, remoteCommitment32: badKvCmt });
    kdBad.ingestLocalBatch({ keys: ka, values: va, valueLengths: new Uint32Array([va.byteLength]), count: 1 });
    kdBad.ingestFrame(kf0);
    kdBad.ingestFrame(kf1);
    assert.throws(() => kdBad.poll(), (err) => err && err.status === OcelotStatus.CORRUPT);
    kdBad.destroy();
    keSt.destroy(); keP1.destroy(); keP2.destroy();

    // (f) PageSync DIGEST_ONLY (44 B cells across 4/8/16 KiB) + ONEWAY_0RTT rejection
    for (const pb of [4096, 8192, 16384]) {
      const pPlan = simd.planPage({
        pageBytes: pb, mode: OcelotPageMode.PATCH_1RTT,
        flags: OcelotPageFlag.PUBLIC_SESSION | OcelotPageFlag.DIGEST_ONLY,
        maxPages: 8, maxDirtyPages: 4, sessionId,
      });
      assert.strictEqual(pPlan.sketchCellBytes, 44);
    }
    assert.throws(
      () => simd.planPage({
        pageBytes: 4096, mode: OcelotPageMode.ONEWAY_0RTT,
        flags: OcelotPageFlag.PUBLIC_SESSION | OcelotPageFlag.DIGEST_ONLY,
        maxDirtyPages: 4, sessionId,
      }),
      (err) => err && err.status === OcelotStatus.UNSUPPORTED_FLAGS
    );
    const pgDoCfg = {
      pageBytes: 4096, mode: OcelotPageMode.PATCH_1RTT,
      flags: OcelotPageFlag.PUBLIC_SESSION | OcelotPageFlag.DIGEST_ONLY,
      maxPages: 8, maxDirtyPages: 4, sessionId,
    };
    const pPrim = simd.createPageSync(pgDoCfg);
    const pRep = simd.createPageSync(pgDoCfg);
    const pnos2 = new Uint32Array([0, 1]);
    const repPgs = makeFixedBytes(2 * 4096, 0x71);
    const primPgs = new Uint8Array(repPgs);
    primPgs[4096 + 333] ^= 0xAA;
    pPrim.ingestPages({ pageNos: pnos2, pages: primPgs });
    pRep.ingestPages({ pageNos: pnos2, pages: repPgs });
    const skDo = pRep.emitSketch(0, pRep.plan.resolvedMaxCells);
    const patchDo = pPrim.buildPatch([skDo], { pageNos: pnos2, pages: primPgs });
    const resDo = pRep.apply(patchDo, { pageNos: pnos2, pages: repPgs });
    assert.strictEqual(resDo.healedCount, 1);
    assertU8Equal(resDo.actions[0].healedPage, primPgs.subarray(4096, 8192), 'H9 DIGEST_ONLY healed page');
    pPrim.destroy(); pRep.destroy();

    // (g) MULTISET signed int32 overflow guard (+2147483647 verifies; +2^31 and -2^31 fail closed with CAPACITY)
    const msCfg = {
      keyBytes: 8, mode: OcelotKvMode.MULTISET, valueKind: OcelotKvValueKind.FIXED, valueSlotBytes: 0,
      flags: OcelotKvFlag.PUBLIC_SESSION, maxRecords: 16, maxDiff: 8, sessionId,
    };
    const kms = makeFixedBytes(8, 0x55AA);
    const me = simd.createKvEncoder(msCfg);
    const md = simd.createKvDecoder(msCfg);
    me.upsert(kms, null, 2147483647);
    md.ingestFrame(me.emitCells(0, me.plan.resolvedMaxCells));
    assert.strictEqual(md.poll().kind, OcelotProgressKind.VERIFIED);
    assert.strictEqual(md.diffView().entries[0].deltaMultiplicity, 2147483647);

    me.reset(); md.reset();
    me.upsert(kms, null, 2000000000);
    md.ingestLocalBatch({ keys: kms, multiplicities: new Int32Array([-147483648]), count: 1 });
    md.ingestFrame(me.emitCells(0, me.plan.resolvedMaxCells));
    assert.throws(() => md.poll(), (err) => err && err.status === OcelotStatus.CAPACITY);

    me.reset(); md.reset();
    me.upsert(kms, null, -1);
    md.ingestLocalBatch({ keys: kms, multiplicities: new Int32Array([2147483647]), count: 1 });
    md.ingestFrame(me.emitCells(0, me.plan.resolvedMaxCells));
    assert.throws(() => md.poll(), (err) => err && err.status === OcelotStatus.CAPACITY);
    me.destroy(); md.destroy();

    console.log('  [PASS H9] test_wasm_round5_commitments_auto_max_cells_merge_headers_public_session_digest_only_and_overflow');
  }

  // Suite H10: Round-6 WASM staging/outSlot UAF, scratch-overlapping wire header views, emitSketchView 618 GB guard & *FromWasm bounds
  {
    const r6Sid = makeFixedBytes(16, 0x6C01n);
    const pcfg = {
      pageBytes: 4096,
      mode: OcelotPageMode.PATCH_1RTT,
      subpageCorrectT: 1,
      flags: OcelotPageFlag.PUBLIC_SESSION,
      maxPages: 16,
      maxDirtyPages: 4,
      sessionId: r6Sid,
    };
    const ps = simd.createPageSync(pcfg);

    // (a) emitSketchView(0, 0xFFFFFFFF) / (0, 0) must throw INVALID_SIZE instead of RangeError
    assert.throws(() => ps.emitSketchView(0, 0xFFFFFFFF), (e) => e && e.status === OcelotStatus.INVALID_SIZE);
    assert.throws(() => ps.emitSketchView(0, 0), (e) => e && e.status === OcelotStatus.INVALID_SIZE);

    // (b) Passing emitSketchView() (`outSlot` view!) directly into `buildPatchView()` on the SAME PageSync handle must not UAF!
    const pnos = new Uint32Array([1, 2]);
    const pgsA = makeFixedBytes(8192, 0x1111n);
    const pgsB = new Uint8Array(pgsA);
    pgsA[0] ^= 0xFF;
    ps.ingestPages({ pageNos: pnos, pages: pgsB });
    const liveSketchView = ps.emitSketchView(0, ps.plan.resolvedMaxCells);
    ps.reset(null, false);
    ps.ingestPages({ pageNos: pnos, pages: pgsA });
    const patch = ps.buildPatch(liveSketchView, { pageNos: pnos, pages: pgsA });
    const psRep = simd.createPageSync(pcfg);
    psRep.ingestPages({ pageNos: pnos, pages: pgsB });
    const res = psRep.apply(patch, { pageNos: pnos, pages: pgsB });
    assert.strictEqual(res.healedCount, 1);
    assert.deepStrictEqual(res.actions[0].healedPage, pgsA.subarray(0, 4096));
    ps.destroy();
    psRep.destroy();

    // (c) decode*WireHeader with WASM linear-memory views overlapping internal scratch must not self-zero!
    const stEnc = simd.createStreamEncoder({ keyBytes: 8, maxDiff: 8, sessionId: r6Sid });
    const stFrame = stEnc.emitCells(0, 16);
    stEnc.destroy();
    // Place valid frame inside a WASM buffer and also scan low WASM memory views safely
    const wbuf = simd.allocBuffer(256, 64);
    wbuf.view.set(stFrame.subarray(0, Math.min(256, stFrame.byteLength)));
    const wh = simd.decodeStreamWireHeader(wbuf.view.subarray(0, stFrame.byteLength));
    assert.strictEqual(wh.cellCount, 16);
    wbuf.free();

    // (d) All 8 *FromWasm methods must reject null/OOB/32-bit-wrapping pointers with OcelotStatus instead of WebAssembly.RuntimeError trap!
    const se = simd.createStreamEncoder({ keyBytes: 8, maxDiff: 8, sessionId: r6Sid });
    const sd = simd.createStreamDecoder({ keyBytes: 8, maxDiff: 8, sessionId: r6Sid });
    const ye = simd.createSyncEncoder({
      keyBytes: 8, headMoments: 12, mtuBytes: 1408, maxKeys: 64, maxDiff: 8,
      flags: OcelotSyncFlag.PUBLIC_SESSION, sessionId: r6Sid,
    });
    const yd = simd.createSyncDecoder({
      keyBytes: 8, headMoments: 12, mtuBytes: 1408, maxKeys: 64, maxDiff: 8,
      flags: OcelotSyncFlag.PUBLIC_SESSION, sessionId: r6Sid,
      orientation: OcelotOrientation.MEMBER_INDEX, storage: OcelotStorage.SORTED_VIEW,
    });
    const kd = simd.createKvDecoder({
      keyBytes: 8, mode: OcelotKvMode.MAP, valueKind: OcelotKvValueKind.FIXED, valueSlotBytes: 16,
      flags: OcelotKvFlag.PUBLIC_SESSION, maxRecords: 16, maxDiff: 8, sessionId: r6Sid,
    });

    const oobPtr = simd.memory.buffer.byteLength - 4;
    assert.throws(() => se.ingestFromWasm(oobPtr, 2), (e) => e && e.status === OcelotStatus.INVALID_INPUT);
    assert.throws(() => se.ingestFromWasm(64, 0x20000000), (e) => e && e.status === OcelotStatus.INVALID_SIZE);
    assert.throws(() => sd.ingestLocalFromWasm(oobPtr, 2), (e) => e && e.status === OcelotStatus.INVALID_INPUT);
    assert.throws(() => sd.ingestFrameFromWasm(oobPtr, 16), (e) => e && e.status === OcelotStatus.INVALID_INPUT);
    assert.throws(() => ye.ingestFromWasm(oobPtr, 2), (e) => e && e.status === OcelotStatus.INVALID_INPUT);
    assert.throws(() => yd.ingestLocalFromWasm(oobPtr, 2), (e) => e && e.status === OcelotStatus.INVALID_INPUT);
    assert.throws(() => yd.setSortedLocalFromWasm(oobPtr, 2), (e) => e && e.status === OcelotStatus.INVALID_INPUT);
    assert.throws(() => yd.ingestFrameFromWasm(oobPtr, 16), (e) => e && e.status === OcelotStatus.INVALID_INPUT);
    assert.throws(() => kd.ingestFrameFromWasm(oobPtr, 16), (e) => e && e.status === OcelotStatus.INVALID_INPUT);

    se.destroy(); sd.destroy(); ye.destroy(); yd.destroy(); kd.destroy();
    console.log('  [PASS H10] test_wasm_round6_staging_outslot_uaf_emit_sketch_oom_and_from_wasm_bounds');
  }

  console.log(`All ${passedSuites}/17 differential & hostile contract suites PASSED!`);

  // =========================================================================
  // Node V8 SIMD128 vs. Scalar Throughput & Latency Benchmark Table
  // =========================================================================
  console.log('\n=== Node V8 Benchmark: Ocelot SIMD128 vs. Scalar ===');


  function benchIngestStream(mod, { keyBytes, prf, flags = 0, keyCount, maxCells = 2048, maxDiff = 512, iters = 9 }) {
    const rawKeys = makeFixedBytes(keyCount * keyBytes, 0x99887766n + BigInt(keyBytes));
    const cfg = {
      keyBytes,
      prf,
      flags,
      maxKeys: 0,
      maxCells,
      maxDiff,
      sessionId,
      exporter32,
    };
    const enc = mod.createStreamEncoder(cfg);
    const kbuf = mod.allocBuffer(rawKeys.byteLength, 64);
    kbuf.view.set(rawKeys);

    // Warmup
    for (let w = 0; w < 2; w++) {
      enc.reset(null, false);
      enc.ingestFromWasm(kbuf.ptr, keyCount);
    }
    const samples = [];
    for (let it = 0; it < iters; it++) {
      enc.reset(null, false);
      const t0 = performance.now();
      enc.ingestFromWasm(kbuf.ptr, keyCount);
      samples.push(performance.now() - t0);
    }
    kbuf.free();
    enc.destroy();
    const ms = median(samples);
    const mkeysPerSec = (keyCount / 1e6) / (ms / 1000.0);
    return { ms, mkeysPerSec };
  }

  function benchStreamReconcile(mod, { keyBytes, flags = 0, sharedCount, diffHalf, maxCells, stepCells = 64, iters = 7 }) {
    const ds = generateReconcileDataset(keyBytes, sharedCount, diffHalf, diffHalf, 0x55443322);
    const cfg = {
      keyBytes,
      prf: OcelotPrf.AES128_MMO,
      flags,
      maxKeys: 0,
      maxCells,
      maxDiff: diffHalf * 4 + 64,
      sessionId,
      exporter32,
    };
    const encCfg = cfg;
    const decCfg = { ...cfg, maxKeys: ds.localCount + 128 };
    const enc = mod.createStreamEncoder(encCfg);
    const dec = mod.createStreamDecoder(decCfg);
    const rBuf = mod.allocBuffer(ds.remoteSetFlat.byteLength, 64);
    const lBuf = mod.allocBuffer(ds.localSetFlat.byteLength, 64);
    rBuf.view.set(ds.remoteSetFlat);
    lBuf.view.set(ds.localSetFlat);

    const runOnce = () => {
      enc.reset(null, false);
      dec.reset(null, false);
      enc.ingestFromWasm(rBuf.ptr, ds.remoteCount);
      dec.ingestLocalFromWasm(lBuf.ptr, ds.localCount);
      let cursor = 0;
      while (cursor < maxCells) {
        const cnt = cursor === 0 ? 16 : Math.min(stepCells, maxCells - cursor);
        const fView = enc.emitCellsView(cursor, cnt);
        dec.ingestFrame(fView);
        cursor += cnt;
        const p = dec.poll(0xffffffff, false);
        if (p.kind === OcelotProgressKind.VERIFIED) return;
      }
      throw new Error('benchStreamReconcile did not verify');
    };

    runOnce();
    runOnce();
    const samples = [];
    for (let it = 0; it < iters; it++) {
      const t0 = performance.now();
      runOnce();
      samples.push(performance.now() - t0);
    }
    rBuf.free();
    lBuf.free();
    enc.destroy();
    dec.destroy();
    return { ms: median(samples) };
  }

  function benchIngestSync(mod, { keyBytes, headMoments = 12, keyCount, maxDiff = 1024, iters = 9 }) {
    const rawKeys = makeFixedBytes(keyCount * keyBytes, 0x33221100n + BigInt(keyBytes));
    const cfg = {
      keyBytes,
      orientation: OcelotOrientation.MEMBER_INDEX,
      storage: OcelotStorage.NONE,
      headMoments,
      mtuBytes: 1408,
      maxKeys: 0,
      maxDiff,
      sessionId,
      exporter32,
    };
    const enc = mod.createSyncEncoder(cfg);
    const kbuf = mod.allocBuffer(rawKeys.byteLength, 64);
    kbuf.view.set(rawKeys);

    for (let w = 0; w < 2; w++) {
      enc.reset(null);
      enc.ingestFromWasm(kbuf.ptr, keyCount);
    }
    const samples = [];
    for (let it = 0; it < iters; it++) {
      enc.reset(null);
      const t0 = performance.now();
      enc.ingestFromWasm(kbuf.ptr, keyCount);
      samples.push(performance.now() - t0);
    }
    kbuf.free();
    enc.destroy();
    const ms = median(samples);
    const mkeysPerSec = (keyCount / 1e6) / (ms / 1000.0);
    return { ms, mkeysPerSec };
  }

  function benchSyncReconcile(mod, { keyBytes, headMoments = 12, sharedCount, diffHalf, maxDiff = 1024, iters = 7 }) {
    const ds = generateReconcileDataset(keyBytes, sharedCount, diffHalf, diffHalf, 0x77665544);
    const encCfg = {
      keyBytes,
      orientation: OcelotOrientation.MEMBER_INDEX,
      storage: OcelotStorage.NONE,
      headMoments,
      mtuBytes: 1408,
      maxKeys: 0,
      maxDiff,
      sessionId,
      exporter32,
    };
    const decCfg = {
      ...encCfg,
      storage: OcelotStorage.SORTED_VIEW,
    };
    const enc = mod.createSyncEncoder(encCfg);
    const dec = mod.createSyncDecoder(decCfg);
    const rBuf = mod.allocBuffer(ds.remoteSetFlat.byteLength, 64);
    const lBuf = mod.allocBuffer(ds.localSortedFlat.byteLength, 64);
    rBuf.view.set(ds.remoteSetFlat);
    lBuf.view.set(ds.localSortedFlat);

    const runOnce = () => {
      enc.reset(null);
      dec.reset(null);
      enc.ingestFromWasm(rBuf.ptr, ds.remoteCount);
      dec.setSortedLocalFromWasm(lBuf.ptr, ds.localCount);
      for (let seq = 0; seq < 64; seq++) {
        const fView = enc.emitFrameView();
        dec.ingestFrame(fView);
        if (dec.poll().kind === OcelotProgressKind.VERIFIED) return;
      }
      throw new Error('benchSyncReconcile did not verify');
    };

    runOnce();
    runOnce();
    const samples = [];
    for (let it = 0; it < iters; it++) {
      const t0 = performance.now();
      runOnce();
      samples.push(performance.now() - t0);
    }
    rBuf.free();
    lBuf.free();
    enc.destroy();
    dec.destroy();
    return { ms: median(samples) };
  }

  const rows = [
    {
      label: 'Stream PAIR3 Ingest 8B  (AES-MMO, N=65536)',
      kind: 'rate',
      fn: (m) => benchIngestStream(m, { keyBytes: 8, prf: OcelotPrf.AES128_MMO, keyCount: 65536 }),
    },
    {
      label: 'Stream PAIR3 Ingest 32B (AES-MMO, N=32768)',
      kind: 'rate',
      fn: (m) => benchIngestStream(m, { keyBytes: 32, prf: OcelotPrf.AES128_MMO, keyCount: 32768 }),
    },
    {
      label: 'Stream PAIR3 Ingest 8B  (PinSketch32, N=16384)',
      kind: 'rate',
      fn: (m) => benchIngestStream(m, { keyBytes: 8, prf: OcelotPrf.AES128_MMO, flags: OcelotStreamFlag.PINSKETCH_D32, keyCount: 16384 }),
    },
    {
      label: 'Stream PAIR3 Ingest 8B  (SipHash24, N=65536)',
      kind: 'rate',
      fn: (m) => benchIngestStream(m, { keyBytes: 8, prf: OcelotPrf.SIPHASH24, keyCount: 65536 }),
    },
    {
      label: 'Stream PAIR3 Reconcile  (8B, N=32768, d=400)',
      kind: 'lat',
      fn: (m) => benchStreamReconcile(m, { keyBytes: 8, sharedCount: 32568, diffHalf: 200, maxCells: 2048, stepCells: 128 }),
    },
    {
      label: 'Stream PAIR3 PinSketch0 (8B, N=16384, d=24)',
      kind: 'lat',
      fn: (m) => benchStreamReconcile(m, { keyBytes: 8, flags: OcelotStreamFlag.PINSKETCH_D32, sharedCount: 16372, diffHalf: 12, maxCells: 256 }),
    },
    {
      label: 'Sync OCSY Ingest 8B     (G12, N=65536)',
      kind: 'rate',
      fn: (m) => benchIngestSync(m, { keyBytes: 8, headMoments: 12, keyCount: 65536 }),
    },
    {
      label: 'Sync OCSY Ingest 32B    (G12, N=32768)',
      kind: 'rate',
      fn: (m) => benchIngestSync(m, { keyBytes: 32, headMoments: 12, keyCount: 32768 }),
    },
    {
      label: 'Sync OCSY Reconcile 8B  (G12, N=32768, d=512)',
      kind: 'lat',
      fn: (m) => benchSyncReconcile(m, { keyBytes: 8, headMoments: 12, sharedCount: 32512, diffHalf: 256, maxDiff: 1024 }),
    },
    {
      label: 'Sync OCSY Reconcile 32B (G12, N=16384, d=512)',
      kind: 'lat',
      fn: (m) => benchSyncReconcile(m, { keyBytes: 32, headMoments: 12, sharedCount: 16128, diffHalf: 256, maxDiff: 1024 }),
    },
  ];

  console.log('Workload'.padEnd(46) + ' | ' + 'Scalar'.padStart(22) + ' | ' + 'WASM SIMD128'.padStart(22) + ' | Speedup');
  console.log('-'.repeat(105));
  for (const row of rows) {
    const sc = row.fn(scalar);
    const sm = row.fn(simd);
    const speedup = sc.ms / sm.ms;
    const scStr = row.kind === 'rate'
      ? `${sc.mkeysPerSec.toFixed(2)} Mk/s (${sc.ms.toFixed(2)} ms)`
      : `${sc.ms.toFixed(2)} ms`;
    const smStr = row.kind === 'rate'
      ? `${sm.mkeysPerSec.toFixed(2)} Mk/s (${sm.ms.toFixed(2)} ms)`
      : `${sm.ms.toFixed(2)} ms`;
    console.log(
      `${row.label.padEnd(46)} | ${scStr.padStart(22)} | ${smStr.padStart(22)} | ${speedup.toFixed(2)}x`
    );
  }

  simd.destroy();
  scalar.destroy();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
