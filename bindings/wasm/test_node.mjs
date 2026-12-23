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
  OcelotSchedule,
  OcelotStatus,
  OcelotCountWidth,
  OcelotIsa,
  OcelotOrientation,
  OcelotPrf,
  OcelotProgressKind,
  OcelotStorage,
  OcelotStreamFlag,
} from './ocelot.mjs';

const FROZEN_50_OCELOT_EXPORTS = [
  'ocelot_active_isa',
  'ocelot_api_version',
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
    FROZEN_50_OCELOT_EXPORTS,
    `${name}: exported ocelot_* symbols do not match frozen 50-symbol OCELOT_1.0 manifest`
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

  assert.equal(simd.apiVersion(), 1, 'SIMD128 apiVersion != 1');
  assert.equal(scalar.apiVersion(), 1, 'Scalar apiVersion != 1');
  assert.equal(simd.workspaceAlignment(), 64, 'SIMD128 workspaceAlignment != 64');
  assert.equal(scalar.workspaceAlignment(), 64, 'Scalar workspaceAlignment != 64');
  assert.equal(simd.activeIsa(), OcelotIsa.WASM_SIMD128, 'SIMD128 activeIsa != WASM_SIMD128 (9)');
  assert.equal(scalar.activeIsa(), OcelotIsa.SCALAR, 'Scalar activeIsa != SCALAR (1)');

  console.log('=== Ocelot WASM Module ABI & Freestanding Hygiene ===');
  console.log(`  ocelot_simd128.wasm : ${simdAbi.bytesLen} bytes (${(simdAbi.bytesLen / 1024).toFixed(1)} KiB), imports=${simdAbi.importsCount}, ABI=50/50 OCELOT_1.0, activeIsa=WASM_SIMD128`);
  console.log(`  ocelot_scalar.wasm  : ${scalarAbi.bytesLen} bytes (${(scalarAbi.bytesLen / 1024).toFixed(1)} KiB), imports=${scalarAbi.importsCount}, ABI=50/50 OCELOT_1.0, activeIsa=SCALAR`);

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
  console.log(`All ${passedSuites}/13 differential & hostile contract suites PASSED!`);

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
