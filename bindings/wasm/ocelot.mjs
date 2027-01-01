/**
 * Zero-copy WebAssembly ESM wrapper for Ocelot (`OCELOT_2.0` / `OCELOT_2.1`).
 * Works in Browser, WebWorker, Deno, Bun, and Node.js with freestanding
 * `ocelot_simd128.wasm` and `ocelot_scalar.wasm` reactor modules.
 *
 * Zero Emscripten bloat, zero SharedArrayBuffer, zero hot-path heap allocations.
 */

export const OCELOT_VERSION_MAJOR = 2;
export const OCELOT_VERSION_MINOR = 1;
export const OCELOT_VERSION_PATCH = 0;
export const OCELOT_API_VERSION = 2;

export const OcelotStatus = Object.freeze({
  OK: 0,
  NEED_MORE: 1,
  INVALID_INPUT: 2,
  INVALID_SIZE: 3,
  UNSUPPORTED_VERSION: 4,
  UNSUPPORTED_PROFILE: 5,
  RESERVED_NONZERO: 6,
  BUFFER_TOO_SMALL: 7,
  UNALIGNED_ARENA: 8,
  CAPACITY: 9,
  DUPLICATE_KEY: 10,
  MISSING_KEY: 11,
  BAD_STATE: 12,
  UNSUPPORTED_ISA: 13,
  UNSUPPORTED_FLAGS: 14,
  INCOMPLETE: 15,
  CORRUPT: 16,
  OUT_OF_ORDER: 17,
  SESSION_MISMATCH: 18,
  EXHAUSTED: 19,
  MORE_WORK: 20,
  STALLED: 21,
});

export const OcelotProgressKind = Object.freeze({
  NEED_INPUT: 0,
  MORE_WORK: 1,
  VERIFIED: 2,
});

export const OcelotIsa = Object.freeze({
  AUTO: 0,
  SCALAR: 1,
  SSSE3: 2,
  AVX2: 3,
  AVX2_GFNI: 4,
  AVX512: 5,
  AVX512_GFNI_VAES: 6,
  NEON_V80: 7,
  NEON_PMULL: 8,
  WASM_SIMD128: 9,
});

export const OcelotCountWidth = Object.freeze({
  PACKED8: 0,
  ALIGNED32: 1,
  PACKED8_TAG24: 2,
});

export const OcelotSchedule = Object.freeze({
  AUTO: 0,
  BETA_120: 1,
  BETA_162: 2,
  HARMONIC: 3,
});

export const OcelotPrf = Object.freeze({
  AES128_MMO: 0,
  SIPHASH24: 1,
});

export const OcelotStreamFlag = Object.freeze({
  PINSKETCH_D32: 0x0002,
  COMMITMENT: 0x0004,
});

export const OcelotOrientation = Object.freeze({
  MEMBER_INDEX: 0,
  MOD4: 1,
});

export const OcelotStorage = Object.freeze({
  NONE: 0,
  OWNED_INDEX: 1,
  SORTED_VIEW: 2,
});

export const OcelotSyncFlag = Object.freeze({
  PUBLIC_SESSION: 0x01,
});

export const OcelotKvMode = Object.freeze({
  MAP: 0,
  MULTISET: 1,
});

export const OcelotKvValueKind = Object.freeze({
  FIXED: 0,
  VARLEN: 1,
});

export const OcelotKvDiffOp = Object.freeze({
  INSERT: 0,
  DELETE: 1,
  MUTATE: 2,
  INSERT_OVERSIZE: 3,
  MUTATE_OVERSIZE: 4,
  MULTISET_DELTA: 5,
});

export const OcelotKvFlag = Object.freeze({
  NONE: 0x0000,
  PINSKETCH_D32: 0x0002,
  PUBLIC_SESSION: 0x0004,
  COMMITMENT: 0x0008,
});

export const OcelotPageMode = Object.freeze({
  PATCH_1RTT: 0,
  ONEWAY_0RTT: 1,
});

export const OcelotPageActionOp = Object.freeze({
  HEALED: 0,
  DELETE: 1,
  NEEDS_FULL_FETCH: 2,
});

export const OcelotPageFlag = Object.freeze({
  NONE: 0x00,
  PUBLIC_SESSION: 0x04,
  DIGEST_ONLY: 0x08,
});

export function streamAutoMaxCells(maxDiff = 0, schedule = OcelotSchedule.AUTO) {
  const md = (maxDiff === undefined || maxDiff === null) ? 0 : maxDiff;
  const sch = (schedule === undefined || schedule === null) ? OcelotSchedule.AUTO : schedule;
  if (typeof md !== 'number' || !Number.isInteger(md)) {
    throw new TypeError(`maxDiff must be an integer, got ${md}`);
  }
  if (typeof sch !== 'number' || !Number.isInteger(sch)) {
    throw new TypeError(`schedule must be an integer, got ${sch}`);
  }
  if (md < 0 || md > 0xFFFFFFFF || sch < 0 || sch > OcelotSchedule.HARMONIC) {
    const err = new Error(`streamAutoMaxCells failed: OCELOT_INVALID_INPUT (${OcelotStatus.INVALID_INPUT})`);
    err.status = OcelotStatus.INVALID_INPUT;
    throw err;
  }
  const effD = md > 0 ? md : 64;
  const cells = (sch === OcelotSchedule.BETA_120)
    ? (Math.floor((effD * 35 + 19) / 20) + 128)
    : (Math.floor((effD * 27 + 19) / 20) + 64);
  return cells > 16777216 ? 16777216 : cells;
}

const UTF8_DECODER = new TextDecoder('utf-8');
const WASM_PAGE_TABLE_MAGIC = 0x4F435054; // "OCPT"

async function compileWasmModule(source) {
  if (source instanceof WebAssembly.Module) {
    return source;
  }
  if (source instanceof ArrayBuffer || ArrayBuffer.isView(source)) {
    return WebAssembly.compile(source);
  }
  if (typeof Response !== 'undefined' && (source instanceof Response || (source && typeof source.then === 'function'))) {
    const resp = await source;
    if (typeof WebAssembly.compileStreaming === 'function') {
      return WebAssembly.compileStreaming(resp);
    }
    return WebAssembly.compile(await resp.arrayBuffer());
  }
  if (typeof URL !== 'undefined' && source instanceof URL) {
    if (source.protocol === 'file:') {
      const { readFile } = await import('node:fs/promises');
      return WebAssembly.compile(await readFile(source));
    }
    const resp = await fetch(source);
    return WebAssembly.compile(await resp.arrayBuffer());
  }
  if (typeof source === 'string') {
    if (/^https?:\/\//i.test(source) && typeof fetch === 'function') {
      const resp = await fetch(source);
      return WebAssembly.compile(await resp.arrayBuffer());
    }
    const { readFile } = await import('node:fs/promises');
    return WebAssembly.compile(await readFile(source));
  }
  throw new TypeError('Unsupported WebAssembly binary source for loadOcelotWasm');
}

let cachedWebCrypto = (globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function')
  ? globalThis.crypto
  : null;

async function resolveWebCrypto() {
  if (cachedWebCrypto) return cachedWebCrypto;
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
    cachedWebCrypto = globalThis.crypto;
    return cachedWebCrypto;
  }
  try {
    const nc = await import('node:crypto');
    if (nc && nc.webcrypto && typeof nc.webcrypto.getRandomValues === 'function') {
      cachedWebCrypto = nc.webcrypto;
      return cachedWebCrypto;
    }
  } catch (_) {
    // Browser/Worker without node:crypto
  }
  return null;
}

function fillWithCrypto(cryptoObj, dst) {
  if (!cryptoObj) return false;
  for (let off = 0; off < dst.byteLength; off += 65536) {
    const end = Math.min(off + 65536, dst.byteLength);
    cryptoObj.getRandomValues(dst.subarray(off, end));
  }
  return true;
}

export async function loadOcelotWasm(source, options = {}) {
  const mod = await compileWasmModule(source);
  const randomFill = options.randomFill || null;
  const cryptoObj = randomFill ? null : await resolveWebCrypto();
  let memoryRef = null;

  const imports = {
    wasi_snapshot_preview1: {
      random_get(bufPtr, bufLen) {
        if (!memoryRef) return 29;
        const dst = new Uint8Array(memoryRef.buffer, bufPtr >>> 0, bufLen >>> 0);
        if (randomFill) {
          randomFill(dst);
          return 0;
        }
        return fillWithCrypto(cryptoObj, dst) ? 0 : 29;
      },
    },
  };

  const instance = await WebAssembly.instantiate(mod, imports);
  const exp = instance.exports;
  memoryRef = exp.memory;
  if (typeof exp._initialize === 'function') {
    exp._initialize();
  }

  let cachedBuf = null;
  let cachedU8 = null;
  let cachedDV = null;
  const liveChildren = new Set();
  const streamEncHandles = new WeakMap();
  const syncEncHandles = new WeakMap();
  const kvEncHandles = new WeakMap();
  let hdrStaging = null;

  function syncViews() {
    const buf = memoryRef.buffer;
    if (buf !== cachedBuf) {
      cachedBuf = buf;
      cachedU8 = new Uint8Array(buf);
      cachedDV = new DataView(buf);
    }
  }

  function allocAlignedRaw(byteLength, align = 64) {
    if (!Number.isInteger(byteLength) || byteLength < 0 || byteLength > 0x7FFFFF00) {
      throw new RangeError(`Invalid WASM allocation byteLength: ${byteLength}`);
    }
    if (!Number.isInteger(align) || align < 8 || align > 4096 || (align & (align - 1)) !== 0) {
      throw new RangeError(`Alignment must be a power of two in [8, 4096], got ${align}`);
    }
    const n = Math.max(1, byteLength);
    const a = align;
    const total = n + a;
    const raw = exp.malloc(total) >>> 0;
    if (raw === 0 || raw > 0xFFFFFFFF - (a - 1)) {
      if (raw !== 0) exp.free(raw);
      throw new Error(`Ocelot WASM malloc(${total}) out of memory`);
    }
    const aligned = ((raw + (a - 1)) - ((raw + (a - 1)) % a)) >>> 0;
    return { raw, ptr: aligned, byteLength: n };
  }

  // Reusable 1024B 64B-aligned scratch block for zero-alloc struct marshalling:
  //   [0..63]    ocelot_*_config_t (up to 48B)
  //   [64..127]  ocelot_*_plan_t (up to 44B)
  //   [128..159] exporter_32 (32B)
  //   [160..191] remote_commitment_32 (32B)
  //   [192..223] ocelot_progress_t (12B) / out_handle_ptr (4B) / written_out (4B)
  //   [224..255] ocelot_diff_view_t (24B) / ocelot_kv_diff_view_t (24B) / ocelot_page_result_t (28B)
  //   [256..319] single-key scratch (up to 32B)
  //   [320..383] ocelot_kv_batch_t (28B) / WasmPageTableDesc (20B)
  //   [384..511] page sketch frame_lengths[] scratch (up to 32 frames inline)
  const scratch = allocAlignedRaw(1024, 64);
  const P_CFG      = scratch.ptr;
  const P_PLAN     = (scratch.ptr + 64) >>> 0;
  const P_EXPORT32 = (scratch.ptr + 128) >>> 0;
  const P_COMMIT32 = (scratch.ptr + 160) >>> 0;
  const P_PROG     = (scratch.ptr + 192) >>> 0;
  const P_OUTPTR   = (scratch.ptr + 208) >>> 0;
  const P_OUTSZ    = (scratch.ptr + 212) >>> 0;
  const P_DIFFVIEW = (scratch.ptr + 224) >>> 0;
  const P_KEY1     = (scratch.ptr + 256) >>> 0;
  const P_BATCH    = (scratch.ptr + 320) >>> 0;
  const P_PAGETBL  = (scratch.ptr + 352) >>> 0;
  const P_FLENS    = (scratch.ptr + 384) >>> 0;

  function statusStringRaw(st) {
    if (!scratch.raw) return `OCELOT_STATUS_${st}`;
    const cstr = exp.ocelot_status_string(st | 0) >>> 0;
    if (cstr === 0) return `OCELOT_STATUS_${st}`;
    syncViews();
    let end = cstr;
    while (end < cachedU8.length && cachedU8[end] !== 0) end++;
    return UTF8_DECODER.decode(cachedU8.subarray(cstr, end));
  }

  function checkStatus(st, where) {
    if (st !== 0) {
      const err = new Error(`${where} failed: ${statusStringRaw(st)} (${st})`);
      err.status = st;
      throw err;
    }
  }

  function assertModuleAlive(where = 'OcelotWasmModule') {
    if (scratch.raw === 0) {
      checkStatus(OcelotStatus.INVALID_INPUT, `${where} already destroyed`);
    }
  }

  function statusString(st) {
    assertModuleAlive('statusString');
    if (typeof st !== 'number' || !Number.isInteger(st) || st < -0x80000000 || st > 0x7fffffff) {
      throw new RangeError(`Invalid status integer: ${st}`);
    }
    return statusStringRaw(st);
  }

  function u8View(ptr, len) {
    assertModuleAlive('u8View');
    if (!Number.isInteger(ptr) || ptr < 0 || !Number.isInteger(len) || len < 0) {
      throw new RangeError(`Invalid u8View(ptr=${ptr}, len=${len})`);
    }
    syncViews();
    if (ptr + len > cachedBuf.byteLength) {
      throw new RangeError(`u8View(ptr=${ptr}, len=${len}) exceeds WASM memory (${cachedBuf.byteLength})`);
    }
    return new Uint8Array(cachedBuf, ptr >>> 0, len >>> 0);
  }

  function allocBuffer(byteLength, align = 64) {
    assertModuleAlive('allocBuffer');
    let slot = allocAlignedRaw(byteLength, align);
    let viewCacheBuf = null;
    let viewCache = null;
    const bufObj = {
      get ptr() {
        return slot ? slot.ptr : 0;
      },
      get byteLength() {
        return slot ? slot.byteLength : 0;
      },
      get view() {
        assertModuleAlive('OcelotWasmBuffer.view');
        if (!slot) throw new Error('OcelotWasmBuffer already freed');
        syncViews();
        if (viewCacheBuf !== cachedBuf) {
          viewCacheBuf = cachedBuf;
          viewCache = new Uint8Array(cachedBuf, slot.ptr, slot.byteLength);
        }
        return viewCache;
      },
      free() {
        if (slot) {
          if (scratch.raw !== 0) exp.free(slot.raw);
          slot = null;
          viewCacheBuf = null;
          viewCache = null;
        }
      },
    };
    return bufObj;
  }

  function checkConfigUint(val, defVal, maxVal, fieldName, statusOnRange = OcelotStatus.INVALID_INPUT) {
    const v = (val === undefined || val === null) ? defVal : val;
    if (typeof v !== 'number' || !Number.isInteger(v)) {
      throw new TypeError(`${fieldName} must be an integer, got ${v}`);
    }
    if (v < 0 || v > maxVal) {
      checkStatus(statusOnRange, fieldName);
    }
    return v;
  }

  function checkCallUint32(val, fieldName, statusOnRange = OcelotStatus.INVALID_INPUT) {
    if (typeof val !== 'number' || !Number.isInteger(val)) {
      throw new TypeError(`${fieldName} must be an integer, got ${val}`);
    }
    if (val < 0 || val > 0xFFFFFFFF) {
      checkStatus(statusOnRange, fieldName);
    }
    return val >>> 0;
  }

  // Clone config Uint8Array fields if backed by WASM memory before any arena malloc (`Carbon O2-02`)
  function sanitizeConfigBytes(cfg) {
    if (!cfg || typeof cfg !== 'object') {
      throw new TypeError('Config must be an object');
    }
    const next = { ...cfg };
    if (next.sessionId instanceof Uint8Array && next.sessionId.buffer === memoryRef.buffer) {
      next.sessionId = new Uint8Array(next.sessionId);
    }
    if (next.exporter32 instanceof Uint8Array && next.exporter32.buffer === memoryRef.buffer) {
      next.exporter32 = new Uint8Array(next.exporter32);
    }
    if (next.remoteCommitment32 instanceof Uint8Array && next.remoteCommitment32.buffer === memoryRef.buffer) {
      next.remoteCommitment32 = new Uint8Array(next.remoteCommitment32);
    }
    return next;
  }

  // Capture TypedArray location BEFORE any WASM allocation that may grow linear memory (`Carbon O2-02`)
  function captureBytesRef(u8) {
    const inWasm = (u8.buffer === memoryRef.buffer);
    return {
      u8,
      inWasm,
      byteOffset: u8.byteOffset >>> 0,
      byteLength: u8.byteLength >>> 0,
    };
  }

  function copyCapturedToWasm(ref, dstPtr, nBytes) {
    if (nBytes === 0) return;
    syncViews();
    if (ref.inWasm) {
      cachedU8.copyWithin(dstPtr >>> 0, ref.byteOffset, (ref.byteOffset + nBytes) >>> 0);
    } else {
      cachedU8.set(ref.u8.subarray(0, nBytes), dstPtr >>> 0);
    }
  }

  function spansOverlap(ptrA, lenA, ptrB, lenB) {
    if (lenA === 0 || lenB === 0) return false;
    return ptrA < ptrB + lenB && ptrB < ptrA + lenA;
  }

  function refsOverlapSlot(refs, slot) {
    if (!slot || !refs) return false;
    for (let i = 0; i < refs.length; i++) {
      const r = refs[i];
      if (r && r.inWasm && r.byteLength > 0 &&
          spansOverlap(r.byteOffset, r.byteLength, slot.ptr, slot.byteLength)) {
        return true;
      }
    }
    return false;
  }

  function withSafeStaging(getSlot, setSlot, bytes, refs, copyFn) {
    const need = Math.max(64, bytes);
    const cur = getSlot();
    const replace = !cur || cur.byteLength < need || refsOverlapSlot(refs, cur);
    const slot = replace ? allocAlignedRaw(need, 64) : cur;
    try {
      copyFn(slot);
    } catch (err) {
      if (replace) exp.free(slot.raw);
      throw err;
    }
    if (replace) {
      if (cur) exp.free(cur.raw);
      setSlot(slot);
    }
    return slot;
  }

  function checkWasmSpan(ptr, count, elemBytes) {
    if (count === 0) return;
    const totalBytes = count * elemBytes;
    if (totalBytes > 0x7FFFFF00) {
      checkStatus(OcelotStatus.INVALID_SIZE, 'WASM byte span overflow');
    }
    if (ptr === 0) {
      checkStatus(OcelotStatus.INVALID_INPUT, 'null WASM pointer');
    }
    syncViews();
    if (ptr + totalBytes > cachedBuf.byteLength) {
      checkStatus(OcelotStatus.INVALID_INPUT, 'WASM span out of linear memory bounds');
    }
  }

  // Zero-copy input resolution: uses existing WASM pointer directly if already in WASM linear memory
  // and disjoint from `arena`, else stages safely without touching detached JS views or freeing overlapping staging!
  function resolveInputBytes(u8, nBytes, arena, getSlot, setSlot) {
    if (nBytes === 0) return 0;
    const ref = captureBytesRef(u8);
    if (ref.inWasm && (!arena || !spansOverlap(ref.byteOffset, nBytes, arena.ptr, arena.byteLength))) {
      return ref.byteOffset;
    }
    const stg = withSafeStaging(getSlot, setSlot, nBytes, [ref], (slot) => {
      copyCapturedToWasm(ref, slot.ptr, nBytes);
    });
    return stg.ptr;
  }

  function validateSingleKey(key, kb) {
    if (!(key instanceof Uint8Array)) {
      throw new TypeError('Key must be a Uint8Array');
    }
    if (key.byteLength !== kb) {
      checkStatus(OcelotStatus.INVALID_SIZE, 'key.byteLength');
    }
  }

  function validateKeyBatch(keys, keyCount, kb) {
    if (!(keys instanceof Uint8Array)) {
      throw new TypeError('Keys batch must be a Uint8Array');
    }
    if (keyCount === undefined || keyCount === null) {
      if (keys.byteLength % kb !== 0) {
        checkStatus(OcelotStatus.INVALID_SIZE, 'keys.byteLength');
      }
      return keys.byteLength / kb;
    }
    if (!Number.isInteger(keyCount) || keyCount < 0) {
      throw new RangeError(`Invalid keyCount: ${keyCount}`);
    }
    const needed = keyCount * kb;
    if (needed > keys.byteLength || needed > 0x7FFFFF00) {
      checkStatus(OcelotStatus.INVALID_SIZE, 'keyCount * keyBytes');
    }
    return keyCount;
  }

  function writeStreamConfig(cfg) {
    if (!cfg || typeof cfg !== 'object') throw new TypeError('OcelotStreamConfig must be an object');
    const keyBytes   = checkConfigUint(cfg.keyBytes, 8, 0xFF, 'OcelotStreamConfig.keyBytes', OcelotStatus.INVALID_SIZE);
    const countWidth = checkConfigUint(cfg.countWidth, OcelotCountWidth.PACKED8, 0xFF, 'OcelotStreamConfig.countWidth');
    const schedule   = checkConfigUint(cfg.schedule, OcelotSchedule.AUTO, 0xFF, 'OcelotStreamConfig.schedule');
    const prf        = checkConfigUint(cfg.prf, OcelotPrf.AES128_MMO, 0xFF, 'OcelotStreamConfig.prf');
    const isa        = checkConfigUint(cfg.isa, OcelotIsa.AUTO, 0xFF, 'OcelotStreamConfig.isa', OcelotStatus.UNSUPPORTED_ISA);
    const flags      = checkConfigUint(cfg.flags, 0, 0xFFFF, 'OcelotStreamConfig.flags', OcelotStatus.UNSUPPORTED_FLAGS);
    const maxKeys    = checkConfigUint(cfg.maxKeys, 0, 0xFFFFFFFF, 'OcelotStreamConfig.maxKeys');
    const maxCells   = checkConfigUint(cfg.maxCells, 0, 0xFFFFFFFF, 'OcelotStreamConfig.maxCells');
    const maxDiff    = checkConfigUint(cfg.maxDiff, 0, 0xFFFFFFFF, 'OcelotStreamConfig.maxDiff');
    const peelGate   = checkConfigUint(cfg.peelGateX100, 0, 0xFFFFFFFF, 'OcelotStreamConfig.peelGateX100');

    if (!(cfg.sessionId instanceof Uint8Array) || cfg.sessionId.byteLength !== 16) {
      throw new TypeError('OcelotStreamConfig.sessionId must be a 16-byte Uint8Array');
    }
    if (cfg.exporter32 !== undefined && cfg.exporter32 !== null) {
      if (!(cfg.exporter32 instanceof Uint8Array) || cfg.exporter32.byteLength !== 32) {
        throw new TypeError('exporter32 must be a 32-byte Uint8Array');
      }
    }
    if (cfg.remoteCommitment32 !== undefined && cfg.remoteCommitment32 !== null) {
      if (!(cfg.remoteCommitment32 instanceof Uint8Array) || cfg.remoteCommitment32.byteLength !== 32) {
        throw new TypeError('remoteCommitment32 must be a 32-byte Uint8Array');
      }
    }

    syncViews();
    cachedU8.fill(0, P_CFG, P_CFG + 48);
    cachedDV.setUint8(P_CFG + 0, keyBytes);
    cachedDV.setUint8(P_CFG + 1, countWidth);
    cachedDV.setUint8(P_CFG + 2, schedule);
    cachedDV.setUint8(P_CFG + 3, prf);
    cachedDV.setUint8(P_CFG + 4, isa);
    cachedDV.setUint16(P_CFG + 6, flags, true);
    cachedDV.setUint32(P_CFG + 8, maxKeys >>> 0, true);
    cachedDV.setUint32(P_CFG + 12, maxCells >>> 0, true);
    cachedDV.setUint32(P_CFG + 16, maxDiff >>> 0, true);
    cachedDV.setUint32(P_CFG + 20, peelGate >>> 0, true);
    cachedU8.set(cfg.sessionId, P_CFG + 24);
    if (cfg.exporter32) {
      cachedU8.set(cfg.exporter32, P_EXPORT32);
      cachedDV.setUint32(P_CFG + 40, P_EXPORT32, true);
    }
    if (cfg.remoteCommitment32) {
      cachedU8.set(cfg.remoteCommitment32, P_COMMIT32);
      cachedDV.setUint32(P_CFG + 44, P_COMMIT32, true);
    }
    return P_CFG;
  }

  function readStreamPlan(ptr) {
    syncViews();
    return {
      encoderWorkspaceBytes: cachedDV.getUint32(ptr + 0, true) >>> 0,
      decoderWorkspaceBytes: cachedDV.getUint32(ptr + 4, true) >>> 0,
      encoderScratchBytes: cachedDV.getUint32(ptr + 8, true) >>> 0,
      decoderScratchBytes: cachedDV.getUint32(ptr + 12, true) >>> 0,
      alignment: cachedDV.getUint32(ptr + 16, true) >>> 0,
      packet0FrameBytes: cachedDV.getUint32(ptr + 20, true) >>> 0,
      wireCellBytes: cachedDV.getUint32(ptr + 24, true) >>> 0,
      wireProfile: cachedDV.getUint8(ptr + 28),
      wireFlags: cachedDV.getUint8(ptr + 29),
      resolvedIsa: cachedDV.getInt32(ptr + 32, true),
    };
  }

  function writeSyncConfig(cfg) {
    if (!cfg || typeof cfg !== 'object') throw new TypeError('OcelotSyncConfig must be an object');
    const keyBytes    = checkConfigUint(cfg.keyBytes, 8, 0xFF, 'OcelotSyncConfig.keyBytes', OcelotStatus.INVALID_SIZE);
    const orientation = checkConfigUint(cfg.orientation, OcelotOrientation.MEMBER_INDEX, 0xFF, 'OcelotSyncConfig.orientation');
    const storage     = checkConfigUint(cfg.storage, OcelotStorage.OWNED_INDEX, 0xFF, 'OcelotSyncConfig.storage');
    const headMoments = checkConfigUint(cfg.headMoments, 12, 0xFF, 'OcelotSyncConfig.headMoments');
    const isa         = checkConfigUint(cfg.isa, OcelotIsa.AUTO, 0xFF, 'OcelotSyncConfig.isa', OcelotStatus.UNSUPPORTED_ISA);
    const flags       = checkConfigUint(cfg.flags, 0, 0xFF, 'OcelotSyncConfig.flags', OcelotStatus.UNSUPPORTED_FLAGS);
    const mtuBytes    = checkConfigUint(cfg.mtuBytes, 0, 0xFFFF, 'OcelotSyncConfig.mtuBytes', OcelotStatus.INVALID_SIZE);
    const maxKeys     = checkConfigUint(cfg.maxKeys, 0, 0xFFFFFFFF, 'OcelotSyncConfig.maxKeys');
    const maxDiff     = checkConfigUint(cfg.maxDiff, 0, 0xFFFFFFFF, 'OcelotSyncConfig.maxDiff');

    if (!(cfg.sessionId instanceof Uint8Array) || cfg.sessionId.byteLength !== 16) {
      throw new TypeError('OcelotSyncConfig.sessionId must be a 16-byte Uint8Array');
    }
    if (cfg.exporter32 !== undefined && cfg.exporter32 !== null) {
      if (!(cfg.exporter32 instanceof Uint8Array) || cfg.exporter32.byteLength !== 32) {
        throw new TypeError('exporter32 must be a 32-byte Uint8Array');
      }
    }

    syncViews();
    cachedU8.fill(0, P_CFG, P_CFG + 36);
    cachedDV.setUint8(P_CFG + 0, keyBytes);
    cachedDV.setUint8(P_CFG + 1, orientation);
    cachedDV.setUint8(P_CFG + 2, storage);
    cachedDV.setUint8(P_CFG + 3, headMoments);
    cachedDV.setUint8(P_CFG + 4, isa);
    cachedDV.setUint8(P_CFG + 5, flags);
    cachedDV.setUint16(P_CFG + 6, mtuBytes, true);
    cachedDV.setUint32(P_CFG + 8, maxKeys >>> 0, true);
    cachedDV.setUint32(P_CFG + 12, maxDiff >>> 0, true);
    cachedU8.set(cfg.sessionId, P_CFG + 16);
    if (cfg.exporter32) {
      cachedU8.set(cfg.exporter32, P_EXPORT32);
      cachedDV.setUint32(P_CFG + 32, P_EXPORT32, true);
    }
    return P_CFG;
  }

  function readSyncPlan(ptr) {
    syncViews();
    return {
      encoderWorkspaceBytes: cachedDV.getUint32(ptr + 0, true) >>> 0,
      decoderWorkspaceBytes: cachedDV.getUint32(ptr + 4, true) >>> 0,
      encoderScratchBytes: cachedDV.getUint32(ptr + 8, true) >>> 0,
      decoderScratchBytes: cachedDV.getUint32(ptr + 12, true) >>> 0,
      alignment: cachedDV.getUint32(ptr + 16, true) >>> 0,
      maxFrameBytes: cachedDV.getUint32(ptr + 20, true) >>> 0,
      canonicalMaxDiff: cachedDV.getUint32(ptr + 24, true) >>> 0,
      resolvedIsa: cachedDV.getInt32(ptr + 28, true),
    };
  }

  function writeKvConfig(cfg) {
    if (!cfg || typeof cfg !== 'object') throw new TypeError('OcelotKvConfig must be an object');
    const keyBytes       = checkConfigUint(cfg.keyBytes, 8, 0xFF, 'OcelotKvConfig.keyBytes', OcelotStatus.INVALID_SIZE);
    const mode           = checkConfigUint(cfg.mode, OcelotKvMode.MAP, 0xFF, 'OcelotKvConfig.mode');
    const valueKind      = checkConfigUint(cfg.valueKind, OcelotKvValueKind.FIXED, 0xFF, 'OcelotKvConfig.valueKind');
    const schedule       = checkConfigUint(cfg.schedule, OcelotSchedule.AUTO, 0xFF, 'OcelotKvConfig.schedule');
    const prf            = checkConfigUint(cfg.prf, OcelotPrf.AES128_MMO, 0xFF, 'OcelotKvConfig.prf');
    const isa            = checkConfigUint(cfg.isa, OcelotIsa.AUTO, 0xFF, 'OcelotKvConfig.isa', OcelotStatus.UNSUPPORTED_ISA);
    const valueSlotBytes = checkConfigUint(cfg.valueSlotBytes, 0, 0xFFFF, 'OcelotKvConfig.valueSlotBytes', OcelotStatus.INVALID_SIZE);
    const flags          = checkConfigUint(cfg.flags, 0, 0xFFFF, 'OcelotKvConfig.flags', OcelotStatus.UNSUPPORTED_FLAGS);
    const maxRecords     = checkConfigUint(cfg.maxRecords, 0, 0xFFFFFFFF, 'OcelotKvConfig.maxRecords');
    const maxCells       = checkConfigUint(cfg.maxCells, 0, 0xFFFFFFFF, 'OcelotKvConfig.maxCells');
    const maxDiff        = checkConfigUint(cfg.maxDiff, 0, 0xFFFFFFFF, 'OcelotKvConfig.maxDiff');

    if (!(cfg.sessionId instanceof Uint8Array) || cfg.sessionId.byteLength !== 16) {
      throw new TypeError('OcelotKvConfig.sessionId must be a 16-byte Uint8Array');
    }
    if (cfg.exporter32 !== undefined && cfg.exporter32 !== null) {
      if (!(cfg.exporter32 instanceof Uint8Array) || cfg.exporter32.byteLength !== 32) {
        throw new TypeError('exporter32 must be a 32-byte Uint8Array');
      }
    }
    if (cfg.remoteCommitment32 !== undefined && cfg.remoteCommitment32 !== null) {
      if (!(cfg.remoteCommitment32 instanceof Uint8Array) || cfg.remoteCommitment32.byteLength !== 32) {
        throw new TypeError('remoteCommitment32 must be a 32-byte Uint8Array');
      }
    }

    syncViews();
    cachedU8.fill(0, P_CFG, P_CFG + 48);
    cachedDV.setUint8(P_CFG + 0, keyBytes);
    cachedDV.setUint8(P_CFG + 1, mode);
    cachedDV.setUint8(P_CFG + 2, valueKind);
    cachedDV.setUint8(P_CFG + 3, schedule);
    cachedDV.setUint8(P_CFG + 4, prf);
    cachedDV.setUint8(P_CFG + 5, isa);
    cachedDV.setUint16(P_CFG + 6, valueSlotBytes, true);
    cachedDV.setUint16(P_CFG + 8, flags, true);
    cachedDV.setUint32(P_CFG + 12, maxRecords >>> 0, true);
    cachedDV.setUint32(P_CFG + 16, maxCells >>> 0, true);
    cachedDV.setUint32(P_CFG + 20, maxDiff >>> 0, true);
    cachedU8.set(cfg.sessionId, P_CFG + 24);
    if (cfg.exporter32) {
      cachedU8.set(cfg.exporter32, P_EXPORT32);
      cachedDV.setUint32(P_CFG + 40, P_EXPORT32, true);
    }
    if (cfg.remoteCommitment32) {
      cachedU8.set(cfg.remoteCommitment32, P_COMMIT32);
      cachedDV.setUint32(P_CFG + 44, P_COMMIT32, true);
    }
    return P_CFG;
  }

  function readKvPlan(ptr) {
    syncViews();
    return {
      alignment: cachedDV.getUint32(ptr + 0, true) >>> 0,
      encoderArenaBytes: cachedDV.getUint32(ptr + 4, true) >>> 0,
      decoderArenaBytes: cachedDV.getUint32(ptr + 8, true) >>> 0,
      mtWorkerScratchBytes: cachedDV.getUint32(ptr + 12, true) >>> 0,
      anchorFrameBytes: cachedDV.getUint32(ptr + 16, true) >>> 0,
      wireCellBytes: cachedDV.getUint32(ptr + 20, true) >>> 0,
      resolvedMaxCells: cachedDV.getUint32(ptr + 24, true) >>> 0,
      resolvedKeyBytes: cachedDV.getUint32(ptr + 28, true) >>> 0,
      resolvedValueSlotBytes: cachedDV.getUint32(ptr + 32, true) >>> 0,
      activeIsa: cachedDV.getInt32(ptr + 36, true),
    };
  }

  function writePageConfig(cfg) {
    if (!cfg || typeof cfg !== 'object') throw new TypeError('OcelotPageConfig must be an object');
    const pageBytes       = checkConfigUint(cfg.pageBytes, 4096, 0xFFFF, 'OcelotPageConfig.pageBytes', OcelotStatus.INVALID_SIZE);
    const mode            = checkConfigUint(cfg.mode, OcelotPageMode.PATCH_1RTT, 0xFF, 'OcelotPageConfig.mode');
    const subpageCorrectT = checkConfigUint(cfg.subpageCorrectT, 0, 0xFF, 'OcelotPageConfig.subpageCorrectT');
    const schedule        = checkConfigUint(cfg.schedule, OcelotSchedule.AUTO, 0xFF, 'OcelotPageConfig.schedule');
    const prf             = checkConfigUint(cfg.prf, OcelotPrf.AES128_MMO, 0xFF, 'OcelotPageConfig.prf');
    const isa             = checkConfigUint(cfg.isa, OcelotIsa.AUTO, 0xFF, 'OcelotPageConfig.isa', OcelotStatus.UNSUPPORTED_ISA);
    const flags           = checkConfigUint(cfg.flags, 0, 0xFF, 'OcelotPageConfig.flags', OcelotStatus.UNSUPPORTED_FLAGS);
    const maxPages        = checkConfigUint(cfg.maxPages, 0, 0xFFFFFFFF, 'OcelotPageConfig.maxPages');
    const maxDirtyPages   = checkConfigUint(cfg.maxDirtyPages, 0, 0xFFFFFFFF, 'OcelotPageConfig.maxDirtyPages');
    const maxCells        = checkConfigUint(cfg.maxCells, 0, 0xFFFFFFFF, 'OcelotPageConfig.maxCells');

    if (!(cfg.sessionId instanceof Uint8Array) || cfg.sessionId.byteLength !== 16) {
      throw new TypeError('OcelotPageConfig.sessionId must be a 16-byte Uint8Array');
    }
    if (cfg.exporter32 !== undefined && cfg.exporter32 !== null) {
      if (!(cfg.exporter32 instanceof Uint8Array) || cfg.exporter32.byteLength !== 32) {
        throw new TypeError('exporter32 must be a 32-byte Uint8Array');
      }
    }

    syncViews();
    cachedU8.fill(0, P_CFG, P_CFG + 44);
    cachedDV.setUint16(P_CFG + 0, pageBytes, true);
    cachedDV.setUint8(P_CFG + 2, mode);
    cachedDV.setUint8(P_CFG + 3, subpageCorrectT);
    cachedDV.setUint8(P_CFG + 4, schedule);
    cachedDV.setUint8(P_CFG + 5, prf);
    cachedDV.setUint8(P_CFG + 6, isa);
    cachedDV.setUint8(P_CFG + 7, flags);
    cachedDV.setUint32(P_CFG + 8, maxPages >>> 0, true);
    cachedDV.setUint32(P_CFG + 12, maxDirtyPages >>> 0, true);
    cachedDV.setUint32(P_CFG + 16, maxCells >>> 0, true);
    cachedU8.set(cfg.sessionId, P_CFG + 20);
    if (cfg.exporter32) {
      cachedU8.set(cfg.exporter32, P_EXPORT32);
      cachedDV.setUint32(P_CFG + 40, P_EXPORT32, true);
    }
    return P_CFG;
  }

  function readPagePlan(ptr) {
    syncViews();
    return {
      alignment: cachedDV.getUint32(ptr + 0, true) >>> 0,
      workspaceBytes: cachedDV.getUint32(ptr + 4, true) >>> 0,
      mtWorkerScratchBytes: cachedDV.getUint32(ptr + 8, true) >>> 0,
      sketchCellBytes: cachedDV.getUint32(ptr + 12, true) >>> 0,
      anchorSketchBytes: cachedDV.getUint32(ptr + 16, true) >>> 0,
      maxPatchBytes: cachedDV.getUint32(ptr + 20, true) >>> 0,
      resolvedPageBytes: cachedDV.getUint32(ptr + 24, true) >>> 0,
      resolvedSubblockBytes: cachedDV.getUint32(ptr + 28, true) >>> 0,
      resolvedCorrectT: cachedDV.getUint32(ptr + 32, true) >>> 0,
      resolvedMaxCells: cachedDV.getUint32(ptr + 36, true) >>> 0,
      activeIsa: cachedDV.getInt32(ptr + 40, true),
    };
  }

  function readDiffView() {
    syncViews();
    const rPtr = cachedDV.getUint32(P_DIFFVIEW + 0, true) >>> 0;
    const rCnt = cachedDV.getUint32(P_DIFFVIEW + 4, true) >>> 0;
    const rKb  = cachedDV.getUint32(P_DIFFVIEW + 8, true) >>> 0;
    const lPtr = cachedDV.getUint32(P_DIFFVIEW + 12, true) >>> 0;
    const lCnt = cachedDV.getUint32(P_DIFFVIEW + 16, true) >>> 0;
    const lKb  = cachedDV.getUint32(P_DIFFVIEW + 20, true) >>> 0;
    return {
      remoteOnly: {
        ptr: rPtr,
        count: rCnt,
        keyBytes: rKb,
        bytes: rCnt > 0 && rPtr !== 0 ? new Uint8Array(cachedBuf, rPtr, rCnt * rKb) : new Uint8Array(0),
      },
      localOnly: {
        ptr: lPtr,
        count: lCnt,
        keyBytes: lKb,
        bytes: lCnt > 0 && lPtr !== 0 ? new Uint8Array(cachedBuf, lPtr, lCnt * lKb) : new Uint8Array(0),
      },
    };
  }

  function planStream(config, maxThreads = 1) {
    assertModuleAlive('planStream');
    const nt = checkCallUint32(maxThreads, 'maxThreads');
    const pCfg = writeStreamConfig(config);
    checkStatus(exp.ocelot_stream_plan(pCfg, nt, P_PLAN), 'ocelot_stream_plan');
    return readStreamPlan(P_PLAN);
  }

  function planSync(config, maxThreads = 1) {
    assertModuleAlive('planSync');
    const nt = checkCallUint32(maxThreads, 'maxThreads');
    const pCfg = writeSyncConfig(config);
    checkStatus(exp.ocelot_sync_plan(pCfg, nt, P_PLAN), 'ocelot_sync_plan');
    return readSyncPlan(P_PLAN);
  }

  function planKv(config, maxThreads = 1) {
    assertModuleAlive('planKv');
    const nt = checkCallUint32(maxThreads, 'maxThreads');
    const pCfg = writeKvConfig(config);
    checkStatus(exp.ocelot_kv_plan(pCfg, nt, P_PLAN), 'ocelot_kv_plan');
    return readKvPlan(P_PLAN);
  }

  function planPage(config, maxThreads = 1) {
    assertModuleAlive('planPage');
    const nt = checkCallUint32(maxThreads, 'maxThreads');
    const pCfg = writePageConfig(config);
    checkStatus(exp.ocelot_page_plan(pCfg, nt, P_PLAN), 'ocelot_page_plan');
    return readPagePlan(P_PLAN);
  }

  function decodeStreamWireHeader(frame) {
    assertModuleAlive('decodeStreamWireHeader');
    if (!(frame instanceof Uint8Array)) throw new TypeError('Frame must be a Uint8Array');
    const nBytes = frame.byteLength >>> 0;
    const ptr = resolveInputBytes(frame, nBytes, scratch, () => hdrStaging, (s) => { hdrStaging = s; });
    syncViews();
    cachedU8.fill(0, P_CFG, P_CFG + 48);
    checkStatus(
      exp.ocelot_stream_wire_header_decode(ptr, nBytes, P_CFG, P_OUTSZ),
      'ocelot_stream_wire_header_decode'
    );
    syncViews();
    return {
      magic: cachedDV.getUint32(P_CFG + 0, true) >>> 0,
      versionMajor: cachedDV.getUint8(P_CFG + 4),
      versionMinor: cachedDV.getUint8(P_CFG + 5),
      profile: cachedDV.getUint8(P_CFG + 6),
      flags: cachedDV.getUint8(P_CFG + 7),
      cellStart: cachedDV.getUint32(P_CFG + 8, true) >>> 0,
      cellCount: cachedDV.getUint32(P_CFG + 12, true) >>> 0,
      sessionId: new Uint8Array(cachedBuf.slice(P_CFG + 16, P_CFG + 32)),
      vtcSum128: new Uint8Array(cachedBuf.slice(P_CFG + 32, P_CFG + 48)),
      headerBytes: cachedDV.getUint32(P_OUTSZ, true) >>> 0,
    };
  }

  function decodeSyncWireHeader(frame) {
    assertModuleAlive('decodeSyncWireHeader');
    if (!(frame instanceof Uint8Array)) throw new TypeError('Frame must be a Uint8Array');
    const nBytes = frame.byteLength >>> 0;
    const ptr = resolveInputBytes(frame, nBytes, scratch, () => hdrStaging, (s) => { hdrStaging = s; });
    syncViews();
    cachedU8.fill(0, P_CFG, P_CFG + 16);
    checkStatus(
      exp.ocelot_sync_wire_header_decode(ptr, nBytes, P_CFG),
      'ocelot_sync_wire_header_decode'
    );
    syncViews();
    return {
      magic: cachedDV.getUint32(P_CFG + 0, true) >>> 0,
      versionMajor: cachedDV.getUint8(P_CFG + 4),
      versionMinor: cachedDV.getUint8(P_CFG + 5),
      keyBytes: cachedDV.getUint8(P_CFG + 6),
      flags: cachedDV.getUint8(P_CFG + 7),
      sessionTag32: cachedDV.getUint32(P_CFG + 8, true) >>> 0,
      frameSeq: cachedDV.getUint16(P_CFG + 12, true),
      bitLen: cachedDV.getUint16(P_CFG + 14, true),
      headerBytes: 16,
    };
  }

  function decodeKvWireHeader(frame) {
    assertModuleAlive('decodeKvWireHeader');
    if (!(frame instanceof Uint8Array)) throw new TypeError('Frame must be a Uint8Array');
    const nBytes = frame.byteLength >>> 0;
    const ptr = resolveInputBytes(frame, nBytes, scratch, () => hdrStaging, (s) => { hdrStaging = s; });
    syncViews();
    cachedU8.fill(0, P_CFG, P_CFG + 52);
    checkStatus(
      exp.ocelot_kv_wire_header_decode(ptr, nBytes, P_CFG, P_OUTSZ),
      'ocelot_kv_wire_header_decode'
    );
    syncViews();
    return {
      magic: cachedDV.getUint32(P_CFG + 0, true) >>> 0,
      versionMajor: cachedDV.getUint8(P_CFG + 4),
      versionMinor: cachedDV.getUint8(P_CFG + 5),
      keyBytes: cachedDV.getUint8(P_CFG + 6),
      modeFlags: cachedDV.getUint8(P_CFG + 7),
      valueSlotBytes: cachedDV.getUint16(P_CFG + 8, true),
      cellStart: cachedDV.getUint32(P_CFG + 12, true) >>> 0,
      cellCount: cachedDV.getUint32(P_CFG + 16, true) >>> 0,
      sessionId: new Uint8Array(cachedBuf.slice(P_CFG + 20, P_CFG + 36)),
      vtcSum128: new Uint8Array(cachedBuf.slice(P_CFG + 36, P_CFG + 52)),
      headerBytes: cachedDV.getUint32(P_OUTSZ, true) >>> 0,
    };
  }

  function createStreamEncoder(config) {
    assertModuleAlive('createStreamEncoder');
    let activeConfig = sanitizeConfigBytes(config);
    let activePlan = planStream(activeConfig, 1);
    let kb = (activeConfig.keyBytes && activeConfig.keyBytes > 0) ? activeConfig.keyBytes : 8;
    let arena = allocAlignedRaw(activePlan.encoderWorkspaceBytes, activePlan.alignment || 64);
    let handle = 0;
    try {
      const pCfg = writeStreamConfig(activeConfig);
      checkStatus(
        exp.ocelot_stream_encoder_init(pCfg, arena.ptr, arena.byteLength, 0, P_OUTPTR),
        'ocelot_stream_encoder_init'
      );
      syncViews();
      handle = cachedDV.getUint32(P_OUTPTR, true) >>> 0;
    } catch (err) {
      exp.free(arena.raw);
      arena = null;
      throw err;
    }
    let staging = null;
    let frameSlot = null;

    function ensureAlive() {
      assertModuleAlive('StreamEncoder');
      if (!handle) checkStatus(OcelotStatus.INVALID_INPUT, 'StreamEncoder destroyed');
    }

    function ensureFrameSlot(bytes) {
      if (!frameSlot || frameSlot.byteLength < bytes) {
        const next = allocAlignedRaw(bytes, 64);
        if (frameSlot) exp.free(frameSlot.raw);
        frameSlot = next;
      }
      return frameSlot;
    }

    function frameBytes(cellStart, cellCount) {
      ensureAlive();
      const cs = checkCallUint32(cellStart, 'cellStart');
      const cc = checkCallUint32(cellCount, 'cellCount');
      writeStreamConfig(activeConfig);
      checkStatus(exp.ocelot_stream_plan(P_CFG, 1, P_PLAN), 'ocelot_stream_plan');
      checkStatus(
        exp.ocelot_stream_frame_bytes(P_PLAN, cs, cc, P_OUTSZ),
        'ocelot_stream_frame_bytes'
      );
      syncViews();
      return cachedDV.getUint32(P_OUTSZ, true) >>> 0;
    }

    const obj = {
      get plan() { return activePlan; },
      ingestFromWasm(keysPtr, keyCount) {
        ensureAlive();
        const ptr = checkCallUint32(keysPtr, 'keysPtr');
        const cnt = checkCallUint32(keyCount, 'keyCount');
        checkWasmSpan(ptr, cnt, kb);
        checkStatus(
          exp.ocelot_stream_encoder_ingest_batch(handle, ptr, cnt),
          'ocelot_stream_encoder_ingest_batch'
        );
      },
      ingestBatch(keys, keyCount) {
        ensureAlive();
        const cnt = validateKeyBatch(keys, keyCount, kb);
        if (cnt === 0) return;
        const nBytes = cnt * kb;
        const ptr = resolveInputBytes(keys, nBytes, arena, () => staging, (s) => { staging = s; });
        checkStatus(
          exp.ocelot_stream_encoder_ingest_batch(handle, ptr, cnt),
          'ocelot_stream_encoder_ingest_batch'
        );
      },
      addKey(key) {
        ensureAlive();
        validateSingleKey(key, kb);
        const ref = captureBytesRef(key);
        copyCapturedToWasm(ref, P_KEY1, kb);
        checkStatus(exp.ocelot_stream_encoder_add_key(handle, P_KEY1), 'ocelot_stream_encoder_add_key');
      },
      removeKey(key) {
        ensureAlive();
        validateSingleKey(key, kb);
        const ref = captureBytesRef(key);
        copyCapturedToWasm(ref, P_KEY1, kb);
        checkStatus(exp.ocelot_stream_encoder_remove_key(handle, P_KEY1), 'ocelot_stream_encoder_remove_key');
      },
      mergePartial(src) {
        ensureAlive();
        const getSrc = (src && typeof src === 'object') ? streamEncHandles.get(src) : null;
        if (!getSrc) throw new TypeError('src must be a StreamEncoder from the same OcelotWasmModule');
        const srcHandle = getSrc();
        if (!srcHandle) checkStatus(OcelotStatus.INVALID_INPUT, 'StreamEncoder destroyed');
        checkStatus(
          exp.ocelot_stream_encoder_merge_partial(handle, srcHandle),
          'ocelot_stream_encoder_merge_partial'
        );
      },
      commitment() {
        ensureAlive();
        checkStatus(
          exp.ocelot_stream_encoder_commitment(handle, P_COMMIT32),
          'ocelot_stream_encoder_commitment'
        );
        syncViews();
        return new Uint8Array(cachedBuf.slice(P_COMMIT32, P_COMMIT32 + 32));
      },
      frameBytes,
      emitCellsView(cellStart, cellCount) {
        ensureAlive();
        const cs = checkCallUint32(cellStart, 'cellStart');
        const cc = checkCallUint32(cellCount, 'cellCount');
        const needed = frameBytes(cs, cc);
        const slot = ensureFrameSlot(needed + 64);
        checkStatus(
          exp.ocelot_stream_encoder_emit_cells(handle, cs, cc, slot.ptr, slot.byteLength, P_OUTSZ),
          'ocelot_stream_encoder_emit_cells'
        );
        syncViews();
        const written = cachedDV.getUint32(P_OUTSZ, true) >>> 0;
        return new Uint8Array(cachedBuf, slot.ptr, written);
      },
      emitCells(cellStart, cellCount) {
        return new Uint8Array(this.emitCellsView(cellStart, cellCount));
      },
      reset(nextConfig = null, keepKeys = false) {
        ensureAlive();
        const cleanNext = nextConfig ? sanitizeConfigBytes(nextConfig) : null;
        const nextPlan = cleanNext ? planStream(cleanNext, 1) : null;
        if (cleanNext && nextPlan && !keepKeys) {
          const useNew = nextPlan.encoderWorkspaceBytes > arena.byteLength;
          const dstArena = useNew
            ? allocAlignedRaw(nextPlan.encoderWorkspaceBytes, nextPlan.alignment || 64)
            : arena;
          try {
            const pNext = writeStreamConfig(cleanNext);
            checkStatus(
              exp.ocelot_stream_encoder_init(pNext, dstArena.ptr, dstArena.byteLength, 0, P_OUTPTR),
              'ocelot_stream_encoder_init'
            );
            syncViews();
            handle = cachedDV.getUint32(P_OUTPTR, true) >>> 0;
          } catch (err) {
            if (useNew) exp.free(dstArena.raw);
            throw err;
          }
          if (useNew) {
            exp.free(arena.raw);
            arena = dstArena;
          }
        } else {
          const pNext = cleanNext ? writeStreamConfig(cleanNext) : 0;
          checkStatus(
            exp.ocelot_stream_encoder_reset(handle, pNext, 0, keepKeys ? 1 : 0),
            'ocelot_stream_encoder_reset'
          );
        }
        if (cleanNext && nextPlan) {
          activeConfig = cleanNext;
          activePlan = nextPlan;
          kb = (activeConfig.keyBytes && activeConfig.keyBytes > 0) ? activeConfig.keyBytes : 8;
        }
      },
      destroy() {
        handle = 0;
        liveChildren.delete(obj);
        if (scratch.raw !== 0) {
          if (staging) exp.free(staging.raw);
          if (frameSlot) exp.free(frameSlot.raw);
          if (arena) exp.free(arena.raw);
        }
        staging = null;
        frameSlot = null;
        arena = null;
      },
    };
    streamEncHandles.set(obj, () => handle);
    liveChildren.add(obj);
    return obj;
  }

  function createStreamDecoder(config) {
    assertModuleAlive('createStreamDecoder');
    let activeConfig = sanitizeConfigBytes(config);
    let activePlan = planStream(activeConfig, 1);
    let kb = (activeConfig.keyBytes && activeConfig.keyBytes > 0) ? activeConfig.keyBytes : 8;
    let arena = allocAlignedRaw(activePlan.decoderWorkspaceBytes, activePlan.alignment || 64);
    let handle = 0;
    try {
      const pCfg = writeStreamConfig(activeConfig);
      checkStatus(
        exp.ocelot_stream_decoder_init(pCfg, arena.ptr, arena.byteLength, 0, P_OUTPTR),
        'ocelot_stream_decoder_init'
      );
      syncViews();
      handle = cachedDV.getUint32(P_OUTPTR, true) >>> 0;
    } catch (err) {
      exp.free(arena.raw);
      arena = null;
      throw err;
    }
    let staging = null;

    function ensureAlive() {
      assertModuleAlive('StreamDecoder');
      if (!handle) checkStatus(OcelotStatus.INVALID_INPUT, 'StreamDecoder destroyed');
    }

    const obj = {
      get plan() { return activePlan; },
      ingestLocalFromWasm(keysPtr, keyCount) {
        ensureAlive();
        const ptr = checkCallUint32(keysPtr, 'keysPtr');
        const cnt = checkCallUint32(keyCount, 'keyCount');
        checkWasmSpan(ptr, cnt, kb);
        checkStatus(
          exp.ocelot_stream_decoder_ingest_local_batch(handle, ptr, cnt),
          'ocelot_stream_decoder_ingest_local_batch'
        );
      },
      ingestLocalBatch(keys, keyCount) {
        ensureAlive();
        const cnt = validateKeyBatch(keys, keyCount, kb);
        if (cnt === 0) return;
        const nBytes = cnt * kb;
        const ptr = resolveInputBytes(keys, nBytes, arena, () => staging, (s) => { staging = s; });
        checkStatus(
          exp.ocelot_stream_decoder_ingest_local_batch(handle, ptr, cnt),
          'ocelot_stream_decoder_ingest_local_batch'
        );
      },
      ingestFrameFromWasm(framePtr, frameBytes) {
        ensureAlive();
        const ptr = checkCallUint32(framePtr, 'framePtr');
        const fb = checkCallUint32(frameBytes, 'frameBytes');
        checkWasmSpan(ptr, fb, 1);
        checkStatus(
          exp.ocelot_stream_decoder_ingest_frame(handle, ptr, fb),
          'ocelot_stream_decoder_ingest_frame'
        );
      },
      ingestFrame(frame) {
        ensureAlive();
        if (!(frame instanceof Uint8Array)) throw new TypeError('Frame must be a Uint8Array');
        const nBytes = frame.byteLength >>> 0;
        const ptr = resolveInputBytes(frame, nBytes, arena, () => staging, (s) => { staging = s; });
        checkStatus(
          exp.ocelot_stream_decoder_ingest_frame(handle, ptr, nBytes),
          'ocelot_stream_decoder_ingest_frame'
        );
      },
      hasAnchor() {
        ensureAlive();
        return (exp.ocelot_stream_decoder_has_anchor(handle) >>> 0) !== 0;
      },
      contiguousPrefixCells() {
        ensureAlive();
        return exp.ocelot_stream_decoder_contiguous_prefix_cells(handle) >>> 0;
      },
      poll(workBudget = 0xffffffff, forceAttempt = false) {
        ensureAlive();
        const wb = checkCallUint32(workBudget, 'workBudget');
        checkStatus(
          exp.ocelot_stream_decoder_poll(handle, wb, forceAttempt ? 1 : 0, P_PROG),
          'ocelot_stream_decoder_poll'
        );
        syncViews();
        return {
          kind: cachedDV.getInt32(P_PROG + 0, true),
          remoteCount: cachedDV.getUint32(P_PROG + 4, true) >>> 0,
          localCount: cachedDV.getUint32(P_PROG + 8, true) >>> 0,
        };
      },
      diffView() {
        ensureAlive();
        checkStatus(
          exp.ocelot_stream_decoder_diff_view(handle, P_DIFFVIEW),
          'ocelot_stream_decoder_diff_view'
        );
        return readDiffView();
      },
      reset(nextConfig = null, keepKeys = false) {
        ensureAlive();
        const cleanNext = nextConfig ? sanitizeConfigBytes(nextConfig) : null;
        const nextPlan = cleanNext ? planStream(cleanNext, 1) : null;
        if (cleanNext && nextPlan && !keepKeys) {
          const useNew = nextPlan.decoderWorkspaceBytes > arena.byteLength;
          const dstArena = useNew
            ? allocAlignedRaw(nextPlan.decoderWorkspaceBytes, nextPlan.alignment || 64)
            : arena;
          try {
            const pNext = writeStreamConfig(cleanNext);
            checkStatus(
              exp.ocelot_stream_decoder_init(pNext, dstArena.ptr, dstArena.byteLength, 0, P_OUTPTR),
              'ocelot_stream_decoder_init'
            );
            syncViews();
            handle = cachedDV.getUint32(P_OUTPTR, true) >>> 0;
          } catch (err) {
            if (useNew) exp.free(dstArena.raw);
            throw err;
          }
          if (useNew) {
            exp.free(arena.raw);
            arena = dstArena;
          }
        } else {
          const pNext = cleanNext ? writeStreamConfig(cleanNext) : 0;
          checkStatus(
            exp.ocelot_stream_decoder_reset(handle, pNext, 0, keepKeys ? 1 : 0),
            'ocelot_stream_decoder_reset'
          );
        }
        if (cleanNext && nextPlan) {
          activeConfig = cleanNext;
          activePlan = nextPlan;
          kb = (activeConfig.keyBytes && activeConfig.keyBytes > 0) ? activeConfig.keyBytes : 8;
        }
      },
      destroy() {
        handle = 0;
        liveChildren.delete(obj);
        if (scratch.raw !== 0) {
          if (staging) exp.free(staging.raw);
          if (arena) exp.free(arena.raw);
        }
        staging = null;
        arena = null;
      },
    };
    liveChildren.add(obj);
    return obj;
  }

  function createSyncEncoder(config) {
    assertModuleAlive('createSyncEncoder');
    let activeConfig = sanitizeConfigBytes(config);
    let activePlan = planSync(activeConfig, 1);
    let kb = (activeConfig.keyBytes && activeConfig.keyBytes > 0) ? activeConfig.keyBytes : 8;
    let arena = allocAlignedRaw(activePlan.encoderWorkspaceBytes, activePlan.alignment || 64);
    let frameSlot = null;
    let handle = 0;
    try {
      frameSlot = allocAlignedRaw(activePlan.maxFrameBytes, 64);
      const pCfg = writeSyncConfig(activeConfig);
      checkStatus(
        exp.ocelot_sync_encoder_init(pCfg, arena.ptr, arena.byteLength, 0, P_OUTPTR),
        'ocelot_sync_encoder_init'
      );
      syncViews();
      handle = cachedDV.getUint32(P_OUTPTR, true) >>> 0;
    } catch (err) {
      if (frameSlot) { exp.free(frameSlot.raw); frameSlot = null; }
      if (arena) { exp.free(arena.raw); arena = null; }
      throw err;
    }
    let staging = null;

    function ensureAlive() {
      assertModuleAlive('SyncEncoder');
      if (!handle) checkStatus(OcelotStatus.INVALID_INPUT, 'SyncEncoder destroyed');
    }

    function ensureFrameSlot(bytes) {
      if (!frameSlot || frameSlot.byteLength < bytes) {
        const next = allocAlignedRaw(bytes, 64);
        if (frameSlot) exp.free(frameSlot.raw);
        frameSlot = next;
      }
      return frameSlot;
    }

    const obj = {
      get plan() { return activePlan; },
      ingestFromWasm(keysPtr, keyCount) {
        ensureAlive();
        const ptr = checkCallUint32(keysPtr, 'keysPtr');
        const cnt = checkCallUint32(keyCount, 'keyCount');
        checkWasmSpan(ptr, cnt, kb);
        checkStatus(
          exp.ocelot_sync_encoder_ingest_batch(handle, ptr, cnt),
          'ocelot_sync_encoder_ingest_batch'
        );
      },
      ingestBatch(keys, keyCount) {
        ensureAlive();
        const cnt = validateKeyBatch(keys, keyCount, kb);
        if (cnt === 0) {
          // Astra O2-08: forward empty batch to C++ so post-emit OCELOT_BAD_STATE is enforced!
          checkStatus(
            exp.ocelot_sync_encoder_ingest_batch(handle, 0, 0),
            'ocelot_sync_encoder_ingest_batch'
          );
          return;
        }
        const nBytes = cnt * kb;
        const ptr = resolveInputBytes(keys, nBytes, arena, () => staging, (s) => { staging = s; });
        checkStatus(
          exp.ocelot_sync_encoder_ingest_batch(handle, ptr, cnt),
          'ocelot_sync_encoder_ingest_batch'
        );
      },
      mergePartial(src) {
        ensureAlive();
        const getSrc = (src && typeof src === 'object') ? syncEncHandles.get(src) : null;
        if (!getSrc) throw new TypeError('src must be a SyncEncoder from the same OcelotWasmModule');
        const srcHandle = getSrc();
        if (!srcHandle) checkStatus(OcelotStatus.INVALID_INPUT, 'SyncEncoder destroyed');
        checkStatus(
          exp.ocelot_sync_encoder_merge_partial(handle, srcHandle),
          'ocelot_sync_encoder_merge_partial'
        );
      },
      emitFrameView() {
        ensureAlive();
        const slot = ensureFrameSlot(activePlan.maxFrameBytes);
        checkStatus(
          exp.ocelot_sync_encoder_emit_frame(handle, slot.ptr, slot.byteLength, P_OUTSZ),
          'ocelot_sync_encoder_emit_frame'
        );
        syncViews();
        const written = cachedDV.getUint32(P_OUTSZ, true) >>> 0;
        return new Uint8Array(cachedBuf, slot.ptr, written);
      },
      emitFrame() {
        return new Uint8Array(this.emitFrameView());
      },
      reset(nextConfig = null) {
        ensureAlive();
        const cleanNext = nextConfig ? sanitizeConfigBytes(nextConfig) : null;
        const nextPlan = cleanNext ? planSync(cleanNext, 1) : null;
        let nextSlot = null;
        if (nextPlan && (!frameSlot || frameSlot.byteLength < nextPlan.maxFrameBytes)) {
          nextSlot = allocAlignedRaw(nextPlan.maxFrameBytes, 64);
        }
        if (cleanNext && nextPlan && nextPlan.encoderWorkspaceBytes > arena.byteLength) {
          const nextArena = allocAlignedRaw(nextPlan.encoderWorkspaceBytes, nextPlan.alignment || 64);
          try {
            const pNext = writeSyncConfig(cleanNext);
            checkStatus(
              exp.ocelot_sync_encoder_init(pNext, nextArena.ptr, nextArena.byteLength, 0, P_OUTPTR),
              'ocelot_sync_encoder_init'
            );
            syncViews();
            handle = cachedDV.getUint32(P_OUTPTR, true) >>> 0;
          } catch (err) {
            exp.free(nextArena.raw);
            if (nextSlot) exp.free(nextSlot.raw);
            throw err;
          }
          exp.free(arena.raw);
          arena = nextArena;
        } else {
          const pNext = writeSyncConfig(cleanNext ?? activeConfig);
          try {
            checkStatus(exp.ocelot_sync_encoder_reset(handle, pNext, 0), 'ocelot_sync_encoder_reset');
          } catch (err) {
            if (nextSlot) exp.free(nextSlot.raw);
            throw err;
          }
        }
        if (nextSlot) {
          if (frameSlot) exp.free(frameSlot.raw);
          frameSlot = nextSlot;
        }
        if (cleanNext && nextPlan) {
          activeConfig = cleanNext;
          activePlan = nextPlan;
          kb = (activeConfig.keyBytes && activeConfig.keyBytes > 0) ? activeConfig.keyBytes : 8;
        }
      },
      destroy() {
        handle = 0;
        liveChildren.delete(obj);
        if (scratch.raw !== 0) {
          if (staging) exp.free(staging.raw);
          if (frameSlot) exp.free(frameSlot.raw);
          if (arena) exp.free(arena.raw);
        }
        staging = null;
        frameSlot = null;
        arena = null;
      },
    };
    syncEncHandles.set(obj, () => handle);
    liveChildren.add(obj);
    return obj;
  }

  function createSyncDecoder(config) {
    assertModuleAlive('createSyncDecoder');
    let activeConfig = sanitizeConfigBytes(config);
    let activePlan = planSync(activeConfig, 1);
    let kb = (activeConfig.keyBytes && activeConfig.keyBytes > 0) ? activeConfig.keyBytes : 8;
    let arena = allocAlignedRaw(activePlan.decoderWorkspaceBytes, activePlan.alignment || 64);
    let handle = 0;
    try {
      const pCfg = writeSyncConfig(activeConfig);
      checkStatus(
        exp.ocelot_sync_decoder_init(pCfg, arena.ptr, arena.byteLength, 0, P_OUTPTR),
        'ocelot_sync_decoder_init'
      );
      syncViews();
      handle = cachedDV.getUint32(P_OUTPTR, true) >>> 0;
    } catch (err) {
      exp.free(arena.raw);
      arena = null;
      throw err;
    }
    let staging = null;
    let sortedHold = null;

    function ensureAlive() {
      assertModuleAlive('SyncDecoder');
      if (!handle) checkStatus(OcelotStatus.INVALID_INPUT, 'SyncDecoder destroyed');
    }

    const obj = {
      get plan() { return activePlan; },
      ingestLocalFromWasm(keysPtr, keyCount) {
        ensureAlive();
        const ptr = checkCallUint32(keysPtr, 'keysPtr');
        const cnt = checkCallUint32(keyCount, 'keyCount');
        checkWasmSpan(ptr, cnt, kb);
        checkStatus(
          exp.ocelot_sync_decoder_ingest_local_batch(handle, ptr, cnt),
          'ocelot_sync_decoder_ingest_local_batch'
        );
      },
      ingestLocalBatch(keys, keyCount) {
        ensureAlive();
        const cnt = validateKeyBatch(keys, keyCount, kb);
        if (cnt === 0) {
          // Astra O2-08: forward empty batch to C++ so SORTED_VIEW / post-frame BAD_STATE is enforced!
          checkStatus(
            exp.ocelot_sync_decoder_ingest_local_batch(handle, 0, 0),
            'ocelot_sync_decoder_ingest_local_batch'
          );
          return;
        }
        const nBytes = cnt * kb;
        const ptr = resolveInputBytes(keys, nBytes, arena, () => staging, (s) => { staging = s; });
        checkStatus(
          exp.ocelot_sync_decoder_ingest_local_batch(handle, ptr, cnt),
          'ocelot_sync_decoder_ingest_local_batch'
        );
      },
      setSortedLocalFromWasm(sortedKeysPtr, keyCount) {
        ensureAlive();
        const ptr = checkCallUint32(sortedKeysPtr, 'sortedKeysPtr');
        const cnt = checkCallUint32(keyCount, 'keyCount');
        checkWasmSpan(ptr, cnt, kb);
        checkStatus(
          exp.ocelot_sync_decoder_set_sorted_local(handle, ptr, cnt),
          'ocelot_sync_decoder_set_sorted_local'
        );
      },
      setSortedLocal(sortedKeys, keyCount) {
        ensureAlive();
        const cnt = validateKeyBatch(sortedKeys, keyCount, kb);
        const copyBytes = cnt * kb;
        const ref = captureBytesRef(sortedKeys);
        const nextHold = allocAlignedRaw(Math.max(1, copyBytes), 64);
        try {
          copyCapturedToWasm(ref, nextHold.ptr, copyBytes);
          checkStatus(
            exp.ocelot_sync_decoder_set_sorted_local(handle, cnt > 0 ? nextHold.ptr : 0, cnt),
            'ocelot_sync_decoder_set_sorted_local'
          );
        } catch (err) {
          exp.free(nextHold.raw);
          throw err;
        }
        if (sortedHold) exp.free(sortedHold.raw);
        sortedHold = nextHold;
      },
      ingestFrameFromWasm(framePtr, frameBytes) {
        ensureAlive();
        const ptr = checkCallUint32(framePtr, 'framePtr');
        const fb = checkCallUint32(frameBytes, 'frameBytes');
        checkWasmSpan(ptr, fb, 1);
        checkStatus(
          exp.ocelot_sync_decoder_ingest_frame(handle, ptr, fb),
          'ocelot_sync_decoder_ingest_frame'
        );
      },
      ingestFrame(frame) {
        ensureAlive();
        if (!(frame instanceof Uint8Array)) throw new TypeError('Frame must be a Uint8Array');
        const nBytes = frame.byteLength >>> 0;
        const ptr = resolveInputBytes(frame, nBytes, arena, () => staging, (s) => { staging = s; });
        checkStatus(
          exp.ocelot_sync_decoder_ingest_frame(handle, ptr, nBytes),
          'ocelot_sync_decoder_ingest_frame'
        );
      },
      poll() {
        ensureAlive();
        checkStatus(exp.ocelot_sync_decoder_poll(handle, P_PROG), 'ocelot_sync_decoder_poll');
        syncViews();
        return {
          kind: cachedDV.getInt32(P_PROG + 0, true),
          remoteCount: cachedDV.getUint32(P_PROG + 4, true) >>> 0,
          localCount: cachedDV.getUint32(P_PROG + 8, true) >>> 0,
        };
      },
      diffView() {
        ensureAlive();
        checkStatus(
          exp.ocelot_sync_decoder_diff_view(handle, P_DIFFVIEW),
          'ocelot_sync_decoder_diff_view'
        );
        return readDiffView();
      },
      reset(nextConfig = null) {
        ensureAlive();
        const cleanNext = nextConfig ? sanitizeConfigBytes(nextConfig) : null;
        const nextPlan = cleanNext ? planSync(cleanNext, 1) : null;
        if (cleanNext && nextPlan && nextPlan.decoderWorkspaceBytes > arena.byteLength) {
          const nextArena = allocAlignedRaw(nextPlan.decoderWorkspaceBytes, nextPlan.alignment || 64);
          try {
            const pNext = writeSyncConfig(cleanNext);
            checkStatus(
              exp.ocelot_sync_decoder_init(pNext, nextArena.ptr, nextArena.byteLength, 0, P_OUTPTR),
              'ocelot_sync_decoder_init'
            );
            syncViews();
            handle = cachedDV.getUint32(P_OUTPTR, true) >>> 0;
          } catch (err) {
            exp.free(nextArena.raw);
            throw err;
          }
          exp.free(arena.raw);
          arena = nextArena;
        } else {
          const pNext = writeSyncConfig(cleanNext ?? activeConfig);
          checkStatus(exp.ocelot_sync_decoder_reset(handle, pNext, 0), 'ocelot_sync_decoder_reset');
        }
        if (sortedHold) {
          exp.free(sortedHold.raw);
          sortedHold = null;
        }
        if (cleanNext && nextPlan) {
          activeConfig = cleanNext;
          activePlan = nextPlan;
          kb = (activeConfig.keyBytes && activeConfig.keyBytes > 0) ? activeConfig.keyBytes : 8;
        }
      },
      destroy() {
        handle = 0;
        liveChildren.delete(obj);
        if (scratch.raw !== 0) {
          if (staging) exp.free(staging.raw);
          if (sortedHold) exp.free(sortedHold.raw);
          if (arena) exp.free(arena.raw);
        }
        staging = null;
        sortedHold = null;
        arena = null;
      },
    };
    liveChildren.add(obj);
    return obj;
  }

  function marshalKvBatch(batch, kb, vsb, valueKind, getSlot, setSlot) {
    if (!batch || typeof batch !== 'object') {
      throw new TypeError('OcelotKvBatchInput must be an object');
    }
    const keys = batch.keys;
    const cnt = validateKeyBatch(keys, batch.count, kb);
    const keysBytes = cnt * kb;

    const values = batch.values ?? null;
    if (values !== null && !(values instanceof Uint8Array)) {
      throw new TypeError('batch.values must be a Uint8Array or null');
    }
    const valueOffsets = batch.valueOffsets ?? null;
    if (valueOffsets !== null && !(valueOffsets instanceof Uint32Array)) {
      throw new TypeError('batch.valueOffsets must be a Uint32Array or null');
    }
    const valueLengths = batch.valueLengths ?? null;
    if (valueLengths !== null && !(valueLengths instanceof Uint32Array)) {
      throw new TypeError('batch.valueLengths must be a Uint32Array or null');
    }
    const multiplicities = batch.multiplicities ?? null;
    if (multiplicities !== null && !(multiplicities instanceof Int32Array)) {
      throw new TypeError('batch.multiplicities must be an Int32Array or null');
    }

    if (valueLengths !== null && valueKind !== OcelotKvValueKind.VARLEN) {
      checkStatus(OcelotStatus.INVALID_INPUT, 'batch.valueLengths requires VARLEN');
    }
    if (valueKind === OcelotKvValueKind.VARLEN && cnt > 0 && valueLengths === null) {
      checkStatus(OcelotStatus.INVALID_INPUT, 'batch.valueLengths required for VARLEN');
    }
    if (valueOffsets !== null && valueOffsets.length < cnt) {
      checkStatus(OcelotStatus.INVALID_SIZE, 'batch.valueOffsets.length');
    }
    if (valueLengths !== null && valueLengths.length < cnt) {
      checkStatus(OcelotStatus.INVALID_SIZE, 'batch.valueLengths.length');
    }
    if (multiplicities !== null && multiplicities.length < cnt) {
      checkStatus(OcelotStatus.INVALID_SIZE, 'batch.multiplicities.length');
    }

    let valueStride = 0;
    if (batch.valueStride !== undefined && batch.valueStride !== null) {
      valueStride = checkCallUint32(batch.valueStride, 'batch.valueStride', OcelotStatus.INVALID_SIZE);
    }
    const effStride = (valueStride === 0 && valueOffsets === null) ? vsb : valueStride;
    if (valueKind === OcelotKvValueKind.FIXED && valueStride === 0 && valueOffsets === null) {
      valueStride = vsb;
    }

    let valuesBytes = 0;
    if (values !== null && cnt > 0) {
      if (valueOffsets !== null) {
        let maxEnd = 0;
        for (let i = 0; i < cnt; i++) {
          const off = valueOffsets[i] >>> 0;
          const len = valueLengths ? (valueLengths[i] >>> 0) : vsb;
          if (off + len > values.byteLength) {
            checkStatus(OcelotStatus.INVALID_SIZE, 'batch.values offset+length');
          }
          if (off + len > maxEnd) maxEnd = off + len;
        }
        valuesBytes = maxEnd;
      } else if (valueKind === OcelotKvValueKind.VARLEN) {
        let maxEnd = 0;
        for (let i = 0; i < cnt; i++) {
          const off = i * effStride;
          const len = valueLengths[i] >>> 0;
          if (off + len > values.byteLength) {
            checkStatus(OcelotStatus.INVALID_SIZE, 'batch.values stride+length');
          }
          if (off + len > maxEnd) maxEnd = off + len;
        }
        valuesBytes = maxEnd;
      } else {
        const needed = cnt > 0 ? ((cnt - 1) * effStride + vsb) : 0;
        if (needed > values.byteLength) {
          checkStatus(OcelotStatus.INVALID_SIZE, 'batch.values.byteLength');
        }
        valuesBytes = Math.min(values.byteLength, Math.max(needed, cnt * effStride));
      }
    }

    const keysRef = captureBytesRef(keys);
    const valsRef = values ? captureBytesRef(values) : null;
    const offsRef = valueOffsets ? captureBytesRef(new Uint8Array(valueOffsets.buffer, valueOffsets.byteOffset, cnt * 4)) : null;
    const lensRef = valueLengths ? captureBytesRef(new Uint8Array(valueLengths.buffer, valueLengths.byteOffset, cnt * 4)) : null;
    const multRef = multiplicities ? captureBytesRef(new Uint8Array(multiplicities.buffer, multiplicities.byteOffset, cnt * 4)) : null;

    const align16 = (x) => (x + 15) & ~15;
    const offKeys = 0;
    const offVals = align16(offKeys + keysBytes);
    const offOffs = align16(offVals + valuesBytes);
    const offLens = align16(offOffs + (offsRef ? cnt * 4 : 0));
    const offMult = align16(offLens + (lensRef ? cnt * 4 : 0));
    const totalStaging = Math.max(16, align16(offMult + (multRef ? cnt * 4 : 0)));

    let pKeys = 0, pVals = 0, pOffs = 0, pLens = 0, pMult = 0;
    withSafeStaging(
      getSlot,
      setSlot,
      totalStaging,
      [keysRef, valsRef, offsRef, lensRef, multRef],
      (stg) => {
        pKeys = cnt > 0 ? ((stg.ptr + offKeys) >>> 0) : (stg.ptr >>> 0);
        pVals = (valsRef && valuesBytes >= 0 && values !== null) ? ((stg.ptr + offVals) >>> 0) : 0;
        pOffs = offsRef ? ((stg.ptr + offOffs) >>> 0) : 0;
        pLens = lensRef ? ((stg.ptr + offLens) >>> 0) : 0;
        pMult = multRef ? ((stg.ptr + offMult) >>> 0) : 0;

        copyCapturedToWasm(keysRef, pKeys, keysBytes);
        if (valsRef && valuesBytes > 0) copyCapturedToWasm(valsRef, pVals, valuesBytes);
        if (offsRef && cnt > 0) copyCapturedToWasm(offsRef, pOffs, cnt * 4);
        if (lensRef && cnt > 0) copyCapturedToWasm(lensRef, pLens, cnt * 4);
        if (multRef && cnt > 0) copyCapturedToWasm(multRef, pMult, cnt * 4);
      }
    );

    syncViews();
    cachedDV.setUint32(P_BATCH + 0, pKeys, true);
    cachedDV.setUint32(P_BATCH + 4, values !== null ? pVals : 0, true);
    cachedDV.setUint32(P_BATCH + 8, pOffs, true);
    cachedDV.setUint32(P_BATCH + 12, pLens, true);
    cachedDV.setUint32(P_BATCH + 16, pMult, true);
    cachedDV.setUint32(P_BATCH + 20, cnt >>> 0, true);
    cachedDV.setUint32(P_BATCH + 24, valueStride >>> 0, true);
    return P_BATCH;
  }

  function createKvEncoder(config) {
    assertModuleAlive('createKvEncoder');
    let activeConfig = sanitizeConfigBytes(config);
    let activePlan = planKv(activeConfig, 1);
    let kb = activePlan.resolvedKeyBytes;
    let vsb = activePlan.resolvedValueSlotBytes;
    let vkind = activeConfig.valueKind ?? OcelotKvValueKind.FIXED;
    let usePin = ((activeConfig.flags ?? 0) & OcelotKvFlag.PINSKETCH_D32) !== 0 ? 1 : 0;
    let arena = allocAlignedRaw(activePlan.encoderArenaBytes, activePlan.alignment || 64);
    let handle = 0;
    try {
      const pCfg = writeKvConfig(activeConfig);
      checkStatus(
        exp.ocelot_kv_encoder_init(pCfg, arena.ptr, arena.byteLength, 0, P_OUTPTR),
        'ocelot_kv_encoder_init'
      );
      syncViews();
      handle = cachedDV.getUint32(P_OUTPTR, true) >>> 0;
    } catch (err) {
      exp.free(arena.raw);
      arena = null;
      throw err;
    }
    let staging = null;
    let frameSlot = null;

    function ensureAlive() {
      assertModuleAlive('KvEncoder');
      if (!handle) checkStatus(OcelotStatus.INVALID_INPUT, 'KvEncoder destroyed');
    }

    function ensureFrameSlot(bytes) {
      if (!frameSlot || frameSlot.byteLength < bytes) {
        const next = allocAlignedRaw(bytes, 64);
        if (frameSlot) exp.free(frameSlot.raw);
        frameSlot = next;
      }
      return frameSlot;
    }

    function frameBytes(cellStart, cellCount) {
      ensureAlive();
      const cs = checkCallUint32(cellStart, 'cellStart');
      const cc = checkCallUint32(cellCount, 'cellCount');
      writeKvConfig(activeConfig);
      checkStatus(exp.ocelot_kv_plan(P_CFG, 1, P_PLAN), 'ocelot_kv_plan');
      checkStatus(
        exp.ocelot_kv_frame_bytes(P_PLAN, usePin, cs, cc, P_OUTSZ),
        'ocelot_kv_frame_bytes'
      );
      syncViews();
      return cachedDV.getUint32(P_OUTSZ, true) >>> 0;
    }

    const obj = {
      get plan() { return activePlan; },
      ingestBatch(batch) {
        ensureAlive();
        const pBatch = marshalKvBatch(batch, kb, vsb, vkind, () => staging, (s) => { staging = s; });
        checkStatus(
          exp.ocelot_kv_encoder_ingest_batch(handle, pBatch),
          'ocelot_kv_encoder_ingest_batch'
        );
      },
      upsert(key, value = null, multiplicity = 1) {
        ensureAlive();
        validateSingleKey(key, kb);
        if (value !== null && value !== undefined && !(value instanceof Uint8Array)) {
          throw new TypeError('value must be a Uint8Array or null');
        }
        if (!Number.isInteger(multiplicity) || multiplicity < -0x80000000 || multiplicity > 0x7fffffff) {
          throw new RangeError(`Invalid int32 multiplicity: ${multiplicity}`);
        }
        const keyRef = captureBytesRef(key);
        const valLen = value ? (value.byteLength >>> 0) : 0;
        const valRef = value ? captureBytesRef(value) : null;
        let valPtr = 0;
        if (valRef && valLen > 0) {
          const stg = withSafeStaging(
            () => staging,
            (s) => { staging = s; },
            valLen,
            [keyRef, valRef],
            (slot) => { copyCapturedToWasm(valRef, slot.ptr, valLen); }
          );
          valPtr = stg.ptr;
        } else if (value !== null && value !== undefined) {
          valPtr = P_KEY1 + 32; // valid non-null pointer for 0-length VARLEN value
        }
        copyCapturedToWasm(keyRef, P_KEY1, kb);
        checkStatus(
          exp.ocelot_kv_encoder_upsert(handle, P_KEY1, valPtr, valLen, multiplicity | 0),
          'ocelot_kv_encoder_upsert'
        );
      },
      mergePartial(src) {
        ensureAlive();
        const getSrc = (src && typeof src === 'object') ? kvEncHandles.get(src) : null;
        if (!getSrc) throw new TypeError('src must be a KvEncoder from the same OcelotWasmModule');
        const srcHandle = getSrc();
        if (!srcHandle) checkStatus(OcelotStatus.INVALID_INPUT, 'KvEncoder destroyed');
        checkStatus(
          exp.ocelot_kv_encoder_merge_partial(handle, srcHandle),
          'ocelot_kv_encoder_merge_partial'
        );
      },
      commitment() {
        ensureAlive();
        checkStatus(
          exp.ocelot_kv_encoder_commitment(handle, P_COMMIT32),
          'ocelot_kv_encoder_commitment'
        );
        syncViews();
        return new Uint8Array(cachedBuf.slice(P_COMMIT32, P_COMMIT32 + 32));
      },
      frameBytes,
      emitCellsView(cellStart, cellCount) {
        ensureAlive();
        const cs = checkCallUint32(cellStart, 'cellStart');
        const cc = checkCallUint32(cellCount, 'cellCount');
        const needed = frameBytes(cs, cc);
        const slot = ensureFrameSlot(needed + 64);
        checkStatus(
          exp.ocelot_kv_encoder_emit_cells(handle, cs, cc, slot.ptr, slot.byteLength, P_OUTSZ),
          'ocelot_kv_encoder_emit_cells'
        );
        syncViews();
        const written = cachedDV.getUint32(P_OUTSZ, true) >>> 0;
        return new Uint8Array(cachedBuf, slot.ptr, written);
      },
      emitCells(cellStart, cellCount) {
        return new Uint8Array(this.emitCellsView(cellStart, cellCount));
      },
      reset(nextConfig = null, keepRecords = false) {
        ensureAlive();
        const cleanNext = nextConfig ? sanitizeConfigBytes(nextConfig) : null;
        const nextPlan = cleanNext ? planKv(cleanNext, 1) : null;
        if (cleanNext && nextPlan && !keepRecords && nextPlan.encoderArenaBytes > arena.byteLength) {
          const nextArena = allocAlignedRaw(nextPlan.encoderArenaBytes, nextPlan.alignment || 64);
          try {
            const pNext = writeKvConfig(cleanNext);
            checkStatus(
              exp.ocelot_kv_encoder_init(pNext, nextArena.ptr, nextArena.byteLength, 0, P_OUTPTR),
              'ocelot_kv_encoder_init'
            );
            syncViews();
            handle = cachedDV.getUint32(P_OUTPTR, true) >>> 0;
          } catch (err) {
            exp.free(nextArena.raw);
            throw err;
          }
          exp.free(arena.raw);
          arena = nextArena;
        } else {
          const pNext = cleanNext ? writeKvConfig(cleanNext) : 0;
          checkStatus(
            exp.ocelot_kv_encoder_reset(handle, pNext, 0, keepRecords ? 1 : 0),
            'ocelot_kv_encoder_reset'
          );
        }
        if (cleanNext && nextPlan) {
          activeConfig = cleanNext;
          activePlan = nextPlan;
          kb = activePlan.resolvedKeyBytes;
          vsb = activePlan.resolvedValueSlotBytes;
          vkind = activeConfig.valueKind ?? OcelotKvValueKind.FIXED;
          usePin = ((activeConfig.flags ?? 0) & OcelotKvFlag.PINSKETCH_D32) !== 0 ? 1 : 0;
        }
      },
      destroy() {
        handle = 0;
        liveChildren.delete(obj);
        if (scratch.raw !== 0) {
          if (staging) exp.free(staging.raw);
          if (frameSlot) exp.free(frameSlot.raw);
          if (arena) exp.free(arena.raw);
        }
        staging = null;
        frameSlot = null;
        arena = null;
      },
    };
    kvEncHandles.set(obj, () => handle);
    liveChildren.add(obj);
    return obj;
  }

  function createKvDecoder(config) {
    assertModuleAlive('createKvDecoder');
    let activeConfig = sanitizeConfigBytes(config);
    let activePlan = planKv(activeConfig, 1);
    let kb = activePlan.resolvedKeyBytes;
    let vsb = activePlan.resolvedValueSlotBytes;
    let vkind = activeConfig.valueKind ?? OcelotKvValueKind.FIXED;
    let arena = allocAlignedRaw(activePlan.decoderArenaBytes, activePlan.alignment || 64);
    let handle = 0;
    try {
      const pCfg = writeKvConfig(activeConfig);
      checkStatus(
        exp.ocelot_kv_decoder_init(pCfg, arena.ptr, arena.byteLength, 0, P_OUTPTR),
        'ocelot_kv_decoder_init'
      );
      syncViews();
      handle = cachedDV.getUint32(P_OUTPTR, true) >>> 0;
    } catch (err) {
      exp.free(arena.raw);
      arena = null;
      throw err;
    }
    let staging = null;

    function ensureAlive() {
      assertModuleAlive('KvDecoder');
      if (!handle) checkStatus(OcelotStatus.INVALID_INPUT, 'KvDecoder destroyed');
    }

    const obj = {
      get plan() { return activePlan; },
      ingestLocalBatch(batch) {
        ensureAlive();
        const pBatch = marshalKvBatch(batch, kb, vsb, vkind, () => staging, (s) => { staging = s; });
        checkStatus(
          exp.ocelot_kv_decoder_ingest_local_batch(handle, pBatch),
          'ocelot_kv_decoder_ingest_local_batch'
        );
      },
      ingestFrameFromWasm(framePtr, frameBytes) {
        ensureAlive();
        const ptr = checkCallUint32(framePtr, 'framePtr');
        const fb = checkCallUint32(frameBytes, 'frameBytes');
        checkWasmSpan(ptr, fb, 1);
        checkStatus(
          exp.ocelot_kv_decoder_ingest_frame(handle, ptr, fb),
          'ocelot_kv_decoder_ingest_frame'
        );
      },
      ingestFrame(frame) {
        ensureAlive();
        if (!(frame instanceof Uint8Array)) throw new TypeError('Frame must be a Uint8Array');
        const nBytes = frame.byteLength >>> 0;
        const ptr = resolveInputBytes(frame, nBytes, arena, () => staging, (s) => { staging = s; });
        checkStatus(
          exp.ocelot_kv_decoder_ingest_frame(handle, ptr, nBytes),
          'ocelot_kv_decoder_ingest_frame'
        );
      },
      poll(workBudget = 0xffffffff) {
        ensureAlive();
        const wb = checkCallUint32(workBudget, 'workBudget');
        checkStatus(
          exp.ocelot_kv_decoder_poll(handle, wb, P_PROG),
          'ocelot_kv_decoder_poll'
        );
        syncViews();
        return {
          kind: cachedDV.getInt32(P_PROG + 0, true),
          remoteCount: cachedDV.getUint32(P_PROG + 4, true) >>> 0,
          localCount: cachedDV.getUint32(P_PROG + 8, true) >>> 0,
        };
      },
      diffView() {
        ensureAlive();
        checkStatus(
          exp.ocelot_kv_decoder_diff_view(handle, P_DIFFVIEW),
          'ocelot_kv_decoder_diff_view'
        );
        syncViews();
        const entriesPtr  = cachedDV.getUint32(P_DIFFVIEW + 0, true) >>> 0;
        const count       = cachedDV.getUint32(P_DIFFVIEW + 4, true) >>> 0;
        const keyArena    = cachedDV.getUint32(P_DIFFVIEW + 8, true) >>> 0;
        const keyStride   = cachedDV.getUint32(P_DIFFVIEW + 12, true) >>> 0;
        const valArena    = cachedDV.getUint32(P_DIFFVIEW + 16, true) >>> 0;
        const entries = new Array(count);
        for (let i = 0; i < count; i++) {
          const ep     = entriesPtr + i * 40;
          const kOff   = cachedDV.getUint32(ep + 0, true) >>> 0;
          const vOff   = cachedDV.getUint32(ep + 4, true) >>> 0;
          const vBytes = cachedDV.getUint32(ep + 8, true) >>> 0;
          const dMult  = cachedDV.getInt32(ep + 12, true);
          const locIdx = cachedDV.getUint32(ep + 16, true) >>> 0;
          const op     = cachedDV.getUint8(ep + 20);
          const hasInlineValue = (
            (op === OcelotKvDiffOp.INSERT || op === OcelotKvDiffOp.MUTATE) &&
            vBytes > 0 && valArena !== 0
          );
          entries[i] = {
            op,
            key: new Uint8Array(cachedBuf.slice(keyArena + kOff, keyArena + kOff + keyStride)),
            value: hasInlineValue
              ? new Uint8Array(cachedBuf.slice(valArena + vOff, valArena + vOff + vBytes))
              : new Uint8Array(0),
            valueBytes: vBytes,
            deltaMultiplicity: dMult,
            localIndex: locIdx,
            remoteDigest128: new Uint8Array(cachedBuf.slice(ep + 24, ep + 40)),
          };
        }
        return { count, keyStride, entries };
      },
      reset(nextConfig = null, keepRecords = false) {
        ensureAlive();
        const cleanNext = nextConfig ? sanitizeConfigBytes(nextConfig) : null;
        const nextPlan = cleanNext ? planKv(cleanNext, 1) : null;
        if (cleanNext && nextPlan && !keepRecords && nextPlan.decoderArenaBytes > arena.byteLength) {
          const nextArena = allocAlignedRaw(nextPlan.decoderArenaBytes, nextPlan.alignment || 64);
          try {
            const pNext = writeKvConfig(cleanNext);
            checkStatus(
              exp.ocelot_kv_decoder_init(pNext, nextArena.ptr, nextArena.byteLength, 0, P_OUTPTR),
              'ocelot_kv_decoder_init'
            );
            syncViews();
            handle = cachedDV.getUint32(P_OUTPTR, true) >>> 0;
          } catch (err) {
            exp.free(nextArena.raw);
            throw err;
          }
          exp.free(arena.raw);
          arena = nextArena;
        } else {
          const pNext = cleanNext ? writeKvConfig(cleanNext) : 0;
          checkStatus(
            exp.ocelot_kv_decoder_reset(handle, pNext, 0, keepRecords ? 1 : 0),
            'ocelot_kv_decoder_reset'
          );
        }
        if (cleanNext && nextPlan) {
          activeConfig = cleanNext;
          activePlan = nextPlan;
          kb = activePlan.resolvedKeyBytes;
          vsb = activePlan.resolvedValueSlotBytes;
          vkind = activeConfig.valueKind ?? OcelotKvValueKind.FIXED;
        }
      },
      destroy() {
        handle = 0;
        liveChildren.delete(obj);
        if (scratch.raw !== 0) {
          if (staging) exp.free(staging.raw);
          if (arena) exp.free(arena.raw);
        }
        staging = null;
        arena = null;
      },
    };
    liveChildren.add(obj);
    return obj;
  }

  function validatePageSet(pageSet, pb) {
    if (!pageSet || typeof pageSet !== 'object') {
      throw new TypeError('OcelotPageSetInput must be an object');
    }
    const { pageNos, pages } = pageSet;
    if (!(pageNos instanceof Uint32Array)) {
      throw new TypeError('pageSet.pageNos must be a Uint32Array');
    }
    if (!(pages instanceof Uint8Array)) {
      throw new TypeError('pageSet.pages must be a Uint8Array');
    }
    const cnt = (pageSet.count === undefined || pageSet.count === null)
      ? pageNos.length
      : checkCallUint32(pageSet.count, 'pageSet.count');
    if (cnt > pageNos.length) {
      checkStatus(OcelotStatus.INVALID_SIZE, 'pageSet.count > pageNos.length');
    }
    const stride = (pageSet.pageStride === undefined || pageSet.pageStride === null || pageSet.pageStride === 0)
      ? pb
      : checkCallUint32(pageSet.pageStride, 'pageSet.pageStride', OcelotStatus.INVALID_SIZE);
    if (stride < pb) {
      checkStatus(OcelotStatus.INVALID_SIZE, 'pageSet.pageStride < pageBytes');
    }
    const neededBytes = cnt > 0 ? ((cnt - 1) * stride + pb) : 0;
    if (neededBytes > pages.byteLength) {
      checkStatus(OcelotStatus.INVALID_SIZE, 'pageSet.pages.byteLength');
    }
    const copyBytes = cnt > 0 ? Math.min(pages.byteLength, Math.max(neededBytes, cnt * stride)) : 0;
    let isSorted = 1;
    for (let i = 1; i < cnt; i++) {
      if ((pageNos[i - 1] >>> 0) >= (pageNos[i] >>> 0)) {
        isSorted = 0;
        break;
      }
    }
    return {
      cnt,
      stride,
      isSorted,
      pnosRef: captureBytesRef(new Uint8Array(pageNos.buffer, pageNos.byteOffset, cnt * 4)),
      pagesRef: captureBytesRef(pages),
      copyBytes,
    };
  }

  function createPageSync(config) {
    assertModuleAlive('createPageSync');
    let activeConfig = sanitizeConfigBytes(config);
    let activePlan = planPage(activeConfig, 1);
    let pb = activePlan.resolvedPageBytes;
    let arena = allocAlignedRaw(activePlan.workspaceBytes, activePlan.alignment || 64);
    let handle = 0;
    try {
      const pCfg = writePageConfig(activeConfig);
      checkStatus(
        exp.ocelot_page_sync_init(pCfg, arena.ptr, arena.byteLength, 0, P_OUTPTR),
        'ocelot_page_sync_init'
      );
      syncViews();
      handle = cachedDV.getUint32(P_OUTPTR, true) >>> 0;
    } catch (err) {
      exp.free(arena.raw);
      arena = null;
      throw err;
    }
    let staging = null;
    let outSlot = null;

    function ensureAlive() {
      assertModuleAlive('PageSync');
      if (!handle) checkStatus(OcelotStatus.INVALID_INPUT, 'PageSync destroyed');
    }

    function ensureOutSlot(bytes) {
      if (!outSlot || outSlot.byteLength < bytes) {
        const next = allocAlignedRaw(bytes, 64);
        if (outSlot) exp.free(outSlot.raw);
        outSlot = next;
      }
      return outSlot;
    }

    const obj = {
      get plan() { return activePlan; },
      ingestPages(pageSet) {
        ensureAlive();
        const ps = validatePageSet(pageSet, pb);
        if (ps.cnt === 0) {
          checkStatus(
            exp.ocelot_page_sync_ingest_pages(handle, 0, 0, 0, 0, 0, 0),
            'ocelot_page_sync_ingest_pages'
          );
          return;
        }
        const align64 = (x) => (x + 63) & ~63;
        const offPnos = 0;
        const offPages = align64(ps.cnt * 4);
        let pPnos = 0, pPages = 0;
        withSafeStaging(
          () => staging,
          (s) => { staging = s; },
          offPages + ps.copyBytes,
          [ps.pnosRef, ps.pagesRef],
          (stg) => {
            pPnos = (stg.ptr + offPnos) >>> 0;
            pPages = (stg.ptr + offPages) >>> 0;
            copyCapturedToWasm(ps.pnosRef, pPnos, ps.cnt * 4);
            copyCapturedToWasm(ps.pagesRef, pPages, ps.copyBytes);
          }
        );
        checkStatus(
          exp.ocelot_page_sync_ingest_pages(handle, pPnos, pPages, ps.stride, 0, 0, ps.cnt),
          'ocelot_page_sync_ingest_pages'
        );
      },
      emitSketchView(cellStart, cellCount) {
        ensureAlive();
        const cs = checkCallUint32(cellStart, 'cellStart');
        const cc = checkCallUint32(cellCount, 'cellCount');
        const invalidRange = (cc === 0 || (cs + cc > activePlan.resolvedMaxCells));
        const hdr = (cs === 0) ? 48 : 20;
        const needed = invalidRange ? 1 : (hdr + cc * activePlan.sketchCellBytes);
        const slot = ensureOutSlot(needed + 64);
        checkStatus(
          exp.ocelot_page_sync_emit_sketch(handle, cs, cc, slot.ptr, slot.byteLength, P_OUTSZ),
          'ocelot_page_sync_emit_sketch'
        );
        syncViews();
        const written = cachedDV.getUint32(P_OUTSZ, true) >>> 0;
        return new Uint8Array(cachedBuf, slot.ptr, written);
      },
      emitSketch(cellStart, cellCount) {
        return new Uint8Array(this.emitSketchView(cellStart, cellCount));
      },
      buildPatchView(sketchFrames, primaryPages) {
        ensureAlive();
        const framesList = Array.isArray(sketchFrames) ? sketchFrames : [sketchFrames];
        let totalSketchBytes = 0;
        const frameRefs = new Array(framesList.length);
        for (let i = 0; i < framesList.length; i++) {
          const f = framesList[i];
          if (!(f instanceof Uint8Array)) {
            throw new TypeError('sketchFrames entries must be Uint8Array');
          }
          frameRefs[i] = captureBytesRef(f);
          totalSketchBytes += f.byteLength;
        }
        const ps = validatePageSet(primaryPages, pb);

        const align64 = (x) => (x + 63) & ~63;
        const flensBytes = framesList.length * 4;
        const offFlens = 0;
        const offSketches = align64(offFlens + flensBytes);
        const offPnos = align64(offSketches + totalSketchBytes);
        const offPages = align64(offPnos + ps.cnt * 4);

        let pFlens = 0, pSketches = 0, pPnos = 0, pPages = 0;
        withSafeStaging(
          () => staging,
          (s) => { staging = s; },
          Math.max(64, offPages + ps.copyBytes),
          [...frameRefs, ps.pnosRef, ps.pagesRef],
          (stg) => {
            pFlens = (stg.ptr + offFlens) >>> 0;
            pSketches = (stg.ptr + offSketches) >>> 0;
            pPnos = (stg.ptr + offPnos) >>> 0;
            pPages = (stg.ptr + offPages) >>> 0;

            let curOff = 0;
            for (let i = 0; i < frameRefs.length; i++) {
              copyCapturedToWasm(frameRefs[i], pSketches + curOff, frameRefs[i].byteLength);
              curOff += frameRefs[i].byteLength;
            }
            if (ps.cnt > 0) {
              copyCapturedToWasm(ps.pnosRef, pPnos, ps.cnt * 4);
              copyCapturedToWasm(ps.pagesRef, pPages, ps.copyBytes);
            }
            syncViews();
            for (let i = 0; i < frameRefs.length; i++) {
              cachedDV.setUint32(pFlens + i * 4, frameRefs[i].byteLength >>> 0, true);
            }
          }
        );
        // Allocate/grow outSlot ONLY AFTER all input views (including emitSketchView() views into outSlot!) have been safely staged!
        const slot = ensureOutSlot(activePlan.maxPatchBytes + 64);

        syncViews();
        cachedDV.setUint32(P_PAGETBL + 0, WASM_PAGE_TABLE_MAGIC, true);
        cachedDV.setUint32(P_PAGETBL + 4, ps.cnt >>> 0, true);
        cachedDV.setUint32(P_PAGETBL + 8, ps.cnt > 0 ? pPnos : 0, true);
        cachedDV.setUint32(P_PAGETBL + 12, ps.cnt > 0 ? pPages : 0, true);
        cachedDV.setUint32(P_PAGETBL + 16, ps.stride >>> 0, true);
        cachedDV.setUint32(P_PAGETBL + 20, ps.isSorted >>> 0, true);

        checkStatus(
          exp.ocelot_page_sync_build_patch(
            handle,
            frameRefs.length > 0 ? pSketches : 0,
            frameRefs.length > 0 ? pFlens : 0,
            frameRefs.length >>> 0,
            0,
            P_PAGETBL,
            slot.ptr,
            slot.byteLength,
            P_OUTSZ
          ),
          'ocelot_page_sync_build_patch'
        );
        syncViews();
        const written = cachedDV.getUint32(P_OUTSZ, true) >>> 0;
        return new Uint8Array(cachedBuf, slot.ptr, written);
      },
      buildPatch(sketchFrames, primaryPages) {
        return new Uint8Array(this.buildPatchView(sketchFrames, primaryPages));
      },
      apply(wireData, replicaPages = null) {
        ensureAlive();
        if (!(wireData instanceof Uint8Array)) {
          throw new TypeError('wireData must be a Uint8Array');
        }
        const wireRef = captureBytesRef(wireData);
        const ps = replicaPages ? validatePageSet(replicaPages, pb) : null;

        const align64 = (x) => (x + 63) & ~63;
        const offWire = 0;
        const offPnos = align64(wireRef.byteLength);
        const offPages = align64(offPnos + (ps ? ps.cnt * 4 : 0));

        let pWire = 0, pPnos = 0, pPages = 0;
        withSafeStaging(
          () => staging,
          (s) => { staging = s; },
          Math.max(64, offPages + (ps ? ps.copyBytes : 0)),
          ps ? [wireRef, ps.pnosRef, ps.pagesRef] : [wireRef],
          (stg) => {
            pWire = (stg.ptr + offWire) >>> 0;
            pPnos = ps && ps.cnt > 0 ? ((stg.ptr + offPnos) >>> 0) : 0;
            pPages = ps && ps.cnt > 0 ? ((stg.ptr + offPages) >>> 0) : 0;
            copyCapturedToWasm(wireRef, pWire, wireRef.byteLength);
            if (ps && ps.cnt > 0) {
              copyCapturedToWasm(ps.pnosRef, pPnos, ps.cnt * 4);
              copyCapturedToWasm(ps.pagesRef, pPages, ps.copyBytes);
            }
          }
        );

        syncViews();
        cachedDV.setUint32(P_PAGETBL + 0, WASM_PAGE_TABLE_MAGIC, true);
        cachedDV.setUint32(P_PAGETBL + 4, ps ? (ps.cnt >>> 0) : 0, true);
        cachedDV.setUint32(P_PAGETBL + 8, pPnos, true);
        cachedDV.setUint32(P_PAGETBL + 12, pPages, true);
        cachedDV.setUint32(P_PAGETBL + 16, ps ? (ps.stride >>> 0) : pb, true);
        cachedDV.setUint32(P_PAGETBL + 20, ps ? (ps.isSorted >>> 0) : 1, true);

        checkStatus(
          exp.ocelot_page_sync_apply(
            handle,
            pWire,
            wireRef.byteLength,
            0,
            P_PAGETBL,
            P_DIFFVIEW
          ),
          'ocelot_page_sync_apply'
        );
        syncViews();
        const actionsPtr      = cachedDV.getUint32(P_DIFFVIEW + 0, true) >>> 0;
        const actionCount     = cachedDV.getUint32(P_DIFFVIEW + 4, true) >>> 0;
        const healedPagesPtr  = cachedDV.getUint32(P_DIFFVIEW + 8, true) >>> 0;
        const healedCount     = cachedDV.getUint32(P_DIFFVIEW + 12, true) >>> 0;
        const deletedCount    = cachedDV.getUint32(P_DIFFVIEW + 16, true) >>> 0;
        const fetchPtr        = cachedDV.getUint32(P_DIFFVIEW + 20, true) >>> 0;
        const fetchCount      = cachedDV.getUint32(P_DIFFVIEW + 24, true) >>> 0;

        const decodeAction = (ap) => {
          const pageNo          = cachedDV.getUint32(ap + 0, true) >>> 0;
          const healedOffset    = cachedDV.getUint32(ap + 4, true) >>> 0;
          const op              = cachedDV.getUint8(ap + 8);
          const dirtySubblocks  = cachedDV.getUint8(ap + 9);
          const collisionHealed = cachedDV.getUint8(ap + 10);
          const hasHealed       = (op === OcelotPageActionOp.HEALED && healedOffset !== 0xFFFFFFFF && healedPagesPtr !== 0);
          return {
            pageNo,
            op,
            dirtySubblocks,
            collisionHealed,
            healedOffset,
            healedPage: hasHealed
              ? new Uint8Array(cachedBuf.slice(healedPagesPtr + healedOffset, healedPagesPtr + healedOffset + pb))
              : null,
            targetDigest128: new Uint8Array(cachedBuf.slice(ap + 12, ap + 28)),
          };
        };

        const actions = new Array(actionCount);
        for (let i = 0; i < actionCount; i++) actions[i] = decodeAction(actionsPtr + i * 28);
        const needsFullFetch = new Array(fetchCount);
        for (let i = 0; i < fetchCount; i++) needsFullFetch[i] = decodeAction(fetchPtr + i * 28);

        return {
          actionCount,
          healedCount,
          deletedCount,
          needsFullFetchCount: fetchCount,
          actions,
          needsFullFetch,
        };
      },
      reset(nextConfig = null, keepPages = false) {
        ensureAlive();
        const cleanNext = nextConfig ? sanitizeConfigBytes(nextConfig) : null;
        const nextPlan = cleanNext ? planPage(cleanNext, 1) : null;
        if (cleanNext && nextPlan && !keepPages && nextPlan.workspaceBytes > arena.byteLength) {
          const nextArena = allocAlignedRaw(nextPlan.workspaceBytes, nextPlan.alignment || 64);
          try {
            const pNext = writePageConfig(cleanNext);
            checkStatus(
              exp.ocelot_page_sync_init(pNext, nextArena.ptr, nextArena.byteLength, 0, P_OUTPTR),
              'ocelot_page_sync_init'
            );
            syncViews();
            handle = cachedDV.getUint32(P_OUTPTR, true) >>> 0;
          } catch (err) {
            exp.free(nextArena.raw);
            throw err;
          }
          exp.free(arena.raw);
          arena = nextArena;
        } else {
          const pNext = cleanNext ? writePageConfig(cleanNext) : 0;
          checkStatus(
            exp.ocelot_page_sync_reset(handle, pNext, 0, keepPages ? 1 : 0),
            'ocelot_page_sync_reset'
          );
        }
        if (cleanNext && nextPlan) {
          activeConfig = cleanNext;
          activePlan = nextPlan;
          pb = activePlan.resolvedPageBytes;
        }
      },
      destroy() {
        handle = 0;
        liveChildren.delete(obj);
        if (scratch.raw !== 0) {
          if (staging) exp.free(staging.raw);
          if (outSlot) exp.free(outSlot.raw);
          if (arena) exp.free(arena.raw);
        }
        staging = null;
        outSlot = null;
        arena = null;
      },
    };
    liveChildren.add(obj);
    return obj;
  }

  return {
    exports: exp,
    memory: memoryRef,
    apiVersion() {
      assertModuleAlive('apiVersion');
      return exp.ocelot_api_version() >>> 0;
    },
    workspaceAlignment() {
      assertModuleAlive('workspaceAlignment');
      return exp.ocelot_workspace_alignment() >>> 0;
    },
    activeIsa(isaOverride = OcelotIsa.AUTO) {
      assertModuleAlive('activeIsa');
      if (typeof isaOverride !== 'number' || !Number.isInteger(isaOverride)) {
        throw new TypeError(`isaOverride must be an integer, got ${isaOverride}`);
      }
      if (isaOverride < 0 || isaOverride > 0x7fffffff) {
        checkStatus(OcelotStatus.UNSUPPORTED_ISA, 'activeIsa');
      }
      checkStatus(exp.ocelot_active_isa(isaOverride | 0, P_OUTPTR), 'ocelot_active_isa');
      syncViews();
      return cachedDV.getInt32(P_OUTPTR, true);
    },
    statusString,
    allocBuffer,
    u8View,
    streamAutoMaxCells(maxDiff = 0, schedule = OcelotSchedule.AUTO) {
      assertModuleAlive('streamAutoMaxCells');
      return streamAutoMaxCells(maxDiff, schedule);
    },
    decodeStreamWireHeader,
    decodeSyncWireHeader,
    decodeKvWireHeader,
    planStream,
    createStreamEncoder,
    createStreamDecoder,
    planSync,
    createSyncEncoder,
    createSyncDecoder,
    planKv,
    createKvEncoder,
    createKvDecoder,
    planPage,
    createPageSync,
    destroy() {
      for (const ch of Array.from(liveChildren)) {
        ch.destroy();
      }
      if (hdrStaging && scratch.raw) {
        exp.free(hdrStaging.raw);
      }
      hdrStaging = null;
      if (scratch.raw) {
        exp.free(scratch.raw);
        scratch.raw = 0;
      }
    },
  };
}

/** readBytes(filename) returns a BufferSource, or null if the variant is absent. */
export async function loadOcelotWasmAuto(readBytes, options = {}) {
  for (const tier of ['relaxed_simd128', 'simd128', 'scalar']) {
    const bytes = await readBytes('ocelot_' + tier + '.wasm');
    if (bytes != null && WebAssembly.validate(bytes)) {
      return { tier, codec: await loadOcelotWasm(bytes, options) };
    }
  }
  throw new WebAssembly.CompileError('No compatible Ocelot module');
}
