/**
 * Zero-copy WebAssembly ESM wrapper for Ocelot (`OCELOT_1.0`).
 * Works in Browser, WebWorker, Deno, Bun, and Node.js with freestanding
 * `ocelot_simd128.wasm` and `ocelot_scalar.wasm` reactor modules.
 *
 * Zero Emscripten bloat, zero SharedArrayBuffer, zero hot-path heap allocations.
 */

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

const UTF8_DECODER = new TextDecoder('utf-8');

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

  function syncViews() {
    const buf = memoryRef.buffer;
    if (buf !== cachedBuf) {
      cachedBuf = buf;
      cachedU8 = new Uint8Array(buf);
      cachedDV = new DataView(buf);
    }
  }

  function u8View(ptr, len) {
    syncViews();
    const p = ptr >>> 0;
    const n = len >>> 0;
    return new Uint8Array(cachedBuf, p, n);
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

  function allocBuffer(byteLength, align = 64) {
    let slot = allocAlignedRaw(byteLength, align);
    let viewCacheBuf = null;
    let viewCache = null;
    return {
      get ptr() {
        return slot ? slot.ptr : 0;
      },
      get byteLength() {
        return slot ? slot.byteLength : 0;
      },
      get view() {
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
          exp.free(slot.raw);
          slot = null;
          viewCacheBuf = null;
          viewCache = null;
        }
      },
    };
  }

  // Reusable 512B 64B-aligned scratch block for zero-alloc struct marshalling:
  //   [0..63]    ocelot_stream_config_t (48B) / ocelot_sync_config_t (36B)
  //   [64..127]  ocelot_stream_plan_t (36B)   / ocelot_sync_plan_t (32B)
  //   [128..159] exporter_32 (32B)
  //   [160..191] remote_commitment_32 (32B)
  //   [192..223] ocelot_progress_t (12B) / out_handle_ptr (4B) / written_out (4B)
  //   [224..255] ocelot_diff_view_t (24B)
  //   [256..319] single-key scratch (up to 32B)
  const scratch = allocAlignedRaw(512, 64);
  const P_CFG      = scratch.ptr;
  const P_PLAN     = (scratch.ptr + 64) >>> 0;
  const P_EXPORT32 = (scratch.ptr + 128) >>> 0;
  const P_COMMIT32 = (scratch.ptr + 160) >>> 0;
  const P_PROG     = (scratch.ptr + 192) >>> 0;
  const P_OUTPTR   = (scratch.ptr + 208) >>> 0;
  const P_OUTSZ    = (scratch.ptr + 212) >>> 0;
  const P_DIFFVIEW = (scratch.ptr + 224) >>> 0;
  const P_KEY1     = (scratch.ptr + 256) >>> 0;

  function statusString(st) {
    const cstr = exp.ocelot_status_string(st | 0) >>> 0;
    if (cstr === 0) return `OCELOT_STATUS_${st}`;
    syncViews();
    let end = cstr;
    while (end < cachedU8.length && cachedU8[end] !== 0) end++;
    return UTF8_DECODER.decode(cachedU8.subarray(cstr, end));
  }

  function checkStatus(st, where) {
    if (st !== 0) {
      const err = new Error(`${where} failed: ${statusString(st)} (${st})`);
      err.status = st;
      throw err;
    }
  }

  function writeStreamConfig(cfg) {
    syncViews();
    cachedU8.fill(0, P_CFG, P_CFG + 48);
    cachedDV.setUint8(P_CFG + 0, (cfg.keyBytes ?? 8) & 0xff);
    cachedDV.setUint8(P_CFG + 1, (cfg.countWidth ?? OcelotCountWidth.PACKED8) & 0xff);
    cachedDV.setUint8(P_CFG + 2, (cfg.schedule ?? OcelotSchedule.AUTO) & 0xff);
    cachedDV.setUint8(P_CFG + 3, (cfg.prf ?? OcelotPrf.AES128_MMO) & 0xff);
    cachedDV.setUint8(P_CFG + 4, (cfg.isa ?? OcelotIsa.AUTO) & 0xff);
    /* P_CFG + 5 is 1-byte alignment padding (zeroed above) before uint16_t flags */
    cachedDV.setUint16(P_CFG + 6, (cfg.flags ?? 0) & 0xffff, true);
    cachedDV.setUint32(P_CFG + 8, (cfg.maxKeys ?? 0) >>> 0, true);
    cachedDV.setUint32(P_CFG + 12, (cfg.maxCells ?? 0) >>> 0, true);
    cachedDV.setUint32(P_CFG + 16, (cfg.maxDiff ?? 0) >>> 0, true);
    cachedDV.setUint32(P_CFG + 20, (cfg.peelGateX100 ?? 0) >>> 0, true);
    if (!cfg.sessionId || cfg.sessionId.byteLength !== 16) {
      throw new TypeError('OcelotStreamConfig.sessionId must be a 16-byte Uint8Array');
    }
    cachedU8.set(cfg.sessionId, P_CFG + 24);
    if (cfg.exporter32) {
      if (cfg.exporter32.byteLength !== 32) {
        throw new TypeError('exporter32 must be 32 bytes');
      }
      cachedU8.set(cfg.exporter32, P_EXPORT32);
      cachedDV.setUint32(P_CFG + 40, P_EXPORT32, true);
    } else {
      cachedDV.setUint32(P_CFG + 40, 0, true);
    }
    if (cfg.remoteCommitment32) {
      if (cfg.remoteCommitment32.byteLength !== 32) {
        throw new TypeError('remoteCommitment32 must be 32 bytes');
      }
      cachedU8.set(cfg.remoteCommitment32, P_COMMIT32);
      cachedDV.setUint32(P_CFG + 44, P_COMMIT32, true);
    } else {
      cachedDV.setUint32(P_CFG + 44, 0, true);
    }
    return P_CFG;
  }

  function readStreamPlan(ptr) {
    syncViews();
    return {
      encoderWorkspaceBytes: cachedDV.getUint32(ptr + 0, true),
      decoderWorkspaceBytes: cachedDV.getUint32(ptr + 4, true),
      encoderScratchBytes: cachedDV.getUint32(ptr + 8, true),
      decoderScratchBytes: cachedDV.getUint32(ptr + 12, true),
      alignment: cachedDV.getUint32(ptr + 16, true),
      packet0FrameBytes: cachedDV.getUint32(ptr + 20, true),
      wireCellBytes: cachedDV.getUint32(ptr + 24, true),
      wireProfile: cachedDV.getUint8(ptr + 28),
      wireFlags: cachedDV.getUint8(ptr + 29),
      resolvedIsa: cachedDV.getInt32(ptr + 32, true),
    };
  }

  function writeSyncConfig(cfg) {
    syncViews();
    cachedU8.fill(0, P_CFG, P_CFG + 36);
    cachedDV.setUint8(P_CFG + 0, (cfg.keyBytes ?? 8) & 0xff);
    cachedDV.setUint8(P_CFG + 1, (cfg.orientation ?? OcelotOrientation.MEMBER_INDEX) & 0xff);
    cachedDV.setUint8(P_CFG + 2, (cfg.storage ?? OcelotStorage.OWNED_INDEX) & 0xff);
    cachedDV.setUint8(P_CFG + 3, (cfg.headMoments ?? 12) & 0xff);
    cachedDV.setUint8(P_CFG + 4, (cfg.isa ?? OcelotIsa.AUTO) & 0xff);
    cachedDV.setUint8(P_CFG + 5, (cfg.flags ?? 0) & 0xff);
    cachedDV.setUint16(P_CFG + 6, (cfg.mtuBytes ?? 0) & 0xffff, true);
    cachedDV.setUint32(P_CFG + 8, (cfg.maxKeys ?? 0) >>> 0, true);
    cachedDV.setUint32(P_CFG + 12, (cfg.maxDiff ?? 0) >>> 0, true);
    if (!cfg.sessionId || cfg.sessionId.byteLength !== 16) {
      throw new TypeError('OcelotSyncConfig.sessionId must be a 16-byte Uint8Array');
    }
    cachedU8.set(cfg.sessionId, P_CFG + 16);
    if (cfg.exporter32) {
      if (cfg.exporter32.byteLength !== 32) {
        throw new TypeError('exporter32 must be 32 bytes');
      }
      cachedU8.set(cfg.exporter32, P_EXPORT32);
      cachedDV.setUint32(P_CFG + 32, P_EXPORT32, true);
    } else {
      cachedDV.setUint32(P_CFG + 32, 0, true);
    }
    return P_CFG;
  }

  function readSyncPlan(ptr) {
    syncViews();
    return {
      encoderWorkspaceBytes: cachedDV.getUint32(ptr + 0, true),
      decoderWorkspaceBytes: cachedDV.getUint32(ptr + 4, true),
      encoderScratchBytes: cachedDV.getUint32(ptr + 8, true),
      decoderScratchBytes: cachedDV.getUint32(ptr + 12, true),
      alignment: cachedDV.getUint32(ptr + 16, true),
      maxFrameBytes: cachedDV.getUint32(ptr + 20, true),
      canonicalMaxDiff: cachedDV.getUint32(ptr + 24, true),
      resolvedIsa: cachedDV.getInt32(ptr + 28, true),
    };
  }

  function readDiffView() {
    syncViews();
    const rPtr = cachedDV.getUint32(P_DIFFVIEW + 0, true);
    const rCnt = cachedDV.getUint32(P_DIFFVIEW + 4, true);
    const rKb  = cachedDV.getUint32(P_DIFFVIEW + 8, true);
    const lPtr = cachedDV.getUint32(P_DIFFVIEW + 12, true);
    const lCnt = cachedDV.getUint32(P_DIFFVIEW + 16, true);
    const lKb  = cachedDV.getUint32(P_DIFFVIEW + 20, true);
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
    const pCfg = writeStreamConfig(config);
    checkStatus(exp.ocelot_stream_plan(pCfg, maxThreads >>> 0, P_PLAN), 'ocelot_stream_plan');
    return readStreamPlan(P_PLAN);
  }

  function planSync(config, maxThreads = 1) {
    const pCfg = writeSyncConfig(config);
    checkStatus(exp.ocelot_sync_plan(pCfg, maxThreads >>> 0, P_PLAN), 'ocelot_sync_plan');
    return readSyncPlan(P_PLAN);
  }

  function createStreamEncoder(config) {
    let activeConfig = { ...config };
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
      if (!handle) checkStatus(OcelotStatus.INVALID_INPUT, 'StreamEncoder destroyed');
    }

    function ensureStaging(bytes) {
      if (!staging || staging.byteLength < bytes) {
        const next = allocAlignedRaw(bytes, 64);
        if (staging) exp.free(staging.raw);
        staging = next;
      }
      return staging;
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
      writeStreamConfig(activeConfig);
      checkStatus(exp.ocelot_stream_plan(P_CFG, 1, P_PLAN), 'ocelot_stream_plan');
      checkStatus(
        exp.ocelot_stream_frame_bytes(P_PLAN, cellStart >>> 0, cellCount >>> 0, P_OUTSZ),
        'ocelot_stream_frame_bytes'
      );
      syncViews();
      return cachedDV.getUint32(P_OUTSZ, true) >>> 0;
    }

    return {
      get plan() { return activePlan; },
      ingestFromWasm(keysPtr, keyCount) {
        ensureAlive();
        checkStatus(
          exp.ocelot_stream_encoder_ingest_batch(handle, keysPtr >>> 0, keyCount >>> 0),
          'ocelot_stream_encoder_ingest_batch'
        );
      },
      ingestBatch(keys, keyCount) {
        ensureAlive();
        const cnt = validateKeyBatch(keys, keyCount, kb);
        if (cnt === 0) return;
        const nBytes = cnt * kb;
        const stg = ensureStaging(nBytes);
        syncViews();
        cachedU8.set(keys.subarray(0, nBytes), stg.ptr);
        checkStatus(
          exp.ocelot_stream_encoder_ingest_batch(handle, stg.ptr, cnt),
          'ocelot_stream_encoder_ingest_batch'
        );
      },
      addKey(key) {
        ensureAlive();
        validateSingleKey(key, kb);
        syncViews();
        cachedU8.set(key, P_KEY1);
        checkStatus(exp.ocelot_stream_encoder_add_key(handle, P_KEY1), 'ocelot_stream_encoder_add_key');
      },
      removeKey(key) {
        ensureAlive();
        validateSingleKey(key, kb);
        syncViews();
        cachedU8.set(key, P_KEY1);
        checkStatus(exp.ocelot_stream_encoder_remove_key(handle, P_KEY1), 'ocelot_stream_encoder_remove_key');
      },
      frameBytes,
      emitCellsView(cellStart, cellCount) {
        ensureAlive();
        const needed = frameBytes(cellStart, cellCount);
        const slot = ensureFrameSlot(needed + 64);
        checkStatus(
          exp.ocelot_stream_encoder_emit_cells(handle, cellStart >>> 0, cellCount >>> 0, slot.ptr, slot.byteLength, P_OUTSZ),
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
        const nextPlan = nextConfig ? planStream(nextConfig, 1) : null;
        const pNext = nextConfig ? writeStreamConfig(nextConfig) : 0;
        checkStatus(
          exp.ocelot_stream_encoder_reset(handle, pNext, 0, keepKeys ? 1 : 0),
          'ocelot_stream_encoder_reset'
        );
        if (nextConfig && nextPlan) {
          activeConfig = { ...nextConfig };
          activePlan = nextPlan;
          kb = (activeConfig.keyBytes && activeConfig.keyBytes > 0) ? activeConfig.keyBytes : 8;
        }
      },
      destroy() {
        handle = 0;
        if (staging) { exp.free(staging.raw); staging = null; }
        if (frameSlot) { exp.free(frameSlot.raw); frameSlot = null; }
        if (arena) { exp.free(arena.raw); arena = null; }
      },
    };
  }

  function createStreamDecoder(config) {
    let activeConfig = { ...config };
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
      if (!handle) checkStatus(OcelotStatus.INVALID_INPUT, 'StreamDecoder destroyed');
    }

    function ensureStaging(bytes) {
      if (!staging || staging.byteLength < bytes) {
        const next = allocAlignedRaw(bytes, 64);
        if (staging) exp.free(staging.raw);
        staging = next;
      }
      return staging;
    }

    return {
      get plan() { return activePlan; },
      ingestLocalFromWasm(keysPtr, keyCount) {
        ensureAlive();
        checkStatus(
          exp.ocelot_stream_decoder_ingest_local_batch(handle, keysPtr >>> 0, keyCount >>> 0),
          'ocelot_stream_decoder_ingest_local_batch'
        );
      },
      ingestLocalBatch(keys, keyCount) {
        ensureAlive();
        const cnt = validateKeyBatch(keys, keyCount, kb);
        if (cnt === 0) return;
        const nBytes = cnt * kb;
        const stg = ensureStaging(nBytes);
        syncViews();
        cachedU8.set(keys.subarray(0, nBytes), stg.ptr);
        checkStatus(
          exp.ocelot_stream_decoder_ingest_local_batch(handle, stg.ptr, cnt),
          'ocelot_stream_decoder_ingest_local_batch'
        );
      },
      ingestFrameFromWasm(framePtr, frameBytes) {
        ensureAlive();
        checkStatus(
          exp.ocelot_stream_decoder_ingest_frame(handle, framePtr >>> 0, frameBytes >>> 0),
          'ocelot_stream_decoder_ingest_frame'
        );
      },
      ingestFrame(frame) {
        ensureAlive();
        if (!(frame instanceof Uint8Array)) throw new TypeError('Frame must be a Uint8Array');
        const stg = ensureStaging(frame.byteLength);
        syncViews();
        cachedU8.set(frame, stg.ptr);
        checkStatus(
          exp.ocelot_stream_decoder_ingest_frame(handle, stg.ptr, frame.byteLength),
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
        checkStatus(
          exp.ocelot_stream_decoder_poll(handle, workBudget >>> 0, forceAttempt ? 1 : 0, P_PROG),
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
        const nextPlan = nextConfig ? planStream(nextConfig, 1) : null;
        const pNext = nextConfig ? writeStreamConfig(nextConfig) : 0;
        checkStatus(
          exp.ocelot_stream_decoder_reset(handle, pNext, 0, keepKeys ? 1 : 0),
          'ocelot_stream_decoder_reset'
        );
        if (nextConfig && nextPlan) {
          activeConfig = { ...nextConfig };
          activePlan = nextPlan;
          kb = (activeConfig.keyBytes && activeConfig.keyBytes > 0) ? activeConfig.keyBytes : 8;
        }
      },
      destroy() {
        handle = 0;
        if (staging) { exp.free(staging.raw); staging = null; }
        if (arena) { exp.free(arena.raw); arena = null; }
      },
    };
  }

  function createSyncEncoder(config) {
    let activeConfig = { ...config };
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
      if (!handle) checkStatus(OcelotStatus.INVALID_INPUT, 'SyncEncoder destroyed');
    }

    function ensureStaging(bytes) {
      if (!staging || staging.byteLength < bytes) {
        const next = allocAlignedRaw(bytes, 64);
        if (staging) exp.free(staging.raw);
        staging = next;
      }
      return staging;
    }

    function ensureFrameSlot(bytes) {
      if (!frameSlot || frameSlot.byteLength < bytes) {
        const next = allocAlignedRaw(bytes, 64);
        if (frameSlot) exp.free(frameSlot.raw);
        frameSlot = next;
      }
      return frameSlot;
    }

    return {
      get plan() { return activePlan; },
      ingestFromWasm(keysPtr, keyCount) {
        ensureAlive();
        checkStatus(
          exp.ocelot_sync_encoder_ingest_batch(handle, keysPtr >>> 0, keyCount >>> 0),
          'ocelot_sync_encoder_ingest_batch'
        );
      },
      ingestBatch(keys, keyCount) {
        ensureAlive();
        const cnt = validateKeyBatch(keys, keyCount, kb);
        if (cnt === 0) return;
        const nBytes = cnt * kb;
        const stg = ensureStaging(nBytes);
        syncViews();
        cachedU8.set(keys.subarray(0, nBytes), stg.ptr);
        checkStatus(
          exp.ocelot_sync_encoder_ingest_batch(handle, stg.ptr, cnt),
          'ocelot_sync_encoder_ingest_batch'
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
        const nextPlan = nextConfig ? planSync(nextConfig, 1) : null;
        let nextSlot = null;
        if (nextPlan && (!frameSlot || frameSlot.byteLength < nextPlan.maxFrameBytes)) {
          nextSlot = allocAlignedRaw(nextPlan.maxFrameBytes, 64);
        }
        const pNext = writeSyncConfig(nextConfig ?? activeConfig);
        try {
          checkStatus(exp.ocelot_sync_encoder_reset(handle, pNext, 0), 'ocelot_sync_encoder_reset');
        } catch (err) {
          if (nextSlot) exp.free(nextSlot.raw);
          throw err;
        }
        if (nextSlot) {
          if (frameSlot) exp.free(frameSlot.raw);
          frameSlot = nextSlot;
        }
        if (nextConfig && nextPlan) {
          activeConfig = { ...nextConfig };
          activePlan = nextPlan;
          kb = (activeConfig.keyBytes && activeConfig.keyBytes > 0) ? activeConfig.keyBytes : 8;
        }
      },
      destroy() {
        handle = 0;
        if (staging) { exp.free(staging.raw); staging = null; }
        if (frameSlot) { exp.free(frameSlot.raw); frameSlot = null; }
        if (arena) { exp.free(arena.raw); arena = null; }
      },
    };
  }

  function createSyncDecoder(config) {
    let activeConfig = { ...config };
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
      if (!handle) checkStatus(OcelotStatus.INVALID_INPUT, 'SyncDecoder destroyed');
    }

    function ensureStaging(bytes) {
      if (!staging || staging.byteLength < bytes) {
        const next = allocAlignedRaw(bytes, 64);
        if (staging) exp.free(staging.raw);
        staging = next;
      }
      return staging;
    }

    return {
      get plan() { return activePlan; },
      ingestLocalFromWasm(keysPtr, keyCount) {
        ensureAlive();
        checkStatus(
          exp.ocelot_sync_decoder_ingest_local_batch(handle, keysPtr >>> 0, keyCount >>> 0),
          'ocelot_sync_decoder_ingest_local_batch'
        );
      },
      ingestLocalBatch(keys, keyCount) {
        ensureAlive();
        const cnt = validateKeyBatch(keys, keyCount, kb);
        if (cnt === 0) return;
        const nBytes = cnt * kb;
        const stg = ensureStaging(nBytes);
        syncViews();
        cachedU8.set(keys.subarray(0, nBytes), stg.ptr);
        checkStatus(
          exp.ocelot_sync_decoder_ingest_local_batch(handle, stg.ptr, cnt),
          'ocelot_sync_decoder_ingest_local_batch'
        );
      },
      setSortedLocalFromWasm(sortedKeysPtr, keyCount) {
        ensureAlive();
        checkStatus(
          exp.ocelot_sync_decoder_set_sorted_local(handle, sortedKeysPtr >>> 0, keyCount >>> 0),
          'ocelot_sync_decoder_set_sorted_local'
        );
      },
      setSortedLocal(sortedKeys, keyCount) {
        ensureAlive();
        const cnt = validateKeyBatch(sortedKeys, keyCount, kb);
        const nBytes = Math.max(1, cnt * kb);
        const nextHold = allocAlignedRaw(nBytes, 64);
        try {
          syncViews();
          if (cnt > 0) cachedU8.set(sortedKeys.subarray(0, cnt * kb), nextHold.ptr);
          checkStatus(
            exp.ocelot_sync_decoder_set_sorted_local(handle, nextHold.ptr, cnt),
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
        checkStatus(
          exp.ocelot_sync_decoder_ingest_frame(handle, framePtr >>> 0, frameBytes >>> 0),
          'ocelot_sync_decoder_ingest_frame'
        );
      },
      ingestFrame(frame) {
        ensureAlive();
        if (!(frame instanceof Uint8Array)) throw new TypeError('Frame must be a Uint8Array');
        const stg = ensureStaging(frame.byteLength);
        syncViews();
        cachedU8.set(frame, stg.ptr);
        checkStatus(
          exp.ocelot_sync_decoder_ingest_frame(handle, stg.ptr, frame.byteLength),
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
        const nextPlan = nextConfig ? planSync(nextConfig, 1) : null;
        const pNext = writeSyncConfig(nextConfig ?? activeConfig);
        checkStatus(exp.ocelot_sync_decoder_reset(handle, pNext, 0), 'ocelot_sync_decoder_reset');
        if (sortedHold) {
          exp.free(sortedHold.raw);
          sortedHold = null;
        }
        if (nextConfig && nextPlan) {
          activeConfig = { ...nextConfig };
          activePlan = nextPlan;
          kb = (activeConfig.keyBytes && activeConfig.keyBytes > 0) ? activeConfig.keyBytes : 8;
        }
      },
      destroy() {
        handle = 0;
        if (staging) { exp.free(staging.raw); staging = null; }
        if (sortedHold) { exp.free(sortedHold.raw); sortedHold = null; }
        if (arena) { exp.free(arena.raw); arena = null; }
      },
    };
  }

  return {
    exports: exp,
    memory: memoryRef,
    apiVersion() {
      return exp.ocelot_api_version() >>> 0;
    },
    workspaceAlignment() {
      return exp.ocelot_workspace_alignment() >>> 0;
    },
    activeIsa(isaOverride = OcelotIsa.AUTO) {
      checkStatus(exp.ocelot_active_isa(isaOverride | 0, P_OUTPTR), 'ocelot_active_isa');
      syncViews();
      return cachedDV.getInt32(P_OUTPTR, true);
    },
    statusString,
    allocBuffer,
    u8View,
    planStream,
    createStreamEncoder,
    createStreamDecoder,
    planSync,
    createSyncEncoder,
    createSyncDecoder,
    destroy() {
      if (scratch.raw) {
        exp.free(scratch.raw);
        scratch.raw = 0;
      }
    },
  };
}
