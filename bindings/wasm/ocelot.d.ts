/**
 * Zero-copy WebAssembly ESM bindings for Ocelot (OCELOT_1.0).
 * Supports both freestanding `ocelot_simd128.wasm` and `ocelot_scalar.wasm`.
 */

export declare const OcelotStatus: {
  readonly OK: 0;
  readonly NEED_MORE: 1;
  readonly INVALID_INPUT: 2;
  readonly INVALID_SIZE: 3;
  readonly UNSUPPORTED_VERSION: 4;
  readonly UNSUPPORTED_PROFILE: 5;
  readonly RESERVED_NONZERO: 6;
  readonly BUFFER_TOO_SMALL: 7;
  readonly UNALIGNED_ARENA: 8;
  readonly CAPACITY: 9;
  readonly DUPLICATE_KEY: 10;
  readonly MISSING_KEY: 11;
  readonly BAD_STATE: 12;
  readonly UNSUPPORTED_ISA: 13;
  readonly UNSUPPORTED_FLAGS: 14;
  readonly INCOMPLETE: 15;
  readonly CORRUPT: 16;
  readonly OUT_OF_ORDER: 17;
  readonly SESSION_MISMATCH: 18;
  readonly EXHAUSTED: 19;
  readonly MORE_WORK: 20;
  readonly STALLED: 21;
};

export declare const OcelotProgressKind: {
  readonly NEED_INPUT: 0;
  readonly MORE_WORK: 1;
  readonly VERIFIED: 2;
};

export declare const OcelotIsa: {
  readonly AUTO: 0;
  readonly SCALAR: 1;
  readonly SSSE3: 2;
  readonly AVX2: 3;
  readonly AVX2_GFNI: 4;
  readonly AVX512: 5;
  readonly AVX512_GFNI_VAES: 6;
  readonly NEON_V80: 7;
  readonly NEON_PMULL: 8;
  readonly WASM_SIMD128: 9;
};

export declare const OcelotCountWidth: {
  readonly PACKED8: 0;
  readonly ALIGNED32: 1;
  readonly PACKED8_TAG24: 2;
};

export declare const OcelotSchedule: {
  readonly AUTO: 0;
  readonly BETA_120: 1;
  readonly BETA_162: 2;
  readonly HARMONIC: 3;
};

export declare const OcelotPrf: {
  readonly AES128_MMO: 0;
  readonly SIPHASH24: 1;
};

export declare const OcelotStreamFlag: {
  readonly PINSKETCH_D32: 2;
};

export declare const OcelotOrientation: {
  readonly MEMBER_INDEX: 0;
  readonly MOD4: 1;
};

export declare const OcelotStorage: {
  readonly NONE: 0;
  readonly OWNED_INDEX: 1;
  readonly SORTED_VIEW: 2;
};

export declare const OcelotSyncFlag: {
  readonly PUBLIC_SESSION: 1;
};

export interface OcelotWasmBuffer {
  readonly ptr: number;
  readonly byteLength: number;
  readonly view: Uint8Array;
  free(): void;
}

export interface OcelotProgress {
  kind: number;
  remoteCount: number;
  localCount: number;
}

export interface OcelotKeysSliceView {
  ptr: number;
  count: number;
  keyBytes: number;
  /** Zero-copy Uint8Array view directly into WebAssembly linear memory. */
  bytes: Uint8Array;
}

export interface OcelotDiffView {
  remoteOnly: OcelotKeysSliceView;
  localOnly: OcelotKeysSliceView;
}

export interface OcelotStreamConfig {
  keyBytes?: number;
  countWidth?: number;
  schedule?: number;
  prf?: number;
  isa?: number;
  flags?: number;
  maxKeys?: number;
  maxCells: number;
  maxDiff: number;
  peelGateX100?: number;
  sessionId: Uint8Array;
  exporter32?: Uint8Array | null;
  remoteCommitment32?: Uint8Array | null;
}

export interface OcelotStreamPlan {
  encoderWorkspaceBytes: number;
  decoderWorkspaceBytes: number;
  encoderScratchBytes: number;
  decoderScratchBytes: number;
  alignment: number;
  packet0FrameBytes: number;
  wireCellBytes: number;
  wireProfile: number;
  wireFlags: number;
  resolvedIsa: number;
}

export interface OcelotSyncConfig {
  keyBytes?: number;
  orientation?: number;
  storage?: number;
  headMoments?: number;
  isa?: number;
  flags?: number;
  mtuBytes?: number;
  maxKeys?: number;
  maxDiff: number;
  sessionId: Uint8Array;
  exporter32?: Uint8Array | null;
}

export interface OcelotSyncPlan {
  encoderWorkspaceBytes: number;
  decoderWorkspaceBytes: number;
  encoderScratchBytes: number;
  decoderScratchBytes: number;
  alignment: number;
  maxFrameBytes: number;
  canonicalMaxDiff: number;
  resolvedIsa: number;
}

export interface OcelotStreamEncoder {
  readonly plan: OcelotStreamPlan;
  ingestFromWasm(keysPtr: number, keyCount: number): void;
  ingestBatch(keys: Uint8Array, keyCount?: number): void;
  addKey(key: Uint8Array): void;
  removeKey(key: Uint8Array): void;
  frameBytes(cellStart: number, cellCount: number): number;
  /** Emits coded cells directly into an internal WASM buffer and returns a zero-copy Uint8Array view. */
  emitCellsView(cellStart: number, cellCount: number): Uint8Array;
  /** Emits coded cells and returns a standalone JS Uint8Array copy. */
  emitCells(cellStart: number, cellCount: number): Uint8Array;
  reset(config?: OcelotStreamConfig | null, keepKeys?: boolean): void;
  destroy(): void;
}

export interface OcelotStreamDecoder {
  readonly plan: OcelotStreamPlan;
  ingestLocalFromWasm(keysPtr: number, keyCount: number): void;
  ingestLocalBatch(keys: Uint8Array, keyCount?: number): void;
  ingestFrameFromWasm(framePtr: number, frameBytes: number): void;
  ingestFrame(frame: Uint8Array): void;
  hasAnchor(): boolean;
  contiguousPrefixCells(): number;
  poll(workBudget?: number, forceAttempt?: boolean): OcelotProgress;
  /** Zero-copy view into verified sorted remoteOnly & localOnly diff slices inside WASM linear memory. */
  diffView(): OcelotDiffView;
  reset(config?: OcelotStreamConfig | null, keepKeys?: boolean): void;
  destroy(): void;
}

export interface OcelotSyncEncoder {
  readonly plan: OcelotSyncPlan;
  ingestFromWasm(keysPtr: number, keyCount: number): void;
  ingestBatch(keys: Uint8Array, keyCount?: number): void;
  /** Emits next OCSY frame into internal WASM buffer and returns a zero-copy Uint8Array view. */
  emitFrameView(): Uint8Array;
  /** Emits next OCSY frame and returns a standalone JS Uint8Array copy. */
  emitFrame(): Uint8Array;
  reset(config?: OcelotSyncConfig | null): void;
  destroy(): void;
}

export interface OcelotSyncDecoder {
  readonly plan: OcelotSyncPlan;
  ingestLocalFromWasm(keysPtr: number, keyCount: number): void;
  ingestLocalBatch(keys: Uint8Array, keyCount?: number): void;
  setSortedLocalFromWasm(sortedKeysPtr: number, keyCount: number): void;
  setSortedLocal(sortedKeys: Uint8Array, keyCount?: number): void;
  ingestFrameFromWasm(framePtr: number, frameBytes: number): void;
  ingestFrame(frame: Uint8Array): void;
  poll(): OcelotProgress;
  /** Zero-copy view into verified sorted remoteOnly & localOnly diff slices inside WASM linear memory. */
  diffView(): OcelotDiffView;
  reset(config?: OcelotSyncConfig | null): void;
  destroy(): void;
}

export interface OcelotWasmModule {
  readonly exports: WebAssembly.Exports;
  readonly memory: WebAssembly.Memory;
  apiVersion(): number;
  workspaceAlignment(): number;
  activeIsa(isaOverride?: number): number;
  statusString(status: number): string;
  allocBuffer(byteLength: number, align?: number): OcelotWasmBuffer;
  u8View(ptr: number, byteLength: number): Uint8Array;
  planStream(config: OcelotStreamConfig, maxThreads?: number): OcelotStreamPlan;
  createStreamEncoder(config: OcelotStreamConfig): OcelotStreamEncoder;
  createStreamDecoder(config: OcelotStreamConfig): OcelotStreamDecoder;
  planSync(config: OcelotSyncConfig, maxThreads?: number): OcelotSyncPlan;
  createSyncEncoder(config: OcelotSyncConfig): OcelotSyncEncoder;
  createSyncDecoder(config: OcelotSyncConfig): OcelotSyncDecoder;
  destroy(): void;
}

export type WasmBinarySource =
  | BufferSource
  | WebAssembly.Module
  | Response
  | Promise<Response>
  | URL
  | string;

export interface LoadOcelotOptions {
  randomFill?: (dst: Uint8Array) => void;
}

export declare function loadOcelotWasm(
  source: WasmBinarySource,
  options?: LoadOcelotOptions
): Promise<OcelotWasmModule>;
