/**
 * Zero-copy WebAssembly ESM bindings for Ocelot (OCELOT_2.0 / OCELOT_2.1).
 * Supports both freestanding `ocelot_simd128.wasm` and `ocelot_scalar.wasm`.
 */

export declare const OCELOT_VERSION_MAJOR: 2;
export declare const OCELOT_VERSION_MINOR: 1;
export declare const OCELOT_VERSION_PATCH: 0;
export declare const OCELOT_API_VERSION: 2;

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
  readonly COMMITMENT: 4;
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

export declare const OcelotKvMode: {
  readonly MAP: 0;
  readonly MULTISET: 1;
};

export declare const OcelotKvValueKind: {
  readonly FIXED: 0;
  readonly VARLEN: 1;
};

export declare const OcelotKvDiffOp: {
  readonly INSERT: 0;
  readonly DELETE: 1;
  readonly MUTATE: 2;
  readonly INSERT_OVERSIZE: 3;
  readonly MUTATE_OVERSIZE: 4;
  readonly MULTISET_DELTA: 5;
};

export declare const OcelotKvFlag: {
  readonly NONE: 0;
  readonly PINSKETCH_D32: 2;
  readonly PUBLIC_SESSION: 4;
  readonly COMMITMENT: 8;
};

export declare const OcelotPageMode: {
  readonly PATCH_1RTT: 0;
  readonly ONEWAY_0RTT: 1;
};

export declare const OcelotPageActionOp: {
  readonly HEALED: 0;
  readonly DELETE: 1;
  readonly NEEDS_FULL_FETCH: 2;
};

export declare const OcelotPageFlag: {
  readonly NONE: 0;
  readonly PUBLIC_SESSION: 4;
  readonly DIGEST_ONLY: 8;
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
  maxCells?: number;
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

export interface OcelotKvConfig {
  keyBytes?: number;
  mode?: number;
  valueKind?: number;
  schedule?: number;
  prf?: number;
  isa?: number;
  valueSlotBytes?: number;
  flags?: number;
  maxRecords?: number;
  maxCells?: number;
  maxDiff: number;
  sessionId: Uint8Array;
  exporter32?: Uint8Array | null;
  remoteCommitment32?: Uint8Array | null;
}

export interface OcelotKvPlan {
  alignment: number;
  encoderArenaBytes: number;
  decoderArenaBytes: number;
  mtWorkerScratchBytes: number;
  anchorFrameBytes: number;
  wireCellBytes: number;
  resolvedMaxCells: number;
  resolvedKeyBytes: number;
  resolvedValueSlotBytes: number;
  activeIsa: number;
}

export interface OcelotKvBatchInput {
  keys: Uint8Array;
  values?: Uint8Array | null;
  valueOffsets?: Uint32Array | null;
  valueLengths?: Uint32Array | null;
  multiplicities?: Int32Array | null;
  count?: number;
  valueStride?: number;
}

export interface OcelotKvDiffEntry {
  op: number;
  key: Uint8Array;
  value: Uint8Array;
  valueBytes: number;
  deltaMultiplicity: number;
  localIndex: number;
  remoteDigest128: Uint8Array;
}

export interface OcelotKvDiffView {
  count: number;
  keyStride: number;
  entries: OcelotKvDiffEntry[];
}

export interface OcelotPageConfig {
  pageBytes?: number;
  mode?: number;
  subpageCorrectT?: number;
  schedule?: number;
  prf?: number;
  isa?: number;
  flags?: number;
  maxPages?: number;
  maxDirtyPages: number;
  maxCells?: number;
  sessionId: Uint8Array;
  exporter32?: Uint8Array | null;
}

export interface OcelotPagePlan {
  alignment: number;
  workspaceBytes: number;
  mtWorkerScratchBytes: number;
  sketchCellBytes: number;
  anchorSketchBytes: number;
  maxPatchBytes: number;
  resolvedPageBytes: number;
  resolvedSubblockBytes: number;
  resolvedCorrectT: number;
  resolvedMaxCells: number;
  activeIsa: number;
}

export interface OcelotPageSetInput {
  pageNos: Uint32Array;
  pages: Uint8Array;
  pageStride?: number;
  count?: number;
}

export interface OcelotPageAction {
  pageNo: number;
  op: number;
  dirtySubblocks: number;
  collisionHealed: number;
  healedOffset: number;
  healedPage: Uint8Array | null;
  targetDigest128: Uint8Array;
}

export interface OcelotPageResult {
  actionCount: number;
  healedCount: number;
  deletedCount: number;
  needsFullFetchCount: number;
  actions: OcelotPageAction[];
  needsFullFetch: OcelotPageAction[];
}

export interface OcelotStreamWireHeader {
  magic: number;
  versionMajor: number;
  versionMinor: number;
  profile: number;
  flags: number;
  cellStart: number;
  cellCount: number;
  sessionId: Uint8Array;
  vtcSum128: Uint8Array;
  headerBytes: number;
}

export interface OcelotSyncWireHeader {
  magic: number;
  versionMajor: number;
  versionMinor: number;
  keyBytes: number;
  flags: number;
  sessionTag32: number;
  frameSeq: number;
  bitLen: number;
  headerBytes: number;
}

export interface OcelotKvWireHeader {
  magic: number;
  versionMajor: number;
  versionMinor: number;
  keyBytes: number;
  modeFlags: number;
  valueSlotBytes: number;
  cellStart: number;
  cellCount: number;
  sessionId: Uint8Array;
  vtcSum128: Uint8Array;
  headerBytes: number;
}

export interface OcelotStreamEncoder {
  readonly plan: OcelotStreamPlan;
  ingestFromWasm(keysPtr: number, keyCount: number): void;
  ingestBatch(keys: Uint8Array, keyCount?: number): void;
  addKey(key: Uint8Array): void;
  removeKey(key: Uint8Array): void;
  mergePartial(src: OcelotStreamEncoder): void;
  commitment(): Uint8Array;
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
  mergePartial(src: OcelotSyncEncoder): void;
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

export interface OcelotKvEncoder {
  readonly plan: OcelotKvPlan;
  ingestBatch(batch: OcelotKvBatchInput): void;
  upsert(key: Uint8Array, value?: Uint8Array | null, multiplicity?: number): void;
  mergePartial(src: OcelotKvEncoder): void;
  commitment(): Uint8Array;
  frameBytes(cellStart: number, cellCount: number): number;
  emitCellsView(cellStart: number, cellCount: number): Uint8Array;
  emitCells(cellStart: number, cellCount: number): Uint8Array;
  reset(config?: OcelotKvConfig | null, keepRecords?: boolean): void;
  destroy(): void;
}

export interface OcelotKvDecoder {
  readonly plan: OcelotKvPlan;
  ingestLocalBatch(batch: OcelotKvBatchInput): void;
  ingestFrameFromWasm(framePtr: number, frameBytes: number): void;
  ingestFrame(frame: Uint8Array): void;
  poll(workBudget?: number): OcelotProgress;
  diffView(): OcelotKvDiffView;
  reset(config?: OcelotKvConfig | null, keepRecords?: boolean): void;
  destroy(): void;
}

export interface OcelotPageSync {
  readonly plan: OcelotPagePlan;
  ingestPages(pages: OcelotPageSetInput): void;
  emitSketchView(cellStart: number, cellCount: number): Uint8Array;
  emitSketch(cellStart: number, cellCount: number): Uint8Array;
  buildPatchView(sketchFrames: Uint8Array | Uint8Array[], primaryPages: OcelotPageSetInput): Uint8Array;
  buildPatch(sketchFrames: Uint8Array | Uint8Array[], primaryPages: OcelotPageSetInput): Uint8Array;
  apply(wireData: Uint8Array, replicaPages?: OcelotPageSetInput | null): OcelotPageResult;
  reset(config?: OcelotPageConfig | null, keepPages?: boolean): void;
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
  streamAutoMaxCells(maxDiff?: number, schedule?: number): number;
  decodeStreamWireHeader(frame: Uint8Array): OcelotStreamWireHeader;
  decodeSyncWireHeader(frame: Uint8Array): OcelotSyncWireHeader;
  decodeKvWireHeader(frame: Uint8Array): OcelotKvWireHeader;
  planStream(config: OcelotStreamConfig, maxThreads?: number): OcelotStreamPlan;
  createStreamEncoder(config: OcelotStreamConfig): OcelotStreamEncoder;
  createStreamDecoder(config: OcelotStreamConfig): OcelotStreamDecoder;
  planSync(config: OcelotSyncConfig, maxThreads?: number): OcelotSyncPlan;
  createSyncEncoder(config: OcelotSyncConfig): OcelotSyncEncoder;
  createSyncDecoder(config: OcelotSyncConfig): OcelotSyncDecoder;
  planKv(config: OcelotKvConfig, maxThreads?: number): OcelotKvPlan;
  createKvEncoder(config: OcelotKvConfig): OcelotKvEncoder;
  createKvDecoder(config: OcelotKvConfig): OcelotKvDecoder;
  planPage(config: OcelotPageConfig, maxThreads?: number): OcelotPagePlan;
  createPageSync(config: OcelotPageConfig): OcelotPageSync;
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

export declare function streamAutoMaxCells(maxDiff?: number, schedule?: number): number;

export declare function loadOcelotWasm(
  source: WasmBinarySource,
  options?: LoadOcelotOptions
): Promise<OcelotWasmModule>;

/** Return null from readBytes for a tier that is not installed. */
export declare function loadOcelotWasmAuto(
  readBytes: (filename: string) => ArrayBuffer | Uint8Array | null | PromiseLike<ArrayBuffer | Uint8Array | null>,
  options?: LoadOcelotOptions
): Promise<{ tier: "relaxed_simd128" | "simd128" | "scalar"; codec: OcelotWasmModule }>;
