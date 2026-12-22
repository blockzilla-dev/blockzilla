export type PayloadEncoding = 'wincode' | 'zstd-wincode' | 'v3-stored-frames' | 'v3-resolve-info';
export type ZstdBackend = 'node:zlib' | 'wasm:ruzstd' | 'none';
export type BinaryInput = ArrayBuffer | ArrayBufferView;
export type WasmSource =
  | URL
  | string
  | Uint8Array
  | ArrayBuffer
  | WebAssembly.Module
  | Promise<URL | string | Uint8Array | ArrayBuffer | WebAssembly.Module>;

export interface ParsedBlockBundle {
  version: 1;
  slot: number;
  slotBigInt: bigint;
  hotBlockEncoding: PayloadEncoding;
  hotBlock: Uint8Array;
  blockAccessEncoding: PayloadEncoding;
  blockAccess: Uint8Array | null;
  resolveInfoEncoding: PayloadEncoding;
  resolveInfo: Uint8Array | null;
  wireBytes: number;
}

export interface ParsedV3TxVoteHash {
  bankHash: Uint8Array | null;
  blockIdHash: Uint8Array | null;
}

export interface ParsedV3TxResolveInfo {
  pubkeyCount: number;
  pubkeysRaw: Uint8Array;
  pubkeys: Uint8Array[];
  staticAccounts: Uint8Array[];
  recentBlockhash: Uint8Array | null;
  voteHashes: ParsedV3TxVoteHash[];
}

export interface ParsedV3TxBundle {
  magic: 'BZV3TX01';
  flags: number;
  version: 'legacy' | 0 | 1;
  hasMetadata: boolean;
  hasError: boolean;
  signatureCount: number;
  staticAccountCount: number;
  slot: number;
  slotBigInt: bigint;
  blockTime: number | null;
  blockTimeBigInt: bigint | null;
  txIndex: number;
  signatures: Uint8Array;
  messageBytes: Uint8Array;
  metadataBytes: Uint8Array;
  resolveInfo: ParsedV3TxResolveInfo | null;
  wireBytes: number;
}

export interface OpenTimings {
  parseMs: number;
  decompressMs: number;
  openMs: number;
  totalMs: number;
  zstdBackend: ZstdBackend;
  wireBytes: number;
  hotWireBytes: number;
  hotUncompressedBytes: number | null;
  accessWireBytes: number;
}

export interface ClientTimings extends OpenTimings {
  fetchMs: number;
  endToEndMs: number;
  renderMs?: number;
  jsonParseMs?: number;
  filterMs?: number;
}

export interface BlockHeader {
  slot: number;
  parentSlot: number;
  blockhash: string;
  previousBlockhash: string;
  blockTime: number | null;
  blockHeight: number | null;
  transactionCount: number;
  signatureCount: number;
  rewardCount: number;
  uncompressedBytes: number;
}

export interface RpcRenderOptions {
  /** Include block and transaction rewards (default `true`). */
  rewards?: boolean;
  /** Wrap result in `{"jsonrpc":"2.0","result":...,"id":1}` (default `false`). */
  rpcEnvelope?: boolean;
}

export interface TxDecodeOptions {
  /** `'json'` (default) returns decoded message/signatures; `'base64'` returns raw wire `[b64, "base64"]`. */
  encoding?: 'json' | 'base64';
  /** Include per-transaction rewards in `meta` (default `false`). */
  rewards?: boolean;
}

export interface FilterTxOptions {
  /** Match transactions invoking any of these Base58 program IDs (top-level or inner CPI). */
  programs?: string[];
  /** Match transactions referencing any of these Base58 account keys (static or ALT-loaded). */
  accounts?: string[];
  /** Exclude failed transactions (`meta.err != null`). Default `false`. */
  successfulOnly?: boolean;
  /** Include full `meta` object on matching transactions. Default `true`. */
  includeMeta?: boolean;
  /** Include per-tx rewards in `meta`. Default `false`. */
  includeRewards?: boolean;
  /** Output encoding for matching transactions (`'json'` default, or `'base64'`). */
  encoding?: 'json' | 'base64';
}

export interface LoadDecoderOptions {
  /** Force WASM `ruzstd` even in Node.js (useful for testing browser behavior). */
  forceWasmZstd?: boolean;
}

export interface FetchOptions {
  signal?: AbortSignal;
  headers?: Record<string, string>;
}

export interface ClientConfig {
  /** Base URL of the Blockzilla getBlock Worker, e.g. `https://blockzilla.example.com`. */
  baseUrl: string;
  /** Optional Bearer API key. */
  apiKey?: string;
  /** Route prefix before `/:slot.bin` (default `'/block'`). */
  routePrefix?: string;
  /** Reuse an already-loaded {@link BlockDecoder}. */
  decoder?: BlockDecoder | Promise<BlockDecoder>;
  /** Custom WASM module source passed to {@link loadDecoder}. */
  wasm?: WasmSource;
  /** Force WASM `ruzstd` instead of native `node:zlib`. */
  forceWasmZstd?: boolean;
  /** Custom `fetch` implementation. */
  fetch?: typeof globalThis.fetch;
  /** Extra default headers sent on every request. */
  headers?: Record<string, string>;
}

export class BlockzillaHttpError extends Error {
  readonly status: number;
  readonly url: string;
  readonly body: string;
  readonly headers: Headers;
  constructor(
    message: string,
    details: { status: number; url: string; body: string; headers: Headers },
  );
}

export function parseBlockBundle(input: BinaryInput): ParsedBlockBundle;
export function parseV3TxBundle(input: BinaryInput): ParsedV3TxBundle;

export class BlockHandle implements Disposable {
  readonly slot: number;
  readonly slotBigInt: bigint;
  readonly wireBytes: number;
  readonly timings: OpenTimings;
  readonly closed: boolean;

  headerJsonBytes(): Uint8Array;
  header(): BlockHeader;

  toRpcJsonBytes(options?: RpcRenderOptions): Uint8Array;
  toRpcJson(options?: RpcRenderOptions): string;
  toRpcBlock<T = any>(options?: RpcRenderOptions): T;

  txJsonBytes(txIndex: number, options?: TxDecodeOptions): Uint8Array;
  txJson(txIndex: number, options?: TxDecodeOptions): string;
  tx<T = any>(txIndex: number, options?: TxDecodeOptions): T;

  filterTxsJsonBytes(options?: FilterTxOptions): Uint8Array;
  filterTxsJson(options?: FilterTxOptions): string;
  filterTxs<T = any>(options?: FilterTxOptions): T[];

  close(): void;
  [Symbol.dispose](): void;
}

export type OpenBlockMode = 'full' | 'state' | 'ledger';

export interface OpenBlockOptions {
  /**
   * Selective V3 slot decoding:
   * - `'full'` (default): decode all 4 frames (Header + Ledger + State + CPI/Logs)
   * - `'state'`: decode Frames 0..=2 (skips Frame 3 CPI+Logs, ~39% of bytes)
   * - `'ledger'`: decode Frames 0..=1 (skips Frames 2 & 3, ~60% of bytes)
   */
  mode?: OpenBlockMode;
}

export type V3Frame0Info =
  | { isV3: false }
  | {
      isV3: true;
      slot: number;
      parentSlot: number;
      blockTime: number | null;
      blockHeight: number | null;
      txCount: number;
      rewardCount: number;
      f0CompressedLen: number;
      slotStoredLens: [number, number, number];
      pubkeyCount: number;
      programCount: number;
      mintCount: number;
      blockhashCount: number;
      voteRefCount: number;
    };

export interface V3Frame0Filter {
  accounts?: string[];
  programs?: string[];
  mints?: string[];
}

export class BlockDecoder {
  readonly zstdBackend: 'node:zlib' | 'wasm:ruzstd';

  decompressZstd(input: BinaryInput): Uint8Array;
  inspectV3Frame0(bundleInput: BinaryInput): V3Frame0Info;
  matchesV3Frame0(bundleInput: BinaryInput, options?: V3Frame0Filter): boolean;
  openBlock(bundleInput: BinaryInput, options?: OpenBlockOptions): BlockHandle;
  decodeBlockHeader(bundleInput: BinaryInput): BlockHeader;
  decodeBlockRpcJsonBytes(bundleInput: BinaryInput, options?: RpcRenderOptions): Uint8Array;
  decodeBlockRpcJson(bundleInput: BinaryInput, options?: RpcRenderOptions): string;
  decodeBlockRpc<T = any>(bundleInput: BinaryInput, options?: RpcRenderOptions): T;
  decodeV3TxJsonBytes(bundleInput: BinaryInput, options?: TxDecodeOptions): Uint8Array;
  decodeV3TxJson(bundleInput: BinaryInput, options?: TxDecodeOptions): string;
  decodeV3Tx<T = any>(bundleInput: BinaryInput, options?: TxDecodeOptions): T;
  filterBlockTxs<T = any>(bundleInput: BinaryInput, options?: FilterTxOptions): T[];
}

export function loadDecoder(
  wasm?: WasmSource,
  options?: LoadDecoderOptions,
): Promise<BlockDecoder>;

export interface BlockzillaClient {
  getDecoder(): Promise<BlockDecoder>;
  fetchBundle(
    slot: number | bigint,
    options?: FetchOptions,
  ): Promise<{
    slot: number | bigint;
    bytes: Uint8Array;
    status: number;
    fetchMs: number;
    headers: Headers;
  }>;
  openBlock(
    slot: number | bigint,
    options?: FetchOptions,
  ): Promise<{ handle: BlockHandle; timings: ClientTimings; headers: Headers }>;
  getBlockHeader(
    slot: number | bigint,
    options?: FetchOptions,
  ): Promise<{ header: BlockHeader; timings: ClientTimings; headers: Headers }>;
  getBlockJson(
    slot: number | bigint,
    options?: RpcRenderOptions & FetchOptions,
  ): Promise<{ json: string; timings: ClientTimings; headers: Headers }>;
  getBlock<T = any>(
    slot: number | bigint,
    options?: RpcRenderOptions & FetchOptions,
  ): Promise<{ block: T; timings: ClientTimings; headers: Headers }>;
  filterTransactions<T = any>(
    slot: number | bigint,
    options?: FilterTxOptions & FetchOptions,
  ): Promise<{
    header: BlockHeader;
    transactions: T[];
    timings: ClientTimings;
    headers: Headers;
  }>;
}

export function createClient(config: ClientConfig): BlockzillaClient;
