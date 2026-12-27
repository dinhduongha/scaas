// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The types of index.js, the package's one public entry.
export * from "./scaas_sdk_js.js";

/** What the exporting device delivers of a sealed view key. */
export interface PoolSealed {
  version: number;
  scheme: number;
  mlkemCt: Uint8Array;
  x25519Eph: Uint8Array;
  ciphertext: Uint8Array;
}

export default function init(input?: unknown): Promise<void>;
export function initSync(input: { module: BufferSource | WebAssembly.Module }): void;
export function pool_receive_open(session: string, sealed: PoolSealed): string;
