// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The package's one public entry (package.json `exports` names no other file): every call of the SDK, the loader without the
// wasm instance it gives, so that no caller reaches the linear memory, and the receive call's checks that must run before
// wasm-bindgen's glue copies a field into it (CLI-SDK-0002, docs/clients/scaas-sdk.md #pool-web-custody). UNAUDITED.
import load, * as sdk from "./scaas_sdk_js.js";

export * from "./scaas_sdk_js.js";

/** Loads the wasm (`input`: as wasm-bindgen's, by default the file beside this one). Call it once, before any other call. */
export default async function init(input) {
  await load(input);
}

/** The same from a compiled module or its bytes: `{ module }`. */
export function initSync(input) {
  sdk.initSync(input);
}

/** Opens `sealed` (`{ version, scheme, mlkemCt, x25519Eph, ciphertext }`) on the receive session `session`, spent by this call
 *  whatever comes of it: the handle the view-key import takes. `Argument`: a spent session, a field of another length, a
 *  ciphertext over the bound of the session's pool, none of them copied; `SealVersion`, `SealOpen`. */
export function pool_receive_open(session, sealed) {
  const { version, scheme, mlkemCt, x25519Eph, ciphertext } = sealed ?? {};
  const byte = (v) => Number.isInteger(v) && v >= 0 && v <= 255;
  const bytes = (v) => v instanceof Uint8Array;
  const ok =
    byte(version) &&
    byte(scheme) &&
    bytes(mlkemCt) &&
    mlkemCt.length === 1568 &&
    bytes(x25519Eph) &&
    x25519Eph.length === 32 &&
    bytes(ciphertext) &&
    ciphertext.length <= sdk.pool_ciphertext_max(session);
  if (!ok) {
    sdk.pool_receive_end(session);
    throw new Error("Argument");
  }
  return sdk.pool_receive_open(session, version, scheme, mlkemCt, x25519Eph, ciphertext);
}
