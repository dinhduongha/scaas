// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The browser wallet's K3-7 holder check (CLI-SGN-51; TODO 3zf): the loader of the wallet module of pqz-core/ffi/wallet-wasm
// (pqz-ffi `opening::check_recipient` / `check_auditor` in wasm32, one module per parameter set). The caller gives the module's
// bytes or a compiled `WebAssembly.Module`; nothing is fetched. Every failure is the one outcome, as the Rust API: `null` (skip)
// for the recipient, `unreadable` / `recipient-unreadable` for the auditor; a malformed input is that outcome too, never a
// throw with detail. A check that did not run (the module's code 3, the Rust API's `Err(NodeFault)`, or a trap, e.g. out of
// memory) is no outcome: it throws, never a skip a wallet may mark (early audit 2026-12-02, PQH-1). `pqzKeyHandle(...).check(credit, wallet)` (src/pqzopen.js) hands the handle's opening KEM seed to a
// wallet this loader made, and to nothing else. UNAUDITED.

const EXPORTS = [
  "check_auditor",
  "check_recipient",
  "input_cap",
  "input_ptr",
  "memory",
  "out_ptr",
  "pk_bytes",
  "public_key",
];
const WALLETS = new WeakSet();
const SKIP = Symbol("skip");
const NOT_CHECKED = 3; // lib.rs NOT_CHECKED

/** True for a wallet `loadPqzWallet` made (frozen; its checks are the module's). */
export const isPqzWallet = (x) => WALLETS.has(x);

const bytesOf = (x) => {
  if (x instanceof Uint8Array) return x;
  if (typeof x !== "string" || !/^(0x)?([0-9a-fA-F]{2})*$/.test(x)) throw SKIP;
  const h = x.startsWith("0x") ? x.slice(2) : x;
  return Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));
};
const be4 = (n) => Uint8Array.of(n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
const be8 = (v) => {
  if ((typeof v !== "number" || !Number.isSafeInteger(v)) && typeof v !== "bigint") throw SKIP;
  let x = BigInt(v);
  if (x < 0n || x >= 1n << 64n) throw SKIP;
  const b = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    b[i] = Number(x & 255n);
    x >>= 8n;
  }
  return b;
};

// a field's byte length before it is decoded (`bytesOf` checks the hex itself)
const lenOf = (x) => {
  if (x instanceof Uint8Array) return x.length;
  if (typeof x !== "string") throw SKIP;
  const n = x.length - (x.startsWith("0x") ? 2 : 0);
  if (n % 2) throw SKIP;
  return n / 2;
};

/** The frame of lib.rs: every field `be4(len) ‖ bytes`; the module checks each length. Above `cap` it is SKIP, decided on the
 *  fields' lengths before any field is decoded or the frame allocated (early audit 2026-12-02, PQH-6). */
function frameOf(openKemSeed, c, cap) {
  const party = (p) => {
    if (p === null || typeof p !== "object") throw SKIP;
    return [p.ua, be8(p.keyVersion), p.pk, p.kemPk, p.v, p.opening];
  };
  if (c === null || typeof c !== "object") throw SKIP;
  const raw = [openKemSeed, c.chainUid, c.token, c.u, ...party(c.to), Uint8Array.of(c.auditor == null ? 0 : 1)];
  if (c.auditor != null) raw.push(...party(c.auditor));
  if (raw.reduce((n, x) => n + 4 + lenOf(x), 0) > cap) throw SKIP;
  // core-l0 cx F-6: the bytes this loader decodes from hex (the opening KEM seed among them) are wiped once copied, or on a
  // refusal; a caller's own Uint8Array stays the caller's
  const parts = [];
  try {
    for (const x of raw) parts.push(bytesOf(x));
    const out = new Uint8Array(parts.reduce((n, b) => n + 4 + b.length, 0));
    let o = 0;
    for (const b of parts) {
      out.set(be4(b.length), o);
      out.set(b, o + 4);
      o += 4 + b.length;
    }
    return out;
  } finally {
    parts.forEach((b, i) => b !== raw[i] && b.fill(0));
  }
}

const amountOf = (d) => d.reduceRight((a, x) => a * 16n + BigInt(x), 0n);

/** Loads the wallet module of one set from its bytes (`Uint8Array` / `ArrayBuffer`) or a `WebAssembly.Module`. Refuses (throws)
 *  a module whose exports or imports are not exactly the wallet's. `{ pkBytes, checkRecipient, checkAuditor, publicKey }`:
 *  - `checkRecipient(openKemSeed, credit)`: `{ digits, amount }` of an accepted credit, else `null`;
 *  - `checkAuditor(openKemSeed, credit)`: `{ outcome: 'read', digits, amount }`, `{ outcome: 'recipient-unreadable' }` or
 *    `{ outcome: 'unreadable' }`;
 *  - `publicKey(seed32)`: the PQZ public key of a 32-byte PQZ seed (`PK_BYTES` bytes; F-CPZ-1: the key handle's own key); a
 *    malformed seed or a module fault throws;
 *  `credit = { chainUid, token, u, to: { ua, keyVersion, pk, kemPk, v, opening }, auditor: { …the same } | null }`, bytes as
 *  `Uint8Array` or hex, `u`, `v` the be8 lanes (`pqzUnpack` of the stored form). A check that did not run (code 3 or a trap) throws and re-instantiates the module. */
export async function loadPqzWallet(source) {
  const module =
    source instanceof WebAssembly.Module
      ? source
      : await WebAssembly.compile(source instanceof ArrayBuffer ? new Uint8Array(source) : source);
  const names = WebAssembly.Module.exports(module)
    .map((e) => e.name)
    .sort();
  if (names.join() !== EXPORTS.join() || WebAssembly.Module.imports(module).length !== 0) {
    throw new Error("Refusing: not the PQZ wallet module (its exports or imports differ).");
  }
  let ex = null;
  const fresh = () => {
    ex = new WebAssembly.Instance(module, {}).exports;
  };
  fresh();
  const pkBytes = ex.pk_bytes();
  const cap = ex.input_cap();
  // the module's code, or SKIP; the digits on code 1; throws when the check did not run (PQH-1)
  function run(fn, openKemSeed, credit) {
    let frame = null;
    try {
      frame = frameOf(openKemSeed, credit, cap);
      const at = ex.input_ptr(); // first, then the buffer: the first call allocates and may grow (detach) the memory
      new Uint8Array(ex.memory.buffer, at, cap).set(frame);
      const r = ex[fn](frame.length);
      if (r === NOT_CHECKED) throw NOT_CHECKED;
      const out = ex.out_ptr();
      return r === 1 ? { r, digits: new Uint8Array(ex.memory.buffer, out, 16).slice() } : { r };
    } catch (e) {
      if (e === SKIP) return SKIP;
      fresh(); // a trap or code 3: the old instance's state is not trusted again
      throw new Error("the PQZ holder check did not run (a fault of the wallet module): no outcome, retry");
    } finally {
      if (frame) frame.fill(0);
    }
  }
  const read = (digits) => ({ digits, amount: amountOf(digits) });
  // F-CPZ-1: the module's keygen of a seed; the frame (the seed) is zeroed after, the module zeroes its input
  function publicKey(seed32) {
    let frame = null;
    let sd = null;
    try {
      sd = bytesOf(seed32);
      if (sd.length !== 32) throw SKIP;
      frame = new Uint8Array(36);
      frame.set(be4(32), 0);
      frame.set(sd, 4);
      const at = ex.input_ptr();
      new Uint8Array(ex.memory.buffer, at, cap).set(frame);
      const r = ex.public_key(frame.length);
      if (r !== 1) throw r === NOT_CHECKED ? NOT_CHECKED : SKIP;
      return new Uint8Array(ex.memory.buffer, ex.out_ptr(), pkBytes).slice();
    } catch (e) {
      if (e === SKIP) throw new Error("Refusing: the PQZ seed is not 32 bytes.");
      fresh();
      throw new Error("the PQZ key derivation did not run (a fault of the wallet module): retry");
    } finally {
      if (frame) frame.fill(0);
      // core-l0 cx F-6: a seed this loader decoded from hex is wiped; a caller's own Uint8Array stays the caller's
      if (sd && sd !== seed32) sd.fill(0);
    }
  }
  const wallet = Object.freeze({
    pkBytes,
    publicKey,
    checkRecipient(openKemSeed, credit) {
      const o = run("check_recipient", openKemSeed, credit);
      return o !== SKIP && o.r === 1 ? Object.freeze(read(o.digits)) : null;
    },
    checkAuditor(openKemSeed, credit) {
      const o = run("check_auditor", openKemSeed, credit);
      if (o !== SKIP && o.r === 1) return Object.freeze({ outcome: "read", ...read(o.digits) });
      return Object.freeze({ outcome: o !== SKIP && o.r === 2 ? "recipient-unreadable" : "unreadable" });
    },
  });
  WALLETS.add(wallet);
  return wallet;
}

/** The be8 lanes of a stored form `P` (P46, pqz-ffi `opening::pack` reversed): `packBits` bits per coefficient, big-endian. */
export function pqzUnpack(p, packBits) {
  const b = BigInt(packBits);
  const n = Math.floor((p.length * 8) / packBits);
  const out = new Uint8Array(8 * n);
  let acc = 0n,
    bits = 0n,
    j = 0;
  for (const x of p) {
    acc = (acc << 8n) | BigInt(x);
    bits += 8n;
    if (bits >= b) {
      bits -= b;
      let c = acc >> bits;
      acc &= (1n << bits) - 1n;
      for (let i = 7; i >= 0; i--) {
        out[8 * j + i] = Number(c & 255n);
        c >>= 8n;
      }
      j++;
    }
  }
  return out;
}
