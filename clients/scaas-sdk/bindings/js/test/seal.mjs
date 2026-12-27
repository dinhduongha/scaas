// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// A seal (CLI-SGN-0044) by Node's own crypto, for what the SDK's one seal call does not make: another purpose, other bytes,
// the longest plaintext. The SDK opens it, so the two sides share no code. Test-only. UNAUDITED.
import {
  createCipheriv,
  createHash,
  createPublicKey,
  diffieHellman,
  encapsulate,
  generateKeyPairSync,
  hkdfSync,
} from "node:crypto";

const M64 = (1n << 64n) - 1n;
/** keccak-256 (Node's OpenSSL names SHA-3 alone). */
export function keccak256(data) {
  const rate = 136;
  const p = new Uint8Array(Math.ceil((data.length + 1) / rate) * rate);
  p.set(data);
  p[data.length] = 1;
  p[p.length - 1] |= 0x80;
  const s = Array(25).fill(0n);
  const rot = (x, n) => (n ? ((x << n) | (x >> (64n - n))) & M64 : x);
  const view = new DataView(p.buffer);
  for (let at = 0; at < p.length; at += rate) {
    for (let i = 0; i < rate / 8; i++) s[i] ^= view.getBigUint64(at + 8 * i, true);
    let lfsr = 1;
    for (let round = 0; round < 24; round++) {
      const c = [0, 1, 2, 3, 4].map((x) => s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20]);
      for (let i = 0; i < 25; i++) s[i] ^= c[(i + 4) % 5] ^ rot(c[(i + 1) % 5], 1n);
      let [x, y, held] = [1, 0, s[1]];
      for (let t = 0; t < 24; t++) {
        [x, y] = [y, (2 * x + 3 * y) % 5];
        [held, s[x + 5 * y]] = [s[x + 5 * y], rot(held, BigInt((((t + 1) * (t + 2)) / 2) % 64))];
      }
      for (let r = 0; r < 25; r += 5) {
        const b = s.slice(r, r + 5);
        for (let i = 0; i < 5; i++) s[r + i] = b[i] ^ (~b[(i + 1) % 5] & M64 & b[(i + 2) % 5]);
      }
      for (let j = 0; j < 7; j++) {
        if (lfsr & 1) s[0] ^= 1n << BigInt((1 << j) - 1);
        lfsr = lfsr & 0x80 ? ((lfsr << 1) ^ 0x71) & 0xff : lfsr << 1;
      }
    }
  }
  const out = new Uint8Array(32);
  const o = new DataView(out.buffer);
  for (let i = 0; i < 4; i++) o.setBigUint64(8 * i, s[i], true);
  return out;
}

const spki = (prefix, raw) =>
  createPublicKey({ key: Buffer.concat([Buffer.from(prefix, "hex"), raw]), format: "der", type: "spki" });

/** `pt` sealed to `kemPk` (`0x01 ‖ ek ‖ pk_X`) under `purpose`, with empty associated data. */
export function seal(kemPk, purpose, pt) {
  const [ek, pkX] = [kemPk.subarray(1, 1569), kemPk.subarray(1569)];
  const { sharedKey, ciphertext } = encapsulate(spki("30820632300b06096086480165030404030382062100", ek));
  const e = generateKeyPairSync("x25519");
  const x25519Eph = e.publicKey.export({ type: "spki", format: "der" }).subarray(12);
  const ssX = diffieHellman({ privateKey: e.privateKey, publicKey: spki("302a300506032b656e032100", pkX) });
  const h = createHash("sha3-256");
  for (const part of [sharedKey, ssX, x25519Eph, pkX, "scaas.kem.1"]) h.update(part);
  const p = Buffer.from(purpose);
  const info = Buffer.concat([Buffer.from("scaas/seal/v1"), Buffer.of(1, 0, p.length), p, keccak256(kemPk)]);
  const key = Buffer.from(hkdfSync("sha256", h.digest(), Buffer.alloc(0), info, 32));
  const c = createCipheriv("aes-256-gcm", key, Buffer.alloc(12));
  const body = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
  const own = (b) => new Uint8Array(b); // plain arrays, off Node's pool
  return { version: 1, scheme: 1, mlkemCt: own(ciphertext), x25519Eph: own(x25519Eph), ciphertext: own(body) };
}
