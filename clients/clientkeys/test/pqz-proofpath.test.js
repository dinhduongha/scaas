// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Group 3h, plan T59 (pqz-proof-path spec §3, §9.3; C3, C4, C9): `pqzOwnTag` and `pqzMemoHash` against the shared KAT rows of
// smartcontracts/vectors/ua/pq_kat.json (forge's PqzOwnTag.t.sol reads the same `memoHash` rows against the statement views), and
// the six typed rows of release 3h. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import {
  pqzOwnTag,
  pqzMemoHash,
  pqzDebitRecordOf,
  pqzEntryPtrOf,
  pqzBlobTailOf,
  pqzDebitProofOf,
  TYPED_OPS,
} from "../src/evm.js";
import { pqzKeySeed } from "../src/pq.js";
import { seedFromWords } from "../src/seed.js";
import { hex, fromHex, utf8ToBytes, concatBytes } from "../src/bytes.js";

const KAT = JSON.parse(
  readFileSync(new URL("../../../smartcontracts/vectors/ua/pq_kat.json", import.meta.url), "utf8"),
);
const V = JSON.parse(
  readFileSync(new URL("../../../smartcontracts/vectors/typed/typed_ops.json", import.meta.url), "utf8"),
);
// T62: the forge state vectors of the default set and n2048-kmax1024 (PqzStateVectors.t.sol, STATE_VECTORS=1)
const STATES = [
  "state.json",
  "n2304-kmax4096/state.json",
  "n2560-kmax16384/state.json",
  "n2816-kmax65536/state.json",
].map((f) => JSON.parse(readFileSync(new URL(`../../../smartcontracts/vectors/pqz/${f}`, import.meta.url), "utf8")));

test("ownTag: the KAT rows, recomputed here with HKDF-SHA256 then HMAC-SHA256 (label PQZ/owntag/v1, empty salt)", () => {
  const seed = seedFromWords(KAT.mnemonic);
  // owner 2026-12-02 (final): a fourth row with a counter above 2^32, the counter the full 32-byte word
  assert.equal(KAT.ownTag.length, 4);
  assert.ok(BigInt(KAT.ownTag[3].sendCounter) > 1n << 32n, "a counter above 2^32");
  for (const r of KAT.ownTag) {
    assert.equal(r.label, "PQZ/owntag/v1");
    assert.equal(r.seed32, hex(pqzKeySeed(seed, 0, 0, r.version)), `the version ${r.version} seed`);
    const key = hkdf(sha256, fromHex(r.seed32), new Uint8Array(0), utf8ToBytes("PQZ/owntag/v1"), 32);
    // the counter as the statement word H_SEND_COUNTER: 32 bytes, big-endian (owner 2026-12-02, final)
    const ctr = fromHex(BigInt(r.sendCounter).toString(16).padStart(64, "0"));
    const msg = concatBytes(fromHex(r.chainUid), fromHex(r.token), fromHex(r.fromUA), ctr, fromHex(r.ctHash));
    assert.equal(msg.length, 32 + 20 + 32 + 32 + 32);
    assert.deepEqual(
      [r.key, r.message, r.ownTag],
      [hex(key), hex(msg), hex(hmac(sha256, key, msg))],
      `v${r.version} c${r.sendCounter}`,
    );
    const t = pqzOwnTag(r);
    assert.ok(t.key instanceof Uint8Array, "the secret key as bytes the caller can wipe, not an immutable hex string");
    assert.deepEqual({ ...t, key: hex(t.key) }, { key: r.key, message: r.message, ownTag: r.ownTag });
  }
  // the key is counter-free (one per seed version); the counter and the ciphertext are in the message
  assert.equal(KAT.ownTag[0].key, KAT.ownTag[1].key);
  assert.notEqual(KAT.ownTag[1].key, KAT.ownTag[2].key, "another version, another key");
  assert.notEqual(KAT.ownTag[0].ownTag, KAT.ownTag[1].ownTag);
});

test("ownTag: from the packed parts, keccak256(P(u) ‖ P(v_f)); every input changes it; the counter a 32-byte word, no bound", () => {
  const r = KAT.ownTag[0];
  const pu = utf8ToBytes("a packed u");
  const pvf = utf8ToBytes("a packed v_f");
  const t = pqzOwnTag({ ...r, ctHash: undefined, pu, pvf });
  assert.equal(t.ownTag, pqzOwnTag({ ...r, ctHash: hex(keccak_256(concatBytes(pu, pvf))) }).ownTag);
  for (const [k, v] of [
    ["sendCounter", 1],
    ["token", "0x" + "11".repeat(20)],
    ["fromUA", "0x" + "22".repeat(32)],
    ["chainUid", "0x" + "33".repeat(32)],
    ["ctHash", "0x" + "44".repeat(32)],
  ]) {
    assert.notEqual(pqzOwnTag({ ...r, [k]: v }).ownTag, r.ownTag, k);
  }
  // owner 2026-12-02 (final): no width conversion or bound below the word: 2^32 and 2^64 - 1 are counters like any other
  for (const c of [2n ** 32n, 2n ** 64n - 1n]) {
    const t = pqzOwnTag({ ...r, sendCounter: c });
    const word = fromHex(c.toString(16).padStart(64, "0"));
    const msg = concatBytes(fromHex(r.chainUid), fromHex(r.token), fromHex(r.fromUA), word, fromHex(r.ctHash));
    assert.equal(t.message, hex(msg), `counter ${c}: the 32-byte word`);
    assert.notEqual(
      t.ownTag,
      pqzOwnTag({ ...r, sendCounter: c & 0xffffffffn }).ownTag,
      `counter ${c}: not its low 32 bits`,
    );
  }
  assert.throws(() => pqzOwnTag({ ...r, token: "0x" + "11".repeat(32) }), /20 bytes/);
});

test("memoHash: keccak256(memo ‖ ownTag), the HASH memo salt ‖ sealedMemo, empty on BUNDLE and a burn; without ownTag it differs", () => {
  assert.deepEqual(
    KAT.memoHash.map((m) => m.form),
    ["hash", "bundle", "burn"],
  );
  assert.equal(fromHex(KAT.memoHash[0].memo).length, 16 + 42, "op 1 commit-reveal: salt(16) ‖ sealedMemo(2 + 40)");
  for (const m of KAT.memoHash) {
    assert.equal(m.memoHash, hex(keccak_256(concatBytes(fromHex(m.memo), fromHex(m.ownTag)))), m.form);
    assert.equal(pqzMemoHash(m.memo, m.ownTag), m.memoHash, m.form);
    assert.notEqual(hex(keccak_256(fromHex(m.memo))), m.memoHash, `${m.form}: the tag is in the preimage`);
  }
  assert.equal(KAT.memoHash[1].memoHash, hex(keccak_256(fromHex(KAT.memoHash[1].ownTag))), "BUNDLE: keccak256(ownTag)");
});

test("the six PQZ debit rows of release 3h: ownTag in the args struct, signed, the relayer and fee recipient unbound at fee 0", () => {
  // The two single rows moved to release three-keys with the PqzTransferArgs typehash (uFrom, the openings).
  const three = Object.entries(V.ops)
    .filter(([n, r]) => r.release === "3h" || (r.release === "three-keys" && n.startsWith("UAPqz")))
    .map(([n]) => n);
  assert.deepEqual(three.sort(), [
    "UAPqzTransfer",
    "UAPqzTransferCompact",
    "UAPqzTransferSingle",
    "UAPqzTransferSingleCompact",
    "UAPqzUnshield",
    "UAPqzUnshieldUnwrap",
  ]);
  assert.deepEqual(
    ["UAPqzTransferSingle", "UAPqzTransferSingleCompact"].map((n) => V.ops[n].release),
    ["three-keys", "three-keys"],
  );
  for (const n of three) {
    const r = V.ops[n];
    assert.match(r.typeString, /bytes32 ownTag,bytes(\[\])? u,/, n);
    assert.equal(r.typeString, TYPED_OPS[n].typeString, n);
    assert.equal(fromHex(r.message.args.ownTag).length, 32, n);
    assert.deepEqual([r.message.mode, r.message.fee], [0, "0"], `${n}: fee NONE at 0, no restriction bit`);
    assert.deepEqual(
      [r.message.relayer, r.message.feeRecipient],
      ["0x" + "00".repeat(20), "0x" + "00".repeat(20)],
      `${n}: canonical 0`,
    );
  }
});

// Group 3h, plan T62 (spec §2.2, §3.2, §4.2, §9.3; C-PP-1): the record words, the op blob tails and the logged P of the forge state
// vectors at the four sets (T-41), read here from the bytes alone and equal to what the contract's own views answered (`pqzDebitRecord`, the
// statement's key versions, the event as emitted).
test("state.json (four sets, T-41): release 3h; every debit record decodes from its two words to pqzDebitRecord's view", () => {
  for (const st of STATES) {
    assert.equal(st.release, "3h", st.set);
    const forms = new Set();
    for (const r of st.records) {
      const v = pqzDebitRecordOf(r.w0, r.w1, r.counter);
      for (const k of ["p", "deltaP", "proofStore", "shieldIn", "keyVersion", "prevCounter"]) {
        assert.equal(v[k], BigInt(r.view[k]), `${st.set} ${r.ua} ${r.counter}: ${k}`);
      }
      assert.deepEqual([v.prevBlob, v.hasPrev], [r.view.prevBlob, r.view.hasPrev], `${st.set} ${r.ua} ${r.counter}`);
      assert.equal(v.flags & 1n, 1n, "RECORD always set");
      forms.add(v.flags & 2n ? "wide" : "narrow");
      if (v.proofStore === 1n) forms.add("log");
      if (!(v.flags & 2n)) assert.equal(BigInt(r.w1), 0n, `${st.set} ${r.ua} ${r.counter}: no w1 when narrow`);
    }
    assert.deepEqual([...forms].sort(), ["log", "narrow", "wide"], `${st.set}: narrow, wide and a LOG record`);
    assert.throws(() => pqzDebitRecordOf("0x" + "00".repeat(32), "0x00", 0), /DebitRecordUnknown/);
  }
});

test("state.json (four sets, T-41): every op blob's tail ownTag ‖ kv ‖ origin ‖ u8(n), read from the last byte, and R before P(v_f)", () => {
  for (const st of STATES) {
    const ns = new Set();
    for (const t of st.tails) {
      const x = pqzBlobTailOf(t.code);
      assert.deepEqual([x.ownTag, x.kv.map(String), x.n], [t.ownTag, t.kv.map(String), t.n], `${st.set} ${t.name}`);
      assert.equal(x.dataLen - x.tailLen - t.vp, t.rLen, `${st.set} ${t.name}: R ends where P(v_f) starts`);
      // PFS-0003: the debit the blob's entry is of; a blob that credits nobody has none, and a code without it is refused
      const e = st.entries.find((e) => e.entryPtr.slice(-40) === t.blob.slice(2));
      assert.equal(x.origin === null, t.n === 0, `${st.set} ${t.name}`);
      // one tail (the rotated leg's) is of no entry row
      if (e) {
        const of = { kind: 1, fromUA: e.fromUA, sendCounter: BigInt(e.sendCounter), length: 41 };
        assert.deepEqual(x.origin, of, `${st.set} ${t.name}`);
        assert.throws(() => pqzBlobTailOf(t.code.slice(0, -84) + t.code.slice(-2)), /BLOB_ORIGIN/);
      }
      ns.add(t.n);
    }
    assert.ok(ns.has(0) && ns.has(1) && ns.has(2), `${st.set}: a burn (n 0), op 1 with and without the auditor`);
    assert.ok(
      st.tails.some((t) => t.kv.some((v) => BigInt(v) !== 0n)),
      `${st.set}: a leg at a key version above 0`,
    );
    assert.ok(
      st.tails.some((t) => BigInt(t.ownTag) !== 0n),
      `${st.set}: a non-zero ownTag`,
    );
  }
});

test("entry_pointer_numbers: the versions of a landing above the blob's address, and nothing above the fee's flag", () => {
  const zero = { termsVersion: 0, minAmtVersion: 0, feeFloorsVersion: 0, verifierFeeVersion: 0, publicFee: false };
  for (const st of STATES) {
    for (const e of st.entries) {
      const blob = "0x" + e.entryPtr.slice(-40);
      assert.deepEqual(pqzEntryPtrOf(e.entryPtr), { blob, ...zero }, `${st.set} ${e.name}: no taxed payment`);
    }
  }
  const blob = "0x" + "5b".repeat(20);
  const word = (flag) => "0x000000" + flag + "0004" + "0003" + "0002" + "0101" + blob.slice(2);
  const want = { blob, termsVersion: 257, minAmtVersion: 2, feeFloorsVersion: 3, verifierFeeVersion: 4 };
  assert.deepEqual(pqzEntryPtrOf(word("01")), { ...want, publicFee: true });
  assert.deepEqual(pqzEntryPtrOf(word("00")), { ...want, publicFee: false });
  for (const bad of [word("02"), "0x01" + word("01").slice(4)]) assert.throws(() => pqzEntryPtrOf(bad), /ENTRY_PTR/);
});

test("tail_reader_refuses_fee_blob: only the record's part tells a taxed payment's fee blob from an op blob", () => {
  const [U, V, O] = [160, 16, 1648];
  const fill = (n, b) => new Uint8Array(n).fill(b);
  const kv = (...v) => {
    const origin = concatBytes(fill(32, 0xbb), Uint8Array.of(0, 0, 0, 0, 0, 0, 0, 6, 1));
    return concatBytes(...v.map((x) => Uint8Array.of(0, 0, 0, 0, 0, 0, 0, x)), origin, Uint8Array.of(v.length));
  };
  for (const opening of [false, true]) {
    // salt, u_pay, two legs with the auditor's copies and their UA, payId, [u_f], v_f, [openings], ownTag, the versions
    const main = concatBytes(
      fill(1, 0),
      fill(16 + U + 4 * V + 96, 1),
      fill(opening ? U : 0, 2),
      fill(V, 3),
      fill(opening ? 3 * O : 0, 4),
      fill(32, 0xaa),
      kv(1, 2, 3),
    );
    const fee = concatBytes(fill(1, 0), fill(U + 2 * V + 32 + (opening ? 2 * O : 0), 5), kv(4, 3));
    const t = pqzBlobTailOf(main, { opening, part: 1 });
    assert.deepEqual([t.ownTag, t.kv, t.n], ["0x" + "aa".repeat(32), [1n, 2n, 3n], 3]);
    assert.deepEqual([t.origin.fromUA, t.origin.sendCounter], ["0x" + "bb".repeat(32), 6n]);
    assert.equal(1 + t.vfEnd, main.length - t.tailLen - (opening ? 3 * O : 0));
    assert.equal(pqzBlobTailOf(fee, { opening }).n, 2, "without the record it reads as a tail");
    for (const part of [2, 2n]) assert.throws(() => pqzBlobTailOf(fee, { opening, part }), /TAX_FEE_BLOB/);
    assert.throws(() => pqzBlobTailOf(main, { opening, part: 3 }), /part is 0, 1 or 2/);
  }
});

test("state.json (four sets, T-41): the logged P, PqzDebitProof(blob, ua, sendCounter, header, proof), decodes from its log", () => {
  for (const st of STATES) {
    assert.ok(st.proofLogs.length > 0, st.set);
    for (const l of st.proofLogs) {
      const d = pqzDebitProofOf(l);
      assert.deepEqual(
        [d.blob, d.ua, d.sendCounter, d.header, d.proof],
        [l.blob, l.ua, BigInt(l.sendCounter), l.header, l.proof],
        st.set,
      );
      assert.equal(fromHex(d.header).length, 640, "the verified header");
      const rec = st.records.find((r) => r.ua === l.ua && r.counter === l.sendCounter);
      assert.equal(BigInt(rec.view.proofStore), 1n, "its record says LOG");
    }
    assert.throws(
      () =>
        pqzDebitProofOf({ ...st.proofLogs[0], topics: ["0x" + "00".repeat(32), ...st.proofLogs[0].topics.slice(1)] }),
      /PqzDebitProof/,
    );
  }
});
