// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool's typed structs and step 1's folded memoHash in clientkeys (pqz-pool L0 Task 19; contract spec PQP-0109,
// PQP-0020): every type string byte-equal to PQP-0109's table and its typehash; ctx moved by the relayer and the fee
// recipient (unbound fields stay bound here); the fold against words written out by hand; typed.json reproduced and a
// stale notes.json refused. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, mkdirSync, copyFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { hex, utf8ToBytes, concatBytes } from "../src/bytes.js";
import * as P from "../src/pqz-pool.js";

const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const SPEC = `${ROOT}docs/superpowers/specs/2026-11-30-pqz-anonymity-contract.md`;
const DIR = `${ROOT}smartcontracts/vectors/pqz-pool`;
const SCRIPT = fileURLToPath(new URL("../scripts/pqz-pool-vectors.mjs", import.meta.url));
const run = (...a) => spawnSync(process.execPath, [SCRIPT, ...a], { encoding: "utf8" });

/// PQP-0109's table, read from the spec: struct name -> its full type string, `D` and `G` expanded in place
function specTable() {
  const s = readFileSync(SPEC, "utf8");
  const sec = s.slice(s.indexOf('<a id="PQP-0109">'), s.indexOf('<a id="PQP-0110">'));
  const def = (k) => new RegExp("`" + k + "`\\s*=\\s*`([^`]+)`").exec(sec)[1];
  const abbr = { D: def("D"), G: def("G") };
  const out = {};
  for (const line of sec.split("\n").filter((l) => /^\| `\w+` \(PQP-/.test(l))) {
    const [, name, , col] = line.split("|").map((c) => c.trim());
    const parts = [...col.matchAll(/`([^`]+)`|\b([DG])\b/g)].map((m) => m[1] ?? abbr[m[2]]);
    out[name.replace(/`|\s.*$/g, "")] = parts.join("");
  }
  return out;
}

/// PPX-0041's table of `PqzPoolPayWithTax`, read from the spec: its fields in the rows' order, then the digest's type
function payWithTaxType() {
  const s = readFileSync(`${ROOT}docs/superpowers/specs/2026-12-22-pqz-pool-taxed-payment.md`, "utf8");
  const sec = s.slice(s.indexOf('<a id="PPX-0041">'));
  const table = sec.slice(
    sec.indexOf("| Group | Fields, in this order |"),
    sec.indexOf("`PqzPoolTaxOutput`, in no typehash"),
  );
  const type = /`((?:bytes32|bytes16|address|uint\d+|PqzPoolDigest) \w+)`/g;
  return `PqzPoolPayWithTax(${[...table.matchAll(type)].map((m) => m[1]).join(",")})PqzPoolDigest(uint256 w0,uint256 w1)`;
}

test("typehashes pinned", () => {
  const want = specTable();
  assert.equal(Object.keys(want).length, 11);
  want.PqzPoolPayWithTax = payWithTaxType();
  // ARCH-POS-0031 (2026-12-06): the delivery's third member is `sealedNote` (`sealed` is a reserved word of Solidity)
  assert.equal(
    P.typeString("PqzPoolDelivery"),
    "PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)",
  );
  assert.deepEqual(Object.keys(P.POOL_TYPES).sort(), Object.keys(want).sort());
  for (const [name, str] of Object.entries(want)) {
    assert.equal(P.POOL_TYPES[name], str, name);
    assert.equal(P.typeString(name), str, `${name}: encodeType of the parsed struct`);
    assert.equal(P.typehash(name), hex(keccak_256(utf8ToBytes(str))), name);
  }
});

const W = (n) => "0x" + n.toString(16).padStart(64, "0");
const B32 = (b) => "0x" + b.toString(16).padStart(2, "0").repeat(32);

test("ctx nonzero unbound fields", () => {
  const v = {
    chainUid: B32(7),
    token: "0x" + "11".repeat(20),
    nullifier: { w0: 1n, w1: 2n },
    linkHash: B32(0x33),
    relayer: "0x" + "00".repeat(20),
    feeRecipient: B32(0),
    validUntilBlock: 1000n,
  };
  const base = P.ctxOf("PqzPoolLinkOpen", v);
  const r = P.ctxOf("PqzPoolLinkOpen", { ...v, relayer: "0x" + "ab".repeat(20) });
  const f = P.ctxOf("PqzPoolLinkOpen", { ...v, feeRecipient: B32(0xcd) });
  assert.notEqual(r, base);
  assert.notEqual(f, base);
  assert.equal(P.ctxOf("PqzPoolLinkOpen", { ...v }), base, "the control: the same value, the same ctx");
});

const delivery = {
  kemScheme: 2,
  kemCt: Uint8Array.from({ length: 40 }, (_, i) => i + 1),
  sealedNote: Uint8Array.from({ length: 33 }, (_, i) => 0xf0 - i),
  creatorMemo: Uint8Array.of(0xaa, 0xbb),
};
const m1 = B32(0x5c);
const commitment = { w0: 0x1234n, w1: 0xabcdefn };

test("fold changes with delivery", () => {
  const a = P.foldMemoHash(m1, commitment, P.EMPTY_DELIVERY);
  const b = P.foldMemoHash(m1, commitment, delivery);
  const c = P.foldMemoHash(m1, commitment, { ...delivery, creatorMemo: Uint8Array.of(0xaa, 0xbc) });
  assert.notEqual(a, b);
  assert.notEqual(b, c);
  assert.equal(P.foldMemoHash(m1, commitment, { ...delivery }), b, "the control");
});

test("fold pinned", () => {
  // abi.encode(delivery) written out word by word: the tuple's offset, kemScheme, three tail offsets, three bytes
  const bytesTail = (b) => [
    W(b.length),
    "0x" +
      Buffer.from(b)
        .toString("hex")
        .padEnd(Math.ceil(b.length / 32) * 64, "0"),
  ];
  const t1 = 0x80;
  const t2 = t1 + 32 + Math.ceil(delivery.kemCt.length / 32) * 32;
  const t3 = t2 + 32 + Math.ceil(delivery.sealedNote.length / 32) * 32;
  const enc = [
    W(0x20),
    W(2),
    W(t1),
    W(t2),
    W(t3),
    ...bytesTail(delivery.kemCt),
    ...bytesTail(delivery.sealedNote),
    ...bytesTail(delivery.creatorMemo),
  ];
  const cat = (ws) => concatBytes(...ws.map((w) => Uint8Array.from(Buffer.from(w.slice(2), "hex"))));
  const dh = hex(keccak_256(cat(enc)));
  const tag = hex(keccak_256(utf8ToBytes("SCAAS-PQZ-POOL-DEPOSIT-V1")));
  const want = hex(keccak_256(cat([m1, tag, W(0x1234n), W(0xabcdefn), dh])));
  assert.equal(P.POOL_DEPOSIT_TAG, tag);
  assert.equal(P.foldMemoHash(m1, commitment, delivery), want);
});

test("typed rows reproduce and refuse stale notes", () => {
  const ok = run("--check");
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  const t = mkdtempSync(join(tmpdir(), "pqz-pool-typed-"));
  try {
    const set = "n2304-kmax4096";
    // the repository's layout under the scratch root: seeds.json's inputs outside its set (pqz-pool L3 Task 1, P-24)
    const d = join(t, "pqz-pool");
    for (const f of [
      ...[
        "hash-mds.json",
        "hash-p2.json",
        "derive.json",
        "notes.json",
        "typed.json",
        "stmts.json",
        "auth.json",
        "step1.json",
        "seeds.json",
        "requests.json",
        "delivery.json",
        "trees.json",
        "typed-signer.json",
        "proofs/RAGEQUIT-PUB-A0C0L0U0-mds.bin.json",
      ].map((x) => `pqz-pool/${set}/${x}`),
      `pqz/${set}/statement_transfer.json`,
      `pqz/${set}/proof_pqzl_split.json`,
      "ua/keys.json",
      // the stage forms' one file and its inputs: every pool set's hash rows (pqz-pool L3 Task 3, P-24)
      "pqz-pool/viewkeys.json",
      ...["n2048-kmax1024", "n2560-kmax16384"].flatMap((s) => ["mds", "p2"].map((m) => `pqz-pool/${s}/hash-${m}.json`)),
    ]) {
      mkdirSync(dirname(join(t, f)), { recursive: true });
      copyFileSync(join(DIR, "..", f), join(t, f));
    }
    const ctl = run("--check", "--set", set, "--dir", d);
    assert.equal(ctl.status, 0, "the positive control: an unchanged copy passes " + ctl.stdout);
    const n = readFileSync(join(d, set, "notes.json"), "utf8");
    writeFileSync(join(d, set, "notes.json"), n.replace('"q": "', '"q": "1'));
    const bad = run("--check", "--set", set, "--dir", d);
    assert.equal(bad.status, 1);
    assert.match(bad.stdout, /STALE_INPUT notes\.json/);
  } finally {
    rmSync(t, { recursive: true, force: true });
  }
});

// spec 2026-12-22-pqz-pool-taxed-payment PPX-0030, PPX-0041: the taxed step B's rows of every pool set
test("a taxed payout's ctx is the bare hashStruct, a rate is a uint32", () => {
  const name = "PqzPoolPayWithTax";
  for (const [set, tags] of [
    ["n2048-kmax1024", 5],
    ["n2304-kmax4096", 6],
    ["n2560-kmax16384", 6],
  ]) {
    const j = JSON.parse(readFileSync(join(DIR, set, "typed.json"), "utf8"));
    const rows = j.ctx.filter((r) => r.struct === name);
    assert.equal(rows.length, 2 * tags, set);
    assert.equal(j.refused.length, 2 * rows.length, set);
    const fee = { "NOTE-OUT-TAX": 0, "NOTE-OUT-TAX-FEE": 1, "NOTE-OUT-TAX-FEE2": 1 };
    rows.forEach((r, i) => {
      assert.equal(P.ctxOf(name, r.value), r.ctx, `${set} ${r.relation}`);
      assert.equal(BigInt(r.value.feePayee) !== 0n, fee[r.relation] === 1);
      const [wrapped, wide] = j.refused.slice(2 * i, 2 * i + 2);
      assert.equal(P.poolTypedDigest(name, wrapped.domain, r.value).digest, wrapped.refused);
      assert.equal(wide.typehash, hex(keccak_256(utf8ToBytes(wide.typeString))));
      assert.equal(wide.typeString.replace("uint256 taxRateLo", "uint32 taxRateLo"), P.typeString(name));
      for (const x of [wrapped, wide]) assert.notEqual(x.refused, r.ctx, `${set} ${r.relation}: ${x.what}`);
      // every field is bound, the relayer's too
      for (const k of Object.keys(r.value)) {
        const v = r.value[k];
        const other = k === "nullifier" ? { ...v, w1: v.w0 } : /^0x/.test(v) ? v.slice(0, -1) + "5" : Number(v) + 1;
        assert.notEqual(P.ctxOf(name, { ...r.value, [k]: other }), r.ctx, `${set} ${r.relation}: ${k}`);
      }
    });
  }
});

test("signed digest zeroes unbound relayer and fee recipient", () => {
  const set = "n2304-kmax4096";
  const rows = JSON.parse(readFileSync(join(DIR, set, "typed.json"), "utf8")).signed;
  // PqzPoolRagequitAuth hashes the proof: auth.json's, after the proofs stage (L0 review V-4)
  assert.deepEqual([...new Set(rows.map((r) => r.struct))].sort(), [
    "PqzPoolAspRoot",
    "PqzPoolPublicDeposit",
    "UAPqzPoolDepositHidden",
  ]);
  const [m0, m3] = rows.filter((r) => r.struct === "UAPqzPoolDepositHidden");
  assert.notEqual(BigInt(m0.value.relayer), 0n, "the row names a relayer");
  assert.notEqual(BigInt(m0.value.feeRecipient), 0n, "and a fee recipient");
  const zero = { ...m0.value, relayer: "0x" + "00".repeat(20), feeRecipient: "0x" + "00".repeat(20) };
  assert.equal(P.poolTypedDigest(m0.struct, m0.domain, zero).digest, m0.digest, "mode 0: they do not move the digest");
  const forgot = P.poolTypedDigest(m3.struct, m0.domain, { ...m0.value, mode: 3 }).digest;
  assert.notEqual(forgot, m0.digest, "a client hashing the named relayer (not zeroed) gets another digest");
  const other = { ...m3.value, relayer: "0x" + "ef".repeat(20) };
  assert.notEqual(P.poolTypedDigest(m3.struct, m3.domain, other).digest, m3.digest, "mode 3: the relayer bound");
  for (const r of rows) assert.equal(P.poolTypedDigest(r.struct, r.domain, r.value).digest, r.digest, r.struct);
});

// L0 review V-4 (PQP-0030, PQP-0109, PQP-0119's generation order): the ragequit authorization is made after the proof it
// hashes: auth.json signs the stored RAGEQUIT-PUB proof's keccak256 over typed.json's pre-proof op, in the domain of the
// statement's own chain id
test("ragequit authorization signs the stored proof in the statement's domain", () => {
  for (const set of ["n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384"]) {
    const rd = (f) => JSON.parse(readFileSync(join(DIR, set, f), "utf8"));
    const key = (x) => x.relation === "RAGEQUIT-PUB" && x.flags === "A0C0L0U0" && x.matrix === "mds";
    const [r, ...more] = rd("auth.json").signed;
    assert.equal(more.length, 0, set);
    assert.equal(r.struct, "PqzPoolRagequitAuth", set);
    const s = rd("stmts.json").rows.find(key);
    const pf = rd(s.proofFile).proof;
    assert.equal(r.value.proofHash, hex(keccak_256(Uint8Array.from(Buffer.from(pf.slice(2), "hex")))), set);
    assert.equal(r.domain.chainId, BigInt("0x" + s.stmt.slice(2 + 128, 2 + 192)).toString(), `${set}: chainId`);
    assert.deepEqual(r.value.op, rd("typed.json").ctx.find(key).value, `${set}: the pre-proof op`);
    assert.equal(P.poolTypedDigest(r.struct, r.domain, r.value).digest, r.digest, set);
  }
});

test("a digest lane at or above the set's q is refused before a pool struct is hashed (Codex P2-4)", () => {
  const q = BigInt(JSON.parse(readFileSync(`${DIR}/n2304-kmax4096/requests.json`, "utf8")).q);
  const domain = { contract: "0x" + "11".repeat(20), chainId: 1n, chainUid: "0x" + "07".repeat(32), q };
  const root = (lane) => ({ w0: lane, w1: 0n });
  const asp = (lane) => ({
    chainUid: domain.chainUid,
    token: domain.contract,
    root: root(lane),
    batch: 1n,
    nonce: 1n,
    validUntilBlock: 9n,
  });
  assert.ok(P.poolTypedDigest("PqzPoolAspRoot", domain, asp(q - 1n)).digest, "q - 1 taken");
  assert.throws(() => P.poolTypedDigest("PqzPoolAspRoot", domain, asp(q)), { code: "Argument" }, "q refused");
  // a lane of the high word, nested in the ragequit's `op`
  const op = {
    chainUid: domain.chainUid,
    token: domain.contract,
    depositor: "0x" + "00".repeat(32),
    depositNo: 1n,
    leafIndex: 0,
    nullifier: { w0: 0n, w1: q << 192n },
    payout: 1,
    amount: 1n,
    keyVersion: 0n,
    salt: "0x" + "00".repeat(16),
    openingsHash: "0x" + "00".repeat(32),
    validUntilBlock: 9n,
  };
  assert.throws(() => P.poolTypedDigest("PqzPoolRagequitAuth", domain, { op, proofHash: "0x" + "00".repeat(32) }), {
    code: "Argument",
  });
});
