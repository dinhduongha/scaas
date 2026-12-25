// Headless Node smoke test of the WASM build: derive keys from a seed, prove a transfer,
// verify it with the Rust verifier compiled to wasm, and cross-check with native vectors.
// Run via ../wasm-smoke.sh (builds pkg/ first).
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { zetherCall } = require("../pkg/zether_prover.js");

const call = (cmd, req) => JSON.parse(zetherCall(cmd, JSON.stringify(req)));
// ARCH-POS-0013 (ua-rs-sign T15c): the shipped wasm (no feature `hazmat`) refuses every command that decrypts or opens a
// caller's ciphertext; ZETHER_HAZMAT=1 ../wasm-smoke.sh builds the test-only `hazmat` wasm and runs the prover checks.
const hazmat = process.env.ZETHER_HAZMAT === "1";
const HAZMAT = [
  "decrypt",
  "decryptPending",
  "checkBalance",
  "proveTransfer",
  "proveTransferMulti",
  "proveBurn",
  "openMemo",
  "recoverTransfer",
  "openDisclosure",
  "proveTax",
  "readTaxedCredit",
  "openPayEnvelope",
  "reopenPayEnvelope",
];
const mnemonic = Array(23).fill("abandon").concat("art").join(" ");
const token = "0x5fbdb2315678afecb367f032d93f642f64180aa3";
const r33 = JSON.parse(fs.readFileSync(path.join(__dirname, "../vectors/r33_keys.json"), "utf8"));
let n = 0;

for (const curve of ["bls12381"]) {
  const k0 = { mnemonic, coin: 60, account: 0 };
  const k1 = { mnemonic, coin: 60, account: 1 };
  const from = call("keygen", { curve, key: k0, revealSecret: true });
  const to = call("keygen", { curve, key: k1 });
  // Same R33 key as the native vectors.
  assert.equal(from.x, r33[curve].keys[0].x);
  assert.equal(from.UA, r33[curve].keys[0].UA);
  n++;

  // core-l0 ZP-CZT-7: a request above the cap (1 MiB, as ua-rs's Zether facade bounds its command JSON) is refused by name
  // before it is parsed
  assert.throws(() => zetherCall("keygen", " ".repeat((1 << 20) + 1)), /above 1048576 bytes/);
  n++;

  // L0 M23: the multi statement's M is bounded as a u64 before its usize cast (wasm32 read 2^32 + 3 as 3).
  const mv = JSON.parse(fs.readFileSync(path.join(__dirname, `../vectors/transfer_multi_${curve}.json`), "utf8"));
  assert.equal(call("verifyTransferMulti", { curve, statement: mv.statement, proof: mv.proof }).ok, true);
  const at = 2 + 2 * (512 + 6 * 128 + 27); // the byte of 2^32 in the M word (HEADER_LEN + 6P, P = 128)
  const wide = mv.statement.slice(0, at) + "01" + mv.statement.slice(at + 2);
  assert.match(
    call("verifyTransferMulti", { curve, statement: wide, proof: mv.proof }).error,
    /multi transfer statement length/,
  );
  n++;

  // the taxed payment (spec 2026-12-22-zether-taxed-payment §6.7): the rows the native reader and forge take, in wasm32
  const tax = (f) =>
    JSON.parse(fs.readFileSync(path.join(__dirname, `../../../smartcontracts/vectors/zether/${f}.json`), "utf8"));
  const taxOk = (p) => call("verifyTax", { curve, statement: p.statement, proof: p.proof }).ok;
  for (const r of tax("tax_proofs").rows) assert.equal(taxOk(r), true, r.id);
  const neg = tax("tax_negative");
  for (const r of [...neg.decoder, ...neg.rule, ...neg.shift, ...tax("tax_wrap").rows]) {
    assert.equal(taxOk(r.control), true, r.id);
    assert.equal(taxOk(r.bad), false, r.id);
  }
  for (const k of ["equalKeys", "sigma", "shape"]) {
    for (const c of neg[k].controls) assert.equal(taxOk(c), true, k);
    for (const r of neg[k].rows) assert.equal(taxOk(r.bad), false, `${k} ${r.id}`);
  }
  n++;

  const acc = call("encrypt", { curve, Y: from.Y, amount: 50000 });
  if (!hazmat) {
    for (const cmd of HAZMAT) {
      assert.throws(
        () => zetherCall(cmd, JSON.stringify({ curve, key: k0, ct: acc, acc, balance: 50000 })),
        /ARCH-POS-13/,
        cmd,
      );
    }
    n++;
    const vec = JSON.parse(fs.readFileSync(path.join(__dirname, `../vectors/transfer_${curve}.json`), "utf8"));
    assert.equal(call("verifyTransfer", { curve, statement: vec.statement, proof: vec.proof }).ok, true);
    n++;
    continue;
  }
  assert.equal(call("decrypt", { curve, key: k0, ct: acc, tableBits: 18, boundBits: 24 }).amount, "50000");
  assert.equal(call("checkBalance", { curve, key: k0, acc, balance: "50000" }).ok, true);
  assert.equal(call("checkBalance", { curve, key: k0, acc, balance: "50001" }).ok, false);
  // wasm refuses the 2 GiB table (limits §4): only the native zether-read-balance goes to 2^27.
  assert.throws(() => zetherCall("decrypt", JSON.stringify({ curve, key: k0, ct: acc, tableBits: 27 })), /wasm/);
  // review L4: a browser tab stays at <= 2^24 (256 MiB) unless the caller opts in.
  assert.throws(
    () => zetherCall("decrypt", JSON.stringify({ curve, key: k0, ct: acc, tableBits: 25 })),
    /allowLargeTable/,
  );
  n++;

  const t0 = Date.now();
  const tx = call("proveTransfer", {
    curve,
    key: k0,
    chainId: 31337,
    chainUid: "0x" + "24".repeat(32),
    token,
    sendCounter: 0,
    accSeq: 1,
    validUntilBlock: 100,
    acc,
    balance: 50000,
    yTo: to.Y,
    amount: 1234,
    fee: 10,
    beneficiary: "0x" + "22".repeat(32),
  });
  const ms = Date.now() - t0;
  assert.deepEqual(call("verifyTransfer", { curve, statement: tx.statement, proof: tx.proof }), { ok: true });
  n++;
  const flipped = tx.proof.slice(0, -1) + (tx.proof.endsWith("0") ? "1" : "0");
  assert.equal(call("verifyTransfer", { curve, statement: tx.statement, proof: flipped }).ok, false);
  n++;

  // wasm proof → native verifier (release CLI), and native vector → wasm verifier.
  const cli = path.join(__dirname, "../target/release/zether-cli");
  if (fs.existsSync(cli)) {
    const out = execFileSync(cli, ["verifyTransfer"], {
      input: JSON.stringify({ curve, statement: tx.statement, proof: tx.proof }),
    });
    assert.equal(JSON.parse(out).ok, true);
    n++;
  }
  const vec = JSON.parse(fs.readFileSync(path.join(__dirname, `../vectors/transfer_${curve}.json`), "utf8"));
  assert.equal(call("verifyTransfer", { curve, statement: vec.statement, proof: vec.proof }).ok, true);
  n++;

  // Storage-only recovery of a commit-reveal transfer (CTR-ZTH-0050, review C0-3): entry = transferEntry (R, in state by
  // SSTORE2), memo = transferMemo; openMemo names the recipients, recoverTransfer rebuilds R and compares it.
  const chain = { curve, key: k0, chainId: 31337, chainUid: "0x" + "24".repeat(32), token, sendCounter: 0 };
  const mt = call("proveTransferMulti", {
    ...chain,
    accSeq: 1,
    validUntilBlock: 100,
    acc,
    balance: 50000,
    disclosureMode: "compact",
    recipients: [{ yTo: to.Y, amount: 1234 }],
  });
  assert.equal(mt.mode, "compact");
  const stored = { ...chain, entry: mt.bundles, memo: mt.memo };
  const memo = call("openMemo", stored);
  assert.deepEqual([memo.legs.map((l) => l.toUA), memo.legs[0].amount, memo.salt], [[to.UA], "1234", mt.salt]);
  assert.equal(call("recoverTransfer", stored).bundles, mt.bundles);
  const bad = mt.bundles.slice(0, 40) + (mt.bundles[40] === "0" ? "1" : "0") + mt.bundles.slice(41);
  assert.throws(() => zetherCall("recoverTransfer", JSON.stringify({ ...stored, entry: bad })));
  n++;

  // the UA registry's PoP (CTR-UA-0007) equals the vector's (UA-8 P1, portable: same key, no chain context)
  const v = r33[curve].keys[0].pop;
  const pop = call("pop", { curve, key: k0 });
  assert.deepEqual(
    [pop.UA, pop.kind, pop.popDigest, pop.registrationDigest, pop.uaMsg],
    [from.UA, v.kind, v.popDigest, v.registrationDigest, v.uaMsg],
  );
  n++;

  assert.throws(() => zetherCall("proveTransfer", JSON.stringify({ curve, key: k0 })));
  n++;
  console.log(`${curve}: proveTransfer ${ms} ms in wasm`);
}
console.log(`wasm smoke: ${n} checks passed`);
