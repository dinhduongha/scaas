// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// zether-pool L2 Task 16 (anonymity contract spec §5, ZAP-0019, ZAP-0061, ZAP-0085): smartcontracts/vectors/zether-pool/typed.json
// is what scripts/zether-pool-typed-vectors.mjs gives today; the type strings are the spec's; the nested transfer is
// the `UAZetherTransfer` entries' `ZetherMulti`; `ctx = digest mod r`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { R, TYPES, auditorLinkHash, ctxOf, typeString, typedVectors } from "../scripts/zether-pool-typed-vectors.mjs";
import { TYPED_OPS, encodeType } from "../src/evm.js";

const file = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../../smartcontracts/vectors/zether-pool/typed.json", import.meta.url))),
);

test("typed vectors regenerate byte for byte", () => {
  assert.deepEqual(file, JSON.parse(JSON.stringify(typedVectors())));
});

test("type strings are the spec's (ZAP-85, §5.1, §5.4, ZAP-26)", () => {
  const G1 = "G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)";
  const LEG = "ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)";
  const MULTI =
    "ZetherMulti(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,uint256 decoyFee,G1 yFrom,G1 dOut,G1 cDeb,ZetherLeg[] legs,bytes sealedMemo)";
  const STMT =
    "ZetherPoolDepositHiddenStatement(bytes32 chainUid,bytes32 depositor,ZetherMulti transfer,bytes32 leaf,bytes32 label,bytes32 deliveryHash,uint64 validUntilBlock)";
  assert.equal(typeString("ZetherPoolDepositHiddenStatement"), STMT + G1 + LEG + MULTI);
  assert.equal(
    typeString("ZetherPoolDepositHidden"),
    "ZetherPoolDepositHidden(ZetherPoolDepositHiddenStatement statement,bytes32 transferProofHash,bytes32 sigmaHash,bytes32 depositProofHash)" +
      G1 +
      LEG +
      MULTI +
      STMT,
  );
  assert.equal(
    typeString("ZetherPoolWithdrawCtx"),
    "ZetherPoolWithdrawCtx(ZetherPoolWithdraw w,bytes32 deliveryHash,bytes32 auditorLinkHash)ZetherPoolWithdraw(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,uint8 leg,bytes32 recipient,uint64 amount,bytes32 relayer,uint64 fee,uint64 validUntilBlock)",
  );
  assert.equal(
    typeString("ZetherPoolWithdrawHiddenCtx"),
    "ZetherPoolWithdrawHiddenCtx(ZetherPoolWithdrawHidden w,bytes32 creditHash,bytes32 deliveryHash,bytes32 auditorLinkHash)ZetherPoolWithdrawHidden(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock)",
  );
  assert.equal(
    typeString("ZetherPoolRagequit"),
    "ZetherPoolRagequit(ZetherPoolRagequitStatement statement,bytes32 proofHash)ZetherPoolRagequitStatement(bytes32 chainUid,bytes32 label,uint32 leafIndex,uint64 amount,bytes32 nullifier,uint64 validUntilBlock)",
  );
  assert.equal(
    typeString("ZetherPoolAspRoot"),
    "ZetherPoolAspRoot(bytes32 chainUid,bytes32 root,uint64 seq,uint64 validUntilBlock)",
  );
});

test("the nested transfer is the UAZetherTransfer entries' ZetherMulti", () => {
  const t = TYPED_OPS.UAZetherTransfer;
  assert.equal(encodeType(TYPES, "ZetherMulti"), encodeType(t.types, "ZetherMulti"));
  const one = (n) => `${n}(${TYPES[n].map((f) => `${f.type} ${f.name}`).join(",")})`;
  assert.ok(t.typeString.endsWith(one("G1") + one("ZetherLeg") + one("ZetherMulti")));
});

test("ctx is the statement digest mod r; one row's digest is above r", () => {
  let above = 0;
  for (const r of file.rows.filter((x) => x.ctx !== undefined)) {
    assert.equal(r.ctx, ctxOf(r.statementDigest));
    assert.ok(BigInt(r.ctx) < R);
    if (BigInt(r.statementDigest) >= R) above++;
  }
  assert.ok(above > 0);
});

test("the auditor link hash is zero when off, whatever the link holds", () => {
  const P = {
    x0: "0x" + "11".repeat(32),
    x1: "0x" + "22".repeat(32),
    y0: "0x" + "33".repeat(32),
    y1: "0x" + "44".repeat(32),
  };
  assert.equal(auditorLinkHash({ cA: P, dA: P, cCp: P }, false), "0x" + "00".repeat(32));
  assert.notEqual(auditorLinkHash({ cA: P, dA: P, cCp: P }, true), "0x" + "00".repeat(32));
});

// zether-pool L3 Task 7 (ZAP-0053 "Custody attestation", Codex L3L4 E-2, E-3): the custody rows a cosigner and the
// building member are held to. A reference of the cosigner's check (the attestation verifies under the member it names,
// that member is one of the msig's, its digest is the one asked; for role 3 the role-2 attestation kept for the version
// names the same member and is the landed record's, rebuilt from the registry's kemPkHash word) gives every row's
// outcome; each refusal row differs from an accepted one in one thing.
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { concatBytes as cat, fromHex as fh, hex as hx, keccak_256 as k256 } from "../src/bytes.js";
import { evmAddress } from "../src/evm.js";
import { deriveUA, msigStructure, portableDomainSeparator, purposeTag, uaMessage } from "../src/ua.js";
import { hashStruct } from "../src/evm.js";
import { PAYMENT_KEM_RECORD_TYPES, paymentKemRecordDigest } from "../src/payment-request.js";
import { CUSTODY_TYPES } from "../scripts/zether-pool-typed-vectors.mjs";
import * as zp from "../src/zether-pool.js";
import { fixture as poolFixture } from "../scripts/zether-pool-derive-vectors.mjs";

/** The kemPkHash seed `n` (A or B of the scenario) gives the msig at version `v`, from ZAP-0054's path. */
function paymentKemHashOf(sc, n, v) {
  const s = poolFixture().seeds.find((x) => x.id === sc.seeds[n]);
  return hx(zp.paymentKem(zp.paymentKemSeed(zp.paymentKemRoot(s.bip39, 1, fh(sc.msig)), v)).kemPkHash);
}

const custody = file.custody;
const custodyDigestOf = (m) =>
  hx(
    k256(
      cat(new Uint8Array([0x19, 0x01]), portableDomainSeparator(), hashStruct(CUSTODY_TYPES, "ZetherPoolCustody", m)),
    ),
  );
function signerId(a) {
  const d = fh(custodyDigestOf(a.message));
  const sig = fh(a.signature);
  const rec = cat(Uint8Array.of(sig[64] - 27), sig.subarray(0, 64));
  const msg = a.signerKind === 1 ? d : uaMessage(a.signerKind, purposeTag("zether-pool"), d);
  const pub = secp256k1.recoverPublicKey(rec, msg, { prehash: false });
  const full = secp256k1.Point.fromBytes(pub).toBytes(false);
  const m = custody.scenario.members
    .concat([custody.scenario.notMember])
    .find((x) => (x.kind === 1 ? x.keyData === evmAddress(full).toLowerCase() : x.keyData === hx(full.subarray(1))));
  return m?.id;
}
/** Review E-5: the member ids of the msig's current structure (the row's `structures`, none: `scenario.first`), its enabled
 *  slots only (re-review RR1-5, CTR-UA-0044: an update keeps every slot and disables by the `enabled` word, bit i = slot i);
 *  null when `first` is not the msig's, or (re-review RR1-4) the structures name a numbered version with no current one
 *  (`version` null) or two of one `(id, version)`. */
function structureIds(row) {
  const sc = custody.scenario;
  if (hx(deriveUA(0x0120, fh(sc.first))) !== sc.msig) return null;
  const ss = row.structures ?? [];
  const same = (x, y) => x.id === y.id && x.version === y.version;
  if (ss.some((x, i) => ss.slice(0, i).some((y) => same(x, y)))) return null;
  if (ss.some((x) => x.version !== null && !ss.some((y) => y.id === x.id && y.version === null))) return null;
  const cur = ss.find((x) => x.id === sc.msig && x.version === null && x.tag !== 0);
  const en = cur ? BigInt(cur.enabled) : (1n << 256n) - 1n;
  return msigStructure(cur ? cur.keyData : sc.first)
    .members.filter((_, i) => ((en >> BigInt(i)) & 1n) === 1n)
    .map((x) => x.id);
}
function cosignerCheck(row) {
  const { message: m } = row.attestation;
  // a member as the caller read them (the row's `membersRead` when it names them) and of the msig's own structure
  const isMember =
    (row.membersRead ?? custody.scenario.members).some((x) => x.id === m.member) &&
    (structureIds(row) ?? []).includes(m.member);
  // role 1: the record rebuilt from the deposit asked and the payee shown (a request, or null: self)
  const want = row.role === 1 ? depositRecordOf(row.asked, row.payee) : row.asked;
  if (m.msig !== custody.scenario.msig || m.role !== row.role || m.recordDigest !== want) return "Argument";
  if (!isMember || signerId(row.attestation) !== m.member) return "Argument";
  if (row.role !== 3) return "verified";
  const k = row.kept;
  if (k === null) return "notVerified";
  const req = Object.values(custody.scenario.requests).find((q) => row.asked === paymentRequestDigestHex(q));
  // the landed record's digest rebuilt from the registry's word alone (the record's fields hash kemPk as kemPkHash)
  const landed = hx(
    k256(
      cat(
        new Uint8Array([0x19, 0x01]),
        portableDomainSeparator(),
        hashStruct(PAYMENT_KEM_RECORD_TYPES, "UAPaymentKemRecord", {
          ua: custody.scenario.msig,
          family: 1,
          version: req.kemVersion,
          scheme: 1,
          kemPkHash: row.registeredKemPkHash,
        }),
      ),
    ),
  );
  if (k.message.recordDigest !== landed || signerId(k) !== k.message.member) return "notVerified";
  return k.message.member === m.member ? "verified" : "Argument";
}
import { paymentRequestDigest } from "../src/payment-request.js";
const paymentRequestDigestHex = (q) => hx(paymentRequestDigest(q));

test("custody: Task 4's rows unchanged, roles 2 and 3 appended", () => {
  assert.deepEqual(
    custody.rows.map((r) => r.name),
    ["role1/native", "role1/ua", "role2/native", "role2/ua", "role3/native", "role3/ua"],
  );
});

test("custody: every structure's enabled word is one a registry update stores (re-review RR2-4, CTR-UA-0044)", () => {
  // UAMsigSlots: no bit at or above the slot count, at most 16 enabled
  for (const row of custody.checks)
    for (const s of row.structures ?? []) {
      const n = BigInt(msigStructure(s.keyData).members.length);
      const en = BigInt(s.enabled);
      let on = 0;
      for (let b = en; b !== 0n; b &= b - 1n) on++;
      assert.ok(en >> n === 0n && on <= 16, `${row.name}: enabled ${s.enabled} over ${n} slots`);
    }
});

test("custody: the cosigner's check gives every row's outcome", () => {
  assert.equal(custody.checks.length, 25);
  for (const row of custody.checks) {
    assert.equal(cosignerCheck(row), row.outcome, row.name);
    if (row.outcome === "verified") assert.equal(row.member, signerId(row.attestation), row.name);
    else assert.equal(row.member, undefined, row.name);
  }
  const outcomes = custody.checks.map((r) => r.outcome);
  for (const o of ["verified", "Argument", "notVerified"]) assert.ok(outcomes.includes(o), o);
  // E-3: both landing orders, the same kept attestation, only the registry's word differs
  const [b, a] = ["role3/landed-B-kept-A", "role3/landed-A-kept-A"].map((n) =>
    custody.checks.find((r) => r.name === n),
  );
  assert.deepEqual(
    { ...b, name: 0, outcome: 0, member: 0, registeredKemPkHash: 0 },
    { ...a, name: 0, outcome: 0, member: 0, registeredKemPkHash: 0 },
  );
  assert.notEqual(b.registeredKemPkHash, a.registeredKemPkHash);
});

test("custody: the attesting call's records, seed A's signed and seed B's refused", () => {
  const sc = custody.scenario;
  assert.deepEqual(
    custody.attesting.map((r) => [r.name, r.outcome]),
    [
      ["role1/own", "signed"],
      ["role1/another-seed", "Argument"],
      ["role1/another-contract", "Argument"],
      ["role2/own", "signed"],
      ["role2/another-seed", "Argument"],
      ["role3/own", "signed"],
      ["role3/another-seed", "Argument"],
    ],
  );
  for (const r of custody.attesting) {
    const built = r.outcome === "signed" ? "A" : "B";
    if (r.role === 2)
      assert.equal(paymentKemHashOf(sc, built, BigInt(r.record.version)), hx(k256(fh(r.record.kemPk))), r.name);
    if (r.role === 3)
      assert.equal(r.record.kemPkHash, paymentKemHashOf(sc, built, BigInt(r.record.kemVersion)), r.name);
    assert.equal(r.recordDigest === undefined, r.outcome !== "signed", r.name);
  }
  const [own, other] = custody.attesting.slice(0, 2).map((r) => r.deposit);
  assert.notEqual(own.rightPair, other.rightPair);
  assert.deepEqual({ ...own, rightPair: 0 }, { ...other, rightPair: 0 });
  // review cx-F-5: role 1 names its deposit's domain, the scenario token's; the other contract's row differs in it alone
  const [ownRow, , contract] = custody.attesting;
  assert.equal(ownRow.domain.verifyingContract, sc.token);
  assert.equal(contract.domain.verifyingContract, file.domain.verifyingContract);
  assert.notEqual(contract.domain.verifyingContract, sc.token);
  assert.deepEqual([contract.deposit, contract.delivery], [ownRow.deposit, ownRow.delivery]);
});

// Task 7's follow-up (spec fix of 2026-12-14, the Codex full read, C-1, controller call 298; ZAP-0053 "Role 1 binds the
// payee"): role 1's recordDigest is the struct hash of ZetherPoolCustodyDeposit over the deposit's signed digest and the
// five payee terms of the request it was built on (all zero for self).
const CUSTODY_DEPOSIT =
  "ZetherPoolCustodyDeposit(bytes32 depositDigest,bytes32 recipient,uint64 kemVersion,bytes32 kemPkHash,uint32 k,bytes32 aK)";
const TERMS = ["recipient", "kemVersion", "kemPkHash", "k", "aK"];
const ZERO_TERMS = {
  recipient: "0x" + "00".repeat(32),
  kemVersion: 0,
  kemPkHash: "0x" + "00".repeat(32),
  k: 0,
  aK: "0x" + "00".repeat(32),
};
const depositRecordOf = (depositDigest, payee) =>
  hx(
    hashStruct(
      {
        ZetherPoolCustodyDeposit: CUSTODY_DEPOSIT.slice(25, -1)
          .split(",")
          .map((f) => ({ type: f.split(" ")[0], name: f.split(" ")[1] })),
      },
      "ZetherPoolCustodyDeposit",
      { depositDigest, ...(payee ? Object.fromEntries(TERMS.map((t) => [t, payee[t]])) : ZERO_TERMS) },
    ),
  );

test("custody_role1_rows_carry_the_deposit_record", () => {
  const d = custody.depositRecord;
  assert.equal(d.typeString, CUSTODY_DEPOSIT);
  assert.equal(d.typehash, hx(k256(new TextEncoder().encode(CUSTODY_DEPOSIT))));
  assert.deepEqual(
    d.rows.map((r) => r.name),
    ["payee", "self", ...TERMS.map((t) => `payee/${t}-changed`)],
  );
  const [payee, self] = d.rows;
  for (const t of TERMS) assert.notEqual(BigInt(payee[t]), 0n, t);
  assert.deepEqual(Object.fromEntries(TERMS.map((t) => [t, self[t]])), ZERO_TERMS);
  const seen = new Set();
  for (const r of d.rows) {
    assert.equal(r.recordDigest, depositRecordOf(r.depositDigest, r), r.name);
    assert.ok(!seen.has(r.recordDigest), r.name);
    seen.add(r.recordDigest);
    if (r.name.startsWith("payee/")) {
      const t = r.name.slice(6, -8);
      assert.deepEqual(
        { ...r, name: 0, recordDigest: 0, [t]: 0 },
        { ...payee, name: 0, recordDigest: 0, [t]: 0 },
        r.name,
      );
    }
  }
  // every role-1 row of the custody list: recordDigest is the record over its deposit digest and payee terms
  const role1 = [
    ...custody.rows.filter((r) => r.message.role === 1).map((r) => [r.name, r.message.recordDigest, r.depositRecord]),
    ...custody.attesting
      .filter((r) => r.role === 1 && r.outcome === "signed")
      .map((r) => [r.name, r.recordDigest, r.depositRecord]),
  ];
  assert.equal(role1.length, 3);
  for (const [name, recordDigest, rec] of role1) {
    assert.equal(recordDigest, depositRecordOf(rec.depositDigest, rec.payee), name);
    assert.notEqual(recordDigest, rec.depositDigest, name);
  }
  const rows1 = custody.rows.filter((r) => r.message.role === 1);
  assert.deepEqual(
    rows1.map((r) => r.depositRecord.payee === null),
    [false, true],
    "role1/native a payee, role1/ua self",
  );
  assert.equal(rows1[0].depositRecord.depositDigest, file.rows.find((r) => r.name === "depositPublic").signedDigest);
});

test("custody: role 1's check binds the payee shown", () => {
  const by = (n) => custody.checks.find((r) => r.name === n);
  const { X, Y } = custody.scenario.payees;
  assert.equal(by("role1/payee-X").outcome, "verified");
  assert.deepEqual(by("role1/payee-X").payee, X);
  for (const [n, shown] of [
    ["role1/payee-X-beside-Y", Y],
    ["role1/payee-X-beside-self", null],
  ]) {
    assert.equal(by(n).outcome, "Argument", n);
    assert.deepEqual(
      { ...by(n), name: 0, outcome: 0, member: 0, payee: 0 },
      { ...by("role1/payee-X"), name: 0, outcome: 0, member: 0, payee: 0 },
      n,
    );
    assert.deepEqual(by(n).payee, shown, n);
  }
  assert.equal(by("role1/self-beside-X").outcome, "Argument");
  assert.deepEqual(by("role1/self-beside-X").attestation, by("role1/native").attestation);
  assert.deepEqual(by("role1/self-beside-X").payee, X);
});
