// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Generates smartcontracts/vectors/zether-pool/typed.json (zether-pool L2 Task 16; anonymity contract spec §5, ZAP-0019,
// ZAP-0061, ZAP-0085): the pool's typed structs, their type strings and typehashes, and per entry the statement digest, its
// `ctx = digest mod r` and the signed digest under the token's SaltedEIP712 domain. The nested transfer is the
// `ZetherMulti` of the `UAZetherTransfer` entries (TYPED_OPS), so a wallet shows and hashes it as it does a transfer.
// Every relayer and recipient is non-zero; no argument word equals the domain's `chainUid`. The words are a fixed
// stream, not proofs or points of the curve.
//   node scripts/zether-pool-typed-vectors.mjs [outDir]
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { abiEncode, concatBytes, fromHex, hex, keccak_256, utf8ToBytes } from "../src/bytes.js";
import { TYPED_OPS, encodeType, hashStruct } from "../src/evm.js";
import { deliveryHash } from "./zether-pool-delivery-vectors.mjs";
import { PORTABLE_DOMAIN, deriveUA, encodeMsig, portableDomainSeparator, purposeTag, uaMessage } from "../src/ua.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { evmAddress } from "../src/evm.js";
import { paymentKemRecordDigest, paymentRequestDigest } from "../src/payment-request.js";
import * as zp from "../src/zether-pool.js";
import { chain as poolChain, fixture as poolFixture } from "./zether-pool-derive-vectors.mjs";
import { be, secpSign, SECP_N } from "./ua-signers.mjs";

const OUT = process.argv[2] ?? fileURLToPath(new URL("../../../smartcontracts/vectors/zether-pool/", import.meta.url));
/** The BLS12-381 group order (`ZetherPoolTypes.R`). */
export const R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

const fields = (s) =>
  s.split(",").map((f) => {
    const [type, name] = f.split(" ");
    return { name, type };
  });
const Z = TYPED_OPS.UAZetherTransfer.types;
/** §5, ZAP-0085: every pool struct, with the transfer's `G1`, `ZetherLeg`, `ZetherMulti` as the transfer entries define them. */
export const TYPES = {
  EIP712Domain: Z.EIP712Domain,
  G1: Z.G1,
  ZetherLeg: Z.ZetherLeg,
  ZetherMulti: Z.ZetherMulti,
  ZetherPoolDepositHiddenStatement: fields(
    "bytes32 chainUid,bytes32 depositor,ZetherMulti transfer,bytes32 leaf,bytes32 label,bytes32 deliveryHash,uint64 validUntilBlock",
  ),
  ZetherPoolDepositHidden: fields(
    "ZetherPoolDepositHiddenStatement statement,bytes32 transferProofHash,bytes32 sigmaHash,bytes32 depositProofHash",
  ),
  ZetherPoolDepositPublic: fields(
    "bytes32 chainUid,bytes32 depositor,uint64 denomination,bytes32 rightPair,bytes16 salt,uint64 nonce,bytes32 deliveryHash,uint64 validUntilBlock",
  ),
  ZetherPoolWithdraw: fields(
    "bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,uint8 leg,bytes32 recipient,uint64 amount,bytes32 relayer,uint64 fee,uint64 validUntilBlock",
  ),
  ZetherPoolWithdrawCtx: fields("ZetherPoolWithdraw w,bytes32 deliveryHash,bytes32 auditorLinkHash"),
  ZetherPoolWithdrawHidden: fields(
    "bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock",
  ),
  ZetherPoolWithdrawHiddenCtx: fields(
    "ZetherPoolWithdrawHidden w,bytes32 creditHash,bytes32 deliveryHash,bytes32 auditorLinkHash",
  ),
  ZetherPoolRagequitStatement: fields(
    "bytes32 chainUid,bytes32 label,uint32 leafIndex,uint64 amount,bytes32 nullifier,uint64 validUntilBlock",
  ),
  ZetherPoolRagequit: fields("ZetherPoolRagequitStatement statement,bytes32 proofHash"),
  ZetherPoolAspRoot: fields("bytes32 chainUid,bytes32 root,uint64 seq,uint64 validUntilBlock"),
};
export const STRUCT_NAMES = Object.keys(TYPES).filter((t) => t.startsWith("ZetherPool"));

/** One 32-byte word of the stream `keccak256(tag)`; `bytes(tag, n)` its first n bytes over `tag/j`. */
const w = (tag) => hex(keccak_256(utf8ToBytes(tag)));
function bytes(tag, n) {
  const parts = [];
  for (let j = 0; parts.length * 32 < n; j++) parts.push(keccak_256(utf8ToBytes(`${tag}/${j}`)));
  return hex(concatBytes(...parts).slice(0, n));
}
const ZERO = `0x${"00".repeat(32)}`;
const g1 = (tag) => ({ x0: w(`${tag}.x0`), x1: w(`${tag}.x1`), y0: w(`${tag}.y0`), y1: w(`${tag}.y1`) });
const O = { x0: ZERO, x1: ZERO, y0: ZERO, y1: ZERO };
const scalar = (tag) => (BigInt(w(tag)) % R).toString();

// ABI forms of the structs, as the token's calldata holds them
const G1T = "(bytes32,bytes32,bytes32,bytes32)";
const LEG = `(${G1T},${G1T},${G1T},${G1T})`;
const MULTI = `(uint64,uint64,uint256,bytes16,bytes32,uint256,${G1T},${G1T},${G1T},${LEG}[],bytes)`;
const DELIVERY = "(uint8,bytes,bytes,bytes)";
const POK = `(${G1T},uint256,uint256,uint256)`;
const SIGMA = `(${G1T},${G1T},${G1T},uint256,uint256,uint256,uint256,${POK})`;
const LINK = `(${G1T},${G1T},${G1T},${G1T},${G1T},${G1T},uint256,uint256,uint256,uint256,${POK})`;
const CREDIT = `(${G1T},${G1T},${G1T},${G1T},${G1T})`;
const WITHDRAW = "(bytes32,bytes32,bytes32,bytes32,bytes32,uint8,bytes32,uint64,bytes32,uint64,uint64)";
const WITHDRAW_HIDDEN = "(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint64,uint64)";
const p = (g) => [g.x0, g.x1, g.y0, g.y1];
const abiMulti = (t) => [
  t.accSeq,
  t.sendCounter,
  t.validUntilBlock,
  t.salt,
  t.beneficiaryUA,
  t.decoyFee,
  p(t.yFrom),
  p(t.dOut),
  p(t.cDeb),
  t.legs.map((l) => [p(l.yTo), p(l.cOut), p(l.cAud), p(l.dAud)]),
  t.sealedMemo,
];
const abiDelivery = (d) => [d.kemScheme, d.kemCt, d.sealedNote, d.creatorMemo];
const abiPok = (k) => [p(k.a), k.zV, k.zR0, k.zR1];
const abiSigma = (s) => [p(s.cCp), p(s.a1), p(s.a2), s.zV, s.zS, s.zR0, s.zR1, abiPok(s.pok)];
const abiLink = (l) => [p(l.cA), p(l.dA), p(l.cCp), p(l.a1), p(l.a2), p(l.a3), l.zL, l.zT, l.zR0, l.zR1, abiPok(l.pok)];
const abiCredit = (c) => [p(c.cW), p(c.dW), p(c.cWa), p(c.dWa), p(c.cCpW)];
const abiW = (x, names) => names.map((n) => x[n]);
const W_NAMES = TYPES.ZetherPoolWithdraw.map((f) => f.name);
const WH_NAMES = TYPES.ZetherPoolWithdrawHidden.map((f) => f.name);

/** §5: `sigmaHash = keccak256(abi.encode(sigma))`, `creditHash = keccak256(abi.encode(credit))`; ZAP-0019:
 *  `auditorLinkHash = keccak256(abi.encode(link.cA, link.dA, link.cCp))`, zero when the token's link is off. */
export const sigmaHash = (s) => hex(keccak_256(abiEncode([SIGMA], [abiSigma(s)])));
export const creditHash = (c) => hex(keccak_256(abiEncode([CREDIT], [abiCredit(c)])));
export const auditorLinkHash = (l, on) =>
  on ? hex(keccak_256(abiEncode([G1T, G1T, G1T], [p(l.cA), p(l.dA), p(l.cCp)]))) : ZERO;

export const typeString = (t) => encodeType(TYPES, t);
export const typehash = (t) => hex(keccak_256(utf8ToBytes(typeString(t))));
const structHash = (t, m) => hashStruct(TYPES, t, m);
/** The EIP-712 digest of struct `t` under `domain`. */
export const digest = (domain, t, m) =>
  hex(
    keccak_256(concatBytes(new Uint8Array([0x19, 0x01]), hashStruct(TYPES, "EIP712Domain", domain), structHash(t, m))),
  );
export const ctxOf = (d) => (BigInt(d) % R).toString();

export const DOMAIN = {
  name: "SCaaS ZetherToken",
  version: "1",
  chainId: 22779,
  verifyingContract: "0x7a11ce0000000000000000000000000000000001",
  salt: w("pool.typed.chainUid"),
};

const delivery = (populated) =>
  populated
    ? { kemScheme: 1, kemCt: bytes("kemCt", 1600), sealedNote: bytes("sealedNote", 93), creatorMemo: bytes("memo", 49) }
    : { kemScheme: 0, kemCt: "0x", sealedNote: "0x", creatorMemo: "0x" };
const pok = (tag) => ({
  a: g1(`${tag}.a`),
  zV: scalar(`${tag}.zV`),
  zR0: scalar(`${tag}.zR0`),
  zR1: scalar(`${tag}.zR1`),
});
const link = (on) =>
  on
    ? {
        cA: g1("link.cA"),
        dA: g1("link.dA"),
        cCp: g1("link.cCp"),
        a1: g1("link.a1"),
        a2: g1("link.a2"),
        a3: g1("link.a3"),
        zL: scalar("link.zL"),
        zT: scalar("link.zT"),
        zR0: scalar("link.zR0"),
        zR1: scalar("link.zR1"),
        pok: pok("link.pok"),
      }
    : {
        cA: O,
        dA: O,
        cCp: O,
        a1: O,
        a2: O,
        a3: O,
        zL: "0",
        zT: "0",
        zR0: "0",
        zR1: "0",
        pok: { a: O, zV: "0", zR0: "0", zR1: "0" },
      };

/** ZAP-0055's `deliveryHash` of a hex-form delivery. */
const dhOf = (d) =>
  deliveryHash({
    ...d,
    kemCt: fromHex(d.kemCt),
    sealedNote: fromHex(d.sealedNote),
    creatorMemo: fromHex(d.creatorMemo),
  });

function depositHidden(name, populated) {
  const t = {
    accSeq: 7,
    sendCounter: 3,
    validUntilBlock: "1000000",
    salt: bytes("t.salt", 16),
    beneficiaryUA: w("t.beneficiaryUA"),
    decoyFee: "0",
    yFrom: g1("t.yFrom"),
    dOut: g1("t.dOut"),
    cDeb: g1("t.cDeb"),
    legs: [{ yTo: g1("hPool"), cOut: g1("t.cOut"), cAud: g1("t.cAud"), dAud: g1("t.dAud") }],
    sealedMemo: bytes("t.sealedMemo", 77),
  };
  const d = delivery(populated);
  const sigma = {
    cCp: g1("sigma.cCp"),
    a1: g1("sigma.a1"),
    a2: g1("sigma.a2"),
    zV: scalar("sigma.zV"),
    zS: scalar("sigma.zS"),
    zR0: scalar("sigma.zR0"),
    zR1: scalar("sigma.zR1"),
    pok: pok("sigma.pok"),
  };
  const transferProof = bytes("transferProof", 1312);
  const depositProof = bytes("depositProof", 384);
  const [depositor, leaf, label, validUntilBlock] = [w("depositor"), w("leaf"), w("label"), 999000];
  const statement = {
    chainUid: DOMAIN.salt,
    depositor,
    transfer: t,
    leaf,
    label,
    deliveryHash: dhOf(d),
    validUntilBlock,
  };
  const statementDigest = digest(DOMAIN, "ZetherPoolDepositHiddenStatement", statement);
  return {
    name,
    entry: "depositHidden",
    stmtArgs: hex(
      abiEncode(
        ["bytes32", MULTI, "bytes32", "bytes32", DELIVERY, "uint64"],
        [depositor, abiMulti(t), leaf, label, abiDelivery(d), validUntilBlock],
      ),
    ),
    signArgs: hex(abiEncode(["bytes", SIGMA, "bytes"], [transferProof, abiSigma(sigma), depositProof])),
    transferHash: hex(structHash("ZetherMulti", t)),
    deliveryHash: statement.deliveryHash,
    statementDigest,
    ctx: ctxOf(statementDigest),
    signedDigest: digest(DOMAIN, "ZetherPoolDepositHidden", {
      statement,
      transferProofHash: hex(keccak_256(fromHex(transferProof))),
      sigmaHash: sigmaHash(sigma),
      depositProofHash: hex(keccak_256(fromHex(depositProof))),
    }),
  };
}

function depositPublic() {
  const d = delivery(true);
  const a = [w("pub.depositor"), 1000000, w("pub.rightPair"), bytes("pub.salt", 16), 4, 998000];
  const dh = dhOf(d);
  return {
    name: "depositPublic",
    entry: "depositPublic",
    stmtArgs: hex(
      abiEncode(
        ["bytes32", "uint64", "bytes32", "bytes16", "uint64", DELIVERY, "uint64"],
        [...a.slice(0, 5), abiDelivery(d), a[5]],
      ),
    ),
    signArgs: "0x",
    deliveryHash: dh,
    signedDigest: digest(DOMAIN, "ZetherPoolDepositPublic", {
      chainUid: DOMAIN.salt,
      depositor: a[0],
      denomination: a[1],
      rightPair: a[2],
      salt: a[3],
      nonce: a[4],
      deliveryHash: dh,
      validUntilBlock: a[5],
    }),
  };
}

function withdraw(name, leg, on, populated) {
  const x = {
    chainUid: DOMAIN.salt,
    root: w("w.root"),
    aspRoot: w("w.aspRoot"),
    nullifier: w("w.nullifier"),
    changeLeaf: w("w.changeLeaf"),
    leg,
    recipient: w("w.recipient"),
    amount: 250000,
    relayer: w("w.relayer"),
    fee: 1500,
    validUntilBlock: 997000,
  };
  const d = delivery(populated);
  const l = link(on);
  const statementDigest = digest(DOMAIN, "ZetherPoolWithdrawCtx", {
    w: x,
    deliveryHash: dhOf(d),
    auditorLinkHash: auditorLinkHash(l, on),
  });
  return {
    name,
    entry: "withdraw",
    linkOn: on,
    stmtArgs: hex(abiEncode([WITHDRAW, DELIVERY, LINK], [abiW(x, W_NAMES), abiDelivery(d), abiLink(l)])),
    signArgs: "0x",
    deliveryHash: dhOf(d),
    auditorLinkHash: auditorLinkHash(l, on),
    statementDigest,
    ctx: ctxOf(statementDigest),
  };
}

function withdrawHidden(name, on, populated) {
  const x = {
    chainUid: DOMAIN.salt,
    root: w("wh.root"),
    aspRoot: w("wh.aspRoot"),
    nullifier: w("wh.nullifier"),
    changeLeaf: w("wh.changeLeaf"),
    recipient: w("wh.recipient"),
    wMemo: w("wh.wMemo"),
    relayer: w("wh.relayer"),
    fee: 900,
    validUntilBlock: 996000,
  };
  const credit = {
    cW: g1("c.cW"),
    dW: g1("c.dW"),
    cWa: on ? g1("c.cWa") : O,
    dWa: on ? g1("c.dWa") : O,
    cCpW: g1("c.cCpW"),
  };
  const d = delivery(populated);
  const l = link(on);
  const statementDigest = digest(DOMAIN, "ZetherPoolWithdrawHiddenCtx", {
    w: x,
    creditHash: creditHash(credit),
    deliveryHash: dhOf(d),
    auditorLinkHash: auditorLinkHash(l, on),
  });
  return {
    name,
    entry: "withdrawHidden",
    linkOn: on,
    stmtArgs: hex(
      abiEncode(
        [WITHDRAW_HIDDEN, CREDIT, DELIVERY, LINK],
        [abiW(x, WH_NAMES), abiCredit(credit), abiDelivery(d), abiLink(l)],
      ),
    ),
    signArgs: "0x",
    creditHash: creditHash(credit),
    deliveryHash: dhOf(d),
    auditorLinkHash: auditorLinkHash(l, on),
    statementDigest,
    ctx: ctxOf(statementDigest),
  };
}

function ragequit() {
  const [label, leafIndex, amount, nullifier, validUntilBlock] = [w("rq.label"), 41, 500000, w("rq.nullifier"), 995000];
  const proof = bytes("rq.proof", 512);
  const statement = { chainUid: DOMAIN.salt, label, leafIndex, amount, nullifier, validUntilBlock };
  const statementDigest = digest(DOMAIN, "ZetherPoolRagequitStatement", statement);
  return {
    name: "ragequit",
    entry: "ragequit",
    stmtArgs: hex(
      abiEncode(
        ["bytes32", "uint32", "uint64", "bytes32", "uint64"],
        [label, leafIndex, amount, nullifier, validUntilBlock],
      ),
    ),
    signArgs: hex(abiEncode(["bytes"], [proof])),
    statementDigest,
    ctx: ctxOf(statementDigest),
    signedDigest: digest(DOMAIN, "ZetherPoolRagequit", {
      statement,
      proofHash: hex(keccak_256(fromHex(proof))),
    }),
  };
}

function aspRoot() {
  const [root, seq, validUntilBlock] = [w("asp.root"), 12, 994000];
  return {
    name: "aspRoot",
    entry: "aspRoot",
    stmtArgs: hex(abiEncode(["bytes32", "uint64", "uint64"], [root, seq, validUntilBlock])),
    signArgs: "0x",
    signedDigest: digest(DOMAIN, "ZetherPoolAspRoot", { chainUid: DOMAIN.salt, root, seq, validUntilBlock }),
  };
}

export function typedRows() {
  return [
    depositHidden("depositHidden/delivery", true),
    depositHidden("depositHidden/self", false),
    depositPublic(),
    withdraw("withdraw/public/link", 1, true, true),
    withdraw("withdraw/zether/nolink", 2, false, false),
    withdrawHidden("withdrawHidden/link", true, true),
    withdrawHidden("withdrawHidden/nolink", false, false),
    ragequit(),
    aspRoot(),
  ];
}

// ZAP-0053 "Custody attestation" (zether-pool L3 Task 4, plan review U-14; controller call 2: a new list): the building
// member's `ZetherPoolCustody` under the registry's portable domain, here role 1 (a deposit, `recordDigest` its signed
// digest of §5, the public deposit row's). A native member signs the typed digest, a UA member
// `uaMessage(kind, PURPOSE_ZETHER_POOL, digest)`. Task 7 appends roles 2 and 3 and the negatives.
export const CUSTODY_TYPES = {
  EIP712Domain: [
    { name: "name", type: "string" },
    { name: "version", type: "string" },
  ],
  ZetherPoolCustody: fields("bytes32 msig,bytes32 member,uint8 role,bytes32 recordDigest"),
};
// Task 7's follow-up (spec fix of 2026-12-14, the Codex full read, C-1, controller call 298; ZAP-0053 "Role 1 binds the
// payee"): role 1's recordDigest is the struct hash of ZetherPoolCustodyDeposit over the deposit's signed digest and the
// five payee terms of the request it was built on, all five zero for a self-deposit.
export const CUSTODY_DEPOSIT_TYPES = {
  ZetherPoolCustodyDeposit: fields(
    "bytes32 depositDigest,bytes32 recipient,uint64 kemVersion,bytes32 kemPkHash,uint32 k,bytes32 aK",
  ),
};
const PAYEE_TERMS = ["recipient", "kemVersion", "kemPkHash", "k", "aK"];
const SELF_TERMS = { recipient: ZERO, kemVersion: 0, kemPkHash: ZERO, k: 0, aK: ZERO };
/** The five payee terms of a request (`ua` is the recipient), or `null`: self. */
const termsOf = (q) =>
  q ? { recipient: q.ua, kemVersion: q.kemVersion, kemPkHash: q.kemPkHash, k: q.k, aK: q.aK } : null;
const depositRecord = (depositDigest, terms) =>
  hex(hashStruct(CUSTODY_DEPOSIT_TYPES, "ZetherPoolCustodyDeposit", { depositDigest, ...(terms ?? SELF_TERMS) }));
// two payees other than the msig: X and Y (fixed words; aK a field element)
const fixedPayee = (n, kemVersion, k) => ({
  ua: w(`custody.payee.${n}`),
  kemVersion,
  kemPkHash: w(`custody.payee.${n}.kemPkHash`),
  k,
  aK: hex(zp.fr32(BigInt(w(`custody.payee.${n}.aK`)) % R)),
});
const PAYEES = { X: fixedPayee("X", 3, 2), Y: fixedPayee("Y", 5, 4) };
const custodyDigest = (m) =>
  hex(
    keccak_256(
      concatBytes(
        new Uint8Array([0x19, 0x01]),
        portableDomainSeparator(),
        hashStruct(CUSTODY_TYPES, "ZetherPoolCustody", m),
      ),
    ),
  );
const custodyRow = (name, memberKind, record, role = 1, member = w(`custody.member.${name}`), payee = null) => {
  const recordDigest = role === 1 ? depositRecord(record, termsOf(payee)) : record;
  const m = { msig: w("custody.msig"), member, role, recordDigest };
  const structHash = hex(hashStruct(CUSTODY_TYPES, "ZetherPoolCustody", m));
  const typedDigest = custodyDigest(m);
  const row = { name: `role${role}/${name}`, memberKind, message: m, structHash, typedDigest };
  if (name === "ua") row.uaMessage = hex(uaMessage(memberKind, purposeTag("zether-pool"), fromHex(typedDigest)));
  if (role === 1) row.depositRecord = { depositDigest: record, payee: termsOf(payee) };
  return row;
};

// Task 7 (ZAP-0053 "Custody attestation", Codex L3L4 E-2, E-3): one msig (`custody.msig`) whose members are A (evm-eoa,
// native: signs the typed digest), B (secp256k1 UA 0x0108: signs uaMessage under PURPOSE_ZETHER_POOL) and C (evm-eoa); D
// is no member. A builds with seed pq_kat, B with bip39_test (ua/keys.json), each seed's pool keys and payment KEM root
// taken for the msig's id on (domain.salt, derivations' token). Version 1: A and B each built a record (one lands);
// version 7: B's.
const CUSTODY_SEEDS = { A: "pq_kat", B: "bip39_test" };
function custodyMember(name, kind) {
  const sk = BigInt(hex(keccak_256(utf8ToBytes(`custody.key.${name}`)))) % SECP_N;
  const pub = secp256k1.getPublicKey(be(sk, 32), false);
  const keyData = kind === 1 ? evmAddress(pub).toLowerCase() : hex(pub.subarray(1));
  const id = kind === 1 ? hex(concatBytes(new Uint8Array(12), fromHex(keyData))) : hex(deriveUA(kind, pub.subarray(1)));
  return { name, kind, id, keyData, sk };
}
const attest = (signer, m) => {
  const d = fromHex(custodyDigest(m));
  return {
    message: m,
    signerKind: signer.kind,
    signature: hex(secpSign(signer.sk, signer.kind === 1 ? d : uaMessage(signer.kind, purposeTag("zether-pool"), d))),
  };
};
// review E-5 (ZAP-0053 "names a member of that msig"): the msig is derived from its first structure (A, B, C, weight 1
// each, threshold 2), so the cosigner's check reads the members from the structure, never from a caller's list alone
const CUSTODY_KINDS = { A: 1, B: 0x0108, C: 1 };
const custodyStructure = (names) =>
  hex(
    encodeMsig(
      2,
      names
        .map((n) => ({ kind: CUSTODY_KINDS[n], id: custodyMember(n, CUSTODY_KINDS[n]).id, weight: 1 }))
        .sort((x, y) => (x.id < y.id ? -1 : 1)),
    ),
  );
/** The `enabled` word (big-endian, bit i = slot i) of the structure of `names` with slot `off` off (none: every slot
 *  on); re-review RR2-4 (CTR-UA-0044, `UAMsigSlots`): no bit at or above the slot count, as a registry update stores it. */
const enabledOf = (names, off) => {
  const ids = names.map((n) => custodyMember(n, CUSTODY_KINDS[n]).id).sort((x, y) => (x < y ? -1 : 1));
  const all = (1n << BigInt(ids.length)) - 1n;
  const bit = off ? 1n << BigInt(ids.indexOf(custodyMember(off, CUSTODY_KINDS[off]).id)) : 0n;
  return "0x" + (all - bit).toString(16).padStart(64, "0");
};
const enabledWithout = (name) => enabledOf(["A", "B", "C"], name);
function custodyScenario() {
  const first = custodyStructure(["A", "B", "C"]);
  const msig = hex(deriveUA(0x0120, fromHex(first)));
  const f = poolFixture();
  const ctx = { chainUid: fromHex(DOMAIN.salt), token: f.token, versions: [1n, 7n] };
  const token = hex(f.token);
  const seeds = Object.fromEntries(
    Object.entries(CUSTODY_SEEDS).map(([n, id]) => {
      const s = f.seeds.find((x) => x.id === id);
      return [n, { id, bip39: s.bip39, c: poolChain({ bip39: s.bip39, ua: fromHex(msig) }, ctx) }];
    }),
  );
  const kem = (n, v) => zp.paymentKem(zp.paymentKemSeed(zp.paymentKemRoot(seeds[n].bip39, 1, fromHex(msig)), v));
  const aK = (n, v) => hex(zp.fr32(seeds[n].c.versions.find((x) => x.version === v).addresses[0].a));
  const kemRecord = (n, v) => ({ ua: msig, family: 1, version: Number(v), kemPk: hex(kem(n, v).kemPk) });
  const request = (n, v, seq, keyOf = n) => ({
    ua: msig,
    family: 1,
    chainUid: DOMAIN.salt,
    token,
    seq,
    kemVersion: Number(v),
    kemPkHash: hex(kem(keyOf, v).kemPkHash),
    k: 1,
    aK: aK(n, v),
  });
  const empty = { kemScheme: 0, kemCt: "0x", sealedNote: "0x", creatorMemo: "0x" };
  // a public self-deposit of the msig built by seed n: rightPair = hash2(PAIR, a_0, rho), rho of source 2
  // a deposit for payee q (its a_k the owner) when given; the delivery stays empty either way (a check input only)
  const deposit = (n, q = null) => {
    const c = seeds[n].c;
    const salt = bytes("custody.salt", 16);
    const owner = q ? BigInt(q.aK) : c.a0;
    const rho = zp.rho(c.fvk, { ...ctx, source: 2, nonce: 4n, salt: fromHex(salt), owner });
    return {
      chainUid: DOMAIN.salt,
      depositor: msig,
      denomination: 1000000,
      rightPair: hex(zp.fr32(zp.hash2(zp.TAG.PAIR, owner, rho))),
      salt,
      nonce: 4,
      deliveryHash: deliveryHash({
        kemScheme: 0,
        kemCt: new Uint8Array(),
        sealedNote: new Uint8Array(),
        creatorMemo: new Uint8Array(),
      }),
      validUntilBlock: 998000,
    };
  };
  return { msig, first, token, seeds, kem, kemRecord, request, deposit, empty };
}

/** ZetherPoolCustodyDeposit's type string, typehash and rows: a payee's (X), a self-deposit's, each term changed alone. */
function depositRecordRows(depositDigest) {
  const typeString = encodeType(CUSTODY_DEPOSIT_TYPES, "ZetherPoolCustodyDeposit");
  const X = termsOf(PAYEES.X);
  const row = (name, terms) => ({ name, depositDigest, ...terms, recordDigest: depositRecord(depositDigest, terms) });
  const changed = {
    recipient: w("custody.payee.other"),
    kemVersion: 4,
    kemPkHash: w("custody.payee.other.kemPkHash"),
    k: 3,
  };
  changed.aK = hex(zp.fr32(BigInt(w("custody.payee.other.aK")) % R));
  return {
    typeString,
    typehash: hex(keccak_256(utf8ToBytes(typeString))),
    rows: [
      row("payee", X),
      row("self", SELF_TERMS),
      ...PAYEE_TERMS.map((t) => row(`payee/${t}-changed`, { ...X, [t]: changed[t] })),
    ],
  };
}

export function custodyVectors(rows) {
  const deposit = rows.find((r) => r.name === "depositPublic").signedDigest;
  const typeString = encodeType(CUSTODY_TYPES, "ZetherPoolCustody");
  const sc = custodyScenario();
  const pubOf = (m) => ({ name: m.name, kind: m.kind, id: m.id, keyData: m.keyData });
  const [A, B, C, D] = [
    custodyMember("A", 1),
    custodyMember("B", 0x0108),
    custodyMember("C", 1),
    custodyMember("D", 1),
  ];
  const kd = (r) => hex(paymentKemRecordDigest(r));
  const rd = (r) => hex(paymentRequestDigest(r));
  // review cx-F-5 (ZAP-0053 role 1): the msig's deposits are signed on the scenario token's domain
  const tokenDomain = { ...DOMAIN, verifyingContract: sc.token };
  const ownDeposit = sc.deposit("A");
  const depA = digest(tokenDomain, "ZetherPoolDepositPublic", ownDeposit);
  const depAX = digest(tokenDomain, "ZetherPoolDepositPublic", sc.deposit("A", PAYEES.X));
  const [X, Y] = [termsOf(PAYEES.X), termsOf(PAYEES.Y)];
  const self1 = depositRecord(depA, null);
  const [kemA1, kemB1, kemB7] = [sc.kemRecord("A", 1n), sc.kemRecord("B", 1n), sc.kemRecord("B", 7n)];
  const [reqA1, reqB1, reqA7] = [sc.request("A", 1n, 0), sc.request("B", 1n, 0), sc.request("A", 7n, 1, "B")];
  const hashOf = (n, v) => hex(sc.kem(n, v).kemPkHash);
  const msg = (member, role, recordDigest) => ({ msig: sc.msig, member: member.id, role, recordDigest });
  const role2 = (m, rec) => attest(m, msg(m, 2, kd(rec)));
  // what a role-1 or role-2 cosigner hands `poolCustodyCheck`: the record itself in the door's named fields, never its
  // digest; `asked` stays as the digest that call rebuilds
  const doorDomain = { contract: sc.token, chainId: DOMAIN.chainId, chainUid: DOMAIN.salt };
  const records = {
    [depA]: { domain: doorDomain, deposit: ownDeposit },
    [depAX]: { domain: doorDomain, deposit: sc.deposit("A", PAYEES.X) },
    [kd(kemA1)]: { ...kemA1, kemPkHash: hashOf("A", 1n) },
    [kd(kemB1)]: { ...kemB1, kemPkHash: hashOf("B", 1n) },
  };
  const check = (name, role, asked, attestation, outcome, extra = {}) => ({
    name,
    role,
    asked,
    ...(records[asked] ? { record: records[asked] } : {}),
    attestation,
    ...extra,
    outcome,
  });
  const k3 = (kept, registered, handed) => ({
    kept: kept ?? null,
    ...(handed ? { handed } : {}),
    registeredKemPkHash: registered,
  });
  // role 1: `asked` is the deposit's signed digest, `payee` the payee shown (null: self); the record is rebuilt from both
  const p1 = (payee, extra = {}) => ({ payee, ...extra });
  const checks = [
    check("role1/native", 1, depA, attest(A, msg(A, 1, self1)), "verified", p1(null, { member: A.id })),
    check("role1/ua", 1, depA, attest(B, msg(B, 1, self1)), "verified", p1(null, { member: B.id })),
    check("role2/native", 2, kd(kemA1), role2(A, kemA1), "verified", { member: A.id }),
    check("role2/ua", 2, kd(kemB1), role2(B, kemB1), "verified", { member: B.id }),
    check("role3/native", 3, rd(reqA1), attest(A, msg(A, 3, rd(reqA1))), "verified", {
      member: A.id,
      ...k3(role2(A, kemA1), hashOf("A", 1n)),
    }),
    check("names-C-signed-by-A", 1, depA, attest(A, msg(C, 1, self1)), "Argument", p1(null)),
    check("not-a-member", 1, depA, attest(D, msg(D, 1, self1)), "Argument", p1(null)),
    check("another-record-digest", 1, depA, attest(A, msg(A, 1, depositRecord(deposit, null))), "Argument", p1(null)),
    check("role3/another-request-digest", 3, rd(reqA1), attest(A, msg(A, 3, rd(reqB1))), "Argument", {
      ...k3(role2(A, kemA1), hashOf("A", 1n)),
    }),
    check("role3/A-for-a-version-B-made", 3, rd(reqA7), attest(A, msg(A, 3, rd(reqA7))), "Argument", {
      ...k3(role2(B, kemB7), hashOf("B", 7n)),
    }),
    check("role3/B-own-role2-handed-A-kept", 3, rd(reqB1), attest(B, msg(B, 3, rd(reqB1))), "Argument", {
      ...k3(role2(A, kemA1), hashOf("A", 1n), role2(B, kemB1)),
    }),
    check("role3/none-kept", 3, rd(reqA1), attest(A, msg(A, 3, rd(reqA1))), "notVerified", {
      ...k3(null, hashOf("A", 1n)),
    }),
    check("role3/landed-B-kept-A", 3, rd(reqA1), attest(A, msg(A, 3, rd(reqA1))), "notVerified", {
      ...k3(role2(A, kemA1), hashOf("B", 1n)),
    }),
    check("role3/landed-A-kept-A", 3, rd(reqA1), attest(A, msg(A, 3, rd(reqA1))), "verified", {
      member: A.id,
      ...k3(role2(A, kemA1), hashOf("A", 1n)),
    }),
    // controller call 298: X's deposit and attestation shown beside X's request (the control), Y's request, self; and a
    // self-deposit's attestation shown beside X's request
    check(
      "role1/payee-X",
      1,
      depAX,
      attest(A, msg(A, 1, depositRecord(depAX, X))),
      "verified",
      p1(X, { member: A.id }),
    ),
    check("role1/payee-X-beside-Y", 1, depAX, attest(A, msg(A, 1, depositRecord(depAX, X))), "Argument", p1(Y)),
    check("role1/payee-X-beside-self", 1, depAX, attest(A, msg(A, 1, depositRecord(depAX, X))), "Argument", p1(null)),
    check("role1/self-beside-X", 1, depA, attest(A, msg(A, 1, self1)), "Argument", p1(X)),
    // review E-5: the member from the msig's own structure. D in the members as the caller read them is still no
    // member; C, a member of the first structure (verified), is none of a current structure of A and B alone
    check("outsider-in-the-members-read", 1, depA, attest(D, msg(D, 1, self1)), "Argument", {
      ...p1(null),
      membersRead: [A, B, C, D].map(pubOf),
    }),
    check("role1/C", 1, depA, attest(C, msg(C, 1, self1)), "verified", p1(null, { member: C.id })),
    check("role1/C-not-in-the-current-structure", 1, depA, attest(C, msg(C, 1, self1)), "Argument", {
      ...p1(null),
      structures: [
        { id: sc.msig, version: null, keyData: custodyStructure(["A", "B"]), enabled: enabledOf(["A", "B"]), tag: 1 },
      ],
    }),
    // re-review RR1-5 (CTR-UA-0044: an update keeps every slot and disables by the enabled word): C's slot kept, its bit
    // cleared (Argument), then set again by the next version (verified, the control)
    check("role1/C-disabled-in-the-current-structure", 1, depA, attest(C, msg(C, 1, self1)), "Argument", {
      ...p1(null),
      structures: [{ id: sc.msig, version: null, keyData: sc.first, enabled: enabledWithout("C"), tag: 1 }],
    }),
    check("role1/C-re-enabled", 1, depA, attest(C, msg(C, 1, self1)), "verified", {
      ...p1(null, { member: C.id }),
      structures: [{ id: sc.msig, version: null, keyData: sc.first, enabled: enabledOf(["A", "B", "C"]), tag: 2 }],
    }),
    // re-review RR1-4 (CTR-UA-0074's msigAt: version null is the current structure, tag its version; a number is that
    // version): a numbered structure with no current one, or two of one (id, version), is refused, never read as "no
    // update" (the first, every slot)
    check("structures/numbered-without-current", 1, depA, attest(C, msg(C, 1, self1)), "Argument", {
      ...p1(null),
      structures: [{ id: sc.msig, version: 1, keyData: sc.first, enabled: enabledWithout("C"), tag: 1 }],
    }),
    check("structures/two-current", 1, depA, attest(A, msg(A, 1, self1)), "Argument", {
      ...p1(null),
      structures: [
        { id: sc.msig, version: null, keyData: sc.first, enabled: enabledOf(["A", "B", "C"]), tag: 2 },
        { id: sc.msig, version: null, keyData: sc.first, enabled: enabledWithout("C"), tag: 1 },
      ],
    }),
  ];
  // the attesting call (E-2) on seed A's handle for the msig: the record built by seed A is signed, seed B's refused
  const att = (name, role, input, outcome, recordDigest) => ({
    name,
    role,
    seed: CUSTODY_SEEDS.A,
    ...input,
    outcome,
    ...(outcome === "signed" ? { recordDigest } : {}),
    ...(outcome === "signed" && role === 1 ? { depositRecord: { depositDigest: depA, payee: null } } : {}),
  });
  const role1 = (deposit, domain = tokenDomain) => ({ domain, deposit, request: null, delivery: sc.empty });
  const attesting = [
    att("role1/own", 1, role1(ownDeposit), "signed", self1),
    att("role1/another-seed", 1, role1(sc.deposit("B")), "Argument"),
    // review cx-F-5: the own deposit on another contract's domain (the typed rows' domain, not the token's)
    att("role1/another-contract", 1, role1(ownDeposit, DOMAIN), "Argument"),
    att("role2/own", 2, { record: kemA1 }, "signed", kd(kemA1)),
    att("role2/another-seed", 2, { record: kemB1 }, "Argument"),
    att("role3/own", 3, { record: reqA1 }, "signed", rd(reqA1)),
    att("role3/another-seed", 3, { record: reqB1 }, "Argument"),
  ];
  return {
    note:
      "ZAP-53 custody attestation (zether-pool L3 Tasks 4, 7): ZetherPoolCustody under the portable domain; role 1's " +
      "recordDigest is the struct hash of ZetherPoolCustodyDeposit (controller call 298; depositRecord: its type string, " +
      "typehash and rows) over the deposit's signed digest and the five payee terms of the request it was built on, all " +
      "zero for self (a row's depositRecord: rows' depositPublic signedDigest, role1/native for payee X, role1/ua " +
      "self). memberKind 0x0001 (evm-eoa, native: signs typedDigest) or " +
      "0x0108 (secp256k1 UA: signs uaMessage(kind, PURPOSE_ZETHER_POOL, typedDigest)). Task 7: roles 2 (a " +
      "UAPaymentKemRecord digest) and 3 (a UAPaymentRequestRecord digest); scenario: the msig, its members and the two " +
      "building seeds (the msig derived from its first structure, scenario.first; review E-5); checks: the cosigner's check (asked: the digest it rebuilds, for roles 1 and 2 from record, the fields handed to poolCustodyCheck; the attestation, for role 1 the payee shown, for role 3 the role-2 attestation " +
      "kept for the version and the registry's kemPkHash word for it; a row's membersRead replaces scenario.members, its " +
      "structures (as poolCustodyCheck reads them: version null the current structure, tag its version, a number that version; a numbered one without the current, or two of one (id, version): Argument) are none otherwise; outcome verified with the member shown, Argument, " +
      "or notVerified: nothing approved); attesting: the building member's call on seed A's handle (signed, or " +
      "Argument with nothing signed); a role-1 row's domain is the deposit's (the scenario token's, review cx-F-5).",
    domain: PORTABLE_DOMAIN,
    typeString,
    typehash: hex(keccak_256(utf8ToBytes(typeString))),
    rows: [
      custodyRow("native", 0x0001, deposit, 1, undefined, PAYEES.X),
      custodyRow("ua", 0x0108, deposit),
      custodyRow("native", 0x0001, kd(kemA1), 2, A.id),
      custodyRow("ua", 0x0108, kd(kemB1), 2, B.id),
      custodyRow("native", 0x0001, rd(reqA1), 3, A.id),
      custodyRow("ua", 0x0108, rd(reqB1), 3, B.id),
    ],
    scenario: {
      msig: sc.msig,
      chainUid: DOMAIN.salt,
      token: sc.token,
      first: sc.first,
      members: [A, B, C].map(pubOf),
      notMember: pubOf(D),
      seeds: CUSTODY_SEEDS,
      kemRecords: { A1: kemA1, B1: kemB1, B7: kemB7 },
      requests: { A1: reqA1, B1: reqB1, A7: reqA7 },
      payees: { X, Y },
    },
    checks,
    attesting,
    depositRecord: depositRecordRows(deposit),
  };
}

export function typedVectors() {
  return {
    note:
      "Generated by clients/clientkeys/scripts/zether-pool-typed-vectors.mjs (zether-pool L2 Task 16; anonymity contract " +
      "spec §5, ZAP-19, ZAP-61, ZAP-85). stmtArgs / signArgs: the ABI encoding of the entry's arguments the statement and " +
      "the signed struct are built from. statementDigest and signedDigest are EIP-712 digests under domain (salt = chainUid); " +
      "ctx = statementDigest mod r (decimal). The words are a fixed stream, not proofs or curve points. Do not edit.",
    version: 1,
    domain: DOMAIN,
    structs: STRUCT_NAMES.map((t) => ({ name: t, typeString: typeString(t), typehash: typehash(t) })),
    rows: typedRows(),
    custody: custodyVectors(typedRows()),
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const out = typedVectors();
  writeFileSync(join(OUT, "typed.json"), JSON.stringify(out, null, 1) + "\n");
  console.log(`typed.json: ${out.structs.length} structs, ${out.rows.length} rows`);
}
