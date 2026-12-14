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
import { PORTABLE_DOMAIN, portableDomainSeparator, purposeTag, uaMessage } from "../src/ua.js";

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
const custodyRow = (name, memberKind, recordDigest) => {
  const m = { msig: w("custody.msig"), member: w(`custody.member.${name}`), role: 1, recordDigest };
  const structHash = hex(hashStruct(CUSTODY_TYPES, "ZetherPoolCustody", m));
  const typedDigest = hex(
    keccak_256(concatBytes(new Uint8Array([0x19, 0x01]), portableDomainSeparator(), fromHex(structHash))),
  );
  const row = { name: `role1/${name}`, memberKind, message: m, structHash, typedDigest };
  if (name === "ua") row.uaMessage = hex(uaMessage(memberKind, purposeTag("zether-pool"), fromHex(typedDigest)));
  return row;
};
export function custodyVectors(rows) {
  const deposit = rows.find((r) => r.name === "depositPublic").signedDigest;
  const typeString = encodeType(CUSTODY_TYPES, "ZetherPoolCustody");
  return {
    note:
      "ZAP-53 custody attestation (zether-pool L3 Task 4): ZetherPoolCustody under the portable domain; role 1's " +
      "recordDigest is rows' depositPublic signedDigest. memberKind 0x0001 (evm-eoa, native: signs typedDigest) or " +
      "0x0108 (secp256k1 UA: signs uaMessage(kind, PURPOSE_ZETHER_POOL, typedDigest)). Task 7 appends roles 2, 3.",
    domain: PORTABLE_DOMAIN,
    typeString,
    typehash: hex(keccak_256(utf8ToBytes(typeString))),
    rows: [custodyRow("native", 0x0001, deposit), custodyRow("ua", 0x0108, deposit)],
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
