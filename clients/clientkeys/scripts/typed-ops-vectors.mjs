// Generates smartcontracts/vectors/typed/typed_ops.json (typed-signing C1): one row per signed struct of the table in
// src/evm.js, for every reproducer (Review Focus 2) and the contract tests of C2-C6: type string, typehash, the JSON a wallet
// signs (`types`, `message`), struct hash and, per domain kind, the domain, digest, a native ECDSA signature (secret of
// signatures.json's `native` key, RFC 6979), the entry's signature, selector and calldata. Fields a row does not set are
// fillers, keccak256 of the field's path: right types, not valid proofs, ciphertexts or lengths, since a typed digest
// hashes `bytes` whatever their length. C2-C6 run these against the chain as NamedEntry.t.sol does (`structHash` under the
// contract's own domain). The rows of the C0 entries and of C6's orders, cancels and payee fees take values their
// fixtures accept. ua-mtx-merge T11 (CTR-MTX-0030, MD-7): one row per op, the merged `UA<Op>` on its `mtx<Op>` entry with
// `UASig`; the address rows of merged ops are in vectors/typed/legacy/ua-mtx-merge/ (generator in clientkeys/legacy/).
//   node scripts/typed-ops-vectors.mjs [outDir]
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { hex, fromHex, keccak_256, utf8ToBytes, concatBytes } from "../src/bytes.js";
import {
  TYPED_OPS,
  OP_BUILDERS,
  hashStruct,
  hashTypedData,
  uaMetaTransferTypedData,
  padId,
  payLane,
  buildRelayFee,
  payMeta,
  payNoFromUuid,
  metaPayId,
  EMPTY_PQZ_VERDICT,
} from "../src/evm.js";
import { confPublic, g1 } from "../src/zether.js";
import { recordId } from "../src/regulated.js";
import { releaseApprovalKey } from "../src/factory.js";
import { ecdsa, nativeSk, nativeAddr, nativeUa, be, secretOf, SECP_N, SCHEMES } from "./ua-signers.mjs";
import * as ua from "../src/ua.js";
import { deliveryHash } from "./zether-pool-delivery-vectors.mjs";
import { sigmaHash } from "./zether-pool-typed-vectors.mjs";
import { POOL_SINK } from "../src/pqz-pool.js";
import { nestedNative, nestedTwice, innerDigests, leafAuth } from "./ua-portable-vectors.mjs";

const VECTORS = fileURLToPath(new URL("../../../smartcontracts/vectors/", import.meta.url));
const OUT = process.argv[2] ?? join(VECTORS, "typed");
const { contexts } = JSON.parse(readFileSync(join(VECTORS, "ua/structures.json"), "utf8"));

const KIND = {
  "SCaaS MetaToken": "token",
  "SCaaS ZetherToken": "zether",
  "SCaaS PqzToken": "pqz",
  "SCaaS MandateWallet": "wallet",
  "SCaaS SmartKeyAccount": "account",
  "SCaaS Dex": "dex",
  "SCaaS GovernanceRouter": "gov_router",
};
const CONTRACT = {
  token: "0x5ca00000000000000000000000000000000000a1",
  zether: "0x5ca00000000000000000000000000000000000a2",
  pqz: "0x5ca00000000000000000000000000000000000a3",
  wallet: "0x5ca00000000000000000000000000000000000a4",
  account: "0x5ca00000000000000000000000000000000000a5",
  dex: "0x5ca00000000000000000000000000000000000a6",
  gov_router: "0x5ca00000000000000000000000000000000000a7",
};
const FROM = hex(nativeAddr);
const RELAYER = "0x000000000000000000000000000000000000beef";
const FEE_TO = "0x0000000000000000000000000000000000000fee";
const ROUTER = "0x5ca00000000000000000000000000000000000e0";
const EXECUTOR = "0x5ca00000000000000000000000000000000000e1";
const TARGET = "0x5ca00000000000000000000000000000000000c0";
const VALID_UNTIL = 1800000300;
const NONE = "0x" + "00".repeat(20);
const NO_ID = "0x" + "00".repeat(32);
const WRAPPER = "0x5ca00000000000000000000000000000000000b2";
const BUYS = "0x5ca00000000000000000000000000000000000b3";
const BUYS_ON = "0x5ca00000000000000000000000000000000000b4";
const SELLS = "0x5ca00000000000000000000000000000000000b5";
const hash = (path) => keccak_256(utf8ToBytes(`scaas.typed-ops.${path}`));
const filler = (path, n) =>
  hex(
    concatBytes(hash(path), hash(`${path}.1`), hash(`${path}.2`), hash(`${path}.3`), hash(`${path}.4`)).subarray(0, n),
  );

/** A filler of `type`, a field path through the struct `types`. */
function fill(type, path, types) {
  if (type.endsWith("[]")) return [0, 1].map((i) => fill(type.slice(0, -2), `${path}.${i}`, types));
  const fixed = /^(.*)\[(\d+)\]$/.exec(type);
  if (fixed) return Array.from({ length: Number(fixed[2]) }, (_, i) => fill(fixed[1], `${path}.${i}`, types));
  if (types[type])
    return Object.fromEntries(types[type].map((f) => [f.name, fill(f.type, `${path}.${f.name}`, types)]));
  if (type === "bool") return true;
  if (type === "address") return hex(hash(path).subarray(12));
  if (type === "bytes") return filler(path, 64);
  if (type === "bytes32") return hex(hash(path));
  if (type.startsWith("bytes")) return hex(hash(path).subarray(0, Number(type.slice(5))));
  const n = (BigInt(hex(hash(path).subarray(0, 3))) % 251n) + 1n;
  return Number(type.slice(4)) <= 32 ? Number(n) : String(n * 1000n);
}

// The values a row sets. A wallet, an account or the router takes fee NONE; PERCENT only on an AMOUNT op (CTR-MTX-0020).
const envelope = (op) => {
  const noFee = ["MandateWallet", "SmartKeyAccount", "GovernanceRouter"].some((c) => op.on.includes(c));
  const [mode, fee] = noFee ? [1, 0] : op.amount ? [0x13, 5000] : [0x23, 1000];
  return {
    batch: 7,
    nonce: 0,
    validUntil: VALID_UNTIL,
    mode,
    relayer: RELAYER,
    fee,
    feeRecipient: noFee ? "0x" + "00".repeat(20) : FEE_TO,
  };
};
const ZETHER_UA = confPublic("bls12381", 0xb0bn).UA; // `bob` of ZetherFixture
// pay-meta-tax T41: every pay row's `entryRef` is the commitment of one `PayMeta` (its `extra.meta`, the entry's last parameter);
// plan T83: `payNo` a right-aligned UUIDv7, `save` on
const META = payMeta({
  salt: hex(hash("paymeta.salt")),
  payNo: payNoFromUuid("019a6e3c-5f00-7a3b-8c4d-5e6f708192a3"),
  save: true,
});
const META_ID = metaPayId(META);
const pay = (id, to) => {
  const entryRef = META_ID;
  return {
    from: id,
    to,
    value: 100000000,
    entryRef,
    batch: payLane(entryRef),
    nonce: 0,
    validUntil: VALID_UNTIL,
    mode: 1,
    relayer: RELAYER,
    fee: 0,
    feeRecipient: NONE,
  };
};
// An order the chain takes: `order` buys `BUYS` on `dex`; `wrapOrder` is the same terms minted by `WRAPPER` (TS-D19).
const TERMS = {
  amount: 1000,
  minFill: 1000,
  fee: 3000,
  relayer: RELAYER,
  flags: 0,
  batch: 7,
  nonce: 1,
  validUntil: VALID_UNTIL,
};
const order = (from, destination, dex = BUYS_ON) => ({
  ...TERMS,
  from,
  receiveToken: BUYS,
  receiveAmount: 2000,
  dex,
  destination,
});
const wrapOrder = (from, destination) => ({ ...TERMS, from, wrappedToken: WRAPPER, minMinted: 1000, destination });
const COMMIT_REVEAL = { sealedMemo: "0x" }; // a BUNDLE form carries no memo
const ROW = {
  UAUnwrap: { wrapped: 1000000, minOut: 990000, recipient: "0x0000000000000000000000000000000000000B0B" },
  UAShield: { toUA: ZETHER_UA, amount: 10 },
  // CTR-PQZ-0041: the skip marks strictly ascending, as the token and the node require (the generic filler gives two decreasing)
  PqzRollOver: { skip: [92000, 155000] },
  // the delegate a 32-byte id (Q6, CTR-ACC-0012), the address of today's row zero-padded
  UASetMandate: {
    token: "0x5ca00000000000000000000000000000000000b1",
    delegate: padId("0x00000000000000000000000000000000000000d2"),
    maxPerPayment: 7,
    maxPerPeriod: 9,
    periodSeconds: 86400,
    expiry: 1900000000,
  },
  AddKey: { kind: 2 },
  RotateKey: { kind: 2 },
  UASetRollOverMode: { rollOverMode: 1 },
  ZetherSetRollOverMode: { mode: 1 },
  PqzAuth: {
    op: 1,
    auditorCheck: 1,
    chainId: contexts.A.chainId,
    token: CONTRACT.pqz,
    registry: contexts.A.registry,
    chainUid: contexts.A.chainUid,
  },
  // PTX-0032: op 16, class 1 at 5 % to 10 % with a floor and a cap (T2) and a hidden fee leg: the four words are pairwise
  // distinct, so a client that swaps two of them has another digest
  PqzTaxAuth: {
    op: 16,
    chainId: contexts.A.chainId,
    token: CONTRACT.pqz,
    registry: contexts.A.registry,
    chainUid: contexts.A.chainUid,
    amount: 0,
    taxRateLo: 50000,
    taxFloor: 5,
    taxRateHi: 100000,
    taxCap: 700,
    taxClass: 1,
    auditorCheck: 2,
  },
  // SAU-0031: the payer's authorizations of the same two payments with a second auditor (ops 18 and 19)
  PqzSecondAuditorAuth: {
    op: 18,
    chainId: contexts.A.chainId,
    token: CONTRACT.pqz,
    registry: contexts.A.registry,
    chainUid: contexts.A.chainUid,
    amount: 0,
    auditorCheck: 2,
    recordMode: 1,
  },
  PqzTaxSecondAuditorAuth: {
    op: 19,
    chainId: contexts.A.chainId,
    token: CONTRACT.pqz,
    registry: contexts.A.registry,
    chainUid: contexts.A.chainUid,
    amount: 0,
    taxRateLo: 50000,
    taxFloor: 5,
    taxRateHi: 100000,
    taxCap: 700,
    taxClass: 1,
    auditorCheck: 1,
  },
  UAPayeeFee: {
    payment: pay(hex(nativeUa), padId("0x0000000000000000000000000000000000005409")),
    fee: 300000,
    feeRecipient: FEE_TO,
    validUntil: 1800000060,
  },
  // a regulated kind's payment with its tax (pay-meta-tax spec §5.2): AMOUNT 1,000 of the 100,000,000
  UAPayWithTax: {
    payment: pay(hex(nativeUa), padId("0x0000000000000000000000000000000000005409")),
    taxMode: 2,
    tax: 1000,
  },
  UAPayUnderMandate: { entryRef: META_ID },
  UASetTaxRate: { ratePpm: 50000 },
  UASetTaxRecipient: { taxRecipient: padId("0x00000000000000000000000000000000000007a0") },
  // the taxed confidential payment's configuration (PTX-0005 to PTX-0008; bits 23, 33, 34 of kinds 10 to 13)
  UASetConfTaxClass: { taxClass: 1, taxMode: 2, rateMinPpm: 50000, rateMaxPpm: 100000, capped: true, floor: 0 },
  UARetireConfTaxClass: { taxClass: 1 },
  UASetConfMinAmt: { minAmt: 1000 },
  UASetConfFeeFloors: { feeRatePpm: 1000, feeFloor: 0 },
  UASetConfTaxAccount: { account: padId("0x00000000000000000000000000000000000007a1") },
  UASetTaxAccountOf: {
    seller: padId("0x00000000000000000000000000000000000007a2"),
    account: padId("0x00000000000000000000000000000000000007a1"),
  },
  // group 3f (T46): a native EOA as the next verifier (no registration needed, spec §4.1)
  UAPqzSetVerifier: { next: padId("0x5ca00000000000000000000000000000000000f1") },
  // group 3h (T61): LOG
  UASetProofStore: { next: 1 },
  // round 3t (CTR-PQZ-0036): the verifier fee 3; relayer and fee recipient unbound (mode 0), as MetaTxLib.canon hashes them
  UASetVerifierFee: { next: 3, mode: 0, fee: 0 },
  // group 3l (wrap limits spec §6, §9): one leg at a hundredth of a 6-decimal unit, a daily wrap window, the net rule with a
  // two-year decay; values a hybrid at `target` with bits 25 and 26 takes (TypedOps.t.sol's router rows); a member both ways
  UASetWrapLimits: {
    legs: [
      {
        underlying: "0x5ca00000000000000000000000000000000000c3",
        unitExp: 4,
        decayDays: 730,
        wrapShort: { perUser: 100000, tokenWide: 0, period: 86400 },
        wrapLong: { perUser: 0, tokenWide: 5000000, period: 2592000 },
        unwrapShort: { perUser: 0, tokenWide: 0, period: 0 },
        unwrapLong: { perUser: 0, tokenWide: 0, period: 0 },
      },
    ],
    netUnwrap: true,
    wrapList: false,
    unwrapList: false,
  },
  UASetWrapMember: { account: padId("0x00000000000000000000000000000000000007a1"), canWrap: true, canUnwrap: true },
};
ROW.UAWrapOrder = wrapOrder(hex(nativeUa), NO_ID);
ROW.CancelUAOrder = { order: order(hex(nativeUa), NO_ID) };
ROW.CancelUAWrapOrder = { order: ROW.UAWrapOrder };
ROW.CancelDexOrder = { order: { sellToken: SELLS, order: order(FROM, NONE, CONTRACT.dex) } };
// The router's rows (governance T12) take values a real token, wrapped token and DEX accept: bit 1 (`MINTABLE`), terms a
// holder may get, a rate step inside 10 %. The rest are fillers.
for (const n of ["GrantRole", "RevokeRole", "SetGrant", "CancelGrant", "DisableFeature", "RenounceRole"])
  ROW[`UA${n}`] = { bit: 1 };
ROW.UASetGrant.terms = {
  min: 2,
  max: 50,
  total: 1000,
  perWindow: 100,
  window: 86400,
  validUntil: 1900000000,
  maxUses: 7,
  delegable: true,
  scope: NO_ID,
};
ROW.UAProposeRate = { num: 101, den: 100 };
ROW.UAPqzTransferSingle = { args: COMMIT_REVEAL };
// Group 3h (pqz-proof-path spec §3.2, plan T59): the six PQZ debit rows carry `ownTag` (a filler: the contract checks no value),
// are tagged `"release": "3h"` (C9) and leave the relayer and the fee recipient unbound at fee 0 (mode 0: fee NONE, no restriction
// bit; every mtx* write is relayable at fee 0): the message holds 0 for both, as `MetaTxLib.canon` hashes them, and
// test/typed-ops.test.js signs each row again with a non-zero value in both (a reproducer that forgets the canon fails there).
const RELEASE_3H = new Set([
  "UAPqzTransferSingle",
  "UAPqzTransferSingleCompact",
  "UAPqzTransfer",
  "UAPqzTransferCompact",
  "UAPqzUnshield",
  "UAPqzUnshieldUnwrap",
]);
for (const n of RELEASE_3H) ROW[n] = { ...ROW[n], mode: 0, fee: 0 };
// ABS-0010: `auditorCheck` 0 the list, 1 the sender's assignment, 2 the recipient's: each value on a row
for (const [n, auditorCheck] of [
  ["UAPqzTransferSingle", 1],
  ["UAPqzTransferSingleCompact", 0],
  ["UAPqzTransfer", 2],
  ["UAPqzTransferCompact", 1],
])
  ROW[n] = { ...ROW[n], auditorCheck };
// PQP-0020 (pqz-pool L2 Task 10): the hidden deposit's step 1, op 1 to `POOL_SINK` (BUNDLE: no memo) with a well-formed ML-KEM
// delivery (PQP-0081: 1600, 133, 81 bytes); the relayer and the fee recipient unbound at fee 0 (mode 0), as op 1's rows
ROW.UAPqzPoolDepositHidden = {
  args: { ...COMMIT_REVEAL, toUA: POOL_SINK },
  delivery: {
    kemScheme: 1,
    kemCt: filler("UAPqzPoolDepositHidden.delivery.kemCt", 1600),
    sealedNote: filler("UAPqzPoolDepositHidden.delivery.sealedNote", 133),
    creatorMemo: filler("UAPqzPoolDepositHidden.delivery.creatorMemo", 81),
  },
  mode: 0,
  fee: 0,
};
// PTX-0030: the taxed confidential payment's relayed form, class 1 with `PqzTaxAuth`'s four tax words; the relayer and the fee recipient unbound at fee 0
ROW.UAPqzPayWithTax = {
  args: { ...COMMIT_REVEAL, taxClass: 1, taxRateLo: 50000, taxFloor: 5, taxRateHi: 100000, taxCap: 700 },
  auditorCheck: 2,
  mode: 0,
  fee: 0,
};
// The three-key model (CTR-PQZ-0038, -0040, -0041): `PqzTransferArgs` gains `uFrom` and the two openings (the two single-transfer rows
// move), and the holder's `PqzRollOver` is new; those rows are tagged `"release": "three-keys"`.
const RELEASE_3K = new Set(["UAPqzTransferSingle", "UAPqzTransferSingleCompact", "PqzRollOver"]);
// The regulated controls (regulated-kinds spec §3.1, ua-mtx-merge T34): values a kind-8 token at `target` takes at
// REG_NOW (TypedOps.t.sol's regulated rows): one record runs through them, recorded by `UARecordOrder`, backing `UAFreeze`,
// moved under by `UAForceTransfer`, ended by `UARevokeOrder`; `UAOperatorTransfer` moves the record's subject's units.
const REG_NOW = 1800000000;
const DAY = 86400;
const REG_REF = hex(hash("regulated.ref"));
const ORDER = {
  orderId: hex(hash("regulated.order")),
  documentHash: hex(hash("regulated.document")),
  subject: padId("0x5ca00000000000000000000000000000000000c1"),
  beneficiary: padId("0x5ca00000000000000000000000000000000000c2"),
  maxAmount: 1000,
  freezeUntil: REG_NOW + 90 * DAY,
};
const RECORD = recordId(ORDER.orderId, ORDER.subject, ORDER.beneficiary);
ROW.UARecordOrder = ORDER;
ROW.UAFreeze = { account: ORDER.subject, ref: REG_REF, recordId: RECORD };
ROW.UAUnfreeze = { account: ORDER.subject, ref: REG_REF };
ROW.UAForceTransfer = { recordId: RECORD, amount: 30 };
ROW.UAPause = { ref: REG_REF, until: REG_NOW + 3 * DAY };
ROW.UAUnpause = { ref: REG_REF };
ROW.UARevokeOrder = { recordId: RECORD, reasonRef: hex(hash("regulated.reason")) };
ROW.UAOperatorTransfer = { account: ORDER.subject, to: ORDER.beneficiary, amount: 5, ref: REG_REF };
// The factory's creations (ua-mtx-merge T76): the init bytes are fillers (the router passes them through; the factory's
// release decodes them), `initHash` their keccak256, a class-4 instance.
const INIT_ARGS = filler("create.initArgs", 96);
const INIT_CALL = filler("create.initCall", 68);
ROW.UACreateToken = {
  kind: 0,
  version: 1,
  initHash: hex(keccak_256(fromHex(INIT_ARGS))),
  salt: hex(hash("create.token.salt")),
};
ROW.UACreateDex = { version: 1, initHash: hex(keccak_256(fromHex(INIT_ARGS))), salt: hex(hash("create.dex.salt")) };
ROW.UACreateInstance = {
  contractClass: 4,
  kind: 0,
  version: 1,
  initHash: hex(keccak_256(fromHex(INIT_CALL))),
  salt: hex(hash("create.instance.salt")),
};

// Round 3r (spec 2026-11-10-admin-not-owner.md §5.4): the admin ops of the factory and a compliance registry. The token kinds
// are `NORMAL` (an enum on the entry: a filler would not decode); `UAApproveTokenRelease` leaves the relayer and the fee
// recipient unbound at fee 0 (mode 0): 0 in the message, as `MetaTxLib.canon` hashes them, and test/typed-ops.test.js signs it
// again with a non-zero value in both. Every other field is a filler (the router signs and forwards; the target checks).
const REASON = "a release found bad";
ROW.UAPublishTokenEnv = { kind: 0 };
ROW.UAApproveTokenRelease = { kind: 0, mode: 0, fee: 0 };
ROW.UADeprecateToken = { kind: 0, reason: REASON };
ROW.UADeprecateDex = { reason: REASON };
ROW.UADeprecateRelease = { reason: REASON };
ROW.UASetTokenKindEnabled = { kind: 1, on: true };
// Fable recheck-2 P3-1: the renounce names the target's chain word, context A's (the router rows run on a token there)
ROW.UARenounceAdmin = { chainUid: contexts.A.chainUid };
// CTR-GOV-0027: the transfer names the target's chain word too, context A's (the router rows run on a token there); the
// factory's ops (publishes, revoke, entries) carry a filler word (their rows run on a sink)
ROW.UATransferAdmin = { chainUid: contexts.A.chainUid };
// Round 3s (CTR-GOV-0024, spec 2026-11-10-token-lists.md §6.2, §10): two accounts on a list (the order and the length are signed),
// bit 9 switched on. `UASetDenied` leaves the relayer and the fee recipient unbound at fee 0 (mode 0): 0 in the message, as
// `MetaTxLib.canon` hashes them, and test/typed-ops.test.js and ua-rs sign it again with a non-zero value in both.
const LISTED = [
  padId("0x00000000000000000000000000000000000007a1"),
  padId("0x00000000000000000000000000000000000007a2"),
];
ROW.UASetAllowed = { accounts: LISTED, on: true };
ROW.UASetDenied = { accounts: LISTED, on: true, mode: 0, fee: 0 };
ROW.UAEnableFeature = { bit: 9 };
// CTR-GOV-0034: the two pool exclusions, each array at its full length with distinct members (32 `path` digests, 32 `siblings`
// words: the order and every member signed); both leave the relayer and the fee recipient unbound at fee 0 (mode 0): 0 in
// the message, as `MetaTxLib.canon` hashes them, and test/typed-ops.test.js signs them again with a non-zero value in both.
ROW.UAPqzPoolExclude = {
  depositNo: 3,
  path: Array.from({ length: 32 }, (_, i) => ({
    w0: BigInt(hex(hash(`UAPqzPoolExclude.path.${i}.w0`))).toString(),
    w1: BigInt(hex(hash(`UAPqzPoolExclude.path.${i}.w1`))).toString(),
  })),
  mode: 0,
  fee: 0,
};
ROW.UAZetherPoolExclude = { mode: 0, fee: 0 };
// ZTX-0020: relayed at fee 0 with the relayer and the fee recipient unbound (0 in the message, as `MetaTxLib.canon` hashes them); its
// `unbound` sends both non-zero
ROW.UAZetherPayWithTax = { mode: 0, fee: 0, auditorCheck: 2 };
// SAU-0030: the two payments with a second auditor, relayed as the taxed one above; the transfer with the full record in state (1),
// which carries no memo
ROW.UAZetherTransferSecondAuditor = { mode: 0, fee: 0, auditorCheck: 2, recordMode: 1, args: { sealedMemo: "0x" } };
ROW.UAZetherPayWithTaxSecondAuditor = { mode: 0, fee: 0, auditorCheck: 1 };
// The PQZ transfer with a second auditor likewise (op 18)
ROW.UAPqzTransferSecondAuditor = {
  args: { sealedMemo: "0x" },
  second: { auditorCheck: 2, recordMode: 1 },
  mode: 0,
  fee: 0,
};
ROW.UAPqzPayWithTaxSecondAuditor = {
  args: { ...COMMIT_REVEAL, taxClass: 1, taxRateLo: 50000, taxFloor: 5, taxRateHi: 100000, taxCap: 700 },
  second: { auditorCheck: 1 },
  mode: 0,
  fee: 0,
};
// ABS-0015: `auditorCheck` 0 the list, 1 the sender's assignment, 2 the recipient's: each value on a row
ROW.UAZetherTransferSingle = { auditorCheck: 1 };
ROW.UAZetherTransfer = { auditorCheck: 0 };
ROW.UAZetherTransferCompact = { auditorCheck: 1 };
// CTR-GOV-0028 (owner 2026-11-13): every admin op of a token, the DEX or a registry names the target's chain word, context A's
// (the router rows run there), as `UATransferAdmin` does
// owner 2026-11-13 (renounceRole carries the chain word too): `UARenounceRole`, a holder's own, likewise
for (const n of [
  "UAGrantRole",
  "UARevokeRole",
  "UASetGrant",
  "UACancelGrant",
  "UADisableFeature",
  "UAEnableFeature",
  "UAPqzSetVerifier",
  "UAPqzCancelVerifier",
  "UAPqzRevokeVerifier",
  "UASetVerifierFee",
  "UASetKycProvider",
  "UASetCompliance",
  "UARenounceRole",
]) {
  ROW[n] = { ...ROW[n], chainUid: contexts.A.chainUid };
}
// Round 3zc (CTR-GOV-0030): the admin's two supply caps, a hybrid's `maxSupply` and its wrap cap below it; both leave the relayer
// and the fee recipient unbound at fee 0 (mode 0): 0 in the message, as `MetaTxLib.canon` hashes them, and test/typed-ops.test.js
// and ua-rs sign them again with a non-zero value in both.
// Set-auditor (spec §8, CTR-GOV-0031): the router's bit-32 ops at epoch 1 on context A's word; the new auditor's consent rides in
// `extra` (`pop` a filler of a proof's 160 bytes, `consent` a UASig filler). `AuditorConsent` is typed under the token's domain.
ROW.UASetAuditorKey = { epoch: 1, chainUid: contexts.A.chainUid };
ROW.UASetAuditorUA = { epoch: 1, chainUid: contexts.A.chainUid };
ROW.AuditorConsent = { token: CONTRACT.pqz, auditor: hex(nativeUa), epoch: 1, chainUid: contexts.A.chainUid };
// The auditor list (ABS-0003 to ABS-0006): the seven router ops of bit 32; `UAEnableAuditor` leaves the relayer and the fee recipient
// unbound (mode 0). `AuditorListConsent` is typed under the token's domain, as `AuditorConsent`.
ROW.UAEnrolAuditorUA = { chainUid: contexts.A.chainUid };
ROW.UAEnrolAuditorKey = { chainUid: contexts.A.chainUid };
ROW.UAEnableAuditor = { chainUid: contexts.A.chainUid, mode: 0 };
ROW.UADisableAuditor = { chainUid: contexts.A.chainUid };
ROW.UASetUaAuditor = { chainUid: contexts.A.chainUid };
ROW.UASetUaAuditorGroup = { chainUid: contexts.A.chainUid };
ROW.UASetGroupAuditor = { chainUid: contexts.A.chainUid };
// `keyVersion` (ABS-0006): the auditor's key version on PQZ; on Zether 0, the UA being the key (the `zether` domain's own message)
ROW.AuditorListConsent = {
  token: CONTRACT.pqz,
  auditor: hex(nativeUa),
  keyVersion: 3,
  chainUid: contexts.A.chainUid,
};
// the consent signatures (plan A7): a native and a derived signer, each over the `AuditorConsent` naming its own UA, under
// `PURPOSE_AUDITOR_CONSENT` (`UASig` for `requireAuthorized`): the native id's ECDSA over the registry's `uaAuthDigest` (context A,
// generation 1), a secp256k1 UA's over `uaMessage(0x0108, purpose, digest)`
const CONSENT_SK = secretOf("auditor-consent", SECP_N);
function consentRows(op, at) {
  const tag = ua.purposeTag("auditor-consent");
  const typed = (auditor) =>
    hashTypedData(
      OP_BUILDERS[`${op.builder}TypedData`]({ ...at, message: { ...ROW.AuditorConsent, token: at.contract, auditor } }),
    );
  const d0 = typed(hex(nativeUa));
  const h = ua.uaAuthDigest({ generation: 1, ...contexts.A }, nativeUa, tag, d0);
  const keyData = SCHEMES.secp256k1.keyData(CONSENT_SK);
  const id = ua.uaOf(0x0108, keyData);
  const d1 = typed(hex(id));
  const m = ua.uaMessage(0x0108, tag, d1);
  // closing review C3.6: a 2-of-2 `msig` of those two signers (each weight 1), over the consent naming the msig's own UA: each
  // member signs `md = memberDigest(msig, uaMessage(0x0120, purpose, digest))` under `member`, the native one over the registry's
  // `uaAuthDigest(member, md)` (context A, generation 1), the secp256k1 one over `uaMessage(0x0108, member, md)` (its record's key)
  const member = ua.purposeTag("member");
  const ms = [
    { kind: 0x0001, id: nativeUa, weight: 1 },
    { kind: 0x0108, id, weight: 1 },
  ].sort((x, y) => (hex(x.id) < hex(y.id) ? -1 : 1));
  const msigKey = ua.encodeMsig(2, ms);
  const msigUa = ua.uaOf(0x0120, msigKey);
  const d2 = typed(hex(msigUa));
  const msgM = ua.uaMessage(0x0120, tag, d2);
  const md = ua.memberDigest(msigUa, msgM);
  const sigs = ms.map((x, index) => ({
    index,
    members: [],
    sig:
      x.kind === 0x0001
        ? ecdsa(nativeSk, ua.uaAuthDigest({ generation: 1, ...contexts.A }, nativeUa, member, md))
        : SCHEMES.secp256k1.sign(CONSENT_SK, ua.uaMessage(0x0108, member, md)),
  }));
  return {
    native: { ua: hex(nativeUa), digest: hex(d0), uaAuthDigest: hex(h), signature: hex(ecdsa(nativeSk, h)) },
    derived: {
      ua: hex(id),
      kind: 0x0108,
      keyData: hex(keyData),
      digest: hex(d1),
      uaMessage: hex(m),
      signature: hex(SCHEMES.secp256k1.sign(CONSENT_SK, m)),
    },
    msig: {
      ua: hex(msigUa),
      kind: 0x0120,
      keyData: hex(msigKey),
      threshold: 2,
      members: ms.map((x, index) => ({ index, kind: x.kind, id: hex(x.id), weight: x.weight })),
      digest: hex(d2),
      uaMessage: hex(msgM),
      memberDigest: hex(md),
      uaSig: ua.uaSig({ members: sigs }),
    },
  };
}
// CLI-SGN-0088: a struct signed by an `msig` with `msig` members, one of nested.json's (it registers them, each slot accepted): the
// member message of each level, a native leaf over the registry's `UAAuth` (context A, generation 1). `PqzTaxAuth` (PTX-0042): two
// `msig` slots, the unsplit form's id at n2304-kmax4096, `bodyHash` and `proofHash` the hashes of the row's `body` and `proof`.
const MSIG_ROW = {
  UACancelNonce: { kind: "token", s: nestedNative, purpose: ua.purposeTag("metatx") },
  PqzTaxAuth: {
    kind: "pqz",
    s: nestedTwice,
    purpose: keccak_256(utf8ToBytes("scaas.ua.purpose.pqz-tax-auth.v1")),
    bytes: { body: filler("msig.PqzTaxAuth.body", 96), proof: filler("msig.PqzTaxAuth.proof", 64) },
    message: {
      opTag: hex(keccak_256(utf8ToBytes("SCAAS-PQZ-OP-TRANSFER-TAX-V1"))),
      psid: hex(keccak_256(utf8ToBytes("scaas/pqz/lnp22/mlwe-d64k36-q46l4/tax-v1"))),
      to: "0x" + "00".repeat(32),
      recipient: "0x" + "00".repeat(32),
    },
  },
};
function msigRow({ s, purpose, bytes = {}, message = {} }, op, at, base) {
  const hashes = Object.fromEntries(
    Object.entries(bytes).map(([k, b]) => [`${k}Hash`, hex(keccak_256(typeof b === "string" ? fromHex(b) : b))]),
  );
  const td = OP_BUILDERS[`${op.builder}TypedData`]({
    ...at,
    message: { ...base, from: hex(s.ua), ...message, ...hashes },
  });
  const digest = hashTypedData(td);
  const msg = ua.uaMessage(0x0120, purpose, digest);
  const md = ua.memberDigest(s.ua, msg);
  return {
    ua: hex(s.ua),
    keyData: hex(s.keyData),
    inner: s.members.filter((m) => m.kind === 0x0120).map((m) => ({ ua: hex(m.ua), keyData: hex(m.keyData) })),
    purposeTag: hex(purpose),
    message: td.message,
    ...bytes,
    digest: hex(digest),
    uaMessage: hex(msg),
    memberDigest: hex(md),
    innerDigests: innerDigests({ memberDigest: hex(md) }, s),
    uaSig: ua.uaSig({ members: s.memberList(md, digest, [0, 1], leafAuth) }),
  };
}
ROW.UASetMaxSupply = { maxSupply: 1000000000, mode: 0, fee: 0 };
ROW.UASetMaxWrapSupply = { maxWrapSupply: 500000000, mode: 0, fee: 0 };
// CTR-GOV-0038: the role-holder level, a contract only; the relayer and the fee recipient unbound at fee 0 (mode 0), as above
ROW.UASetRoleHolderLevel = { level: 2, mode: 0, fee: 0 };
// The Change of CTR-GOV-0028 in round 3zb + 3zc (O5, O6, owner 2026-11-13): every op of a role holder, `UASetWrapLimits` and the two
// cap setters name the target's chain word too, context A's
for (const n of [
  "UAMint",
  "UAMintToUA",
  "UADisableWrap",
  "UAProposeRate",
  "UACancelRate",
  "UAExecuteRate",
  "UASetMarket",
  "UASetExchangeTarget",
  "UASetListedOnly",
  "UASetFeeSplit",
  "UAFreeze",
  "UAUnfreeze",
  "UAForceTransfer",
  "UAPause",
  "UAUnpause",
  "UARecordOrder",
  "UARevokeOrder",
  "UASetTaxRate",
  "UASetTaxRecipient",
  "UASetConfTaxClass",
  "UARetireConfTaxClass",
  "UASetConfMinAmt",
  "UASetConfFeeFloors",
  "UASetConfTaxAccount",
  "UASetTaxAccountOf",
  "UASetProofStore",
  "UAOperatorTransfer",
  "UASetWrapLimits",
  "UASetWrapMember",
  "UASetAllowed",
  "UASetDenied",
  "UASetMaxSupply",
  "UASetMaxWrapSupply",
  "UASetRoleHolderLevel",
  "UAPqzPoolExclude",
  "UAZetherPoolExclude",
]) {
  ROW[n] = { ...ROW[n], chainUid: contexts.A.chainUid };
}

// ZAP-0017 (zether-pool L2 Task 17): a public deposit of 1,000 with a well-formed `LINEAGE` delivery (ML-KEM, no creator memo);
// `deliveryHash` is the delivery's (ZAP-0055), which the call takes unsigned (`extra.delivery`); `rightPair` a field element
const POOL_DELIVERY = {
  kemScheme: 1,
  kemCt: filler("delivery.kemCt", 1600),
  sealedNote: filler("delivery.sealedNote", 93),
  creatorMemo: "0x",
};
ROW.ZetherPoolDepositPublic = {
  chainUid: contexts.A.chainUid,
  denomination: 1000,
  rightPair: hex(be(0x5eedn, 32)),
  nonce: 0,
  deliveryHash: deliveryHash({
    ...POOL_DELIVERY,
    kemCt: fromHex(POOL_DELIVERY.kemCt),
    sealedNote: fromHex(POOL_DELIVERY.sealedNote),
    creatorMemo: fromHex(POOL_DELIVERY.creatorMemo),
  }),
};
const field = (f) => ({ type: f.split(" ")[0], name: f.split(" ")[1] });
// ZAP-0015 (zether-pool L2 Task 18): a hidden deposit with the same delivery; the call takes the two proofs, the Σ link and the
// delivery unsigned (`extra`), the struct signs their hashes (`sigmaHash` the ABI encoding's, ZAP-0039) and the delivery's
const POOL_HIDDEN = {
  transferProof: filler("hidden.transferProof", 160),
  sigma: fill("ZetherPoolSigma", "hidden.sigma", {
    G1: TYPED_OPS.ZetherPoolDepositHidden.types.G1,
    ZetherPoolSigma: [
      "G1 cCp",
      "G1 a1",
      "G1 a2",
      "uint256 zV",
      "uint256 zS",
      "uint256 zR0",
      "uint256 zR1",
      "Pok pok",
    ].map(field),
    Pok: ["G1 a", "uint256 zV", "uint256 zR0", "uint256 zR1"].map(field),
  }),
  depositProof: filler("hidden.depositProof", 96),
  delivery: POOL_DELIVERY,
};
ROW.ZetherPoolDepositHidden = {
  statement: { chainUid: contexts.A.chainUid, deliveryHash: ROW.ZetherPoolDepositPublic.deliveryHash },
  transferProofHash: hex(keccak_256(fromHex(POOL_HIDDEN.transferProof))),
  sigmaHash: sigmaHash(POOL_HIDDEN.sigma),
  depositProofHash: hex(keccak_256(fromHex(POOL_HIDDEN.depositProof))),
};
// ZAP-0022 (zether-pool L2 Task 20): a ragequit; the call takes the proof unsigned (`extra`), the struct signs its hash
const POOL_RAGEQUIT = { proof: filler("ragequit.proof", 1984) };
ROW.ZetherPoolRagequit = {
  statement: { chainUid: contexts.A.chainUid },
  proofHash: hex(keccak_256(fromHex(POOL_RAGEQUIT.proof))),
};
// ZAP-0026 (zether-pool L2 Task 23): an ASP root, signed by the pool's `aspUA`; `root` a field element, `seq` the first
ROW.ZetherPoolAspRoot = { chainUid: contexts.A.chainUid, root: hex(be(0xa5n, 32)), seq: 1 };
// ZPX-0003 (pool taxed payment): the taxed withdraw's context with both envelopes; its second row, `withoutEnvelopes`, has none
// (both versions and `envHash` 0)
ROW.ZetherPoolPayWithTaxCtx = {
  p: {
    chainUid: contexts.A.chainUid,
    taxRateLo: 100000,
    taxRateHi: 100000,
    kemVersionPayee: 3,
    kemVersionTax: 8,
    taxClass: 1,
  },
};

function sample(name, op) {
  const own = {};
  for (const f of op.fields) own[f.name] = fill(f.type, `${name}.${f.name}`, op.types);
  const base = op.envelope ? { ...own, ...envelope(op), from: op.ua ? hex(nativeUa) : FROM } : own;
  const row = ROW[name] ?? {};
  const merged = { ...base, ...row };
  for (const k of Object.keys(row)) {
    if (row[k] && typeof row[k] === "object" && !Array.isArray(row[k])) merged[k] = { ...base[k], ...row[k] }; // an array is the row's
  }
  return merged;
}

// A row of the UA-signed extras: a `pqzAuth` in the msig shape, a Zether owner's `ownerSig` (Schnorr, 160 B).
// Slot 0 an `msig` member with its list (spec 2026-11-02-msig-nested), slot 2 a signing member.
const PQZ_AUTH = {
  keyData: "0x",
  signature: "0x",
  members: [
    {
      index: 0,
      members: [
        { index: 0, sig: filler("pqzAuth.0.0", 65) },
        { index: 1, sig: filler("pqzAuth.0.1", 65) },
      ],
      sig: "0x",
    },
    { index: 2, members: [], sig: filler("pqzAuth.2", 65) },
  ],
};
const OWNER_SIG = { keyData: "0x", signature: filler("ownerSig", 160), members: [] };
const nativeSig = (digest) => hex(ecdsa(nativeSk, digest));

// the second auditor's payments: two files of their own, Zether's and PQZ's; `typed_ops.json` as it was
const SECOND = (name) => name.endsWith("SecondAuditor");
const SECOND_AUTH = (name) => name.endsWith("SecondAuditorAuth");

function extraOf(name, td, at) {
  // group 3g: a per-kind row (`UAPqzRollOver`) by its struct (`UARollOver`): the rollover takes no `pqzAuth`. Group 3f (T46):
  // the six PQZ entries take the verdict last, the empty one here (a PRECOMPILE token); the router's `UAPqz*Verifier` neither.
  const base = (TYPED_OPS[name]?.primary ?? name).replace(/^UA/, "");
  if (/^Pqz(Transfer|Unshield|PoolDepositHidden|PayWithTax)/.test(base))
    return { pqzAuth: PQZ_AUTH, pqzVerdict: EMPTY_PQZ_VERDICT };
  // SAU-0030: C's copy of every leg (the transfer), of the payee's alone (the taxed payment)
  if (SECOND(name))
    return { cAud2: fill(base === "ZetherTransferSecondAuditor" ? "G1[]" : "G1", `${name}.cAud2`, td.types) };
  if (base === "RollOverSigned" || base === "SetRollOverMode") return { ownerSig: OWNER_SIG };
  if (base === "PayeeFee") {
    return {
      payerSig: nativeSig(hashTypedData(uaMetaTransferTypedData({ ...at, message: td.message.payment }))),
      meta: META,
    };
  }
  if (base === "PayWithTax" || base === "PayUnderMandate") return { meta: META };
  if (base === "CreateToken" || base === "CreateDex") return { initArgs: INIT_ARGS };
  if (base === "CreateInstance") return { initCall: INIT_CALL };
  if (base === "SetAuditorKey" || base === "EnrolAuditorKey") return { pop: filler("pop", 160) };
  if (base === "ZetherPoolDepositPublic") return { delivery: POOL_DELIVERY };
  if (base === "ZetherPoolDepositHidden") return POOL_HIDDEN;
  if (base === "ZetherPoolRagequit") return POOL_RAGEQUIT;
  if (base === "SetAuditorUA" || base === "EnrolAuditorUA")
    return { consent: { keyData: "0x", signature: filler("consent", 65), members: [] } };
  return undefined;
}

const ops = {};
const second = {};
const secondPqz = {};
for (const [name, op] of Object.entries(TYPED_OPS)) {
  // a per-kind row of one struct name (group 3g: `UAPqzRollOver`) names its EIP-712 primary type
  const row = {
    ...(op.primary !== name ? { primaryType: op.primary } : {}),
    ...(RELEASE_3K.has(name) ? { release: "three-keys" } : RELEASE_3H.has(name) ? { release: "3h" } : {}),
    typeString: op.typeString,
    typehash: op.typehash,
    on: op.on,
    types: op.types,
    domains: {},
  };
  const message = sample(name, op);
  const relay =
    name === "UARelayFee"
      ? {
          token: CONTRACT.token,
          chainId: contexts.A.chainId,
          chainUid: contexts.A.chainUid,
          router: ROUTER,
          executor: EXECUTOR,
          target: TARGET,
          from: hex(nativeUa),
          amount: 25,
          batch: 7,
          nonce: 0,
          validUntil: VALID_UNTIL,
        }
      : null;
  const callData = filler("relayed.call", 100);
  for (const dn of op.domains) {
    const kind = KIND[dn];
    const at = { name: dn, contract: CONTRACT[kind], chainId: contexts.A.chainId, chainUid: contexts.A.chainUid };
    const plan = relay && buildRelayFee({ ...relay, name: dn, token: CONTRACT[kind] }).payment(callData);
    // the two auditor consents name the token they are for: each domain's message names that domain's own contract (its `message` and
    // `structHash` on the domain; the op's are the last domain's, `pqz`)
    const consent = name === "AuditorConsent" || name === "AuditorListConsent";
    const version = name === "AuditorListConsent" && kind === "zether" ? { keyVersion: 0 } : {};
    const own = consent ? { ...message, token: at.contract, ...version } : message;
    const td = plan ? plan.typedData : OP_BUILDERS[`${op.builder}TypedData`]({ ...at, message: own });
    row.message = td.message;
    row.structHash = hex(hashStruct(td.types, op.primary, td.message));
    const digest = hashTypedData(td);
    const signature = nativeSig(digest);
    const extra = extraOf(name, td, at);
    const d = {
      domain: td.domain,
      domainSeparator: hex(hashStruct(td.types, "EIP712Domain", td.domain)),
      digest: hex(digest),
      signature,
    };
    if (op.call) {
      const { abi, data } = op.call(td, signature, extra);
      Object.assign(d, { abi, selector: hex(keccak_256(utf8ToBytes(abi)).subarray(0, 4)), calldata: hex(data) });
      if (extra) d.extra = extra;
    }
    if (consent) Object.assign(d, { message: td.message, structHash: row.structHash });
    if (name === "AuditorConsent") d.consent = consentRows(op, at);
    if (name === "ZetherPoolPayWithTaxCtx") {
      const p = { ...message.p, kemVersionPayee: 0, kemVersionTax: 0 };
      const none = OP_BUILDERS[`${op.builder}TypedData`]({ ...at, message: { ...message, p, envHash: NO_ID } });
      const structHash = hex(hashStruct(none.types, op.primary, none.message));
      d.withoutEnvelopes = { message: none.message, structHash, digest: hex(hashTypedData(none)) };
    }
    if (plan)
      Object.assign(d, {
        router: ROUTER,
        relayedCall: callData,
        relayRef: plan.ref,
        lane: String(plan.lane),
        routerCalldata: hex(plan.calldata(signature)),
      });
    // CTR-GOV-0038, ZTX-0020: the same row as a relayer sends it, a non-zero unbound `relayer` and `feeRecipient` in the envelope: one digest
    if (name === "UASetRoleHolderLevel" || name === "UAZetherPayWithTax" || SECOND(name)) {
      const sent = { ...td.message, relayer: RELAYER, feeRecipient: FEE_TO };
      d.unbound = { message: sent, calldata: hex(op.call({ ...td, message: sent }, signature, extra).data) };
    }
    if (MSIG_ROW[name]?.kind === kind) d.msig = msigRow(MSIG_ROW[name], op, at, message);
    row.domains[kind] = d;
  }
  // round 3r (spec §5.6): the factory's key of the approved release, checked on the factory by FactoryAdmin.t.sol
  const domain = { UAApproveTokenRelease: "token", UAApproveDexRelease: "dex", UAApproveRelease: "class" }[name];
  if (domain) row.approvalKey = releaseApprovalKey(domain, row.message);
  (SECOND_AUTH(name) ? secondPqz : !SECOND(name) ? ops : name.startsWith("UAPqz") ? secondPqz : second)[name] = row;
}

const out = {
  note:
    "Generated by clients/clientkeys/scripts/typed-ops-vectors.mjs (src/evm.js, @noble/curves 2.4.0); never edit by hand. " +
    "typed-signing C1: one row per signed struct. `structHash` is domain-free (but `AuditorConsent`'s and `AuditorListConsent`'s, which name their token: each " +
    "of its domains carries its own `message` and `structHash`, the op's being the `pqz` domain's); `domains.<kind>` per contract kind " +
    "(`token` SCaaS MetaToken, `zether` SCaaS ZetherToken, `pqz` SCaaS PqzToken, `wallet` SCaaS MandateWallet, `account` " +
    "SCaaS SmartKeyAccount, `dex` SCaaS Dex, `gov_router` SCaaS GovernanceRouter) on context A of structures.json. `signature` is a native ECDSA over `digest` by " +
    "`key`; `calldata` is the entry with it: `UASig{signature}` (empty keyData and members) on every merged `mtx*` entry " +
    "(`UA*` rows, ua-mtx-merge CTR-MTX-30: one signed entry per operation; the address rows of merged ops are in " +
    "vectors/typed/legacy/ua-mtx-merge/), `bytes` on the address entries left (the five wraps, `SmartKeyAccount`), " +
    "`AccountSig{0, [], signature}` on the account's own entries. An unbound `relayer` / `feeRecipient` is 0 in the message, " +
    "as the contract hashes it; `UASetRoleHolderLevel`'s and `UAZetherPayWithTax`'s `unbound` is the row sent with both non-zero, under the same digest and signature. Field values not set by the generator are fillers (keccak256 of the field path), not valid " +
    "proofs or ciphertexts. `extra`: what the entry takes unsigned (`meta`: the `PayMeta` a pay entry takes last, pay-meta-tax T41; " +
    "`pqzVerdict`: the `PqzSignedVerdict` a PQZ entry takes last, after the signature, the empty one of a PRECOMPILE token, group 3f; `delivery`: the `ZetherPoolDelivery` " +
    "`mtxPoolDepositPublic` and `mtxPoolDepositHidden` take, its hash the signed `deliveryHash`, ZAP-55; `transferProof`, `sigma`, " +
    "`depositProof`: what `mtxPoolDepositHidden` takes unsigned, their hashes the signed `transferProofHash`, `sigmaHash`, " +
    "`depositProofHash`, ZAP-15; `proof`: what `mtxPoolRagequit` takes unsigned, its hash the signed `proofHash`, ZAP-22; " +
    "`mtxPoolSetAspRoot` takes no extra, ZAP-26). `ZetherPoolPayWithTaxCtx` (ZPX-3) is a context a proof is made over, with no " +
    "entry of its own; its domain's `withoutEnvelopes` is the second row, no envelope sent. " +
    "`msig` (CLI-SGN-0088): the struct signed by an `msig` of vectors/ua/nested.json, " +
    "with each level's member message. " +
    '`release: "3h"` (group 3h, pqz-proof-path spec §9.3, C9): a row of a format 3h moved (the six PQZ debits gain `ownTag`); those rows ' +
    'leave the relayer and the fee recipient unbound at fee 0 (mode 0), 0 in the message and the calldata. `release: "three-keys"` ' +
    "(spec 2026-11-13 pqz-three-keys, CTR-PQZ-38, -40, -41): `PqzTransferArgs` gains `uFrom` and the two `PqzOpening`s (the two single " +
    "transfers, fee 0 and unbound as their 3h rows), `PqzRollOver` is new (the holder's signed rollover, purpose `zether-auth`).",
  version: 1,
  context: "A",
  key: { private: hex(be(nativeSk, 32)), address: FROM, ua: hex(nativeUa) },
  ops,
};
mkdirSync(OUT, { recursive: true });
writeFileSync(join(OUT, "typed_ops.json"), JSON.stringify(out, null, 2) + "\n");
const note =
  "Generated by clients/clientkeys/scripts/typed-ops-vectors.mjs; never edit by hand. The rows of typed_ops.json's form for the two " +
  "signed payments with a second auditor (SAU-0030): same key, context and `zether` contract. `extra.cAud2`: C's copies, in the " +
  "calldata and not signed (the proof binds them): one per leg of the transfer, the payee's of the taxed payment. The relayer and the fee " +
  "recipient are unbound, 0 in the message; `unbound` is the row sent with both non-zero, under the same digest and signature. Field " +
  "values not set by the generator are fillers, not valid proofs or ciphertexts.";
writeFileSync(
  join(OUT, "typed_ops_second_auditor.json"),
  JSON.stringify({ ...out, note, ops: second }, null, 2) + "\n",
);
const notePqz =
  "Generated by clients/clientkeys/scripts/typed-ops-vectors.mjs; never edit by hand. The rows of typed_ops.json's form for the two signed PQZ " +
  "payments with a second auditor (SAU-0030): same key, context and `pqz` contract. `second` is C's named arguments, signed " +
  "whole. `PqzSecondAuditorAuth` and `PqzTaxSecondAuditorAuth` (SAU-0031) are the payer's authorizations of the two, with no entry of their own. " +
  "The relayer and the fee recipient are unbound, 0 in the message; `unbound` is the row sent with both non-zero, under the " +
  "same digest and signature. Field values not set by the generator are fillers, not valid proofs or ciphertexts.";
writeFileSync(
  join(OUT, "typed_ops_second_auditor_pqz.json"),
  JSON.stringify({ ...out, note: notePqz, ops: secondPqz }, null, 2) + "\n",
);

// CTR-PQZ-0082 (a `HASH` token): every signed PQZ operation with a proof, sent without it: `proof` empty in the message and the
// calldata, the proof's hash in the verdict beside it.
const withoutProof = {};
for (const [name, { message, domains, ...row }] of Object.entries({ ...ops, ...secondPqz })) {
  const [op, d] = [TYPED_OPS[name], domains.pqz];
  if (!op.call || !d || message.proof === undefined) continue;
  const at = {
    name: d.domain.name,
    contract: CONTRACT.pqz,
    chainId: contexts.A.chainId,
    chainUid: contexts.A.chainUid,
  };
  const td = OP_BUILDERS[`${op.builder}TypedData`]({ ...at, message: { ...message, proof: "0x" } });
  const digest = hex(hashTypedData(td));
  const signature = nativeSig(fromHex(digest));
  const pqzVerdict = {
    pqzVerdict: {
      token: at.contract,
      chainId: String(at.chainId),
      proofSystemId: hex(hash("verdict.proofSystemId")),
      statementHash: hex(hash(`${name}.statement`)),
      proofHash: hex(keccak_256(fromHex(message.proof))),
      pqzVerifierEpoch: 1,
      validUntil: String(VALID_UNTIL),
    },
    sig: { keyData: "0x", signature: filler("verdict.sig", 65), members: [] },
  };
  const extra = { ...d.extra, pqzVerdict };
  const calldata = hex(op.call(td, signature, extra).data);
  const { domain, domainSeparator, abi, selector } = d;
  const pqz = { domain, domainSeparator, digest, signature, abi, selector, calldata, extra };
  const structHash = hex(hashStruct(td.types, op.primary, td.message));
  withoutProof[name] = { ...row, message: td.message, structHash, proof: message.proof, domains: { pqz } };
}
const noteHash =
  "Generated by clients/clientkeys/scripts/typed-ops-vectors.mjs; never edit by hand. The rows of typed_ops.json and " +
  "typed_ops_second_auditor_pqz.json with a proof, as an OFFCHAIN token with pqzProofCarry HASH takes them without it (CTR-PQZ-0082): " +
  "`message.proof` is empty, which the signature binds, and `extra.pqzVerdict.pqzVerdict.proofHash` is the keccak256 of `proof`, " +
  "the other row's. Same key, context and `pqz` contract. Field values not set by the generator are fillers, not valid proofs, " +
  "verdicts or ciphertexts.";
writeFileSync(
  join(OUT, "typed_ops_pqz_hash.json"),
  JSON.stringify({ ...out, note: noteHash, ops: withoutProof }, null, 2) + "\n",
);
