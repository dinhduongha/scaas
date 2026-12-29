// UNAUDITED. UA identity layer (accounts.md §1.3–§1.6; CTR-UA-0002…0005, 0007, 0009, 0011, 0012): the kind table, ids, keyHash, purpose tags,
// ua_msg, the portable records as typed EIP-712 structs under the name + version domain (typed-signing TS-D1 … TS-D4: the
// register PoP, R_REG, KEM and PQZ key records), the registry's UAAuth digest, member digests, canonical ids, the id display and key-data
// validation. The same rules live in Solidity (src/ua/UAKinds.sol), Rust (clients/ua-rs), Python (clients/ua-py),
// Go (clients/ua-go) and C# (clients/ua-cs); smartcontracts/vectors/ua/kinds.json, structures.json and portable.json, written
// by scripts/ua-vectors.mjs and scripts/ua-portable-vectors.mjs from this file, pin all six. No signing here (UAKey and the
// signers are UA F3). The chain-bound PoP before UA-8 is in legacy/ua8/ua-pop-v1.js, the raw portable digests before the
// typed records in legacy/typed-signing/ua-portable-raw.js.
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { p256 } from "@noble/curves/nist.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { bn254 } from "@noble/curves/bn254.js";
import { bls12_381 } from "@noble/curves/bls12-381.js";
import { keccak_256, concatBytes, utf8ToBytes, fromHex, hex, word, intOf } from "./bytes.js";
import { encodeType, checksumAddress } from "./evm.js";

/** An error whose `code` every implementation and the vector files share. */
export class UAError extends Error {
  constructor(code, reason) {
    super(reason ? `${code}: ${reason}` : code);
    this.code = code;
    this.reason = reason;
  }
}
const fail = (code, reason) => {
  throw new UAError(code, reason);
};
const need = (ok, reason) => {
  if (!ok) fail("UAKeyData", reason);
};

const bytes = (v) => (v instanceof Uint8Array ? v : typeof v === "string" ? fromHex(v) : fail("UAKeyData", "type"));
const sized = (v, n, what) => {
  const b = bytes(v);
  if (b.length !== n) throw new Error(`${what} must be ${n} bytes`);
  return b;
};
const be = (b) => (b.length === 0 ? 0n : BigInt(hex(b)));
const u16 = (d, o) => (d[o] << 8) | d[o + 1];
const less = (a, b) => {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] < b[i];
  return false;
};
const tagHash = (s) => keccak_256(utf8ToBytes(s));

// [number, name, key-data lengths (empty = variable), keyHash group (null = none)]
const DERIVED = [
  [0x0100, "webauthn-p256", [96], "p256"],
  [0x0101, "p256", [64], "p256"],
  [0x0102, "ed25519", [32], "ed25519"],
  [0x0103, "bip340", [32], "secp256k1"],
  [0x0104, "schnorr-bn254", [64], "bn254-g1"],
  [0x0105, "schnorr-bls12381", [128], "bls12381-g1"],
  [0x0106, "bls12381-minsig", [256], "bls12381-g2"],
  [0x0107, "bls-bn254-minsig", [128], "bn254-g2"],
  [0x0110, "musig2-secp256k1", [], "secp256k1"],
  [0x0111, "frost-secp256k1", [], "secp256k1"],
  [0x0112, "musig2-bn254", [], "bn254-g1"],
  [0x0113, "frost-bn254", [], "bn254-g1"],
  [0x0120, "msig", [], null],
  [0x0130, "mldsa44", [1312], "mldsa44"],
  [0x0131, "mldsa65", [1952], "mldsa65"],
  [0x0132, "fndsa512", [897], "fndsa512"],
  [0x0133, "slhdsa128s", [32], "slhdsa128s"],
  [0x0141, "zether-bls12381", [128], "bls12381-g1"],
  [0x0108, "secp256k1", [64], "secp256k1"], // 2026-10-17, appended (rows keep their positions)
  [0x0134, "mldsa87", [2592], "mldsa87"], // CTR-UA-0039, 2026-11-04, appended
  [0x0135, "fndsa1024", [1793], "fndsa1024"], // CTR-UA-0040, 2026-11-04, appended
  [0x0121, "bls12381-multi", [], null], // CTR-UA-0047, 2026-11-19, appended; no keyHash (a structure, Q5)
];
// [number, name, native id lengths]
const NATIVE = [
  [0x0001, "evm-eoa", [20]],
  [0x0002, "evm-contract", [20]],
  [0x0003, "hedera-native", [20]],
  [0x0010, "solana-ed25519", [32]],
  [0x0011, "stellar-account", [32]],
  [0x0012, "soroban-contract", [32]],
  [0x0013, "aptos-account", [32]],
  [0x0014, "sui-address", [32]],
  [0x0015, "cosmos-account", [20, 32]],
  [0x0016, "ton-wallet", [32]],
  [0x0017, "near-account", [32]],
  [0x0018, "algorand-address", [32]],
  [0x0019, "icp-principal", Array.from({ length: 29 }, (_, i) => i + 1)], // NET-ICP-0005: a principal of 1 to 29 bytes
];
export const KINDS = Object.freeze([
  ...NATIVE.map(([kind, name, lengths]) => Object.freeze({ kind, name, native: true, lengths, group: null })),
  ...DERIVED.map(([kind, name, lengths, group]) => Object.freeze({ kind, name, native: false, lengths, group })),
]);
/** Schemes are not kinds (UA-6 U14): 0x0142 is the PQZ key attribute of a PQ holder; it keeps its tag and keyHash group. */
/** The PQZ key length of each parameter set (n2048-kmax1024, n2304-kmax4096, n2560-kmax16384, n2816-kmax65536; PqzSet.PK). */
export const PQZ_KEY_LENGTHS = Object.freeze([16384, 18432, 20480, 22528]);
export const SCHEMES = Object.freeze([
  Object.freeze({ kind: 0x0142, name: "pqz-mlwe", lengths: PQZ_KEY_LENGTHS, group: "pqz-mlwe" }),
]);
const BY_NUMBER = new Map(KINDS.map((k) => [k.kind, k]));
const SCHEME_BY_NUMBER = new Map(SCHEMES.map((k) => [k.kind, k]));
export const kindInfo = (kind) => BY_NUMBER.get(kind) ?? fail("UAKindUnknown", `0x${Number(kind).toString(16)}`);
const derived = (kind) => {
  if (SCHEME_BY_NUMBER.has(kind)) fail("UAKindNotDerived", SCHEME_BY_NUMBER.get(kind).name);
  const k = kindInfo(kind);
  if (k.native) fail("UAKindNotDerived", k.name);
  return k;
};
// tag / keyHash / message accept a kind or a scheme; id derivation and key-data validation accept kinds only
const tagged = (kind) => SCHEME_BY_NUMBER.get(kind) ?? derived(kind);

const singleSigning = (k) =>
  (k >= 0x0100 && k <= 0x0108) || (k >= 0x0110 && k <= 0x0113) || (k >= 0x0130 && k <= 0x0135);
export const isNativeKind = (kind) => BY_NUMBER.get(kind)?.native === true;
export const isZetherKind = (kind) => kind === 0x0141;
export const isSigningKind = (kind) => kind === 0x0120 || kind === 0x0121 || kind === 0x0141 || singleSigning(kind);
/** Kinds whose signatures have a surplus form (spec 2026-11-19-bls12381-multi §5.3): the stored paths take the minimal form. A
 *  closed set: `bls12381-multi` (0x0121) only. */
export const hasSurplusForm = (kind) => kind === 0x0121;
/** Kinds that may hold a PQZ key attribute: mldsa44, mldsa65, fndsa512, mldsa87, fndsa1024 (CTR-UA-0039 / -0040; an `msig` per
 *  `msigPqzEligible`): 0x0130–0x0135 without slhdsa128s. */
export const isPqzHolder = (kind) => kind >= 0x0130 && kind <= 0x0135 && kind !== 0x0133;
/** An `msig` whose classical members weigh less than its threshold (CTR-PQZ-0012): a member is PQ if its kind is in 0x0130–0x0135, or
 *  it is an `msig` that is PQ-eligible itself. `inner(id)` gives such a member's key data, the record's; none is `UAMemberUnknown`:
 *  the key data alone does not show it. An `inner` holding an `msig` is `UAMemberUnknown` too: two levels only. */
export function msigPqzEligible(keyData, inner) {
  const d = bytes(keyData);
  need(d.length >= 4 && d.length === 4 + 36 * u16(d, 2), "length");
  let classical = 0;
  for (let o = 4; o < d.length; o += 36) {
    const k = u16(d, o);
    // CTR-UA-0044 MM-14: at a member's own level (`inner` null) its `msig` slots are classical weight, never followed
    if (
      (k < 0x0130 || k > 0x0135) &&
      !(k === 0x0120 && inner !== null && innerPqEligible(d.subarray(o + 2, o + 34), inner))
    )
      classical += u16(d, o + 34);
  }
  return classical < u16(d, 0);
}
function innerPqEligible(id, inner) {
  const kd = inner?.(hex(id));
  if (!kd) fail("UAMemberUnknown", hex(id));
  return msigPqzEligible(kd, null);
}
/** The minimal form of a stored `msig` signature (`pop` v2, KEM record, PQZ key record; owner 2026-10-31): with T = the
 *  signing slots' total weight and N the threshold, T >= N and T − weight(i) < N for every slot (each slot necessary), i.e.
 *  T − min(weight) < N. `indexes`: the MemberSig indexes; a set that is not strictly increasing within the members is not
 *  minimal. Malformed key data is `UAKeyData`. */
export function msigSlotsMinimal(keyData, indexes) {
  const d = bytes(keyData);
  need(d.length >= 4 && d.length === 4 + 36 * u16(d, 2), "length");
  let total = 0;
  let min = Infinity;
  let last = -1;
  for (const i of indexes) {
    if (!Number.isInteger(i) || i <= last || i >= u16(d, 2)) return false;
    last = i;
    const w = u16(d, 4 + 36 * i + 34);
    total += w;
    min = Math.min(min, w);
  }
  return total >= u16(d, 0) && total - min < u16(d, 0);
}
/** The minimal rule at both levels of an `msig` signature (`pop` v2, KEM record, PQZ key record, spec 2026-11-02-msig-nested N6): the
 *  slots `[{index, members}]` of `keyData`, and each `msig` slot's own list over that member's key data, `inner(id)`. */
export function msigSigMinimal(keyData, slots, inner) {
  if (
    !msigSlotsMinimal(
      keyData,
      slots.map((s) => s.index),
    )
  )
    return false;
  const all = msigStructure(keyData).members;
  return slots.every((s) => {
    if (all[s.index].kind !== 0x0120 || !s.members?.length) return true; // a wrong list is the slot's check, not the rule's
    const kd = inner?.(all[s.index].id);
    if (!kd) fail("UAMemberUnknown", all[s.index].id);
    return msigSlotsMinimal(
      kd,
      s.members.map((x) => x.index),
    );
  });
}
/** An `msig` member too, one level down (owner 2026-11-02): a record that holds one is refused as a member by the registry. */
export const isMemberKind = (kind, hederaNative = false) =>
  singleSigning(kind) ||
  kind === 0x0120 ||
  kind === 0x0121 ||
  kind === 0x0001 ||
  kind === 0x0002 ||
  (hederaNative && kind === 0x0003);

/** Why a registration of `kind` does not belong on a registry (`registrationTargetOk`): `code` `UAVerifyOnly` (register at
 *  `kindHome`) or `UAKindNotOnLine` (`kindHome` zero: no generation of the line enables the kind); `kindHome` lower-case 0x-hex. */
export class TargetError extends UAError {
  constructor(code, kind, kindHome) {
    super(code, `kind ${kind} kindHome ${kindHome}`);
    this.kind = kind;
    this.kindHome = kindHome;
  }
}
/** CTR-UA-0065 (spec 2026-11-19-registry-verify-only-kinds §12 "Clients"): a registration of `kind` is sent to
 *  `registry` only where `kindHome` (the registry's `kindHome(kind)`, read by the caller: no RPC here) equals it. Addresses:
 *  20 bytes or hex in any case. Returns nothing; throws `TargetError`. */
export function registrationTargetOk(kind, registry, kindHome) {
  const reg = hex(sized(registry, 20, "registry"));
  const home = hex(sized(kindHome, 20, "kindHome"));
  if (/^0x0+$/.test(home)) throw new TargetError("UAKindNotOnLine", kind, home);
  if (home !== reg) throw new TargetError("UAVerifyOnly", kind, home);
}

export const kindTagString = (kind) => `scaas.ua.${tagged(kind).name}.v1`;
export const TAG = (kind) => tagHash(kindTagString(kind));
export const GROUPS = Object.freeze([
  ...new Set([...DERIVED.map(([, , , g]) => g), ...SCHEMES.map((k) => k.group)].filter(Boolean)),
]);
export const groupTagString = (group) => {
  if (!GROUPS.includes(group)) throw new Error(`unknown keyHash group ${group}`);
  return `scaas.ua.group.${group}.v1`;
};
export const GROUP = (group) => tagHash(groupTagString(group));
export const MSG_TAG = tagHash("scaas.ua.msg.v1");
export const PURPOSES = Object.freeze([
  "pop",
  "metatx",
  "metatx-cancel",
  "member",
  "zether-auth",
  "zether-owner",
  "keyop",
  "payee-fee",
  "vp",
  "vc-anchor",
  "trade",
  "kem",
  "pqz-key",
  "membership",
  "msig-update",
  "pqz-verdict",
  "auditor-consent",
  "zether-pool",
]); // set-auditor (CTR-PQZ-0043): the PQZ auditor's consent, `UAKinds.PURPOSE_AUDITOR_CONSENT`; zether-pool L2 Task 17 (§5):
// the Zether pool's signatures, `UAKinds.PURPOSE_ZETHER_POOL`
/** `keccak256("scaas.ua.purpose.<p>.v<version>")`; every purpose has v1, `pop` also v2 (the portable PoP, UA-8 P1). */
export const purposeTagString = (p, version = 1) => {
  if (!PURPOSES.includes(p) || !(version === 1 || (version === 2 && p === "pop")))
    fail("UAPurposeUnknown", `${p} v${version}`);
  return `scaas.ua.purpose.${p}.v${version}`;
};
export const purposeTag = (p, version = 1) => tagHash(purposeTagString(p, version));
/** The chain-bound PoP's purpose before UA-8 (legacy/ua8); the registry accepts only `POP_V2_TAG`. */
export const POP_TAG = purposeTag("pop");
export const POP_V2_TAG = purposeTag("pop", 2);
export const KEM_TAG = purposeTag("kem");
/** The off-chain purpose of a sealed container's sender signature (MD-10, ua-rs-sign spec §6.3): never in `PURPOSES`, never in a
 *  contract list; `UAKey.signUA` refuses it, only the container builder (seal.js) signs under it. */
export const SEAL_TAG = tagHash("scaas.ua.purpose.seal.v1");
/** A PQZ key attached after `register` (`setPqzKey`, ruling A1-I1): its purpose. */
export const PQZ_KEY_TAG = purposeTag("pqz-key");
/** What a PQZ verifier UA signs a `PqzVerdict` under (group 3f, PQZ verifier mode spec §5.1; `UAKinds.PURPOSE_PQZ_VERDICT`): a
 *  native verifier over `uaAuthDigest`, a derived one over `uaMessage`. In `PURPOSES` since ua-rs-sign's T20b sync with 3f, so
 *  the purpose rows of vectors/ua/kinds.json, which every `ua-*` binding reads, carry it. */
export const PQZ_VERDICT_TAG = purposeTag("pqz-verdict");
/** A scoped PQZ key's record (`setPqzScopedKey`, CTR-UA-0043, K3-0003): its purpose (`UAKinds.PURPOSE_PQZ_SCOPED_KEY`). Not in `PURPOSES`
 *  (the kinds.json purpose table): a portable record purpose only. */
export const PQZ_SCOPED_KEY_TAG = tagHash("scaas.ua.purpose.pqz-scoped-key.v1");
/** A payment KEM record or a published payment request (`setPaymentKemKey`, `setPaymentRequest`, ZAP-0054 / PQP-0080): its purpose
 *  (`UAKinds.PURPOSE_PAYMENT_KEM`). Not in `PURPOSES` (the kinds.json purpose table): a portable record purpose only. */
export const PAYMENT_KEM_TAG = tagHash("scaas.ua.purpose.payment-kem.v1");
/** The portable record purposes a single key signs for the registry's `verifyPop` (`UARegistryCoreLib._portablePurpose`): `pop` v2,
 *  `kem`, `pqz-key`, `pqz-scoped-key`, `payment-kem`; `pqchat` joins with its round (PLANNED). One list (T21 L03, as ua-rs
 *  `portable_record_purposes`): the signer's role (`pop`, the BLS PoP domain) and the purpose check read it. */
export const PORTABLE_RECORD_TAGS = Object.freeze([
  POP_V2_TAG,
  KEM_TAG,
  PQZ_KEY_TAG,
  PQZ_SCOPED_KEY_TAG,
  PAYMENT_KEM_TAG,
]);
/** CTR-UA-0046: the namespace word of an app's portable purpose (`UAKinds.APP_PURPOSE_NS`); never a purpose itself. */
export const APP_PURPOSE_NS = tagHash("scaas.ua.purpose.app.v1");
/** CTR-UA-0046: app `appId`'s portable purpose `keccak256(abi.encode(APP_PURPOSE_NS, appId))` (`UAKinds.appPurpose`), the purpose the
 *  registry's `requirePortableApp` derives; `appId` 0 is refused there and here (`UAUnauthorized`). */
export const appPurpose = (appId) => {
  const id = sized(appId, 32, "appId");
  if (id.every((b) => b === 0)) fail("UAUnauthorized", "appId 0 (requirePortableApp)");
  return keccak_256(concatBytes(APP_PURPOSE_NS, id));
};
/** A derived `msig` member's acceptance of its slot (`acceptMembership`, CTR-UA-0037): its purpose. */
export const MEMBERSHIP_TAG = purposeTag("membership");
/** An `msig`'s structure update (`updateMsig`, CTR-UA-0044): its purpose. Not a `requirePortable` purpose. */
export const MSIG_UPDATE_TAG = purposeTag("msig-update");
/** The KEM scheme byte, `kemPk[0]` (CTR-UA-0032): 1 = ML-KEM-1024 + X25519 (X-Wing order), `kemPk = 0x01 ‖ ek (1,568 B) ‖
 *  X25519 pk (32 B)`; 2 = ML-KEM-1024 + HQC + X25519, reserved (after FIPS 207), refused today (`UAKemScheme`). */
export const KEM_SCHEME = Object.freeze({ mlkem1024X25519: 1, mlkem1024HqcX25519: 2 });
/** The length of a scheme-1 `kemPk`, its scheme byte included: the only KEM key the registry stores today (UA-8 P7). */
export const KEM_PK_LENGTH = 1601;
/** `p = 2^255 − 19`. */
export const P25519 = 2n ** 255n - 19n;
/** The canonical X25519 values of small order (0, 1, the two of order 8, p − 1): an all-zero output in kem.rs. */
export const SMALL_ORDER_X25519 = Object.freeze([
  0n,
  1n,
  325606250916557431795983626356110631294008115727848805560023387167927233504n,
  39382357235489614581723060781553021112529911719440698176882885853963445705823n,
  P25519 - 1n,
]);
/** FIPS 203 §7.2 modulus check: `ByteEncode12(ByteDecode12(ek[0:1536])) == ek[0:1536]`, i.e. every coefficient < q. */
export function ekModulusOk(ek) {
  if (!(ek instanceof Uint8Array) || ek.length !== 1568) return false;
  for (let i = 0; i < 1536; i += 3) {
    if ((ek[i] | ((ek[i + 1] & 15) << 8)) >= 3329 || ((ek[i + 1] >> 4) | (ek[i + 2] << 4)) >= 3329) return false;
  }
  return true;
}
/** The public admission check of a scheme-1 `kemPk` (CTR-UA-0079), the same in the contracts, `ua-rs` and here: scheme byte 1,
 *  1,601 B, every 12-bit coefficient of `ek` below 3,329 (FIPS 203 §7.2); `pk_X` canonical (bit 255 clear, below p) and of none
 *  of the five small orders. `null` when admitted, else the reason. A rule on bytes: it does not make an admitted key the only
 *  one its secret opens (R15). */
export function kemAdmission(kemPk) {
  const pk = bytes(kemPk);
  if (pk[0] !== 1) return "wrong scheme byte";
  if (pk.length !== KEM_PK_LENGTH) return "wrong length";
  if (!ekModulusOk(pk.subarray(1, 1569))) return "modulus check";
  const u = pk.subarray(1569).reduceRight((a, b) => (a << 8n) | BigInt(b), 0n);
  if (u >> 255n) return "pkX bit 255";
  if (u >= P25519) return "pkX not below p";
  return SMALL_ORDER_X25519.includes(u) ? "pkX small order" : null;
}
/** The `kemPk` length of an enabled scheme, 0 = unknown or reserved. */
export const kemPkLength = (scheme) => (scheme === KEM_SCHEME.mlkem1024X25519 ? KEM_PK_LENGTH : 0);
/** Who checked a part of a record (UA-8 P11.3); `relayer` comes with the relayer id. */
export const CHECKED = Object.freeze({ none: 0, chain: 1, relayer: 2 });
export const DOMAIN_TYPEHASH = tagHash(
  "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)",
);
export const UAAUTH_TYPEHASH = tagHash("UAAuth(bytes32 ua,bytes32 purpose,bytes32 digest)");
export const NAME_HASH = tagHash("SCaaS UARegistry");

/** `keccak256(TAG(kind) ‖ keyData)`; no validation (use `deriveUA`). */
export const uaOf = (kind, keyData) => {
  derived(kind); // a scheme (0x0142) or a native kind has no derived id
  return keccak_256(concatBytes(TAG(kind), bytes(keyData)));
};
export const inNativeSpace = (id) =>
  sized(id, 32, "id")
    .subarray(0, 12)
    .every((b) => b === 0);

/** Validate, derive, refuse an id whose top 96 bits are zero (CTR-UA-0003). */
export function deriveUA(kind, keyData, { hederaNative = false } = {}) {
  validateKeyData(kind, keyData, { hederaNative });
  const ua = uaOf(kind, keyData);
  if (inNativeSpace(ua)) fail("UAIdInNativeSpace", hex(ua));
  return ua;
}

/** A native id, left-padded to 32 bytes; `icp-principal` (NET-ICP-0005) `u8 n ‖ 0x00 × (31 − n) ‖ principal`, the empty
 *  principal (by its length) and the anonymous one (`0x04`) refused. */
export function nativeId(kind, raw) {
  const k = kindInfo(kind);
  if (!k.native) fail("UAKindNotNative", k.name);
  const b = bytes(raw);
  need(k.lengths.includes(b.length), "length");
  const id = concatBytes(new Uint8Array(32 - b.length), b);
  if (kind === 0x0019) {
    need(!(b.length === 1 && b[0] === 0x04), "anonymous principal");
    id[0] = b.length;
  }
  return id;
}

/** `keccak256(GROUP(g) ‖ canonical pubkey)`, null for structures. Call on validated key data. */
export function keyHashOf(kind, keyData) {
  const k = tagged(kind);
  if (!k.group) return null;
  const d = bytes(keyData);
  const [lo, hi] = {
    0x0100: [0, 32],
    0x0101: [0, 32],
    0x0108: [0, 32],
    0x0110: [1, 33],
    0x0111: [1, 33],
    0x0112: [0, 64],
    0x0113: [0, 64],
  }[kind] ?? [0, d.length];
  need(d.length >= hi, "length");
  return keccak_256(concatBytes(GROUP(k.group), d.subarray(lo, hi)));
}

export const uaMessage = (kind, purpose, digest) =>
  keccak_256(concatBytes(MSG_TAG, TAG(kind), sized(purpose, 32, "purposeTag"), sized(digest, 32, "digest")));
export const chainKeyHash = (chainId) => tagHash(`evm:${BigInt(chainId).toString(10)}`);
const addressWord = (a) => concatBytes(new Uint8Array(12), sized(a, 20, "registry"));

const Z32 = new Uint8Array(32);
const present = (v) => v !== undefined && v !== null && bytes(v).length > 0;
const orEmpty = (v) => (v === undefined || v === null ? new Uint8Array(0) : bytes(v));

/** `keyHash(0x0142, pqzKey)`; a key of no parameter set's length is `UAKeyData`. */
export function pqzKeyHashOf(pqzKey) {
  const k = orEmpty(pqzKey);
  if (!PQZ_KEY_LENGTHS.includes(k.length)) fail("UAKeyData", `PQZ key length ${k.length}`);
  return keyHashOf(0x0142, k);
}
const EMPTY_PROOF_HASH = hex(keccak_256(new Uint8Array(0)));
/** The proof hash from the proof bytes or the hash alone (absent = omitted, zero-length or all-zero); a hash of another
 *  length, both given and different, and `keccak256("")` (an empty proof is no proof: ruling A6-m) are `UAPqzPopHash`. */
function proofHashOf(pqzPop, pqzPopHash) {
  const proofHash = present(pqzPop) ? keccak_256(bytes(pqzPop)) : null;
  let givenHash = present(pqzPopHash) ? bytes(pqzPopHash) : null;
  if (givenHash && givenHash.length !== 32) fail("UAPqzPopHash", `pqzPopHash of ${givenHash.length} bytes`);
  if (givenHash && givenHash.every((b) => b === 0)) givenHash = null;
  if (proofHash && givenHash && hex(proofHash) !== hex(givenHash))
    fail("UAPqzPopHash", "pqzPop does not hash to pqzPopHash");
  const h = proofHash ?? givenHash ?? Z32;
  if (hex(h) === EMPTY_PROOF_HASH) fail("UAPqzPopHash", "the hash of an empty proof");
  return h;
}

// --- the portable records, typed (typed-signing TS-D1 … TS-D4; owner 2026-10-31 decisions 2, 4, 8) ---

/** The portable EIP-712 domain: name and version only, no chainId / verifyingContract / salt (the records register a UA
 *  on every chain, CTR-UA-0007). */
export const PORTABLE_DOMAIN = Object.freeze({ name: "SCaaS UA Portable", version: "1" });
const field = (name, type) => Object.freeze({ name, type });
/** The portable structs (EIP-712 `types`); `kind` is `uint16` (the name is looked up in the kind table), no string field. */
export const PORTABLE_TYPES = Object.freeze({
  EIP712Domain: Object.freeze([field("name", "string"), field("version", "string")]),
  UAKemRecord: Object.freeze([
    field("ua", "bytes32"),
    field("version", "uint64"),
    field("scheme", "uint8"),
    field("kemPkHash", "bytes32"),
  ]),
  UAPortableRecord: Object.freeze([
    field("ua", "bytes32"),
    field("kind", "uint16"),
    field("pqzKeyHash", "bytes32"),
    field("kem", "UAKemRecord"),
  ]),
  UARegistration: Object.freeze([field("record", "UAPortableRecord"), field("pqzPopHash", "bytes32")]),
  UAPqzKey: Object.freeze([field("ua", "bytes32"), field("pqzKeyHash", "bytes32")]),
  UAPqzKeyRecord: Object.freeze([field("key", "UAPqzKey"), field("pqzPopHash", "bytes32")]),
  // group 3g (KV-1): a PQZ key version v ≥ 1 and the UA's consent to it; version 0 keeps `UAPqzKey` / `UAPqzKeyRecord`
  UAPqzKeyVersion: Object.freeze([field("ua", "bytes32"), field("version", "uint64"), field("pqzKeyHash", "bytes32")]),
  UAPqzKeyVersionRecord: Object.freeze([field("key", "UAPqzKeyVersion"), field("pqzPopHash", "bytes32")]),
  UAMembership: Object.freeze([field("ua", "bytes32"), field("member", "bytes32")]),
  // CTR-UA-0044 (TODO 3ze): an `msig`'s structure update on one registry (`chainUid`, `registry`), version = stored + 1
  UAMsigUpdate: Object.freeze([
    field("ua", "bytes32"),
    field("chainUid", "bytes32"),
    field("registry", "address"),
    field("version", "uint64"),
    field("threshold", "uint16"),
    field("members", "UAMsigMember[]"),
    field("enabled", "uint256"),
    field("validUntilBlock", "uint64"),
  ]),
  UAMsigMember: Object.freeze([field("kind", "uint16"), field("id", "bytes32"), field("weight", "uint16")]),
});
/** `keccak256(encodeType(T))` per struct (primary type, then the referenced types sorted by name). */
export const PORTABLE_TYPEHASH = Object.freeze(
  Object.fromEntries(Object.keys(PORTABLE_TYPES).map((t) => [t, tagHash(encodeType(PORTABLE_TYPES, t))])),
);
const TH = PORTABLE_TYPEHASH;
const DS_P = keccak_256(concatBytes(TH.EIP712Domain, tagHash(PORTABLE_DOMAIN.name), tagHash(PORTABLE_DOMAIN.version)));
/** `DS_P = 0x9a2c…4ca1`: `hashStruct(EIP712Domain{name: "SCaaS UA Portable", version: "1"})`. */
export const portableDomainSeparator = () => DS_P.slice();
/** `keccak256(0x1901 ‖ DS_P ‖ structHash)`: what `eth_signTypedData_v4` returns for a portable record. */
const typed = (structHash) => keccak_256(concatBytes(Uint8Array.of(0x19, 0x01), DS_P, structHash));
const h32 = (v, what) => hex(sized(v, 32, what));
const u16w = (kind) => {
  const k = Number(kind);
  if (!Number.isInteger(k) || k < 0 || k > 0xffff) throw new Error("kind must be a uint16");
  return k;
};
const num = (v) => (v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v.toString(10));

/** The KEM record's struct (`UAKemRecord` message): `{ ua, version, scheme: kemPk[0], kemPkHash: keccak256(kemPk) }` over
 *  the whole scheme-1 key (UA-8 P7, CTR-UA-0032: version 0 … 2^64 − 1, version 0 = the key given at `register`, owner
 *  2026-10-31; empty `UAKemKeyLength`, a scheme not enabled (0 included) `UAKemScheme`, another length `UAKemKeyLength`, a key that fails
 *  `kemAdmission` `UAKemCheck`). No key (version 0, absent key) is the zero record `{ ua, 0, 0, 0 }` (TS-D2): a present record has `scheme ≠ 0`. */
export function kemRecordStruct({ ua, version = 0, kemPk }) {
  const u = h32(ua, "ua");
  if (!present(kemPk) && Number(version ?? 0) === 0) return { ua: u, version: 0, scheme: 0, kemPkHash: hex(Z32) };
  let v;
  try {
    v = BigInt(version);
  } catch {
    fail("UAKemVersion", String(version));
  }
  if (v < 0n || v >= 1n << 64n) fail("UAKemVersion", String(version));
  const pk = orEmpty(kemPk);
  if (pk.length === 0) fail("UAKemKeyLength", "0");
  const n = kemPkLength(pk[0]);
  if (n === 0) fail("UAKemScheme", String(pk[0]));
  if (pk.length !== n) fail("UAKemKeyLength", String(pk.length));
  const why = kemAdmission(pk);
  if (why) fail("UAKemCheck", why);
  return { ua: u, version: num(v), scheme: pk[0], kemPkHash: hex(keccak_256(pk)) };
}
const kemHash = (k) =>
  keccak_256(concatBytes(TH.UAKemRecord, fromHex(k.ua), word(k.version), word(k.scheme), fromHex(k.kemPkHash)));
/** `hashStruct(UAKemRecord)`: the `kem` word of a `UAPortableRecord`; the zero record when there is none. */
export const kemRecordHash = (record) => kemHash(kemRecordStruct(record));
/** The typed `UAKemRecord` digest `setKemKey` signs (versions ≥ 1: version 0 is the `register` key, `UAKemVersion` here). */
export function kemRecordDigest({ ua, version, kemPk }) {
  if (Number(version ?? 0) === 0) fail("UAKemVersion", String(version));
  return typed(kemRecordHash({ ua, version, kemPk }));
}
/** What the UA signs for a KEM record: `uaMessage(kind, PURPOSE_KEM, kemRecordDigest(ua, version, kemPk))`; an `msig`'s
 *  derived members sign `memberDigest(ua, ·)` of it under `member`, a native member the typed digest itself. */
export const kemRecordMessage = (kind, record) => {
  if (!isKemHolder(kind)) fail("UAKemHolder", `0x${Number(kind).toString(16).padStart(4, "0")} may not hold a KEM key`);
  return uaMessage(kind, KEM_TAG, kemRecordDigest(record));
};

/** The `UAPortableRecord` message: `{ ua, kind, pqzKeyHash, kem }`, `kem` a `kemRecordStruct`. */
export const portableRecordStruct = ({ ua, kind, pqzKeyHash = Z32, kem }) => ({
  ua: h32(ua, "ua"),
  kind: u16w(kind),
  pqzKeyHash: h32(pqzKeyHash, "pqzKeyHash"),
  kem,
});
const recordHash = ({ ua, kind, pqzKeyHash = Z32, kemRecordHash: kh }) =>
  keccak_256(
    concatBytes(
      TH.UAPortableRecord,
      sized(ua, 32, "ua"),
      word(u16w(kind)),
      sized(pqzKeyHash, 32, "pqzKeyHash"),
      kh === undefined ? kemRecordHash({ ua }) : sized(kh, 32, "kemRecordHash"),
    ),
  );
/** The typed `UAPortableRecord` digest over its words (`kemRecordHash` = `hashStruct(UAKemRecord)`, default the zero record):
 *  what R_REG proves over at `register` / the first `storePqzPop`. */
export const portableRecordDigest = (words) => typed(recordHash(words));
/** The typed `UARegistration{record, pqzPopHash}` digest: what the signer's `pop` signs under `uaMessage(kind, POP_V2, ·)`. */
export const registrationDigest = ({ pqzPopHash = Z32, ...words }) =>
  typed(keccak_256(concatBytes(TH.UARegistration, recordHash(words), sized(pqzPopHash, 32, "pqzPopHash"))));
const pqzKeyHash_ = ({ ua, pqzKeyHash }) =>
  keccak_256(concatBytes(TH.UAPqzKey, sized(ua, 32, "ua"), sized(pqzKeyHash, 32, "pqzKeyHash")));
/** The typed `UAPqzKey{ua, pqzKeyHash}` digest: what a later PQZ key's R_REG proves over (no proof hash: no cycle). */
export const pqzKeyDigest = (key) => typed(pqzKeyHash_(key));
/** The typed `UAPqzKeyRecord{UAPqzKey{ua, pqzKeyHash}, pqzPopHash}` digest: what `setPqzKey`'s signature signs. */
export const pqzKeyRecordDigest = ({ ua, pqzKeyHash, pqzPopHash }) =>
  typed(
    keccak_256(concatBytes(TH.UAPqzKeyRecord, pqzKeyHash_({ ua, pqzKeyHash }), sized(pqzPopHash, 32, "pqzPopHash"))),
  );

const u64 = (v, what) => {
  let n;
  try {
    n = BigInt(v);
  } catch {
    fail("UAPqzKeyVersion", `${what}: ${v}`);
  }
  if (n < 0n || n >= 1n << 64n) fail("UAPqzKeyVersion", `${what}: ${v}`);
  return n;
};
const pqzKeyVersionHash_ = ({ ua, version, pqzKeyHash }) =>
  keccak_256(
    concatBytes(
      TH.UAPqzKeyVersion,
      sized(ua, 32, "ua"),
      word(u64(version, "version")),
      sized(pqzKeyHash, 32, "pqzKeyHash"),
    ),
  );
/** Group 3g: the typed `UAPqzKeyVersion{ua, version, pqzKeyHash}` digest, what version v ≥ 1's R_REG proves over. */
export const pqzKeyVersionDigest = (key) => typed(pqzKeyVersionHash_(key));
/** Group 3g: the typed `UAPqzKeyVersionRecord{UAPqzKeyVersion{ua, version, pqzKeyHash}, pqzPopHash}` digest, what the UA signs
 *  for version v ≥ 1 (`setPqzKey(ua, version, …)`). */
export const pqzKeyVersionRecordDigest = ({ ua, version, pqzKeyHash, pqzPopHash }) =>
  typed(
    keccak_256(
      concatBytes(
        TH.UAPqzKeyVersionRecord,
        pqzKeyVersionHash_({ ua, version, pqzKeyHash }),
        sized(pqzPopHash, 32, "pqzPopHash"),
      ),
    ),
  );

/** The exact JSON a wallet signs with `eth_signTypedData_v4` for a portable record: `{ domain: { name, version }, types:
 *  { EIP712Domain, <primaryType>, <referenced types> }, primaryType, message }`; its `hashTypedData` is the record's digest. */
export function portableTypedData(primaryType, message) {
  if (primaryType === "EIP712Domain" || !PORTABLE_TYPES[primaryType])
    throw new Error(`not a portable struct: ${primaryType}`);
  const types = { EIP712Domain: PORTABLE_TYPES.EIP712Domain.map((f) => ({ ...f })) };
  const walk = (t) => {
    types[t] = PORTABLE_TYPES[t].map((f) => ({ ...f }));
    for (const f of PORTABLE_TYPES[t]) {
      const e = f.type.replace(/\[\]$/, ""); // an array of structs references its element type
      if (PORTABLE_TYPES[e] && !types[e]) walk(e);
    }
  };
  walk(primaryType);
  return { domain: { ...PORTABLE_DOMAIN }, types, primaryType, message };
}

/** A PQZ key holder (UA-6 U3, UA-8 P7): mldsa44, mldsa65, fndsa512, mldsa87, fndsa1024, or an `msig` whose `keyData` is PQ-eligible (`inner`: see
 *  `msigPqzEligible`). */
export const isKeyHolder = (kind, keyData, inner) =>
  isPqzHolder(kind) || (kind === 0x0120 && present(keyData) && msigPqzEligible(keyData, inner));
const holds = isKeyHolder;
/** A KEM key holder (CTR-UA-0032; owner 2026-11-05, MD-11 (c), T66a): the single PQ kinds mldsa44, mldsa65, fndsa512, mldsa87, fndsa1024
 *  only. An `msig` holds no KEM key (`UAKemHolder`, as the registry): a sender seals to each accepted member's own key. */
export const isKemHolder = (kind) => isPqzHolder(kind);

/**
 * The portable PoP of a registration (UA-8 P1, P2; typed-signing TS-D3): `{ pqzKeyHash, pqzPopHash, kemRecordHash,
 * portableRecordDigest, registrationDigest, message, typedData }`, `typedData` the `UARegistration{UAPortableRecord{ua, kind,
 * pqzKeyHash, kem}, pqzPopHash}` JSON (`eth_signTypedData_v4`), `registrationDigest = hashTypedData(typedData)`, `message =
 * uaMessage(kind, POP_V2, registrationDigest)` (every kind signs it; an `msig` also returns `memberDigest = memberDigest(ua,
 * message)`, what each derived member signs under `member`; a native member signs `registrationDigest` itself, TS-D4). The
 * attributes: `pqzKey` with its proof `pqzPop` (or only its hash `pqzPopHash`), and the initial KEM key `kemPk` (its record is
 * always version 0, owner 2026-10-31; no version input); absent = omitted / empty. Only holders may carry them (`UAPqzHolder`: an `msig` needs
 * `keyData` to show it is PQ-eligible; `UAKemHolder`: a single PQ kind only, CTR-UA-0032, never an `msig`); a PQZ key always comes with its proof
 * hash and only with it (`UAPqzPopHash`).
 */
export function holderPopMessage(kind, { ua, keyData, pqzKey, pqzPop, pqzPopHash, kemPk, inner } = {}) {
  const hasPqz = present(pqzKey);
  const hasKem = present(kemPk);
  const k = `0x${Number(kind).toString(16).padStart(4, "0")}`;
  if (hasPqz && !holds(kind, keyData, inner)) fail("UAPqzHolder", `${k} may not hold a PQZ key`);
  if (hasKem && !isKemHolder(kind)) fail("UAKemHolder", `${k} may not hold a KEM key`);
  const popHash = proofHashOf(pqzPop, pqzPopHash);
  if (hasPqz !== (popHash !== Z32))
    fail("UAPqzPopHash", hasPqz ? "a PQZ key needs its proof hash" : "a proof hash without a PQZ key");
  const pqzKeyHash = hasPqz ? pqzKeyHashOf(pqzKey) : Z32;
  const kem = kemRecordStruct({ ua, version: 0, kemPk });
  const kh = kemHash(kem);
  const words = { ua, kind, pqzKeyHash, kemRecordHash: kh };
  const registration = registrationDigest({ ...words, pqzPopHash: popHash });
  const message = uaMessage(kind, POP_V2_TAG, registration);
  const typedData = portableTypedData("UARegistration", {
    record: portableRecordStruct({ ua, kind, pqzKeyHash, kem }),
    pqzPopHash: hex(popHash),
  });
  return {
    pqzKeyHash,
    pqzPopHash: popHash,
    kemRecordHash: kh,
    portableRecordDigest: portableRecordDigest(words),
    registrationDigest: registration,
    message,
    typedData,
    ...(kind === 0x0120 ? { memberDigest: memberDigest(ua, message) } : {}),
  };
}

/** The registry's `_attrs` in its order over given attributes (ua-rs `registration_attrs`), no digest helper's defaults: the typed
 *  registration digest. `attrs`: `{ pqzKey, pqzPopHash, kemPk }` or `{ pqzKey, pqzPopHash, kem, kemPkHash }`, the KEM key version 0
 *  in whole or by its hash (a hash commit has no key bytes to check: `kem` is its scheme alone). */
export function registrationAttrsDigest(kind, { ua, keyData, attrs: a, pqzPop, inner }) {
  const commit = present(a.kemPkHash) && !bytes(a.kemPkHash).every((b) => b === 0);
  const pqz = present(a.pqzKey);
  const kemPk = commit ? null : a.kem ? kemPkOf(a.kem) : orEmpty(a.kemPk);
  if (pqz && !holds(kind, keyData, inner)) fail("UAPqzHolder", String(kind));
  if ((commit || kemPk.length !== 0) && !isKemHolder(kind)) fail("UAKemHolder", String(kind));
  const popHash = a.pqzPopHash === undefined ? Z32 : sized(a.pqzPopHash, 32, "pqzPopHash");
  if (
    pqz === popHash.every((b) => b === 0) ||
    hex(popHash) === EMPTY_PROOF_HASH ||
    (present(pqzPop) && hex(keccak_256(bytes(pqzPop))) !== hex(popHash))
  )
    fail("UAPqzPopHash", "attrs");
  const pqzKeyHash = pqz ? pqzKeyHashOf(a.pqzKey) : Z32;
  let kem = null;
  if (commit) {
    const f = a.kem ?? { scheme: 0, mlkemEk: "0x", x25519: Z32 };
    if (present(a.kemPk) || bytes(f.mlkemEk).length !== 0 || hex(sized(f.x25519, 32, "x25519")) !== ZW)
      fail("UAKemKeyLength", "key bytes next to the hash");
    if (f.scheme !== KEM_SCHEME.mlkem1024X25519) fail("UAKemScheme", String(f.scheme));
    kem = { ua: h32(ua, "ua"), version: 0, scheme: f.scheme, kemPkHash: h32(a.kemPkHash, "kemPkHash") };
  } else {
    kem = kemRecordStruct({ ua, version: 0, kemPk });
  }
  return registrationDigest({ ua, kind, pqzKeyHash, kemRecordHash: kemHash(kem), pqzPopHash: popHash });
}

/** The message `R_REG` proves over: `uaMessage(0x0142, POP_V2, portableRecordDigest(ua, kind, keyHash(0x0142, pqzKey),
 *  kemRecordHash))`, `kind` the registering kind (the record of the registration, TS-D3), the KEM record version 0. */
export function pqzRegMessage({ ua, kind, pqzKey, kemPk }) {
  if (kind === undefined || kind === null) throw new Error("pqzRegMessage needs the registering kind");
  return uaMessage(
    0x0142,
    POP_V2_TAG,
    portableRecordDigest({
      ua,
      kind,
      pqzKeyHash: pqzKeyHashOf(pqzKey),
      kemRecordHash: kemRecordHash({ ua, version: 0, kemPk }),
    }),
  );
}

/**
 * The PQZ key record of `setPqzKey(ua, pqzKey, pqzPopHash, sig)` (ruling A1-I1): signed, portable, write-once, accepted only
 * by a registration without a PQZ key (a PQZ key is set once per chain; a client gives a UA one PQZ key, ever).
 * `{ pqzKeyHash, pqzPopHash, pqzKeyDigest, recordDigest, message, pqzRegMessage, typedData }` (+ `memberDigest` for an msig),
 * `recordDigest` = the typed `UAPqzKeyRecord` digest = `hashTypedData(typedData)`, `message = uaMessage(kind, PURPOSE_PQZ_KEY,
 * recordDigest)`, `pqzRegMessage = uaMessage(0x0142, PURPOSE_PQZ_KEY, pqzKeyDigest)` (the typed `UAPqzKey`). The holder rules
 * of `holderPopMessage` (`UAPqzHolder`); the key and its proof hash are both required.
 */
export function pqzKeyRecordMessage(kind, { ua, keyData, pqzKey, pqzPop, pqzPopHash, inner } = {}) {
  if (!holds(kind, keyData, inner))
    fail("UAPqzHolder", `0x${Number(kind).toString(16).padStart(4, "0")} may not hold a PQZ key`);
  const pqzKeyHash = pqzKeyHashOf(pqzKey);
  const popHash = proofHashOf(pqzPop, pqzPopHash);
  if (popHash === Z32) fail("UAPqzPopHash", "a PQZ key needs its proof hash");
  const keyDigest = pqzKeyDigest({ ua, pqzKeyHash });
  const recordDigest = pqzKeyRecordDigest({ ua, pqzKeyHash, pqzPopHash: popHash });
  const message = uaMessage(kind, PQZ_KEY_TAG, recordDigest);
  const typedData = portableTypedData("UAPqzKeyRecord", {
    key: { ua: h32(ua, "ua"), pqzKeyHash: hex(pqzKeyHash) },
    pqzPopHash: hex(popHash),
  });
  return {
    pqzKeyHash,
    pqzPopHash: popHash,
    pqzKeyDigest: keyDigest,
    recordDigest,
    message,
    pqzRegMessage: uaMessage(0x0142, PQZ_KEY_TAG, keyDigest),
    typedData,
    ...(kind === 0x0120 ? { memberDigest: memberDigest(ua, message) } : {}),
  };
}

/**
 * Group 3g (CTR-UA-0041 draft, KV-1): PQZ key version `version` ≥ 1 of `setPqzKey(ua, version, pqzKey, pqzPopHash, sig)`.
 * `stored`: the UA's stored versions as `{ version, pqzKeyHash }` (the chain's `pqzKeyAt` / `UAPqzKeyAdded`), read first:
 * version 0 is refused here (`UAPqzKeySet` once stored: R2, a new key gets a new version; version 0 is `pqzKeyRecordMessage`),
 * a version other than `latest + 1` (`UAPqzKeyVersion`), a key equal to a stored version's (`UAKeyInUse`: the wallet never signs
 * one, the chain refuses it at storage). Returns `{ pqzKeyHash, pqzPopHash, versionDigest, recordDigest, message, pqzRegMessage,
 * typedData }` (+ `memberDigest` for an msig): `message = uaMessage(kind, PURPOSE_PQZ_KEY, recordDigest)`, `pqzRegMessage =
 * uaMessage(0x0142, PURPOSE_PQZ_KEY, versionDigest)`.
 */
export function pqzKeyVersionRecordMessage(kind, { stored = [], ...record } = {}) {
  if (!holds(kind, record.keyData, record.inner))
    fail("UAPqzHolder", `0x${Number(kind).toString(16).padStart(4, "0")} may not hold a PQZ key`);
  const v = u64(record.version, "version");
  if (v === 0n) fail("UAPqzKeySet", "version 0 is write-once: a new key gets a new version");
  const versions = stored.map((r) => u64(r.version, "stored version"));
  if (!versions.includes(0n) || v !== versions.reduce((m, x) => (x > m ? x : m), 0n) + 1n)
    fail("UAPqzKeyVersion", String(v));
  const pqzKeyHash = pqzKeyHashOf(record.pqzKey);
  if (stored.some((r) => hex(sized(r.pqzKeyHash, 32, "pqzKeyHash")) === hex(pqzKeyHash)))
    fail("UAKeyInUse", "a stored version holds this key");
  return pqzKeyVersionRecordOf(kind, record);
}

/** `pqzKeyVersionRecordMessage` without the chain's state (no sequence, no marker): what `ua-verify.js` re-checks of a stored row. */
export function pqzKeyVersionRecordOf(kind, { ua, keyData, version, pqzKey, pqzPop, pqzPopHash, inner } = {}) {
  if (!holds(kind, keyData, inner))
    fail("UAPqzHolder", `0x${Number(kind).toString(16).padStart(4, "0")} may not hold a PQZ key`);
  const v = u64(version, "version");
  if (v === 0n) fail("UAPqzKeySet", "version 0 is write-once: a new key gets a new version");
  const pqzKeyHash = pqzKeyHashOf(pqzKey);
  const popHash = proofHashOf(pqzPop, pqzPopHash);
  if (popHash === Z32) fail("UAPqzPopHash", "a PQZ key needs its proof hash");
  const versionDigest = pqzKeyVersionDigest({ ua, version: v, pqzKeyHash });
  const recordDigest = pqzKeyVersionRecordDigest({ ua, version: v, pqzKeyHash, pqzPopHash: popHash });
  const message = uaMessage(kind, PQZ_KEY_TAG, recordDigest);
  const typedData = portableTypedData("UAPqzKeyVersionRecord", {
    key: { ua: h32(ua, "ua"), version: v.toString(), pqzKeyHash: hex(pqzKeyHash) },
    pqzPopHash: hex(popHash),
  });
  return {
    pqzKeyHash,
    pqzPopHash: popHash,
    versionDigest,
    recordDigest,
    message,
    pqzRegMessage: uaMessage(0x0142, PQZ_KEY_TAG, versionDigest),
    typedData,
    ...(kind === 0x0120 ? { memberDigest: memberDigest(ua, message) } : {}),
  };
}

/** KV-7 (R3, F-2): a UA's version is pending on a chain when its latest stored version has this build's PQZ key length and is not
 *  yet eligible (its proof bytes are missing): the on-chain sign of an imminent rotation. A latest version of another set's length
 *  is not pending: it never becomes current here. `latest`: the key byte length and eligibility of `pqzKeyAt(ua, pqzKeyLatest(ua))`. */
export const pqzKeyPending = (latest, pkLength) => latest.length === pkLength && !latest.eligible;

/** CTR-UA-0029's selection with KV-7's filter: never a UA with a pending version as a decoy; UAs without a `UAPqzKeyCurrent` in the
 *  look-back window come first. `candidates`: `{ ua, latest: { length, eligible }, rotatedRecently }`. */
export const pqzDecoyCandidates = (candidates, pkLength) => {
  const open = candidates.filter((c) => !pqzKeyPending(c.latest, pkLength));
  return [...open.filter((c) => !c.rotatedRecently), ...open.filter((c) => c.rotatedRecently)];
};

/** F-14: the key of a vault entry or backup of a PQZ key, `(ua, version, pqzKeyHash)`, so two keys at one number (a rule broken
 *  across chains) never overwrite each other. */
export const pqzVaultKey = ({ ua, version, pqzKeyHash }) =>
  `${h32(ua, "ua")}/${u64(version, "version")}/${hex(sized(pqzKeyHash, 32, "pqzKeyHash"))}`;

/** The typed `UAMembership{ua, member}` digest: what `member` signs to accept its slot in the `msig` `ua` (CTR-UA-0037). */
export const membershipDigest = ({ ua, member }) =>
  typed(keccak_256(concatBytes(TH.UAMembership, sized(ua, 32, "ua"), sized(member, 32, "member"))));

/**
 * What a member of the `msig` `ua` signs to accept its place (`acceptMembership(ua, MemberSig{index, [], sig})`, CTR-UA-0037):
 * `{ digest, message, memberDigest, typedData }`. A native member signs `digest` = `hashTypedData(typedData)` itself or answers
 * ERC-1271 over it (no UAAuth); a derived member signs `memberDigest` = `memberDigest(ua, message)` under `member`,
 * `message = uaMessage(MSIG, PURPOSE_MEMBERSHIP, digest)`. Portable: the same signature on every registry, no nonce. An `msig` member
 * accepts by a threshold of its own accepted slots, `MemberSig{index, members, ""}`: each signs `digest` or `innerDigest(member, memberDigest)`.
 */
export function membershipMessage({ ua, member }) {
  const digest = membershipDigest({ ua, member });
  const message = uaMessage(0x0120, MEMBERSHIP_TAG, digest);
  const typedData = portableTypedData("UAMembership", { ua: h32(ua, "ua"), member: h32(member, "member") });
  return { digest, message, memberDigest: memberDigest(ua, message), typedData };
}

/**
 * What a quorum of the **stored** structure of the `msig` `ua` on one registry signs to change it (`updateMsig`, CTR-UA-0044):
 * typed(`UAMsigUpdate{ua, chainUid, registry, version, threshold, members, enabled, validUntilBlock}`), `members` every slot of the
 * target (disabled ones included; stored slots keep `kind` and `id`), `enabled` bit i = slot i, `version` the stored one + 1.
 * `{ digest, message, memberDigest, typedData, args }`: a native member signs `digest` itself (or ERC-1271 over it), a derived
 * member `memberDigest` under `member`, `message = uaMessage(MSIG, PURPOSE_MSIG_UPDATE, digest)`; `args` the named JSON of
 * `updateMsig` without `sigs`. One registry per signature: sign it again for every `(chainUid, registry)` that holds the `msig`.
 */
export function msigUpdateMessage({ ua, chainUid, registry, version, threshold, members, enabled, validUntilBlock }) {
  const v = u64(version, "version");
  const until = u64(validUntilBlock, "validUntilBlock");
  const t = u16w(threshold);
  const en = BigInt(enabled);
  if (en < 0n || en >= 1n << 256n) throw new Error("enabled must be a uint256");
  if (members.length > 256) throw new Error("at most 256 slots");
  const m = members.map((x) => ({ kind: u16w(x.kind), id: h32(x.id, "id"), weight: u16w(x.weight) }));
  const mh = m.map((x) => keccak_256(concatBytes(TH.UAMsigMember, word(x.kind), fromHex(x.id), word(x.weight))));
  const sh = keccak_256(
    concatBytes(
      TH.UAMsigUpdate,
      sized(ua, 32, "ua"),
      sized(chainUid, 32, "chainUid"),
      addressWord(registry),
      word(v),
      word(t),
      keccak_256(concatBytes(...mh)),
      word(en),
      word(until),
    ),
  );
  const digest = typed(sh);
  const message = uaMessage(0x0120, MSIG_UPDATE_TAG, digest);
  const msg = {
    ua: h32(ua, "ua"),
    chainUid: h32(chainUid, "chainUid"),
    registry: checksumAddress(hex(sized(registry, 20, "registry"))),
    version: num(v),
    threshold: t,
    members: m,
    enabled: en.toString(10),
    validUntilBlock: num(until),
  };
  const args = {
    ua: msg.ua,
    version: num(v),
    structure: { threshold: t, members: m },
    enabled: msg.enabled,
    validUntilBlock: num(until),
    chainUid: msg.chainUid,
  };
  return {
    digest,
    message,
    memberDigest: memberDigest(ua, message),
    typedData: portableTypedData("UAMsigUpdate", msg),
    args,
  };
}

/** The first four portable purposes (POP_V2, KEM, PQZ_KEY, MEMBERSHIP). Under these, and under every tag of
 *  `PORTABLE_RECORD_TAGS` (`PQZ_SCOPED_KEY_TAG` and `PAYMENT_KEM_TAG` among them: ZAP-0054's payment KEM record and payment
 *  request) and under `MSIG_UPDATE_TAG`, a code-less native msig member signs the record's typed digest itself
 *  (`eth_signTypedData_v4`, 65-byte r ‖ s ‖ v, low-s, v 27 / 28; a contract member answers ERC-1271
 *  `isValidSignature(typedDigest, sig)`; TS-D4); every other purpose stays UAAuth (CTR-MTX-0014). `false` here alone does
 *  not mean UAAuth: ask `PORTABLE_RECORD_TAGS` too. */
export const isPortablePurpose = (tag) =>
  [POP_V2_TAG, KEM_TAG, PQZ_KEY_TAG, MEMBERSHIP_TAG].some((t) => hex(t) === hex(sized(tag, 32, "purposeTag")));

export function uaAuthDomainSeparator({ generation, chainId, registry, chainUid }) {
  if (!Number.isInteger(generation) || generation < 1) throw new Error("generation must be a positive integer");
  return keccak_256(
    concatBytes(
      DOMAIN_TYPEHASH,
      NAME_HASH,
      tagHash(String(generation)),
      word(chainId),
      addressWord(registry),
      sized(chainUid, 32, "chainUid"),
    ),
  );
}

/** EIP-712 digest of `UAAuth(ua, purpose, digest)` under the registry's domain: what native signers sign. */
export function uaAuthDigest(domain, ua, purpose, digest) {
  const s = keccak_256(
    concatBytes(UAAUTH_TYPEHASH, sized(ua, 32, "ua"), sized(purpose, 32, "purposeTag"), sized(digest, 32, "digest")),
  );
  return keccak_256(concatBytes(Uint8Array.of(0x19, 0x01), uaAuthDomainSeparator(domain), s));
}

export const memberDigest = (structureUa, uaMsg) =>
  keccak_256(concatBytes(sized(structureUa, 32, "structureUa"), sized(uaMsg, 32, "uaMsg")));
/** `md_I = memberDigest(I, uaMessage(MSIG, member, md_U))`: what the members of the inner `msig` `inner` sign for its slot in an outer whose
 *  `member_digest` is `md`, purpose `member` whatever the outer's. */
export const innerDigest = (inner, md) =>
  memberDigest(inner, uaMessage(0x0120, tagHash("scaas.ua.purpose.member.v1"), md));

/** Lower-case hex; a 32-byte id with the top 96 bits zero is written as its 20-byte native id (CTR-UA-0003). */
export function canonicalId(text) {
  const m = /^0x([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/.exec(String(text));
  if (!m) fail("UAIdFormat", String(text));
  const h = m[1].toLowerCase();
  return h.length === 64 && h.startsWith("0".repeat(24)) ? `0x${h.slice(24)}` : `0x${h}`;
}

/** How a client shows a `bytes32` id before the user signs (ua-mtx-merge spec §6, MD-9): an id in the native space (top 96
 *  bits zero, CTR-UA-0003) is its EIP-55 address, as the contract reads it; any other id is derived and shown only as its URN
 *  `urn:scaas:ua:v1:<kind name>:<hex32>` (NET-ALL-0021), for which the caller gives the id's kind from its registry record
 *  (`kind` 0 = none known: refused, never shown as an address). `id` is `0x` + 64 hex digits. Lives here, not in evm.js:
 *  evm.js cannot import this module (ua.js runs encodeType at load). smartcontracts/vectors/ua/id_display.json pins it. */
export function idDisplay(id, kind = 0) {
  const m = /^0x([0-9a-fA-F]{64})$/.exec(typeof id === "string" ? id : "");
  if (!m) fail("UAIdFormat", String(id));
  const h = m[1].toLowerCase();
  if (h.startsWith("0".repeat(24))) return { kind: "native", address: checksumAddress(h.slice(24)) };
  const k = kindInfo(kind);
  if (k.native) fail("UAKindNotDerived", k.name);
  return { kind: "derived", urn: `urn:scaas:ua:v1:${k.name}:${h}` };
}

/** CTR-UA-0074 (ua-rs `version_tag`): the tag a new signature of an `msig` at `version` carries (`UASig.signature`, an `msig` member
 *  slot's `MemberSig.sig`): empty at 0, else 8 bytes big-endian. */
export const versionTag = (version) => {
  const v = BigInt(version ?? 0);
  return v === 0n ? new Uint8Array(0) : fromHex(`0x${v.toString(16).padStart(16, "0")}`);
};
export function encodeMsig(threshold, members) {
  const out = new Uint8Array(4 + 36 * members.length);
  const put16 = (o, v) => {
    out[o] = (v >> 8) & 0xff;
    out[o + 1] = v & 0xff;
  };
  put16(0, threshold);
  put16(2, members.length);
  members.forEach(({ kind, id, weight }, i) => {
    const o = 4 + 36 * i;
    put16(o, kind);
    out.set(sized(id, 32, "member id"), o + 2);
    put16(o + 34, weight);
  });
  return out;
}

// --- the registry's explicit arguments (typed-signing R1: TS-D10 … TS-D12; owner KEM rulings 2026-10-31) ---

const ZW = hex(Z32);
/** `KemKey{scheme, mlkemEk, x25519}` (TS-D11) of an assembled `kemPk = scheme ‖ ek ‖ x25519`; absent = the empty key; a
 *  malformed key is refused as the registry does (`kemRecordStruct`: `UAKemScheme`, `UAKemKeyLength`, `UAKemCheck`). */
export function kemKeyOf(kemPk) {
  const pk = orEmpty(kemPk);
  if (pk.length === 0) return { scheme: 0, mlkemEk: "0x", x25519: ZW };
  kemRecordStruct({ ua: Z32, kemPk: pk });
  return { scheme: pk[0], mlkemEk: hex(pk.subarray(1, pk.length - 32)), x25519: hex(pk.subarray(pk.length - 32)) };
}
/** `scheme ‖ mlkemEk ‖ x25519`, empty for the empty key (what the registry stores and hashes). */
export function kemPkOf({ scheme, mlkemEk, x25519 }) {
  if (Number(scheme) === 0 && bytes(mlkemEk).length === 0 && hex(sized(x25519, 32, "x25519")) === ZW)
    return new Uint8Array(0);
  return concatBytes(Uint8Array.of(Number(scheme)), bytes(mlkemEk), sized(x25519, 32, "x25519"));
}
/** CTR-UA-0009 key data as its typed `MsigStructure{threshold, members: MsigMember{kind, id, weight}[]}` (TS-D10). */
export function msigStructure(keyData) {
  const d = bytes(keyData);
  need(d.length >= 4 && d.length === 4 + 36 * u16(d, 2), "length");
  return {
    threshold: u16(d, 0),
    members: Array.from({ length: u16(d, 2) }, (_, i) => {
      const o = 4 + 36 * i;
      return { kind: u16(d, o), id: hex(d.subarray(o + 2, o + 34)), weight: u16(d, o + 34) };
    }),
  };
}
/** typed-signing R1b (TS-D13): the typed key of packed key data — `webauthn-p256` `WebAuthnKey{x, y, rpIdHash}`; MuSig2
 *  `MuSig2Key{aggKey, memberKeys}`; FROST `FrostKey{groupKey, threshold, members: FrostMember{commitments, r, z}[]}` (points
 *  of 33 B on secp256k1, 64 B on bn254); null for any other kind. The registry assembles the same bytes (same id). */
export function typedKey(kind, keyData) {
  const k = Number(kind);
  const d = bytes(keyData);
  const at = (o, n) => hex(d.subarray(o, o + n));
  if (k === 0x0100) {
    need(d.length === 96, "length");
    return { x: at(0, 32), y: at(32, 32), rpIdHash: at(64, 32) };
  }
  if (k === 0x0121) {
    // bls12381-multi: { aggKey, threshold, members: [{ key, weight }] } (spec 2026-11-19 §2)
    need(d.length >= 260 && d.length === 260 + 258 * u16(d, 258), "length");
    return {
      aggKey: at(0, 256),
      threshold: u16(d, 256),
      members: Array.from({ length: u16(d, 258) }, (_, i) => ({
        key: at(260 + 258 * i, 256),
        weight: u16(d, 260 + 258 * i + 256),
      })),
    };
  }
  const s = k === 0x0110 || k === 0x0111 ? 33 : k === 0x0112 || k === 0x0113 ? 64 : 0;
  if (s === 0) return null;
  if (k === 0x0110 || k === 0x0112) {
    need(d.length >= s + 2 && d.length === s + 2 + u16(d, s) * s, "length");
    return { aggKey: at(0, s), memberKeys: Array.from({ length: u16(d, s) }, (_, i) => at(s + 2 + i * s, s)) };
  }
  need(d.length >= s + 4, "length");
  const [t, n] = [u16(d, s), u16(d, s + 2)];
  const per = (t + 1) * s + 32;
  need(d.length === s + 4 + n * per, "length");
  return {
    groupKey: at(0, s),
    threshold: t,
    members: Array.from({ length: n }, (_, i) => {
      const o = s + 4 + i * per;
      return {
        commitments: Array.from({ length: t }, (_, j) => at(o + j * s, s)),
        r: at(o + t * s, s),
        z: at(o + (t + 1) * s, 32),
      };
    }),
  };
}
const TYPED_ENTRY = {
  0x0100: "registerWebAuthn",
  0x0110: "registerMuSig2",
  0x0112: "registerMuSig2",
  0x0111: "registerFrost",
  0x0113: "registerFrost",
  0x0121: "registerBlsMulti",
};
const innerSigJson = ({ index, sig }) => ({ index: Number(index), sig: hex(bytes(sig)) });
const memberSigJson = ({ index, members = [], sig }) => ({
  index: Number(index),
  members: members.map(innerSigJson),
  sig: hex(orEmpty(sig)),
});
/** A `UASig{keyData, signature, members}` (TS-D12): native — `signature`; a derived single key — `keyData` (empty for the stored
 *  kinds) + `signature`; an msig — `members`, each `{index, members: [], sig}` for a signing member, `{index, members: [{index, sig}],
 *  sig: empty}` for an `msig` member; a portable record's signature never has `keyData`. */
export const uaSig = ({ keyData, signature, members = [] } = {}) => ({
  keyData: hex(orEmpty(keyData)),
  signature: hex(orEmpty(signature)),
  members: members.map(memberSigJson),
});

/** The largest calldata whose EIP-7976 floor (15,000 + 64 per byte) fits the EIP-7825 transaction cap 2^24: 261,909 B. */
export const REGISTER_CALLDATA_LIMIT = Math.floor(((1 << 24) - 15_000) / 64);
const pad32 = (n) => Math.ceil(n / 32) * 32;
const tailLen = (b) => 32 + pad32(bytes(b).length); // a `bytes` tail: length word + padded data
const kemKeyLen = (k) => 96 + tailLen(k.mlkemEk);
const innerSigsLen = (m) => 32 + m.reduce((n, x) => n + 32 + 64 + tailLen(x.sig), 0);
const memberSigsLen = (m) => 32 + m.reduce((n, x) => n + 32 + 96 + innerSigsLen(x.members) + tailLen(x.sig), 0);
const uaSigLen = (s) => 96 + tailLen(s.keyData) + tailLen(s.signature) + memberSigsLen(s.members);
// ZAP-0054 (Task 25c): `paymentKems` (`UAPaymentKemAttr[]`): per entry an offset, four heads, the kem and sig tails
const paymentKemsLen = (es) => 32 + (es ?? []).reduce((n, e) => n + 32 + 128 + kemKeyLen(e.kem) + uaSigLen(e.sig), 0);
const attrsLen = (a) => 160 + tailLen(a.pqzKey) + kemKeyLen(a.kem) + paymentKemsLen(a.paymentKems);
const bytesArrLen = (xs) => 32 + xs.reduce((n, x) => n + 32 + tailLen(x), 0); // a `bytes[]` tail
const muSig2Len = (k) => 64 + tailLen(k.aggKey) + bytesArrLen(k.memberKeys);
const frostLen = (k) =>
  96 +
  tailLen(k.groupKey) +
  32 +
  k.members.reduce((n, m) => n + 32 + 96 + bytesArrLen(m.commitments) + tailLen(m.r), 0);
/** The ABI calldata length of a `register` / `registerMsig` / `registerWebAuthn` / `registerMuSig2` / `registerFrost` /
 *  `setKemKey` call from its typed arguments (selector included). */
export function registryCalldataLength(entry, a) {
  if (entry === "register")
    return 4 + 160 + tailLen(a.keyData) + attrsLen(a.attrs) + tailLen(a.pop) + tailLen(a.pqzPop);
  const rest = () => attrsLen(a.attrs) + tailLen(a.pop) + tailLen(a.pqzPop);
  if (entry === "registerWebAuthn") return 4 + 192 + rest();
  if (entry === "registerMuSig2") return 4 + 160 + muSig2Len(a.key) + rest();
  if (entry === "registerFrost") return 4 + 160 + frostLen(a.key) + rest();
  // registerBlsMulti(key, attrs, pop, pqzPop): heads 128; key (aggKey, threshold, members) 96 + aggKey + members (offset, key, weight, key bytes)
  if (entry === "registerBlsMulti") return 4 + 128 + 96 + 288 + 32 + 384 * a.key.members.length + rest();
  if (entry === "registerMsig") {
    return (
      4 +
      128 +
      (64 + 32 + 96 * a.structure.members.length) +
      attrsLen(a.attrs) +
      memberSigsLen(a.pop) +
      tailLen(a.pqzPop)
    );
  }
  if (entry === "setKemKey") return 4 + 128 + kemKeyLen(a.kem) + uaSigLen(a.sig);
  throw new Error(`no calldata length for ${entry}`);
}

/**
 * The typed arguments of the registration (TS-D10 … TS-D13): `{ entry, args, kemFill }`, `args` the named JSON of
 * `register(kind, keyData, attrs, pop, pqzPop)`, `registerMsig(structure, attrs, pop, pqzPop)`, `registerWebAuthn(key, attrs,
 * pop, pqzPop)` (`webauthn-p256`) or `registerMuSig2` / `registerFrost(kind, key, attrs, pop, pqzPop)` (`typedKey`) with
 * `attrs = { pqzKey, pqzPopHash, kem: KemKey, kemPkHash, paymentKems: [] }`. The KEM key is version 0 (owner 2026-10-31) in one of two forms:
 * the full key (`kem`, `kemPkHash` 0) or, only when the full call would not fit one transaction (`registryCalldataLength` over
 * `REGISTER_CALLDATA_LIMIT`; X0: PQZH n2560-kmax16384 with a PQZ key) or when `kemCommit: true`, the hash commit (`kem` =
 * `{scheme, '0x', 0}`, `kemPkHash = keccak256(kemPk)`); then `kemFill` is the second call, `setKemKey(ua, 0, kem, UASig())` (no
 * signature: the pop signed the same `UAKemRecord{ua, 0, scheme, kemPkHash}`; anyone may send it). `kemCommit: false` forces the
 * full key. `pop`: the signer's signature bytes, or for an msig the member signatures `[{index, members, sig}]` (empty: none).
 * `pqzPopHash` defaults to `keccak256(pqzPop)` with a PQZ key. `inner`: an `msig` member's key data by id (`msigPqzEligible`).
 */
export function registrationArgs({ kind, keyData, pqzKey, pqzPopHash, pqzPop, kemPk, pop, kemCommit, inner } = {}) {
  const k = Number(kind);
  const hasPqz = present(pqzKey);
  if (present(kemPk) && !isKemHolder(k))
    fail("UAKemHolder", `0x${k.toString(16).padStart(4, "0")} may not hold a KEM key`);
  const attrs = {
    pqzKey: hex(orEmpty(pqzKey)),
    pqzPopHash: hex(hasPqz || present(pqzPopHash) ? proofHashOf(pqzPop, pqzPopHash) : Z32),
    kem: kemKeyOf(kemPk),
    kemPkHash: ZW,
    paymentKems: [], // ZAP-0054 (Task 25c): the payment KEM entries at registration; none built here (their path is L3)
  };
  const msig = k === 0x0120;
  // every stored msig signature is minimal (owner 2026-10-31): the registry refuses any other set, so it is never built
  if (msig && pop?.length && !msigSigMinimal(keyData, pop, inner))
    throw new UAError("UAPoP", "msig pop slots not minimal");
  const entry = msig ? "registerMsig" : (TYPED_ENTRY[k] ?? "register");
  const common = { attrs, pqzPop: hex(orEmpty(pqzPop)) };
  const args = msig
    ? { structure: msigStructure(keyData), ...common, pop: (pop ?? []).map(memberSigJson) }
    : entry === "registerWebAuthn" || entry === "registerBlsMulti"
      ? { key: typedKey(k, keyData), ...common, pop: hex(orEmpty(pop)) }
      : entry !== "register"
        ? { kind: k, key: typedKey(k, keyData), ...common, pop: hex(orEmpty(pop)) }
        : { kind: k, keyData: hex(bytes(keyData)), ...common, pop: hex(orEmpty(pop)) };
  const full = orEmpty(kemPk); // well-formed or absent: `kemKeyOf` refused the rest before a form is chosen
  const commit = full.length !== 0 && (kemCommit ?? registryCalldataLength(entry, args) > REGISTER_CALLDATA_LIMIT);
  if (!commit) return { entry, args, kemFill: null };
  const ua = uaOf(k, keyData);
  args.attrs = { ...attrs, kem: { scheme: full[0], mlkemEk: "0x", x25519: ZW }, kemPkHash: hex(keccak_256(full)) };
  return { entry, args, kemFill: { ua: hex(ua), version: 0, kem: attrs.kem, sig: uaSig() } };
}

/**
 * The sponsored registration blob (scaas-sdk spec §7.1, R16): what a receiver's app passes out of band (a QR code, a message) for
 * a sender to submit and pay for. Public data only, named fields: `{ v: 1, ua, kind, args, kem }`, `args` the registration's
 * named arguments as `registrationArgs` gives them with `entry` first (the PoP among them: it binds no caller, CTR-UA-0007), `kem`
 * the KEM key of version 0 (`{ version: 0, kemPk }`) when `args.attrs.kemPkHash` commits to it (the hash-commit form: the sender
 * adds `setKemKey(ua, 0, kem, UASig())`), else null.
 */
export function registrationBlob({ kind, keyData, pqzKey, pqzPopHash, pqzPop, kemPk, pop, kemCommit, inner } = {}) {
  const r = registrationArgs({ kind, keyData, pqzKey, pqzPopHash, pqzPop, kemPk, pop, kemCommit, inner });
  const ua = hex(uaOf(Number(kind), keyData));
  // ZAP-0054 (Task 25c): the blob (`v: 1`) omits `paymentKems`; a copier takes the entries from `paymentKemAt`
  const { paymentKems: _, ...attrs } = r.args.attrs;
  return {
    v: 1,
    ua,
    kind: Number(kind),
    args: { entry: r.entry, ...r.args, attrs },
    kem: r.kemFill ? { version: 0, kemPk: hex(bytes(kemPk)) } : null,
  };
}

/**
 * The repair of a front-run hash commit (PRV M1, owner 2026-11-01, option (a); CTR-UA-0007): both forms of a KEM key sign the
 * same record, so anyone can land the commit form of a full `register`. After `register`, or on `UAAlreadyRegistered`, the
 * client reads `registrationOf(ua).attrs.kemPkHash` and `kemKeyAt(ua, 0).kem` (`stored`) and sends what this returns:
 * `setKemKey(ua, 0, kem, UASig())` when the commit is unfilled, equal to `registrationArgs(…, kemCommit: true).kemFill`; else null.
 */
export function kemRepair({ ua, kemPkHash, stored, kemPk }) {
  if (hex(sized(kemPkHash, 32, "kemPkHash")) === ZW || kemPkOf(stored).length !== 0) return null;
  const record = kemRecordStruct({ ua, version: 1, kemPk }); // a fill needs a key: version 0 alone has a no-key record
  return { ua: record.ua, version: 0, kem: kemKeyOf(kemPk), sig: uaSig() };
}

// --- the ML-DSA expanded-key cache (CTR-UA-0023, NODE-JOB-0029; owner 2026-11-15) ---

/** ML-DSA kind -> [FIPS 204 public key length, cache part count] (`PqUA.mldsaParts`: mldsa44 1, mldsa65 2, mldsa87 3). */
const MLDSA_CACHE = new Map([
  [0x0130, [1312, 1]],
  [0x0131, [1952, 2]],
  [0x0134, [2592, 3]],
]);
const CACHE_SELECTOR = keccak_256(utf8ToBytes("cacheExpandedKey(uint16,bytes,uint256)")).subarray(0, 4);

/** The cache part count of `kind`: 1 / 2 / 3 for mldsa44 / mldsa65 / mldsa87, 0 for every other kind (no cache). */
// T21 L65: the kind and the part read strictly (`Number(null)` is 0, `Number('')` too): a malformed one is refused
const cacheInt = (v, what) => {
  try {
    return Number(intOf(v, what));
  } catch (e) {
    return fail("UAKeyCache", e.message);
  }
};
export const mldsaCacheParts = (kind) => MLDSA_CACHE.get(cacheInt(kind, "kind"))?.[1] ?? 0;

/**
 * One cache part transaction: `cacheExpandedKey(kind, pk, part)` on the registry, a plain call (no signature; the subject or
 * anyone sends it), as `{ entry, args, data }`: the named fields of the node's `call` job and the calldata for a subject that
 * sends it itself. Refuses what the registry refuses, by its error names: `UAKeyCache` (a kind with no cache, a part past the
 * last), `UAKeyData` (a key of the wrong length). Only on a registry without the ML-DSA precompile (the deploy JSON's
 * `mldsa<x>_path` = `cache`); with a precompile the registry refuses it (`UAKeyCache`). UNAUDITED.
 */
export function cacheExpandedKeyCall(kind, pk, part) {
  const k = cacheInt(kind, "kind");
  const c = MLDSA_CACHE.get(k) ?? fail("UAKeyCache", `0x${k.toString(16).padStart(4, "0")} has no expanded-key cache`);
  const key = bytes(pk);
  if (key.length !== c[0])
    fail("UAKeyData", `${key.length} bytes, kind 0x${k.toString(16).padStart(4, "0")} takes ${c[0]}`);
  const n = cacheInt(part, "part");
  if (!Number.isInteger(n) || n < 0 || n >= c[1])
    fail("UAKeyCache", `part ${part}: kind 0x${k.toString(16).padStart(4, "0")} has ${c[1]} part(s)`);
  const data = concatBytes(
    CACHE_SELECTOR,
    word(k),
    word(96),
    word(n),
    word(key.length),
    key,
    new Uint8Array(pad32(key.length) - key.length),
  );
  return { entry: "cacheExpandedKey", args: { kind: k, pk: hex(key), part: String(n) }, data: hex(data) };
}

/** Every cache part transaction of `pk`, in part order (`cacheExpandedKeyCall` for parts 0 … count − 1). */
export function mldsaCacheCalls(kind, pk) {
  const n = mldsaCacheParts(kind);
  if (n === 0) fail("UAKeyCache", `0x${Number(kind).toString(16).padStart(4, "0")} has no expanded-key cache`);
  return Array.from({ length: n }, (_, part) => cacheExpandedKeyCall(kind, pk, part));
}

/**
 * The cache-then-register order (CTR-UA-0023 MD-3, NODE-JOB-0029) on a registry without the ML-DSA precompile: every cache part
 * of an ML-DSA key, then the registration (`registrationArgs(input)`), then its `kemFill` if any; for any other kind the
 * registration alone. Each item is `{ entry, args }` (a part also carries `data`), sent in this order, each after the last
 * landed: `register` reverts `UAKeyNotCached(ua)` while a part is missing.
 */
export function cacheThenRegister(input = {}) {
  const reg = registrationArgs(input);
  const parts = mldsaCacheParts(input.kind) ? mldsaCacheCalls(input.kind, input.keyData) : [];
  const fill = reg.kemFill ? [{ entry: "setKemKey", args: reg.kemFill }] : [];
  return [...parts, { entry: reg.entry, args: reg.args }, ...fill];
}

// --- key-data validation (§1.6 "Validation at registration") ---

const SECP_P = secp256k1.Point.Fp.ORDER;
const SECP_N = secp256k1.Point.Fn.ORDER;
const P256_P = p256.Point.Fp.ORDER;
const ED_P = 2n ** 255n - 19n;
const BN_P = bn254.fields.Fp.ORDER;
const BN_R = bn254.fields.Fr.ORDER;
const BLS_P = bls12_381.fields.Fp.ORDER;

/** Runs a noble constructor / validity check; any throw is "not a valid point". */
const point = (f) => {
  try {
    return f();
  } catch {
    return fail("UAKeyData", "curve");
  }
};

function secpCompressed(b) {
  need(b[0] === 2 || b[0] === 3, "prefix");
  need(be(b.subarray(1, 33)) < SECP_P, "range");
  point(() => secp256k1.Point.fromBytes(b));
}

function secpPoint(xy) {
  need(be(xy.subarray(0, 32)) < SECP_P && be(xy.subarray(32, 64)) < SECP_P, "range");
  point(() => secp256k1.Point.fromBytes(concatBytes(Uint8Array.of(4), xy)));
}

function p256Point(xy) {
  need(be(xy.subarray(0, 32)) < P256_P && be(xy.subarray(32, 64)) < P256_P, "range");
  point(() => p256.Point.fromBytes(concatBytes(Uint8Array.of(4), xy)));
}

function ed25519Key(b) {
  need((be(Uint8Array.from(b).reverse()) & ((1n << 255n) - 1n)) < ED_P, "range");
  const P = point(() => ed25519.Point.fromBytes(b, false));
  need(!(P.toAffine().x === 0n && b[31] & 0x80), "sign");
  need(!P.isSmallOrder(), "small-order");
}

function bnG1(b) {
  const x = be(b.subarray(0, 32));
  const y = be(b.subarray(32, 64));
  need(x < BN_P && y < BN_P, "range");
  need(x !== 0n || y !== 0n, "identity");
  point(() => bn254.G1.Point.fromAffine({ x, y }).assertValidity());
}

function bnG2(b) {
  const [xi, xr, yi, yr] = [0, 1, 2, 3].map((i) => be(b.subarray(32 * i, 32 * i + 32)));
  need(
    [xi, xr, yi, yr].every((v) => v < BN_P),
    "range",
  );
  need(
    [xi, xr, yi, yr].some((v) => v !== 0n),
    "identity",
  );
  // noble's assertValidity checks the twist equation and the prime-order subgroup
  point(() => bn254.G2.Point.fromAffine({ x: { c0: xr, c1: xi }, y: { c0: yr, c1: yi } }).assertValidity());
}

function blsFp(b) {
  need(
    b.subarray(0, 16).every((v) => v === 0),
    "padding",
  );
  const v = be(b.subarray(16, 64));
  need(v < BLS_P, "range");
  return v;
}

function blsG1(b) {
  const x = blsFp(b.subarray(0, 64));
  const y = blsFp(b.subarray(64, 128));
  need(x !== 0n || y !== 0n, "identity");
  point(() => bls12_381.G1.Point.fromAffine({ x, y }).assertValidity());
}

function blsG2(b) {
  const [x0, x1, y0, y1] = [0, 1, 2, 3].map((i) => blsFp(b.subarray(64 * i, 64 * i + 64)));
  need(
    [x0, x1, y0, y1].some((v) => v !== 0n),
    "identity",
  );
  point(() => bls12_381.G2.Point.fromAffine({ x: { c0: x0, c1: x1 }, y: { c0: y0, c1: y1 } }).assertValidity());
}

/** `Q ‖ u16 n ‖ n × P_i`, 2 ≤ n ≤ 16, P_i strictly increasing. */
function musig2(d, check, size) {
  need(d.length >= size + 2, "length");
  const n = u16(d, size);
  need(n >= 2 && n <= 16, "n");
  need(d.length === size + 2 + n * size, "length");
  check(d.subarray(0, size));
  for (let i = 0; i < n; i++) {
    const o = size + 2 + i * size;
    check(d.subarray(o, o + size));
    if (i > 0) need(less(d.subarray(o - size, o), d.subarray(o, o + size)), "order");
  }
}

/** `Y ‖ u16 t ‖ u16 n ‖ n × (t × C_ik ‖ R_i ‖ μ_i)`, 2 ≤ t ≤ n ≤ 16, μ_i < order. */
function frost(d, check, size, order) {
  need(d.length >= size + 4, "length");
  const t = u16(d, size);
  const n = u16(d, size + 2);
  need(t >= 2 && t <= n && n <= 16, "threshold");
  const per = (t + 1) * size + 32;
  need(d.length === size + 4 + n * per, "length");
  check(d.subarray(0, size));
  for (let i = 0; i < n; i++) {
    const o = size + 4 + i * per;
    for (let j = 0; j <= t; j++) check(d.subarray(o + j * size, o + (j + 1) * size)); // t commitments, then R_i
    need(be(d.subarray(o + (t + 1) * size, o + per)) < order, "scalar");
  }
}

/** `u16 threshold ‖ u16 count ‖ count × (u16 kind ‖ bytes32 id ‖ u16 weight)` (CTR-UA-0009; ruling U5). */
function msig(d, hederaNative) {
  need(d.length >= 4, "length");
  const threshold = u16(d, 0);
  const count = u16(d, 2);
  need(count >= 1 && count <= 16, "count");
  need(d.length === 4 + 36 * count, "length");
  let total = 0;
  for (let i = 0; i < count; i++) {
    const o = 4 + 36 * i;
    const kind = u16(d, o);
    const id = d.subarray(o + 2, o + 34);
    const weight = u16(d, o + 34);
    need(isMemberKind(kind, hederaNative), "member-kind");
    need(weight >= 1, "weight");
    need(isNativeKind(kind) === id.subarray(0, 12).every((b) => b === 0), "member-id");
    if (i > 0) need(less(d.subarray(o - 34, o - 2), id), "order");
    total += weight;
  }
  need(threshold >= 1 && threshold <= total, "threshold");
}

/** `bls12381-multi` (spec 2026-11-19 §2): `apk (256) ‖ u16 t ‖ u16 n ‖ n × (pk_i (256) ‖ u16 w_i)`, 2 ≤ n ≤ 64, every w_i ≥ 1,
 *  1 ≤ t ≤ Σ w_i (no other weight bound, R2-Q3), every pk_i a valid G2 key (canonical, on the curve, in the subgroup, not the identity)
 *  and strictly increasing, apk byte-equal to Σ pk_i and not the identity. Order: length, n, weights and t, then the keys, then the sum. */
function blsMulti(d) {
  need(d.length >= 260, "length");
  const n = u16(d, 258);
  need(n >= 2 && n <= 64, "n");
  need(d.length === 260 + 258 * n, "length");
  let total = 0;
  for (let i = 0; i < n; i++) {
    const w = u16(d, 260 + 258 * i + 256);
    need(w >= 1, "weight");
    total += w;
  }
  const t = u16(d, 256);
  need(t >= 1 && t <= total, "threshold");
  let sum = bls12_381.G2.Point.ZERO;
  for (let i = 0; i < n; i++) {
    const o = 260 + 258 * i;
    const key = d.subarray(o, o + 256);
    blsG2(key);
    if (i > 0) need(less(d.subarray(o - 258, o - 2), key), "order");
    const [x0, x1, y0, y1] = [0, 1, 2, 3].map((j) => be(key.subarray(64 * j + 16, 64 * j + 64)));
    sum = sum.add(bls12_381.G2.Point.fromAffine({ x: { c0: x0, c1: x1 }, y: { c0: y0, c1: y1 } }));
  }
  need(!sum.is0(), "identity");
  const { x, y } = sum.toAffine();
  const enc = concatBytes(...[x.c0, x.c1, y.c0, y.c1].map((v) => fromHex(v.toString(16).padStart(128, "0"))));
  need(
    enc.every((b, i) => b === d[i]),
    "apk",
  );
}

/** `head ‖ n × 14-bit h_i`, big-endian bit packing, each h_i < q = 12289: 0x09, n = 512 (fndsa512); 0x0A, n = 1,024 (fndsa1024). */
function fndsa(d, head, n) {
  need(d[0] === head, "header");
  for (let i = 0; i < n; i++) {
    let v = 0;
    for (let j = 0; j < 14; j++) {
      const k = i * 14 + j;
      v = (v << 1) | ((d[1 + (k >> 3)] >> (7 - (k & 7))) & 1);
    }
    need(v < 12289, "coefficient");
  }
}

/** Throws `UAError('UAKeyData')` unless `keyData` is the unique canonical encoding of a valid key or structure. */
export function validateKeyData(kind, keyData, { hederaNative = false } = {}) {
  const k = derived(kind);
  const d = bytes(keyData);
  if (k.lengths.length) need(k.lengths.includes(d.length), "length");
  switch (kind) {
    case 0x0100:
      return p256Point(d.subarray(0, 64));
    case 0x0101:
      return p256Point(d);
    case 0x0102:
      return ed25519Key(d);
    case 0x0103:
      return secpCompressed(concatBytes(Uint8Array.of(2), d));
    case 0x0104:
      return bnG1(d);
    case 0x0105:
    case 0x0141:
      return blsG1(d);
    case 0x0106:
      return blsG2(d);
    case 0x0107:
      return bnG2(d);
    case 0x0108:
      return secpPoint(d);
    case 0x0110:
      return musig2(d, secpCompressed, 33);
    case 0x0111:
      return frost(d, secpCompressed, 33, SECP_N);
    case 0x0112:
      return musig2(d, bnG1, 64);
    case 0x0113:
      return frost(d, bnG1, 64, BN_R);
    case 0x0120:
      return msig(d, hederaNative);
    case 0x0121:
      return blsMulti(d);
    case 0x0132:
      return fndsa(d, 0x09, 512);
    case 0x0135:
      return fndsa(d, 0x0a, 1024);
    default:
      return undefined; // mldsa44/65/87, slhdsa128s: the length is the whole check (U7)
  }
}
