// Generates smartcontracts/vectors/ua/portable.json (UA-8, spec P1, P2, P7, P10, P11): the portable registration of every
// kind clientkeys signs — the `register(kind, keyData, attrs, pop, pqzPop)` arguments with every digest between them (a KEM
// holder's register key at version 0, owner 2026-10-31) — the KEM key records (setKemKey versions 1-3) of the KEM holders, and the negatives a registry must refuse with their error. The records
// are typed EIP-712 structs under EIP712Domain(string name,string version) = ("SCaaS UA Portable", "1") (typed-signing
// TS-D1 … TS-D4); each row carries the typedData a wallet signs. No chain id, chain uid or registry anywhere: the same bytes
// register the UA on every chain and every family (P10), so every family's tests read this file (UAKinds / UARegistry
// forge tests, clients/ua-rs, the reproducers, Soroban).
// Keys: the fixed seeds of signatures.json (the derived kinds, the native EOA) and pq_kat.json (account 0, index 0;
// mldsa65 indexes 1 and 2 for the msig members); KEM keys: real ML-KEM-1024 ek ‖ X25519 pk from fixed labels (UA8-D15);
// PQZ keys and R_REG proofs: deterministic filler of the set's lengths, at every parameter set (UA8-D17, ruling C4).
// test/ua-portable.test.js rebuilds every digest by hand and re-verifies every signature.
//   node scripts/ua-portable-vectors.mjs [outDir]
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { hex, fromHex as B, keccak_256, utf8ToBytes, abiEncode, concatBytes } from "../src/bytes.js";
import { encodeInnerSigs, decodeMemberSigs } from "../src/ua-verify.js";
import * as ua from "../src/ua.js";
import { buildKeyData, memberKey, memberPop, aggregatePop, storedBlsMulti } from "../src/bls-multi.js";
import { PURPOSE_PQZ_SCOPED_KEY, pqzScopedKeyRecordDigest } from "../src/pqzopen.js";
import { encodeType } from "../src/evm.js";
import { PQ_KINDS } from "../src/pq.js";
import { personalSignDigest } from "../legacy/typed-signing/ua-portable-raw.js";
import {
  SCHEMES,
  schemeSecret,
  ecdsa,
  nativeSk,
  nativeUa,
  encodeMemberSigs,
  portableMemberSigs,
  pqKey,
  pqSignMsg,
  PQZ_SETS,
  pqzKeyOf,
  pqzPopOf,
  kemPublicKey,
} from "./ua-signers.mjs";
import { paymentRows } from "./ua-payment-vectors.mjs";

const OUT = fileURLToPath(new URL("../../../smartcontracts/vectors/ua/", import.meta.url));
const NONE = new Uint8Array(0);
const Z = new Uint8Array(32);
const SETS = Object.keys(PQZ_SETS);
const MEMBER = ua.purposeTag("member");
// only for the negative that frames a native member's portable signature as UAAuth (chain-bound) instead of the typed digest
const { contexts } = JSON.parse(readFileSync(join(OUT, "structures.json"), "utf8"));
// each UA's own filler PQZ key (one UA per proven PQZ key); mldsa65's at n2048-kmax1024 is kinds.json's `pqzKey`
const PQZ_LABEL = {
  mldsa65: "",
  "msig-pq": " msig-pq",
  fndsa512: " fndsa512",
  "msig-pq-native": " msig-pq-native",
  "msig-nested-native": " msig-nested-native",
  mldsa87: " mldsa87",
  fndsa1024: " fndsa1024",
};

// --- signers: { name, kind, keyData, ua, sign(msg32, opts) } ---
const signer = (name, kind, keyData, sign) => ({ name, kind, keyData, ua: ua.deriveUA(kind, keyData), sign });
const classical = (name) => {
  const s = SCHEMES[name];
  const sk = schemeSecret(name);
  return signer(name, s.kind, s.keyData(sk), (m, o) => s.sign(sk, m, o));
};
const pq = (name, index = 0) => {
  const kp = pqKey(name, index);
  return signer(index ? `${name}#${index}` : name, PQ_KINDS[name].kind, kp.publicKey, (m) =>
    pqSignMsg(name, kp.secretKey, m),
  );
};
const native = { kind: 0x0001, ua: nativeUa };

/** An msig over `members` ({ kind, ua, sign? } with a weight): sorted by id; `signMembers(md, typedDigest, indices)` =
 *  abi.encode(MemberSig[]), derived members over uaMessage(kind, member, md) (a slot carries no key data, CTR-UA-0033), a native
 *  member by ECDSA over the record's typed digest itself (TS-D4: eth_signTypedData_v4, chain-free, no UAAuth domain),
 *  an `msig` member by its own list over `innerDigest(id, md)`, its first `threshold` slots or `signers`, `sig` empty;
 *  `nativeSig(md)` replaces the native member's signature (the negatives); only a minimal slot set (owner 2026-10-31: every
 *  signature this file stores is a portable one). `memberList`: any set, unchecked. `inner`: an `msig` member's key data by id. */
function msig(name, threshold, members, signers) {
  const ms = members
    .map(([m, weight]) => ({ ...m, weight }))
    .sort((a, b) => (hex(a.ua) < hex(b.ua) ? -1 : 1))
    .map((m, index) => ({ ...m, index }));
  const keyData = ua.encodeMsig(
    threshold,
    ms.map((m) => ({ kind: m.kind, id: m.ua, weight: m.weight })),
  );
  const inner = (id) => ms.find((m) => m.kind === 0x0120 && hex(m.ua) === id)?.keyData;
  const list = (md, typedDigest, indices, nativeSig = () => ecdsa(nativeSk, typedDigest)) =>
    indices.map((i) =>
      ms[i].kind === 0x0120
        ? {
            index: i,
            members: ms[i].memberList(ua.innerDigest(ms[i].ua, md), typedDigest, ms[i].signers, nativeSig),
            sig: NONE,
          }
        : {
            index: i,
            members: [],
            sig: ua.isNativeKind(ms[i].kind) ? nativeSig(md) : ms[i].sign(ua.uaMessage(ms[i].kind, MEMBER, md)),
          },
    );
  return {
    ...signer(name, 0x0120, keyData, null),
    threshold,
    members: ms,
    inner,
    signers: signers ?? ms.map((m) => m.index).slice(0, threshold),
    signMembers: (...a) => portableMemberSigs(keyData, list(...a), inner),
    memberList: list,
  };
}

/** [v0 (the register key), v1, v2, v3]: each version its own key (a new key always goes to a new version). */
const kemKeys = (base) => [0, 1, 2, 3].map((v) => kemPublicKey(`${base} v${v}`));
const ml = pq("mldsa65");
const fn = pq("fndsa512");
const ml1 = pq("mldsa65", 1);
const ml2 = pq("mldsa65", 2);
// the level-V holders (CTR-UA-0039 / -0040 Q2), after every older row so no row index moves: fndsa512's rows each (a KEM register key,
// KEM records v1-v3, PQZ key records at every set)
const LEVEL5 = [pq("mldsa87"), pq("fndsa1024")];
const classicalMsig = (() => {
  // signatures.json's msig: native(1), p256(1), bls-bn254-minsig(1), schnorr-bn254(2); threshold 3
  const c = (n) => classical(n);
  return msig("msig-classical", 3, [
    [native, 1],
    [c("p256"), 1],
    [c("bls-bn254-minsig"), 1],
    [c("schnorr-bn254"), 2],
  ]);
})();
const pqMsig = msig("msig-pq", 2, [
  [ml1, 1],
  [ml2, 1],
]);
const nativeMsig = msig("msig-pq-native", 2, [
  [native, 1],
  [ml1, 1],
]);
const KEM = {
  mldsa65: kemKeys("mldsa65"),
  fndsa512: kemKeys("fndsa512"),
  "msig-pq": kemKeys("msig-pq"),
  mldsa87: kemKeys("mldsa87"),
  fndsa1024: kemKeys("fndsa1024"),
};

/** Owner 2026-11-03: what `memberSigHashOf(ua, index)` holds after an `msig` registers `pop`: per slot, keccak256 of its `sig`, or of an
 *  `msig` member's `abi.encode(InnerSig[])`, the bytes of its `UAMemberSig`; `popOf` is keccak256(pop) itself. */
const memberSigHashes = (pop) =>
  (B(hex(pop)).length ? decodeMemberSigs(pop) : []).map((x) => ({
    index: x.index,
    hash: hex(keccak_256(x.members.length ? encodeInnerSigs(x.members) : x.sig)),
  }));

/** One registration: the `register` arguments, every digest between them, and the signer's pop over the portable PoP. */
function registration(s, { set = "", kem = false, raw = false, slots = 2, signers } = {}) {
  const pqzKey = set ? pqzKeyOf(set, PQZ_LABEL[s.name]) : NONE;
  const pqzPop = set ? pqzPopOf(set) : NONE;
  const kemPk = kem ? KEM[s.name][0] : NONE;
  const m = ua.holderPopMessage(s.kind, { ua: s.ua, keyData: s.keyData, pqzKey, pqzPop, kemPk, inner: s.inner });
  const isMsig = s.kind === 0x0120;
  const popSigners =
    isMsig && ua.msigPqzEligible(s.keyData, s.inner) ? (signers ?? s.members.map((x) => x.index).slice(0, slots)) : [];
  const popList = isMsig ? s.memberList(m.memberDigest, m.registrationDigest, popSigners) : null;
  const pop = isMsig
    ? popSigners.length
      ? raw
        ? encodeMemberSigs(popList)
        : portableMemberSigs(s.keyData, popList, s.inner)
      : NONE
    : s.sign(m.message, { pop: true });
  // typed-signing R1: the explicit registry arguments (register / registerMsig), and for a KEM row its hash-commit form
  const input = {
    kind: s.kind,
    keyData: s.keyData,
    pqzKey,
    pqzPopHash: m.pqzPopHash,
    pqzPop,
    kemPk,
    pop: popList ?? pop,
    inner: s.inner,
  };
  // a raw row is not minimal, which `registrationArgs` refuses to build: its arguments are the row's own
  const full = ua.registrationArgs({ ...input, pop: raw ? [] : input.pop, kemCommit: false });
  if (raw) full.args.pop = ua.uaSig({ members: popList }).members;
  const commit = kem ? ua.registrationArgs({ ...input, kemCommit: true }) : null;
  return {
    name: set ? `${s.name}/${set}` : s.name,
    kind: s.kind,
    kindName: ua.kindInfo(s.kind).name,
    set,
    keyData: hex(s.keyData),
    ua: hex(s.ua),
    attrs: { pqzKey: hex(pqzKey), pqzPopHash: hex(m.pqzPopHash), kemPk: hex(kemPk) },
    pqzKeyHash: hex(m.pqzKeyHash),
    kemRecordHash: hex(m.kemRecordHash),
    portableRecordDigest: hex(m.portableRecordDigest),
    registrationDigest: hex(m.registrationDigest),
    popMessage: hex(m.message),
    pop: hex(pop),
    pqzPop: hex(pqzPop),
    pqzRegMessage: hex(set ? ua.pqzRegMessage({ ua: s.ua, kind: s.kind, pqzKey, kemPk }) : Z),
    ...(isMsig
      ? {
          threshold: s.threshold,
          members: s.members.map((x) => ({ index: x.index, kind: x.kind, id: hex(x.ua), weight: x.weight })),
          memberDigest: hex(m.memberDigest),
          popSigners,
          memberSigHashes: memberSigHashes(pop),
        }
      : {}),
    typedData: m.typedData,
    args: { entry: full.entry, ...full.args },
    ...(commit ? { kemCommit: { register: { entry: commit.entry, ...commit.args }, fill: commit.kemFill } } : {}),
  };
}

const registrations = [
  ...[
    "webauthn-p256",
    "p256",
    "ed25519",
    "bip340",
    "secp256k1",
    "schnorr-bn254",
    "schnorr-bls12381",
    "bls12381-minsig",
    "bls-bn254-minsig",
    "zether-bls12381",
  ].map((n) => registration(classical(n))),
  registration(pq("mldsa44")),
  registration(ml1),
  registration(ml2),
  ...SETS.map((set) => registration(ml, { set, kem: true })),
  registration(fn, { kem: true }),
  registration(pq("slhdsa128s")),
  registration(classicalMsig),
  // CTR-UA-0032 (owner 2026-11-05, T66a): an `msig` holds no KEM key; its refusal rows are `msig-with-kem/<set>`, `msig-kem-record`
  ...SETS.map((set) => registration(pqMsig, { set })),
  registration(nativeMsig),
  ...LEVEL5.map((s) => registration(s, { kem: true })),
];

// --- bls12381-multi (0x0121, spec 2026-11-19 §2, §4, §6): the pop is the sum of the members' parts over m_i = keccak256(popMsg ‖ pk_i)
// under DST_MULTI_POP (members sign alone); registerBlsMulti(key, attrs, pop, pqzPop) (typed) and register(0x0121, keyData, …)
// (packed) carry the same key data, id and record; `stored` is the EVM key pointer p = ua ‖ s ---
const BLS_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const blsMulti = (name, weights, threshold) => {
  const sks = weights.map(
    (_, i) => (BigInt(hex(keccak_256(utf8ToBytes(`scaas portable ${name} ${i}`)))) % (BLS_R - 1n)) + 1n,
  );
  const { keyData, indexMap } = buildKeyData(
    sks.map((sk, i) => ({ key: memberKey(sk), weight: weights[i] })),
    threshold,
  );
  const s = signer(name, 0x0121, keyData, (_m, o) => {
    if (!o?.pop) throw new Error("a bls12381-multi pop only");
    return aggregatePop(
      keyData,
      sks.map((sk, i) => [indexMap[i], memberPop(sk, keyData)]),
    );
  });
  const reg = registration(s);
  const { entry, key, ...rest } = reg.args;
  if (entry !== "registerBlsMulti" || key.members.length !== weights.length) throw new Error(`${name}: ${entry}`);
  return {
    ...reg,
    stored: hex(storedBlsMulti(keyData)),
    packed: { entry: "register", kind: 0x0121, keyData: hex(keyData), ...rest },
  };
};
const blsMultiRegistrations = [
  blsMulti("bls12381-multi/n3t2", [1, 1, 1], 2),
  blsMulti("bls12381-multi/w311t3", [3, 1, 1], 3),
];

// --- KEM records: setKemKey versions 1-3 of each KEM holder (version 0 is its register key), signed over uaMessage(kind, kem,
// kemRecordDigest) (an msig by members); structHash = hashStruct(UAKemRecord), digest = the typed UAKemRecord digest ---
const kemRecord = (s, name) => (kemPk, i) => {
  const version = i + 1;
  const record = { ua: s.ua, version, kemPk };
  const digest = ua.kemRecordDigest(record);
  const message = ua.kemRecordMessage(s.kind, record);
  const md = s.kind === 0x0120 ? ua.memberDigest(s.ua, message) : null;
  const list = md ? s.memberList(md, digest, [0, 1]) : null;
  const sig = md ? encodeMemberSigs(list) : s.sign(message);
  return {
    id: `${name}/v${version}`,
    name,
    ua: hex(s.ua),
    kind: s.kind,
    version,
    kemPk: hex(kemPk),
    structHash: hex(ua.kemRecordHash(record)),
    digest: hex(digest),
    message: hex(message),
    ...(md ? { memberDigest: hex(md) } : {}),
    sig: hex(sig),
    typedData: ua.portableTypedData("UAKemRecord", ua.kemRecordStruct(record)),
    args: {
      ua: hex(s.ua),
      version,
      kem: ua.kemKeyOf(kemPk),
      sig: ua.uaSig(list ? { members: list } : { signature: sig }),
    },
  };
};
const kemRecords = [[ml, "mldsa65"], [fn, "fndsa512"], ...LEVEL5.map((s) => [s, s.name])].flatMap(([s, name]) =>
  KEM[name].slice(1).map(kemRecord(s, name)),
);
/** CTR-UA-0032 (T66a): the m-of-n signature an `msig` would give its KEM record `{ua, version, kemPk}` (what a builder before T66a signed),
 *  abi.encode(MemberSig[]); the registry refuses the record by its holder check (`UAKemHolder`) before any signature. */
const msigKemSig = (s, version, kemPk) => {
  const digest = ua.kemRecordDigest({ ua: s.ua, version, kemPk });
  return encodeMemberSigs(
    s.memberList(ua.memberDigest(s.ua, ua.uaMessage(s.kind, ua.KEM_TAG, digest)), digest, [0, 1]),
  );
};

// --- PQZ key records (setPqzKey, ruling A1-I1): a holder registered without a PQZ key attaches one later, at every set ---
const pqzKeyRecord = (s, set, signerOf = s) => {
  const reg = { ua: hex(s.ua) };
  const pqzKey = pqzKeyOf(set, PQZ_LABEL[s.name]);
  const m = ua.pqzKeyRecordMessage(s.kind, {
    ua: s.ua,
    keyData: s.keyData,
    pqzKey,
    pqzPop: pqzPopOf(set),
    inner: s.inner,
  });
  const list = s.kind === 0x0120 ? s.memberList(m.memberDigest, m.recordDigest, [0, 1]) : null;
  const sig = list ? encodeMemberSigs(list) : signerOf.sign(m.message);
  return {
    name: `${s.name}/${set}`,
    set,
    kind: s.kind,
    ua: reg.ua,
    pqzKey: hex(pqzKey),
    pqzKeyHash: hex(m.pqzKeyHash),
    pqzPopHash: hex(m.pqzPopHash),
    pqzKeyDigest: hex(m.pqzKeyDigest),
    recordDigest: hex(m.recordDigest),
    message: hex(m.message),
    ...(m.memberDigest ? { memberDigest: hex(m.memberDigest) } : {}),
    sig: hex(sig),
    pqzRegMessage: hex(m.pqzRegMessage),
    typedData: m.typedData,
    args: {
      ua: reg.ua,
      pqzKey: hex(pqzKey),
      pqzPopHash: hex(m.pqzPopHash),
      sig: ua.uaSig(list ? { members: list } : { signature: sig }),
    },
  };
};
const pqzKeyRecords = [fn, nativeMsig, ...LEVEL5].flatMap((s) => SETS.map((set) => pqzKeyRecord(s, set)));
// --- group 3g (KV-1, KV-2): PQZ key versions 1 and 2 of a single-key holder (fndsa512) and of an msig (msig-pq-native) at every
// set, after the version 0 of `pqzKeyRecords`: setPqzKey(ua, version, key, popHash, sig) over typed UAPqzKeyVersionRecord, the
// R_REG message over typed UAPqzKeyVersion; each version's own key and proof fillers ---
const pqzVersionKey = (s, set, v) => pqzKeyOf(set, `${PQZ_LABEL[s.name]} v${v}`);
const pqzVersionPop = (set, v) => pqzPopOf(set, ` v${v}`);
const storedOf = (s, set, upTo) =>
  [0, ...Array.from({ length: upTo - 1 }, (_, i) => i + 1)].map((v) => ({
    version: v,
    pqzKeyHash: ua.keyHashOf(0x0142, v === 0 ? pqzKeyOf(set, PQZ_LABEL[s.name]) : pqzVersionKey(s, set, v)),
  }));
const pqzKeyVersion = (s, set, v) => {
  const pqzKey = pqzVersionKey(s, set, v);
  const m = ua.pqzKeyVersionRecordMessage(s.kind, {
    ua: s.ua,
    keyData: s.keyData,
    version: v,
    pqzKey,
    pqzPop: pqzVersionPop(set, v),
    inner: s.inner,
    stored: storedOf(s, set, v),
  });
  const list = s.kind === 0x0120 ? s.memberList(m.memberDigest, m.recordDigest, [0, 1]) : null;
  const sig = list ? encodeMemberSigs(list) : s.sign(m.message);
  return {
    name: `${s.name}/v${v}/${set}`,
    set,
    kind: s.kind,
    ua: hex(s.ua),
    version: v,
    pqzKey: hex(pqzKey),
    pqzKeyHash: hex(m.pqzKeyHash),
    pqzPopHash: hex(m.pqzPopHash),
    pqzPop: hex(pqzVersionPop(set, v)),
    versionDigest: hex(m.versionDigest),
    recordDigest: hex(m.recordDigest),
    message: hex(m.message),
    ...(m.memberDigest ? { memberDigest: hex(m.memberDigest) } : {}),
    sig: hex(sig),
    pqzRegMessage: hex(m.pqzRegMessage),
    typedData: m.typedData,
    args: {
      ua: hex(s.ua),
      version: v,
      pqzKey: hex(pqzKey),
      pqzPopHash: hex(m.pqzPopHash),
      sig: ua.uaSig(list ? { members: list } : { signature: sig }),
    },
  };
};
const pqzKeyVersions = [fn, nativeMsig].flatMap((s) =>
  SETS.flatMap((set) => [1, 2].map((v) => pqzKeyVersion(s, set, v))),
);
// --- acceptMembership(ua, MemberSig{index, [], sig}) (CTR-UA-0037): each member of two structures; digest = typed(UAMembership{ua,
// member}), a native member over it, a derived member over uaMessage(memberKind, member, memberDigest) ---
const membership = (s, m) => {
  const r = ua.membershipMessage({ ua: s.ua, member: m.ua });
  const sig = ua.isNativeKind(m.kind)
    ? ecdsa(nativeSk, r.digest)
    : m.sign(ua.uaMessage(m.kind, MEMBER, r.memberDigest));
  return {
    name: `${s.name}/${m.index}`,
    msig: s.name,
    ua: hex(s.ua),
    index: m.index,
    member: hex(m.ua),
    memberKind: m.kind,
    digest: hex(r.digest),
    message: hex(r.message),
    memberDigest: hex(r.memberDigest),
    sig: hex(sig),
    typedData: r.typedData,
  };
};
const memberships = [classicalMsig, nativeMsig].flatMap((s) => s.members.map((m) => membership(s, m)));
/** A valid signature of `s` over the PQZ key record (ua of s, the fndsa512 row's key and proof hash), for the setPqzKey negatives. */
const recordSigBy = (s, r) =>
  s.sign(
    ua.uaMessage(
      s.kind,
      ua.PQZ_KEY_TAG,
      ua.pqzKeyRecordDigest({ ua: s.ua, pqzKeyHash: r.pqzKeyHash, pqzPopHash: r.pqzPopHash }),
    ),
  );

/** Group 3g: setPqzKey version negatives on a `pqzKeyVersions` row of fndsa512; `stored`: the versions of that UA stored before the
 *  call (version 0 = its `pqzKeyRecords` row, v >= 1 = its `pqzKeyVersions` row). */
const versionNegatives = (set) => {
  const v1 = pqzKeyVersion(fn, set, 1);
  const v2 = pqzKeyVersion(fn, set, 2);
  const rec = (version, pqzKeyHash) =>
    ua.uaMessage(
      fn.kind,
      ua.PQZ_KEY_TAG,
      ua.pqzKeyVersionRecordDigest({ ua: fn.ua, version, pqzKeyHash, pqzPopHash: B(v1.pqzPopHash) }),
    );
  const v0Struct = ua.uaMessage(
    fn.kind,
    ua.PQZ_KEY_TAG,
    ua.pqzKeyRecordDigest({ ua: fn.ua, pqzKeyHash: B(v1.pqzKeyHash), pqzPopHash: B(v1.pqzPopHash) }),
  );
  return [
    neg(`pqz-key-version-gap/${set}`, "setPqzKey", v2.name, {}, "UAPqzKeyVersion", {
      stored: [0],
      note: "v2 with latest 0 (v1 not stored)",
    }),
    neg(`pqz-key-version-without-v0/${set}`, "setPqzKey", v1.name, {}, "UAPqzKeyVersion", {
      stored: [],
      note: "v1 on a UA without version 0",
    }),
    neg(`pqz-key-version-twice/${set}`, "setPqzKey", v1.name, {}, "UAPqzKeyVersion", {
      stored: [0, 1],
      note: "v1 again after v1",
    }),
    neg(
      `pqz-key-version-repeated-key/${set}`,
      "setPqzKey",
      v1.name,
      { pqzKey: hex(pqzKeyOf(set, PQZ_LABEL.fndsa512)) },
      "UAKeyInUse",
      { stored: [0], note: "v1 with version 0's key bytes, refused at storage before the signature" },
    ),
    neg(`pqz-key-version-v0-struct/${set}`, "setPqzKey", v1.name, { sig: hex(fn.sign(v0Struct)) }, "UAUnauthorized", {
      stored: [0],
      note: "the version-0 UAPqzKeyRecord signed for version 1",
    }),
    neg(
      `pqz-key-version-for-v2/${set}`,
      "setPqzKey",
      v1.name,
      { sig: hex(fn.sign(rec(2, B(v1.pqzKeyHash)))) },
      "UAUnauthorized",
      { stored: [0], note: "version 2's consent offered for version 1" },
    ),
    neg(`pqz-key-version-other-ua/${set}`, "setPqzKey", v1.name, { ua: hex(ml.ua) }, "UAUnauthorized", {
      stored: [0],
      note: "fndsa512's version-1 consent replayed for another UA (mldsa65, with version 0 from its registrations row)",
    }),
  ];
};

// --- negatives: a row with fields replaced (`set`), refused with `error`; the row's table by entry point (see the note) ---
// Attribute errors (holder, PQZ key length, proof hash, KEM version, KEM key length) are checked before the PoP; a UAPoP row
// passes those checks and moves registrationDigest (or replaces the pop), so the pop no longer verifies; pqzPop "0x" keeps the
// proof check out of it.
const neg = (name, entry, row, set, error, extra = {}) => ({ name, entry, mutation: { row, ...extra, set }, error });
/** `pk` with its scheme byte replaced; the registry's error for a KEM key (UAKemScheme / UAKemKeyLength, as ua.kemRecordDigest). */
const withScheme = (scheme, pk) => concatBytes(Uint8Array.of(scheme), pk.subarray(1));
const kemErr = (pk) => {
  try {
    ua.kemRecordDigest({ ua: Z, version: 1, kemPk: pk });
  } catch (e) {
    return e.code;
  }
  throw new Error("a valid KEM key");
};
const ml1Sig = (md) => ml1.sign(ua.uaMessage(ml1.kind, MEMBER, md));
const DIGEST = keccak_256(utf8ToBytes("scaas.ua.vectors.sig.digest")); // signatures.json's operation digest
const metatxMd = ua.memberDigest(nativeMsig.ua, ua.uaMessage(0x0120, ua.purposeTag("metatx"), DIGEST));
const nm = registrations.find((r) => r.name === "msig-pq-native");
const uaAuthMd = (md) => ua.uaAuthDigest({ generation: 1, ...contexts.A }, nativeUa, MEMBER, md);
// group 3g (KV-1, F-11): their own table, so `negatives` keeps its rows and order
const pqzKeyVersionNegatives = SETS.flatMap(versionNegatives);
const negatives = [
  ...SETS.flatMap((set) => {
    const row = `mldsa65/${set}`;
    const fr = pqzKeyRecords.find((r) => r.name === `fndsa512/${set}`);
    return [
      neg(
        `swapped-pqz-key/${set}`,
        "register",
        row,
        { "attrs.pqzKey": hex(pqzKeyOf(set, " other")), pqzPop: "0x" },
        "UAPoP",
      ),
      neg(
        `stripped-pqz-key/${set}`,
        "register",
        row,
        { "attrs.pqzKey": "0x", "attrs.pqzPopHash": hex(Z), pqzPop: "0x" },
        "UAPoP",
      ),
      neg(
        `wrong-pqz-pop-hash/${set}`,
        "register",
        row,
        { "attrs.pqzPopHash": hex(keccak_256(pqzPopOf(set, " other"))), pqzPop: "0x" },
        "UAPoP",
      ),
      neg(
        `pqz-key-without-proof-hash/${set}`,
        "register",
        row,
        { "attrs.pqzPopHash": hex(Z), pqzPop: "0x" },
        "UAPqzPopHash",
      ),
      neg(
        `register-pqz-pop-other-bytes/${set}`,
        "register",
        row,
        { pqzPop: hex(pqzPopOf(set, " other")) },
        "UAPqzPopHash",
      ),
      neg(
        `pqz-key-wrong-length/${set}`,
        "register",
        row,
        { "attrs.pqzKey": hex(new Uint8Array(32).fill(0x42)), pqzPop: "0x" },
        "UAKeyData",
      ),
      neg(
        `non-holder-with-pqz-key/${set}`,
        "register",
        "slhdsa128s",
        { "attrs.pqzKey": hex(pqzKeyOf(set)), "attrs.pqzPopHash": hex(keccak_256(pqzPopOf(set))) },
        "UAPqzHolder",
      ),
      // CTR-UA-0032 (T66a): a PQ-eligible msig with a KEM key is refused by the holder check, before the PoP
      neg(
        `msig-with-kem/${set}`,
        "register",
        `msig-pq/${set}`,
        { "attrs.kemPk": hex(KEM["msig-pq"][0]), pqzPop: "0x" },
        "UAKemHolder",
      ),
      neg(
        `store-pqz-pop-other-bytes/${set}`,
        "storePqzPop",
        row,
        { pqzPop: hex(pqzPopOf(set, " other")) },
        "UAPqzPopHash",
        { registerWith: { pqzPop: "0x" } },
      ),
      neg(
        `pqz-key-record-already-set/${set}`,
        "setPqzKey",
        fr.name,
        { ua: hex(ml.ua), sig: hex(recordSigBy(ml, fr)) },
        "UAPqzKeySet",
      ),
      neg(
        `pqz-key-record-wrong-holder/${set}`,
        "setPqzKey",
        fr.name,
        { ua: hex(pq("slhdsa128s").ua), sig: hex(recordSigBy(pq("slhdsa128s"), fr)) },
        "UAPqzHolder",
      ),
      neg(
        `pqz-key-record-signed-by-other-ua/${set}`,
        "setPqzKey",
        fr.name,
        { sig: hex(ml1.sign(B(fr.message))) },
        "UAUnauthorized",
      ),
    ];
  }),
  neg("stripped-kem-pk", "register", "fndsa512", { "attrs.kemPk": "0x" }, "UAPoP"),
  neg("swapped-kem-pk", "register", "fndsa512", { "attrs.kemPk": hex(KEM.fndsa512[1]) }, "UAPoP"),
  neg(
    "kem-pk-1599",
    "register",
    "fndsa512",
    { "attrs.kemPk": hex(KEM.fndsa512[0].subarray(0, 1599)) },
    "UAKemKeyLength",
  ),
  // the KEM scheme byte (CTR-UA-0032): the pre-scheme 1,600-byte key (no scheme byte: its first byte read as one), the
  // reserved scheme 2 (ML-KEM-1024 + HQC + X25519) and an unknown one are UAKemScheme, a scheme-1 key of 1,600 bytes UAKemKeyLength
  neg(
    "kem-pk-without-scheme",
    "register",
    "fndsa512",
    { "attrs.kemPk": hex(KEM.fndsa512[0].subarray(1)) },
    kemErr(KEM.fndsa512[0].subarray(1)),
  ),
  neg(
    "kem-scheme-reserved",
    "register",
    "fndsa512",
    { "attrs.kemPk": hex(withScheme(2, KEM.fndsa512[0])) },
    "UAKemScheme",
  ),
  neg(
    "kem-scheme-unknown",
    "register",
    "fndsa512",
    { "attrs.kemPk": hex(withScheme(0, KEM.fndsa512[0])) },
    "UAKemScheme",
  ),
  neg(
    "kem-pk-1600",
    "register",
    "fndsa512",
    { "attrs.kemPk": hex(KEM.fndsa512[0].subarray(0, 1600)) },
    "UAKemKeyLength",
  ),
  neg(
    "proof-hash-without-pqz-key",
    "register",
    "fndsa512",
    { "attrs.pqzPopHash": hex(keccak_256(pqzPopOf(SETS[0]))) },
    "UAPqzPopHash",
  ),
  // ruling A6-m: an empty proof is no proof; its hash is refused wherever a proof hash is signed
  neg(
    "pqz-pop-hash-of-empty",
    "register",
    `mldsa65/${SETS[0]}`,
    { "attrs.pqzPopHash": hex(keccak_256(new Uint8Array(0))), pqzPop: "0x" },
    "UAPqzPopHash",
  ),
  neg(
    "pqz-key-record-hash-of-empty",
    "setPqzKey",
    `fndsa512/${SETS[0]}`,
    { pqzPopHash: hex(keccak_256(new Uint8Array(0))) },
    "UAPqzPopHash",
  ),
  neg("non-holder-with-kem", "register", "secp256k1", { "attrs.kemPk": hex(KEM.fndsa512[0]) }, "UAKemHolder"),
  neg("classical-msig-with-kem", "register", "msig-classical", { "attrs.kemPk": hex(KEM.fndsa512[0]) }, "UAKemHolder"),
  neg(
    "kem-sig-of-other-version",
    "setKemKey",
    "mldsa65/v3",
    { sig: kemRecords.find((k) => k.id === "mldsa65/v2").sig },
    "UAUnauthorized",
  ),
  neg("kem-record-of-other-ua", "setKemKey", "fndsa512/v2", { ua: hex(ml.ua) }, "UAUnauthorized"),
  // CTR-UA-0032 (T66a): an msig's KEM record (its m-of-n signature over it) on the registered msig-pq/<set>: UAKemHolder, no signature reached
  neg(
    "msig-kem-record",
    "setKemKey",
    "fndsa512/v1",
    { ua: hex(pqMsig.ua), kemPk: hex(KEM["msig-pq"][1]), sig: hex(msigKemSig(pqMsig, 1, KEM["msig-pq"][1])) },
    "UAKemHolder",
    { kind: pqMsig.kind },
  ),
  // TS-D4 (C7, ruling A1-I2): a native member's portable signature framed as UAAuth is refused; personal_sign outside the
  // portable purposes is refused (UAAuth there, CTR-MTX-0014)
  neg(
    "native-uaauth-in-portable-pop",
    "register",
    "msig-pq-native",
    {
      pop: hex(
        nativeMsig.signMembers(B(nm.memberDigest), B(nm.registrationDigest), [0, 1], () =>
          ecdsa(nativeSk, uaAuthMd(B(nm.memberDigest))),
        ),
      ),
    },
    "UAPoP",
  ),
  neg(
    "native-personal-sign-under-metatx",
    "requireAuthorized",
    "msig-pq-native",
    {
      purposeTag: hex(ua.purposeTag("metatx")),
      digest: hex(DIGEST),
      auth: hex(
        abiEncode(
          ["bytes", "bytes"],
          [
            nativeMsig.keyData,
            nativeMsig.signMembers(metatxMd, Z, [0, 1], () => ecdsa(nativeSk, personalSignDigest(metatxMd))),
          ],
        ),
      ),
    },
    "UAUnauthorized",
  ),
  // msig minimal form (owner 2026-10-31): not a mutation of a row; the full register arguments are in `registration`
  {
    name: "msig-pop-not-minimal",
    entry: "register",
    rule: "msig-minimal",
    why:
      "A stored msig signature (pop v2, KEM record, PQZ key record) is refused unless every slot is necessary: with T = " +
      "the slots' total weight and N the threshold, T >= N and T - weight(i) < N for every slot (owner 2026-10-31). This " +
      "2-of-(1, 2) msig over the registered mldsa65#1 and mldsa65#2 (the lower id weight 1) is signed by both slots: " +
      "every member signature verifies and the old rule accepts it (1, then 3 >= 2), but the weight-2 slot alone reaches " +
      "the threshold. Digest-only readers skip rule msig-minimal. lightestInMiddle: the same rule when the lightest slot is " +
      "not the first: 5-of-(2, 1, 3) by index over mldsa65, #1 and #2, all three signed: T - weight(1) = 5, so the weight-1 " +
      "slot is not necessary, while T - weight(0) = 4 would pass a check of the first slot alone.",
    registration: registration(
      msig(
        "msig-pq-not-minimal",
        2,
        [ml1, ml2].sort((a, b) => (hex(a.ua) < hex(b.ua) ? -1 : 1)).map((m, i) => [m, i + 1]),
      ),
      { raw: true },
    ),
    lightestInMiddle: registration(
      msig(
        "msig-pq-not-minimal-light",
        5,
        [ml, ml1, ml2].sort((a, b) => (hex(a.ua) < hex(b.ua) ? -1 : 1)).map((m, i) => [m, [2, 1, 3][i]]),
      ),
      { raw: true, slots: 3 },
    ),
    error: "UAPoP",
  },
  // typed-signing (TS-D3 / TS-D4): the pre-round native form (EIP-191 personal_sign of memberDigest), a pop over the same UA
  // and attributes under another kind (only the record's kind differs), and the row's own initial KEM record's typed digest
  // signed under pop v2 (only the struct type differs)
  neg(
    "native-member-personal-sign",
    "register",
    "msig-pq-native",
    {
      pop: hex(
        nativeMsig.signMembers(B(nm.memberDigest), B(nm.registrationDigest), [0, 1], () =>
          ecdsa(nativeSk, personalSignDigest(B(nm.memberDigest))),
        ),
      ),
    },
    "UAPoP",
  ),
  neg(
    "record-kind-mismatch",
    "register",
    "p256",
    {
      pop: hex(
        classical("p256").sign(
          ua.uaMessage(0x0101, ua.POP_V2_TAG, ua.registrationDigest({ ua: classical("p256").ua, kind: 0x0100 })),
        ),
      ),
    },
    "UAPoP",
    { otherKind: 0x0100 },
  ),
  neg(
    "kem-record-as-registration",
    "register",
    "fndsa512",
    {
      pop: hex(fn.sign(ua.uaMessage(fn.kind, ua.POP_V2_TAG, B(kemRecords.find((k) => k.id === "fndsa512/v1").digest)))),
    },
    "UAPoP",
  ),
];

// --- nested.json: nested `msig` (spec 2026-11-02-msig-nested): its records in the order they register, in their own file because
// a family that has not taken the rule reads portable.json and refuses an `msig` member. Real verifiers: fndsa512, not the ML-DSA mock ---
const f0 = pq("fndsa512");
const f1 = pq("fndsa512", 1);
const f2 = pq("fndsa512", 2);
const p256 = classical("p256");
const ed = classical("ed25519");
const pqInner = msig("msig-inner-pq", 2, [
  [f0, 1],
  [f1, 1],
]);
const nativeInner = msig("msig-inner-native", 2, [
  [native, 1],
  [f0, 1],
]);
const nativeInner2 = msig("msig-inner-native-2", 2, [
  [native, 1],
  [f1, 1],
]);
const classicalInner = msig("msig-inner-classical", 1, [
  [p256, 1],
  [ed, 1],
]);
const nestedPq = msig("msig-nested-pq", 2, [
  [pqInner, 1],
  [f2, 1],
]);
export const nestedNative = msig("msig-nested-native", 2, [
  [nativeInner, 1],
  [f2, 1],
]);
export const nestedTwice = msig("msig-nested-twice", 2, [
  [nativeInner, 1],
  [nativeInner2, 1],
]); // N5: one native signature serves both slots
const nestedClassical = msig("msig-nested-classical", 2, [
  [classicalInner, 2],
  [f2, 1],
]); // a classical-dominant inner: an empty pop
// the minimal rule: T - weight(i) < N. `heavyInner` signed by both slots: its weight-2 slot alone reaches 2
const byId = (l) => [...l].sort((a, b) => (hex(a.ua) < hex(b.ua) ? -1 : 1));
const heavyInner = msig(
  "msig-inner-heavy",
  2,
  byId([f0, f1]).map((m, i) => [m, i + 1]),
  [1],
);
const heavyInnerOuter = msig("msig-nested-heavy-inner", 2, [
  [heavyInner, 1],
  [f2, 1],
]);
const heavyOuter = msig("msig-nested-heavy-outer", 2, [
  [pqInner, 2],
  [f2, 1],
]);
const innerIndex = (s) => s.members.findIndex((m) => m.kind === 0x0120);
const nestedRows = [
  registration(p256),
  registration(ed),
  registration(f0),
  registration(f1),
  registration(f2),
  registration(pqInner),
  registration(nativeInner),
  registration(nativeInner2),
  registration(classicalInner),
  registration(heavyInner, { signers: [1] }),
  registration(nestedPq),
  registration(nestedNative),
  registration(nestedTwice),
  registration(nestedClassical),
  registration(heavyInnerOuter),
  registration(heavyOuter, { signers: [innerIndex(heavyOuter)] }),
];
// a `pop` with a slot of an inner that accepted by `acceptMembership`: registers after that acceptance, on a copy after its replay
const afterMsig = msig("msig-nested-after-acceptance", 2, [
  [classicalInner, 1],
  [f2, 1],
]);
const afterAcceptance = [registration(afterMsig)];
// CTR-UA-0032 (T66a): an msig holds no KEM key, so nested.json has no KEM record (the refusal: portable.json `msig-kem-record`)
const nestedKem = [];
const nestedPqzKey = SETS.map((set) => pqzKeyRecord(nestedNative, set));
/** An inner slot's acceptance: a threshold of its own accepted slots signs for it (spec §4); a leaf's as `membership`. */
const nestedMembership = (s, m) => {
  if (m.kind !== 0x0120) {
    const row = membership(s, m);
    return { ...row, members: [], stored: row.sig, storedHash: hex(keccak_256(B(row.sig))) };
  }
  const r = ua.membershipMessage({ ua: s.ua, member: m.ua });
  const list = m.memberList(ua.innerDigest(m.ua, r.memberDigest), r.digest, m.signers);
  return {
    name: `${s.name}/${m.index}`,
    msig: s.name,
    ua: hex(s.ua),
    index: m.index,
    member: hex(m.ua),
    memberKind: m.kind,
    digest: hex(r.digest),
    message: hex(r.message),
    memberDigest: hex(r.memberDigest),
    sig: "0x",
    members: list.map((x) => ({ index: x.index, sig: hex(x.sig) })),
    stored: hex(encodeInnerSigs(list)),
    storedHash: hex(keccak_256(encodeInnerSigs(list))),
    typedData: r.typedData,
  };
};
// in the order they run: `msig-inner-classical` has an empty pop, so its signer accepts before it can accept its slot in the outer
const nestedMemberships = [
  ...classicalInner.members.map((m) => nestedMembership(classicalInner, m)),
  ...nestedClassical.members.map((m) => nestedMembership(nestedClassical, m)),
];
/** What `ua-rs` / clientkeys read to rebuild `md_I`: one row per `msig` slot of `s`, over the row's `memberDigest`. */
export const innerDigests = (r, s) =>
  s.members
    .filter((m) => m.kind === 0x0120)
    .map((m) => ({ index: m.index, inner: hex(m.ua), memberDigest: hex(ua.innerDigest(m.ua, B(r.memberDigest))) }));
// requireAuthorized: chain-bound, a native leaf over UAAuth in its registry's domain (context A, gen 1), `metatx`, not portable
const authMd = ua.memberDigest(nestedNative.ua, ua.uaMessage(0x0120, ua.purposeTag("metatx"), DIGEST));
export const leafAuth = (md) => ecdsa(nativeSk, uaAuthMd(md));
const authRow = (name, valid, list) => ({
  name,
  valid,
  ua: hex(nestedNative.ua),
  purposeTag: hex(ua.purposeTag("metatx")),
  digest: hex(DIGEST),
  memberDigest: hex(authMd),
  sig: hex(encodeMemberSigs(list)),
  uaSig: ua.uaSig({ members: list }),
});
const authGood = () => nestedNative.memberList(authMd, Z, [0, 1], leafAuth);
const withSlot = (list, i, f) => list.map((x, j) => (j === i ? f(x) : x));
const innerSlot = innerIndex(nestedNative);
const leafSlot = 1 - innerSlot;
const authorizations = [
  authRow("two-levels", true, authGood()),
  authRow(
    "one-level-short",
    false,
    nestedNative
      .memberList(authMd, Z, [0, 1], leafAuth)
      .map((x) =>
        x.members.length ? { ...x, members: nativeInner.memberList(authMd, Z, nativeInner.signers, leafAuth) } : x,
      ),
  ),
  authRow(
    "inner-below-threshold",
    false,
    withSlot(authGood(), innerSlot, (x) => ({ ...x, members: x.members.slice(0, 1) })),
  ),
  authRow(
    "sig-on-msig-slot",
    false,
    withSlot(authGood(), innerSlot, (x) => ({ ...x, sig: new Uint8Array(1).fill(1) })),
  ),
  authRow(
    "list-on-signing-slot",
    false,
    withSlot(authGood(), leafSlot, (x) => ({ ...x, members: [{ index: 0, sig: new Uint8Array(65) }] })),
  ),
];
// --- the negatives: one change from a pop that registers; `error` the registry's, row by row a client's too ---
const raw = (s, indices, nativeSig) => {
  const r = nestedRows.find((x) => x.name === s.name);
  return {
    r,
    md: B(r.memberDigest),
    typed: B(r.registrationDigest),
    list: s.memberList(B(r.memberDigest), B(r.registrationDigest), indices, nativeSig),
  };
};
const nestedNeg = (name, s, list, error = "UAPoP") => ({
  name,
  row: s.name,
  error,
  pop: hex(encodeMemberSigs(list)),
  popTyped: ua.uaSig({ members: list }).members,
});
const good = (s) => raw(s, [0, 1]).list;
const nestedNegatives = [
  nestedNeg(
    "list-on-signing-slot",
    nestedPq,
    withSlot(good(nestedPq), 1 - innerIndex(nestedPq), (x) => ({
      ...x,
      members: [{ index: 0, sig: new Uint8Array(1).fill(1) }],
    })),
  ),
  nestedNeg(
    "sig-on-msig-slot",
    nestedPq,
    withSlot(good(nestedPq), innerIndex(nestedPq), (x) => ({ ...x, sig: new Uint8Array(1).fill(1) })),
  ),
  nestedNeg(
    "no-list-on-msig-slot",
    nestedPq,
    withSlot(good(nestedPq), innerIndex(nestedPq), (x) => ({ ...x, members: [], sig: new Uint8Array(666).fill(1) })),
  ),
  nestedNeg(
    "inner-below-threshold",
    nestedPq,
    withSlot(good(nestedPq), innerIndex(nestedPq), (x) => ({ ...x, members: x.members.slice(0, 1) })),
  ),
  nestedNeg(
    "inner-index-past-the-members",
    nestedPq,
    withSlot(good(nestedPq), innerIndex(nestedPq), (x) => ({
      ...x,
      members: [x.members[0], { ...x.members[1], index: 2 }],
    })),
  ),
  nestedNeg(
    "inner-unsorted",
    nestedPq,
    withSlot(good(nestedPq), innerIndex(nestedPq), (x) => ({ ...x, members: [...x.members].reverse() })),
  ),
  nestedNeg(
    "inner-leaf-bad-signature",
    nestedPq,
    withSlot(good(nestedPq), innerIndex(nestedPq), (x) => ({
      ...x,
      members: x.members.map((y, j) => (j === 0 ? { ...y, sig: new Uint8Array(y.sig.length).fill(1) } : y)),
    })),
  ),
  // one level short: the leaves signed the outer's member digest, not md_I
  nestedNeg(
    "one-level-short",
    nestedPq,
    withSlot(good(nestedPq), innerIndex(nestedPq), (x) => {
      const { md, typed } = raw(nestedPq, []);
      return { ...x, members: pqInner.memberList(md, typed, pqInner.signers) };
    }),
  ),
  // the same inner, the list of another outer: md_I holds md_U
  nestedNeg(
    "list-of-another-outer",
    nestedTwice,
    withSlot(good(nestedTwice), innerIndex(nestedTwice), (x) => {
      const { md, typed } = raw(nestedNative, []);
      return { ...x, members: nativeInner.memberList(ua.innerDigest(nativeInner.ua, md), typed, nativeInner.signers) };
    }),
  ),
  // TS-D4 at the inner level: a native leaf's portable signature is the typed digest, never UAAuth
  nestedNeg("native-leaf-uaauth", nestedNative, raw(nestedNative, [0, 1], leafAuth).list),
  // N6: a redundant signature at either level
  nestedNeg(
    "inner-not-minimal",
    heavyInnerOuter,
    withSlot(good(heavyInnerOuter), innerIndex(heavyInnerOuter), (x) => {
      const { md, typed } = raw(heavyInnerOuter, []);
      return { ...x, members: heavyInner.memberList(ua.innerDigest(heavyInner.ua, md), typed, [0, 1]) };
    }),
  ),
  nestedNeg("outer-not-minimal", heavyOuter, good(heavyOuter)),
  // CTR-UA-0037 one level down: afterAcceptance's own pop before the memberships rows run. A pop accepts the slots of its own record only, so the
  // slot of msig-inner-classical it uses is not accepted yet
  nestedNeg(
    "inner-slot-not-accepted",
    afterMsig,
    afterMsig.memberList(
      B(afterAcceptance[0].memberDigest),
      B(afterAcceptance[0].registrationDigest),
      afterMsig.signers,
    ),
  ),
];
/** A structure the registry refuses by its records: `registerMsig` reverts `UAMemberUnknown(member)`, no signature reached. */
const refused = (name, s, member) => ({
  name,
  keyData: hex(s.keyData),
  ua: hex(s.ua),
  structure: ua.msigStructure(s.keyData),
  member: hex(member.ua),
  error: "UAMemberUnknown",
});
const unregistered = msig("msig-inner-unregistered", 1, [[f2, 1]]);
const structures = [
  refused("third-level", msig("msig-third-level", 1, [[nestedPq, 1]]), pqInner), // listing U names U's own `msig` member (N1)
  refused("inner-not-registered", msig("msig-outer-of-unregistered", 1, [[unregistered, 1]]), unregistered),
];
const inners = (...l) => Object.fromEntries(l.map((m) => [hex(m.ua), hex(m.keyData)]));
const eligibility = [
  ["a PQ-eligible inner counts as PQ", nestedPq, inners(pqInner), true],
  [
    "an inner with a native member, classical below its threshold, counts as PQ",
    nestedNative,
    inners(nativeInner),
    true,
  ],
  [
    "a classical-dominant inner counts its whole outer weight as classical",
    nestedClassical,
    inners(classicalInner),
    false,
  ],
].map(([reason, s, inner, eligible]) => ({ reason, keyData: hex(s.keyData), inner, eligible }));
const nestedNote =
  "Generated by clients/clientkeys/scripts/ua-portable-vectors.mjs; never edit by hand. Nested msig (spec 2026-11-02-msig-nested, " +
  "CTR-UA-09): every row the same shape as portable.json's. registrations: in the order they register, each record's member first. An msig slot is " +
  "MemberSig{index, members: InnerSig{index, sig}[], sig: 0x}, a signing slot MemberSig{index, [], sig}. md_I = keccak256(I | ua_msg(0x0120, member, md_U)): " +
  "innerDigests[j].memberDigest, for the row's memberDigest md_U; a derived leaf of I signs under member over md_I, a native leaf the row's typed digest " +
  "in the portable purposes and UAAuth(id, member, md_I) elsewhere (context A of structures.json, gen 1). msig-nested-twice: one native signature serves both " +
  "slots of that record (N5). kemRecords: none (CTR-UA-32: an msig holds no KEM key). pqzKeyRecords: as portable.json's. memberships: acceptMembership(ua, MemberSig{index, members, sig}) in the order " +
  "they run, a member of msig kind by its accepted slots over innerDigest(member, memberDigest) (sig 0x); stored: the bytes UAMemberSig then " +
  "carries, sig, or abi.encode(InnerSig[]) for an msig member; storedHash = keccak256(stored), what memberSigHashOf(ua, index) then returns " +
  "(owner 2026-11-03: state keeps the hash, the event the bytes). afterAcceptance: a registration whose pop uses a slot accepted by a memberships row: on another " +
  "registry the same bytes register once that row is replayed from stored, checked against storedHash, with no new signature (CTR-UA-37). authorizations: requireAuthorized(ua, purposeTag, " +
  "digest, UASig{0x, 0x, members}), valid or refused UAUnauthorized, on the state after registrations (accepted: each msig row's popSigners). negatives: " +
  "registerMsig of `row` (a registrations or afterAcceptance row) with `pop`, refused with `error`, every member signature otherwise as a registering one, " +
  "on the state after the registrations rows up to msig-nested-pq; inner-slot-not-accepted: afterAcceptance's own pop, before the memberships rows accept " +
  "the inner slot it uses (a pop accepts the slots of its own record only). structures: registerMsig refused UAMemberUnknown(member) by the records (a third level, an unregistered inner). eligibility: " +
  "msig_pqz_eligible(keyData) with inner = id -> key data. All of it UNAUDITED.";
const nestedBuild = () => ({
  note: nestedNote,
  version: 1,
  registrations: nestedRows.map((r) => {
    const s = [
      pqInner,
      nativeInner,
      nativeInner2,
      classicalInner,
      heavyInner,
      nestedPq,
      nestedNative,
      nestedTwice,
      nestedClassical,
      heavyInnerOuter,
      heavyOuter,
    ].find((x) => x.name === r.name);
    return s && r.memberDigest ? { ...r, innerDigests: innerDigests(r, s) } : r;
  }),
  kemRecords: nestedKem,
  pqzKeyRecords: nestedPqzKey,
  memberships: nestedMemberships,
  afterAcceptance,
  authorizations,
  negatives: nestedNegatives,
  structures,
  eligibility,
});

// --- updateMsig (CTR-UA-0044, TODO 3ze): one registry per update, version = stored + 1, signed by a quorum of the STORED structure:
// a native member over the typed digest itself, a derived member over uaMessage(kind, member, memberDigest), an msig member by its own
// list over innerDigest(member, memberDigest). The target: every slot (stored ones keep kind and id), enabled bit i = slot i ---
const updMsig = msig("msig-update", 2, [
  [native, 1],
  [ml1, 1],
  [ml2, 1],
]);
const updNested = msig("msig-update-nested", 2, [
  [pqInner, 1],
  [ml2, 1],
]);
const slotOf = (s, m) => s.members.find((x) => hex(x.ua) === hex(m.ua)).index;
function msigUpdateRow(name, s, { disable = [], append = [], threshold }, signers, ctx, signedFor = ctx) {
  const members = s.members
    .map((m) => ({ kind: m.kind, id: hex(m.ua), weight: m.weight }))
    .concat(append.map(([m, w]) => ({ kind: m.kind, id: hex(m.ua), weight: w })));
  let enabled = (1n << BigInt(members.length)) - 1n;
  for (const m of disable) enabled &= ~(1n << BigInt(slotOf(s, m)));
  const f = {
    ua: s.ua,
    chainUid: ctx.chainUid,
    registry: ctx.registry,
    version: 1,
    threshold,
    members,
    enabled,
    validUntilBlock: 1000,
  };
  const m = ua.msigUpdateMessage(f);
  const signed =
    signedFor === ctx ? m : ua.msigUpdateMessage({ ...f, chainUid: signedFor.chainUid, registry: signedFor.registry });
  const list = s.memberList(B(hex(signed.memberDigest)), B(hex(signed.digest)), signers);
  const inner = s.members
    .filter((x) => x.kind === 0x0120)
    .map((x) => ({ member: hex(x.ua), innerDigest: hex(ua.innerDigest(x.ua, m.memberDigest)) }));
  return {
    name,
    ua: hex(s.ua),
    stored: hex(s.keyData),
    chainUid: ctx.chainUid,
    registry: ctx.registry,
    version: 1,
    threshold,
    members,
    enabled: enabled.toString(10),
    validUntilBlock: 1000,
    digest: hex(m.digest),
    message: hex(m.message),
    memberDigest: hex(m.memberDigest),
    ...(inner.length ? { innerDigests: inner } : {}),
    typedData: m.typedData,
    signers,
    sigs: hex(encodeMemberSigs(list)),
    args: { ...m.args, sigs: ua.uaSig({ members: list }).members },
    ...(signedFor === ctx
      ? {}
      : { signedFor: { chainUid: signedFor.chainUid, registry: signedFor.registry }, error: "UAUnauthorized" }),
  };
}
const disableAppend = { disable: [ml2], append: [[fn, 1]], threshold: 2 };
const msigUpdates = [
  msigUpdateRow("disable-append", updMsig, disableAppend, [slotOf(updMsig, native), slotOf(updMsig, ml1)], contexts.A),
  msigUpdateRow(
    "nested",
    updNested,
    { append: [[fn, 1]], threshold: 2 },
    [slotOf(updNested, pqInner), slotOf(updNested, ml2)],
    contexts.A,
  ),
  // negatives: the same update signed for another chain word (context B), for another registry of the same chain word (context D)
  msigUpdateRow(
    "signed-for-another-chain",
    updMsig,
    disableAppend,
    [slotOf(updMsig, native), slotOf(updMsig, ml1)],
    contexts.A,
    contexts.B,
  ),
  msigUpdateRow(
    "signed-for-another-registry",
    updMsig,
    disableAppend,
    [slotOf(updMsig, native), slotOf(updMsig, ml1)],
    contexts.A,
    contexts.D,
  ),
];

// --- the record checks after an update (CTR-UA-0044): msig-update after `disable-append` (ml2 disabled, fndsa512 appended and accepted),
// every record signed by and judged on the CURRENT structure; `current` the CTR-UA-0009 bytes msigOf returns, `enabled` msigStateOf's ---
const updSlots = [...updMsig.members, { ...fn, weight: 1, index: updMsig.members.length }];
const updEnabled = (1n << BigInt(updSlots.length)) - 1n - (1n << BigInt(slotOf(updMsig, ml2)));
const updCurrent = ua.encodeMsig(
  2,
  updSlots.map((m) => ({ kind: m.kind, id: m.ua, weight: m.weight })),
);
const updEligible = ua.encodeMsig(
  2,
  updSlots
    .filter((m) => (updEnabled >> BigInt(m.index)) & 1n)
    .map((m) => ({ kind: m.kind, id: m.ua, weight: m.weight })),
);
/** `[{index, members: [], sig}]` of the current slots `who` over `md` (a native leaf over `nativeOver`, the typed digest or UAAuth). */
const updList = (md, nativeOver, who) =>
  who.map((m) => ({
    index: m.index,
    members: [],
    sig: ua.isNativeKind(m.kind) ? ecdsa(nativeSk, nativeOver) : m.sign(ua.uaMessage(m.kind, MEMBER, md)),
  }));
const updNow = [updSlots.find((m) => m.kind === 0x0001), updSlots[updSlots.length - 1]]; // native + the appended fndsa512
const updOld = [updSlots[slotOf(updMsig, ml1)], updSlots[slotOf(updMsig, ml2)]].sort((x, y) => x.index - y.index); // ml2 disabled
const sortSlots = (l) => [...l].sort((x, y) => x.index - y.index);
// CTR-UA-0074: the update is version 1; a stored msig signature is `abi.encode(MemberSig[])` followed by that tag, a `UASig.signature` and
// an msig member slot's `sig` are the tag itself
const updTag = ua.versionTag(1);
const updRecord = (name, who, version, tag = updTag) => {
  const pqzKey = pqzKeyOf(SETS[0], ` msig-update${version ? ` v${version}` : ""}`);
  const common = { ua: updMsig.ua, keyData: updEligible, pqzKey, pqzPop: pqzPopOf(SETS[0]) };
  const m = version ? ua.pqzKeyVersionRecordOf(0x0120, { ...common, version }) : ua.pqzKeyRecordMessage(0x0120, common);
  const list = updList(m.memberDigest, m.recordDigest, sortSlots(who));
  return {
    name,
    entry: "setPqzKey",
    version,
    pqzKey: hex(pqzKey),
    pqzPopHash: hex(m.pqzPopHash),
    recordDigest: hex(m.recordDigest),
    memberDigest: hex(m.memberDigest),
    sig: hex(concatBytes(encodeMemberSigs(list), tag)),
    valid: who === updNow && tag === updTag,
  };
};
const updAccept = (() => {
  const appended = updSlots[updSlots.length - 1];
  const r = ua.membershipMessage({ ua: updMsig.ua, member: appended.ua });
  return {
    name: "appended-slot-accepts",
    entry: "acceptMembership",
    index: appended.index,
    member: hex(appended.ua),
    sig: hex(appended.sign(ua.uaMessage(appended.kind, MEMBER, r.memberDigest))),
    valid: true,
  };
})();
const updAuthMd = ua.memberDigest(updMsig.ua, ua.uaMessage(0x0120, ua.purposeTag("metatx"), DIGEST));
const updAuth = (name, who, tag = updTag) => ({
  name,
  entry: "requireAuthorized",
  purposeTag: hex(ua.purposeTag("metatx")),
  digest: hex(DIGEST),
  signature: hex(tag),
  sig: hex(encodeMemberSigs(updList(updAuthMd, uaAuthMd(updAuthMd), sortSlots(who)))),
  valid: who === updNow && tag === updTag,
});
// a registration whose `pop` names the updated msig as a member: its slot signs by the inner's CURRENT quorum
const updOuter = msig("msig-update-outer", 2, [
  [updMsig, 1],
  [ml, 1],
]);
const updOuterRow = (() => {
  const inner = (id) => (id === hex(updMsig.ua) ? updEligible : null);
  const m = ua.holderPopMessage(0x0120, { ua: updOuter.ua, keyData: updOuter.keyData, inner });
  const md = B(hex(m.memberDigest));
  const typed = B(hex(m.registrationDigest));
  const list = sortSlots(
    updOuter.members.map((x) =>
      x.kind === 0x0120
        ? {
            index: x.index,
            members: updList(ua.innerDigest(updMsig.ua, md), typed, sortSlots(updNow)).map(({ index, sig }) => ({
              index,
              sig,
            })),
            sig: updTag,
          }
        : { index: x.index, members: [], sig: x.sign(ua.uaMessage(x.kind, MEMBER, md)) },
    ),
  );
  return {
    name: "outer-pop-by-current-quorum",
    entry: "registerMsig",
    ua: hex(updOuter.ua),
    keyData: hex(updOuter.keyData),
    registrationDigest: hex(m.registrationDigest),
    pop: hex(encodeMemberSigs(list)),
    valid: true,
  };
})();
const msigUpdated = {
  ua: hex(updMsig.ua),
  keyData: hex(updMsig.keyData),
  current: hex(updCurrent),
  enabled: updEnabled.toString(10),
  version: 1,
  rows: [
    updRecord("pqz-key-by-current-quorum", updNow, 0),
    updRecord("pqz-key-by-disabled-slot", updOld, 0),
    updRecord("pqz-key-version-by-current-quorum", updNow, 1),
    updAccept,
    updAuth("authorized-by-current-quorum", updNow),
    updAuth("refused-with-disabled-slot", updOld),
    updOuterRow,
    // CTR-UA-0074: the current quorum under the tag of version 0 (none): the first structure, where the appended signer is no slot
    updRecord("pqz-key-by-current-quorum-without-tag", updNow, 0, new Uint8Array(0)),
    updAuth("authorized-by-current-quorum-without-tag", updNow, new Uint8Array(0)),
  ],
};

// the scoped PQZ key records (K3-0003, CTR-UA-0043) of the same updated msig: `setPqzScopedKey` judged and signed by its CURRENT structure
// (merge note of 3ze with the three-key model); a scoped record names its chain word, so these rows stay out of `msigUpdated`
const SCOPE = `0x${"5c".repeat(20)}`;
const updScoped = (name, who, scope, error, openKem = new Uint8Array(0)) => {
  const pqzKey = pqzKeyOf(SETS[0], ` msig-update scoped ${name}`);
  const pqzPopHash = keccak_256(pqzPopOf(SETS[0]));
  const shared = scope === `0x${"00".repeat(20)}`;
  const r = {
    ua: updMsig.ua,
    keyClass: shared ? 2 : 3,
    chainUid: contexts.A.chainUid,
    token: scope,
    version: 0n,
    pqzKeyHash: ua.keyHashOf(0x0142, pqzKey),
    pqzPopHash,
    openKemHash: openKem.length ? keccak_256(openKem) : new Uint8Array(32),
    validUntilBlock: 1000n,
  };
  const recordDigest = pqzScopedKeyRecordDigest(r);
  const md = ua.memberDigest(updMsig.ua, ua.uaMessage(0x0120, PURPOSE_PQZ_SCOPED_KEY, recordDigest));
  return {
    name,
    entry: "setPqzScopedKey",
    scope,
    chainUid: contexts.A.chainUid,
    version: 0,
    pqzKey: hex(pqzKey),
    pqzPopHash: hex(pqzPopHash),
    openKem: hex(openKem),
    validUntilBlock: 1000,
    recordDigest: hex(recordDigest),
    memberDigest: hex(md),
    sig: hex(concatBytes(encodeMemberSigs(updList(md, recordDigest, sortSlots(who))), updTag)),
    ...(error ? { error } : {}),
  };
};
const msigScopedKeyRecords = {
  ua: msigUpdated.ua,
  keyData: msigUpdated.keyData,
  current: msigUpdated.current,
  enabled: msigUpdated.enabled,
  rows: [
    updScoped("scoped-key-by-current-quorum", updNow, SCOPE),
    updScoped("scoped-key-by-disabled-slot", updOld, SCOPE, "UAUnauthorized"),
    updScoped("scoped-key-with-opening-by-current-quorum", updNow, SCOPE, undefined, KEM[Object.keys(KEM)[0]][0]),
    updScoped("scoped-key-of-scope-zero", updNow, `0x${"00".repeat(20)}`, "UAPqzHolder"),
  ],
};

const tag = (t) => ({ tag: t, hash: hex(keccak_256(new TextEncoder().encode(t))) });
const note = [
  "Generated by clients/clientkeys/scripts/ua-portable-vectors.mjs (src/ua.js, @noble/curves 2.4.0, @noble/post-quantum 0.7.1); " +
    "never edit by hand. UA-8 portable registrations as typed EIP-712 records (typed-signing TS-D1 ... TS-D4): domain " +
    'EIP712Domain(string name,string version) = ("SCaaS UA Portable", "1"), no chain id, verifying contract or salt (typed.*); ' +
    "typed(s) = keccak256(0x1901 | typed.domainSeparator | hashStruct(s)); no chain and no registry anywhere but msigUpdates (CTR-UA-44: one update per registry, below).",
  "KEM keys (CTR-UA-32): kemPk = scheme byte | key; kemScheme 1 = ML-KEM-1024 + X25519, 0x01 | ek (1,568 B) | X25519 pk (32 B) = " +
    "kemPkLength bytes; scheme 2 (ML-KEM-1024 + HQC + X25519) is reserved and refused (UAKemScheme), as is every other scheme byte; " +
    "an empty key or a key of another length than its scheme's is UAKemKeyLength.",
  "Digests: pqzKeyHash = keccak256(PQZ_KEY_GROUP | pqzKey) (keyHash of scheme 0x0142, not a plain keccak; the key is of a set's " +
    "length, else UAKeyData); pqzPopHash = keccak256(pqzPop); kemRecordHash = hashStruct(UAKemRecord{ua, version, scheme = " +
    "kemPk[0], kemPkHash = keccak256(kemPk)}) of the register key, always version 0 (owner 2026-10-31: register takes no KEM " +
    "version), the zero record UAKemRecord{ua, 0, 0, 0} " +
    "when there is none (a present record has scheme != 0: version 0 with scheme 0 is UAKemScheme); portableRecordDigest = typed(UAPortableRecord{ua, kind, pqzKeyHash, kem}) (kind = the " +
    "registering kind, uint16); registrationDigest = typed(UARegistration{record, pqzPopHash = attrs.pqzPopHash}); popMessage = " +
    "ua_msg(kind, PURPOSE_POP_V2, registrationDigest); pqzRegMessage = ua_msg(0x0142, PURPOSE_POP_V2, portableRecordDigest) (the " +
    "R_REG message); kemRecords: structHash = hashStruct(UAKemRecord), digest = typed(UAKemRecord), signed as ua_msg(kind, " +
    "PURPOSE_KEM, digest); PQZ key record (setPqzKey): pqzKeyDigest = typed(UAPqzKey{ua, pqzKeyHash}) (its R_REG message: " +
    "ua_msg(0x0142, PURPOSE_PQZ_KEY, pqzKeyDigest)), recordDigest = typed(UAPqzKeyRecord{UAPqzKey{ua, pqzKeyHash}, pqzPopHash}), " +
    "signed as ua_msg(kind, PURPOSE_PQZ_KEY, recordDigest). typedData = the eth_signTypedData_v4 JSON of the signed record " +
    "(hashTypedData(typedData) = registrationDigest / digest / recordDigest). Absent attributes are empty / 0.",
  "PQZ key: set once per chain, by register or later by setPqzKey(ua, pqzKey, pqzPopHash, sig), which is accepted only while " +
    "the registration has no PQZ key (UAPqzKeySet otherwise; holder rules as register). Client rule: one PQZ key per UA, " +
    "ever (a UA that signs records for two PQZ keys can end with different keys on different chains).",
  "msig: a derived member signs memberDigest = keccak256(ua | message) of the portable message (popMessage, the KEM record " +
    "message, the PQZ key record message) under member; a slot carries no key data. A code-less native EOA member " +
    "(its own key only) signs the record's typed digest itself, typedDigest = registrationDigest / digest / recordDigest (what " +
    "eth_signTypedData_v4 of typedData returns), 65-byte r | s | v, low-s, v in {27, 28}; EIP-191 personal_sign " +
    "is refused (native-member-personal-sign). Only for PURPOSE_POP_V2, PURPOSE_KEM and PURPOSE_PQZ_KEY; every other purpose " +
    "stays UAAuth (chain-bound EIP-712: CTR-MTX-14). A contract member answers ERC-1271 isValidSignature(typedDigest, sig) on " +
    "each chain: portable only where that wallet exists with the same behaviour.",
  "Acceptance (CTR-UA-37): memberships[i] = acceptMembership(ua, MemberSig{index, [], sig}) of the member at slot index of the msig " +
    "row msig: digest = typed(UAMembership{ua, member}), message = ua_msg(0x0120, PURPOSE_MEMBERSHIP, digest), memberDigest = " +
    "keccak256(ua | message); a native member signs digest itself (ECDSA, or ERC-1271 over it), a derived member signs " +
    "ua_msg(memberKind, member, memberDigest) under member. The same signature on every registry; no nonce.",
  "Typed arguments (typed-signing R1, TS-D10 ... TS-D12; the byte fields above stay): registrations[i].args = the named " +
    "arguments of register(kind, keyData, attrs, pop, pqzPop) (a single key) or registerMsig(structure, attrs, pop, pqzPop) (an msig: " +
    "structure = {threshold, members: [{kind, id, weight}]} assembled by the registry to keyData, pop = [{index, members, sig}] hashed " +
    "as abi.encode(MemberSig[]); owner 2026-11-03: an msig stores keccak256 of it, popOf returns those 32 bytes, and per slot " +
    "memberSigHashes[k] = {index, hash: keccak256(sig, or abi.encode(InnerSig[]) for an msig member)} = memberSigHashOf(ua, index), the bytes " +
    "in that slot's UAMemberSig; CTR-UA-33 Change 2026-11-08 (T66a): popSlotsOf(ua) returns (popSigners, memberSigHashes[].hash), the " +
    "slots that signed the pop, kept in state at registration and never moved by acceptMembership), with attrs = {pqzKey, pqzPopHash, kem: KemKey{scheme, mlkemEk, x25519} (kemPk = scheme | mlkemEk | " +
    "x25519, the empty key = none), kemPkHash}; registrations[i].kemCommit (KEM rows) = the same registration with the KEM record's " +
    "hash only (kem = {scheme, 0x, 0}, kemPkHash = keccak256(kemPk); the same pop: the record words are equal) and its fill = " +
    "setKemKey(ua, 0, kem, sig = UASig{0x, 0x, []}), open to anyone (owner 2026-10-31: only when the full key does not fit one " +
    "transaction; every version write-once); kemRecords[i].args = setKemKey(ua, version, kem, sig) and pqzKeyRecords[i].args = " +
    "setPqzKey(ua, pqzKey, pqzPopHash, sig) with sig = UASig{keyData, signature, members} (a single key: signature = sig; an msig: " +
    "members, never keyData). attrs.kemVersion is gone (R1). typed-signing R1b (TS-D13): the webauthn-p256 row's args = " +
    "registerWebAuthn(key = {x, y, rpIdHash}, attrs, pop, pqzPop), the registry assembling keyData = x | y | rpIdHash (register(0x0100, " +
    "...) is refused); MuSig2 / FROST keys register by registerMuSig2 / registerFrost(kind, key, attrs, pop, pqzPop) (clientkeys " +
    "typedKey; no row here).",
  "Rows: registrations[i] = register(kind, keyData, attrs, pop, pqzPop); kemRecords[i] = setKemKey(ua, version, kemPk, sig) " +
    "(id = name/vN, versions 1-3, each its own key; the KEM holders are the single PQ kinds only: CTR-UA-32, an msig holds no KEM key, " +
    "its register with one (msig-with-kem/<set>) and its record (msig-kem-record) are UAKemHolder; version 0 is the registration's key, stored by register, never by setKemKey: " +
    "UAKemVersion; every version is write-once); pqzKeyRecords[i] = setPqzKey(ua, 0, pqzKey, pqzPopHash, sig) (group 3g: version 0) " +
    "for a UA registered without a PQZ key (its proof bytes for storePqzPop: the set's filler, registrations " +
    '"mldsa65/<set>".pqzPop). pqzPop rows are filler of a real R_REG proof\'s length per set, not proofs.',
  "Group 3g (spec 2026-11-06-pqz-key-versions, KV-1, KV-2): pqzKeyVersions[i] = setPqzKey(ua, version, pqzKey, pqzPopHash, sig) for " +
    "version 1, then 2, after the UA's pqzKeyRecords row (version 0), each version its own key and proof filler (pqzPop, for " +
    "storePqzPop(ua, version, pqzPop)): sig over uaMessage(kind, PURPOSE_PQZ_KEY, recordDigest), recordDigest = typed(" +
    "UAPqzKeyVersionRecord{ua, version, pqzKeyHash, pqzPopHash}), versionDigest = typed(UAPqzKeyVersion{ua, version, pqzKeyHash}) and " +
    "pqzRegMessage = uaMessage(0x0142, PURPOSE_PQZ_KEY, versionDigest) (the R_REG message). Version 0 keeps UAPqzKey / UAPqzKeyRecord. " +
    "pqzKeyVersionNegatives: setPqzKey of the pqzKeyVersions row mutation.row with mutation.set replaced, on the state where exactly " +
    "the versions mutation.stored of that UA are stored (0: its pqzKeyRecords row), refused with error.",
  "negatives: mutation.row names a row of registrations (entry register, storePqzPop, requireAuthorized), kemRecords by id " +
    "(setKemKey; mutation.kind: the kind of the record mutation.set.ua names, when not the row's) or pqzKeyRecords (setPqzKey); " +
    "mutation.set replaces fields (attrs.<field>, pqzPop, pop, ua, kemPk, sig, pqzPopHash, " +
    "purposeTag, digest, auth); mutation.registerWith gives the register call that precedes a storePqzPop row; mutation.otherKind " +
    "(record-kind-mismatch) is the kind the pop's record names instead of the row's. Attribute checks run " +
    'before the PoP; error is the registry\'s. A proof hash of keccak256("") (an empty proof) is UAPqzPopHash wherever a proof hash is ' +
    "signed, and storePqzPop refuses empty proof bytes.",
  "msigUpdates (CTR-UA-44): updateMsig(ua, version, structure, enabled, validUntilBlock, sigs, chainUid) on the registry of (chainUid, registry); " +
    "stored = the CTR-UA-09 bytes of the stored structure (never updated, version 0); members = every slot of the target, enabled bit i = slot i " +
    "(decimal); digest = typed(UAMsigUpdate{ua, chainUid, registry, version, threshold, members, enabled, validUntilBlock}), members an EIP-712 array " +
    "of UAMsigMember{kind, id, weight}; message = ua_msg(0x0120, msig-update, digest); memberDigest = keccak256(ua | message); innerDigests: an msig " +
    "member's keccak256(member | ua_msg(0x0120, member, memberDigest)). sigs = abi.encode(MemberSig[]) by the stored slots `signers`: a native member " +
    "over digest, a derived member over ua_msg(kind, member, memberDigest), an msig member by its list over its innerDigest. signedFor: the sigs " +
    "are over the same update for another chain word or another registry, refused UAUnauthorized where the row's (chainUid, registry) holds it. " +
    "msigUpdated (CTR-UA-44): the msig-update record after disable-append, every slot accepted: keyData its first structure (the id), current " +
    "msigOf's bytes, enabled msigStateOf's; each row a record check that reads the current structure (setPqzKey v0 / v1, acceptMembership of " +
    "the appended slot, requireAuthorized in context A, the registration of an outer whose pop names the msig), valid or refused UAUnauthorized; " +
    "a member is accepted iff enabled. CTR-UA-74: the msig is at version 1 (version), so a stored signature (setPqzKey, setPqzScopedKey sig) " +
    "is abi.encode(MemberSig[]) followed by the 8-byte big-endian tag, a requireAuthorized row's signature (UASig.signature) is the tag and " +
    "an msig member slot's sig (the outer's pop) its member's tag; a reader judges each row at the version its tag names (msigAt), and the " +
    "rows without-tag name version 0, the first structure, refused. msigScopedKeyRecords (K3-3, CTR-UA-43 with CTR-UA-44): setPqzScopedKey(ua, scope, version, pqzKey, pqzPopHash, " +
    "openKem, validUntilBlock, sig) of the same updated msig on the registry of context A: recordDigest = typed(UAPqzScopedKeyRecord{ua, keyClass " +
    "(2 at scope 0, else 3), chainUid, token = scope, version, pqzKeyHash, pqzPopHash, openKemHash = keccak256(openKem) (0: openKem empty), validUntilBlock}), sig by the " +
    "current slots over ua_msg(0x0120, pqz-scoped-key, recordDigest) as msigUpdated's; valid without error, else refused with error (scope 0: " +
    "no msig holds the shared key, ruling 9). The one other chain-bound section beside msigUpdates.",
  "registrationCalldata (zether-pool L3 Task 9, ZAP-0079's ABI-calldata row): the six registration entries' calldata " +
    "(selector = keccak256(entry(ABI types))[0:4] ‖ abi.encode(args)) with 0, 1 and 2 UAAttrs.paymentKems entries (family 1's " +
    "entry of payment_request.json's registration, then family 2's of its mldsaRegistration), on the bases of the rows above " +
    "(secp256k1, the first registerMsig and registerWebAuthn rows, blsMultiRegistrations[0]) and labelled bytes for " +
    "registerMuSig2 / registerFrost; uaRegistered: the event's ABI signature and topic 0. ABI encoding rows only: no " +
    "signature in them is checked against its row's UA.",
].join(" ");
// Zether pool L3 Task 9 (plan review U-18; ZAP-0079's ABI-calldata row): the registry's six registration entries'
// calldata with zero, one and two `UAPaymentKemAttr` entries, and `UARegistered`'s topic 0. The struct table is the
// registry's (`IUARegistry`; ua-rs `entries/mod.rs`, the node's `typed.rs` hold the same rows). ABI encoding rows only.
const REG_STRUCTS = {
  InnerSig: "uint16 index,bytes sig",
  MemberSig: "uint16 index,InnerSig[] members,bytes sig",
  UASig: "bytes keyData,bytes signature,MemberSig[] members",
  KemKey: "uint8 scheme,bytes mlkemEk,bytes32 x25519",
  UAPaymentKemAttr: "uint8 family,uint64 version,KemKey kem,UASig sig",
  UAAttrs: "bytes pqzKey,bytes32 pqzPopHash,KemKey kem,bytes32 kemPkHash,UAPaymentKemAttr[] paymentKems",
  MsigMember: "uint16 kind,bytes32 id,uint16 weight",
  MsigStructure: "uint16 threshold,MsigMember[] members",
  WebAuthnKey: "bytes32 x,bytes32 y,bytes32 rpIdHash",
  MuSig2Key: "bytes aggKey,bytes[] memberKeys",
  FrostMember: "bytes[] commitments,bytes r,bytes32 z",
  FrostKey: "bytes groupKey,uint16 threshold,FrostMember[] members",
  BlsMultiMember: "bytes key,uint16 weight",
  BlsMultiKey: "bytes aggKey,uint16 threshold,BlsMultiMember[] members",
};
const REG_ENTRIES = {
  register: "uint16 kind,bytes keyData,UAAttrs attrs,bytes pop,bytes pqzPop",
  registerMsig: "MsigStructure structure,UAAttrs attrs,MemberSig[] pop,bytes pqzPop",
  registerWebAuthn: "WebAuthnKey key,UAAttrs attrs,bytes pop,bytes pqzPop",
  registerMuSig2: "uint16 kind,MuSig2Key key,UAAttrs attrs,bytes pop,bytes pqzPop",
  registerFrost: "uint16 kind,FrostKey key,UAAttrs attrs,bytes pop,bytes pqzPop",
  registerBlsMulti: "BlsMultiKey key,UAAttrs attrs,bytes pop,bytes pqzPop",
};
const regFields = (list) => list.split(",").map((f) => f.split(" "));
const regAbiType = (t) => {
  if (t.endsWith("[]")) return `${regAbiType(t.slice(0, -2))}[]`;
  return REG_STRUCTS[t]
    ? `(${regFields(REG_STRUCTS[t])
        .map(([u]) => regAbiType(u))
        .join(",")})`
    : t;
};
const regAbiValue = (t, v) => {
  if (t.endsWith("[]")) return v.map((x) => regAbiValue(t.slice(0, -2), x));
  return REG_STRUCTS[t] ? regFields(REG_STRUCTS[t]).map(([u, n]) => regAbiValue(u, v[n])) : v;
};
function registrationCalldata(entry, args) {
  const fs = regFields(REG_ENTRIES[entry]);
  const types = fs.map(([t]) => regAbiType(t));
  const selector = keccak_256(utf8ToBytes(`${entry}(${types.join(",")})`)).subarray(0, 4);
  return {
    selector: hex(selector),
    calldata: hex(
      concatBytes(
        selector,
        abiEncode(
          types,
          fs.map(([t, n]) => regAbiValue(t, args[n])),
        ),
      ),
    ),
  };
}
const registrationCalldataSection = (() => {
  const pr = paymentRows();
  const kems = [pr.registration.attrs.paymentKems[0], pr.mldsaRegistration.attrs.paymentKems[0]];
  const argsOf = (name) => registrations.find((r) => r.name === name).args;
  const lbl = (s, n = 33) => hex(keccak_256(utf8ToBytes(`scaas.vectors.registration-calldata.${s}`)).subarray(0, n));
  const bases = {
    register: argsOf("secp256k1"),
    registerMsig: registrations.find((r) => r.args.entry === "registerMsig").args,
    registerWebAuthn: registrations.find((r) => r.args.entry === "registerWebAuthn").args,
    registerMuSig2: {
      kind: 0x0110,
      key: { aggKey: lbl("musig2-agg"), memberKeys: [lbl("musig2-m0"), lbl("musig2-m1")] },
      pop: lbl("musig2-pop", 64),
      pqzPop: "0x",
    },
    registerFrost: {
      kind: 0x0111,
      key: {
        groupKey: lbl("frost-group"),
        threshold: 2,
        members: [0, 1].map((i) => ({
          commitments: [lbl(`frost-c${i}0`), lbl(`frost-c${i}1`)],
          r: lbl(`frost-r${i}`),
          z: lbl(`frost-z${i}`, 32),
        })),
      },
      pop: lbl("frost-pop", 64),
      pqzPop: "0x",
    },
    registerBlsMulti: blsMultiRegistrations[0].args,
  };
  const event = "UARegistered(bytes32,uint16,bytes," + regAbiType("UAAttrs") + ",bytes32,bytes,uint8,uint8,uint8)";
  return {
    uaRegistered: { signature: event, topic0: hex(keccak_256(utf8ToBytes(event))) },
    rows: Object.keys(REG_ENTRIES).flatMap((entry) =>
      [0, 1, 2].map((n) => {
        const base = bases[entry];
        const args = {
          entry,
          ...base,
          attrs: { ...(base.attrs ?? registrations[1].args.attrs), paymentKems: kems.slice(0, n) },
        };
        delete args.entry;
        return { entry, paymentKemCount: n, args: { entry, ...args }, ...registrationCalldata(entry, args) };
      }),
    ),
  };
})();

const typedSection = {
  domain: ua.PORTABLE_DOMAIN,
  domainType: encodeType(ua.PORTABLE_TYPES, "EIP712Domain"),
  domainSeparator: hex(ua.portableDomainSeparator()),
  types: Object.fromEntries(
    Object.keys(ua.PORTABLE_TYPES)
      .filter((t) => t !== "EIP712Domain")
      .map((t) => [t, { type: encodeType(ua.PORTABLE_TYPES, t), typehash: hex(ua.PORTABLE_TYPEHASH[t]) }]),
  ),
};
const build = () => ({
  note,
  version: 2,
  typed: typedSection,
  tags: {
    PURPOSE_POP_V2: tag("scaas.ua.purpose.pop.v2"),
    PURPOSE_KEM: tag("scaas.ua.purpose.kem.v1"),
    PURPOSE_PQZ_KEY: tag("scaas.ua.purpose.pqz-key.v1"),
    PURPOSE_MEMBERSHIP: tag("scaas.ua.purpose.membership.v1"),
    PURPOSE_MSIG_UPDATE: tag("scaas.ua.purpose.msig-update.v1"),
    PQZ_KEY_GROUP: tag("scaas.ua.group.pqz-mlwe.v1"),
  },
  checked: ua.CHECKED,
  kemScheme: ua.KEM_SCHEME.mlkem1024X25519,
  kemPkLength: ua.KEM_PK_LENGTH,
  sets: PQZ_SETS,
  registrations,
  blsMultiRegistrations,
  kemRecords,
  pqzKeyRecords,
  pqzKeyVersions,
  memberships,
  negatives,
  pqzKeyVersionNegatives,
  msigUpdates,
  msigUpdated,
  msigScopedKeyRecords,
  registrationCalldata: registrationCalldataSection,
});

/** portable.json's exact text. */
export const portableJson = () => `${JSON.stringify(build(), null, 2)}\n`;
/** nested.json's exact text. */
export const nestedJson = () => `${JSON.stringify(nestedBuild(), null, 2)}\n`;

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const out = process.argv[2] ?? OUT;
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, "portable.json"), portableJson());
  writeFileSync(join(out, "nested.json"), nestedJson());
  console.log(
    `portable.json: ${registrations.length} registrations, ${kemRecords.length} KEM records, ${pqzKeyRecords.length} PQZ key ` +
      `records, ${memberships.length} memberships, ${negatives.length} negatives; written to ${out}`,
  );
}
