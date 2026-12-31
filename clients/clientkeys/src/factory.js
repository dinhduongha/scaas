// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The factory's chain-neutral addresses off chain (chain-neutral releases spec §2.1, §4; CTR-TOK-0029): the CREATE3 address of
// a creation, which depends only on the factory, the creator's UA id, the class, the kind and the salt, and the instance
// env appended to every clone's code. Against smartcontracts/vectors/factory/create3_kat.json (written by forge,
// Create3Kat.t.sol). The address says nothing about the version, the code or the configuration on a chain: read
// `infoOf(addr)` and the instance per chain (spec §4.3). UNAUDITED.
import { hex, fromHex, keccak_256, concatBytes, abiEncode, utf8ToBytes, intOf } from "./bytes.js";

/** `PUSH8 363d3d37363d34f0 RETURNDATASIZE MSTORE PUSH1 8 PUSH1 24 RETURN`: deposits the proxy's runtime. */
export const PROXY_INITCODE = "0x67363d3d37363d34f03d5260086018f3";
export const PROXY_INITCODE_HASH = hex(keccak_256(fromHex(PROXY_INITCODE)));
export const CLASS_TOKEN = 1;
export const CLASS_DEX = 2;

const addr = (a) => {
  const b = fromHex(a);
  if (b.length !== 20) throw new Error(`not an address: ${a}`);
  return b;
};
const b32 = (v, name) => {
  const b = fromHex(v);
  if (b.length !== 32) throw new Error(`${name}: 32 bytes`);
  return b;
};
const lastAddress = (h) => "0x" + hex(h).slice(-40);

/** `s = keccak256(abi.encode(creatorId, contractClass, kind, salt))`. */
export function create3Salt({ creatorId, contractClass, kind, salt }) {
  return hex(
    keccak_256(
      abiEncode(
        ["bytes32", "uint16", "uint16", "bytes32"],
        [hex(b32(creatorId, "creatorId")), BigInt(contractClass), BigInt(kind), hex(b32(salt, "salt"))],
      ),
    ),
  );
}

/** The CREATE2 proxy of `s` and the instance at its nonce 1: `{ s, proxy, instance }`. */
export function create3Address({ factory, creatorId, contractClass, kind, salt }) {
  const s = create3Salt({ creatorId, contractClass, kind, salt });
  const proxy = lastAddress(
    keccak_256(concatBytes(Uint8Array.of(0xff), addr(factory), fromHex(s), fromHex(PROXY_INITCODE_HASH))),
  );
  const instance = lastAddress(keccak_256(concatBytes(Uint8Array.of(0xd6, 0x94), addr(proxy), Uint8Array.of(0x01))));
  return { s, proxy, instance };
}

/** The env bytes of a clone: `chainUid ‖ registry ‖ govRouter ‖ smartKeyAccountImpl ‖ hedera ‖ nDeps ‖ deps ‖ nParams ‖
 *  params` (at most 7 deps, 2 params; ZTX-0025, was 5). */
export function chainEnvBytes({ chainUid, registry, govRouter, smartKeyAccountImpl, hedera, deps = [], params = [] }) {
  if (deps.length > 7 || params.length > 2) throw new Error("ChainEnv: at most 7 deps and 2 params");
  return concatBytes(
    b32(chainUid, "chainUid"),
    addr(registry),
    addr(govRouter),
    addr(smartKeyAccountImpl),
    Uint8Array.of(hedera ? 1 : 0),
    Uint8Array.of(deps.length),
    ...deps.map(addr),
    Uint8Array.of(params.length),
    ...params.map((p) => b32(p, "param")),
  );
}

const PROXY_HEAD = fromHex("0x363d3d373d3d3d363d73");
const PROXY_TAIL = fromHex("0x5af43d82803e903d91602b57fd5bf3");

/** The clone's runtime: the 45-byte EIP-1167 proxy of `implementation`, then the env. */
export function cloneRuntime(implementation, envBytes) {
  return concatBytes(PROXY_HEAD, addr(implementation), PROXY_TAIL, envBytes);
}

/** Its init code: `PUSH2 n RETURNDATASIZE DUP2 PUSH1 10 RETURNDATASIZE CODECOPY RETURN`, then the runtime. */
export function cloneInitCode(implementation, envBytes) {
  const rt = cloneRuntime(implementation, envBytes);
  return concatBytes(
    Uint8Array.of(0x61, rt.length >> 8, rt.length & 0xff, 0x3d, 0x81, 0x60, 0x0a, 0x3d, 0x39, 0xf3),
    rt,
  );
}

const RELEASE_KEY = {
  token: ["scaas.factory.release.token", ["uint8 kind", "uint64 version", "uint16 envVersion"]],
  dex: ["scaas.factory.release.dex", ["uint64 version", "uint16 envVersion"]],
  class: [
    "scaas.factory.release.class",
    [
      "uint16 contractClass",
      "uint16 kind",
      "uint64 version",
      "uint16 envVersion",
      "bytes4 initSelector",
      "bytes4 interfaceId",
    ],
  ],
};

/** Round 3r (spec 2026-11-10-admin-not-owner.md §5.6 table): the factory's release approval key, what `approvalOf` and
 *  `revokeApproval` take: `keccak256(abi.encode(keccak256(tag), chainUid, factory, <the deploy's fields>, initcodeHash,
 *  implArgsHash))`, `domain` one of `token`, `dex`, `class`; the fields by their names in the approval op's message. */
export function releaseApprovalKey(domain, m) {
  const [tag, fields] =
    RELEASE_KEY[domain] ??
    (() => {
      throw new Error(`no release domain ${domain}`);
    })();
  const ts = ["bytes32", "bytes32", "address", ...fields.map((f) => f.split(" ")[0]), "bytes32", "bytes32"];
  const vs = [
    hex(keccak_256(utf8ToBytes(tag))),
    hex(b32(m.chainUid, "chainUid")),
    m.factory,
    ...fields.map((f) => {
      const [t, n] = f.split(" ");
      return t.startsWith("uint") ? BigInt(m[n]) : m[n];
    }),
    hex(b32(m.initcodeHash, "initcodeHash")),
    hex(b32(m.implArgsHash, "implArgsHash")),
  ];
  return hex(keccak_256(abiEncode(ts, vs)));
}

// Fable recheck 3 R3-7 (NODE-JOB-0026): a creation's named config as the factory decodes it, field by field in the Solidity
// structs' order (IFactoryToken.TokenConfig, GovernanceLib.Roles, ISCaaSDex.DexConfig); `{ of: T }` is `T[]`.
// round 3zb (CTR-GOV-0029): `burner` the sixth seat; round 3zc (CTR-GOV-0030): `maxWrapSupply` after `maxSupply`. A config without
// either is refused by name (`config.roles.burner: missing`), never filled with a default.
const ROLES = [
  ["minter", "bytes32"],
  ["rateAdmin", "bytes32"],
  ["guardian", "bytes32"],
  ["issuer", "bytes32"],
  ["compliance", "bytes32"],
  ["burner", "bytes32"],
];
const LEG = [
  ["underlying", "address"],
  ["num", "uint256"],
  ["den", "uint256"],
];
const RATE = [
  ["rateDelay", "uint32"],
  ["maxRateStepBps", "uint16"],
];
const CONF = [
  ["auditorKey", "bytes"],
  ["shieldScale", "uint256"],
  ["maxShielded", "uint256"],
  ["confidentialFee", "uint256"],
  ["disclosureMode", "uint8"],
  ["auditorMode", "uint8"],
  ["minDecoyFee", "uint256"],
  ["pqzVerifyMode", "uint8"],
  ["pqzVerifierUA", "bytes32"],
  ["pqzVerifierFixed", "bool"],
  ["proofStore", "uint8"],
  ["verifierFee", "uint64"],
  ["verifierFeeMax", "uint64"],
  ["pqzOwnKey", "bool"],
  ["pqzOpening", "bool"],
  ["pqzProofCarry", "uint8"], // CTR-PQZ-0082: 0 `PROOF`, 1 `HASH`; 0 for every other kind
  // PQP-0001, ZAP-0001: the two anonymity designs' pool fields, `pqzPool` then `zetherPool`, every field named (`mode` too)
  [
    "pqzPool",
    [
      ["mode", "uint8"],
      ["hashMatrix", "uint8"],
      ["hashKind", "uint8"],
      ["ragequitMode", "uint8"],
      ["associationMode", "uint8"],
      ["aspUA", "bytes32"],
      ["auditorLink", "bool"],
      ["denominations", { of: "uint64" }],
      ["maxFee", "uint64"],
    ],
  ],
  [
    "zetherPool",
    [
      ["mode", "uint8"],
      ["denominations", { of: "uint64" }],
      ["ragequitMode", "uint8"],
      ["auditorLink", "bool"],
      ["associationMode", "uint8"],
      ["aspUA", "bytes32"],
      ["depositProofSystem", "uint8"],
    ],
  ],
]; // the three-key model (CTR-PQZ-0037); the pool fields (PQP-0001, ZAP-0001)
const REG = [
  ["complianceRegistry", "address"],
  ["requiredFlags", "uint64"],
  ["deniedFlags", "uint64"],
  ["termsHash", "bytes32"],
  ["taxRecipient", "bytes32"],
];
const CONFIG = {
  token: [
    ["name", "string"],
    ["symbol", "string"],
    ["decimals", "uint8"],
    ["features", "uint256"],
    ["lockedFeatures", "uint256"],
    ["admin", "bytes32"],
    ["roles", ROLES],
    ["initialSupply", "uint256"],
    ["initialHolder", "address"],
    ["legs", { of: LEG }],
    ["rate", RATE],
    ["conf", CONF],
    ["grantDelay", "uint64"],
    ["rescueTo", "address"],
    ["maxSupply", "uint256"],
    ["maxWrapSupply", "uint256"],
    ["reg", REG],
  ],
  dex: [
    ["admin", "bytes32"],
    ["relayerSharePpm", "uint32"],
    ["treasury", "address"],
    ["listedOnly", "bool"],
    ["grantDelay", "uint64"],
    ["rescueTo", "address"],
    ["features", "uint256"],
    ["lockedFeatures", "uint256"],
  ],
};

const typeOf = (t) =>
  typeof t === "string" ? t : t.of ? `${typeOf(t.of)}[]` : `(${t.map(([, x]) => typeOf(x)).join(",")})`;

function valueOf(t, v, path) {
  if (v === undefined) throw new Error(`${path}: missing`);
  if (t.of) {
    if (!Array.isArray(v)) throw new Error(`${path}: an array`);
    return v.map((x, i) => valueOf(t.of, x, `${path}[${i}]`));
  }
  if (Array.isArray(t)) {
    const extra = Object.keys(v).filter((k) => !t.some(([n]) => n === k));
    if (extra.length) throw new Error(`${path}: no field ${extra.join(", ")}`);
    return t.map(([n, x]) => valueOf(x, v[n], `${path}.${n}`));
  }
  if (t.startsWith("uint")) {
    // review R2 E-9: an integer as given (a bigint, a safe integer, decimal digits); `BigInt("")` / `BigInt(false)` are 0,
    // which would sign a pool's DEFAULT from a malformed mode
    const n = intOf(v, path);
    if (n < 0n || n >= 1n << BigInt(t.slice(4))) throw new Error(`${path}: out of ${t}`);
    return n;
  }
  return v;
}

/** `initArgs = abi.encode(config)` of a token (`kind` `token`) or DEX (`dex`) creation from its named config, every field
 *  named and none unknown; `initHash = keccak256(initArgs)` is what the creation signs. */
export function creationInitArgs(kind, config) {
  const t =
    CONFIG[kind] ??
    (() => {
      throw new Error(`no creation config ${kind}`);
    })();
  return hex(abiEncode([typeOf(t)], [valueOf(t, config, "config")]));
}

/** Owner 2026-11-12 (`mtxCreateInstance`, the per-class named form): the initializer call a known generic class takes from its
 *  named config, the bytes a creation sends as `initCall` (`initHash = keccak256(initCall)`). `PqChat` (class 3, kind 0):
 *  `initialize(bytes32 owner, uint8 sigStore)`, `sigStore` absent = 2 (CTR-CHAT-0023); `PqVault` (class 4, kind 0, CTR-PQV-0002):
 *  `initialize(bytes32 owner)`; `owner` 0 or the creator. Any other class: send its `initCall` bytes. */
export function instanceInitCall(contractClass, kind, config) {
  if (![3, 4].includes(Number(contractClass)) || Number(kind) !== 0)
    throw new Error(`class ${contractClass} kind ${kind}: no named config; send initCall`);
  const pqchat = Number(contractClass) === 3;
  const extra = Object.keys(config).filter((k) => k !== "owner" && !(pqchat && k === "sigStore"));
  if (extra.length) throw new Error(`config: no field ${extra.join(", ")}`);
  if (config.owner === undefined) throw new Error("config.owner: missing");
  const owner = b32(config.owner, "owner");
  if (!pqchat) return hex(concatBytes(keccak_256(utf8ToBytes("initialize(bytes32)")).subarray(0, 4), owner));
  // CTR-CHAT-0023 (owner 2026-11-23): the signature-storage setting, absent = 2 (sstore2, the default), else 0 (none) or 2
  const v = config.sigStore === undefined ? 2 : Number(config.sigStore);
  if (v !== 0 && v !== 2) throw new Error(`config.sigStore: 0 or 2, not ${config.sigStore}`);
  const w = new Uint8Array(32);
  w[31] = v;
  return hex(concatBytes(keccak_256(utf8ToBytes("initialize(bytes32,uint8)")).subarray(0, 4), owner, w));
}

// Public wraps (PWR-0004, PWR-0015; ua-rs `factory.rs`): `wrapKind` is "zether" or "pqz" (the ABI's `PublicWrapKind` 0 / 1),
// the token kind 3 / 5 lives only inside the address formula. Against public_wraps.json (PWR-0016).
const WRAP_KINDS = { zether: { abi: 0, tokenKind: 3 }, pqz: { abi: 1, tokenKind: 5 } };
const wrapKindOf = (k) => {
  if (!Object.hasOwn(WRAP_KINDS, k)) throw new Error(`PublicWrapKind: "zether" or "pqz", not ${String(k)}`);
  return WRAP_KINDS[k];
};

/** The public creation's salt `keccak256(abi.encode(underlying, uint8(d)))`, `d` 0, 2 or 6 (else `PublicWrapD`). */
export function publicWrapSalt({ underlying, d }) {
  if (![0, 2, 6].includes(d)) throw new Error(`PublicWrapD: 0, 2 or 6, not ${d}`);
  return hex(keccak_256(abiEncode(["address", "uint8"], [hex(addr(underlying)), BigInt(d)])));
}

/** The public wrap of `(underlying, wrapKind, d)` made by `factory`: the CREATE3 instance under the public creator id
 *  `bytes32(uint256(uint160(factory)))`, class `CLASS_TOKEN`, the token kind 3 / 5. It proves the arithmetic, not that the
 *  wrap exists. */
export function publicWrapAddress({ factory, underlying, wrapKind, d }) {
  const { tokenKind } = wrapKindOf(wrapKind);
  const salt = publicWrapSalt({ underlying, d });
  const creatorId = "0x" + "00".repeat(12) + hex(addr(factory)).slice(2);
  return create3Address({ factory, creatorId, contractClass: CLASS_TOKEN, kind: tokenKind, salt }).instance;
}

/** `createPublicWraps(address underlying, uint8 kind)`'s calldata, from its named fields. */
export function createPublicWrapsCalldata({ underlying, wrapKind }) {
  const { abi } = wrapKindOf(wrapKind);
  const sel = keccak_256(utf8ToBytes("createPublicWraps(address,uint8)")).slice(0, 4);
  return hex(concatBytes(sel, abiEncode(["address", "uint8"], [hex(addr(underlying)), BigInt(abi)])));
}

const addressWords = (ret, n) => {
  const b = fromHex(ret);
  if (b.length !== 32 * n) throw new Error(`PublicWrapLength: ${32 * n} bytes, not ${b.length}`);
  return Array.from({ length: n }, (_, i) => {
    const w = b.subarray(32 * i, 32 * i + 32);
    if (w.subarray(0, 12).some((x) => x !== 0)) throw new Error(`PublicWrapNotAnAddress: word ${i}`);
    return hex(w.subarray(12));
  });
};

/** `publicWraps(underlying)`'s return: exactly six address words (192 bytes), into `{zether: {d0, d2, d6}, pqz: {…}}`. */
export function decodePublicWraps(ret) {
  const [z0, z2, z6, p0, p2, p6] = addressWords(ret, 6);
  return { zether: { d0: z0, d2: z2, d6: z6 }, pqz: { d0: p0, d2: p2, d6: p6 } };
}

/** `createPublicWraps`'s own return (a simulation's): exactly three address words (96 bytes), into `{d0, d2, d6}`. */
export function decodeCreatedPublicWraps(ret) {
  const [d0, d2, d6] = addressWords(ret, 3);
  return { d0, d2, d6 };
}
