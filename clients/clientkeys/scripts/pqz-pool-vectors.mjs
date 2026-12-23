// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool vectors clientkeys writes (pqz-pool L0 Tasks 17, 19): stage `derive` writes
// smartcontracts/vectors/pqz-pool/<set>/derive.json per pool set from that set's hash-mds.json and hash-p2.json (their
// sha256 in "inputs"): π for two chains and two tokens, the sink seed and key (PQP-0005; the key as keccak256 of its bytes and
// its first and last four coefficients), labels for depositNo 0, 1 and 2^32 - 1 under both matrices. `--check`
// recomputes every hash row (src/pqz-pool.js checkHashRows) and every written file byte for byte; an input whose sha256
// differs from the file's "inputs" is STALE_INPUT <file>. Field words are decimal strings. UNAUDITED.
//   node scripts/pqz-pool-vectors.mjs derive | typed | auth | --check [derive] [--set <set>] [--dir <vectors/pqz-pool>]
// (auth after pqz-core's stage proofs: PqzPoolRagequitAuth hashes a stored proof)
import { readFileSync, writeFileSync, readdirSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { keccak_256 } from "@noble/hashes/sha3.js";
import {
  poolHash,
  poolDom,
  sinkSeed,
  sinkKey,
  keyBytes,
  poolLabel,
  checkHashRows,
  POOL_TYPES,
  POOL_STRUCTS,
  typeString,
  typehash,
  ctxOf,
  foldMemoHash,
  EMPTY_DELIVERY,
  POOL_SINK,
  poolTypedDigest,
  poolLinkHash,
} from "../src/pqz-pool.js";
import { encodeType, hashStruct } from "../src/evm.js";
import { taxGroupSeed } from "../src/pqzopen.js";
import { poolTaxPaySeed } from "../src/tax.js";

const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const args = process.argv.slice(2);
const DIR = args.includes("--dir") ? args[args.indexOf("--dir") + 1] : `${ROOT}smartcontracts/vectors/pqz-pool`;
const MATRICES = ["mds", "p2"];
const hex = (b) => "0x" + Buffer.from(b).toString("hex");
const fill = (n, x) => new Uint8Array(n).fill(x);
const dec = (v) => v.map((x) => x.toString());
const sha = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const setN = (set) => {
  const m = /^n\s*=\s*(\d+)/m.exec(readFileSync(`${ROOT}pqz-core/params/sets/${set}/set.toml`, "utf8"));
  return Number(m[1]);
};
/// the set's q (set.toml), the only modulus a hash row file of the set may carry (Codex E-11)
const setQ = (set) => {
  const m = /^q\s*=\s*(\d+)/m.exec(readFileSync(`${ROOT}pqz-core/params/sets/${set}/set.toml`, "utf8"));
  return BigInt(m[1]);
};

/// the pool sets: the directories holding hash-mds.json
const sets = () =>
  readdirSync(DIR, { withFileTypes: true })
    .filter((d) => d.isDirectory() && existsSync(`${DIR}/${d.name}/hash-mds.json`))
    .map((d) => d.name)
    .sort();
/// the sets --check expects (L0 review V-6): `--set <name>`, else every set whose generated PqzSet.sol has the pool
/// (gen_set.py's HAS_POOL), never the directories found
const SETS_DIR = `${ROOT}pqz-core/params/sets`;
const expected = () =>
  args.includes("--set")
    ? [args[args.indexOf("--set") + 1]]
    : readdirSync(SETS_DIR)
        .filter((s) => /^n\d+-kmax\d+$/.test(s) && existsSync(`${SETS_DIR}/${s}/PqzSet.sol`))
        .filter((s) =>
          readFileSync(`${SETS_DIR}/${s}/PqzSet.sol`, "utf8").includes("bool internal constant HAS_POOL = true;"),
        )
        .sort();

function dump(obj) {
  const lines = Object.entries(obj).map(([k, v]) =>
    Array.isArray(v) && v.length && typeof v[0] === "object"
      ? `  ${JSON.stringify(k)}: [\n${v.map((x) => "    " + JSON.stringify(x)).join(",\n")}\n  ]`
      : `  ${JSON.stringify(k)}: ${JSON.stringify(v)}`,
  );
  return `{\n${lines.join(",\n")}\n}\n`;
}

function derive(set) {
  const files = Object.fromEntries(MATRICES.map((m) => [m, `${DIR}/${set}/hash-${m}.json`]));
  const kat = Object.fromEntries(MATRICES.map((m) => [m, JSON.parse(readFileSync(files[m], "utf8"))]));
  for (const m of MATRICES)
    if (BigInt(kat[m].q) !== setQ(set)) throw new RangeError(`pqz-pool: ${set}/hash-${m}.json: q is not set.toml's`);
  const hash = Object.fromEntries(MATRICES.map((m) => [m, poolHash(kat[m])]));
  const q = hash.mds.q;
  const chains = [fill(32, 0x76), fill(32, 0x07)];
  const tokens = [fill(20, 0x22), fill(20, 0x11)];
  const pi = [];
  for (const c of chains)
    for (const t of tokens) pi.push({ chainUid: hex(c), token: hex(t), pi: dec(poolDom(c, t, q)) });
  const sink = chains.map((c) => {
    const seed = sinkSeed(c, set);
    const key = sinkKey(seed, setN(set), q);
    return {
      chainUid: hex(c),
      setName: set,
      seed: hex(seed),
      n: key.length,
      keyKeccak: hex(keccak_256(keyBytes(key))),
      first4: dec(key.slice(0, 4)),
      last4: dec(key.slice(-4)),
    };
  });
  const labels = [];
  const p0 = poolDom(chains[0], tokens[0], q);
  for (const m of MATRICES)
    for (const n of [0, 1, 2 ** 32 - 1])
      labels.push({
        matrix: m,
        chainUid: hex(chains[0]),
        token: hex(tokens[0]),
        depositNo: n,
        label: dec(poolLabel(hash[m], p0, n)),
      });
  const { seedPay, seedGrp } = taxSeeds(set, chains[1], tokens[1]);
  return dump({
    generator: "clients/clientkeys/scripts/pqz-pool-vectors.mjs derive",
    status: "UNAUDITED",
    inputs: Object.fromEntries(MATRICES.map((m) => [`hash-${m}.json`, sha(files[m])])),
    set,
    q: q.toString(),
    pi,
    sink,
    labels,
    seedPay,
    seedGrp,
  });
}

/// a taxed payout's seeds (spec 2026-12-22-pqz-pool-taxed-payment PPX-0013): one payment seed per shape (the fee leg or not, the
/// auditor or not) and one row per group seed, `g` = 1 the payment group (the fee leg in it when shared), 2 the fee leg's own.
/// A key is `expand(pkSeed, N)`, no encryption key: only its hash enters
function taxSeeds(set, chainUid, token) {
  const key = (b, keyVersion) => {
    const pkSeed = fill(32, b);
    return {
      pkSeed: hex(pkSeed),
      pkKeccak: hex(keccak_256(keyBytes(sinkKey(pkSeed, setN(set), setQ(set))))),
      keyVersion,
    };
  };
  const legs = ["payee", "tax", "fee"].map((leg, j) => ({ leg, ua: hex(fill(32, 0x21 + j)), ...key(0x31 + j, 3 + j) }));
  const nullifier = hex(Uint8Array.from({ length: 64 }, (_, i) => (i % 8 < 3 ? 0 : i + 1)));
  const base = { fvkSeed: hex(fill(32, 0x46)), chainUid: hex(chainUid), token: hex(token), nullifier };
  const salt = hex(Uint8Array.from({ length: 16 }, (_, i) => 0xa0 + i));
  const [seedPay, seedGrp] = [[], []];
  for (const fee of [false, true])
    for (const auditor of [null, key(0x34, 9)]) {
      const r = { fee, ...base, salt, legs: legs.slice(0, fee ? 3 : 2), auditor };
      const seed = hex(poolTaxPaySeed(r));
      seedPay.push({ ...r, seedPay: seed });
      const groups = fee
        ? [
            [1, [0, 1, 2]],
            [1, [0, 1]],
            [2, [2]],
          ]
        : [[1, [0, 1]]];
      for (const [g, js] of groups) {
        const of = js.map((j) => ({ leg: legs[j].leg, ua: legs[j].ua, pkKeccak: legs[j].pkKeccak }));
        seedGrp.push({
          seedPay: seed,
          g,
          legs: of,
          seedGrp: hex(
            taxGroupSeed(
              seed,
              g,
              of.map((l) => ({ ua: l.ua, pkHash: l.pkKeccak })),
            ),
          ),
        });
      }
    }
  return { seedPay, seedGrp };
}

// stage typed (Task 19, controller call A): one ctx per proofs-stage fixture (notes.json's `fixtures`), its statement's
// words in the entry struct's fields, every other field a fixed non-zero test value (ctx binds every field as given)
const T = {
  chainUid: hex(fill(32, 0x07)),
  token: hex(fill(20, 0x11)),
  relayer: hex(fill(20, 0xab)),
  feeRecipient: hex(fill(32, 0xcd)),
  recipient: hex(fill(32, 0xee)),
  keyVersion: 3,
  openingsHash: hex(fill(32, 0x0f)),
  wMemo: hex(fill(8, 0x7e)),
  validUntilBlock: 1000000,
  // the taxed step B's own: its salt is fresh, never step A's
  taxSalt: hex(fill(16, 0x5f)),
  taxKeyVersion: 4,
  feeKeyVersion: 5,
  taxClass: 2,
};
const Z = { w0: hex(fill(32, 0)), w1: hex(fill(32, 0)) };

/// PQP-0029's `linkHash` (src/pqz-pool.js poolLinkHash) over the notes stage's LINK fixture (L0+L1 review cx V-1: the
/// real hash of the statement's ciphertext): notes.json keeps `linkU` / `linkV` expanded (`be8`) and clientkeys packs
/// them itself to the stored form at the set's `PACK_BITS = ceil(log2 q)` (the Merkle hash plan's Task 6)
function linkHash(uHex, vHex, packBits) {
  if (typeof uHex !== "string" || typeof vHex !== "string")
    throw new Error("pqz-pool-vectors typed: LINK without linkU / linkV");
  return poolLinkHash(uHex, vHex, packBits);
}
/// a populated test delivery: fixed bytes, no KEM
const DELIVERY = {
  kemScheme: 1,
  kemCt: hex(Uint8Array.from({ length: 48 }, (_, i) => i + 1)),
  sealedNote: hex(Uint8Array.from({ length: 70 }, (_, i) => (0xf0 - i) & 0xff)),
  creatorMemo: hex(Uint8Array.of(0xaa, 0xbb, 0xcc)),
};

/// the entry struct and its value of one fixture row (`all`: the set's rows, for step B's and the link's nullifier)
function entry(x, all, packBits) {
  const { chainUid, token, relayer, feeRecipient, recipient, validUntilBlock } = T;
  const c1 = x.flags[3] === "1";
  const delivery = c1 ? DELIVERY : EMPTY_DELIVERY;
  const salt = all.find((r) => r.salt).salt;
  const nfOf = (rel, flags) =>
    all.find((r) => r.relation === rel && r.flags === flags && r.matrix === x.matrix).nullifier;
  const spend = {
    chainUid,
    token,
    root: x.root,
    nullifier: x.nullifier,
    changeLeaf: x.changeLeaf,
    vMemo: x.vMemo ?? Z,
  };
  const link = { linkCommit: x.linkCommit ?? Z, feeL: x.feeL ?? "0" };
  switch (x.relation) {
    case "NOTE-IN":
      return ["PqzPoolNoteIn", { chainUid, token, depositNo: x.depositNo, leaf: x.leaf, validUntilBlock }];
    case "WITHDRAW":
      return [
        "PqzPoolWithdraw",
        {
          ...spend,
          aspRoot: x.aspRoot ?? Z,
          salt,
          recipient,
          amount: x.amount,
          relayer,
          fee: x.fee,
          feeRecipient,
          delivery,
          ...link,
          validUntilBlock,
        },
      ];
    case "WITHDRAW-COMMIT":
      return [
        "PqzPoolWithdrawStepA",
        {
          ...spend,
          aspRoot: x.aspRoot ?? Z,
          salt,
          recipient,
          cw: x.cw,
          wMemo: T.wMemo,
          relayer,
          fee: x.fee,
          feeRecipient,
          feeB: x.feeB,
          delivery,
          ...link,
          validUntilBlock,
        },
      ];
    case "WITHDRAW-HIDDEN":
      return [
        "PqzPoolWithdrawHidden",
        {
          ...spend,
          salt,
          recipient,
          recipientKeyVersion: T.keyVersion,
          relayer,
          fee: x.fee,
          feeRecipient,
          openingsHash: T.openingsHash,
          delivery,
          validUntilBlock,
        },
      ];
    case "NOTE-OUT":
      return [
        "PqzPoolWithdrawStepB",
        {
          chainUid,
          token,
          nullifier: nfOf("WITHDRAW-COMMIT", "A0C0L0U0"),
          recipientKeyVersion: T.keyVersion,
          openingsHash: T.openingsHash,
          relayer,
          feeRecipient,
          validUntilBlock,
        },
      ];
    case "NOTE-OUT-TAX":
    case "NOTE-OUT-TAX-FEE":
    case "NOTE-OUT-TAX-FEE2":
      return [
        "PqzPoolPayWithTax",
        {
          chainUid,
          token,
          nullifier: nfOf("WITHDRAW-COMMIT", "A0C0L0U0"),
          salt: T.taxSalt,
          taxAccount: x.taxAccount,
          feePayee: x.feePayee,
          payeeKeyVersion: T.keyVersion,
          taxKeyVersion: T.taxKeyVersion,
          feeKeyVersion: x.relation === "NOTE-OUT-TAX" ? 0 : T.feeKeyVersion,
          taxClass: T.taxClass,
          taxRateLo: x.taxRateLo,
          taxFloor: x.taxFloor,
          taxRateHi: x.taxRateHi,
          taxCap: x.taxCap,
          minAmt: x.minAmt,
          feeRateLo: x.feeRateLo,
          feeFloor: x.feeFloor,
          payId: x.payId,
          // the shared fee leg is a registry-key token's form: no opening there
          openingsHash: x.relation === "NOTE-OUT-TAX-FEE" ? hex(fill(32, 0)) : T.openingsHash,
          relayer,
          feeRecipient,
          validUntilBlock,
        },
      ];
    case "RAGEQUIT-PUB":
    case "RAGEQUIT-HID":
      return [
        "PqzPoolRagequit",
        {
          chainUid,
          token,
          depositor: x.depositor,
          depositNo: x.depositNo,
          leafIndex: x.leafIndex,
          nullifier: x.nullifier,
          payout: x.payout,
          amount: x.amount,
          keyVersion: T.keyVersion,
          salt,
          openingsHash: x.payout === 2 ? T.openingsHash : hex(fill(32, 0)),
          validUntilBlock,
        },
      ];
    case "LINK":
      return [
        "PqzPoolLinkOpen",
        {
          chainUid,
          token,
          nullifier: nfOf("WITHDRAW", "A0C0L1U0"),
          linkHash: linkHash(x.linkU, x.linkV, packBits),
          relayer,
          feeRecipient,
          validUntilBlock,
        },
      ];
  }
  throw new Error(`pqz-pool-vectors typed: no entry struct for ${x.relation}`);
}

/// the signed structs' digests (PQP-0119: every typed struct's digest): the token's salted domain, every field non-zero
/// where the struct has it; the twin's envelope at mode 0 (relayer and fee recipient named but unbound: the digest is
/// over the zeroed form, MetaTxLib.canon) and at mode 3 (both bound)
function signed(fx) {
  const domain = { contract: T.token, chainId: 1, chainUid: T.chainUid };
  const of = (rel, flags) => fx.find((r) => r.relation === rel && r.flags === flags && r.matrix === "mds");
  const ua = hex(fill(32, 0x21));
  const salt = hex(fill(16, 0x5e));
  const opening = { mlkemCt: hex(fill(5, 0x31)), x25519Eph: hex(fill(32, 0x32)), sealedSeed: hex(fill(7, 0x33)) };
  const args = {
    p: 1,
    validUntilBlock: T.validUntilBlock,
    shieldIn: 0,
    fromUA: ua,
    keyVersion: T.keyVersion,
    toUA: POOL_SINK,
    beneficiaryUA: hex(fill(32, 0x22)),
    salt,
    ownTag: hex(fill(32, 0x23)),
    u: hex(fill(9, 0x41)),
    vTo: hex(fill(9, 0x42)),
    vFrom: hex(fill(9, 0x43)),
    vAuditor: hex(fill(9, 0x44)),
    uFrom: "0x",
    sealedMemo: hex(fill(9, 0x45)),
    openingTo: opening,
    openingAuditor: opening,
  };
  const twin = (mode) => ({
    from: ua,
    args,
    commitment: of("NOTE-IN", "A0C0L0U0").commitment,
    delivery: DELIVERY,
    proof: hex(fill(12, 0x46)),
    accHint: hex(fill(3, 0x47)),
    batch: 0,
    nonce: 7,
    validUntil: 1900000000,
    mode,
    relayer: T.relayer,
    fee: 5,
    feeRecipient: hex(fill(20, 0xcd)),
  });
  const rows = [
    ["UAPqzPoolDepositHidden", twin(0)],
    ["UAPqzPoolDepositHidden", twin(3)],
    [
      "PqzPoolPublicDeposit",
      {
        chainUid: T.chainUid,
        token: T.token,
        depositor: ua,
        denomination: 1000000,
        passed: 1,
        precommitment: of("RAGEQUIT-PUB", "A0C0L0U0").leaf,
        salt,
        delivery: DELIVERY,
        batch: 0,
        nonce: 9,
        validUntilBlock: T.validUntilBlock,
      },
    ],
    [
      "PqzPoolAspRoot",
      {
        chainUid: T.chainUid,
        token: T.token,
        root: of("WITHDRAW", "A1C0L0U0").aspRoot,
        batch: 0,
        nonce: 11,
        validUntilBlock: T.validUntilBlock,
      },
    ],
  ];
  return rows.map(([struct, value]) => ({ struct, domain, value, ...poolTypedDigest(struct, domain, value) }));
}

/// what is no ctx of a taxed step B (PPX-0041, PPX-0030): the digest in the token's domain, and the struct with one rate
/// declared `uint256`, whose encoded words are the same and whose type string is not
function taxRefused(rows) {
  const domain = { contract: T.token, chainId: 1, chainUid: T.chainUid };
  const name = "PqzPoolPayWithTax";
  const fields = POOL_STRUCTS[name].map((f) => (f.name === "taxRateLo" ? { ...f, type: "uint256" } : f));
  const wide = { ...POOL_STRUCTS, [name]: fields };
  const typeStr = encodeType(wide, name);
  return rows
    .filter((x) => x.struct === name)
    .flatMap(({ relation, flags, matrix, struct, value, ctx }) => {
      const of = { relation, flags, matrix };
      return [
        {
          ...of,
          what: "the digest in the token's domain",
          domain,
          refused: poolTypedDigest(struct, domain, value).digest,
        },
        {
          ...of,
          what: "taxRateLo a uint256",
          typeString: typeStr,
          typehash: hex(keccak_256(new TextEncoder().encode(typeStr))),
          refused: hex(hashStruct(wide, name, value)),
        },
      ].map((r) => {
        if (r.refused === ctx) throw new Error(`pqz-pool-vectors typed: ${r.what}: the ctx itself`);
        return r;
      });
    });
}

function typed(set) {
  const files = ["notes.json", "derive.json"];
  const notes = JSON.parse(readFileSync(`${DIR}/${set}/notes.json`, "utf8"));
  // PACK_BITS = ceil(log2 q) of the set (P46, PqzSet.PACK_BITS): the stored form the link's fields are hashed in
  const packBits = (setQ(set) - 1n).toString(2).length;
  const typehashes = Object.keys(POOL_TYPES).map((name) => ({
    name,
    typeString: typeString(name),
    typehash: typehash(name),
  }));
  const ctx = notes.fixtures.map((x) => {
    const [struct, value] = entry(x, notes.fixtures, packBits);
    return { relation: x.relation, flags: x.flags, matrix: x.matrix, struct, value, ctx: ctxOf(struct, value) };
  });
  const noteIn = notes.fixtures.find((r) => r.relation === "NOTE-IN" && r.matrix === "mds");
  // step 1's m1 (PQP-0020; L0 review V-5): the op-1 base rows' own memoHash word (statement_transfer.json's TRANSFER and
  // TRANSFER0 at every set); pqz-pool-vectors step1 and pqz_kat.py refuse any other
  const m1 = hex(fill(32, 0xd1));
  const fold = [EMPTY_DELIVERY, DELIVERY].map((delivery) => ({
    m1,
    commitment: noteIn.commitment,
    delivery,
    memoHash: foldMemoHash(m1, noteIn.commitment, delivery),
  }));
  return dump({
    generator: "clients/clientkeys/scripts/pqz-pool-vectors.mjs typed",
    status: "UNAUDITED; fixed test values, every unbound-looking field non-zero (ctx hashes the struct as given)",
    inputs: Object.fromEntries(files.map((f) => [f, sha(`${DIR}/${set}/${f}`)])),
    set,
    typehashes,
    ctx,
    signed: signed(notes.fixtures),
    fold,
    refused: taxRefused(ctx),
  });
}

/// stage auth (PQP-0119's order: a row that hashes a proof is made after it; L0 review V-4): PqzPoolRagequitAuth over
/// typed.json's pre-proof RAGEQUIT-PUB A0C0L0U0 op (mds) and keccak256 of its stored proof, in the domain of the
/// statement's own chainId word
const AUTH_PROOF = "proofs/RAGEQUIT-PUB-A0C0L0U0-mds.bin.json";
function auth(set) {
  const files = ["typed.json", "stmts.json", AUTH_PROOF];
  const rd = (f) => JSON.parse(readFileSync(`${DIR}/${set}/${f}`, "utf8"));
  const key = (x) => x.relation === "RAGEQUIT-PUB" && x.flags === "A0C0L0U0" && x.matrix === "mds";
  const s = rd("stmts.json").rows.find(key);
  if (s.proofFile !== AUTH_PROOF) throw new Error(`${set}: stmts.json's RAGEQUIT-PUB proof is not ${AUTH_PROOF}`);
  const pf = Uint8Array.from(Buffer.from(rd(AUTH_PROOF).proof.slice(2), "hex"));
  const domain = {
    contract: T.token,
    chainId: BigInt("0x" + s.stmt.slice(2 + 128, 2 + 192)).toString(),
    chainUid: T.chainUid,
  };
  const value = { op: rd("typed.json").ctx.find(key).value, proofHash: hex(keccak_256(pf)) };
  const struct = "PqzPoolRagequitAuth";
  return dump({
    generator: "clients/clientkeys/scripts/pqz-pool-vectors.mjs auth",
    status: "UNAUDITED; fixed test values",
    inputs: Object.fromEntries(files.map((f) => [f, sha(`${DIR}/${set}/${f}`)])),
    set,
    signed: [{ struct, domain, value, ...poolTypedDigest(struct, domain, value) }],
  });
}

/// the `STALE_INPUT` problems of one written file (its "inputs" against the files beside it)
function stale(set, out) {
  const inputs = JSON.parse(readFileSync(out, "utf8")).inputs ?? {};
  return Object.entries(inputs)
    .filter(([f, h]) => !existsSync(`${DIR}/${set}/${f}`) || sha(`${DIR}/${set}/${f}`) !== h)
    .map(([f]) => `STALE_INPUT ${f} (${set})`);
}

/// a full check reads every expected set and every stage (PQP-0119, controller call 5); `--check derive` stops at
/// derive.json (a directory before pqz-core's stage notes)
function check(deriveOnly) {
  const bad = [];
  for (const set of expected()) {
    const need = ["hash-mds.json", "hash-p2.json", "derive.json"].filter((f) => !existsSync(`${DIR}/${set}/${f}`));
    if (need.length) {
      bad.push(...need.map((f) => `missing ${set}/${f}`));
      continue;
    }
    const out = `${DIR}/${set}/derive.json`;
    const inputs = JSON.parse(readFileSync(out, "utf8")).inputs ?? {};
    for (const [f, h] of Object.entries(inputs))
      if (!existsSync(`${DIR}/${set}/${f}`) || sha(`${DIR}/${set}/${f}`) !== h) bad.push(`STALE_INPUT ${f} (${set})`);
    if (bad.length) continue;
    for (const m of MATRICES)
      for (const x of checkHashRows(JSON.parse(readFileSync(`${DIR}/${set}/hash-${m}.json`, "utf8"))))
        bad.push(`${set}/hash-${m}.json: ${x}`);
    if (readFileSync(out, "utf8") !== derive(set)) bad.push(`${set}/derive.json differs`);
    if (deriveOnly) continue;
    if (!existsSync(`${DIR}/${set}/notes.json`)) {
      bad.push(`missing ${set}/notes.json`);
      continue;
    }
    const tj = `${DIR}/${set}/typed.json`;
    if (!existsSync(tj)) {
      bad.push(`missing ${set}/typed.json`);
      continue;
    }
    const st = stale(set, tj);
    bad.push(...st);
    if (!st.length && readFileSync(tj, "utf8") !== typed(set)) bad.push(`${set}/typed.json differs`);
    const aj = `${DIR}/${set}/auth.json`;
    if (!existsSync(aj)) {
      bad.push(`missing ${set}/auth.json`);
      continue;
    }
    const sa = stale(set, aj);
    bad.push(...sa);
    if (!sa.length && readFileSync(aj, "utf8") !== auth(set)) bad.push(`${set}/auth.json differs`);
  }
  return bad;
}

if (args[0] === "derive") {
  for (const set of sets()) {
    writeFileSync(`${DIR}/${set}/derive.json`, derive(set));
    console.log(`wrote ${set}/derive.json`);
  }
} else if (args[0] === "typed") {
  for (const set of sets().filter((s) => existsSync(`${DIR}/${s}/notes.json`))) {
    writeFileSync(`${DIR}/${set}/typed.json`, typed(set));
    console.log(`wrote ${set}/typed.json`);
  }
} else if (args[0] === "auth") {
  for (const set of sets().filter((s) => existsSync(`${DIR}/${s}/stmts.json`))) {
    writeFileSync(`${DIR}/${set}/auth.json`, auth(set));
    console.log(`wrote ${set}/auth.json`);
  }
} else if (args[0] === "--check") {
  const deriveOnly = args[1] === "derive";
  const bad = check(deriveOnly);
  if (bad.length) {
    console.log(`pqz-pool-vectors --check: ${bad.join(", ")}`);
    process.exit(1);
  }
  console.log(
    `pqz-pool-vectors --check: ${expected().join(", ")}: every hash row recomputed, derive.json${deriveOnly ? "" : ", typed.json and auth.json"} byte-identical`,
  );
} else {
  console.error("usage: pqz-pool-vectors.mjs derive | typed | auth | --check [derive] [--set <set>] [--dir <dir>]");
  process.exit(2);
}
