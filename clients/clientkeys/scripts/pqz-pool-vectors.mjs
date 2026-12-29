// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool vectors clientkeys writes (pqz-pool L0 Tasks 17, 19): stage `derive` writes
// smartcontracts/vectors/pqz-pool/<set>/derive.json per pool set from that set's hash-mds.json and hash-p2.json (their
// sha256 in "inputs"): π for two chains and two tokens, the sink seed and key (PQP-0005; the key as keccak256 of its bytes and
// its first and last four coefficients), labels for depositNo 0, 1 and 2^32 - 1 under both matrices. `--check`
// recomputes every hash row (src/pqz-pool.js checkHashRows) and every written file byte for byte; an input whose sha256
// differs from the file's "inputs" is STALE_INPUT <file>. Field words are decimal strings. Stage `seeds` (pqz-pool L3
// Task 1, PQP-0090) writes <set>/seeds.json: the seed derivations and the key chain from one fixed mnemonic and two UAs,
// ZAP-0054's family-2 payment KEM root and per-version seeds, the sampler's rejection rows, the chain over notes.json's
// test secrets and the step-1 recovery rows; its inputs outside the set's directory are named relative to it
// (`../../ua/keys.json`, `../../pqz/<set>/statement_transfer.json` and `proof_pqzl_split.json`). Stage `forms` (pqz-pool L3
// Task 3, PQP-0126) writes the one file viewkeys.json beside the set directories: the view keys' wire forms, the same bytes
// for every pool build, and the malformed forms with their accept twins; and (Task 5, PQP-0115) <set>/requests.json: the
// payment request, its bundle and the resend as named fields, each malformed form beside its accept twin (`a_k`'s bound
// and the PQZ key's length are the set's). Stage `delivery` (pqz-pool L3 Task 8, PQP-0081) writes <set>/delivery.json: the
// delivery's seal under fixed KEM test keys and fixed encapsulation randomness over notes.json's notes and anchors, its
// open's public outputs, the creator memo, and every malformed form beside its accept twin. Stage `trees` (pqz-pool L3 Task 10,
// PQP-0115's public tree calls) writes <set>/trees.json: per matrix the association tree of one deposit list under each
// `poolAssocStep()`, its exclusion and the inserts after it, and the ASP lists with their outcome. Stage `signed` (pqz-pool
// L3 Task 11, PQP-0112) writes <set>/typed-signer.json: per struct signed under the pool's purpose, its hashStruct and what
// each form of signer signs, whole rows computed here and held to typed.json's and auth.json's; and (Task 9, PQP-0112) the
// custody attestation's rows, each with the record it attests. UNAUDITED.
//   node scripts/pqz-pool-vectors.mjs derive | typed | auth | seeds | forms | delivery | trees | signed | payments | --check [derive] [--set <set>] [--dir <vectors/pqz-pool>]
// (`signed` with `--set` writes that set alone; auth after pqz-core's stage proofs: PqzPoolRagequitAuth hashes a stored proof; seeds after its step1.json)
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
  POOL_CUSTODY_TYPES,
  POOL_SELF_TERMS,
  poolCustodyDigest,
  poolLinkHash,
  expand,
  POOL_LINES,
  poolSeed,
  poolW,
  poolDerive,
  poolBranch,
  poolAk,
  poolIvk,
  poolAddress,
  poolViewKeyBody,
  poolViewKeyCheck,
  poolViewKeyExport,
  poolViewKeyImport,
  POOL_REQUEST,
  POOL_RESEND,
  poolBundleForm,
  poolRequestForm,
  poolResendForm,
  poolWireFields,
  poolNotePlain,
  poolSealDelivery,
  poolOpenDelivery,
  poolCreatorMemoSeal,
  poolCreatorMemoOpen,
  POOL_NO_DEPOSIT,
  poolSparseTree,
  poolAssocLeaves,
  poolAspTree,
  pqzVerifyRequestId,
  pqzVerifyRequestAbi,
  pqzRequestRowAbi,
  pqzDirectCalldata,
  pqzPoolIntentId,
  pqzVerifyRequestDigest,
  PQZ_VERIFY_ENTRIES,
  PQZ_WIRE_STRUCTS,
  PQZ_VERIFY_TYPES,
} from "../src/pqz-pool.js";
import {
  pqzKeyHashOf,
  uaMessage,
  uaAuthDigest,
  deriveUA,
  encodeMsig,
  portableDomainSeparator,
  PORTABLE_DOMAIN,
} from "../src/ua.js";
import { OP_BUILDERS, encodeType, hashStruct, hashTypedData } from "../src/evm.js";
import { paymentKemRecordHash, paymentRequestHash } from "../src/payment-request.js";
import { seedFromWords } from "../src/seed.js";
import { concatBytes, fromHex } from "../src/bytes.js";
import { legSeedOfKeyHash, taxGroupSeed } from "../src/pqzopen.js";
// ZAP-0054's payment KEM root and per-version seed, one path for both pool designs with the family a named input (the
// Zether pool's module holds the JS reference; family 2 is pqz-pool's)
import { paymentKemRoot, paymentKemSeed, paymentKem } from "../src/zether-pool.js";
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

// ------------------------------------------------------------------ stage seeds (pqz-pool L3 Task 1, PQP-0090)

const tag = (t) => keccak_256(Buffer.from(`pqz-pool.seeds.${t}`));
/// the step-1 statements' op-1 rows (pqz-core's pqz_dir: n2048-kmax1024's vectors sit at the pqz directory's root)
const pqzFile = (set, f) => (set === "n2048-kmax1024" ? `../../pqz/${f}` : `../../pqz/${set}/${f}`);
const seedsInputs = (set) => [
  "hash-mds.json",
  "hash-p2.json",
  "derive.json",
  "notes.json",
  "step1.json",
  pqzFile(set, "statement_transfer.json"),
  pqzFile(set, "proof_pqzl_split.json"),
  "../../ua/keys.json",
];
const words = (v) => v.map(BigInt);
/// op 1's digits of `v`: 16 base-16 digits, least significant first
const digits = (v) => Array.from({ length: 16 }, (_, i) => Number((BigInt(v) >> BigInt(4 * i)) & 15n));

/// the W sampler's rejection row of one set (P-26): two 64-byte blocks given, block 0's word 2 masking to exactly q (its
/// high bits set above LOG2Q, so the mask matters too) and word 5 to q - 1 (kept); the element is block 0's other seven
/// words in order, then block 1's first
function samplerRow(q) {
  const L = BigInt(q.toString(2).length);
  const be64 = (w) => {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, w);
    return b;
  };
  const block = (ws) => concatBytes(...ws.map(be64));
  const filler = (i) => (BigInt(i + 1) * 0x9e3779b97f4an) % q;
  const b0 = Array.from({ length: 8 }, (_, i) => filler(i) | ((BigInt(i) + 1n) << L));
  b0[2] = q | (0x2an << L);
  b0[5] = q - 1n;
  const b1 = Array.from({ length: 8 }, (_, i) => filler(i + 8));
  const blocks = [block(b0), block(b1)];
  return {
    logQ: Number(L),
    hit: { block: 0, word: 2 },
    blocks: blocks.map(hex),
    out: dec(poolW(q, null, null, (c) => blocks[c])),
  };
}

function seeds(set) {
  const rd = (f) => JSON.parse(readFileSync(`${DIR}/${set}/${f}`, "utf8"));
  const q = setQ(set);
  const hash = Object.fromEntries(MATRICES.map((m) => [m, poolHash(rd(`hash-${m}.json`))]));
  const keys = rd("../../ua/keys.json");
  const mn = keys.mnemonics.find((m) => m.id === "pq_kat");
  const bip39 = seedFromWords(mn.words, mn.passphrase);
  const uas = [tag("ua.1"), tag("ua.2")];
  const chainUid = fill(32, 0x07);
  const token = fill(20, 0x11);
  const nf = dec(expand(tag("nf"), 8, q));
  const spent = { chainUid, token, nf: words(nf), salt: tag("salt.withdraw").slice(0, 16) };
  const versions = [1, 258];
  const shown = (inputs) =>
    Object.fromEntries(
      Object.entries(inputs).map(([k, v]) => [k, v instanceof Uint8Array ? hex(v) : Array.isArray(v) ? dec(v) : v]),
    );
  // every line of the table, inputs by name (bytes hex, nf decimal words, integers as numbers)
  const lineInputs = [
    ["ask", {}],
    ["fvkSeed", {}],
    ["ivkSeed", {}],
    ["nk", {}],
    ["ivkSeedV", { version: versions[0] }],
    ["d0", {}],
    ["dk", { version: versions[0], k: 1 }],
    ["rho", { chainUid, token, salt: tag("salt.deposit").slice(0, 16) }],
    ["rhoChange", spent],
    ["rhoW", spent],
    ["rhoL", spent],
    [
      "seedOut",
      {
        label: "SCAAS-PQZ-POOL-OUT-V1",
        ...spent,
        recipient: tag("recipient"),
        pkRHash: tag("pk_R"),
        kvR: 3,
        pkAHash: tag("pk_a"),
        kvA: 2 ** 32 + 5,
      },
    ],
    [
      "seedOut",
      {
        label: "SCAAS-PQZ-POOL-RQ-OUT-V1",
        ...spent,
        recipient: tag("recipient"),
        pkRHash: tag("pk_R"),
        kvR: 3,
        pkAHash: tag("pk_a"),
        kvA: 2 ** 32 + 5,
      },
    ],
    // a step B (key-refresh Task 2, PQP-0064's Change of 2026-12-23): with the auditor copy and openings, without the
    // copy, without openings
    [
      "seedOut",
      {
        label: "SCAAS-PQZ-POOL-OUT-V1",
        ...spent,
        recipient: tag("recipient"),
        pkRHash: tag("pk_R"),
        kvR: 3,
        pkAHash: tag("pk_a"),
        kvA: 2 ** 32 + 5,
        auditorUa: tag("auditor"),
        openRHash: tag("openKem_R"),
        openAHash: tag("openKem_a"),
      },
    ],
    [
      "seedOut",
      {
        label: "SCAAS-PQZ-POOL-OUT-V1",
        ...spent,
        recipient: tag("recipient"),
        pkRHash: tag("pk_R"),
        kvR: 3,
        pkAHash: keccak_256(new Uint8Array(0)),
        kvA: 0,
        auditorUa: new Uint8Array(32),
        openRHash: tag("openKem_R"),
        openAHash: keccak_256(new Uint8Array(0)),
      },
    ],
    [
      "seedOut",
      {
        label: "SCAAS-PQZ-POOL-OUT-V1",
        ...spent,
        recipient: tag("recipient"),
        pkRHash: tag("pk_R"),
        kvR: 3,
        pkAHash: tag("pk_a"),
        kvA: 2 ** 32 + 5,
        auditorUa: tag("auditor"),
        openRHash: keccak_256(new Uint8Array(0)),
        openAHash: keccak_256(new Uint8Array(0)),
      },
    ],
    ["linkSeed", { ...spent, pkAHash: tag("pk_a") }],
    ["wMemoPad", spent],
    ...["poolSeed", "fvkSeed", "ivkSeed", "ivkSeedV"].map((b) => [
      "boxKey",
      { branch: b, ...(b === "ivkSeedV" ? { version: versions[0] } : {}) },
    ]),
    ["creatorMemoKey", { chainUid, token, salt: tag("salt.deposit").slice(0, 16) }],
    ["creatorMemoKey", { chainUid, token, nf: words(nf), salt: spent.salt }],
  ];
  const out = (v) => (v instanceof Uint8Array ? hex(v) : dec(v));
  const ua = uas.map((u) => {
    const ps = poolSeed(bip39, u);
    const lines = lineInputs.map(([line, x]) => {
      const inputs = line === "boxKey" ? { ...x, ua: u } : x;
      return {
        line,
        branch: POOL_LINES[line].branch(inputs),
        inputs: shown(inputs),
        out: out(poolDerive(q, ps, line, inputs)),
      };
    });
    const ask = poolDerive(q, ps, "ask");
    const nk = poolDerive(q, ps, "nk");
    const d0 = poolDerive(q, ps, "d0");
    const dk = versions.map((version) => ({
      version,
      ivkSeedV: hex(poolBranch(ps, "ivkSeedV", version)),
      d: [1, 2].map((k) => poolDerive(q, ps, "dk", { version, k })),
    }));
    const instances = MATRICES.map((m) => {
      const ak = poolAk(hash[m], ask);
      const o = poolIvk(hash[m], ak, nk);
      return {
        matrix: m,
        ak: dec(ak),
        o: dec(o),
        a0: dec(poolAddress(hash[m], o, d0)),
        a: dk.map((v) => ({ version: v.version, a: v.d.map((d) => dec(poolAddress(hash[m], o, d))) })),
      };
    });
    const root = paymentKemRoot(bip39, 2, u);
    return {
      ua: hex(u),
      poolSeed: hex(ps),
      lines,
      addresses: {
        d0: dec(d0),
        versions: dk.map((v) => ({ version: v.version, ivkSeedV: v.ivkSeedV, d: v.d.map(dec) })),
        instances,
      },
      kem: {
        family: 2,
        root: hex(root),
        versions: versions.map((version) => ({ version, seed: hex(paymentKemSeed(root, BigInt(version))) })),
      },
    };
  });

  // PQP-0011's chain over notes.json's test secrets (notes.json's ak, o, a_k: refused when they differ)
  const chainNotes = rd("notes.json").keys.map((k) => {
    const ak = poolAk(hash[k.matrix], words(k.ask));
    const o = poolIvk(hash[k.matrix], ak, words(k.nk));
    const a = k.d_k.map((d) => poolAddress(hash[k.matrix], o, words(d)));
    if (
      dec(ak).join() !== k.ak.join() ||
      dec(o).join() !== k.o.join() ||
      a.some((x, i) => dec(x).join() !== k.a_k[i].join())
    )
      throw new Error(`pqz-pool-vectors seeds: ${set}: the chain over notes.json's ${k.matrix} secrets is not its own`);
    return { matrix: k.matrix, ask: k.ask, nk: k.nk, d_k: k.d_k, ak: dec(ak), o: dec(o), a_k: a.map(dec) };
  });

  // step 1's recovery (PQP-0091): a credit of step1.json (u, v_t at the statement's out offset), the seed it was
  // encrypted from, its keys and values (the base rows of the pqz vectors), the digits of the sink leg's value. A
  // self-deposit (owner UA 1, a_0, beta 0; R_TX: statement_transfer.json's out, seed_enc) and a deposit for another
  // owner (UA 2's a_1 of version 1, beta 1, the creator memo key; R_TXS: proof_pqzl_split.json's leg to
  // [pk_pool, pk_a] from seed_leg = leg_seed(own seed_enc, POOL_SINK, pk_pool), K3-0004 through clientkeys' legSeed), both
  // by UA 1: rho from UA 1's fvkSeed and the record's salt, p = C_7(a, rho; pi), c = C_11(p, (beta, 0^7); pi)
  const derive = rd("derive.json");
  const pi = derive.pi.find((r) => r.chainUid === hex(chainUid) && r.token === hex(token)).pi;
  const sink = derive.sink.find((r) => r.chainUid === hex(chainUid));
  const step1 = rd("step1.json").rows;
  const transfer = rd(pqzFile(set, "statement_transfer.json")).rows.find((x) => x.form === "TRANSFER").objects;
  const split = rd(pqzFile(set, "proof_pqzl_split.json")).rows.find((x) => x.form === "TRANSFER-SPLIT").objects;
  const PK = setN(set) * 8;
  const V = 128;
  const ps1 = poolSeed(bip39, uas[0]);
  const credits = {
    R_TX: {
      seedEnc: "0x" + transfer.out.seed_enc,
      keygen: ["0x" + transfer.pk_f.keygen, "0x" + transfer.pk_a.keygen],
      values: transfer.out.values,
    },
    R_TXS: {
      seedEnc: "0x" + split.own.seed_enc,
      seedLeg: hex(legSeedOfKeyHash(fromHex(split.own.seed_enc), fromHex(POOL_SINK), fromHex(sink.keyKeccak))),
      keygen: ["0x" + split.pk_a.keygen],
      values: split.leg.values,
    },
  };
  const step1Recovery = [
    { owner: "self", ownerUa: uas[0], cls: "R_TX", beta: 0n, a: (i) => i.a0, salt: tag("salt.step1.self") },
    { owner: "other", ownerUa: uas[1], cls: "R_TXS", beta: 1n, a: (i) => i.a[0].a[0], salt: tag("salt.step1.other") },
  ].map((r) => {
    const s1 = step1.find((x) => x.class === r.cls);
    if (s1.toUA !== POOL_SINK)
      throw new Error(`pqz-pool-vectors seeds: ${set}: step1.json ${r.cls} is not to the sink`);
    const st = fromHex(s1.stmt);
    // R_TX and R_TXS: 4 keys (pk_f, pk_t, pk_a and the base's) and v_T before the out encryption (pqz-core's step1)
    const offset = 640 + 4 * PK + V;
    const salt = r.salt.slice(0, 16);
    const rho = poolDerive(q, ps1, "rho", { chainUid, token, salt });
    const owner = ua[uas.indexOf(r.ownerUa)];
    const commitments = owner.addresses.instances.map((inst) => {
      const p = hash[inst.matrix].tcompress(7, words(pi), words(r.a(inst)), rho);
      const c = hash[inst.matrix].tcompress(11, words(pi), p, [r.beta, ...Array(7).fill(0n)]);
      return { matrix: inst.matrix, a: r.a(inst), p: dec(p), commitment: dec(c) };
    });
    const cr = credits[r.cls];
    return {
      owner: r.owner,
      depositor: hex(uas[0]),
      ownerUa: hex(r.ownerUa),
      chainUid: hex(chainUid),
      token: hex(token),
      salt: hex(salt),
      pi,
      rho: dec(rho),
      beta: Number(r.beta),
      commitments,
      ...(r.owner === "other"
        ? { creatorMemoKey: hex(poolDerive(q, ps1, "creatorMemoKey", { chainUid, token, salt })) }
        : {}),
      credit: {
        step1: { class: s1.class, form: s1.form, offset },
        u: hex(st.slice(offset, offset + PK)),
        vT: hex(st.slice(offset + PK, offset + PK + V)),
      },
      // the keys after pk_pool, in the encryption's order, by keygen seed; pk_pool from derive.json's sink row
      sink: { toUA: POOL_SINK, seed: sink.seed, keyKeccak: sink.keyKeccak },
      ...cr,
      value: cr.values[0],
      digits: digits(cr.values[0]),
    };
  });

  return dump({
    generator: "clients/clientkeys/scripts/pqz-pool-vectors.mjs seeds",
    status:
      "UNAUDITED; fixed test inputs: mnemonic pq_kat (ua/keys.json), UAs and tags keccak256('pqz-pool.seeds.<name>'); W words and nf decimal",
    inputs: Object.fromEntries(seedsInputs(set).map((f) => [f, sha(`${DIR}/${set}/${f}`)])),
    set,
    q: q.toString(),
    mnemonic: "pq_kat",
    sampler: [samplerRow(q)],
    ua,
    chainNotes,
    step1Recovery,
  });
}

// ------------------------------------------------------------------ stage forms (pqz-pool L3 Task 3, PQP-0126)
// One file, smartcontracts/vectors/pqz-pool/viewkeys.json, beside the set directories: a view key's bytes take every hash
// instance with a pool (PQP-0126, owner 2026-12-13: every build computes all six), so every pool build reads the same row
// as the same file bytes (F-4). Its inputs, named relative to that directory: each pool set's hash rows and ua/keys.json.
// Task 5's payment request forms are per set (`a_k`'s q and the bundle's key length are the set's): <set>/requests.json.

/// PQP-0010's order of the pool sets (each Cauchy then Poseidon2)
const POOL_ORDER = ["n2304-kmax4096", "n2560-kmax16384", "n2048-kmax1024"];
const FORMS_FILE = "viewkeys.json";
const formsInputs = () => [...POOL_ORDER.flatMap((s) => MATRICES.map((m) => `${s}/hash-${m}.json`)), "../ua/keys.json"];
const ftag = (t) => keccak_256(Buffer.from(`pqz-pool.forms.${t}`));
const u64at = (b, i) => new DataView(b.buffer, b.byteOffset + i, 8).getBigUint64(0);
const KEM = { kemSeedOf: paymentKemSeed, kemPkHashOf: (s) => paymentKem(s).kemPkHash };

function forms() {
  const rd = (f) => JSON.parse(readFileSync(`${DIR}/${f}`, "utf8"));
  const hashes = POOL_ORDER.flatMap((s) =>
    MATRICES.map((m) => ({ set: s, matrix: m, h: poolHash(rd(`${s}/hash-${m}.json`)) })),
  );
  const qs = hashes.map((x) => x.h.q);
  const keys = rd("../ua/keys.json");
  const seedOf = (id) => {
    const mn = keys.mnemonics.find((m) => m.id === id);
    return seedFromWords(mn.words, mn.passphrase);
  };
  const bip39 = seedOf("pq_kat");
  // seeds.json's first UA (its stage's tag "pqz-pool.seeds.ua.1"): the forms' fields are that file's values
  const ua = tag("ua.1");
  const ps = poolSeed(bip39, ua);
  const ask = (q) => poolDerive(q, ps, "ask");
  const nk = (q) => poolDerive(q, ps, "nk");
  const ak = hashes.map((x) => poolAk(x.h, ask(x.h.q)));
  const o = hashes.map((x, i) => poolIvk(x.h, ak[i], nk(x.h.q)));
  const root = paymentKemRoot(bip39, 2, ua);
  const versionKey = (v, extra = {}) => ({
    tier: 1,
    scope: 1,
    ua,
    seed: poolBranch(ps, "ivkSeedV", v),
    keys: o,
    version: BigInt(v),
    paymentKemSeed: paymentKemSeed(root, BigInt(v)),
    dedications: [],
    ...extra,
  });
  const full = (extra = {}) => ({
    tier: 2,
    scope: 0,
    ua,
    seed: poolBranch(ps, "fvkSeed"),
    keys: ak,
    kemRoot: root,
    dedications: [],
    knownVersions: [1n],
    ...extra,
  });
  const shared = (extra = {}) => ({
    tier: 1,
    scope: 0,
    ua,
    seed: poolBranch(ps, "ivkSeed"),
    keys: o,
    kemRoot: root,
    dedications: [],
    knownVersions: [1n],
    ...extra,
  });
  // the registry's (ua, 2) records: versions 1 and 258, both made by this seed
  const kemRecords = [1n, 258n].map((version) => ({
    version,
    kemPkHash: KEM.kemPkHashOf(paymentKemSeed(root, version)),
  }));

  const chain = (i) => fill(32, 0x07 + i);
  const token = (i) => ftag(`token.${i}`).slice(0, 20);
  const entry = (c, t, version) => ({ chainUid: chain(c), token: token(t), version: BigInt(version) });
  // n entries, each its own pool and its own version (from `first`), over three chains
  const entries = (n, first) => Array.from({ length: n }, (_, i) => entry(i % 3, i, first + i));
  const ascending = (n, first) => Array.from({ length: n }, (_, i) => BigInt(first + i));
  // more than 255 versions, one above 2^32 (P-23): 1 and 2..301, then 2^32 + 7
  const k302 = [1n, ...ascending(300, 2), (1n << 32n) + 7n];

  const shownEntry = (e) => ({ chainUid: hex(e.chainUid), token: hex(e.token), version: Number(e.version) });
  const genuine = [
    ["full/default", full()],
    ["shared/default", shared()],
    ["full/entries", full({ dedications: entries(300, 2), knownVersions: k302 })],
    ["shared/entries", shared({ dedications: entries(3, 2), knownVersions: k302 })],
    ["version/258", versionKey(258, { dedications: [entry(0, 0, 258)] })],
    ["version/1", versionKey(1)],
  ].map(([name, k]) => {
    const bytes = poolViewKeyExport(k, qs);
    return {
      name,
      tier: k.tier,
      scope: k.scope,
      ...(k.scope === 1 ? { version: Number(k.version) } : {}),
      dedications: k.dedications.map(shownEntry),
      ...(k.scope === 0 ? { knownVersions: k.knownVersions.map(Number) } : {}),
      bytes: hex(bytes),
      check: hex(bytes.slice(-32)),
    };
  });

  // the malformed forms beside their accept twins: [name, key or bytes, expected, twin, named ua]
  const seal = (k, t) => {
    const body = poolViewKeyBody(k);
    return concatBytes(body, poolViewKeyCheck(body, t));
  };
  // the body changed, then a check over the changed body
  const patch = (k, change) => {
    const body = poolViewKeyBody(k);
    change(body);
    return concatBytes(body, poolViewKeyCheck(body));
  };
  const stale = (k, change) => {
    const b = seal(k);
    change(b);
    return b; // the changed bytes under the original check
  };
  const KEYS_AT = 66; // tier, scope, ua, seed
  const other = tag("ua.2");
  const s = shared();
  const v = versionKey(258, { dedications: [entry(0, 0, 258)] });
  const q2 = qs[2];
  const wordAt = (x) => {
    const keysAt = s.keys.map((e) => e.slice());
    keysAt[2][3] = x;
    return { ...s, keys: keysAt };
  };
  const cases = [
    ["genuine/shared", seal(s), "accept"],
    ["genuine/full", seal(full()), "accept"],
    ["genuine/version", seal(v), "accept"],
    ["length/short", seal(s).slice(0, -1), "Argument", "genuine/shared"],
    ["length/long", concatBytes(seal(s), new Uint8Array(1)), "Argument", "genuine/shared"],
    ["scope/2", patch(s, (b) => (b[1] = 2)), "Argument", "genuine/shared"],
    ["tier/3", seal({ ...s, tier: 3 }), "Argument", "genuine/shared"],
    ["tier/2-scope-1", seal({ ...v, tier: 2 }), "Argument", "genuine/version"],
    ["check/v1", seal(s, "SCAAS-PQZ-POOL-VIEWKEY-V1"), "Argument", "genuine/shared"],
    // the four stale checks (P-2): the KEM material genuine, the old check
    [
      "stale/o",
      stale(s, (b) => {
        const w = u64at(b, KEYS_AT) + 1n < qs[0] ? u64at(b, KEYS_AT) + 1n : 0n;
        new DataView(b.buffer).setBigUint64(KEYS_AT, w);
      }),
      "Argument",
      "genuine/shared",
    ],
    ["stale/seed", stale(s, (b) => (b[34] ^= 1)), "Argument", "genuine/shared"],
    ["stale/tier", stale(s, (b) => (b[0] = 2)), "Argument", "genuine/shared"],
    ["stale/dedication", stale(v, (b) => (b[b.length - 32 - 60 + 32] ^= 1)), "Argument", "genuine/version"],
    ["word/q", seal(wordAt(q2)), "Argument", "word/q-1"],
    ["word/q-1", seal(wordAt(q2 - 1n)), "accept"],
    ["named/other-ua", seal(s), "Argument", "genuine/shared", other],
    ["scope-1/entry-other-version", seal({ ...v, dedications: [entry(0, 0, 259)] }), "Argument", "genuine/version"],
    ["known/scope-1-with-field", seal({ ...v, knownVersions: [258n] }), "Argument", "genuine/version"],
    ["kem/version-off-record", seal(versionKey(2)), "Argument", "genuine/version"],
    [
      "kem/foreign-root",
      seal({ ...s, kemRoot: paymentKemRoot(seedOf("bip39_test"), 2, ua) }),
      "Argument",
      "genuine/shared",
    ],
    ["dedications/well-formed", seal(shared({ dedications: [entry(0, 0, 2), entry(1, 0, 3)] })), "accept"],
    [
      "dedications/two-versions-one-pool",
      seal(shared({ dedications: [entry(0, 0, 2), entry(0, 0, 3)] })),
      "Argument",
      "dedications/well-formed",
    ],
    [
      "dedications/one-version-two-tokens-one-chain",
      seal(shared({ dedications: [entry(0, 0, 2), entry(0, 1, 2)] })),
      "Argument",
      "dedications/well-formed",
    ],
    [
      "dedications/one-version-two-chains",
      seal(shared({ dedications: [entry(0, 0, 2), entry(1, 0, 2)] })),
      "Argument",
      "dedications/well-formed",
    ],
    ["dedications/1024", seal(shared({ dedications: entries(1024, 1000) })), "accept"],
    ["dedications/1025", seal(shared({ dedications: entries(1025, 1000) })), "Argument", "dedications/1024"],
    ["known/ascending", seal(shared({ knownVersions: [1n, 5n, 9n] })), "accept"],
    [
      "known/changed-version",
      stale(shared({ knownVersions: [1n, 5n, 9n] }), (b) => (b[b.length - 32 - 8 - 1] = 6)),
      "Argument",
      "known/ascending",
    ],
    ["known/out-of-order", seal(shared({ knownVersions: [1n, 3n, 2n] })), "Argument", "known/ascending"],
    ["known/duplicate", seal(shared({ knownVersions: [1n, 2n, 2n] })), "Argument", "known/ascending"],
    ["known/2048", seal(shared({ knownVersions: ascending(2048, 1) })), "accept"],
    ["known/2049", seal(shared({ knownVersions: ascending(2049, 1) })), "Argument", "known/2048"],
  ];
  const malformed = cases.map(([name, bytes, expect, twin, named = ua]) => {
    let outcome;
    try {
      poolViewKeyImport(bytes, named, kemRecords, qs, KEM);
      outcome = { accept: true };
    } catch (e) {
      if (e.code === undefined) throw e;
      outcome = { error: e.code };
    }
    // a guard on this table, not the outcome's source (RFP-0003: the outcome is the implementation's answer)
    if ((outcome.error ?? "accept") !== expect)
      throw new Error(`pqz-pool-vectors forms: ${name}: ${outcome.error ?? "accept"}, not ${expect}`);
    return { name, ua: hex(named), bytes: hex(bytes), ...outcome, ...(twin ? { twin } : {}) };
  });
  const names = new Set(malformed.map((r) => r.name));
  for (const r of malformed)
    if (r.twin && !names.has(r.twin)) throw new Error(`pqz-pool-vectors forms: ${r.name}: no twin`);

  return dump({
    generator: "clients/clientkeys/scripts/pqz-pool-vectors.mjs forms",
    status:
      "UNAUDITED; one file for every pool build (PQP-0126: every build computes all six instances); mnemonic pq_kat (ua/keys.json), seeds.json's UA 1, tags keccak256('pqz-pool.forms.<name>')",
    inputs: Object.fromEntries(formsInputs().map((f) => [f, sha(`${DIR}/${f}`)])),
    instances: hashes.map((x) => `${x.set}/${x.matrix}`),
    mnemonic: "pq_kat",
    ua: hex(ua),
    kemRecords: kemRecords.map((r) => ({ version: Number(r.version), kemPkHash: hex(r.kemPkHash) })),
    viewKeys: genuine,
    viewKeyMalformed: malformed,
  });
}

// ------------------------------------------------------------------ stage forms, part 2 (pqz-pool L3 Task 5, PQP-0115)
// <set>/requests.json: the payment request (note-only, and offering a hidden PQZ-account payout with each bundle scope),
// the published request read as a request (note-only), the resend; every field one byte short and one long, and each
// rule's refusal beside its accept twin. Its inputs, named relative to the set's directory: the set's Cauchy hash rows (q
// and the genuine `a_k`) and ua/keys.json (the mnemonic of seeds.json's UA 1, its family-2 KEM key). The PQZ key's length
// is the set's generated set.json (`lengths.pk`), as seeds reads set.toml.

const REQUESTS_FILE = "requests.json";
const requestsInputs = ["hash-mds.json", "../../ua/keys.json"];
const w64 = (w) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(w));
  return b;
};
const w32 = (w) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, w);
  return b;
};
/// `n` bytes of the forms' tag stream `t`
const stream = (t, n) =>
  concatBytes(...Array.from({ length: Math.ceil(n / 32) }, (_, i) => ftag(`${t}.${i}`))).slice(0, n);
const fieldsHex = (f) =>
  Object.fromEntries(Object.entries(f).map(([n, v]) => [n, v instanceof Uint8Array ? hex(v) : fieldsHex(v)]));
const K_MAX = 2 ** 32 - 1;

function requests(set) {
  const rd = (f) => JSON.parse(readFileSync(`${DIR}/${set}/${f}`, "utf8"));
  const h = poolHash(rd("hash-mds.json"));
  const q = h.q;
  const pkLen = JSON.parse(readFileSync(`${ROOT}pqz-core/params/sets/${set}/set.json`, "utf8")).lengths.pk;
  const mn = rd("../../ua/keys.json").mnemonics.find((m) => m.id === "pq_kat");
  const bip39 = seedFromWords(mn.words, mn.passphrase);
  // seeds.json's UA 1, KEM version 1: its genuine a_k (Cauchy) and family-2 key
  const ua = tag("ua.1");
  const ps = poolSeed(bip39, ua);
  const o = poolIvk(h, poolAk(h, poolDerive(q, ps, "ask")), poolDerive(q, ps, "nk"));
  const aK = (k) => concatBytes(...poolAddress(h, o, poolDerive(q, ps, "dk", { version: 1, k })).map(w64));
  const root = paymentKemRoot(bip39, 2, ua);
  const kem = paymentKem(paymentKemSeed(root, 1n));
  // an opening key stands in as any canonical 1,601-byte key (its hash against a record is Task 6's)
  const openKem = paymentKem(paymentKemSeed(root, 2n)).kemPk;
  const pqzKey = stream("pqzKey", pkLen);
  const zero = new Uint8Array(32);
  const chainUid = fill(32, 0x07);
  const token = fill(20, 0x11);
  const base = {
    recipient: ua,
    family: Uint8Array.of(2),
    kemVersion: w64(1),
    kemPkHash: kem.kemPkHash,
    chainUid,
    token,
    k: w32(1),
    aK: aK(1),
    kemPk: kem.kemPk,
  };
  const registry = { scope: Uint8Array.of(1), version: w64(1), pqzKey, pqzKeyHash: pqzKeyHashOf(pqzKey) };
  const opening = { ...registry, scope: Uint8Array.of(2), openKem, openKemHash: keccak_256(openKem) };
  const noOpening = { ...registry, scope: Uint8Array.of(3), openKemHash: zero };
  const hidden = { ...base, bundle: opening };
  const kMax = { ...base, k: w32(K_MAX), aK: aK(K_MAX) };
  const akWord = (w) => {
    const a = base.aK.slice();
    new DataView(a.buffer).setBigUint64(56, w);
    return { ...base, aK: a };
  };
  const shortLong = (form, value, put, twin) =>
    form.flatMap(([n]) => [
      [`${n}/short`, put(n, value[n].slice(0, -1)), "Argument", twin],
      [`${n}/long`, put(n, concatBytes(value[n], new Uint8Array(1))), "Argument", twin],
    ]);
  const without = (o, n) => Object.fromEntries(Object.entries(o).filter(([m]) => m !== n));
  // [name, fields, expected, twin, published]
  const cases = [
    ["genuine/note-only", base, "accept"],
    ["genuine/hidden-payout", hidden, "accept"],
    ["genuine/registry", { ...base, bundle: registry }, "accept"],
    ["genuine/offchain-no-opening", { ...base, bundle: noOpening }, "accept"],
    ...shortLong(POOL_REQUEST, base, (n, v) => ({ ...base, [n]: v }), "genuine/note-only"),
    ...shortLong(
      [...poolBundleForm(pkLen), ["openKem"], ["openKemHash"]],
      opening,
      (n, v) => ({ ...base, bundle: { ...opening, [n]: v } }),
      "genuine/hidden-payout",
    ),
    ["family/1", { ...base, family: Uint8Array.of(1) }, "Argument", "genuine/note-only"],
    ["family/3", { ...base, family: Uint8Array.of(3) }, "Argument", "genuine/note-only"],
    ["aK/word-q", akWord(q), "Argument", "aK/word-q-1"],
    ["aK/word-q-1", akWord(q - 1n), "accept"],
    ["k/0", { ...base, k: w32(0) }, "Argument", "k/max"],
    ["k/max", kMax, "accept"],
    ["published/genuine", base, "accept", undefined, true],
    ["published/k-max", kMax, "accept", undefined, true],
    ["published/k-0", { ...base, k: w32(0) }, "Argument", "published/k-max", true],
    ["bundle/on-note-only", hidden, "Argument", "published/genuine", true],
    ["registry/openKem", { ...base, bundle: { ...registry, openKem } }, "Argument", "genuine/registry"],
    ["registry/openKemHash", { ...base, bundle: { ...registry, openKemHash: zero } }, "Argument", "genuine/registry"],
    ["scope/0", { ...base, bundle: { ...opening, scope: Uint8Array.of(0) } }, "Argument", "genuine/hidden-payout"],
    ["scope/4", { ...base, bundle: { ...opening, scope: Uint8Array.of(4) } }, "Argument", "genuine/hidden-payout"],
    [
      "opening/key-zero-hash",
      { ...base, bundle: { ...opening, openKemHash: zero } },
      "Argument",
      "genuine/hidden-payout",
    ],
    [
      "opening/hash-no-key",
      { ...base, bundle: { ...noOpening, openKemHash: keccak_256(openKem) } },
      "Argument",
      "genuine/offchain-no-opening",
    ],
    [
      "opening/no-hash",
      { ...base, bundle: without(noOpening, "openKemHash") },
      "Argument",
      "genuine/offchain-no-opening",
    ],
    // Codex P2-3: scope 2 (offchain-shared) without its opening key, the zero hash
    [
      "opening/shared-no-key",
      { ...base, bundle: { ...noOpening, scope: Uint8Array.of(2) } },
      "Argument",
      "genuine/hidden-payout",
    ],
    ["fields/missing-aK", without(base, "aK"), "Argument", "genuine/note-only"],
    ["fields/extra", { ...base, extra: Uint8Array.of(0) }, "Argument", "genuine/note-only"],
    ["bundle/extra", { ...base, bundle: { ...opening, extra: Uint8Array.of(0) } }, "Argument", "genuine/hidden-payout"],
    ["bundle/not-fields", { ...base, bundle: Uint8Array.of(0) }, "Argument", "genuine/hidden-payout"],
  ];
  const outcome = (expect, name, f) => {
    let out;
    try {
      out = { accept: true, ...f() };
    } catch (e) {
      if (e.code === undefined) throw e;
      out = { error: e.code };
    }
    // a guard on this table, not the outcome's source (RFP-0003: the outcome is the implementation's answer)
    if ((out.error ?? "accept") !== expect)
      throw new Error(`pqz-pool-vectors forms: ${set} ${name}: ${out.error ?? "accept"}, not ${expect}`);
    return out;
  };
  const twins = (rows) => {
    for (const r of rows)
      if (r.twin && !rows.some((t) => t.name === r.twin && t.accept))
        throw new Error(`pqz-pool-vectors forms: ${set} ${r.name}: no accepted twin`);
    return rows;
  };
  const reqRows = cases.map(([name, f, expect, twin, published = false]) => ({
    name,
    origin: published ? "published" : "offchain",
    fields: fieldsHex(f),
    ...outcome(expect, name, () => {
      const r = poolRequestForm(f, { q, pkLen, published });
      return {
        kemVersion: r.kemVersion.toString(),
        k: r.k,
        aK: dec(r.aK),
        ...(r.bundle ? { scope: r.bundle.scope, bundleVersion: r.bundle.version.toString() } : {}),
      };
    }),
    ...(twin ? { twin } : {}),
  }));
  // Codex P3-10: a field spelled with a sign, "0x+2" (Rust's `from_str_radix` took it as 2): every reader refuses it
  const signed = { ...fieldsHex(base), family: "0x+2" };
  try {
    poolWireFields(signed);
    throw new Error("pqz-pool-vectors forms: family/plus-sign: read");
  } catch (e) {
    if (e.code !== "Argument") throw e;
  }
  reqRows.push({
    name: "family/plus-sign",
    origin: "offchain",
    fields: signed,
    error: "Argument",
    twin: "genuine/note-only",
  });

  const rs = {
    chainUid,
    token,
    depositNo: w64(7),
    leafIndex: w32(41),
    kemVersion: w64(1),
    kemCt: stream("kemCt", 1600),
    sealedNote: stream("sealedNote", 133),
  };
  const rsCases = [
    ["genuine", rs, "accept"],
    ...shortLong(POOL_RESEND, rs, (n, v) => ({ ...rs, [n]: v }), "genuine"),
    ["sentinel/depositNo", { ...rs, depositNo: w64((1n << 64n) - 1n) }, "accept"],
    ["sentinel/leafIndex", { ...rs, leafIndex: w32(K_MAX) }, "accept"],
    ["fields/missing-kemCt", without(rs, "kemCt"), "Argument", "genuine"],
    ["fields/extra", { ...rs, extra: Uint8Array.of(0) }, "Argument", "genuine"],
  ];
  const rsRows = rsCases.map(([name, f, expect, twin]) => ({
    name,
    fields: fieldsHex(f),
    ...outcome(expect, name, () => {
      const r = poolResendForm(f);
      return { depositNo: r.depositNo.toString(), leafIndex: r.leafIndex, kemVersion: r.kemVersion.toString() };
    }),
    ...(twin ? { twin } : {}),
  }));

  return dump({
    generator: "clients/clientkeys/scripts/pqz-pool-vectors.mjs forms",
    status:
      "UNAUDITED; mnemonic pq_kat (ua/keys.json), seeds.json's UA 1, KEM version 1, a_k on the Cauchy instance; tags keccak256('pqz-pool.forms.<name>')",
    set,
    inputs: Object.fromEntries(requestsInputs.map((f) => [f, sha(`${DIR}/${set}/${f}`)])),
    mnemonic: "pq_kat",
    ua: hex(ua),
    q: q.toString(),
    pqzKeyLen: pkLen,
    requests: twins(reqRows),
    resends: twins(rsRows),
  });
}

// ------------------------------------------------------------------ stage delivery (pqz-pool L3 Task 8, PQP-0081)
// <set>/delivery.json: the payer (seeds.json's mnemonic, UA keccak256('pqz-pool.delivery.payer')) seals notes.json's notes
// to the payee (requests.json's UA 1, its family-2 KEM key of version 1, `a_k` on the Cauchy instance) under fixed
// encapsulation randomness: a public deposit's record (anchor its precommitment `p`), a pass (anchor its change leaf), a
// hidden deposit on an opening token (anchor `c`, `seedLeg` set) and a pass at `k = 2^32 - 1`, also as a resend
// (PQP-0039's form). Each row's open outputs are the open's answer; each malformed form (every length one short and one
// long, a flipped tag, a small-order X25519 part, another anchor, chain word, token or KEM version, an anchor word `>= q` or not given, a sealed
// `k = 0` or `β = 2`) refused beside its accept twin; the creator memos opened under the payer's fvkSeed and their
// malformed forms. Its inputs, named relative to the set's directory: the set's Cauchy hash rows, notes.json and
// ua/keys.json.

const DELIVERY_FILE = "delivery.json";
const deliveryInputs = ["hash-mds.json", "notes.json", "../../ua/keys.json"];
const dtag = (t) => keccak_256(Buffer.from(`pqz-pool.delivery.${t}`));

function delivery(set) {
  const rd = (f) => JSON.parse(readFileSync(`${DIR}/${set}/${f}`, "utf8"));
  const h = poolHash(rd("hash-mds.json"));
  const q = h.q;
  const nj = rd("notes.json");
  const mn = rd("../../ua/keys.json").mnemonics.find((m) => m.id === "pq_kat");
  const bip39 = seedFromWords(mn.words, mn.passphrase);
  const payee = tag("ua.1");
  const ps = poolSeed(bip39, payee);
  const o = poolIvk(h, poolAk(h, poolDerive(q, ps, "ask")), poolDerive(q, ps, "nk"));
  const aK = (k) => poolAddress(h, o, poolDerive(q, ps, "dk", { version: 1, k }));
  const kem = paymentKem(paymentKemSeed(paymentKemRoot(bip39, 2, payee), 1n));
  const kem2 = paymentKem(paymentKemSeed(paymentKemRoot(bip39, 2, payee), 2n));
  const payer = dtag("payer");
  const fvk = poolBranch(poolSeed(bip39, payer), "fvkSeed");
  const chainUid = fromHex(nj.chainUid);
  const token = fromHex(nj.tokens[0]);
  const N = (i) => {
    const n = nj.notes[i];
    return { ...n, rho: words(n.rho), p: words(n.p), c: words(n.c), leaf: words(n.leaf), v: BigInt(n.v) };
  };
  const salt = dtag("salt").slice(0, 16);
  const salt2 = dtag("salt.2").slice(0, 16);
  const nf = words(nj.varied[0].nf);
  const zero = new Uint8Array(32);
  const request = (k) => ({
    recipient: payee,
    family: Uint8Array.of(2),
    kemVersion: w64(1),
    kemPkHash: kem.kemPkHash,
    chainUid,
    token,
    k: w32(k),
    aK: concatBytes(...aK(k).map(w64)),
    kemPk: kem.kemPk,
  });
  // the accepted rows: [name, record depositNo, leafIndex, commitment, leaf, note, k, memo id]
  const specs = [
    [
      "deposit",
      BigInt(N(0).depositNo),
      3,
      N(0).p,
      N(0).leaf,
      { ...N(0), depositNo: POOL_NO_DEPOSIT, seedLeg: zero },
      1,
      { salt },
    ],
    [
      "pass",
      POOL_NO_DEPOSIT,
      4,
      undefined,
      N(1).leaf,
      { ...N(1), depositNo: BigInt(N(1).depositNo), seedLeg: zero },
      2,
      { nf, salt },
    ],
    [
      "hidden-opening",
      BigInt(N(2).depositNo),
      K_MAX,
      N(2).c,
      undefined,
      { ...N(2), depositNo: POOL_NO_DEPOSIT, seedLeg: dtag("seedLeg") },
      3,
      { salt: salt2 },
    ],
    [
      "k-max",
      POOL_NO_DEPOSIT,
      6,
      undefined,
      N(3).leaf,
      { ...N(3), depositNo: BigInt(N(3).depositNo), seedLeg: zero },
      K_MAX,
      { nf, salt: salt2 },
    ],
  ];
  const open = (r) =>
    poolOpenDelivery({ kemKey: r.kemVersion === 2n ? kem2.key : kem.key, q, ...r, kemVersion: undefined });
  const outcome = (expect, name, f) => {
    let out;
    try {
      out = { accept: true, ...f() };
    } catch (e) {
      if (e.code === undefined) throw e;
      out = { error: e.code };
    }
    // a guard on this table, not the outcome's source (RFP-0003: the outcome is the implementation's answer)
    if ((out.error ?? "accept") !== expect)
      throw new Error(`pqz-pool-vectors delivery: ${set} ${name}: ${out.error ?? "accept"}, not ${expect}`);
    return out;
  };
  const twins = (rows) => {
    for (const r of rows)
      if (r.twin && !rows.some((t) => t.name === r.twin && t.accept))
        throw new Error(`pqz-pool-vectors delivery: ${set} ${r.name}: no accepted twin`);
    return rows;
  };
  const opened = (x) => ({ v: x.v.toString(), beta: x.beta, depositNo: x.depositNo.toString(), k: x.k });
  // a row's location and words, the open's inputs
  const at = (r) => ({
    chainUid: r.chainUid,
    token: r.token,
    depositNo: r.depositNo,
    kemVersion: r.kemVersion,
    kemCt: r.kemCt,
    sealedNote: r.sealedNote,
    commitment: r.commitment,
    leaf: r.leaf,
  });
  const shown = (r) => ({
    name: r.name,
    chainUid: hex(r.chainUid),
    token: hex(r.token),
    depositNo: r.depositNo.toString(),
    leafIndex: r.leafIndex,
    kemVersion: r.kemVersion.toString(),
    ...(r.commitment ? { commitment: dec(r.commitment) } : {}),
    ...(r.leaf ? { leaf: dec(r.leaf) } : {}),
    kemCt: hex(r.kemCt),
    sealedNote: hex(r.sealedNote),
  });
  const memoIdShown = (id) => ({ ...(id.nf ? { nf: dec(id.nf) } : {}), salt: hex(id.salt) });

  const sealedRows = {};
  const accepted = specs.map(([name, depositNo, leafIndex, commitment, leaf, n, k, id]) => {
    const [m, e] = [dtag(`${name}.m`), dtag(`${name}.e`)];
    const note = { v: n.v, beta: n.beta, rho: n.rho, depositNo: n.depositNo, k, seedLeg: n.seedLeg };
    const anchor = depositNo !== POOL_NO_DEPOSIT ? commitment : leaf;
    const { kemCt, sealedNote } = poolSealDelivery({
      kemPk: kem.kemPk,
      m,
      e,
      chainUid,
      token,
      anchor,
      plain: poolNotePlain(note),
    });
    const mid = { chainUid, token, ...id };
    const creatorMemo = poolCreatorMemoSeal(q, fvk, mid, aK(k), note.beta);
    const r = { name, chainUid, token, depositNo, leafIndex, kemVersion: 1n, commitment, leaf, kemCt, sealedNote };
    sealedRows[name] = { ...r, id: mid, creatorMemo, note, m, e };
    return {
      ...shown(r),
      request: fieldsHex(request(k)),
      anchor: depositNo !== POOL_NO_DEPOSIT ? "commitment" : "leaf",
      note: {
        v: note.v.toString(),
        beta: note.beta,
        rho: dec(note.rho),
        depositNo: note.depositNo.toString(),
        seedLeg: hex(note.seedLeg),
      },
      memoId: memoIdShown(id),
      m: hex(m),
      e: hex(e),
      creatorMemo: hex(creatorMemo),
      ...outcome("accept", name, () => ({ opened: opened(open(at(r))) })),
    };
  });
  // the k-max pass as a resend (PQP-0039's form), read by its reader
  const km = sealedRows["k-max"];
  const resend = {
    chainUid,
    token,
    depositNo: w64(km.depositNo),
    leafIndex: w32(km.leafIndex),
    kemVersion: w64(1),
    kemCt: km.kemCt,
    sealedNote: km.sealedNote,
  };
  poolResendForm(resend);
  accepted[3].resend = fieldsHex(resend);

  const flip = (b) => {
    const c = b.slice();
    c[c.length - 1] ^= 1;
    return c;
  };
  const shortLong = (base, n) => [
    [`${n}/short`, { ...base, [n]: base[n].slice(0, -1) }],
    [`${n}/long`, { ...base, [n]: concatBytes(base[n], new Uint8Array(1)) }],
  ];
  const wordQ = (e) => [...e.slice(0, 7), q];
  // a pass-shaped note sealed as is: a sealed k = 0 or β = 2 (P-10)
  const sealedAs = (name, change) => {
    const p = sealedRows.pass;
    const { kemCt, sealedNote } = poolSealDelivery({
      kemPk: kem.kemPk,
      m: dtag(`${name}.m`),
      e: dtag(`${name}.e`),
      chainUid,
      token,
      anchor: p.leaf,
      plain: poolNotePlain({ ...p.note, ...change }),
    });
    return { ...p, kemCt, sealedNote };
  };
  const dep = sealedRows.deposit;
  const pass = sealedRows.pass;
  const refusals = [
    ...shortLong(dep, "kemCt").map((x) => [...x, "deposit"]),
    ...shortLong(dep, "sealedNote").map((x) => [...x, "deposit"]),
    ["kemCt/small-order-eph", { ...dep, kemCt: concatBytes(dep.kemCt.slice(0, 1568), zero) }, "deposit"],
    ["sealedNote/flipped-tag", { ...dep, sealedNote: flip(dep.sealedNote) }, "deposit"],
    ["anchor/other", { ...dep, commitment: N(1).c }, "deposit"],
    ["anchor/word-q", { ...dep, commitment: wordQ(dep.commitment) }, "deposit"],
    ["anchor/not-given", { ...dep, commitment: undefined }, "deposit"],
    ["anchor/other-leaf", { ...pass, leaf: N(0).leaf }, "pass"],
    ["anchor/leaf-not-given", { ...pass, leaf: undefined }, "pass"],
    ["chainUid/other", { ...dep, chainUid: fill(32, 0x08) }, "deposit"],
    ["token/other", { ...dep, token: fromHex(nj.tokens[1]) }, "deposit"],
    ["kemVersion/other", { ...dep, kemVersion: 2n }, "deposit"],
    ["k/0", sealedAs("k-0", { k: 0 }), "k-max"],
    ["beta/2", sealedAs("beta-2", { beta: 2 }), "pass"],
  ].map(([name, r, twin]) => ({
    ...shown({ ...r, name }),
    ...outcome("Argument", name, () => ({ opened: opened(open(at(r))) })),
    twin,
  }));

  // the creator memos: each accepted row's opened under the payer's fvkSeed, then the malformed forms
  const memoRow = (name, r, twin) => ({
    name,
    chainUid: hex(r.id.chainUid),
    token: hex(r.id.token),
    memoId: memoIdShown(r.id),
    creatorMemo: hex(r.creatorMemo),
    ...outcome(twin ? "Argument" : "accept", name, () => {
      const x = poolCreatorMemoOpen(q, fvk, r.id, r.creatorMemo);
      return { opened: { a: dec(x.a), beta: x.beta } };
    }),
    ...(twin ? { twin } : {}),
  });
  const memo = (r, change) => ({ ...r, ...change, id: { ...r.id, ...(change.id ?? {}) } });
  const memos = [
    ...specs.map(([name]) => memoRow(name, sealedRows[name])),
    memoRow("creatorMemo/short", memo(dep, { creatorMemo: dep.creatorMemo.slice(0, -1) }), "deposit"),
    memoRow("creatorMemo/long", memo(dep, { creatorMemo: concatBytes(dep.creatorMemo, new Uint8Array(1)) }), "deposit"),
    memoRow("creatorMemo/flipped-tag", memo(dep, { creatorMemo: flip(dep.creatorMemo) }), "deposit"),
    memoRow("beta/2", memo(dep, { creatorMemo: poolCreatorMemoSeal(q, fvk, dep.id, aK(1), 2) }), "deposit"),
    memoRow("memoId/other-salt", memo(dep, { id: { salt: salt2 } }), "deposit"),
    memoRow("memoId/rebuilt-withdraw-salt", memo(pass, { id: { salt: salt2 } }), "pass"),
    memoRow("memoId/other-nf", memo(pass, { id: { nf: words(nj.varied[1].nf) } }), "pass"),
    memoRow("chainUid/other", memo(dep, { id: { chainUid: fill(32, 0x08) } }), "deposit"),
    memoRow("token/other", memo(dep, { id: { token: fromHex(nj.tokens[1]) } }), "deposit"),
  ];

  return dump({
    generator: "clients/clientkeys/scripts/pqz-pool-vectors.mjs delivery",
    status:
      "UNAUDITED; mnemonic pq_kat (ua/keys.json): the payee requests.json's UA 1 (KEM version 1, a_k on the Cauchy instance), the payer keccak256('pqz-pool.delivery.payer'); notes.json's notes and anchors; m, e, salts and seedLeg keccak256('pqz-pool.delivery.<name>')",
    set,
    inputs: Object.fromEntries(deliveryInputs.map((f) => [f, sha(`${DIR}/${set}/${f}`)])),
    mnemonic: "pq_kat",
    payee: hex(payee),
    payer: hex(payer),
    q: q.toString(),
    deliveries: twins([...accepted, ...refusals]),
    memos: twins(memos),
  });
}

// ------------------------------------------------------------------ stage signed (pqz-pool L3 Task 11, PQP-0112)
// <set>/typed-signer.json: `poolSigned`, one row per struct signed under PURPOSE_PQZ_POOL, whole (controller call 5): its
// domain and named fields, `hashStruct`, `digest` (computed here; one that is not the pqz-pool L0 row's of the same struct
// refuses the build), the purpose, and `signs`, what a signer of each form signs: a derived UA of `kind` its
// `uaMessage(kind, purposeTag, digest)` (0x0131 ML-DSA-65, 0x0120 an `msig`, whose members sign over that message). A later
// signed record is another list beside it, its rows by `signerRow`.

const SIGNED_FILE = "typed-signer.json";
const PURPOSE_PQZ_POOL = "scaas.ua.purpose.pqz-pool.v1";
const POOL_SIGNED = [
  ["typed.json", "PqzPoolPublicDeposit"],
  ["auth.json", "PqzPoolRagequitAuth"],
  ["typed.json", "PqzPoolAspRoot"],
];

/// one row of `struct`'s `value` under `domain`: every hash computed, and what each of `kinds` signs under `purpose`
function signerRow(struct, domain, value, purpose, kinds) {
  const purposeTag = keccak_256(Buffer.from(purpose));
  const { digest } = poolTypedDigest(struct, domain, value);
  return {
    struct,
    domain,
    value,
    hashStruct: ctxOf(struct, value),
    digest,
    purpose,
    purposeTag: hex(purposeTag),
    signs: kinds.map((kind) => ({
      form: "uaMessage",
      kind,
      message: hex(uaMessage(kind, purposeTag, fromHex(digest))),
    })),
  };
}

// The custody attestation (pqz-pool L3 Task 9; PQP-0090, PQP-0112, controller calls 53 and 298): `custodyTypes`, the two
// structs' type strings and typehashes; `custodyMsig`, one `msig` of threshold 2 with members A (evm-eoa, seed pq_kat), B
// (ML-DSA-65, seed bip39_test) and C (ML-DSA-65, seed twelve_words), each ua/keys.json's key 0; `custody`, one row per
// record built by A's seed and by B's: role 1 each deposit form for self and for requests.json's payee X (under CREATOR),
// role 2 the family-2 KEM version 1, role 3 a published request with and without its `kemPkHash`. A row is whole: the
// attestation's domain, fields, hashStruct, digest and what its member signs (a native member the typed digest, a UA member
// `uaMessage`), and under `record` the record attested with its own domain, fields, hashStruct and digest; role 1's also
// carries `deposit`, the PqzPoolCustodyDeposit whose hashStruct is the row's `recordDigest`.
const CUSTODY_MEMBERS = [
  { name: "A", mnemonic: "pq_kat", kind: 0x0001 },
  { name: "B", mnemonic: "bip39_test", kind: 0x0131 },
  { name: "C", mnemonic: "twelve_words", kind: 0x0131 },
];
const ctag = (t) => keccak_256(Buffer.from(`pqz-pool.custody.${t}`));
const portable = (hs) =>
  hex(keccak_256(concatBytes(Uint8Array.of(0x19, 0x01), portableDomainSeparator(), fromHex(hs))));

function custodyRows(set) {
  const rd = (f) => JSON.parse(readFileSync(`${DIR}/${set}/${f}`, "utf8"));
  const h = poolHash(rd("hash-mds.json"));
  const keys = rd("../../ua/keys.json");
  const members = CUSTODY_MEMBERS.map((m) => {
    if (m.kind === 0x0001) {
      const key = keys.native.find((r) => r.mnemonic === m.mnemonic && r.network === "evm" && r.index === 0);
      const keyData = key.address.toLowerCase();
      return { ...m, id: hex(concatBytes(new Uint8Array(12), fromHex(keyData))), keyData };
    }
    const key = keys.ua.find((r) => r.mnemonic === m.mnemonic && r.kind === m.kind && r.account === 0 && r.index === 0);
    return { ...m, id: key.ua, keyData: key.keyData };
  });
  const first = encodeMsig(
    2,
    members.map(({ kind, id }) => ({ kind, id, weight: 1 })).sort((x, y) => (x.id < y.id ? -1 : 1)),
  );
  const msig = deriveUA(0x0120, first);
  const { chainUid, token } = T;
  const domain = { contract: token, chainId: 1, chainUid };
  const pi = words(rd("derive.json").pi.find((r) => r.chainUid === chainUid && r.token === token).pi);
  const x = rd("requests.json").requests.find((r) => r.name === "genuine/note-only");
  const payeeX = {
    recipient: x.fields.recipient,
    kemVersion: Number(x.kemVersion),
    kemPkHash: x.fields.kemPkHash,
    k: Number(x.k),
    aK: x.fields.aK,
  };
  const be8 = (e) => concatBytes(...e.map(w64));
  const digestOf = (e) => ({ w0: hex(be8(e.slice(0, 4))), w1: hex(be8(e.slice(4))) });
  const full = (n) => hex(fill(n, 0x5d));
  const DELIVERED = { kemScheme: 1, kemCt: full(1600), sealedNote: full(133), creatorMemo: full(81) };

  const rows = members.slice(0, 2).flatMap((member) => {
    const mn = keys.mnemonics.find((m) => m.id === member.mnemonic);
    const bip39 = seedFromWords(mn.words, mn.passphrase);
    const ps = poolSeed(bip39, msig);
    const o = poolIvk(h, poolAk(h, poolDerive(h.q, ps, "ask")), poolDerive(h.q, ps, "nk"));
    const a0 = poolAddress(h, o, poolDerive(h.q, ps, "d0"));
    const aK = hex(be8(poolAddress(h, o, poolDerive(h.q, ps, "dk", { version: 1, k: 1 }))));
    const kem = paymentKem(paymentKemSeed(paymentKemRoot(bip39, 2, msig), 1n));

    /// a deposit of the msig by this seed, for X or for self, its beta (`passed`) 1 exactly for X
    const deposit = (hidden, payee) => {
      const salt = ctag(`salt.${member.name}.${hidden ? "hidden" : "public"}.${payee ? "X" : "self"}`).slice(0, 16);
      const rho = poolDerive(h.q, ps, "rho", { chainUid: fromHex(chainUid), token: fromHex(token), salt });
      const owner = payee ? words(x.aK) : a0;
      const p = h.tcompress(7, pi, owner, rho);
      const passed = payee ? 1 : 0;
      const delivery = payee ? DELIVERED : EMPTY_DELIVERY;
      const common = { creator: payee !== null, payee };
      if (!hidden) {
        const value = {
          chainUid,
          token,
          depositor: hex(msig),
          denomination: 1000000,
          passed,
          precommitment: digestOf(p),
          salt: hex(salt),
          delivery,
          batch: 0,
          nonce: 9,
          validUntilBlock: T.validUntilBlock,
        };
        const struct = "PqzPoolPublicDeposit";
        const { digest } = poolTypedDigest(struct, domain, value);
        return { struct, domain, value, hashStruct: ctxOf(struct, value), digest, ...common };
      }
      const commitment = digestOf(h.tcompress(11, pi, p, [BigInt(passed), ...Array(7).fill(0n)]));
      // step 1's op-1 header: the words the attestation does not read are fixed and non-zero
      const opMemoHash = hex(ctag("m1"));
      const value = {
        op: 1,
        opTag: hex(ctag("opTag")),
        psid: hex(ctag("psid")),
        chainId: "1",
        token,
        registry: hex(fill(20, 0x12)),
        from: hex(msig),
        to: POOL_SINK,
        beneficiary: hex(ctag("beneficiary")),
        fee: "5",
        amount: "7",
        recipient: hex(fill(32, 0)),
        sendCounter: "3",
        p: "1",
        validUntilBlock: String(T.validUntilBlock),
        auditorOn: true,
        shieldIn: "0",
        chainUid,
        binding: hex(fill(32, 0)),
        salt: BigInt(hex(salt)).toString(),
        memoHash: foldMemoHash(opMemoHash, commitment, delivery),
        bodyHash: hex(ctag("bodyHash")),
        proofHash: hex(ctag("proofHash")),
        // a pool deposit names no auditor (ABS-0010): the copies are the token's shared auditor's
        auditorUA: hex(fill(32, 0)),
        auditorKeyVersion: "0",
        auditorCheck: 0,
      };
      const td = OP_BUILDERS.pqzAuthTypedData({ name: "SCaaS PqzToken", ...domain, message: value });
      const struct = "PqzAuth";
      return {
        struct,
        domain,
        value,
        hashStruct: hex(hashStruct(td.types, struct, td.message)),
        digest: hex(hashTypedData(td)),
        ...common,
        opMemoHash,
        commitment,
        delivery,
      };
    };
    const inPortable = (struct, value, hs) => {
      const s = hex(hs);
      return { struct, domain: PORTABLE_DOMAIN, value, hashStruct: s, digest: portable(s) };
    };
    const kemValue = { ua: hex(msig), family: 2, version: 1, kemPk: hex(kem.kemPk) };
    const request = (kemPkHash) => {
      const value = { ua: hex(msig), family: 2, chainUid, token, seq: 4, kemVersion: 1, kemPkHash, k: 1, aK };
      return inPortable("UAPaymentRequestRecord", value, paymentRequestHash(value));
    };
    const records = [
      ["public/self", 1, deposit(false, null)],
      ["public/X", 1, deposit(false, payeeX)],
      ["hidden/self", 1, deposit(true, null)],
      ["hidden/X", 1, deposit(true, payeeX)],
      ["kem", 2, inPortable("UAPaymentKemRecord", kemValue, paymentKemRecordHash(kemValue))],
      ["request", 3, request(hex(kem.kemPkHash))],
      ["request/zero", 3, request(hex(fill(32, 0)))],
    ];
    return records.map(([name, role, record]) => {
      let recordDigest = record.digest;
      if (role === 1) {
        const value = { depositDigest: record.digest, ...(record.payee ?? POOL_SELF_TERMS) };
        recordDigest = ctxOf("PqzPoolCustodyDeposit", value);
        record.deposit = { struct: "PqzPoolCustodyDeposit", value, hashStruct: recordDigest };
      }
      const struct = "PqzPoolCustody";
      const value = { msig: hex(msig), member: member.id, role, recordDigest };
      const digest = poolCustodyDigest(struct, value);
      const purposeTag = keccak_256(Buffer.from(PURPOSE_PQZ_POOL));
      const { kind } = member;
      const signs =
        kind === 0x0001
          ? { form: "typedDigest", kind, message: digest }
          : { form: "uaMessage", kind, message: hex(uaMessage(kind, purposeTag, fromHex(digest))) };
      return {
        name: `${member.name}/${name}`,
        struct,
        domain: PORTABLE_DOMAIN,
        value,
        hashStruct: ctxOf(struct, value),
        digest,
        purpose: PURPOSE_PQZ_POOL,
        purposeTag: hex(purposeTag),
        signs: [signs],
        record,
      };
    });
  });
  return {
    custodyTypes: Object.keys(POOL_CUSTODY_TYPES).map((struct) => ({
      struct,
      typeString: typeString(struct),
      typehash: typehash(struct),
    })),
    custodyMsig: { id: hex(msig), first: hex(first), members },
    custody: rows,
  };
}

// The verifier request (pqz-pool L3 Task 21; PQP-0113, VS-0002, VS-0003): `verifyType`, the signed struct's type string;
// `verifyRequests`, one row per entry `requestSig` authenticates and per subject: the request's named fields (VS-0001's
// JSON; its statement, proof and ciphertexts fixed bytes, not a proof's), its class, `requestId`, and the
// `PqzVerifyRequest`'s fields, hashStruct, digest and what its subject signs: a native id (a relayer) `UAAuth` under the
// registry's domain, a UA `uaMessage`; `verifyIds`, the first row's `requestId` after one field was set: unmoved by an
// authentication field, moved by every bound one; `verifyRefusals`, S6's list: a class and an id beside the ones that hold.
// `verifyWire`, one row per entry of VS-0003's map, the request with its authentication: `requestId` and the length and keccak256
// of its ABI form (VS-0007), every field another value, so the authentication's bytes are its layout alone; the last row,
// `mtxPoolDepositComplete/msig`, a step 2 with an authentication in an `msig`'s own form (CTR-UA-0074). `verifyStoreRows`: a store's
// row in ABI (VS-0032), with its `signedForm` and without; `verifyCalls`: each entry's direct call of its `verifyWire` row, `binding` 0, with `verifyVerdict`; `verifyFormRefusals`: changes of `mtxPoolDepositHidden`'s direct request and of its store row.
const PURPOSE_VERIFY = "scaas.ua.purpose.pqz-verify-request.v1";
const VERIFY_TIMES = { verdictValidUntil: "1800000420", expiresAt: "1800000240" };

/// `value` in VS-0007's JSON spelling: integers of 64 bits and more decimal strings
const wireJson = (name, value) =>
  Object.fromEntries(
    [...typeString(name).matchAll(/(\w+)\(([^)]*)\)/g)][0][2].split(",").map((f) => {
      const [type, n] = f.split(" ");
      const v = value[n];
      if (typeof v === "object") return [n, wireJson(type, v)];
      return [n, /^uint(64|256)$/.test(type) ? BigInt(v).toString() : v];
    }),
  );

/// values by type, no two alike in one request, in VS-0007's JSON spelling
function sampler() {
  let n = 0;
  return function next(t) {
    if (t.endsWith("[]")) return [next(t.slice(0, -2)), next(t.slice(0, -2))];
    if (PQZ_WIRE_STRUCTS[t]) return Object.fromEntries(PQZ_WIRE_STRUCTS[t].map((f) => [f.name, next(f.type)]));
    n += 1;
    if (t === "bytes") return hex(fill(20 + n, n));
    if (t === "address") return hex(fill(20, n));
    if (t.startsWith("bytes")) return hex(fill(Number(t.slice(5)), n));
    return /^uint(8|16|32)$/.test(t) ? n : (2n ** 60n + BigInt(n)).toString();
  };
}

/// a sampled `UASig` with 8 bytes in each version tag's place, beside `members` (VS-0005, CTR-UA-0074)
function tagged(sig) {
  if (!sig.members?.length) return sig;
  const k = "sig" in sig ? "sig" : "signature";
  return { ...sig, [k]: sig[k].slice(0, 18), members: sig.members.map(tagged) };
}

/// `op` of a request for `entry`, every field another value: a payment's auditor beside its arguments (VS-0001)
function verifyOp(entry, next) {
  const [, args, , names] = PQZ_VERIFY_ENTRIES[entry];
  const value = Object.fromEntries(args.map((f) => [f.name, next(f.type)]));
  const { t, ...auditor } = value;
  const payment = names.includes("auditorUA");
  const op = { entry, args: payment ? t : value };
  if (payment) Object.assign(op, auditor, { auditorCheck: 2 });
  const typed = Object.fromEntries(PQZ_WIRE_STRUCTS.Op.map((f) => [f.name, f.type]));
  for (const n of names) op[n] ??= next(typed[n]);
  return op;
}

// The stage `payments` (VS-0007's Change of 2026-12-26, VS-0080): one file for every set, smartcontracts/vectors/pqz/verify_request.json,
// one row per payment op (1, 7, 16), its request (short bytes, not a proof's), `requestId` and whole ABI form; the service, ua-rs and
// this package read the same rows.
const PAYMENTS_FILE = "pqz/verify_request.json";
const paymentsPath = `${ROOT}smartcontracts/vectors/${PAYMENTS_FILE}`;
function payments() {
  const entries = [
    [1, "mtxConfidentialTransferSingle"],
    [7, "mtxConfidentialTransfer"],
    [16, "mtxConfidentialPayWithTax"],
  ];
  const rows = entries.map(([op, entry]) => {
    const next = sampler();
    const request = {
      v: 1,
      chainId: 22779,
      token: next("address"),
      verifier: next("bytes32"),
      pqzVerifierEpoch: next("uint32"),
      op: verifyOp(entry, next),
      statement: next("bytes"),
      proof: next("bytes"),
      verdictValidUntil: "1800000420",
      expiresAt: "1800000240",
      subject: next("bytes32"),
      pqzAuth: { ...next("UASig"), members: [] },
    };
    return { op, request, requestId: pqzVerifyRequestId(request), abi: hex(pqzVerifyRequestAbi(request)) };
  });
  return dump({
    file: "pqz/verify_request.json",
    generator: "clients/clientkeys/scripts/pqz-pool-vectors.mjs payments",
    description:
      "a payment's verifier request with the auditor it names (VS-0001, VS-0007): requestId and the ABI form. UNAUDITED",
    payments: rows,
  });
}

function verifyRows(set) {
  const ctx = JSON.parse(readFileSync(`${DIR}/${set}/typed.json`, "utf8")).ctx;
  const struct = (name) => {
    const r = ctx.find((x) => x.struct === name && x.matrix === "mds");
    return wireJson(name, r.value);
  };
  const { chainUid, token } = T;
  const domain = { contract: token, chainId: 1, chainUid };
  const registry = { generation: 1, chainId: 1, registry: hex(fill(20, 0x12)), chainUid };
  const none = { mlkemCt: "0x", x25519Eph: hex(fill(32, 0)), sealedSeed: "0x" };
  const out = {
    u: hex(fill(65, 0xc1)),
    vRecipient: hex(fill(33, 0xc2)),
    vAuditor: hex(fill(31, 0xc3)),
    openingTo: none,
    openingAuditor: none,
  };
  const disclosed = (kind, subjectRole) => ({
    entryRef: hex(fill(32, 0xe7)),
    leg: "0",
    amount: "4300000000000",
    kind,
    keyVersion: "3",
    subjectRole,
    senderCounter: "0",
  });
  const ua = hex(ctag("verify.subject"));
  const native = (a) => "0x" + "00".repeat(12) + a.slice(2);
  const [noteIn, w, a, h, b, l] = [
    "PqzPoolNoteIn",
    "PqzPoolWithdraw",
    "PqzPoolWithdrawStepA",
    "PqzPoolWithdrawHidden",
    "PqzPoolWithdrawStepB",
    "PqzPoolLinkOpen",
  ].map(struct);
  const rows = [
    ["complete/depositor", "mtxPoolDepositComplete", { n: noteIn }, ua],
    ["withdraw/relayer", "mtxPoolWithdraw", { w }, native(w.relayer)],
    ["withdraw/recipient", "mtxPoolWithdraw", { w }, w.recipient],
    ["stepA/recipient", "mtxPoolWithdrawStepA", { w: a }, a.recipient],
    ["hidden/recipient", "mtxPoolWithdrawHidden", { w: h, out }, h.recipient],
    ["stepB/relayer", "mtxPoolWithdrawStepB", { b, out }, native(b.relayer)],
    ["link/recipient", "mtxPoolLink", { l, link: { u: out.u, v: out.vRecipient } }, w.recipient],
    ["disclose/receiver", "verifyTransferAmount", disclosed(1, 2), ua],
    ["disclose/auditor", "verifyTransferAmount", disclosed(2, 3), ua],
  ].map(([name, entry, args, subject]) => {
    const request = {
      v: 1,
      chainId: 1,
      token,
      verifier: hex(ctag("verify.verifier")),
      pqzVerifierEpoch: 2,
      op: { entry, args },
      statement: hex(fill(101, 0x5a)),
      proof: hex(fill(67, 0xb9)),
      ...VERIFY_TIMES,
      subject,
    };
    const cls = PQZ_VERIFY_ENTRIES[entry][0];
    const requestId = pqzVerifyRequestId(request);
    const { message } = pqzVerifyRequestDigest(domain, { cls, requestId, request });
    const isNative = subject.startsWith(native("0x"));
    const row = signerRow("PqzVerifyRequest", domain, message, PURPOSE_VERIFY, isNative ? [] : [0x0131, 0x0120]);
    if (isNative) {
      const message = uaAuthDigest(
        { ...registry, registry: fromHex(registry.registry), chainUid: fromHex(chainUid) },
        fromHex(subject),
        fromHex(row.purposeTag),
        fromHex(row.digest),
      );
      row.signs = [{ form: "uaAuth", kind: 0x0001, registry, message: hex(message) }];
    }
    return { name, class: cls, request, requestId, ...row };
  });
  const base = rows[0];
  const other = (h) => h.slice(0, -1) + (h.endsWith("0") ? "1" : "0");
  const sig = { keyData: "0x", signature: hex(fill(64, 0x77)), members: [] };
  const ids = [
    ["requestSig", sig],
    ["chainId", 2],
    ["token", other(token)],
    ["verifier", other(base.request.verifier)],
    ["pqzVerifierEpoch", 3],
    ["op", { entry: base.request.op.entry, args: { n: { ...noteIn, depositNo: "18" } } }],
    ["statement", other(base.request.statement)],
    ["proof", other(base.request.proof)],
    ["verdictValidUntil", "1800000480"],
    ["expiresAt", "1800000300"],
    ["subject", other(base.request.subject)],
  ].map(([field, value]) => ({
    of: base.name,
    field,
    value,
    requestId: pqzVerifyRequestId({ ...base.request, [field]: value }),
  }));
  const refusals = [
    ["request/exact", base.class, base.requestId],
    ["requestId/other", base.class, other(base.requestId), "request/exact"],
    ["class/other", "poolNoteOut", base.requestId, "request/exact"],
  ].map(([name, cls, requestId, twin]) => {
    let r;
    try {
      r = { accept: true, digest: pqzVerifyRequestDigest(domain, { cls, requestId, request: base.request }).digest };
    } catch (x) {
      if (x.code === undefined) throw x;
      r = { error: x.code, twin };
    }
    // a guard on this table, not the outcome's source (RFP-0003)
    if ((r.twin === undefined) !== (twin === undefined)) throw new Error(`${set}: ${name}: ${r.error ?? "accept"}`);
    return { name, of: base.name, class: cls, requestId, ...r };
  });
  // an `msig` at version 3: its version tag, no `keyData`, a single key's slot and a member `msig`'s at version 1
  const versionTag = (v) => hex(new Uint8Array([0, 0, 0, 0, 0, 0, 0, v]));
  const slotSig = (n) => hex(fill(65, n));
  const msigSig = {
    keyData: "0x",
    signature: versionTag(3),
    members: [
      { index: 0, members: [], sig: slotSig(0x71) },
      {
        index: 2,
        members: [
          { index: 0, sig: slotSig(0x72) },
          { index: 1, sig: slotSig(0x73) },
        ],
        sig: versionTag(1),
      },
    ],
  };
  const wire = [...Object.keys(PQZ_VERIFY_ENTRIES), "mtxPoolDepositComplete/msig"].map((name) => {
    const [entry, msig] = name.split("/");
    const auth = PQZ_VERIFY_ENTRIES[entry][2];
    const next = sampler();
    const op = verifyOp(entry, next);
    const sig = next("UASig");
    const request = {
      ...base.request,
      op,
      subject: next("bytes32"),
      // a single key's beside one with slots, its members' `members` among them
      [auth]: msig ? msigSig : entry === "mtxUnshield" ? { ...sig, members: [] } : tagged(sig),
    };
    const abi = pqzVerifyRequestAbi(request);
    return {
      name,
      auth,
      request,
      requestId: pqzVerifyRequestId(request),
      abiBytes: abi.length,
      abiKeccak256: hex(keccak_256(abi)),
    };
  });
  // each entry's direct call over its row's request (`binding` 0) and one signed verdict
  const verdict = sampler()("PqzSignedVerdict");
  const calls = wire
    .filter((r) => r.request.op.entry !== "verifyTransferAmount")
    .map(({ name, request }) => {
      const op = { ...request.op };
      if ("binding" in op) op.binding = hex(fill(32, 0));
      const call = pqzDirectCalldata({ ...request, op }, verdict);
      const row = {
        name,
        selector: hex(call.slice(0, 4)),
        callBytes: call.length,
        callKeccak256: hex(keccak_256(call)),
      };
      // PQP-0129: the job's id of an entry nobody signs
      if ("requestSig" in request) Object.assign(row, { chainUid, intentId: pqzPoolIntentId(chainUid, request) });
      return row;
    });
  // a store's row (VS-0032) of an operation in the signed form, and of a step 2, which has none
  const store = ["mtxPoolDepositHidden", "mtxPoolDepositComplete"].map((name) => {
    const { auth, request } = wire.find((r) => r.name === name);
    const next = sampler();
    const { v, verifier, expiresAt } = request;
    const row = { v, verifier, expiresAt, request };
    if (auth === "pqzAuth") {
      const form = next("SignedForm");
      row.signedForm = { ...form, auth: tagged(form.auth) };
    }
    const abi = pqzRequestRowAbi(row);
    return { name, row, abiBytes: abi.length, abiKeccak256: hex(keccak_256(abi)) };
  });
  // what no direct call and no store row is made of: the accepted one of `of` with the field at `path` set to `value`, or without it
  const form = (name, of, path, value) => ({
    name,
    of,
    path,
    ...(value === undefined ? {} : { value }),
    error: "Argument",
  });
  const zero = hex(fill(32, 0));
  const formRefusals = [
    form("call/no-statement", "call", ["statement"]),
    form("call/no-subject", "call", ["subject"]),
    form("call/unknown-field", "call", ["more"], 1),
    form("call/short-binding", "call", ["op", "binding"], "0x00"),
    form("row/direct-with-form", "row", ["request", "op", "binding"], zero),
    form("row/null-form", "row", ["signedForm"], null),
  ];
  return {
    verifyType: Object.keys(PQZ_VERIFY_TYPES).map((struct) => ({
      struct,
      typeString: typeString(struct),
      typehash: typehash(struct),
    })),
    verifyRequests: rows,
    verifyIds: ids,
    verifyRefusals: refusals,
    verifyWire: wire,
    verifyStoreRows: store,
    verifyVerdict: verdict,
    verifyCalls: calls,
    verifyFormRefusals: formRefusals,
  };
}

const signedInputs = ["typed.json", "auth.json", "hash-mds.json", "derive.json", "requests.json", "../../ua/keys.json"];

function signedRows(set) {
  const files = ["typed.json", "auth.json"];
  const rows = Object.fromEntries(files.map((f) => [f, JSON.parse(readFileSync(`${DIR}/${set}/${f}`, "utf8")).signed]));
  const poolSigned = POOL_SIGNED.map(([file, struct]) => {
    const src = rows[file].find((r) => r.struct === struct);
    const row = signerRow(struct, src.domain, src.value, PURPOSE_PQZ_POOL, [0x0131, 0x0120]);
    if (row.digest !== src.digest) throw new Error(`${set}: ${struct}: not ${file}'s digest`);
    return row;
  });
  return dump({
    generator: "clients/clientkeys/scripts/pqz-pool-vectors.mjs signed",
    status:
      "UNAUDITED; fixed test values; custody: mnemonics pq_kat, bip39_test, twelve_words (ua/keys.json), tags keccak256('pqz-pool.custody.<name>')",
    inputs: Object.fromEntries(signedInputs.map((f) => [f, sha(`${DIR}/${set}/${f}`)])),
    set,
    poolSigned,
    ...custodyRows(set),
    ...verifyRows(set),
  });
}

// ------------------------------------------------------------------ stage trees (pqz-pool L3 Task 10, PQP-0115)
// <set>/trees.json, per matrix, under derive.json's first chain word and token: `association`, one row per
// `poolAssocStep()` over the same deposits and completion log (completed out of order, one pending, two excluded): the
// root, one deposit's path, its exclusion (the path in the step's form: 32 siblings where 1, empty where 2; the root
// after it) and the deposits and completions that land after the exclusion with their root; `asp`, the ASP lists (labels
// `H_6(π; depositNo)` at positions the ASP chose) with their root and one record's path, a one-record list at the last
// position 2^32 - 1 among them, each refused list beside its accept twin; `aspFile`, such a list in the bytes its ASP
// publishes (PQP-0038): one record a leaf, `u32be(position) || label`, no header, in any order, with its root or, beside its
// accept twin, its refusal. The plain note tree's rows are pqz-core's (hash-<matrix>.json, merkle-op.json).

const TREES_FILE = "trees.json";

/// a record of an ASP list's bytes: 4 + 8 x 8
const ASP_RECORD = 68;
const aspBytes = (list) =>
  Buffer.concat(
    list.map((x) => {
      const b = Buffer.alloc(ASP_RECORD);
      b.writeUInt32BE(x.position);
      x.label.forEach((w, i) => b.writeBigUInt64BE(w, 4 + 8 * i));
      return b;
    }),
  );
/// the list of `bytes`; `undefined`: empty, or no whole number of records
function aspRecords(bytes) {
  if (!bytes.length || bytes.length % ASP_RECORD) return undefined;
  return Array.from({ length: bytes.length / ASP_RECORD }, (_, n) => {
    const at = n * ASP_RECORD;
    const label = Array.from({ length: 8 }, (_, i) => bytes.readBigUInt64BE(at + 4 + 8 * i));
    return { position: bytes.readUInt32BE(at), label };
  });
}

function trees(set) {
  const [chainUid, token] = [fill(32, 0x76), fill(20, 0x22)];
  const [hidden, pub] = [
    { public: false, excluded: false },
    { public: true, excluded: false },
  ];
  const out = (d) => ({ ...d, excluded: true });
  const deposits = [hidden, pub, hidden, out(hidden), pub, hidden, out(pub), hidden];
  const completions = [5, 0, 3, 7]; // 2 pending; 3 excluded before its step 2
  const EXCLUDE = 4;
  const after = { deposits: [pub, hidden], completions: [9, 2] };
  const path = (p) => ({ index: p.index, leaf: dec(p.leaf), siblings: p.siblings.map(dec) });
  const association = [];
  const asp = [];
  const aspFile = [];
  let q;
  for (const matrix of MATRICES) {
    const h = poolHash(JSON.parse(readFileSync(`${DIR}/${set}/hash-${matrix}.json`, "utf8")));
    q = h.q;
    const pi = poolDom(chainUid, token, q);
    const label = (n) => poolLabel(h, pi, n);
    for (const step of [1, 2]) {
      const tree = (d, c) => poolSparseTree(h, poolAssocLeaves(h, pi, step, d, c));
      const t = tree(deposits, completions);
      const excluded = deposits.map((d, n) => (n === EXCLUDE ? out(d) : d));
      const member = t.path(EXCLUDE);
      association.push({
        matrix,
        step,
        deposits,
        completions,
        root: dec(t.root),
        path: path(member),
        exclusion: {
          depositNo: EXCLUDE,
          path: step === 1 ? member.siblings.map(dec) : [],
          root: dec(tree(excluded, completions).root),
        },
        after: {
          ...after,
          root: dec(tree([...excluded, ...after.deposits], [...completions, ...after.completions]).root),
        },
      });
    }
    const e = (position, n) => ({ position, label: label(n) });
    const list = [e(700, 1), e(2, 4), e(3, 0), e(65536, 5)];
    const top = [...label(1).slice(0, 7), q];
    const row = (name, list, member, twin) => {
      let r;
      try {
        const t = poolAspTree(h, pi, list);
        r = { accept: true, root: dec(t.root), ...(member === undefined ? {} : { path: path(t.path(member)) }) };
      } catch (x) {
        if (x.code === undefined) throw x;
        r = { error: x.code, twin };
      }
      // a guard on this table, not the outcome's source (RFP-0003)
      if ((r.twin === undefined) !== (twin === undefined))
        throw new Error(`pqz-pool-vectors trees: ${set} ${name}: ${r.error ?? "accept"}`);
      asp.push({ matrix, name, list: list.map((x) => ({ position: x.position, label: dec(x.label) })), ...r });
    };
    row("list", list, 2);
    row("empty", []);
    row("last-position", [e(2 ** 32 - 1, 1)], 2 ** 32 - 1);
    row("ends", [e(2 ** 32 - 1, 1), e(0, 4)], 0);
    row("position/twice", [...list, e(2, 5)], undefined, "list");
    row("label/word-q", [...list.slice(1), { position: 700, label: top }], undefined, "list");

    const file = (name, bytes, twin) => {
      let r = { error: "AspListRefused", twin };
      const list = aspRecords(bytes);
      try {
        if (list) r = { accept: true, root: dec(poolAspTree(h, pi, list).root) };
      } catch (x) {
        if (x.code === undefined) throw x;
      }
      if ((r.twin === undefined) !== (twin === undefined))
        throw new Error(`pqz-pool-vectors trees: ${set} aspFile ${name}: ${r.error ?? "accept"}`);
      aspFile.push({ matrix, name, bytes: hex(bytes), ...r });
    };
    const ascending = [...list].sort((a, b) => a.position - b.position);
    file("ascending", aspBytes(ascending));
    file("another-order", aspBytes(list));
    file("empty", Buffer.alloc(0), "ascending");
    file("length/partial-record", aspBytes(ascending).subarray(0, -1), "ascending");
    file("label/word-q", aspBytes([{ position: 2, label: top }, ...ascending.slice(1)]), "ascending");
    file("position/twice", aspBytes([...ascending, e(2, 5)]), "ascending");
  }
  return dump({
    generator: "clients/clientkeys/scripts/pqz-pool-vectors.mjs trees",
    status: "UNAUDITED; π and the labels of derive.json's first chain word and token",
    set,
    inputs: Object.fromEntries(MATRICES.map((m) => [`hash-${m}.json`, sha(`${DIR}/${set}/hash-${m}.json`)])),
    q: q.toString(),
    chainUid: hex(chainUid),
    token: hex(token),
    association,
    asp,
    aspFile,
  });
}

/// the `STALE_INPUT` problems of viewkeys.json (its inputs named relative to the pool directory)
function formsStale() {
  const inputs = JSON.parse(readFileSync(`${DIR}/${FORMS_FILE}`, "utf8")).inputs ?? {};
  return Object.entries(inputs)
    .filter(([f, h]) => !existsSync(`${DIR}/${f}`) || sha(`${DIR}/${f}`) !== h)
    .map(([f]) => `STALE_INPUT ${f}`);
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
    const sj = `${DIR}/${set}/seeds.json`;
    if (!existsSync(sj)) {
      bad.push(`missing ${set}/seeds.json`);
      continue;
    }
    const ss = stale(set, sj);
    bad.push(...ss);
    if (!ss.length && readFileSync(sj, "utf8") !== seeds(set)) bad.push(`${set}/seeds.json differs`);
    const rj = `${DIR}/${set}/${REQUESTS_FILE}`;
    if (!existsSync(rj)) {
      bad.push(`missing ${set}/${REQUESTS_FILE}`);
      continue;
    }
    const sr = stale(set, rj);
    bad.push(...sr);
    if (!sr.length && readFileSync(rj, "utf8") !== requests(set)) bad.push(`${set}/${REQUESTS_FILE} differs`);
    const dj = `${DIR}/${set}/${DELIVERY_FILE}`;
    if (!existsSync(dj)) {
      bad.push(`missing ${set}/${DELIVERY_FILE}`);
      continue;
    }
    const sd = stale(set, dj);
    bad.push(...sd);
    if (!sd.length && readFileSync(dj, "utf8") !== delivery(set)) bad.push(`${set}/${DELIVERY_FILE} differs`);
    const rt = `${DIR}/${set}/${TREES_FILE}`;
    if (!existsSync(rt)) {
      bad.push(`missing ${set}/${TREES_FILE}`);
      continue;
    }
    const sw = stale(set, rt);
    bad.push(...sw);
    if (!sw.length && readFileSync(rt, "utf8") !== trees(set)) bad.push(`${set}/${TREES_FILE} differs`);
    const gj = `${DIR}/${set}/${SIGNED_FILE}`;
    if (!existsSync(gj)) {
      bad.push(`missing ${set}/${SIGNED_FILE}`);
      continue;
    }
    const sg = stale(set, gj);
    bad.push(...sg);
    if (!sg.length && readFileSync(gj, "utf8") !== signedRows(set)) bad.push(`${set}/${SIGNED_FILE} differs`);
  }
  if (deriveOnly) return bad;
  if (!existsSync(paymentsPath) || readFileSync(paymentsPath, "utf8") !== payments())
    bad.push(`${PAYMENTS_FILE} differs`);
  // the stage forms' one file, read by every pool build: checked whatever `--set` names
  if (!existsSync(`${DIR}/${FORMS_FILE}`)) bad.push(`missing ${FORMS_FILE}`);
  else {
    const fs = formsStale();
    bad.push(...fs);
    if (!fs.length && readFileSync(`${DIR}/${FORMS_FILE}`, "utf8") !== forms()) bad.push(`${FORMS_FILE} differs`);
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
} else if (args[0] === "seeds") {
  for (const set of sets().filter((s) => existsSync(`${DIR}/${s}/step1.json`))) {
    writeFileSync(`${DIR}/${set}/seeds.json`, seeds(set));
    console.log(`wrote ${set}/seeds.json`);
  }
} else if (args[0] === "forms") {
  writeFileSync(`${DIR}/${FORMS_FILE}`, forms());
  console.log(`wrote ${FORMS_FILE}`);
  for (const set of sets()) {
    writeFileSync(`${DIR}/${set}/${REQUESTS_FILE}`, requests(set));
    console.log(`wrote ${set}/${REQUESTS_FILE}`);
  }
} else if (args[0] === "delivery") {
  for (const set of sets().filter((s) => existsSync(`${DIR}/${s}/notes.json`))) {
    writeFileSync(`${DIR}/${set}/${DELIVERY_FILE}`, delivery(set));
    console.log(`wrote ${set}/${DELIVERY_FILE}`);
  }
} else if (args[0] === "trees") {
  for (const set of sets()) {
    writeFileSync(`${DIR}/${set}/${TREES_FILE}`, trees(set));
    console.log(`wrote ${set}/${TREES_FILE}`);
  }
} else if (args[0] === "signed") {
  const one = args.includes("--set") ? expected() : sets();
  for (const set of one.filter((s) => existsSync(`${DIR}/${s}/auth.json`))) {
    writeFileSync(`${DIR}/${set}/${SIGNED_FILE}`, signedRows(set));
    console.log(`wrote ${set}/${SIGNED_FILE}`);
  }
} else if (args[0] === "payments") {
  writeFileSync(paymentsPath, payments());
  console.log(`wrote ${PAYMENTS_FILE}`);
} else if (args[0] === "--check") {
  const deriveOnly = args[1] === "derive";
  const bad = check(deriveOnly);
  if (bad.length) {
    console.log(`pqz-pool-vectors --check: ${bad.join(", ")}`);
    process.exit(1);
  }
  console.log(
    `pqz-pool-vectors --check: ${expected().join(", ")}: every hash row recomputed, derive.json${deriveOnly ? "" : ", typed.json, auth.json, seeds.json, requests.json, delivery.json, trees.json, typed-signer.json, viewkeys.json and pqz/verify_request.json"} byte-identical`,
  );
} else {
  console.error(
    "usage: pqz-pool-vectors.mjs derive | typed | auth | seeds | forms | delivery | trees | signed | payments | --check [derive] [--set <set>] [--dir <dir>]",
  );
  process.exit(2);
}
