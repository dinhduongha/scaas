// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool's hash and derivations in clientkeys (pqz-pool L0 Task 17): every hash row of the three pool sets
// recomputed from the rows' constants, derive.json reproduced, a stale input refused, the label's range. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  readFileSync,
  readdirSync,
  existsSync,
  mkdtempSync,
  mkdirSync,
  copyFileSync,
  writeFileSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { poolHash, poolDom, poolLabel, checkHashRows, expand, poolPack, poolLinkHash } from "../src/pqz-pool.js";
import { createHash } from "node:crypto";

const DIR = fileURLToPath(new URL("../../../smartcontracts/vectors/pqz-pool", import.meta.url));
const SCRIPT = fileURLToPath(new URL("../scripts/pqz-pool-vectors.mjs", import.meta.url));
const SETS = readdirSync(DIR).filter((s) => existsSync(join(DIR, s, "hash-mds.json")));
const kat = (set, m) => JSON.parse(readFileSync(join(DIR, set, `hash-${m}.json`), "utf8"));
const run = (...a) => spawnSync(process.execPath, [SCRIPT, ...a], { encoding: "utf8" });
/// every stage's file of a set and what they read in it (a scratch copy's full --check)
const POOL_STAGES = [
  "hash-mds.json",
  "hash-p2.json",
  "derive.json",
  "notes.json",
  "typed.json",
  "stmts.json",
  "auth.json",
  "step1.json",
  "seeds.json",
  // the stage forms' per-set file (pqz-pool L3 Task 5, P-24)
  "requests.json",
  // the stage delivery's (pqz-pool L3 Task 8, P-24)
  "delivery.json",
  // the stage trees' (pqz-pool L3 Task 10, P-24)
  "trees.json",
  // the stage signed's (pqz-pool L3 Task 11, P-24)
  "typed-signer.json",
  "proofs/RAGEQUIT-PUB-A0C0L0U0-mds.bin.json",
];
/// seeds.json's inputs outside the set's directory, relative to smartcontracts/vectors
const SEEDS_OUTSIDE = (set) => [
  `pqz/${set}/statement_transfer.json`,
  `pqz/${set}/proof_pqzl_split.json`,
  "ua/keys.json",
];
/// the stage forms' one file and its inputs, relative to smartcontracts/vectors: every pool set's hash rows (pqz-pool L3
/// Task 3, P-24)
const FORMS = [
  "pqz-pool/viewkeys.json",
  ...["n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384"].flatMap((s) =>
    ["mds", "p2"].map((m) => `pqz-pool/${s}/hash-${m}.json`),
  ),
];

test("hash rows reproduce", () => {
  assert.deepEqual(SETS.sort(), ["n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384"]);
  for (const s of SETS) for (const m of ["mds", "p2"]) assert.deepEqual(checkHashRows(kat(s, m)), [], `${s} ${m}`);
});

test("derive rows reproduce", () => {
  const r = run("--check");
  assert.equal(r.status, 0, r.stdout + r.stderr);
});

test("check refuses stale input", () => {
  const t = mkdtempSync(join(tmpdir(), "pqz-pool-"));
  try {
    const set = "n2304-kmax4096";
    mkdirSync(join(t, set));
    for (const f of ["hash-mds.json", "hash-p2.json", "derive.json"]) copyFileSync(join(DIR, set, f), join(t, set, f));
    const ok = run("--check", "derive", "--set", set, "--dir", t);
    assert.equal(ok.status, 0, "the positive control: an unchanged copy passes " + ok.stdout);
    const j = kat(set, "mds");
    j.permute[0].output[0] = j.permute[0].output[0] + 1;
    writeFileSync(join(t, set, "hash-mds.json"), JSON.stringify(j));
    const bad = run("--check", "derive", "--set", set, "--dir", t);
    assert.equal(bad.status, 1);
    assert.match(bad.stdout, /STALE_INPUT hash-mds\.json/);
  } finally {
    rmSync(t, { recursive: true, force: true });
  }
});

// L0 review V-6 (PQP-0119, controller call 5): a full --check reads every pool set (PqzSet.sol HAS_POOL) and every stage;
// `--check derive` and `--set` narrow it explicitly
test("a full check refuses a missing set or stage", () => {
  const t = mkdtempSync(join(tmpdir(), "pqz-pool-"));
  try {
    const set = "n2304-kmax4096";
    // the repository's layout under the scratch root: seeds.json's inputs outside its set (pqz-pool L3 Task 1, P-24)
    const d = join(t, "pqz-pool");
    for (const f of [...POOL_STAGES.map((x) => `pqz-pool/${set}/${x}`), ...SEEDS_OUTSIDE(set), ...FORMS]) {
      mkdirSync(dirname(join(t, f)), { recursive: true });
      copyFileSync(join(DIR, "..", f), join(t, f));
    }
    const ok = run("--check", "--set", set, "--dir", d);
    assert.equal(ok.status, 0, "the positive control: every stage of the set " + ok.stdout);
    // a pool set the copy holds nothing of is asked for too: the sets are PqzSet.sol's, never the directories found
    rmSync(join(d, "n2560-kmax16384"), { recursive: true });
    const sets = run("--check", "--dir", d);
    assert.equal(sets.status, 1, sets.stdout);
    assert.match(sets.stdout, /missing n2560-kmax16384\/hash-mds\.json/);
    // n2048-kmax1024's hash rows are there (viewkeys.json's inputs), its stages not
    assert.match(sets.stdout, /missing n2048-kmax1024\/derive\.json/);
    mkdirSync(join(d, "n2560-kmax16384"));
    for (const f of ["n2560-kmax16384/hash-mds.json", "n2560-kmax16384/hash-p2.json"])
      copyFileSync(join(DIR, f), join(d, f));
    rmSync(join(d, set, "notes.json"));
    const notes = run("--check", "--set", set, "--dir", d);
    assert.equal(notes.status, 1, notes.stdout);
    assert.match(notes.stdout, /missing n2304-kmax4096\/notes\.json/);
    copyFileSync(join(DIR, set, "notes.json"), join(d, set, "notes.json"));
    rmSync(join(d, set, "auth.json"));
    const auth = run("--check", "--set", set, "--dir", d);
    assert.equal(auth.status, 1, auth.stdout);
    assert.match(auth.stdout, /missing n2304-kmax4096\/auth\.json/);
    copyFileSync(join(DIR, set, "auth.json"), join(d, set, "auth.json"));
    rmSync(join(d, set, "seeds.json"));
    const seeds = run("--check", "--set", set, "--dir", d);
    assert.equal(seeds.status, 1, seeds.stdout);
    assert.match(seeds.stdout, /missing n2304-kmax4096\/seeds\.json/);
    copyFileSync(join(DIR, set, "seeds.json"), join(d, set, "seeds.json"));
    rmSync(join(d, set, "requests.json"));
    const requests = run("--check", "--set", set, "--dir", d);
    assert.equal(requests.status, 1, requests.stdout);
    assert.match(requests.stdout, /missing n2304-kmax4096\/requests\.json/);
    copyFileSync(join(DIR, set, "requests.json"), join(d, set, "requests.json"));
    rmSync(join(d, set, "delivery.json"));
    const delivery = run("--check", "--set", set, "--dir", d);
    assert.equal(delivery.status, 1, delivery.stdout);
    assert.match(delivery.stdout, /missing n2304-kmax4096\/delivery\.json/);
    copyFileSync(join(DIR, set, "delivery.json"), join(d, set, "delivery.json"));
    rmSync(join(d, set, "trees.json"));
    const trees = run("--check", "--set", set, "--dir", d);
    assert.equal(trees.status, 1, trees.stdout);
    assert.match(trees.stdout, /missing n2304-kmax4096\/trees\.json/);
    copyFileSync(join(DIR, set, "trees.json"), join(d, set, "trees.json"));
    rmSync(join(d, set, "typed-signer.json"));
    const signed = run("--check", "--set", set, "--dir", d);
    assert.equal(signed.status, 1, signed.stdout);
    assert.match(signed.stdout, /missing n2304-kmax4096\/typed-signer\.json/);
    copyFileSync(join(DIR, set, "typed-signer.json"), join(d, set, "typed-signer.json"));
    rmSync(join(d, "viewkeys.json"));
    const forms = run("--check", "--set", set, "--dir", d);
    assert.equal(forms.status, 1, forms.stdout);
    assert.match(forms.stdout, /missing viewkeys\.json/);
  } finally {
    rmSync(t, { recursive: true, force: true });
  }
});

test("derive refuses a hash row file whose q is not the set's", () => {
  const t = mkdtempSync(join(tmpdir(), "pqz-pool-"));
  try {
    const set = "n2304-kmax4096";
    mkdirSync(join(t, set));
    for (const f of ["hash-mds.json", "hash-p2.json"]) copyFileSync(join(DIR, set, f), join(t, set, f));
    const ok = run("derive", "--dir", t);
    assert.equal(ok.status, 0, "the positive control: an unchanged copy derives " + ok.stdout + ok.stderr);
    const j = kat(set, "p2");
    j.q = (BigInt(j.q) - 2n).toString();
    writeFileSync(join(t, set, "hash-p2.json"), JSON.stringify(j));
    const bad = run("derive", "--dir", t);
    assert.notEqual(bad.status, 0, "a q other than set.toml's derived");
    assert.match(bad.stderr, /hash-p2\.json: q is not set\.toml's/);
  } finally {
    rmSync(t, { recursive: true, force: true });
  }
});

test("label below 2^32 only", () => {
  const h = poolHash(kat("n2304-kmax4096", "mds"));
  const pi = poolDom(new Uint8Array(32).fill(7), new Uint8Array(20).fill(0x11), h.q);
  assert.equal(poolLabel(h, pi, 2 ** 32 - 1).length, 8);
  assert.throws(() => poolLabel(h, pi, 2 ** 32), RangeError);
});

// review group 11 (Codex C-9 / X-3, E-11; Fable C-2): the hash takes only the shapes and values Rust and Solidity take
test("hash input shapes: sponge 1..19 words, compression 8 + 8", () => {
  const h = poolHash(kat("n2304-kmax4096", "mds"));
  const dom = Array(6).fill(1n);
  const w = (n) => Array(n).fill(3n);
  assert.equal(h.sponge(6, dom, w(1)).length, 8, "the positive control: 1 word");
  assert.equal(h.sponge(6, dom, w(19)).length, 8, "the positive control: 19 words");
  assert.equal(h.compress(w(8), w(8)).length, 8, "the positive control: 8 + 8");
  assert.equal(h.tcompress(10, dom, w(8), w(8)).length, 8, "the positive control: tagged 8 + 8");
  assert.throws(() => h.sponge(6, dom, []), RangeError, "an empty message");
  assert.throws(() => h.sponge(6, dom, w(20)), RangeError, "20 words");
  assert.throws(() => h.compress(w(7), w(9)), RangeError, "7 + 9");
  assert.throws(() => h.tcompress(10, dom, w(7), w(9)), RangeError, "tagged 7 + 9");
  assert.throws(() => h.sponge(6, dom.slice(1), w(1)), RangeError, "a domain of 5 words");
});

test("hash words outside [0, q) refused, never reduced", () => {
  const h = poolHash(kat("n2304-kmax4096", "mds"));
  const dom = Array(6).fill(1n);
  const top = h.q - 1n;
  assert.equal(h.sponge(6, dom, [top]).length, 8, "the positive control: q - 1");
  assert.equal(h.permute(Array(16).fill(top)).length, 16, "the positive control: q - 1");
  for (const bad of [h.q, h.q + 5n, -1n]) {
    assert.throws(() => h.sponge(6, dom, [bad]), RangeError, `sponge ${bad}`);
    assert.throws(() => h.sponge(6, [bad, ...dom.slice(1)], [1n]), RangeError, `domain ${bad}`);
    assert.throws(() => h.permute([bad, ...Array(15).fill(0n)]), RangeError, `permute ${bad}`);
    assert.throws(() => h.compress([bad, ...Array(7).fill(0n)], Array(8).fill(0n)), RangeError, `compress ${bad}`);
    assert.throws(() => h.tcompress(10, dom, Array(8).fill(0n), [bad, ...Array(7).fill(0n)]), RangeError);
  }
});

// L0+L1 review cx C-3: an array hole is a missing word, refused (map / forEach skipped it: the hash of zeros)
test("hash words: an array hole refused", () => {
  const h = poolHash(kat("n2304-kmax4096", "mds"));
  const dom = Array(6).fill(1n);
  assert.equal(h.sponge(6, dom, Array(8).fill(0n)).length, 8, "the positive control: eight zeros");
  assert.throws(() => h.sponge(6, dom, Array(8)), RangeError, "a message of eight holes");
  assert.throws(() => h.sponge(6, dom, [1n, , 2n]), RangeError, "a hole in the message"); // eslint-disable-line no-sparse-arrays
  assert.throws(() => h.sponge(6, Array(6), [1n]), RangeError, "a domain of holes");
  assert.throws(() => h.compress(Array(8), Array(8).fill(0n)), RangeError, "compress holes");
});

// L0+L1 review cx C-4: a tag outside [0, q) is refused, never reduced to its residue
test("hash tag outside [0, q) refused", () => {
  const h = poolHash(kat("n2304-kmax4096", "mds"));
  const dom = Array(6).fill(1n);
  assert.equal(h.sponge(Number(0), dom, [1n]).length, 8, "the positive control: tag 0");
  assert.equal(h.capacity(h.q - 1n, 1, dom).length, 8, "the positive control: q - 1");
  for (const bad of [h.q, h.q + 6n, -1n]) {
    assert.throws(() => h.sponge(bad, dom, [1n]), RangeError, `sponge tag ${bad}`);
    assert.throws(
      () => h.tcompress(bad, dom, Array(8).fill(0n), Array(8).fill(0n)),
      RangeError,
      `tcompress tag ${bad}`,
    );
  }
});

test("a hash row file's modulus, tree depth and expand count are bounded", () => {
  const j = kat("n2304-kmax4096", "mds");
  assert.deepEqual(checkHashRows(j), [], "the positive control");
  for (const q of ["0", "-7", "1", String(2n ** 64n)])
    assert.throws(() => poolHash({ ...j, q }), RangeError, `q = ${q}`);
  assert.throws(() => checkHashRows({ ...j, tree: { ...j.tree, depth: 33 } }), RangeError, "depth 33");
  // L0+L1 review cx V-12: a file missing a class of known answers is refused, one class at a time
  for (const k of ["permute", "compress", "sponge", "tcompress"]) {
    assert.notDeepEqual(checkHashRows({ ...j, [k]: [] }), [], `${k} emptied`);
    assert.notDeepEqual(checkHashRows({ ...j, [k]: j[k].slice(1) }), [], `${k} one row short`);
  }
  // L0 review V-13 (PQP-0007): the index rows' bounds, one field at a time
  const ix = (x) => checkHashRows({ ...j, index: { ...j.index, ...x } });
  const last = j.index.last;
  assert.deepEqual(ix({ last: { ...last, idx: 0 } }), ["last index row"], "last idx 0");
  assert.deepEqual(ix({ last: { ...last, frontier: last.frontier.slice(1) } }), ["last index row"], "frontier 31");
  assert.deepEqual(ix({ firstInvalid: { idx: 0, error: "TreeFull" } }), ["first invalid index row"], "firstInvalid 0");
  assert.deepEqual(ix({ firstInvalid: { idx: 2 ** 32, error: "Full" } }), ["first invalid index row"], "error");
  const seed = new Uint8Array(32);
  assert.equal(expand(seed, 6, 61275424977257n).length, 6, "the positive control");
  for (const q of [0n, 1n, -3n]) assert.throws(() => expand(seed, 1, q), RangeError, `expand q = ${q}`);
  for (const n of [-1, 1.5, 2 ** 20]) assert.throws(() => expand(seed, n, 61275424977257n), RangeError, `n = ${n}`);
});

/// the Merkle hash plan's Task 6 (PQP-0027, PQP-0029): the link's fields in the stored form, packed by clientkeys itself
/// from notes.json's expanded LINK fixture; pinned per set (the same values pqz-core's opening::pack and pqz_kat.py's
/// pack_stored give): each field's length (u: N * PACK_BITS / 8, v: 2 * PACK_BITS) and sha256, then linkHash, which is
/// not the hash over the be8 form
const LINK_PINS = {
  "n2048-kmax1024": {
    bits: 42,
    u: [10752, "5e5da1529777f67a9353c09f1b6da83fc55ec72afd3104cda60a3de84c990fe4"],
    v: [84, "3ed84deff9e8c0cdb5423258408b58b6502fe0e631d91922692fa78edca186d7"],
    linkHash: "0xc9490a10faf2bb41a723bc10b18fbaf157633d4e5ebbf537a327321f442615b2",
  },
  "n2304-kmax4096": {
    bits: 46,
    u: [13248, "27e213b7194b05871f2fdfc90e745960ba2d8c6ef0e9a577fc2b21bab5bd9fd1"],
    v: [92, "04a0cdf9f3fa225448d87e0d06af452c56f9f8f96894cf0fa790ad4ea55b4fa9"],
    linkHash: "0x0d9e1e5fda82a7e8b231751653bcae711ce0e25b2917ce501a875a27035af938",
  },
  "n2560-kmax16384": {
    bits: 50,
    u: [16000, "d769505993575b25a7947a71cd713e25da876db10b7cda854137244d490f3a8d"],
    v: [100, "3dc175d1dfd41e03b8ce1a13a7c2620a6c74372d2ce0febe46f35c5d22a7c5f1"],
    linkHash: "0x8c2fd8b3ddb2c8eb684b5eb984c91db2789be016dbd99b052837a3879ae09ba9",
  },
};

test("link_hash_over_packed_fields", () => {
  const sha = (b) => createHash("sha256").update(b).digest("hex");
  assert.deepEqual(Object.keys(LINK_PINS), SETS.sort());
  for (const s of SETS) {
    const pin = LINK_PINS[s];
    const q = BigInt(
      /^q\s*=\s*(\d+)/m.exec(readFileSync(join(DIR, "../../../pqz-core/params/sets", s, "set.toml"), "utf8"))[1],
    );
    assert.equal((q - 1n).toString(2).length, pin.bits, `${s}: PACK_BITS`);
    const links = JSON.parse(readFileSync(join(DIR, s, "notes.json"), "utf8")).fixtures.filter(
      (r) => r.relation === "LINK",
    );
    assert.ok(links.length > 0, `${s}: a LINK fixture`);
    for (const x of links) {
      const [u, v] = [x.linkU, x.linkV].map((f) => poolPack(f, pin.bits));
      assert.deepEqual([u.length, sha(u)], pin.u, `${s} ${x.matrix}: the packed u`);
      assert.deepEqual([v.length, sha(v)], pin.v, `${s} ${x.matrix}: the packed v`);
      const lh = poolLinkHash(x.linkU, x.linkV, pin.bits);
      assert.equal(lh, pin.linkHash, `${s} ${x.matrix}: linkHash over the packed fields`);
      // the be8 form (64 bits a lane: the identity) gives another hash
      assert.notEqual(poolLinkHash(x.linkU, x.linkV, 64), lh, `${s} ${x.matrix}: the be8 form's hash differs`);
    }
  }
});
