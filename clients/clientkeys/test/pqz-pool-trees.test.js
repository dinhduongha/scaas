// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool's public trees in clientkeys (pqz-pool L3 Task 10; PQP-0007, PQP-0037, PQP-0038): the reference tree against
// pqz-core's hash rows, each pool set's trees.json: every path folds to its root, the association rows per
// `poolAssocStep()`, the ASP lists with their outcome. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { poolHash, poolDom, poolSparseTree, poolAssocLeaves, poolAspTree } from "../src/pqz-pool.js";
import { fromHex } from "../src/bytes.js";

const VEC = new URL("../../../smartcontracts/vectors/pqz-pool/", import.meta.url);
const read = (set, f) => JSON.parse(readFileSync(new URL(`${set}/${f}`, VEC), "utf8"));
const big = (v) => v.map(BigInt);
const str = (v) => v.map(String);

const files = ["n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384"].map((set) => {
  const f = read(set, "trees.json");
  assert.equal(f.set, set);
  const kat = { mds: read(set, "hash-mds.json"), p2: read(set, "hash-p2.json") };
  const hash = { mds: poolHash(kat.mds), p2: poolHash(kat.p2) };
  return { set, f, kat, hash, pi: poolDom(fromHex(f.chainUid), fromHex(f.token), hash.mds.q) };
});
const fold = (h, p) =>
  str(
    big(p.siblings.flat()).reduce(
      ({ cur, i, sib }, w) => {
        sib.push(w);
        if (sib.length < 8) return { cur, i, sib };
        const right = Math.floor(p.index / 2 ** i) % 2;
        return { cur: right ? h.compress(sib, cur) : h.compress(cur, sib), i: i + 1, sib: [] };
      },
      { cur: big(p.leaf), i: 0, sib: [] },
    ).cur,
  );

test("the reference tree gives pqz-core's roots", () => {
  for (const { kat, hash } of files)
    for (const m of ["mds", "p2"]) {
      const { leaves, roots } = kat[m].tree;
      roots.forEach((r, k) => {
        const t = poolSparseTree(
          hash[m],
          leaves.slice(0, k).map((l, i) => [i, big(l)]),
        );
        assert.deepEqual(str(t.root), str(r), `${m}: ${k} leaves`);
      });
    }
});

test("the association rows, per poolAssocStep", () => {
  for (const { set, f, hash, pi } of files) {
    assert.equal(f.association.length, 4);
    for (const r of f.association) {
      const h = hash[r.matrix];
      const at = `${set} ${r.matrix} step ${r.step}`;
      const root = (d, c) => str(poolSparseTree(h, poolAssocLeaves(h, pi, r.step, d, c)).root);
      assert.deepEqual(root(r.deposits, r.completions), r.root, at);
      assert.deepEqual(fold(h, r.path), r.root, `${at}: the path`);
      assert.equal(r.exclusion.path.length, r.step === 1 ? 32 : 0, `${at}: the exclusion path's form`);
      // the exclusion by its path alone: 0^8 under the same siblings
      assert.deepEqual(fold(h, { ...r.path, leaf: Array(8).fill("0") }), r.exclusion.root, `${at}: the exclusion`);
    }
    const [one, two] = f.association;
    assert.notDeepEqual(one.root, two.root, "a pending deposit's leaf is in the tree where 1 only");
    assert.throws(() => poolAssocLeaves(hash.mds, pi, 3, [], []), RangeError);
  }
});

test("the ASP lists, every row with its outcome", () => {
  for (const { set, f, hash, pi } of files) {
    assert.equal(f.asp.length, 2 * 6);
    for (const r of f.asp) {
      const h = hash[r.matrix];
      const tree = () =>
        poolAspTree(
          h,
          pi,
          r.list.map((e) => ({ position: e.position, label: big(e.label) })),
        );
      if (r.error !== undefined) {
        assert.throws(tree, (e) => e.code === r.error, `${set} ${r.name}`);
        assert.ok(
          f.asp.some((t) => t.name === r.twin && t.matrix === r.matrix && t.accept === true),
          `${set} ${r.name}: its accepted twin`,
        );
        continue;
      }
      assert.equal(r.accept, true);
      assert.deepEqual(str(tree().root), r.root, `${set} ${r.name}`);
      if (r.path) assert.deepEqual(fold(h, r.path), r.root, `${set} ${r.name}: the path`);
    }
  }
});
