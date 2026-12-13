// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The files of smartcontracts/vectors/pqchat/tree-secrets/ (ARCH-POS-0041): fixtures.json holds every top-level key of the
// table but its two row lists; scenarios/NN-<slug>.json and lies/NNN-<slug>.json hold one row each, unchanged, NN its
// index in the table's order. scripts/pqchat-vectors.mjs writes them by split(); every reader reads them as read() does:
// file-name order, a file whose name is not its index and its row's slug refused (a gap, a duplicate number, a renamed
// row). The Rust readers include clients/ua-rs/tests/support/tree_secrets.rs, forge PqChatTreeCommit.t.sol's
// _treeSecrets(): the same slug and the same refusals.
import { mkdirSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { jsonParse } from "../src/bytes.js";

/** The row lists and the width of their file numbers. */
export const PARTS = [
  ["scenarios", 2],
  ["lies", 3],
];

/** A row's file-name part: ASCII letters lower-cased, digits kept, every other run of bytes (UTF-8) one "-", none at
 *  either end. */
export const slug = (name) => {
  let s = "";
  for (const b of new TextEncoder().encode(name)) {
    const c = b >= 65 && b <= 90 ? b + 32 : b;
    s += (c >= 97 && c <= 122) || (c >= 48 && c <= 57) ? String.fromCharCode(c) : "-";
  }
  return s.replace(/-+/g, "-").replace(/^-|-$/g, "");
};

/** The file of row i of a part. */
export const fileOf = (i, width, name) => `${String(i).padStart(width, "0")}-${slug(name)}.json`;

/** The table as its files, [path, document] in writing order; two rows of one part with the same slug, an empty slug
 *  or more rows than the width numbers are refused. */
export const split = (table) => {
  const { scenarios: _s, lies: _l, ...fixtures } = table;
  const out = [["fixtures.json", fixtures]];
  for (const [part, width] of PARTS) {
    const rows = table[part];
    if (rows.length > 10 ** width) throw new Error(`tree-secrets: ${rows.length} ${part}, more than ${width} digits`);
    const seen = new Set();
    rows.forEach((r, i) => {
      const s = slug(r.name);
      if (!s || seen.has(s)) throw new Error(`tree-secrets: ${part} slug "${s}" empty or twice`);
      seen.add(s);
      out.push([`${part}/${fileOf(i, width, r.name)}`, r]);
    });
  }
  return out;
};

/** The directory `dir` replaced by the table's files, each written by `put(path, doc)`: the table is split first, so a
 *  refused table leaves the old files as they were (review X-8). */
export const replace = (dir, table, put) => {
  const files = split(table);
  rmSync(dir, { recursive: true, force: true });
  for (const [part] of PARTS) mkdirSync(join(dir, part), { recursive: true });
  for (const [f, doc] of files) put(f, doc);
};

/** The table read back from its directory, in the table's key order (the row lists before pathless). */
export const read = (dir) => {
  const top = readdirSync(dir).sort();
  if (top.join() !== "fixtures.json,lies,scenarios") throw new Error(`tree-secrets: entries ${top.join(", ")}`);
  const { pathless, ...fixtures } = jsonParse(readFileSync(join(dir, "fixtures.json"), "utf8"));
  const parts = {};
  for (const [part, width] of PARTS) {
    const names = readdirSync(join(dir, part)).sort();
    parts[part] = names.map((f, i) => {
      const r = jsonParse(readFileSync(join(dir, part, f), "utf8"));
      const want = fileOf(i, width, r.name);
      if (f !== want) throw new Error(`tree-secrets: ${part}/${f} is not ${want}`);
      return r;
    });
  }
  return { ...fixtures, ...parts, pathless };
};
