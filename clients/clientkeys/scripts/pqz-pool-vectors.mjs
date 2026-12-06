// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool vectors clientkeys writes (pqz-pool L0 Tasks 17, 19): stage `derive` writes
// smartcontracts/vectors/pqz-pool/<set>/derive.json per pool set from that set's hash-mds.json and hash-p2.json (their
// sha256 in "inputs"): π for two chains and two tokens, the sink seed and key (PQP-5; the key as keccak256 of its bytes and
// its first and last four coefficients), labels for depositNo 0, 1 and 2^32 - 1 under both matrices. `--check`
// recomputes every hash row (src/pqz-pool.js checkHashRows) and every written file byte for byte; an input whose sha256
// differs from the file's "inputs" is STALE_INPUT <file>. Field words are decimal strings. UNAUDITED.
//   node scripts/pqz-pool-vectors.mjs derive | --check [--dir <vectors/pqz-pool>]
import { readFileSync, writeFileSync, readdirSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { poolHash, poolDom, sinkSeed, sinkKey, keyBytes, poolLabel, checkHashRows } from "../src/pqz-pool.js";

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

/// the pool sets: the directories holding hash-mds.json
const sets = () =>
  readdirSync(DIR, { withFileTypes: true })
    .filter((d) => d.isDirectory() && existsSync(`${DIR}/${d.name}/hash-mds.json`))
    .map((d) => d.name)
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
  return dump({
    generator: "clients/clientkeys/scripts/pqz-pool-vectors.mjs derive",
    status: "UNAUDITED",
    inputs: Object.fromEntries(MATRICES.map((m) => [`hash-${m}.json`, sha(files[m])])),
    set,
    q: q.toString(),
    pi,
    sink,
    labels,
  });
}

function check() {
  const bad = [];
  for (const set of sets()) {
    const out = `${DIR}/${set}/derive.json`;
    if (!existsSync(out)) {
      bad.push(`missing ${set}/derive.json`);
      continue;
    }
    const inputs = JSON.parse(readFileSync(out, "utf8")).inputs ?? {};
    for (const [f, h] of Object.entries(inputs))
      if (!existsSync(`${DIR}/${set}/${f}`) || sha(`${DIR}/${set}/${f}`) !== h) bad.push(`STALE_INPUT ${f} (${set})`);
    if (bad.length) continue;
    for (const m of MATRICES)
      for (const x of checkHashRows(JSON.parse(readFileSync(`${DIR}/${set}/hash-${m}.json`, "utf8"))))
        bad.push(`${set}/hash-${m}.json: ${x}`);
    if (readFileSync(out, "utf8") !== derive(set)) bad.push(`${set}/derive.json differs`);
  }
  return bad;
}

if (args[0] === "derive") {
  for (const set of sets()) {
    writeFileSync(`${DIR}/${set}/derive.json`, derive(set));
    console.log(`wrote ${set}/derive.json`);
  }
} else if (args[0] === "--check") {
  const bad = check();
  if (bad.length) {
    console.log(`pqz-pool-vectors --check: ${bad.join(", ")}`);
    process.exit(1);
  }
  console.log(`pqz-pool-vectors --check: ${sets().join(", ")}: every hash row recomputed, derive.json byte-identical`);
} else {
  console.error("usage: pqz-pool-vectors.mjs derive | --check [--dir <dir>]");
  process.exit(2);
}
