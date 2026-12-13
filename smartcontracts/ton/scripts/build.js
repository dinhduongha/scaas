// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Compiles every TON contract with the pinned @ton/tolk-js into build/<name>.json (code BoC, hash, Fift, version).
// Gate first: no Tolk non-null operator `x!` in the sources (it checks nothing at run time; every nullable is used
// under a `!= null` guard or after an explicit `assert (x != null) throw E_NULL`). TOLK_ALLOW_UNWRAP=1 lifts the gate
// for the mutant runs only.
const { runTolkCompiler } = require("@ton/tolk-js");
const fs = require("fs");
const path = require("path");

const ROOT = path.join(__dirname, "..");
// Every .tolk file that has a receiver is a contract; build/<file name>.json is its output.
const sources = () =>
  ["contracts", "tests/contracts"].flatMap((d) =>
    fs
      .readdirSync(path.join(ROOT, d))
      .filter((f) => f.endsWith(".tolk"))
      .map((f) => path.join(ROOT, d, f)),
  );
const isEntry = (file) => /^fun onInternalMessage\(/m.test(fs.readFileSync(file, "utf8"));

function unwraps(file) {
  const out = [];
  fs.readFileSync(file, "utf8")
    .split("\n")
    .forEach((line, i) => {
      const code = line.replace(/"(\\.|[^"\\])*"/g, '""').replace(/\/\/.*$/, "");
      if (/[\w)\]]!(?!=)/.test(code)) out.push(`${path.relative(ROOT, file)}:${i + 1}: ${line.trim()}`);
    });
  return out;
}

async function main() {
  const all = sources();
  const bad = all.flatMap(unwraps);
  if (bad.length && !process.env.TOLK_ALLOW_UNWRAP) {
    console.error(
      "refused: the Tolk non-null operator `!` checks nothing; guard or assert instead:\n" + bad.join("\n"),
    );
    process.exit(1);
  }
  const only = process.argv.slice(2);
  fs.mkdirSync(path.join(ROOT, "build"), { recursive: true });
  for (const file of all.filter(isEntry)) {
    const name = path.basename(file, ".tolk");
    const entry = path.relative(ROOT, file);
    if (only.length && !only.includes(name)) continue;
    const dir = path.dirname(file);
    const r = await runTolkCompiler({
      entrypointFileName: path.basename(entry),
      fsReadCallback: (p) => fs.readFileSync(path.resolve(dir, p), "utf8"),
    });
    if (r.status === "error") {
      console.error(`${entry}:\n${r.message}`);
      process.exit(1);
    }
    const out = { name, entry, tolkVersion: r.tolkVersion, codeHashHex: r.codeHashHex, codeBoc64: r.codeBoc64 };
    fs.writeFileSync(path.join(ROOT, "build", `${name}.json`), JSON.stringify(out, null, 2) + "\n");
    fs.writeFileSync(path.join(ROOT, "build", `${name}.fif`), r.fiftCode);
    console.log(`${name}: ${r.codeHashHex} (Tolk ${r.tolkVersion})`);
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
