// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Mutant run (round ton-tolk): each mutant in tests/mutants.json removes one check (or moves one wire field), one at a
// time; the named case must then fail. A mutant that survives fails the run, unless it is listed as `equivalent` with the
// reason. Sources are restored after each mutant and rebuilt at the end.
//   node scripts/mutants.js [id...]    (run it through scripts/capped; prints one line per mutant)
const { spawnSync } = require("child_process");
const fs = require("fs");
const path = require("path");

const ROOT = path.join(__dirname, "..");
const all = JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "mutants.json"), "utf8"));
const only = process.argv.slice(2);
const unknown = only.filter((id) => !all.some((m) => m.id === id));
if (unknown.length) {
  console.log(`[mutants] refused, nothing touched: unknown argument ${unknown.join(" ")}`);
  process.exit(2);
}
const list = only.length ? all.filter((m) => only.includes(m.id)) : all;
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const env = { ...process.env, TOLK_ALLOW_UNWRAP: "1" };
const rows = [];
let failed = 0;

function apply(text, from, to, all, id, file) {
  const n = text.split(from).length - 1;
  if (all ? n < 1 : n !== 1) throw new Error(`${id}: ${JSON.stringify(from)} found ${n} times in ${file}`);
  return all ? text.split(from).join(to) : text.replace(from, to);
}

// Every edit must apply before anything runs: a mutant whose text no longer matches its source fails the run at once.
for (const m of list) {
  let t = fs.readFileSync(path.join(ROOT, m.file), "utf8");
  for (const [from, to] of m.edits) t = apply(t, from, to, false, m.id, m.file);
  for (const [f, from, to, all] of m.extra ?? [])
    apply(fs.readFileSync(path.join(ROOT, f), "utf8"), from, to, all === "all", m.id, f);
}

for (const m of list) {
  // edits: [from, to] in m.file; extra: [file, from, to, "all"?] elsewhere. Each `from` occurs once (or, with "all", at least once).
  const files = {};
  const edit = (f, from, to, all) => {
    files[f] = files[f] ?? fs.readFileSync(path.join(ROOT, f), "utf8");
    files[f + "\0"] = apply(files[f + "\0"] ?? files[f], from, to, all, m.id, f);
  };
  for (const [from, to] of m.edits) edit(m.file, from, to, false);
  for (const [f, from, to, all] of m.extra ?? []) edit(f, from, to, all === "all");
  const touched = Object.keys(files).filter((k) => !k.endsWith("\0"));
  let result;
  try {
    for (const f of touched) fs.writeFileSync(path.join(ROOT, f), files[f + "\0"]);
    const b = spawnSync("node", ["scripts/build.js", ...(m.build ?? [])], { cwd: ROOT, env, encoding: "utf8" });
    if (b.status !== 0) {
      result = "BUILD-FAILED"; // a mutant must compile: fix its edits
    } else {
      const j = spawnSync("npx", ["jest", m.spec, "-t", esc(m.test), "--silent"], { cwd: ROOT, env, encoding: "utf8" });
      const ran = /Tests:\s+.*\d+ (passed|failed)/.test(j.stderr);
      // killed by an assertion, or only by an error (a set-up that broke, a getter that threw): shown apart (review T-6)
      const how = /expect\(/.test(j.stderr) ? "killed" : "killed (by an error, not an assertion)";
      result = !ran ? "NO-TEST-RAN" : j.status !== 0 ? how : m.equivalent ? "survived (equivalent)" : "SURVIVED";
    }
  } finally {
    for (const f of touched) fs.writeFileSync(path.join(ROOT, f), files[f]);
    if (m.build) spawnSync("node", ["scripts/build.js"], { cwd: ROOT, encoding: "utf8" });
  }
  if (!result.startsWith("killed") && result !== "survived (equivalent)") failed++;
  rows.push(`${m.id} | ${m.file} | ${m.spec} › ${m.test} | ${result}`);
  console.log(rows[rows.length - 1]);
}
spawnSync("node", ["scripts/build.js"], { cwd: ROOT, stdio: "inherit" });
console.log(`mutants: ${list.length}, not killed: ${failed}`);
process.exit(failed ? 1 : 0);
