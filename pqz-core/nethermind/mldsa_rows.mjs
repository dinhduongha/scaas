// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The ML-DSA calibration rows (fndsa-precompile FP-13 (h), FP-10; the Merkle hash plan's Task 11a): per level (44, 65,
// 87) genuine positives and late refusals (a valid signature over another message of the same length) as the plugin's
// ML-DSA precompiles take them, pk || sig || msg, with their exact expected words for the EMPTY context the precompile
// uses (pure ML-DSA, FIPS 204, ctx = ""). Deterministic: keys from fixed seeds, signatures with no extra entropy
// (@noble/post-quantum, clientkeys' installed copy; nothing of clientkeys changes, FP-12). Each row is checked by the
// same library's verifier before it is written; the C# test PqVerify_mldsa_rows_empty_context replays them through the
// plugin. Run: node pqz-core/nethermind/mldsa_rows.mjs [--check]   (writes / compares mldsa-rows.json beside this file)
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const { ml_dsa44, ml_dsa65, ml_dsa87 } = await import(
  join(here, "../../clients/clientkeys/node_modules/@noble/post-quantum/ml-dsa.js")
);
const out = join(here, "mldsa-rows.json");
// FP-10's lengths: the empty message, 32 bytes, each side of the SHAKE256 rate boundaries of tr (64) || 0 || 0 || msg
// (136 B blocks: 70 / 71 and 206 / 207), three at and above 1 KiB (three distinct word counts per class) and the long row
// of 65,536 B (FP-7, revision 10, owner 2026-12-09; its figures go to the owner)
const LENGTHS = [0, 32, 70, 71, 206, 207, 1024, 2048, 4096, 65536];
const sha = (s) => new Uint8Array(createHash("sha256").update(s).digest());
const msgOf = (tag, n) => {
  const m = new Uint8Array(n);
  for (let i = 0; i < n; i += 32) m.set(sha(`${tag} ${i}`).subarray(0, Math.min(32, n - i)), i);
  return m;
};
const hex = (b) => "0x" + Buffer.from(b).toString("hex");
const rows = [];
for (const [level, dsa] of [
  [44, ml_dsa44],
  [65, ml_dsa65],
  [87, ml_dsa87],
]) {
  const { publicKey, secretKey } = dsa.keygen(sha(`scaas mldsa calibration key ${level}`));
  for (const n of LENGTHS) {
    const msg = msgOf(`scaas mldsa calibration msg ${level} ${n}`, n);
    // the other message: the same length with its first byte changed; for the empty message, one byte
    const other = n === 0 ? new Uint8Array([1]) : Uint8Array.from(msg, (b, i) => (i === 0 ? b ^ 1 : b));
    for (const [cls, signed, expect] of [
      ["timed-valid", msg, 1],
      ["timed-late", other, 0],
    ]) {
      const sig = dsa.sign(signed, secretKey, { extraEntropy: false });
      if (dsa.verify(sig, msg, publicKey) !== (expect === 1)) throw new Error(`mldsa${level} ${cls} ${n}: self-check`);
      const input = new Uint8Array(publicKey.length + sig.length + n);
      input.set(publicKey, 0);
      input.set(sig, publicKey.length);
      input.set(msg, publicKey.length + sig.length);
      rows.push({
        id: `mldsa${level}-${cls}-${String(n).padStart(4, "0")}`,
        kind: `mldsa${level}`,
        class: cls,
        msgLen: n,
        expect,
        input: hex(input),
      });
    }
  }
}
const text =
  JSON.stringify(
    {
      generator: "pqz-core/nethermind/mldsa_rows.mjs",
      note:
        "UNAUDITED. fndsa-precompile FP-13 (h): ML-DSA calibration rows, pk || sig || msg, expect = the word under the " +
        "empty context; timed-late = a valid signature over another message of the same length. Do not edit: regenerate.",
      rows,
    },
    null,
    1,
  ) + "\n";
if (process.argv[2] === "--check") {
  const same = readFileSync(out, "utf8") === text;
  console.log(`mldsa-rows.json ${same ? "up to date" : "DIFFERS (rerun mldsa_rows.mjs)"} (${rows.length} rows)`);
  process.exit(same ? 0 : 1);
}
writeFileSync(out, text);
console.log(`mldsa-rows.json: ${rows.length} rows`);
