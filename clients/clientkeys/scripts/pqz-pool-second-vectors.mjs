// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// smartcontracts/vectors/pqz-pool/typed-second-auditor.json: `ctx` of the pool's four structs with a second auditor (SAU-0033), over the
// values of the twins' rows in typed.json of n2048-kmax1024: the smallest q, so their digests are canonical at every set (PQP-0008).
// `--check` recomputes the file and compares it byte for byte. UNAUDITED.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { POOL_SECOND_AUDITOR_TYPES, ctxOf, typeString, typehash } from "../src/pqz-pool.js";

const SET = "n2048-kmax1024";
const DIR = new URL("../../../smartcontracts/vectors/pqz-pool/", import.meta.url);
const FILE = new URL("typed-second-auditor.json", DIR);
const C = {
  secondAuditorUA: `0x${"c2".repeat(32)}`,
  secondAuditorKeyVersion: "18446744073709551615",
  payId: `0x${"1d".repeat(32)}`,
};

export function rows() {
  const twins = JSON.parse(readFileSync(new URL(`${SET}/typed.json`, DIR), "utf8")).ctx;
  return Object.keys(POOL_SECOND_AUDITOR_TYPES).map((struct) => {
    const str = typeString(struct);
    const twin = twins.filter((r) => `${r.struct}SecondAuditor` === struct).at(-1);
    const fields = str.slice(str.indexOf("(") + 1, str.indexOf(")")).split(",");
    const value = Object.fromEntries(fields.map((f) => f.split(" ")[1]).map((n) => [n, C[n] ?? twin.value[n]]));
    return { struct, typeString: str, typehash: typehash(struct), value, ctx: ctxOf(struct, value) };
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const out = `${JSON.stringify(
    {
      generator: "clients/clientkeys/scripts/pqz-pool-second-vectors.mjs",
      status:
        "UNAUDITED; fixed test values, the relayer and the fee recipient non-zero (ctx hashes the struct as given)",
      twins: `${SET}/typed.json`,
      rows: rows(),
    },
    null,
    1,
  )}\n`;
  if (process.argv[2] === "--check") {
    const same = readFileSync(FILE, "utf8") === out;
    console.log(same ? "OK typed-second-auditor.json" : "DIFFERS typed-second-auditor.json");
    process.exit(same ? 0 : 1);
  }
  writeFileSync(FILE, out);
}
