// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// `node --import ./test/gen-wallets-spy.mjs scripts/gen-wallets.mjs …` (test/gen-wallets.test.js, cx D-15): every
// `deriveUAKey` handle the script takes is counted, and so is each `wipe()`; at exit `uakey handles N wiped M` on stderr.
import { registerHooks } from "node:module";

const REAL = new URL("../src/uakey.js", import.meta.url).href;
let [made, wiped] = [0, 0];
globalThis.__uakeySpy = (h) => {
  made++;
  return Object.freeze({
    ...h,
    wipe: () => {
      wiped++;
      h.wipe();
    },
  });
};
registerHooks({
  load(url, ctx, next) {
    if (url !== REAL) return next(url, ctx);
    return {
      format: "module",
      shortCircuit: true,
      source:
        `export * from ${JSON.stringify(REAL + "?real")};\n` +
        `import { deriveUAKey as d } from ${JSON.stringify(REAL + "?real")};\n` +
        `export const deriveUAKey = (...a) => globalThis.__uakeySpy(d(...a));\n`,
    };
  },
});
process.on("exit", () => process.stderr.write(`uakey handles ${made} wiped ${wiped}\n`));
