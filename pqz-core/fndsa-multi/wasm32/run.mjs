// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// node run.mjs <module.wasm>: prints the grid the wasm32 build computes (run.sh compares it with the native one).
// The module's imports (wasm-bindgen's, from getrandom's `js` feature) get stubs that throw: the grid must reach none.
import { readFileSync } from "node:fs";
const module = new WebAssembly.Module(readFileSync(process.argv[2]));
const imports = {};
for (const { module: m, name, kind } of WebAssembly.Module.imports(module)) {
  if (kind !== "function") throw new Error(`unexpected import ${m}.${name} (${kind})`);
  (imports[m] ??= {})[name] = () => {
    throw new Error(`import reached: ${m}.${name}`);
  };
}
const e = new WebAssembly.Instance(module, imports).exports;
const len = e.grid_len();
process.stdout.write(Buffer.from(new Uint8Array(e.memory.buffer, e.grid_ptr(), len)));
