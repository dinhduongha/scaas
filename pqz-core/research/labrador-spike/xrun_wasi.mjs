// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Run bin/replay38.wasm32 (xbuild.sh) under node's WASI, with out/ preopened as /out:
//   node xrun_wasi.mjs bin/replay38.wasm32 /out/<name>.log <reps>
import { readFile } from "node:fs/promises";
import { WASI } from "node:wasi";
import { argv, exit } from "node:process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const wasi = new WASI({
    version: "preview1",
    args: argv.slice(2),
    env: {},
    preopens: { "/out": join(here, "out") },
    returnOnExit: true,
});
const mod = await WebAssembly.compile(await readFile(argv[2]));
const inst = await WebAssembly.instantiate(mod, wasi.getImportObject());
exit(wasi.start(inst));
