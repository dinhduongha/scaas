// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Run a wasm32-wasi build (xbuild.sh) under node's WASI: node xrun_wasi.mjs orthus_agg.wasm32 <args...>
import { readFile } from "node:fs/promises";
import { WASI } from "node:wasi";
import { argv, exit } from "node:process";

const wasi = new WASI({ version: "preview1", args: argv.slice(2), env: {}, returnOnExit: true });
const mod = await WebAssembly.compile(await readFile(argv[2]));
const inst = await WebAssembly.instantiate(mod, wasi.getImportObject());
exit(wasi.start(inst));
