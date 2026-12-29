// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// scripts/bench: classical Zether on wasm32 under node: node bench.cjs <zether_prover.js> [proves] [verifies]. The package is the
// test-only `hazmat` build (ARCH-POS-0013: the shipped wasm has no prove command), used here on test keys and never
// shipped. One JSON line per operation. A call takes and returns JSON, so its time has the parsing. The peak is the
// instance's linear memory, which never shrinks: prove and verify each run in an instance of their own. UNAUDITED.
"use strict";
const path = require("node:path");
const [glue, np = "3", nv = "20"] = process.argv.slice(2);
if (!glue) throw new Error("usage: bench.cjs <zether_prover.js> [proves] [verifies]");
const file = path.resolve(glue);

// a fresh instance: the glue makes one when it is loaded; its memory is taken where it is made
function instance() {
  let memory;
  const Real = WebAssembly.Instance;
  WebAssembly.Instance = function (...a) {
    const i = new Real(...a);
    memory = i.exports.memory;
    return i;
  };
  try {
    delete require.cache[file];
    const { zetherCall } = require(file);
    return {
      call: (cmd, req) => JSON.parse(zetherCall(cmd, JSON.stringify(req))),
      memory: () => memory.buffer.byteLength,
    };
  } finally {
    WebAssembly.Instance = Real;
  }
}

function run(n, x, f) {
  const ms = [];
  let last;
  for (let i = 0; i < Math.max(1, Number(n)); i++) {
    const t = performance.now();
    last = f();
    ms.push(performance.now() - t);
  }
  const first = ms[0];
  ms.sort((a, b) => a - b);
  const q = (p) => ms[Math.round((ms.length - 1) * p)];
  const times = { n: ms.length, first_ms: first, p50_ms: q(0.5), p95_ms: q(0.95), p99_ms: q(0.99), max_ms: q(1) };
  return [{ ...times, memory_mib: x.memory() / 1048576 }, last];
}

const curve = "bls12381";
const key = (account) => ({ mnemonic: Array(23).fill("abandon").concat("art").join(" "), coin: 60, account });
const setup = instance();
const Y = (account) => setup.call("keygen", { curve, key: key(account) }).Y;
const acc = setup.call("encrypt", { curve, Y: Y(0), amount: 50000 });
const yTo = Y(1);
const auditor = setup.call("keygen", { curve, key: key(2) });
const aud = { yAud: auditor.Y, auditorUA: auditor.UA, auditorCheck: 0 };
const base = {
  curve,
  key: key(0),
  chainId: 31337,
  chainUid: "0x" + "24".repeat(32),
  token: "0x" + "11".repeat(20),
  sendCounter: 0,
  accSeq: 1,
  validUntilBlock: 100,
  acc,
  balance: 50000,
};
const legs = (m) => Array.from({ length: m }, (_, i) => ({ yTo: Y(10 + i), amount: 100 }));
const one = { yTo, amount: 1234, fee: 10, beneficiary: "0x" + "22".repeat(32) };
const cases = [
  ["confidential transfer, with auditor", "Transfer", { ...one, ...aud }],
  ["confidential transfer, without auditor", "Transfer", one],
  ...[1, 2, 4, 8].map((m) => {
    const op = `multi-recipient transfer, ${m === 1 ? "1 recipient" : `${m} recipients`}, with auditor`;
    return [op, "TransferMulti", { disclosureMode: "compact", recipients: legs(m), ...aud }];
  }),
  ["burn (unshield)", "Burn", { amount: 1234, recipient: "0x" + "33".repeat(32) }],
];
for (const [op, name, extra] of cases) {
  const [p, v] = [instance(), instance()];
  const [prove, x] = run(np, p, () => p.call(`prove${name}`, { ...base, ...extra }));
  const [verify] = run(nv, v, () => {
    const r = v.call(`verify${name}`, { curve, statement: x.statement, proof: x.proof });
    if (r.ok !== true) throw new Error(`${op}: ${JSON.stringify(r)}`);
  });
  const size = (h) => h.length / 2 - 1;
  const sizes = { proof_bytes: size(x.proof), stmt_bytes: size(x.statement) };
  console.log(JSON.stringify({ op, target: "wasm32", prove, verify, ...sizes }));
}
