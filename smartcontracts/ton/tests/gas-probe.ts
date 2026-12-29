// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Gas measurement harness (round ton-tolk step 4): with TON_GAS_MEASURE=<file>, every sandbox transaction of the suite
// is recorded as (contract by code hash, incoming opcode, bounced?) -> the largest compute gas seen, appended to <file>
// as JSON lines (the spec by its path under smartcontracts/ton). Off (a no-op) without the variable. Run:
//   TON_GAS_MEASURE=<file> npx jest --setupFilesAfterEnv ./tests/gas-probe.ts
// The committed measurement is vectors/ton-gas-probe.jsonl, its lines sorted (review T-3); each gas constant of
// relay-shared.tolk / common.tolk is about twice the largest value there, and the release case of relayfee.spec.ts
// holds each step under its constant.
import { Blockchain } from "@ton/sandbox";
import { Cell } from "@ton/core";
import { appendFileSync, readdirSync, readFileSync } from "fs";
import { join, relative } from "path";

const OUT = process.env.TON_GAS_MEASURE;
if (OUT) {
  const names: Record<string, string> = {};
  const dir = join(__dirname, "..", "build");
  for (const f of readdirSync(dir).filter((f) => f.endsWith(".json"))) {
    const j = JSON.parse(readFileSync(join(dir, f), "utf8"));
    names[Cell.fromBase64(j.codeBoc64).hash().toString("hex")] = j.name;
  }
  const max: Record<string, number> = {};
  const seen = async (bc: Blockchain, t: any) => {
    const d = t.description;
    if (d?.type !== "generic" || d.computePhase?.type !== "vm" || t.inMessage?.info?.type !== "internal") return;
    const c = await bc.getContract(t.inMessage.info.dest);
    const code = c.accountState?.type === "active" ? c.accountState.state.code : undefined;
    const who = (code && names[code.hash().toString("hex")]) ?? "other";
    const body: Cell | undefined = t.inMessage?.body;
    const s = body?.beginParse();
    const bounced = t.inMessage?.info?.type === "internal" && t.inMessage.info.bounced;
    if (bounced && s && s.remainingBits >= 32) s.skip(32);
    const op = s && s.remainingBits >= 32 ? s.loadUint(32).toString(16) : "empty";
    const key = `${who} ${bounced ? "bounced " : ""}${op}${d.computePhase.success ? "" : " fail"}`;
    max[key] = Math.max(max[key] ?? 0, Number(d.computePhase.gasUsed));
  };
  // every transaction batch of the sandbox passes through registerTxsForCoverage (sendMessage, openContract sends,
  // sendMessageIter); the account's code is looked up after the fact
  const proto = Blockchain.prototype as any;
  const reg = proto.registerTxsForCoverage;
  const pending: Promise<void>[] = [];
  proto.registerTxsForCoverage = function (txs: any[]) {
    for (const t of txs) pending.push(seen(this, t).catch(() => {}));
    return reg.call(this, txs);
  };
  afterAll(async () => {
    await Promise.all(pending);
    const spec = relative(join(__dirname, ".."), expect.getState().testPath!);
    const sorted = Object.fromEntries(Object.entries(max).sort(([a], [b]) => (a < b ? -1 : 1)));
    appendFileSync(OUT, JSON.stringify({ spec, max: sorted }) + "\n");
  });
}
