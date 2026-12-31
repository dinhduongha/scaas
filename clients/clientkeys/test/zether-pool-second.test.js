// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// SAU-0033: the statements of the two payments from the pool with a second auditor, rebuilt from the entry's own fields on every row
// of smartcontracts/vectors/zether-pool/aud2-hidden-entries.json and aud2-tax-entries.json. `clients/ua-rs` holds its builders to the
// same rows. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { concatBytes, fromHex, hex, keccak_256, utf8ToBytes } from "../src/bytes.js";
import { TYPED_OPS, encodeType, hashStruct } from "../src/evm.js";
import { payEnvelopesHash } from "../src/tax.js";
import { TYPES as POOL, auditorLinkHash, ctxOf } from "../scripts/zether-pool-typed-vectors.mjs";

const vectors = (f) =>
  JSON.parse(readFileSync(new URL(`../../../smartcontracts/vectors/zether-pool/${f}`, import.meta.url)));
const ZERO = `0x${"00".repeat(32)}`;
const keccak = (b) => hex(keccak_256(b));
const taxed = TYPED_OPS.ZetherPoolPayWithTaxCtx.types;
const twin = { ...POOL, ...taxed };
const f = (type, name) => ({ type, name });
/** Each struct is its twin's with C's words last. */
const TYPES = {
  ...twin,
  ZetherPoolWithdrawHiddenSecondAuditor: [
    ...POOL.ZetherPoolWithdrawHidden,
    f("bytes32", "secondAuditorUA"),
    f("bytes32", "payId"),
  ],
  ZetherPoolWithdrawHiddenSecondAuditorCtx: [
    f("ZetherPoolWithdrawHiddenSecondAuditor", "w"),
    ...POOL.ZetherPoolWithdrawHiddenCtx.slice(1),
  ],
  ZetherPoolPayWithTaxSecondAuditor: [...taxed.ZetherPoolPayWithTax, f("bytes32", "secondAuditorUA")],
  ZetherPoolPayWithTaxSecondAuditorCtx: [
    f("ZetherPoolPayWithTaxSecondAuditor", "p"),
    ...taxed.ZetherPoolPayWithTaxCtx.slice(1),
  ],
};
const digest = (row, t, m) => {
  const domain = {
    name: "SCaaS ZetherToken",
    version: "1",
    chainId: 31337, // the forge fixtures'
    verifyingContract: row.token,
    salt: (m.w ?? m.p).chainUid,
  };
  const parts = [hashStruct(TYPES, "EIP712Domain", domain), hashStruct(TYPES, t, m)];
  return hex(keccak_256(concatBytes(new Uint8Array([0x19, 0x01]), ...parts)));
};
/** A point of the vectors as `G1`. */
const g1 = (b) => {
  const at = (i) => `0x${b.slice(2 + 64 * i, 66 + 64 * i)}`;
  return { x0: at(0), x1: at(1), y0: at(2), y1: at(3) };
};
const points = (list) => keccak(fromHex(`0x${list.map((p) => p.slice(2)).join("")}`));

test("the type strings are the contracts'", () => {
  const typehash = (t) => keccak(utf8ToBytes(encodeType(TYPES, t)));
  assert.equal(
    typehash("ZetherPoolWithdrawHiddenSecondAuditorCtx"),
    "0xc8af9db4f97f8c49dfe1fc6e42347c7672f54218d325611d4c66432df75503da",
  );
  assert.equal(
    typehash("ZetherPoolPayWithTaxSecondAuditorCtx"),
    "0x5396612216864f7491a44e212976c3db25fd57cd82fcb388b655fd2eaaaabccf",
  );
});

test("the hidden-amount withdraw with a second auditor: digest and ctx of every row", () => {
  const { rows } = vectors("aud2-hidden-entries.json");
  assert.equal(rows.length, 10);
  for (const r of rows) {
    const { cW, dW, cWa, dWa, cCpW } = r.credit;
    const { secondAuditorUA, payId, cWa2 } = r.second;
    const of = (relayer, copy) =>
      digest(r, "ZetherPoolWithdrawHiddenSecondAuditorCtx", {
        w: { ...r.w, relayer, secondAuditorUA, payId },
        creditHash: points([cW, dW, cWa, dWa, cCpW, copy]),
        deliveryHash: r.deliveryHash,
        auditorLinkHash: linkHash(r.link),
      });
    assert.equal(of(r.w.relayer, cWa2), r.digest, r.name);
    assert.equal(BigInt(ctxOf(r.digest)), BigInt(r.ctx), r.name);
    // the relayer and C's copy are in it
    assert.notEqual(of(payId, cWa2), r.digest, r.name);
    assert.notEqual(of(r.w.relayer, cW), r.digest, r.name);
  }
});

const linkHash = (l) => (l ? auditorLinkHash({ cA: g1(l.cA), dA: g1(l.dA), cCp: g1(l.cCp) }, true) : ZERO);

/** The tax row's `args`: the built entry's `p`, `credit`, `sigma` and `link`, every field static. */
function taxArgs(args) {
  let at = 2;
  const word = () => args.slice(at, (at += 64));
  const point = () => `0x${word()}${word()}${word()}${word()}`;
  const p = Object.fromEntries(
    taxed.ZetherPoolPayWithTax.map(({ type, name }) => {
      const w = `0x${word()}`;
      return [name, type === "bytes32" ? w : BigInt(w).toString()];
    }),
  );
  const credit = Array.from({ length: 14 }, point); // dW, cCpW, then (c, cA, dA, v) per leg
  at += 64 * 75; // sigma
  return { p, credit, link: { cA: point(), dA: point(), cCp: point() } };
}

test("the taxed payment from the pool with a second auditor: digest and ctx of every row", () => {
  const { rows } = vectors("aud2-tax-entries.json");
  const calls = vectors("aud2-tax-fixture.json").rows;
  assert.equal(rows.length, 11);
  for (const r of rows) {
    const { p, credit, link } = taxArgs(r.args);
    const { secondAuditorUA, cA2 } = r.second;
    const envelopes = [
      { role: 0, envelope: r.envelopePayee, kemVersion: p.kemVersionPayee },
      { role: 1, envelope: r.envelopeTax, kemVersion: p.kemVersionTax },
    ].filter((e) => e.envelope !== "0x");
    const of = (relayer, copy) =>
      digest(r, "ZetherPoolPayWithTaxSecondAuditorCtx", {
        p: { ...p, relayer, secondAuditorUA },
        envHash: hex(payEnvelopesHash(envelopes)),
        creditHash: points([...credit.slice(0, 5), copy, ...credit.slice(5)]), // C's copy after the payee's dA
        memoHash: keccak(fromHex(r.splitMemo)),
        deliveryHash: calls.find((c) => c.name === r.name).deliveryHash,
        auditorLinkHash: linkHash(BigInt(link.cCp) === 0n ? undefined : link),
      });
    assert.equal(of(p.relayer, cA2), r.digest, r.name);
    assert.equal(BigInt(ctxOf(r.digest)), BigInt(r.ctx), r.name);
    assert.notEqual(of(p.payee, cA2), r.digest, r.name);
    assert.notEqual(of(p.relayer, credit[2]), r.digest, r.name);
  }
});
