// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// zether-pool L2 Task 16 (anonymity contract spec §5, ZAP-0019, ZAP-0061, ZAP-0085): smartcontracts/vectors/zether-pool/typed.json
// is what scripts/zether-pool-typed-vectors.mjs gives today; the type strings are the spec's; the nested transfer is
// the `UAZetherTransfer` entries' `ZetherMulti`; `ctx = digest mod r`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { R, TYPES, auditorLinkHash, ctxOf, typeString, typedVectors } from "../scripts/zether-pool-typed-vectors.mjs";
import { TYPED_OPS, encodeType } from "../src/evm.js";

const file = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../../smartcontracts/vectors/zether-pool/typed.json", import.meta.url))),
);

test("typed vectors regenerate byte for byte", () => {
  assert.deepEqual(file, JSON.parse(JSON.stringify(typedVectors())));
});

test("type strings are the spec's (ZAP-85, §5.1, §5.4, ZAP-26)", () => {
  const G1 = "G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)";
  const LEG = "ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)";
  const MULTI =
    "ZetherMulti(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,uint256 decoyFee,G1 yFrom,G1 dOut,G1 cDeb,ZetherLeg[] legs,bytes sealedMemo)";
  const STMT =
    "ZetherPoolDepositHiddenStatement(bytes32 chainUid,bytes32 depositor,ZetherMulti transfer,bytes32 leaf,bytes32 label,bytes32 deliveryHash,uint64 validUntilBlock)";
  assert.equal(typeString("ZetherPoolDepositHiddenStatement"), STMT + G1 + LEG + MULTI);
  assert.equal(
    typeString("ZetherPoolDepositHidden"),
    "ZetherPoolDepositHidden(ZetherPoolDepositHiddenStatement statement,bytes32 transferProofHash,bytes32 sigmaHash,bytes32 depositProofHash)" +
      G1 +
      LEG +
      MULTI +
      STMT,
  );
  assert.equal(
    typeString("ZetherPoolWithdrawCtx"),
    "ZetherPoolWithdrawCtx(ZetherPoolWithdraw w,bytes32 deliveryHash,bytes32 auditorLinkHash)ZetherPoolWithdraw(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,uint8 leg,bytes32 recipient,uint64 amount,bytes32 relayer,uint64 fee,uint64 validUntilBlock)",
  );
  assert.equal(
    typeString("ZetherPoolWithdrawHiddenCtx"),
    "ZetherPoolWithdrawHiddenCtx(ZetherPoolWithdrawHidden w,bytes32 creditHash,bytes32 deliveryHash,bytes32 auditorLinkHash)ZetherPoolWithdrawHidden(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock)",
  );
  assert.equal(
    typeString("ZetherPoolRagequit"),
    "ZetherPoolRagequit(ZetherPoolRagequitStatement statement,bytes32 proofHash)ZetherPoolRagequitStatement(bytes32 chainUid,bytes32 label,uint32 leafIndex,uint64 amount,bytes32 nullifier,uint64 validUntilBlock)",
  );
  assert.equal(
    typeString("ZetherPoolAspRoot"),
    "ZetherPoolAspRoot(bytes32 chainUid,bytes32 root,uint64 seq,uint64 validUntilBlock)",
  );
});

test("the nested transfer is the UAZetherTransfer entries' ZetherMulti", () => {
  const t = TYPED_OPS.UAZetherTransfer;
  assert.equal(encodeType(TYPES, "ZetherMulti"), encodeType(t.types, "ZetherMulti"));
  const one = (n) => `${n}(${TYPES[n].map((f) => `${f.type} ${f.name}`).join(",")})`;
  assert.ok(t.typeString.endsWith(one("G1") + one("ZetherLeg") + one("ZetherMulti")));
});

test("ctx is the statement digest mod r; one row's digest is above r", () => {
  let above = 0;
  for (const r of file.rows.filter((x) => x.ctx !== undefined)) {
    assert.equal(r.ctx, ctxOf(r.statementDigest));
    assert.ok(BigInt(r.ctx) < R);
    if (BigInt(r.statementDigest) >= R) above++;
  }
  assert.ok(above > 0);
});

test("the auditor link hash is zero when off, whatever the link holds", () => {
  const P = {
    x0: "0x" + "11".repeat(32),
    x1: "0x" + "22".repeat(32),
    y0: "0x" + "33".repeat(32),
    y1: "0x" + "44".repeat(32),
  };
  assert.equal(auditorLinkHash({ cA: P, dA: P, cCp: P }, false), "0x" + "00".repeat(32));
  assert.notEqual(auditorLinkHash({ cA: P, dA: P, cCp: P }, true), "0x" + "00".repeat(32));
});
