// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool's signed structs in clientkeys (pqz-pool L3 Task 11; PQP-0109, PQP-0112): each pool set's typed-signer.json
// recomputed value by value (hashStruct, digest, the purpose tag of the token's `PURPOSE_PQZ_POOL`, what each form of signer
// signs) and held to the pqz-pool L0 rows; the structs, forms and kinds pinned. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { ctxOf, poolTypedDigest } from "../src/pqz-pool.js";
import { uaMessage, purposeTag, PURPOSES } from "../src/ua.js";
import { concatBytes, fromHex, hex } from "../src/bytes.js";

const VEC = new URL("../../../smartcontracts/vectors/pqz-pool/", import.meta.url);
const read = (set, f) => JSON.parse(readFileSync(new URL(`${set}/${f}`, VEC), "utf8"));
const SETS = ["n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384"];
const utf8 = (s) => new TextEncoder().encode(s);
/// the domain separator, by hand: `EIP712Domain(name, version, chainId, verifyingContract, salt)`
const separator = ({ contract, chainId, chainUid }) =>
  keccak_256(
    concatBytes(
      keccak_256(
        utf8("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"),
      ),
      keccak_256(utf8("SCaaS PqzToken")),
      keccak_256(utf8("1")),
      fromHex(BigInt(chainId).toString(16).padStart(64, "0")),
      new Uint8Array(12),
      fromHex(contract),
      fromHex(chainUid),
    ),
  );

test("each signed struct's row, every value recomputed", () => {
  for (const set of SETS) {
    const f = read(set, "typed-signer.json");
    assert.equal(f.set, set);
    assert.deepEqual(
      f.poolSigned.map((r) => r.struct),
      ["PqzPoolPublicDeposit", "PqzPoolRagequitAuth", "PqzPoolAspRoot"],
    );
    const l0 = ["typed.json", "auth.json"].flatMap((x) => read(set, x).signed);
    for (const r of f.poolSigned) {
      const at = `${set} ${r.struct}`;
      const src = l0.find((x) => x.struct === r.struct);
      assert.deepEqual([r.domain, r.value, r.digest], [src.domain, src.value, src.digest], `${at}: the L0 row`);
      assert.equal(r.hashStruct, ctxOf(r.struct, r.value), `${at}: hashStruct`);
      assert.equal(r.digest, poolTypedDigest(r.struct, r.domain, r.value).digest, `${at}: digest`);
      const whole = concatBytes(Uint8Array.of(0x19, 0x01), separator(r.domain), fromHex(r.hashStruct));
      assert.equal(hex(keccak_256(whole)), r.digest, `${at}: the digest is hashStruct's under the domain`);
      assert.equal(r.purpose, "scaas.ua.purpose.pqz-pool.v1", at);
      assert.equal(r.purposeTag, hex(keccak_256(utf8(r.purpose))), at);
      assert.deepEqual(
        r.signs,
        [0x0131, 0x0120].map((kind) => ({
          form: "uaMessage",
          kind,
          message: hex(uaMessage(kind, fromHex(r.purposeTag), fromHex(r.digest))),
        })),
        `${at}: what each form signs`,
      );
    }
  }
});

test("the pool's purpose is none of the generic list's", () => {
  const tag = read(SETS[1], "typed-signer.json").poolSigned[0].purposeTag;
  assert.ok(PURPOSES.length > 0);
  for (const p of PURPOSES) assert.notEqual(hex(purposeTag(p)), tag, p);
});
