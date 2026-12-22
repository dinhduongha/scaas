// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool's signed structs in clientkeys (pqz-pool L3 Task 11; PQP-0109, PQP-0112): each pool set's typed-signer.json
// against the rows it names: the digest rebuilt from the source's named fields, the hashStruct under that digest, the
// purpose tag of its preimage (the token's `PURPOSE_PQZ_POOL`) and what each form of signer signs. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { poolTypedDigest } from "../src/pqz-pool.js";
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

test("each signed struct's row, from the source it names", () => {
  for (const set of SETS) {
    const f = read(set, "typed-signer.json");
    assert.equal(f.set, set);
    assert.deepEqual(
      f.poolSigned.map((r) => r.struct),
      ["PqzPoolPublicDeposit", "PqzPoolRagequitAuth", "PqzPoolAspRoot"],
    );
    for (const r of f.poolSigned) {
      const at = `${set} ${r.struct}`;
      const src = read(set, r.source.file).signed[r.source.index];
      assert.equal(src.struct, r.struct, at);
      const { digest } = poolTypedDigest(src.struct, src.domain, src.value);
      assert.equal(digest, src.digest, at);
      const whole = concatBytes(Uint8Array.of(0x19, 0x01), separator(src.domain), fromHex(r.hashStruct));
      assert.equal(hex(keccak_256(whole)), digest, `${at}: hashStruct`);
      assert.equal(r.purposeTag, hex(keccak_256(utf8("scaas.ua.purpose.pqz-pool.v1"))), at);
      assert.deepEqual(
        r.signs.map((s) => [s.form, s.kind]),
        [
          ["uaMessage", 0x0131],
          ["uaMessage", 0x0120],
        ],
      );
      for (const s of r.signs) assert.equal(s.message, hex(uaMessage(s.kind, fromHex(r.purposeTag), fromHex(digest))));
    }
  }
});

test("the pool's purpose is none of the generic list's", () => {
  const tag = read(SETS[1], "typed-signer.json").poolSigned[0].purposeTag;
  assert.ok(PURPOSES.length > 0);
  for (const p of PURPOSES) assert.notEqual(hex(purposeTag(p)), tag, p);
});
