// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool's signed structs in clientkeys (pqz-pool L3 Task 11; PQP-0109, PQP-0112): each pool set's typed-signer.json
// recomputed value by value (hashStruct, digest, the purpose tag of the token's `PURPOSE_PQZ_POOL`, what each form of signer
// signs) and held to the pqz-pool L0 rows; the structs, forms and kinds pinned. And the custody attestation's rows (Task 9;
// PQP-0112, controller calls 53 and 298): both structs' type strings, the attestation, role 1's deposit record with its
// payee terms, and the record attested, each hash recomputed. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { ctxOf, poolTypedDigest, foldMemoHash, EMPTY_DELIVERY, POOL_SINK } from "../src/pqz-pool.js";
import { uaMessage, purposeTag, PURPOSES, deriveUA, portableDomainSeparator, msigStructure } from "../src/ua.js";
import { OP_BUILDERS, hashStruct, hashTypedData } from "../src/evm.js";
import { paymentKemRecordHash, paymentRequestHash } from "../src/payment-request.js";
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

const CUSTODY = "PqzPoolCustody(bytes32 msig,bytes32 member,uint8 role,bytes32 recordDigest)";
const DEPOSIT =
  "PqzPoolCustodyDeposit(bytes32 depositDigest,bytes32 recipient,uint64 kemVersion,bytes32 kemPkHash,uint32 k,bytes aK)";
const RECORDS = ["public/self", "public/X", "hidden/self", "hidden/X", "kem", "request", "request/zero"];
const STRUCTS = {
  public: "PqzPoolPublicDeposit",
  hidden: "PqzAuth",
  kem: "UAPaymentKemRecord",
  request: "UAPaymentRequestRecord",
};
const ROLES = { public: 1, hidden: 1, kem: 2, request: 3 };
const ZERO = `0x${"00".repeat(32)}`;
const word = (n) => fromHex(BigInt(n).toString(16).padStart(64, "0"));
const portable = (hs) =>
  hex(keccak_256(concatBytes(Uint8Array.of(0x19, 0x01), portableDomainSeparator(), fromHex(hs))));

test("the custody rows, every value recomputed", () => {
  for (const set of SETS) {
    const f = read(set, "typed-signer.json");
    assert.deepEqual(
      f.custodyTypes,
      [CUSTODY, DEPOSIT].map((typeString) => ({
        struct: typeString.split("(")[0],
        typeString,
        typehash: hex(keccak_256(utf8(typeString))),
      })),
    );
    const { id, first, members } = f.custodyMsig;
    assert.equal(id, hex(deriveUA(0x0120, fromHex(first))));
    assert.deepEqual(
      msigStructure(first).members.map((m) => m.id),
      members.map((m) => m.id).sort(),
    );
    assert.deepEqual(
      f.custody.map((r) => r.name),
      ["A", "B"].flatMap((m) => RECORDS.map((r) => `${m}/${r}`)),
    );
    const X = read(set, "requests.json").requests.find((r) => r.name === "genuine/note-only");
    for (const r of f.custody) {
      const at = `${set} ${r.name}`;
      const [who, what, sub] = r.name.split("/");
      const { record } = r;
      const m = members.find((x) => x.name === who);
      // the attestation
      const v = r.value;
      assert.deepEqual([r.struct, v.msig, v.member, v.role], ["PqzPoolCustody", id, m.id, ROLES[what]], at);
      assert.deepEqual(r.domain, { name: "SCaaS UA Portable", version: "1" }, at);
      const typehash = keccak_256(utf8(CUSTODY));
      const enc = concatBytes(typehash, fromHex(v.msig), fromHex(v.member), word(v.role), fromHex(v.recordDigest));
      assert.equal(r.hashStruct, hex(keccak_256(enc)), `${at}: hashStruct`);
      assert.equal(r.digest, portable(r.hashStruct), `${at}: digest`);
      assert.equal(r.purpose, "scaas.ua.purpose.pqz-pool.v1", at);
      assert.equal(r.purposeTag, hex(keccak_256(utf8(r.purpose))), at);
      const native = { form: "typedDigest", kind: 0x0001, message: r.digest };
      const ua = {
        form: "uaMessage",
        kind: 0x0131,
        message: hex(uaMessage(0x0131, fromHex(r.purposeTag), fromHex(r.digest))),
      };
      assert.deepEqual(r.signs, [who === "A" ? native : ua], `${at}: what the member signs`);
      // the record attested
      assert.equal(record.struct, STRUCTS[what], at);
      if (v.role !== 1) {
        assert.deepEqual(record.domain, r.domain, at);
        const hash = v.role === 2 ? paymentKemRecordHash : paymentRequestHash;
        assert.equal(record.hashStruct, hex(hash(record.value)), at);
        assert.equal(record.digest, portable(record.hashStruct), at);
        assert.equal(v.recordDigest, record.digest, at);
        const kem = f.custody.find((x) => x.name === `${who}/kem`).record.value.kemPk;
        if (v.role === 3)
          assert.equal(record.value.kemPkHash, sub === "zero" ? ZERO : hex(keccak_256(fromHex(kem))), at);
        continue;
      }
      if (what === "public") {
        assert.equal(record.hashStruct, ctxOf(record.struct, record.value), at);
        assert.equal(record.digest, poolTypedDigest(record.struct, record.domain, record.value).digest, at);
        assert.equal(record.value.depositor, id, at);
      } else {
        const td = OP_BUILDERS.pqzAuthTypedData({ name: "SCaaS PqzToken", ...record.domain, message: record.value });
        assert.equal(record.hashStruct, hex(hashStruct(td.types, record.struct, td.message)), at);
        assert.equal(record.digest, hex(hashTypedData(td)), at);
        assert.deepEqual([record.value.from, record.value.to], [id, POOL_SINK], at);
        const { opMemoHash, commitment, delivery } = record;
        assert.equal(record.value.memoHash, foldMemoHash(opMemoHash, commitment, delivery), `${at}: the fold`);
      }
      const sent = record.delivery ?? record.value.delivery;
      const terms = record.payee ?? { recipient: ZERO, kemVersion: 0, kemPkHash: ZERO, k: 0, aK: "0x" };
      if (sub === "self") {
        assert.deepEqual([record.payee, record.creator, sent], [null, false, { ...EMPTY_DELIVERY }], at);
      } else {
        const q = X.fields;
        assert.deepEqual(
          [terms.recipient, terms.kemVersion, terms.kemPkHash, terms.k, terms.aK, record.creator],
          [q.recipient, Number(q.kemVersion), q.kemPkHash, Number(q.k), q.aK, true],
          at,
        );
      }
      const d = record.deposit;
      assert.equal(d.struct, "PqzPoolCustodyDeposit", at);
      assert.deepEqual(d.value, { depositDigest: record.digest, ...terms }, at);
      const denc = concatBytes(
        keccak_256(utf8(DEPOSIT)),
        fromHex(record.digest),
        fromHex(terms.recipient),
        word(terms.kemVersion),
        fromHex(terms.kemPkHash),
        word(terms.k),
        keccak_256(fromHex(terms.aK)),
      );
      assert.equal(d.hashStruct, hex(keccak_256(denc)), `${at}: the deposit record`);
      assert.equal(v.recordDigest, d.hashStruct, `${at}: role 1 attests the deposit record`);
    }
  }
});
