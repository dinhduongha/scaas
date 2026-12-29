// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool's signed structs in clientkeys (pqz-pool L3 Task 11; PQP-0109, PQP-0112): each pool set's typed-signer.json
// recomputed value by value (hashStruct, digest, the purpose tag of the token's `PURPOSE_PQZ_POOL`, what each form of signer
// signs) and held to the pqz-pool L0 rows; the structs, forms and kinds pinned. And the custody attestation's rows (Task 9;
// PQP-0112, controller calls 53 and 298): both structs' type strings, the attestation, role 1's deposit record with its
// payee terms, and the record attested, each hash recomputed. And the verifier request's rows (Task 21; PQP-0113, VS-0002,
// VS-0003): each `requestId`, `PqzVerifyRequest` and signed message recomputed, what moves the id, the refusals. UNAUDITED.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { keccak_256 } from "@noble/hashes/sha3.js";
import {
  ctxOf,
  poolTypedDigest,
  foldMemoHash,
  EMPTY_DELIVERY,
  POOL_SINK,
  pqzVerifyRequestId,
  pqzVerifyRequestAbi,
  pqzRequestRowAbi,
  pqzDirectCalldata,
  pqzPoolIntentId,
  PQZ_WIRE_STRUCTS,
  pqzVerifyRequestDigest,
} from "../src/pqz-pool.js";
import {
  uaMessage,
  uaAuthDigest,
  purposeTag,
  PURPOSES,
  deriveUA,
  portableDomainSeparator,
  msigStructure,
} from "../src/ua.js";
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

const VERIFY =
  "PqzVerifyRequest(bytes32 requestId,bytes32 statementHash,bytes32 proofHash,bytes32 verifier,bytes32 subject,uint32 pqzVerifierEpoch,uint64 verdictValidUntil,uint64 expiresAt)";
const VERIFY_ROWS = [
  ["complete/depositor", "poolNoteIn", "mtxPoolDepositComplete"],
  ["withdraw/relayer", "poolNoteOut", "mtxPoolWithdraw"],
  ["withdraw/recipient", "poolNoteOut", "mtxPoolWithdraw"],
  ["stepA/recipient", "poolNoteOut", "mtxPoolWithdrawStepA"],
  ["hidden/recipient", "poolNoteOut", "mtxPoolWithdrawHidden"],
  ["stepB/relayer", "poolNoteOut", "mtxPoolWithdrawStepB"],
  ["link/recipient", "poolNoteOut", "mtxPoolLink"],
  ["disclose/receiver", "disclose", "verifyTransferAmount"],
  ["disclose/auditor", "disclose", "verifyTransferAmount"],
];

test("the verifier request's rows, every value recomputed", () => {
  for (const set of SETS) {
    const f = read(set, "typed-signer.json");
    assert.deepEqual(f.verifyType, [
      { struct: "PqzVerifyRequest", typeString: VERIFY, typehash: hex(keccak_256(utf8(VERIFY))) },
    ]);
    assert.deepEqual(
      f.verifyRequests.map((r) => [r.name, r.class, r.request.op.entry]),
      VERIFY_ROWS,
    );
    for (const r of f.verifyRequests) {
      const at = `${set} ${r.name}`;
      const q = r.request;
      assert.equal(r.requestId, pqzVerifyRequestId(q), `${at}: requestId`);
      const [sh, ph] = [q.statement, q.proof].map((x) => hex(keccak_256(fromHex(x))));
      const { requestId, statementHash, proofHash, ...same } = r.value;
      assert.deepEqual([requestId, statementHash, proofHash], [r.requestId, sh, ph], at);
      for (const [k, v] of Object.entries(same)) assert.deepEqual(v, q[k], `${at}: ${k}`);
      const enc = concatBytes(
        keccak_256(utf8(VERIFY)),
        ...[requestId, sh, ph, q.verifier, q.subject].map(fromHex),
        ...[q.pqzVerifierEpoch, q.verdictValidUntil, q.expiresAt].map(word),
      );
      assert.equal(r.hashStruct, hex(keccak_256(enc)), `${at}: hashStruct`);
      const whole = concatBytes(Uint8Array.of(0x19, 0x01), separator(r.domain), fromHex(r.hashStruct));
      assert.equal(r.digest, hex(keccak_256(whole)), `${at}: digest`);
      assert.equal(r.purpose, "scaas.ua.purpose.pqz-verify-request.v1", at);
      const tag = keccak_256(utf8(r.purpose));
      assert.equal(r.purposeTag, hex(tag), at);
      if (r.name.endsWith("/relayer")) {
        const [{ form, kind, registry: g, message }, ...more] = r.signs;
        assert.deepEqual([form, kind, more.length], ["uaAuth", 1, 0], at);
        const d = { ...g, registry: fromHex(g.registry), chainUid: fromHex(g.chainUid) };
        assert.equal(message, hex(uaAuthDigest(d, fromHex(q.subject), tag, fromHex(r.digest))), `${at}: UAAuth`);
        const { b, w } = q.op.args;
        assert.equal(q.subject, `0x${"00".repeat(12)}${(b ?? w).relayer.slice(2)}`, `${at}: the relayer's native id`);
      } else {
        const ua = [0x0131, 0x0120].map((kind) => ({
          form: "uaMessage",
          kind,
          message: hex(uaMessage(kind, tag, fromHex(r.digest))),
        }));
        assert.deepEqual(r.signs, ua, `${at}: what each form signs`);
      }
    }
  }
});

test("requestId covers every bound field and no authentication field; the refusals", () => {
  for (const set of SETS) {
    const f = read(set, "typed-signer.json");
    const base = f.verifyRequests[0];
    assert.deepEqual(
      f.verifyIds.map((x) => x.field).sort(),
      ["requestSig", ...Object.keys(base.request).filter((k) => k !== "v")].sort(),
      `${set}: every field but v once`,
    );
    for (const x of f.verifyIds) {
      assert.equal(x.requestId, pqzVerifyRequestId({ ...base.request, [x.field]: x.value }), x.field);
      assert.equal(x.requestId === base.requestId, x.field === "requestSig", `${set}: ${x.field}`);
    }
    assert.equal(new Set(f.verifyIds.map((x) => x.requestId)).size, f.verifyIds.length);
    assert.deepEqual(
      f.verifyRefusals.map((r) => [r.name, r.error]),
      [
        ["request/exact", undefined],
        ["requestId/other", "Argument"],
        ["class/other", "Argument"],
      ],
    );
    for (const r of f.verifyRefusals) {
      const run = () =>
        pqzVerifyRequestDigest(base.domain, { cls: r.class, requestId: r.requestId, request: base.request });
      if (r.error) {
        assert.throws(run, { code: r.error }, r.name);
        assert.ok(f.verifyRefusals.find((t) => t.name === r.twin).accept, r.name);
      } else assert.equal(run().digest, r.digest, r.name);
    }
  }
  const { request } = read(SETS[1], "typed-signer.json").verifyRequests[0];
  const refused = { code: "Argument" };
  assert.throws(() => pqzVerifyRequestId({ ...request, note: "0x" }), refused, "an unknown field");
  assert.throws(() => pqzVerifyRequestId({ ...request, v: 2 }), refused, "another version");
  const op = { ...request.op, binding: `0x${"00".repeat(32)}` };
  assert.throws(() => pqzVerifyRequestId({ ...request, op }), refused, "a field the entry does not name");
  assert.throws(() => pqzVerifyRequestId({ ...request, op: { ...op, entry: "mtxPoolRagequit" } }), refused);
});

/// VS-0007: an authentication with nothing in it is refused whatever its spelling, as ua-rs refuses it on the encoded tuple.
test("an empty authentication is refused in any key order", () => {
  for (const { name, auth, request } of read(SETS[1], "typed-signer.json").verifyWire)
    for (const none of [
      { keyData: "0x", signature: "0x", members: [] },
      { members: [], signature: "0x", keyData: "0x" },
    ])
      assert.throws(() => pqzVerifyRequestAbi({ ...request, [auth]: none }), { code: "Argument" }, name);
});

/// VS-0005: 16 slots at each level; VS-0007: every integer within its declared type.
test("a request over a slot bound or an integer's type is refused", () => {
  const refused = { code: "Argument" };
  const by = Object.fromEntries(read(SETS[1], "typed-signer.json").verifyWire.map((r) => [r.name, r]));
  const { auth, request } = by.mtxPoolDepositComplete;
  const inner = { index: 1, sig: "0x01" };
  const slot = { index: 1, members: [], sig: "0x01" };
  const signed = (members) => ({ ...request, [auth]: { ...request[auth], members } });
  for (const [n, call] of [
    [16, assert.doesNotThrow],
    [17, (f, what) => assert.throws(f, refused, what)],
  ]) {
    call(() => pqzVerifyRequestAbi(signed(Array(n).fill(slot))), `${n} slots`);
    call(() => pqzVerifyRequestAbi(signed([{ ...slot, members: Array(n).fill(inner) }])), `${n} inner slots`);
  }
  const exit = by.mtxPoolRagequit.request;
  const payout = (v) => ({
    ...exit,
    op: { ...exit.op, args: { ...exit.op.args, r: { ...exit.op.args.r, payout: v } } },
  });
  for (const [bits, at] of [
    [8, payout],
    [32, (v) => ({ ...exit, pqzVerifierEpoch: v })],
    [64, (v) => ({ ...exit, expiresAt: v })],
    [256, (v) => ({ ...exit, chainId: v })],
  ]) {
    const top = 2n ** BigInt(bits);
    assert.doesNotThrow(() => pqzVerifyRequestId(at((top - 1n).toString())), `uint${bits}: its largest`);
    for (const v of [top.toString(), "-1", "", " 1"])
      assert.throws(() => pqzVerifyRequestId(at(v)), refused, `uint${bits}: ${v}`);
  }
});

const WIRE = [
  ...["Single", "SingleCompact", "", "Compact"].map((x) => [`mtxConfidentialTransfer${x}`, "pqzAuth"]),
  ["mtxConfidentialPayWithTax", "pqzAuth"],
  ["mtxUnshield", "pqzAuth"],
  ["mtxUnshieldUnwrap", "pqzAuth"],
  ["mtxPoolDepositHidden", "pqzAuth"],
  ["mtxPoolRagequit", "poolAuth"],
  ...[
    "mtxPoolDepositComplete",
    "mtxPoolWithdraw",
    "mtxPoolWithdrawStepA",
    "mtxPoolWithdrawHidden",
    "mtxPoolWithdrawStepB",
    "mtxPoolLink",
    "mtxPoolPayWithTax",
    "verifyTransferAmount",
    "mtxPoolDepositComplete/msig",
  ].map((x) => [x, "requestSig"]),
];

test("requestId and the ABI form of every entry", () => {
  const refused = { code: "Argument" };
  for (const set of SETS) {
    const f = read(set, "typed-signer.json");
    assert.deepEqual(
      f.verifyWire.map((r) => [r.name, r.auth]),
      WIRE,
    );
    for (const { name, auth, request, requestId, abiBytes, abiKeccak256 } of f.verifyWire) {
      const at = `${set} ${name}`;
      const abi = pqzVerifyRequestAbi(request);
      assert.deepEqual([abi.length, hex(keccak_256(abi))], [abiBytes, abiKeccak256], at);
      const { [auth]: sig, ...bare } = request;
      assert.equal(requestId, pqzVerifyRequestId(request), at);
      assert.equal(requestId, pqzVerifyRequestId(bare), `${at}: no authentication in the id`);
      // the form without its signature is the id's preimage: the two differ in the authentication's tail alone
      assert.notEqual(abiKeccak256, requestId, at);
      const other = auth === "poolAuth" ? "pqzAuth" : "poolAuth";
      for (const x of [bare, { ...bare, [other]: sig }, { ...request, [other]: sig }])
        assert.throws(() => pqzVerifyRequestAbi(x), refused, at);
      for (const k of Object.keys(request.op)) {
        const { [k]: _, ...op } = request.op;
        assert.throws(() => pqzVerifyRequestId({ ...request, op }), refused, `${at}: no ${k}`);
      }
      if (auth !== "requestSig") {
        const { chainId, token } = request;
        const domain = { chainId, contract: token, chainUid: `0x${"11".repeat(32)}` };
        for (const cls of [undefined, "poolNoteIn", "poolNoteOut", "disclose"])
          assert.throws(() => pqzVerifyRequestDigest(domain, { cls, requestId, request }), refused, `${at} as ${cls}`);
      }
    }
  }
});

/// VS-0032: a store's row in ABI, with a signed form and without; nothing in it but the request's own copies and an own signature.
test("a store's row in ABI is the kept bytes, and a row that is not canonical is refused", () => {
  const refused = { code: "Argument" };
  for (const set of SETS) {
    const rows = read(set, "typed-signer.json").verifyStoreRows;
    assert.deepEqual(
      rows.map((r) => [r.name, "signedForm" in r.row]),
      [
        ["mtxPoolDepositHidden", true],
        ["mtxPoolDepositComplete", false],
      ],
    );
    for (const { name, row, abiBytes, abiKeccak256 } of rows) {
      const abi = pqzRequestRowAbi(row);
      assert.deepEqual([abi.length, hex(keccak_256(abi))], [abiBytes, abiKeccak256], `${set} ${name}`);
    }
    const [{ row }, { row: other }] = rows;
    const empty = { keyData: "0x", signature: "0x", members: [] };
    for (const x of [
      { ...row, v: 2 },
      { ...row, verifier: `0x${"77".repeat(32)}` },
      { ...row, expiresAt: "1" },
      { ...row, more: 1 },
      { ...row, signedForm: { ...row.signedForm, auth: empty } },
      { ...row, signedForm: { envelope: row.signedForm.envelope } },
      { ...other, signedForm: row.signedForm },
    ])
      assert.throws(() => pqzRequestRowAbi(x), refused);
  }
});

/// VS-0001, VS-0007, VS-0032: a direct call and a store row are of a whole request in its own form; each row one change of an accepted one.
test("the direct calls and store rows that are refused", () => {
  const changed = (x, [k, ...path], row) => {
    if (path.length) return { ...x, [k]: changed(x[k], path, row) };
    const { [k]: _, ...rest } = x;
    return Object.hasOwn(row, "value") ? { ...rest, [k]: row.value } : rest;
  };
  for (const set of SETS) {
    const f = read(set, "typed-signer.json");
    const { row } = f.verifyStoreRows[0];
    const op = { ...row.request.op, binding: `0x${"00".repeat(32)}` };
    const of = {
      call: [{ ...row.request, op }, (x) => pqzDirectCalldata(x, f.verifyVerdict)],
      row: [row, pqzRequestRowAbi],
    };
    assert.equal(f.verifyFormRefusals.length, 6);
    for (const r of f.verifyFormRefusals) {
      const [x, run] = of[r.of];
      run(x);
      assert.throws(() => run(changed(x, r.path, r)), { code: r.error }, `${set}: ${r.name}`);
    }
  }
});

/// VS-0007's Change of 2026-12-26: a payment's auditor is in its `<Args>`; the rows ua-rs and the service read too.
const PAYMENTS = JSON.parse(readFileSync(new URL("../pqz/verify_request.json", VEC), "utf8")).payments;
const AUDITOR = { auditorUA: `0x${"5a".repeat(32)}`, auditorKeyVersion: "3", auditorCheck: 1 };
test("payment_request_rows_agree", () => {
  assert.deepEqual(
    PAYMENTS.map((r) => r.op),
    [1, 7, 16],
  );
  for (const { op, request, requestId, abi } of PAYMENTS) {
    assert.equal(hex(pqzVerifyRequestAbi(request)), abi, `op ${op}`);
    assert.equal(pqzVerifyRequestId(request), requestId, `op ${op}`);
  }
});
test("request_id_moves_with_each_auditor_field", () => {
  for (const { op, request, requestId, abi } of PAYMENTS)
    for (const [k, v] of Object.entries(AUDITOR)) {
      const x = { ...request, op: { ...request.op, [k]: v } };
      assert.notEqual(pqzVerifyRequestId(x), requestId, `op ${op}: ${k}`);
      assert.notEqual(hex(pqzVerifyRequestAbi(x)), abi, `op ${op}: ${k}`);
    }
});
test("payment_without_an_auditor_field_is_bad_request", () => {
  const refused = { code: "Argument" };
  for (const { request } of PAYMENTS) {
    for (const k of Object.keys(AUDITOR)) {
      const { [k]: _, ...op } = request.op;
      assert.throws(() => pqzVerifyRequestId({ ...request, op }), refused, k);
    }
    for (const [k, v] of [
      ["auditorCheck", 3],
      ["auditorCheck", "1"],
      ["auditorKeyVersion", 3],
    ])
      assert.throws(() => pqzVerifyRequestId({ ...request, op: { ...request.op, [k]: v } }), refused, `${k} ${v}`);
  }
});
/// VS-0005: the version tag of an `msig` and of a member `msig` is at most 8 bytes, in a request and in a row's signed form; a single
/// key's signature has no such bound.
test("a version tag over 8 bytes is in no request", () => {
  const f = read(SETS[1], "typed-signer.json");
  const long = (sig, member) => {
    const s = structuredClone(sig);
    const at = member ? s.members.find((m) => m.members.length) : s;
    const k = member ? "sig" : "signature";
    at[k] = `0x${"00".repeat(8)}01`;
    return s;
  };
  const { request } = f.verifyWire.find((r) => r.name === "mtxPoolDepositComplete/msig");
  pqzVerifyRequestAbi(request);
  const { row } = f.verifyStoreRows.find((r) => r.row.signedForm);
  pqzRequestRowAbi(row);
  for (const member of [false, true]) {
    const requestSig = long(request.requestSig, member);
    assert.throws(() => pqzVerifyRequestAbi({ ...request, requestSig }), { code: "Argument" }, `request ${member}`);
    const signedForm = { ...row.signedForm, auth: long(row.signedForm.auth, member) };
    assert.throws(() => pqzRequestRowAbi({ ...row, signedForm }), { code: "Argument" }, `row ${member}`);
  }
});
test("auditor_field_on_another_entry_is_bad_request", () => {
  for (const { name, request } of read(SETS[1], "typed-signer.json").verifyWire) {
    if ("auditorUA" in request.op) continue;
    for (const [k, v] of Object.entries(AUDITOR))
      assert.throws(
        () => pqzVerifyRequestId({ ...request, op: { ...request.op, [k]: v } }),
        { code: "Argument" },
        name,
      );
  }
});

/// CTR-PQZ-0028: each entry's direct call; its selector is of the parameters the token's own interface declares.
test("a request's direct call is the entry's own parameters with the verdict last", () => {
  const evm = new URL("../../../smartcontracts/evm/src/pqz/", import.meta.url);
  const sol = ["IPqzToken.sol", "IPqzTaxedPayment.sol", "pool/IPqzPool.sol", "pool/IPqzPoolTax.sol"]
    .map((f) => readFileSync(new URL(f, evm), "utf8"))
    .join("\n");
  const abi = (t) => (PQZ_WIRE_STRUCTS[t] ? `(${PQZ_WIRE_STRUCTS[t].map((f) => abiOf(f.type))})` : t);
  const abiOf = (t) => (t.endsWith("[]") ? `${abi(t.slice(0, -2))}[]` : abi(t));
  const declared = (name) => {
    const forms = [...sol.matchAll(new RegExp(`function ${name}\\(([^)]*)\\)`, "g"))].map((m) =>
      m[1].split(",").map((p) => abiOf(p.trim().split(/\s+/)[0].split(".").pop())),
    );
    assert.equal(forms.length, 1, name);
    return hex(keccak_256(utf8(`${name}(${forms[0]})`)).slice(0, 4));
  };
  const direct = (r) => ("binding" in r.op ? { ...r, op: { ...r.op, binding: `0x${"00".repeat(32)}` } } : r);
  for (const set of SETS) {
    const f = read(set, "typed-signer.json");
    const wire = Object.fromEntries(f.verifyWire.map((r) => [r.name, r.request]));
    assert.equal(f.verifyCalls.length, 17);
    let ids = 0;
    for (const { name, selector, callBytes, callKeccak256, chainUid, intentId } of f.verifyCalls) {
      const call = pqzDirectCalldata(direct(wire[name]), f.verifyVerdict);
      assert.deepEqual(
        [hex(call.slice(0, 4)), call.length, hex(keccak_256(call))],
        [selector, callBytes, callKeccak256],
      );
      assert.equal(selector, declared(name.split("/")[0]), name);
      if ("binding" in wire[name].op)
        assert.throws(() => pqzDirectCalldata(wire[name], f.verifyVerdict), { code: "Argument" }, `${name}: signed`);
      const { sig: _, ...unsigned } = f.verifyVerdict;
      assert.throws(() => pqzDirectCalldata(direct(wire[name]), unsigned), { code: "Argument" }, name);
      // PQP-0129: an entry nobody signs has the id of its call, another chain, token or proof another one
      const q = direct(wire[name]);
      if (!("requestSig" in q)) {
        assert.equal(intentId, undefined, name);
        assert.throws(() => pqzPoolIntentId(`0x${"07".repeat(32)}`, q), { code: "Argument" }, name);
        continue;
      }
      ids += 1;
      assert.equal(pqzPoolIntentId(chainUid, q), intentId, name);
      for (const [c, r] of [
        [`0x${"08".repeat(32)}`, q],
        [chainUid, { ...q, token: `0x${"22".repeat(20)}` }],
        [chainUid, { ...q, proof: `${q.proof}00` }],
      ])
        assert.notEqual(pqzPoolIntentId(c, r), intentId, name);
    }
    assert.equal(ids, 8);
    assert.throws(() => pqzDirectCalldata(wire.verifyTransferAmount, f.verifyVerdict), { code: "Argument" });
  }
});
