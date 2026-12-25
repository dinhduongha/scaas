// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Generates smartcontracts/vectors/ua/payment_request.json (ZAP-0054 / PQP-0080, plan 2026-12-05-pqz-anonymity-l2 Task 25b):
// `UAPaymentRequestRecord`'s type string and typehash, and per family 1 and 2 two records, `kemPkHash` zero then set (Task
// 25d; every other field non-zero), each with its `hashStruct`, its digest under the registry's portable domain, the
// `uaMessage` a secp256k1 (0x0108) UA signs and that signature. The test key is `keccak256(SIGNER_LABEL) mod n`, a public
// label (forge derives the same key); the chain word is structures.json context A's (the forge registry's). Review C-1: per
// family the payment KEM record (`UAPaymentKemRecord`) signed by the same key, and a registration of that key with one
// entry. Review Codex F-1: an ML-DSA-65 (0x0131) registration
// with family 2's entry, the key `pqKeygen(keccak256(MLDSA_LABEL ‖ "/0") ‖ keccak256(MLDSA_LABEL ‖ "/1"), "mldsa65", 0, 0)`,
// deterministic signatures (the node's check before cache parts). `--check` compares instead of writing.
//   node scripts/ua-payment-vectors.mjs [--check] [outDir]
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { keccak_256, utf8ToBytes, hex, fromHex, concatBytes } from "../src/bytes.js";
import { pqKeygen, signUA } from "../src/pq.js";
import { deriveUA, kemKeyOf, uaSig, uaMessage, POP_V2_TAG, registrationAttrsDigest } from "../src/ua.js";
import {
  PAYMENT_REQUEST_TYPE,
  PAYMENT_REQUEST_TYPEHASH,
  PAYMENT_KEM_RECORD_TYPE,
  PAYMENT_KEM_RECORD_TYPEHASH,
  paymentKemRecordHash,
  paymentKemRecordDigest,
  paymentKemRecordMessage,
  PURPOSE_PAYMENT_KEM,
  paymentRequestHash,
  paymentRequestDigest,
  paymentRequestMessage,
} from "../src/payment-request.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { be, secpSign, SECP_N } from "./ua-signers.mjs";

const VEC = fileURLToPath(new URL("../../../smartcontracts/vectors/ua/", import.meta.url));
export const SIGNER_LABEL = "scaas.vectors.payment-request.signer";
export const MLDSA_LABEL = "scaas.vectors.payment-request.mldsa65";

export function paymentRows() {
  const chainUid = JSON.parse(readFileSync(join(VEC, "structures.json"))).contexts.A.chainUid;
  const kind = 0x0108; // secp256k1: ECDSA over the 32-byte ua_msg, r ‖ s ‖ v, low-s
  const sk = BigInt(hex(keccak_256(utf8ToBytes(SIGNER_LABEL)))) % SECP_N;
  const keyData = secp256k1.getPublicKey(be(sk, 32), false).subarray(1);
  const ua = hex(deriveUA(kind, keyData));
  // review C-1: the payment KEM record of each family, a scheme-1 key of 1,601 B; family 1 at version 9 (the requests'
  // kemVersion), family 2 at 2^40 + 9 (a version wider than 32 bits: a reader that narrows it differs)
  const kemRecords = [1, 2].map((family) => {
    // admissible (CTR-UA-0079): each coefficient below 2,048, pk_X below 2^254
    const mask = (i) => (i > 1536 ? (i === 1600 ? 0x3f : 0xff) : [0xff, 0xf7, 0x7f][(i - 1) % 3]);
    const kemPk = hex(Uint8Array.from({ length: 1601 }, (_, i) => (i === 0 ? 1 : (i * 13 + family * 5) & mask(i))));
    const record = { ua, family, version: family === 1 ? 9 : 2 ** 40 + 9, kemPk };
    const message = paymentKemRecordMessage(kind, record);
    return {
      record,
      hashStruct: hex(paymentKemRecordHash(record)),
      digest: hex(paymentKemRecordDigest(record)),
      message: hex(message),
      signature: hex(secpSign(sk, message)),
    };
  });
  // per family two requests (Task 25d): `kemPkHash` zero at seq 3, version 9; then set at seq 4 to the hash of the
  // family's kemRecords key, at that record's version
  const rows = [1, 2].flatMap((family) => {
    const aK = hex(Uint8Array.from({ length: family === 1 ? 32 : 64 }, (_, i) => (i * 7 + family) & 0xff || 1));
    const kr = kemRecords[family - 1].record;
    return [
      { seq: 3, kemVersion: 9, kemPkHash: hex(new Uint8Array(32)) },
      { seq: 4, kemVersion: kr.version, kemPkHash: hex(keccak_256(fromHex(kr.kemPk))) },
    ].map(({ seq, kemVersion, kemPkHash }) => {
      const record = {
        ua,
        family,
        chainUid,
        token: "0x00000000000000000000000000000000000070cE",
        seq,
        kemVersion,
        kemPkHash,
        k: 5,
        aK,
      };
      const message = paymentRequestMessage(kind, record);
      return {
        record,
        hashStruct: hex(paymentRequestHash(record)),
        digest: hex(paymentRequestDigest(record)),
        message: hex(message),
        signature: hex(secpSign(sk, message)),
      };
    });
  });
  // a registration of the signer with one entry (family 1's record): the entries sit outside the PoP, so `pop` is the
  // registration's without attributes; `register(kind, keyData, attrs, pop, pqzPop)`'s named arguments
  const attrs = {
    pqzKey: "0x",
    pqzPopHash: hex(new Uint8Array(32)),
    kem: kemKeyOf("0x"),
    kemPkHash: hex(new Uint8Array(32)),
  };
  const pop = secpSign(sk, uaMessage(kind, POP_V2_TAG, registrationAttrsDigest(kind, { ua, keyData, attrs })));
  const e = kemRecords[0];
  const registration = {
    kind,
    keyData: hex(keyData),
    attrs: {
      ...attrs,
      paymentKems: [
        {
          family: e.record.family,
          version: String(e.record.version),
          kem: kemKeyOf(e.record.kemPk),
          sig: uaSig({ signature: e.signature }),
        },
      ],
    },
    pop: hex(pop),
    pqzPop: "0x",
  };
  // review Codex F-1: an ML-DSA-65 registration with family 2's entry (both signatures deterministic)
  const seed = concatBytes(keccak_256(utf8ToBytes(`${MLDSA_LABEL}/0`)), keccak_256(utf8ToBytes(`${MLDSA_LABEL}/1`)));
  const ml = pqKeygen(seed, "mldsa65", 0, 0);
  const mlKind = 0x0131;
  const mlUa = hex(deriveUA(mlKind, ml.publicKey));
  const mlRecord = { ua: mlUa, family: 2, version: 0, kemPk: kemRecords[1].record.kemPk };
  const mlPop = signUA(
    "mldsa65",
    ml.secretKey,
    POP_V2_TAG,
    registrationAttrsDigest(mlKind, { ua: mlUa, keyData: ml.publicKey, attrs }),
    { extraEntropy: false },
  );
  const mlEntrySig = signUA("mldsa65", ml.secretKey, PURPOSE_PAYMENT_KEM, paymentKemRecordDigest(mlRecord), {
    extraEntropy: false,
  });
  const mldsaRegistration = {
    kind: mlKind,
    keyData: hex(ml.publicKey),
    ua: mlUa,
    attrs: {
      ...attrs,
      paymentKems: [{ family: 2, version: "0", kem: kemKeyOf(mlRecord.kemPk), sig: uaSig({ signature: mlEntrySig }) }],
    },
    pop: hex(mlPop),
    pqzPop: "0x",
    entryDigest: hex(paymentKemRecordDigest(mlRecord)),
  };
  return {
    note: "Generated by clients/clientkeys/scripts/ua-payment-vectors.mjs; never edit by hand. UNAUDITED.",
    type: PAYMENT_REQUEST_TYPE,
    typehash: hex(PAYMENT_REQUEST_TYPEHASH),
    purpose: hex(PURPOSE_PAYMENT_KEM),
    signer: { kind, label: SIGNER_LABEL, keyData: hex(keyData), ua },
    rows,
    kemRecordType: PAYMENT_KEM_RECORD_TYPE,
    kemRecordTypehash: hex(PAYMENT_KEM_RECORD_TYPEHASH),
    kemRecords,
    registration,
    mldsaRegistration,
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const check = args.includes("--check");
  const out = join(args.find((a) => a !== "--check") ?? VEC, "payment_request.json");
  const text = JSON.stringify(paymentRows(), null, 2) + "\n";
  if (check) {
    if (readFileSync(out, "utf8") !== text) throw new Error(`${out}: differs from the generator`);
    console.log(`${out}: ok`);
  } else {
    writeFileSync(out, text);
    console.log(`wrote ${out}`);
  }
}
