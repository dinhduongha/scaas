// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Generates smartcontracts/vectors/qr/ (CLI-QR-0008, the QR spec's §10) for the `pay-request`, from the JS reference src/qr.js:
// chain_keys.json, the chain-key table every reader loads; pay_request.json, the requests on each path, unsigned and signed;
// negative.json, one change of a good row each, with the refusal's name. Never edit the files by hand. UNAUDITED.
//   node scripts/qr-vectors.mjs [--check]
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { keccak_256, concatBytes, fromHex, hex, utf8ToBytes } from "../src/bytes.js";
import { metaPayId } from "../src/evm.js";
import * as ua from "../src/ua.js";
import * as qr from "../src/qr.js";
import { SCHEMES, kemPublicKey, pqKey, pqSignMsg, pqzKeyOf, schemeSecret, be } from "./ua-signers.mjs";

const ROOT = new URL("../../../", import.meta.url);
const DIR = fileURLToPath(new URL("smartcontracts/vectors/qr/", ROOT));
const read = (path) => JSON.parse(readFileSync(new URL(path, ROOT), "utf8"));
const must = (ok, why) => {
  if (!ok) throw new Error(why);
};
const label = (s) => hex(keccak_256(utf8ToBytes(`scaas.qr.vectors.${s}`)));

// ------------------------------------------------------------------ the chains: rows of the repository's own files, never typed here
const EVM = ["avalanche-mainnet", "avalanche-testnet", "scaas-testnet"];
function chainKeys() {
  const evm = read("smartcontracts/evm/chain-uids.json").chains;
  const rows = EVM.map((key) => {
    const r = evm.find((x) => x.key === key);
    return { key, family: "evm", chain_id: String(r.chainId), chain_uid: r.chainUid };
  });
  const sui = read("smartcontracts/vectors/chainuid/chain_uid.json").family.rows.find((r) => r.name === "sui-testnet");
  rows.push({ key: "sui-testnet", family: "sui", chain_uid: sui.chainUid });
  return qr.checkChainKeys(rows);
}
const KEYS = chainKeys();
const pair = (key) => {
  const { chain_uid, chain_id } = KEYS.find((r) => r.key === key);
  return { chain_uid, ...(chain_id && { chain_id }) };
};

// ------------------------------------------------------------------ the parties
const mldsa = pqKey("mldsa65", 0);
const SIGNERS = {
  ed25519: {
    kind: SCHEMES.ed25519.kind,
    key: SCHEMES.ed25519.keyData(schemeSecret("ed25519")),
    sign: (m) => SCHEMES.ed25519.sign(schemeSecret("ed25519"), m),
  },
  mldsa65: { kind: 0x0131, key: mldsa.publicKey, sign: (m) => pqSignMsg("mldsa65", mldsa.secretKey, m) },
};
for (const s of Object.values(SIGNERS)) s.ua = hex(ua.deriveUA(s.kind, s.key));

const TOKEN = "0x5ca0000000000000000000000000000000000010";
const TOKEN2 = "0x5ca0000000000000000000000000000000000011";
const PAYER = label("payer");
const SUI_TOKEN = `0x${"5c".repeat(32)}::usdc::USDC`;
const meta = (o = {}) => ({ salt: label("salt"), pay_no: label("pay_no"), save: false, schema: "0", body: "0x", ...o });
const kem = (family, bundle) => {
  const kemPk = kemPublicKey(`scaas.qr.vectors.kem.${family}`);
  const a_k = concatBytes(...Array.from({ length: Number(family) }, (_, i) => fromHex(label(`a_k ${family} ${i}`))));
  const pk = hex(kemPk);
  const pool = { family, kemVersion: "1", kemPkHash: hex(keccak_256(kemPk)), kemPk: pk, k: "7", a_k: hex(a_k) };
  return bundle ? { ...pool, bundle } : pool;
};
const PQZ_KEY = hex(pqzKeyOf("n2304-kmax4096"));
const OPEN_KEM = hex(kemPublicKey("scaas.qr.vectors.open"));
const OPEN_HASH = hex(keccak_256(fromHex(OPEN_KEM)));
const KEY_HASH = label("the hash ua-rs checks");

// ------------------------------------------------------------------ pay_request.json
const EVM_CHAIN = pair("avalanche-mainnet");
const publicly = (o) => ({
  payment: "public",
  ...EVM_CHAIN,
  token: TOKEN,
  meta: meta(),
  valid_until: "1900000000",
  ...o,
});
const hidden = (o) => ({ payment: "amount-hidden", ...EVM_CHAIN, token: TOKEN, ...o });
const anonymous = (family, o, bundle) => ({
  payment: "anonymous",
  ...EVM_CHAIN,
  token: TOKEN,
  pool: kem(family, bundle),
  ...o,
});
const reference = { meta: meta() };

/** `[id, request without its payee, signer or null, payout keys]`. */
const REQUESTS = [
  ["public", publicly({ amount: "1000000" })],
  ["public, a zero amount", publicly({ amount: "0" })],
  ["public, payer and relayer", publicly({ amount: "1000000", payer: PAYER, relayer: TOKEN2 })],
  [
    "public, a note",
    publicly({ amount: "5", meta: meta({ schema: "1", save: true, body: hex(utf8ToBytes("order 7")) }) }),
  ],
  ["public on the test chain", publicly({ ...pair("avalanche-testnet"), amount: "1000000" })],
  ["public signed", publicly({ amount: "1000000" }), "ed25519"],
  ["public signed, payer and relayer", publicly({ amount: "1000000", payer: PAYER, relayer: TOKEN2 }), "mldsa65"],
  [
    "public listed",
    publicly({
      token: undefined,
      token_policy: "listed",
      tokens: [
        { token: TOKEN, amount: "1000000" },
        { token: TOKEN2, amount: "25" },
      ],
    }),
    "ed25519",
  ],
  [
    "public listed, unsigned",
    publicly({ token: undefined, token_policy: "listed", tokens: [{ token: TOKEN2, amount: "9" }] }),
  ],
  ["public free", publicly({ token_policy: "free" }), "ed25519"],
  ["public free, a suggestion", publicly({ token_policy: "free", amount: "1000000" })],
  [
    "public on a v1 family",
    publicly({
      ...{ chain_uid: undefined, chain_id: undefined },
      ...pair("sui-testnet"),
      token: SUI_TOKEN,
      amount: "1000000",
      meta: meta({ pay_no: "0x" + "00".repeat(32) }),
    }),
  ],
  ...[
    ["", null],
    [" signed", "ed25519"],
  ].flatMap(([s, by]) => [
    [`hidden${s}`, hidden({}), by],
    [`hidden${s}, a zero suggestion`, hidden({ amount: "0" }), by],
    [`hidden${s}, a suggestion`, hidden({ amount: "1000000" }), by],
    ...["1", "2"].flatMap((f) => [
      [`anonymous${s}, family ${f}`, anonymous(f, {}), by],
      [`anonymous${s}, family ${f}, a zero suggestion`, anonymous(f, { amount: "0" }), by],
      [`anonymous${s}, family ${f}, a suggestion`, anonymous(f, { amount: "1000000" }), by],
    ]),
  ]),
  ["invoice, a rate", hidden({ amount: "1000000", tax_rate_ppm: "80000", ...reference, valid_until: "1900000000" })],
  ["invoice, a rate, no price", hidden({ tax_rate_ppm: "80000" })],
  ["invoice, an amount", hidden({ amount: "1000000", tax_amount: "80000", ...reference, payer: PAYER })],
  ["invoice, neither", hidden({ amount: "1000000", ...reference })],
  [
    "invoice signed, a rate",
    hidden({ amount: "1000000", tax_rate_ppm: "80000", ...reference, valid_until: "1900000000", payer: PAYER }),
    "mldsa65",
  ],
  ["invoice signed, an amount", hidden({ amount: "1000000", tax_amount: "80000", ...reference }), "ed25519"],
  ["invoice signed, neither", hidden({ amount: "1000000", ...reference, valid_until: "1900000000" }), "ed25519"],
  [
    "anonymous signed, a payout to an opening key",
    anonymous("2", { amount: "1000000" }, { scope: "2", version: "3", pqzKeyHash: KEY_HASH, openKemHash: OPEN_HASH }),
    "mldsa65",
    { "pool.bundle.pqzKey": PQZ_KEY, "pool.bundle.openKem": OPEN_KEM },
  ],
  [
    "anonymous, a payout to a registry key",
    anonymous("2", {}, { scope: "1", version: "1", pqzKeyHash: KEY_HASH }),
    null,
    { "pool.bundle.pqzKey": PQZ_KEY },
  ],
];

const strip = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
const refusal = (f) => {
  try {
    f();
  } catch (e) {
    return e.message;
  }
  return null;
};

function payload([id, fields, by, payout]) {
  const signer = by && SIGNERS[by];
  const request = strip({ ...fields, to: (signer ?? SIGNERS.ed25519).ua });
  const p = { request, ...(payout && { payout }) };
  if (signer) {
    const digest = hex(qr.payRequestDigest(p));
    const signature = hex(signer.sign(qr.payRequestMessage(signer.kind, p)));
    p.signature = { digest, sig: { keyData: hex(signer.key), signature, members: [] } };
  }
  return { id, p, kind: signer?.kind };
}

function row(spec) {
  const { id, p, kind } = payload(spec);
  const parts = qr.qrParts(p);
  must(
    JSON.stringify(qr.qrAssemble([...parts].reverse())) === JSON.stringify(qr.qrAssemble(parts)),
    `${id}: the order`,
  );
  must(refusal(() => qr.qrFromText(qr.qrToText(p))) === null, `${id}: its text`);
  const none = refusal(() => qr.qrReadable(p, KEYS));
  const readable = none ? { readable_refused: none } : { readable: qr.qrReadable(p, KEYS) };
  const m = p.request.meta;
  const entry_ref =
    m && p.request.chain_id && metaPayId({ ...m, payNo: m.pay_no, schema: Number(m.schema), body: m.body });
  return {
    id,
    request: p.request,
    digest: hex(qr.payRequestDigest(p)),
    ...(entry_ref && { entry_ref }),
    ...(p.signature && { kind, signature: p.signature }),
    ...(p.payout && { payout: p.payout }),
    parts: parts.map(hex),
    text: qr.qrToText(p),
    ...readable,
  };
}

const NOTE = "Generated by clients/clientkeys/scripts/qr-vectors.mjs; never edit by hand. Test keys only. UNAUDITED. ";

function payRequestJson() {
  const rows = REQUESTS.map(row);
  const [spec] = REQUESTS.filter(([id]) => id === "public signed, payer and relayer");
  const { p } = payload(spec);
  return {
    note:
      NOTE +
      "rows: a request by its named fields (32-byte ids and byte strings 0x hex, unsigned integers decimal text), the digest its " +
      "payee signs, entry_ref (metaPayId of its meta, EVM), the signature object with the payee's kind, the payout keys, its " +
      "parts' canonical bytes in file order, its .scaasqr text, and its readable URI or the name it has none by. smaller: one " +
      "signed row cut at the least part data.",
    rows,
    smaller: { of: spec[0], data_max: qr.QR.DATA_LEAST, parts: qr.qrParts(p, qr.QR.DATA_LEAST).map(hex) },
  };
}

// ------------------------------------------------------------------ negative.json
const bytesOf = (v) => qr.cborEncode(v);
const MAGIC = Uint8Array.of(0x53, 0x51, 1);
const enc = (v) => (v instanceof Uint8Array && v.raw ? v : bytesOf(v));
const raw = (...b) => Object.assign(Uint8Array.from(b.flat()), { raw: true });
/** A map of `[key, value]` as given: neither sorted nor checked; a `raw` key or value is written as it stands. */
function rawMap(entries) {
  const n = entries.length;
  const head = n < 24 ? [0xa0 | n] : [0xb8, n];
  return raw([...head, ...entries.flatMap(([k, v]) => [...enc(k), ...enc(v)])]);
}
const infoOf = (p) => qr.cborDecode(p.subarray(3), qr.QR.PART);
const entriesOf = (part) => Object.entries(infoOf(part)).sort(([a], [b]) => a.length - b.length || (a < b ? -1 : 1));
const partOf = (entries) => concatBytes(MAGIC, rawMap(entries));
const sorted = (o) => concatBytes(MAGIC, bytesOf(o));

export function negatives(rows) {
  const by = (id) => rows.find((r) => r.id === id) ?? must(false, id);
  const out = [];
  /** One change `f` of the parts of row `of`. */
  const parts = (id, of, refused, f) => {
    const good = by(of).parts.map(fromHex);
    must(refusal(() => qr.qrAssemble(good)) === null, `${of}: its control`);
    const bad = f(good);
    const got = refusal(() => qr.qrAssemble(bad));
    must(got === refused, `${id}: ${got}, not ${refused}`);
    out.push({ id, of, parts: bad.map(hex), refused });
  };
  const textual = (field, call, control) => (id, of, refused, f) => {
    const good = control(by(of));
    must(refusal(() => call(good)) === null, `${of}: its control`);
    const bad = f(good);
    const got = refusal(() => call(bad));
    must(got === refused, `${id}: ${got}, not ${refused}`);
    out.push({ id, of, [field]: bad, refused });
  };
  const text = textual("text", qr.qrFromText, (r) => r.text);
  const readable = textual(
    "readable",
    (l) => qr.qrFromReadable(l, KEYS),
    (r) => r.readable,
  );
  /** One change of the info map of a one-part row. */
  const info = (id, of, refused, f) =>
    parts(id, of, refused, ([p, ...rest]) => {
      const m = infoOf(p);
      return [sorted(f(m) ?? m), ...rest];
    });
  const cbor = (id, refused, f) => parts(id, "public", refused, ([p]) => [partOf(f(entriesOf(p)))]);
  const put = (key, value) => (e) => e.map(([k, v]) => [k, k === key ? value : v]);

  // the subset
  cbor("a negative integer", "QrMalformed", put("valid_until", raw(0x20)));
  cbor("a float", "QrMalformed", put("valid_until", raw(0xf9, 0x3c, 0x00)));
  cbor("a tag", "QrMalformed", put("valid_until", raw(0xc0, 0x01)));
  cbor("null", "QrMalformed", put("valid_until", raw(0xf6)));
  cbor("undefined", "QrMalformed", put("valid_until", raw(0xf7)));
  cbor("an indefinite byte string", "QrMalformed", put("to", raw(0x5f, 0x41, 0x00, 0xff)));
  cbor("a key that is no text", "QrMalformed", (e) => [[1n, true], ...e]);
  cbor("a text beyond ASCII", "QrMalformed", put("token", raw(0x62, 0xc3, 0xa9)));
  cbor("a control character", "QrMalformed", put("token", raw(0x61, 0x1b)));
  parts("a trailing byte", "public", "QrMalformed", ([p]) => [concatBytes(p, Uint8Array.of(0))]);
  parts("a cut byte", "public", "QrMalformed", ([p]) => [p.subarray(0, p.length - 1)]);
  cbor("unsorted keys", "QrNotCanonical", (e) => [...e].reverse());
  cbor(
    "an integer that is not the shortest",
    "QrNotCanonical",
    put("valid_until", raw(0x1b, 0, 0, 0, 0, 0x71, 0x3f, 0xb3, 0)),
  );
  cbor("a key twice", "QrFieldDuplicate", (e) => [e[0], ...e]);
  const nest = (n) => raw([...Array(n).fill(0x81), 0x01]);
  // the envelope is level 1: 8 arrays are level 9, the ninth is past it
  cbor("depth 10", "QrDepth", put("valid_until", nest(9)));
  cbor("depth 9, a wrong type alone", "QrMalformed", put("valid_until", nest(8)));
  cbor("a map of 65", "QrTooLarge", put("meta", raw([0xb8, 65])));
  cbor("an array of 257", "QrTooLarge", put("meta", raw([0x99, 1, 1])));
  cbor("a length past the end", "QrMalformed", put("to", raw(0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)));
  parts("the magic of another", "public", "QrMalformed", ([p]) => [
    concatBytes(Uint8Array.of(0x53, 0x52), p.subarray(2)),
  ]);
  parts("a version to come", "public", "QrVersion", ([p]) => [
    concatBytes(Uint8Array.of(0x53, 0x51, 2), p.subarray(3)),
  ]);
  parts("a part past one symbol", "public", "QrTooLarge", ([p]) => [concatBytes(p, new Uint8Array(2954 - p.length))]);
  parts("no part", "public", "QrMalformed", () => []);

  // the fields
  const set = (o) => (m) => Object.assign(m, o);
  const drop = (k) => (m) => {
    delete m[k];
  };
  info("an unknown kind", "public", "QrKindUnknown", set({ kind: "invoice" }));
  for (const kind of ["receive", "signed-op", "link"]) info(`the kind ${kind}`, "public", "QrNotBuilt", set({ kind }));
  info("a kind of 65 bytes", "public", "QrTooLarge", set({ kind: "k".repeat(65) }));
  for (const k of ["kind", "payment", "chain_uid", "to", "token", "amount", "meta", "valid_until", "sigs"])
    info(`no ${k}`, "public", "QrMalformed", drop(k));
  info("no chain id on an EVM address", "public", "QrMalformed", (m) => {
    m.token = "native";
  });
  info("an unknown field", "public", "QrFieldUnknown", set({ memo: "x" }));
  info("an unknown field of the meta", "public", "QrFieldUnknown", (m) => {
    m.meta.memo = "x";
  });
  info("an unknown payment", "public", "QrMalformed", set({ payment: "secret" }));
  info("a payee-fee term", "public", "QrPayeeFeeRefused", set({ fee_paid_by_payee: true }));
  info("a payee-fee amount", "public", "QrPayeeFeeRefused", set({ payee_fee_amount: "1" }));
  info("an amount of a wrong type", "public", "QrMalformed", set({ amount: 5n }));
  info("a leading zero", "public", "QrNotCanonical", set({ amount: "05" }));
  info("an amount above 2^256 - 1", "public", "QrMalformed", set({ amount: (1n << 256n).toString() }));
  info("an amount of 79 digits", "public", "QrTooLarge", set({ amount: "1".repeat(79) }));
  info("an amount with a sign", "public", "QrMalformed", set({ amount: "+5" }));
  info("an upper-case address", "public", "QrNotCanonical", set({ token: TOKEN.replace("ca", "CA") }));
  info("a short address", "public", "QrMalformed", set({ token: TOKEN.slice(0, -2) }));
  info("an address of 129 bytes", "public on a v1 family", "QrTooLarge", set({ token: "a".repeat(129) }));
  info("a payee of 31 bytes", "public", "QrMalformed", (m) => {
    m.to = m.to.subarray(1);
  });
  info("a zero payer", "public, payer and relayer", "QrNotCanonical", set({ payer: new Uint8Array(32) }));
  info("a zero relayer", "public, payer and relayer", "QrNotCanonical", set({ relayer: "0x" + "00".repeat(20) }));
  info("a schema 3 body", "public, a note", "QrSchemaRefused", (m) => {
    m.meta.schema = 3n;
  });
  info("a body of 1,025 bytes", "public, a note", "QrTooLarge", (m) => {
    m.meta.body = new Uint8Array(1025).fill(65);
  });
  info("a note without a body", "public, a note", "QrMalformed", (m) => {
    m.meta.body = new Uint8Array(0);
  });
  info("a meta without its empty body", "public", "QrMalformed", (m) => {
    delete m.meta.body;
  });
  // the token policy
  info("a policy that is the default", "public", "QrNotCanonical", set({ token_policy: "exact" }));
  info("an unknown policy", "public", "QrMalformed", set({ token_policy: "any" }));
  info("tokens without their policy", "public listed, unsigned", "QrFieldUnknown", (m) => {
    delete m.token_policy;
    Object.assign(m, { token: TOKEN, amount: "1" });
  });
  info("a token beside listed ones", "public listed, unsigned", "QrFieldUnknown", set({ token: TOKEN }));
  info("an amount beside listed ones", "public listed, unsigned", "QrFieldUnknown", set({ amount: "1" }));
  info("no row", "public listed, unsigned", "QrMalformed", set({ tokens: [] }));
  const listOf = (n) =>
    Array.from({ length: n }, (_, i) => ({ token: "0x" + String(i + 1).padStart(40, "0"), amount: "1" }));
  info("17 rows", "public listed, unsigned", "QrMalformed", set({ tokens: listOf(17) }));
  info("a row twice", "public listed, unsigned", "QrMalformed", set({ tokens: [...listOf(1), ...listOf(1)] }));
  // the paths
  info("a relayer on a hidden request", "hidden", "QrFieldUnknown", set({ relayer: TOKEN2 }));
  info("a policy on a hidden request", "hidden", "QrFieldUnknown", set({ token_policy: "free" }));
  info("a tax on a public request", "public", "QrFieldUnknown", set({ tax_rate_ppm: 1n }));
  info("a tax on an anonymous request", "anonymous, family 1", "QrFieldUnknown", set({ tax_rate_ppm: 1n }));
  info("a meta on an anonymous request", "anonymous, family 1", "QrFieldUnknown", (m) => {
    m.meta = { salt: fromHex(PAYER), pay_no: fromHex(PAYER), save: false, schema: 0n, body: new Uint8Array(0) };
  });
  info("a pool on a hidden request", "anonymous, family 1", "QrFieldUnknown", set({ payment: "amount-hidden" }));
  info("no pool", "anonymous, family 1", "QrMalformed", drop("pool"));
  // the invoice
  const invoice = "invoice, a rate";
  info("a rate and an amount", invoice, "QrMalformed", set({ tax_amount: "1" }));
  info("a rate above one", invoice, "QrMalformed", set({ tax_rate_ppm: 1000001n }));
  info("a tax amount without a price", "invoice, an amount", "QrMalformed", drop("amount"));
  info("a zero salt", invoice, "QrMalformed", (m) => {
    m.meta.salt = new Uint8Array(32);
  });
  info("a zero expiry", invoice, "QrMalformed", set({ valid_until: 0n }));
  info("a saved reference", invoice, "QrMalformed", (m) => {
    m.meta.save = true;
  });
  info("a note on an invoice", invoice, "QrMalformed", (m) => {
    Object.assign(m.meta, { schema: 1n, body: Uint8Array.of(65) });
  });
  // the pool
  const pool = (id, of, refused, o) => info(id, of, refused, (m) => void Object.assign(m.pool, o));
  pool("a family to come", "anonymous, family 1", "QrMalformed", { family: 3n });
  pool("the other family's address", "anonymous, family 1", "QrMalformed", { family: 2n });
  pool("a key of another hash", "anonymous, family 1", "QrMalformed", { kemPkHash: fromHex(PAYER) });
  pool("index 0", "anonymous, family 1", "QrMalformed", { k: 0n });
  info("no payment key", "anonymous, family 1", "QrMalformed", (m) => {
    delete m.pool.kemPk;
  });
  pool("a payout bundle of the other family", "anonymous, family 1", "QrFieldUnknown", {
    bundle: { scope: 1n, version: 1n, pqzKeyHash: fromHex(KEY_HASH) },
  });

  // the parts
  const signed = "invoice signed, a rate";
  const payout = "anonymous signed, a payout to an opening key";
  const frame = (id, of, refused, i, f) =>
    parts(id, of, refused, (g) => g.map((p, j) => (j === i ? ((m) => sorted(f(m) ?? m))(infoOf(p)) : p)));
  const other = by("public signed, payer and relayer").parts.map(fromHex);
  parts("a missing signature part", signed, "QrIncomplete", (g) => g.slice(0, -1));
  parts("no info part", signed, "QrIncomplete", (g) => g.slice(1));
  parts("a part of another payload", signed, "QrPartForeign", (g) => [...g, other[1]]);
  parts("a second info part", signed, "QrInfoConflict", (g) => [...g, other[0]]);
  frame("a part of another slot", signed, "QrMalformed", 1, set({ slot: "payer" }));
  frame("a part numbered 0", signed, "QrPartIndex", 1, set({ seq: 0n }));
  frame("a part past its count", signed, "QrPartIndex", 1, set({ seq: 3n }));
  frame("a part with an unknown field", signed, "QrFieldUnknown", 1, set({ note: "x" }));
  frame("a part of an unknown kind", signed, "QrMalformed", 1, set({ part: "note" }));
  frame("data of another length", signed, "QrMalformed", 1, (m) => {
    m.data = m.data.subarray(1);
  });
  frame("17 parts in a slot", signed, "QrTooLarge", 1, set({ count: 17n }));
  parts("a conflicting part", signed, "QrPartConflict", (g) => {
    const m = infoOf(g[1]);
    m.data[0] ^= 1;
    return [...g, sorted(m)];
  });
  parts("a changed chunk", signed, "QrBulkMismatch", (g) => {
    const m = infoOf(g[1]);
    m.data[0] ^= 1;
    return [g[0], sorted(m), g[2]];
  });
  parts("another count than declared", signed, "QrPartCount", (g) => {
    const m = infoOf(g[0]);
    m.sigs.payee.count = 3n;
    const head = sorted(m);
    return [head, ...g.slice(1).map((p) => sorted({ ...infoOf(p), info: qr.infoHash(head) }))];
  });
  parts("a signature nothing declares", signed, "QrPartCount", (g) => {
    const head = sorted({ ...infoOf(g[0]), sigs: {} });
    return [head, ...g.slice(1).map((p) => sorted({ ...infoOf(p), info: qr.infoHash(head) }))];
  });
  info("signatures as an array", "public", "QrMalformed", set({ sigs: [] }));
  info("another signature slot", "public", "QrFieldUnknown", set({ sigs: { payer: {} } }));
  parts("a repair frame", payout, "QrNotBuilt", (g) => {
    const m = infoOf(g.at(-1));
    return [...g, sorted({ ...m, seq: m.count + 1n })];
  });
  parts("a missing payout part", payout, "QrIncomplete", (g) => g.slice(0, -1));
  parts("no payout keys", payout, "QrBulkMissing", (g) => g.filter((p) => infoOf(p).part !== "bulk"));
  frame("73 bulk parts", payout, "QrTooLarge", 3, set({ count: 73n }));
  const pins = (id, refused, f) =>
    parts(id, payout, refused, (g) => {
      const m = infoOf(g[0]);
      f(m.bulk.pins, m);
      const head = sorted(m);
      return [head, ...g.slice(1).map((p) => sorted({ ...infoOf(p), info: qr.infoHash(head) }))];
    });
  pins("a pin of another key", "QrBulkMismatch", (p) => {
    p["pool.bundle.pqzKey"].hash = fromHex(PAYER);
  });
  pins("a pin of another length", "QrBulkMismatch", (p) => {
    p["pool.bundle.pqzKey"].len += 1n;
  });
  pins("a pin missing", "QrMalformed", (p) => {
    delete p["pool.bundle.openKem"];
  });
  pins("a pin of a field that is not pinned", "QrPinRefused", (p) => {
    p["pool.kemPk"] = p["pool.bundle.openKem"];
  });
  pins("a pin of length 0", "QrPinRefused", (p) => {
    p["pool.bundle.openKem"].len = 0n;
  });
  // whole but for its count: the frames say the same number, each shorter
  parts("a bulk in more parts than its length needs", payout, "QrMalformed", (g) => {
    const m = infoOf(g[0]);
    const old = g.map(infoOf).filter((p) => p.part === "bulk");
    const object = Buffer.concat(old.map((p) => p.data)).subarray(0, Number(m.bulk.len));
    const count = m.bulk.k + 1n;
    m.bulk.k = count;
    const head = sorted(m);
    const one = Math.ceil(object.length / Number(count));
    const cut = (i) => {
      const data = new Uint8Array(one);
      data.set(object.subarray(i * one, (i + 1) * one));
      return sorted({ ...old[0], info: qr.infoHash(head), seq: BigInt(i + 1), count, data });
    };
    const kept = g.slice(1).filter((p) => infoOf(p).part !== "bulk");
    return [
      head,
      ...kept.map((p) => sorted({ ...infoOf(p), info: qr.infoHash(head) })),
      ...Array.from({ length: Number(count) }, (_, i) => cut(i)),
    ];
  });
  pins("no bulk", "QrMalformed", (_, m) => {
    delete m.bulk;
  });

  // the text forms
  const lines = (f) => (t) => f(t.trimEnd().split("\n")).join("\n") + "\n";
  text("padding", "public", "QrNotCanonical", (t) => t.trimEnd() + "=\n");
  text("a byte the alphabet has not", "public", "QrNotCanonical", (t) => t.replace(/.\n$/, "+\n"));
  text("an upper-case scheme", "public", "QrNotCanonical", (t) => t.replace("scaas:", "SCAAS:"));
  text("trailing bits", "public", "QrNotCanonical", (t) => {
    must(t.trimEnd().slice(6).length % 4 !== 0, "a control with trailing bits");
    const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    return t.trimEnd().slice(0, -1) + abc[abc.indexOf(t.trimEnd().at(-1)) + 1] + "\n";
  });
  text("a line of 3,945 characters", "public", "QrTooLarge", () => "scaas:" + "A".repeat(3939) + "\n");
  text("129 lines", "public", "QrTooLarge", (t) => t.repeat(129));
  text("a byte-order mark", "public", "QrMalformed", (t) => "\ufeff" + t);
  text("another scheme", "public", "QrNotScaas", () => `ethereum:${TOKEN}@43114?value=1`);
  text("no scheme", "public", "QrMalformed", () => "hello");
  text("a readable line among parts", "public", "QrMalformed", () => by("public").readable + "\n");
  text(
    "a line dropped",
    signed,
    "QrIncomplete",
    lines((l) => l.slice(0, -1)),
  );
  const sub = (a, b) => (l) => {
    must(l.includes(a), a);
    return l.replace(a, b);
  };
  readable("an unknown parameter", "public", "QrNotCanonical", (l) => l + "&memo=x");
  readable("a parameter twice", "public", "QrNotCanonical", (l) => l + "&save=0");
  readable("parameters out of order", "public", "QrNotCanonical", sub("&save=0&schema=0", "&schema=0&save=0"));
  readable("upper-case hex", "public", "QrNotCanonical", (l) =>
    l.replace(/to=0x[0-9a-f]+/, (x) => "to=0x" + x.slice(5).toUpperCase()),
  );
  readable("a leading zero in the amount", "public", "QrNotCanonical", sub("amount=", "amount=0"));
  readable("a leading zero in the expiry", "public", "QrNotCanonical", sub("valid_until=", "valid_until=0"));
  readable("an escape", "public", "QrNotCanonical", sub("save=0", "save=%30"));
  readable("a plus", "public, a note", "QrNotCanonical", (l) => l.replace(/body=./, "body=+"));
  readable("an empty value", "public", "QrNotCanonical", sub("schema=0", "schema=0&body="));
  readable("padding in the body", "public, a note", "QrNotCanonical", (l) => l.replace(/(body=[^&]+)/, "$1=="));
  readable("a save that is no bit", "public", "QrMalformed", sub("save=0", "save=2"));
  readable("an unknown path", "public", "QrKindUnknown", sub("/pay?", "/pays?"));
  readable("a receive", "public", "QrNotBuilt", sub("/pay?", "/receive?"));
  readable("an unknown chain key", "public", "ChainProfileMismatch", sub("avalanche-mainnet", "avalanche-nowhere"));
  readable("the native coin", "public", "QrMalformed", sub(TOKEN, "native"));
  readable("an upper-case readable scheme", "public", "QrNotCanonical", sub("scaas:", "Scaas:"));
  readable("no amount", "public", "QrMalformed", sub("&amount=1000000", ""));
  readable("11 parameters", "public, payer and relayer", "QrTooLarge", (l) => l + "&a=1&b=1");
  return out;
}

function negativeJson() {
  const rows = REQUESTS.map(row);
  return {
    note:
      NOTE +
      "rows: one change of the row `of` of pay_request.json, as parts (canonical bytes), as a .scaasqr text or as a readable URI, " +
      "with the refusal's name (QR spec §13; QrNotBuilt: a kind the format defines and no reader reads yet, and a repair frame).",
    rows: negatives(rows),
  };
}

export function qrVectors() {
  return {
    "chain_keys.json": {
      note: NOTE + "The chain-key table every reader loads (QR spec §4.1).",
      version: 1,
      rows: KEYS,
    },
    "pay_request.json": payRequestJson(),
    "negative.json": negativeJson(),
  };
}

function main(check) {
  for (const [name, v] of Object.entries(qrVectors())) {
    const s = JSON.stringify(v, null, 1) + "\n";
    if (check) must(readFileSync(DIR + name, "utf8") === s, `--check: smartcontracts/vectors/qr/${name} differs`);
    else {
      mkdirSync(DIR, { recursive: true });
      writeFileSync(DIR + name, s);
    }
    console.log(`qr-vectors.mjs${check ? " --check" : ""}: ${name} ok`);
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main(process.argv.includes("--check"));
