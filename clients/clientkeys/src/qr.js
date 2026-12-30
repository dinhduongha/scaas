// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The JS reference of the QR payloads' format core (CLI-QR-0002 to CLI-QR-0004, CLI-QR-0008) for a `pay-request`: the CBOR
// subset, the named fields and their checks, the parts and their assembly, both `scaas:` text forms and the digest a payee
// signs. scripts/qr-vectors.mjs writes smartcontracts/vectors/qr/ from it; clients/scaas-qr is the crate that ships.
// A refusal is an Error whose message is the format's name for it (§13). UNAUDITED.
//
// A request is an object of its wire names: `kind`, `payment`, `chain_uid`, `chain_id`, `to`, `token`, …; 32-byte ids and byte
// strings as `0x` hex, unsigned integers as decimal text, `u256` and addresses as text. An absent field is not there.
import { keccak_256, concatBytes, fromHex, hex, utf8ToBytes } from "./bytes.js";
import { hashTypedData } from "./evm.js";
import { uaMessage } from "./ua.js";

export const QR = Object.freeze({
  PART: 2953,
  DATA: 2825,
  DATA_LEAST: 1140,
  SIG_PARTS: 16,
  BULK: 82080,
  BULK_PARTS: 72,
  LINE: 3944,
  FILE: 512 * 1024,
  LINES: 128,
  DEPTH: 9,
  MAP: 64,
  ARRAY: 256,
});
const U256_MAX = (1n << 256n) - 1n;
const refuse = (name) => {
  throw new Error(name);
};
const need = (ok, name = "QrMalformed") => ok || refuse(name);
const ascii = (b) => String.fromCharCode(...b);

// ------------------------------------------------------------------ the CBOR subset (§4.2)

function head(major, n) {
  n = BigInt(n);
  const [low, size] =
    n < 24n ? [Number(n), 0] : n < 1n << 8n ? [24, 1] : n < 1n << 16n ? [25, 2] : n < 1n << 32n ? [26, 4] : [27, 8];
  const tail = Array.from({ length: size }, (_, i) => Number((n >> BigInt(8 * (size - 1 - i))) & 255n));
  return Uint8Array.of((major << 5) | low, ...tail);
}

/** The canonical bytes of a value: BigInt, Uint8Array, string, boolean, Array, or a plain object as a map. */
export function cborEncode(v) {
  if (typeof v === "bigint") return head(0, v);
  if (v instanceof Uint8Array) return concatBytes(head(2, v.length), v);
  if (typeof v === "string") return concatBytes(head(3, v.length), utf8ToBytes(v));
  if (typeof v === "boolean") return Uint8Array.of(v ? 0xf5 : 0xf4);
  if (Array.isArray(v)) return concatBytes(head(4, v.length), ...v.map(cborEncode));
  const keys = Object.keys(v).sort((a, b) => a.length - b.length || (a < b ? -1 : 1));
  return concatBytes(head(5, keys.length), ...keys.flatMap((k) => [cborEncode(k), cborEncode(v[k])]));
}

/** The one map `bytes` are, at most `max` of them. */
export function cborDecode(bytes, max) {
  need(bytes.length <= max, "QrTooLarge");
  let at = 0;
  const take = (n) => {
    need(n <= BigInt(bytes.length - at));
    at += Number(n);
    return bytes.subarray(at - Number(n), at);
  };
  const readHead = () => {
    const [b] = take(1n);
    const low = b & 31;
    need(low < 28 && !(b >> 5 === 7 && low > 23));
    const n = low < 24 ? BigInt(low) : take(1n << BigInt(low - 24)).reduce((a, x) => (a << 8n) | BigInt(x), 0n);
    return [b >> 5, n];
  };
  const text = (n) => {
    const b = take(n);
    need(b.every((c) => c >= 0x20 && c <= 0x7e));
    return ascii(b);
  };
  const value = (left) => {
    const [major, n] = readHead();
    if (major === 0) return n;
    if (major === 2) return take(n).slice();
    if (major === 3) return text(n);
    if (major === 7 && (n === 20n || n === 21n)) return n === 21n;
    need(major === 4 || major === 5);
    need(left > 0, "QrDepth");
    need(n <= BigInt(major === 4 ? QR.ARRAY : QR.MAP), "QrTooLarge");
    if (major === 4) return Array.from({ length: Number(n) }, () => value(left - 1));
    const m = Object.create(null);
    for (let i = 0n; i < n; i++) {
      const [k, len] = readHead();
      need(k === 3);
      const key = text(len);
      need(!(key in m), "QrFieldDuplicate");
      m[key] = value(left - 1);
    }
    return m;
  };
  const v = value(QR.DEPTH);
  need(at === bytes.length && isMap(v));
  need(hex(cborEncode(v)) === hex(bytes), "QrNotCanonical");
  return v;
}

const isMap = (v) => typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array);

// ------------------------------------------------------------------ the request's fields (§3.2, §4.4)

const uint = (max) => ({
  read: (v) => (need(typeof v === "bigint" && v <= max), v.toString()),
  wire: (s) => BigInt(s),
});
const U64 = uint((1n << 64n) - 1n);
const U32 = uint((1n << 32n) - 1n);
const U8 = uint(255n);
const U16 = uint(65535n);
const BYTES = { read: (v) => (need(v instanceof Uint8Array), hex(v)), wire: (s) => fromHex(s) };
const B32 = { read: (v) => (need(v instanceof Uint8Array && v.length === 32), hex(v)), wire: (s) => fromHex(s) };
const BOOL = { read: (v) => (need(typeof v === "boolean"), v), wire: (v) => v };
const text = (max) => ({
  read: (v) => (need(typeof v === "string"), need(v.length <= max, "QrTooLarge"), v),
  wire: (v) => v,
});
const TEXT = text(64);
const ADDRESS = text(128);
const AMOUNT = text(78);
const map = (fields) => ({
  read: (v) => {
    need(isMap(v));
    return readMap(v, fields);
  },
  wire: (v) => wireMap(v, fields),
});
const list = (item) => ({
  read: (v) => (need(Array.isArray(v)), v.map(item.read)),
  wire: (v) => v.map(item.wire),
});

/** `[name, type, required]` of a closed map. */
function readMap(m, fields) {
  const out = {};
  for (const [name, type, required] of fields) {
    if (name in m) out[name] = type.read(m[name]);
    else need(!required);
  }
  need(
    Object.keys(m).every((k) => fields.some(([name]) => name === k)),
    "QrFieldUnknown",
  );
  return out;
}
const wireMap = (o, fields) =>
  Object.fromEntries(fields.filter(([n]) => o[n] !== undefined).map(([n, type]) => [n, type.wire(o[n])]));

const BUNDLE = map([
  ["scope", U8, true],
  ["version", U64, true],
  ["pqzKeyHash", B32, true],
  ["openKemHash", B32],
]);
const REQUEST = [
  ["kind", TEXT, true],
  ["payment", TEXT, true],
  ["chain_uid", B32, true],
  ["chain_id", U64],
  ["to", B32, true],
  ["token", ADDRESS],
  ["amount", AMOUNT],
  ["payer", B32],
  ["token_policy", TEXT],
  [
    "tokens",
    list(
      map([
        ["token", ADDRESS, true],
        ["amount", AMOUNT, true],
      ]),
    ),
  ],
  ["tax_rate_ppm", U32],
  ["tax_amount", AMOUNT],
  [
    "meta",
    map([
      ["salt", B32, true],
      ["pay_no", B32, true],
      ["save", BOOL, true],
      ["schema", U64, true],
      ["body", BYTES, true],
    ]),
  ],
  ["valid_until", U64],
  ["relayer", ADDRESS],
  [
    "pool",
    map([
      ["family", U8, true],
      ["kemVersion", U64, true],
      ["kemPkHash", B32, true],
      ["kemPk", BYTES, true],
      ["k", U32, true],
      ["a_k", BYTES, true],
      ["bundle", BUNDLE],
    ]),
  ],
];
const KINDS_LATER = ["receive", "signed-op", "link"];
const PAYEE_FEE = ["fee_paid_by_payee", "payee_fee_amount", "payee_fee"];
const ZERO32 = "0x" + "00".repeat(32);
const size = (h) => (h.length - 2) / 2;

function checkAmount(a) {
  need(/^[0-9]+$/.test(a));
  need(a === "0" || a[0] !== "0", "QrNotCanonical");
  need(a.length <= 78, "QrTooLarge");
  need(BigInt(a) <= U256_MAX);
}

function checkAddress(a, chainId) {
  need(typeof a === "string" && /^[\x20-\x7e]+$/.test(a));
  need(a.length <= 128, "QrTooLarge");
  need(!a.startsWith("0X"), "QrNotCanonical");
  if (!a.startsWith("0x")) return need(chainId === undefined);
  const typed = chainId === undefined && a.includes("::");
  const digits = typed ? a.slice(2, a.indexOf("::")) : a.slice(2);
  need(/^[0-9a-fA-F]*$/.test(digits));
  need(!/[A-F]/.test(digits), "QrNotCanonical");
  need(
    typed
      ? digits.length >= 1 && digits.length <= 64
      : digits.length === 40 || (chainId === undefined && digits.length === 64),
  );
}

/** Whether `r`'s fields are a request's own: the same checks on export and import. */
export function checkPayRequest(r) {
  need(["public", "amount-hidden", "anonymous"].includes(r.payment));
  const has = (k) => r[k] !== undefined;
  const isPublic = r.payment === "public";
  need(r.token_policy !== "exact", "QrNotCanonical");
  need(!has("token_policy") || ["listed", "free"].includes(r.token_policy));
  const listed = r.token_policy === "listed";
  if (listed) need(has("tokens"));
  const foreign =
    (!isPublic && (has("relayer") || has("token_policy"))) ||
    (r.payment !== "amount-hidden" && (has("tax_rate_ppm") || has("tax_amount"))) ||
    (r.payment === "anonymous" && (has("meta") || has("valid_until"))) ||
    (r.payment !== "anonymous" && has("pool")) ||
    (!listed && has("tokens"));
  need(!foreign, "QrFieldUnknown");
  if (has("amount")) checkAmount(r.amount);
  if (has("tax_amount")) checkAmount(r.tax_amount);
  if (listed) {
    need(!has("token") && !has("amount"), "QrFieldUnknown");
    need(r.tokens.length >= 1 && r.tokens.length <= 16);
    r.tokens.forEach((t) => (checkAddress(t.token, r.chain_id), checkAmount(t.amount)));
    need(new Set(r.tokens.map((t) => t.token)).size === r.tokens.length);
  } else {
    need(has("token"));
    checkAddress(r.token, r.chain_id);
    need(!isPublic || r.token_policy === "free" || has("amount"));
  }
  need(r.payer !== ZERO32, "QrNotCanonical");
  if (has("relayer")) {
    checkAddress(r.relayer, r.chain_id);
    need(!/^0x0*$/.test(r.relayer), "QrNotCanonical");
  }
  need(!(has("tax_rate_ppm") && has("tax_amount")));
  need(!has("tax_rate_ppm") || BigInt(r.tax_rate_ppm) <= 1000000n);
  need(!has("tax_amount") || has("amount"));
  need(!isPublic || (has("meta") && has("valid_until")));
  need(isPublic || r.valid_until !== "0");
  if (has("meta")) {
    const { schema, body, save, salt } = r.meta;
    need(BigInt(schema) <= 2n, "QrSchemaRefused");
    need(size(body) <= 1024, "QrTooLarge");
    need((schema === "0") === (size(body) === 0));
    need(isPublic || (!save && schema === "0" && salt !== ZERO32));
  }
  need((r.payment === "anonymous") === has("pool"));
  if (has("pool")) {
    const p = r.pool;
    const words = { 1: 32, 2: 64 }[p.family];
    need(words && size(p.kemPk) === 1601 && p.kemPk.startsWith("0x01"));
    need(hex(keccak_256(fromHex(p.kemPk))) === p.kemPkHash && size(p.a_k) === words && p.k !== "0");
    if (p.bundle) {
      need(p.family === "2", "QrFieldUnknown");
      const { scope, openKemHash } = p.bundle;
      need(["1", "2", "3"].includes(scope));
      need(scope !== "1" || openKemHash === undefined, "QrFieldUnknown");
      need(scope === "1" || openKemHash !== undefined);
    }
  }
  return r;
}

// ------------------------------------------------------------------ parts (§5)

const MAGIC = Uint8Array.of(0x53, 0x51, 1);
const part = (m) => concatBytes(MAGIC, cborEncode(m));
const PQZ_KEY = "pool.bundle.pqzKey";
const OPEN_KEM = "pool.bundle.openKem";

export function crc32(b) {
  let c = 0xffffffff;
  for (const x of b) {
    c ^= x;
    for (let i = 0; i < 8; i++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}

/** The binding hash of an info part's canonical bytes (§5.2 (2)). */
export const infoHash = (info) => keccak_256(concatBytes(utf8ToBytes("scaas.qr.info.v1"), info));

const MEMBER_NESTED = map([
  ["index", U16, true],
  ["sig", BYTES, true],
]);
const UASIG = [
  ["keyData", BYTES, true],
  ["signature", BYTES, true],
  [
    "members",
    list(
      map([
        ["index", U16, true],
        ["sig", BYTES, true],
        ["members", list(MEMBER_NESTED), true],
      ]),
    ),
    true,
  ],
];

function frames(info, slot, object, max) {
  const count = Math.ceil(object.length / max);
  const one = Math.ceil(object.length / count);
  return Array.from({ length: count }, (_, i) => {
    const data = new Uint8Array(one);
    data.set(object.subarray(i * one, (i + 1) * one));
    return part({
      part: slot ? "sig" : "bulk",
      info: infoHash(info),
      ...(slot && { slot }),
      seq: BigInt(i + 1),
      count: BigInt(count),
      len: BigInt(object.length),
      crc32: BigInt(crc32(object)),
      data,
    });
  });
}

const opens = (bundle) => bundle?.openKemHash !== undefined && bundle.openKemHash !== ZERO32;
const keyPaths = (bundle) => (bundle ? [PQZ_KEY, ...(opens(bundle) ? [OPEN_KEM] : [])] : []);

/** The parts of `{ request, signature?: { digest, sig: { keyData, signature, members } }, payout?: { path: bytes } }` in file
 *  order; `dataMax` is the most data one signature part carries. */
export function qrParts({ request, signature, payout }, dataMax = QR.DATA) {
  checkPayRequest(request);
  need(dataMax >= QR.DATA_LEAST && dataMax <= QR.DATA, "QrTooLarge");
  const paths = keyPaths(request.pool?.bundle);
  need(paths.length === 0 || payout, "QrBulkMissing");
  need(
    Object.keys(payout ?? {})
      .sort()
      .join() === [...paths].sort().join(),
  );
  const sig = signature && cborEncode(wireMap(signature.sig, UASIG));
  if (sig) need(Math.ceil(sig.length / dataMax) <= QR.SIG_PARTS, "QrTooLarge");
  const bulk = payout && cborEncode(Object.fromEntries(paths.map((p) => [p, fromHex(payout[p])])));
  if (bulk) need(bulk.length <= QR.BULK, "QrTooLarge");
  const pin = (p) => ({ len: BigInt(size(payout[p])), hash: keccak_256(fromHex(payout[p])) });
  const info = part({
    ...wireMap({ kind: "pay-request", ...request }, REQUEST),
    sigs: signature
      ? { payee: { digest: fromHex(signature.digest), count: BigInt(Math.ceil(sig.length / dataMax)) } }
      : {},
    ...(bulk && {
      bulk: {
        len: BigInt(bulk.length),
        k: BigInt(Math.ceil(bulk.length / QR.DATA_LEAST)),
        pins: Object.fromEntries(paths.map((p) => [p, pin(p)])),
      },
    }),
  });
  need(info.length <= QR.PART, "QrInfoTooLarge");
  return [
    info,
    ...(sig ? frames(info, "payee", sig, dataMax) : []),
    ...(bulk ? frames(info, null, bulk, QR.DATA_LEAST) : []),
  ];
}

function open(bytes) {
  need(bytes.length <= QR.PART, "QrTooLarge");
  need(bytes.length >= 3 && bytes[0] === 0x53 && bytes[1] === 0x51);
  need(bytes[2] === 1, "QrVersion");
  return cborDecode(bytes.subarray(3), QR.PART - 3);
}

function readInfo(m) {
  need("kind" in m);
  const kind = TEXT.read(m.kind);
  need(!KINDS_LATER.includes(kind), "QrNotBuilt");
  need(kind === "pay-request", "QrKindUnknown");
  need(!PAYEE_FEE.some((k) => k in m), "QrPayeeFeeRefused");
  const { sigs, bulk, ...fields } = m;
  const { kind: _, ...request } = readMap(fields, REQUEST);
  checkPayRequest(request);
  need(isMap(sigs));
  need(
    Object.keys(sigs).every((k) => k === "payee"),
    "QrFieldUnknown",
  );
  let slot;
  if (sigs.payee) {
    slot = map([
      ["digest", B32, true],
      ["count", U64, true],
    ]).read(sigs.payee);
    need(BigInt(slot.count) <= QR.SIG_PARTS, "QrTooLarge");
    need(slot.count !== "0");
  }
  const paths = keyPaths(request.pool?.bundle);
  need(bulk === undefined || paths.length, "QrFieldUnknown");
  let held;
  if (paths.length) {
    need(isMap(bulk) && typeof bulk.len === "bigint" && typeof bulk.k === "bigint" && isMap(bulk.pins));
    need(bulk.len <= QR.BULK && bulk.k <= QR.BULK_PARTS, "QrTooLarge");
    const pin = map([
      ["len", U64, true],
      ["hash", B32, true],
    ]);
    const pins = paths.map((p) => (need(p in bulk.pins), [p, pin.read(bulk.pins[p])]));
    const sum = pins.reduce((a, [, p]) => a + BigInt(p.len), 0n);
    const only = Object.keys(bulk.pins).length === paths.length && pins.every(([, p]) => p.len !== "0");
    need(only && sum <= QR.BULK, "QrPinRefused");
    need(Object.keys(bulk).length === 3, "QrFieldUnknown");
    // §5.4: the fragments' count is the length's own, so one object has one set of parts
    need(bulk.k > 0n && Number(bulk.k) === Math.ceil(Number(bulk.len) / QR.DATA_LEAST));
    held = { len: bulk.len, k: Number(bulk.k), pins };
  }
  return { request, slot, bulk: held };
}

function readFrame(m) {
  need(m.part === "sig" || m.part === "bulk");
  const f = map([
    ["part", TEXT, true],
    ["info", B32, true],
    ...(m.part === "sig" ? [["slot", TEXT, true]] : []),
    ["seq", U32, true],
    ["count", U64, true],
    ["len", U32, true],
    ["crc32", U32, true],
    ["data", BYTES, true],
  ]).read(m);
  const sig = f.part === "sig";
  need(!sig || f.slot === "payee");
  const [seq, count, len] = [f.seq, f.count, f.len].map(Number);
  need(count <= (sig ? QR.SIG_PARTS : QR.BULK_PARTS) && len <= (sig ? QR.SIG_PARTS * QR.DATA : QR.BULK), "QrTooLarge");
  need(count > 0 && len > 0);
  need(seq > 0 && !(sig && seq > count), "QrPartIndex");
  need(seq <= count, "QrNotBuilt");
  const one = Math.ceil(len / count);
  need(size(f.data) === one && (count - 1) * one < len);
  return { info: f.info, sig, seq, count, len, crc: f.crc32, data: f.data };
}

/** The object of `list`, or how many of its `count` frames are missing. */
function join(list, count) {
  const held = new Map();
  for (const f of list) {
    need(f.count === count, "QrPartCount");
    need(f.len === list[0].len && f.crc === list[0].crc, "QrPartConflict");
    need(!held.has(f.seq) || held.get(f.seq) === f.data, "QrPartConflict");
    held.set(f.seq, f.data);
  }
  if (held.size < count) return count - held.size;
  const all = concatBytes(...Array.from({ length: count }, (_, i) => fromHex(held.get(i + 1))));
  const { len, crc } = list[0];
  need(
    all.subarray(len).every((b) => b === 0),
    "QrNotCanonical",
  );
  const object = all.slice(0, len);
  need(String(crc32(object)) === crc, "QrBulkMismatch");
  return object;
}

/** The payload of `parts` (canonical bytes, any order): what `qrParts` takes. */
export function qrAssemble(parts) {
  need(parts.length <= QR.LINES && parts.every((p) => p.length <= QR.PART), "QrTooLarge");
  let info, held;
  const seen = [];
  for (const p of parts) {
    const m = open(p);
    if ("part" in m) seen.push(readFrame(m));
    else {
      need(!info || hex(info) === hex(p), "QrInfoConflict");
      info = p;
      held ??= readInfo(m);
    }
  }
  need(parts.length);
  need(info, "QrIncomplete");
  const bound = hex(infoHash(info));
  need(
    seen.every((f) => f.info === bound),
    "QrPartForeign",
  );
  const sigs = seen.filter((f) => f.sig);
  const bulks = seen.filter((f) => !f.sig);
  need((held.slot || !sigs.length) && (held.bulk || !bulks.length), "QrPartCount");
  const sig = held.slot && join(sigs, Number(held.slot.count));
  const bulk = held.bulk && join(bulks, held.bulk.k);
  need(typeof sig !== "number", "QrIncomplete");
  need(typeof bulk !== "number", bulks.length ? "QrIncomplete" : "QrBulkMissing");
  const out = { request: held.request };
  if (sig) {
    out.signature = { digest: held.slot.digest, sig: readMap(cborDecode(sig, QR.SIG_PARTS * QR.DATA), UASIG) };
  }
  if (bulk) {
    need(BigInt(bulk.length) === held.bulk.len, "QrBulkMismatch");
    const m = cborDecode(bulk, QR.BULK);
    out.payout = {};
    for (const [path, pin] of held.bulk.pins) {
      need(path in m, "QrBulkMissing");
      const k = BYTES.read(m[path]);
      need(String(size(k)) === pin.len && hex(keccak_256(fromHex(k))) === pin.hash, "QrBulkMismatch");
      out.payout[path] = k;
    }
    need(Object.keys(m).length === held.bulk.pins.length, "QrBulkMismatch");
  }
  return out;
}

// ------------------------------------------------------------------ the text forms (§4.1, §8.1)

const b64 = (b) => Buffer.from(b).toString("base64url");
const unb64 = (s) => {
  const b = Uint8Array.from(Buffer.from(s, "base64url"));
  need(b64(b) === s, "QrNotCanonical");
  return b;
};
const scheme = (line) => {
  need(line.length <= QR.LINE, "QrTooLarge");
  if (line.startsWith("scaas:")) return line.slice(6);
  const m = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(line);
  return refuse(!m ? "QrMalformed" : m[1].toLowerCase() === "scaas" ? "QrNotCanonical" : "QrNotScaas");
};

export const partToUri = (p) => "scaas:" + b64(p);
export const partFromUri = (line) => unb64(scheme(line));

/** A `.scaasqr` text: its lines in any order. */
export function qrFromText(s) {
  need(utf8ToBytes(s).length <= QR.FILE, "QrTooLarge");
  const lines = s
    .split("\n")
    .map((l) => l.replace(/\r$/, ""))
    .filter((l) => l !== "");
  need(lines.length <= QR.LINES, "QrTooLarge");
  return qrAssemble(lines.map((l) => (need(!scheme(l).includes("/")), partFromUri(l))));
}
export const qrToText = (p, dataMax) =>
  qrParts(p, dataMax)
    .map((x) => partToUri(x) + "\n")
    .join("");

const PLAIN = /^[A-Za-z0-9._~-]+$/;
const PATHS = { public: "pay", "amount-hidden": "pay-hidden", anonymous: "pay-anonymous" };
const samePair = (row, r) => row.chain_uid === r.chain_uid && row.chain_id === r.chain_id;

/** The table's own rule: one key a pair, one pair a key. */
export function checkChainKeys(rows) {
  need(rows.every((r) => /^[a-z0-9-]+$/.test(r.key)));
  need(new Set(rows.map((r) => r.key)).size === rows.length);
  need(new Set(rows.map((r) => `${r.chain_uid}/${r.chain_id}`)).size === rows.length);
  return rows;
}

/** The readable URI of an unsigned request, over the chain keys `rows`. */
export function qrReadable({ request: r, signature, payout }, rows) {
  checkPayRequest(r);
  const invoice =
    r.payment !== "public" && [r.meta, r.valid_until, r.tax_rate_ppm, r.tax_amount].some((x) => x !== undefined);
  need(!signature && !payout && !r.pool?.bundle && !invoice && r.token_policy === undefined, "QrNoReadableForm");
  const chain = rows.find((x) => samePair(x, r)) ?? refuse("ChainProfileMismatch");
  const [m, p] = [r.meta, r.pool];
  const q = [
    ["to", r.to],
    ["amount", r.amount],
    ["salt", m?.salt],
    ["pay_no", m?.pay_no],
    ["save", m && String(Number(m.save))],
    ["schema", m?.schema],
    ["body", m && m.schema !== "0" ? b64(fromHex(m.body)) : undefined],
    ["valid_until", r.valid_until],
    ["payer", r.payer],
    ["relayer", r.relayer],
    ["family", p?.family],
    ["kemVersion", p?.kemVersion],
    ["kemPkHash", p?.kemPkHash],
    ["kemPk", p && b64(fromHex(p.kemPk))],
    ["k", p?.k],
    ["a_k", p && b64(fromHex(p.a_k))],
  ].filter(([, v]) => v !== undefined);
  need(
    [r.token, ...q.map(([, v]) => v)].every((v) => PLAIN.test(v) && v !== "native"),
    "QrNoReadableForm",
  );
  const line = `scaas:${chain.key}/${r.token}/${PATHS[r.payment]}?${q.map(([k, v]) => `${k}=${v}`).join("&")}`;
  need(line.length <= QR.LINE, "QrNoReadableForm");
  return line;
}

/** A readable URI, accepted only where what it means gives the same text again. */
export function qrFromReadable(line, rows) {
  const [key, token, ...tail] = scheme(line).split("/");
  const at = tail.join("/").indexOf("?");
  need(token !== undefined && tail.length && at >= 0);
  const [kind, query] = [tail.join("/").slice(0, at), tail.join("/").slice(at + 1)];
  need(!/^receive(-hidden|-anonymous)?$/.test(kind), "QrNotBuilt");
  const payment = Object.keys(PATHS).find((k) => PATHS[k] === kind) ?? refuse("QrKindUnknown");
  const pairs = query.split("&");
  need(pairs.length <= 10, "QrTooLarge");
  need(token !== "native");
  need(PLAIN.test(token), "QrNotCanonical");
  const q = Object.create(null);
  for (const p of pairs) {
    const i = p.indexOf("=");
    const k = p.slice(0, i);
    need(i > 0 && PLAIN.test(p.slice(i + 1)) && !(k in q), "QrNotCanonical");
    q[k] = p.slice(i + 1);
  }
  const word = (k) => {
    if (q[k] === undefined) return undefined;
    need(/^0x[0-9a-f]*$/.test(q[k]), "QrNotCanonical");
    need(q[k].length === 66);
    return q[k];
  };
  const num = (k) => {
    if (q[k] === undefined) return undefined;
    need(/^[0-9]+$/.test(q[k]) && BigInt(q[k]) < 1n << 64n);
    return BigInt(q[k]).toString();
  };
  const raw = (k) => (q[k] === undefined ? undefined : hex(unb64(q[k])));
  const there = (o) => (need(Object.values(o).every((v) => v !== undefined)), o);
  const r = { payment };
  const chain = rows.find((x) => x.key === key);
  if (payment === "public") {
    need(q.save === undefined || q.save === "0" || q.save === "1");
    const save = q.save && q.save === "1";
    r.meta = there({
      salt: word("salt"),
      pay_no: word("pay_no"),
      save,
      schema: num("schema"),
      body: raw("body") ?? "0x",
    });
    r.valid_until = num("valid_until");
  }
  if (payment === "anonymous") {
    const [family, kemVersion, k] = ["family", "kemVersion", "k"].map(num);
    r.pool = there({ family, kemVersion, kemPkHash: word("kemPkHash"), kemPk: raw("kemPk"), k, a_k: raw("a_k") });
  }
  need(chain, "ChainProfileMismatch");
  Object.assign(r, { chain_uid: chain.chain_uid, chain_id: chain.chain_id, to: word("to"), token });
  need(r.to);
  Object.assign(r, { amount: q.amount, payer: word("payer"), relayer: q.relayer });
  const out = { request: Object.fromEntries(Object.entries(r).filter(([, v]) => v !== undefined)) };
  checkPayRequest(out.request);
  need(qrReadable(out, rows) === line, "QrNotCanonical");
  return out;
}

// ------------------------------------------------------------------ what a payee signs (§3.2)

const typed = (s) => s.split(",").map((f) => ({ type: f.split(" ")[0], name: f.split(" ")[1] }));
export const PAY_REQUEST_TYPES = Object.freeze({
  EIP712Domain: typed("string name,string version,uint256 chainId,bytes32 salt"),
  PaymentRequest: typed(
    "bytes32 chainUid,string token,bytes32 to,string payment,bool hasAmount,uint256 amount,bytes32 salt,bytes32 payNo," +
      "bool save,uint16 schema,bytes body,uint256 validUntil,bool hasTaxRate,uint32 taxRatePpm,bool hasTaxAmount," +
      "uint256 taxAmount,bytes32 payer,string relayer,PoolRequest pool,string tokenPolicy,TokenAmount[] tokens",
  ),
  PoolRequest: typed(
    "uint8 family,uint64 kemVersion,bytes32 kemPkHash,bytes kemPk,uint32 k,bytes aK,RequestBundle bundle",
  ),
  RequestBundle: typed("uint8 scope,uint64 version,bytes pqzKey,bytes32 pqzKeyHash,bytes openKem,bytes32 openKemHash"),
  TokenAmount: typed("string token,uint256 amount"),
});
export const PURPOSE_PAY_REQUEST = keccak_256(utf8ToBytes("scaas.ua.purpose.pay-request.v1"));

/** The digest a payee signs of `{ request, payout? }`: an absent field is its type's zero, `has…` tells one from the other. */
export function payRequestDigest({ request: r, payout }) {
  checkPayRequest(r);
  const { a_k: aK, bundle, ...pool } = r.pool ?? {};
  const keys = payout && { pqzKey: payout[PQZ_KEY], ...(payout[OPEN_KEM] && { openKem: payout[OPEN_KEM] }) };
  const { pay_no: payNo, ...meta } = r.meta ?? {};
  const given = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
  const message = given({
    chainUid: r.chain_uid,
    token: r.token,
    to: r.to,
    payment: r.payment,
    hasAmount: r.amount !== undefined,
    amount: r.amount,
    ...meta,
    payNo,
    validUntil: r.valid_until,
    hasTaxRate: r.tax_rate_ppm !== undefined,
    taxRatePpm: r.tax_rate_ppm,
    hasTaxAmount: r.tax_amount !== undefined,
    taxAmount: r.tax_amount,
    payer: r.payer,
    relayer: r.relayer,
    pool: r.pool && given({ ...pool, aK, bundle: bundle && { ...bundle, ...keys } }),
    tokenPolicy: r.token_policy,
    tokens: r.tokens,
  });
  return hashTypedData({
    types: PAY_REQUEST_TYPES,
    primaryType: "PaymentRequest",
    domain: { name: "SCaaS payment request", version: "1", chainId: r.chain_id ?? "0", salt: r.chain_uid },
    message,
  });
}

/** What a payee UA of `kind` signs: the request's digest under the request's own off-chain purpose. */
export const payRequestMessage = (kind, payload) => uaMessage(kind, PURPOSE_PAY_REQUEST, payRequestDigest(payload));
