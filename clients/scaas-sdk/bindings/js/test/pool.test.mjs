// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// zether-pool L6 Task 13, pqz-pool L6 Task 13: the pools' secrets in the browser (CLI-SDK-0002, docs/clients/scaas-sdk.md
// #pool-web-custody), over the browser release package ../pkg/web that run.sh builds with both pools and no test hooks. Two
// devices: two copies of the package, each its own wasm instance, store and handles, over one fake chain; the exporter alone has
// the fixture's wallet. Every rule runs for each pool, Zether != PQZ, and the last tests hold one against the other. Every
// refusal beside its control. Rows: smartcontracts/vectors/{zether-pool,pqz-pool}/browser.json (clients/clientkeys).
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { createHash, pbkdf2Sync } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { alias, capture, copies } from "./probe.mjs";
import { keccak256, seal } from "./seal.mjs";

const PKG = fileURLToPath(new URL("../pkg/web/", import.meta.url));
const vector = (f) =>
  JSON.parse(readFileSync(new URL(`../../../../../smartcontracts/vectors/${f}`, import.meta.url), "utf8"));
/** What the two pools differ in here: the calls' names, a view key's scope, its wire form's digest and longest length. */
const ZETHER = {
  F: vector("zether-pool/browser.json"),
  name: "zether",
  purpose: "scaas/zether/view-key/v1",
  digest: (body) => createHash("sha256").update("SCAAS-ZAP-VIEWKEY-V2").update(body).digest("hex"),
  longest: 78042,
  // `ivkSeed`, `o`, the KEM root
  secrets: [86, 118, 150],
  own: [0, 0, 0],
  scope: (scope) => ({ ...scope, token: ZETHER.F.token }),
  registryRead: "eth_getStorageAt",
  // another wallet's key
  shown: { own_seed: false },
  request: (pool, view) => pool.zether_anon_view_request(view, BigInt(ZETHER.F.ownVersion), null, true),
};
const PQZ = {
  F: vector("pqz-pool/browser.json"),
  name: "pqz",
  purpose: "scaas/pqz/view-key/v1",
  digest: (body) =>
    Buffer.from(keccak256(Buffer.concat([Buffer.from("SCAAS-PQZ-POOL-VIEWKEY-V2"), body]))).toString("hex"),
  longest: 78342,
  // `ivkSeed`, the first `o`, the KEM root
  secrets: [34, 66, 450],
  // the exporter's own spend slot holds the root beside `poolSeed`, as the seed in the same store gives both, until `lock`
  own: [0, 0, 1],
  scope: (scope) => scope,
  registryRead: "eth_call",
  shown: { confirmed: false, issues_nothing_here: false },
  request: (pool, view) => pool.pqz_anon_view_request(view, PQZ.F.token, BigInt(PQZ.F.ownVersion), null, false),
};
const POOLS = [ZETHER, PQZ];
// one wallet, UA, chain and token for both
const { F } = ZETHER;
for (const f of ["mnemonic", "ua", "kind", "chainId", "genesis", "chainUid", "token", "ownVersion"])
  assert.equal(PQZ.F[f], F[f], `the two files' ${f}`);
const REGISTRY = "0x" + "1e".repeat(20);
const TOKEN = PQZ.F.poolToken;
const STORAGE = {
  [REGISTRY]: { ...ZETHER.F.storage, ...PQZ.F.storage },
  [TOKEN.factory]: { [TOKEN.recordSlot]: TOKEN.record },
};
const WORDS = vector("ua/keys.json").mnemonics.find((m) => m.id === F.mnemonic).words;
const PASS = "river-otter-7 ünï";
const bytes = (h) => Uint8Array.from(Buffer.from(h.slice(2), "hex"));

// --- the chain: the registry's words and payment KEM views of the fixtures, every other word zero

const hashOf = (n) => (n === 0 ? F.genesis : "0x" + (0x7000 + n).toString(16).padStart(64, "0"));
const ZERO = "0x" + "00".repeat(32);
const HEAD = 100;
function block(n) {
  return {
    number: "0x" + n.toString(16),
    hash: hashOf(n),
    parentHash: n === 0 ? ZERO : hashOf(n - 1),
    timestamp: "0x68000000",
    difficulty: "0x0",
    totalDifficulty: "0x0",
    extraData: "0x",
    gasLimit: "0x3938700",
    gasUsed: "0x0",
    baseFeePerGas: "0x7",
    logsBloom: "0x" + "00".repeat(256),
    miner: "0x" + "00".repeat(20),
    mixHash: ZERO,
    nonce: "0x0000000000000000",
    receiptsRoot: ZERO,
    sha3Uncles: ZERO,
    size: "0x200",
    stateRoot: ZERO,
    transactions: [],
    transactionsRoot: ZERO,
    uncles: [],
  };
}
const word = (v) => BigInt(v).toString(16).padStart(64, "0");
const selector = (sig) => Buffer.from(keccak256(Buffer.from(sig))).toString("hex", 0, 4);
const COUNT = selector("paymentKemCount(bytes32,uint8)");
const VERSIONS = selector("paymentKemVersions(bytes32,uint8,uint256,uint256)");
const AT = selector("paymentKemAt(bytes32,uint8,uint64)");
// a pool with no association, no fee and the first hash matrix
const CONFIG = [32, 1, 0, 0, 0, 0, 0, 0, 288, 0, 0].map(word).join("");
const TOKEN_VIEWS = {
  [selector("poolOn()")]: "0x" + word(1),
  [selector("poolConfig()")]: "0x" + CONFIG,
  [selector("poolPsid()")]: TOKEN.psid,
};
/** A view of the pool's token, or a payment KEM view of the registry for the fixture's UA in the PQZ pool's family;
 *  undefined: another call. */
function view({ to, data, input }) {
  const call = (input ?? data).slice(2);
  const args = call.slice(8).match(/.{64}/g) ?? [];
  if (to.toLowerCase() === F.token) return TOKEN_VIEWS[call.slice(0, 8)];
  if (to.toLowerCase() !== REGISTRY || "0x" + args[0] !== PQZ.F.ua || args[1] !== word(2)) return undefined;
  const { kems } = PQZ.F;
  switch (call.slice(0, 8)) {
    case COUNT:
      return "0x" + word(kems.length);
    case VERSIONS: {
      const [from, n] = args.slice(2).map((x) => Number("0x" + x));
      const some = kems.slice(from, from + n);
      return "0x" + word(32) + word(some.length) + some.map((k) => word(k.version)).join("");
    }
    case AT: {
      const k = kems.find((x) => BigInt(x.version) === BigInt("0x" + args[2]));
      const pk = k.kemPk.slice(2); // scheme 1 B, the ML-KEM key 1,568 B (49 words), x25519 32 B
      const kem = word("0x" + pk.slice(0, 2)) + word(96) + pk.slice(-64) + word(1568) + pk.slice(2, -64);
      return "0x" + word(96) + k.kemPkHash.slice(2) + word(96 + kem.length / 2) + kem + word(0);
    }
    default:
      return undefined;
  }
}
function answer({ id, method, params }) {
  const ok = (result) => ({ jsonrpc: "2.0", id, result });
  switch (method) {
    case "eth_chainId":
      return ok("0x" + F.chainId.toString(16));
    case "eth_blockNumber":
      return ok("0x" + HEAD.toString(16));
    case "eth_getBlockByNumber":
      return ok(block(params[0].startsWith("0x") ? Number(params[0]) : HEAD));
    case "eth_getBlockByHash":
      return ok(params[0] === hashOf(HEAD) ? block(HEAD) : null);
    case "eth_getStorageAt": {
      const slot = "0x" + BigInt(params[1]).toString(16).padStart(64, "0");
      return ok(STORAGE[params[0].toLowerCase()]?.[slot] ?? ZERO);
    }
    case "eth_getCode":
      return ok(params[0].toLowerCase() === F.token ? TOKEN.code : "0x");
    case "eth_call": // no other generation holds the UA
      if (view(params[0])) return ok(view(params[0]));
      return { jsonrpc: "2.0", id, error: { code: 3, message: "execution reverted", data: "0x" } };
    default:
      return { jsonrpc: "2.0", id, error: { code: -32601, message: `the fake has no ${method}` } };
  }
}

/** A node of its own per device: `reads` are the methods asked since it was last emptied. */
async function node() {
  const reads = [];
  const server = createServer((req, res) => {
    const parts = [];
    req.on("data", (d) => parts.push(d));
    req.on("end", () => {
      const q = JSON.parse(Buffer.concat(parts).toString());
      const all = [q].flat();
      reads.push(...all.map((x) => x.method));
      const a = all.map(answer);
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(Array.isArray(q) ? a : a[0]));
    });
  });
  await new Promise((up) => server.listen(0, "127.0.0.1", up));
  return { reads, server, url: `http://127.0.0.1:${server.address().port}` };
}

// --- a device: a copy of the package, its instance, its SDK over its store and node

const made = { dirs: [], servers: [] };

/** A fresh copy of the package, taken by its name through its `exports`: its module, its instance and the sizes its glue
 *  asked the allocator for. */
async function fresh() {
  const dir = mkdtempSync(join(tmpdir(), "scaas-sdk-js-"));
  made.dirs.push(dir);
  cpSync(PKG, join(dir, "node_modules", "scaas-sdk-js"), { recursive: true });
  const require = createRequire(join(dir, "app.cjs"));
  const sdk = await import(pathToFileURL(require.resolve("scaas-sdk-js")));
  const wasm = readFileSync(join(PKG, "scaas_sdk_js_bg.wasm"));
  const asked = [];
  const counted = (e) => ({
    ...e,
    [MALLOC]: (len, align) => {
      asked.push(len);
      return e[MALLOC](len, align);
    },
  });
  const { instance, result } = await capture(() => sdk.default({ module_or_path: wasm }), counted);
  return { asked, dir, instance, require, result, sdk };
}

class MemStore {
  items = new Map();
  constructor(sdk) {
    this.sdk = sdk;
  }
  get(name) {
    const b = this.items.get(name);
    return b === undefined ? null : { bytes: b, rev: this.sdk.rev_of(b) };
  }
  put_if(name, prevRev, b) {
    const have = this.items.has(name) ? this.sdk.rev_of(this.items.get(name)) : undefined;
    if (have !== prevRev) throw new Error("Conflict");
    this.items.set(name, new Uint8Array(b));
  }
  delete(name) {
    this.items.delete(name);
  }
  lock() {
    return 1;
  }
  unlock() {}
}

/** An ordinary secret holding `data`, by the copy call. */
function secret(sdk, data) {
  const b = typeof data === "string" ? new TextEncoder().encode(data) : data.slice();
  const h = sdk.secret_new(b.length);
  sdk.secret_write(h, b);
  return h;
}

async function device() {
  const f = await fresh();
  const { sdk } = f;
  const { reads, server, url } = await node();
  made.servers.push(server);
  const chainProfile = {
    key: "local",
    family: "Evm",
    chain_id: BigInt(F.chainId),
    chain_uid: F.chainUid,
    rpc: [{ url, class: "Named", label: null, auth: null }],
    rpc_policy: "Failover",
    gateways: [],
    registry: REGISTRY,
    factory: TOKEN.factory,
    router: null,
    finality: "Finalized",
    tx_gas_cap: null,
    tokens: [],
    gas: sdk.gas_rows_default(),
    gas_opt_in: [],
    max_valid_secs: null,
    verifiers: [],
    verifier_policy: "Failover",
    dexes: [],
    wrappers: [],
    family_params: null,
    l1_fee: null,
    disabled_kinds: [],
  };
  const config = {
    expect_api: 1,
    need_features: sdk.features(),
    chain_profiles: [chainProfile],
    rp_id: null,
    limits: sdk.limits_default(),
    gas_tables: [],
  };
  const s = await sdk.open(config, new MemStore(sdk));
  const pool = s.confidential();
  const d = { ...f, pool, reads, s };
  /** A view key's scope of the pool `P` on this device. */
  d.scope = (P, k) =>
    P.scope({
      seed: d.seed,
      ua: F.ua,
      chain: "local",
      tier: k.tier === 2 ? "Full" : "Incoming",
      version: k.version === null ? null : BigInt(k.version),
    });
  return d;
}

let MALLOC, exporter, watcher;
const GLUE = readFileSync(join(PKG, "scaas_sdk_js.js"), "utf8");
/** The body of the glue's function `name`. */
function glue(name) {
  const at = GLUE.indexOf(`export function ${name}(`);
  assert.notEqual(at, -1, `the glue's ${name}`);
  return GLUE.slice(at, GLUE.indexOf("\n}\n", at));
}

/** A device with the fixture's wallet. */
async function exporting() {
  const d = await device();
  const { sdk, s } = d;
  const passphrase = secret(sdk, PASS);
  const info = await s.vault().import_words({ label: "main", words: secret(sdk, WORDS), vault_passphrase: passphrase });
  d.seed = info.id;
  // the shared version 1 and the token's own 7 of each pool, as the user confirms them (ZAP-0087, PQP-0126)
  for (const P of POOLS)
    await d.pool[`${P.name}_anon_dedications_confirm`](
      {
        seed: info.id,
        key: { Ua: { seed: info.id, kind: F.kind, account: 0, index: 0 } },
        chain: "local",
        token: F.token,
        version: 1n,
      },
      [{ chain_uid: F.chainUid, token: F.token, version: BigInt(F.ownVersion) }],
    );
  return d;
}

/** A device with a wallet of its own. */
async function watching() {
  const d = await device();
  const own = await d.s.vault().generate({ label: "Watch", vault_passphrase: secret(d.sdk, PASS) });
  d.seed = own.info.id;
  return d;
}

before(async () => {
  MALLOC = /passArray8ToWasm0\(\w+, wasm\.(\w+)\)/.exec(GLUE)[1];
  exporter = await exporting();
  watcher = await watching();
});

after(() => {
  for (const s of made.servers) s.close().closeAllConnections();
  for (const d of made.dirs) rmSync(d, { recursive: true });
});

/** The error's code (its message), or "Ok". */
async function code(run) {
  try {
    await run();
    return "Ok";
  } catch (e) {
    return e.message;
  }
}

/** The view key `k` of the pool `P` exported by `d` once the user confirmed its `check`: its handle and that `check`. */
async function exported(P, k, d = exporter) {
  const scope = d.scope(P, k);
  const terms = await d.pool[`${P.name}_anon_view_key_terms`](scope, null);
  const handle = await d.pool[`${P.name}_anon_view_key_export`](scope, null, terms.check);
  return { check: terms.check, handle };
}

/** A seal of the export `handle` to `kemPk`, its disclosure and recipient confirmed. */
const sealed = (handle, kemPk) =>
  exporter.sdk.pool_seal(exporter.sdk.pool_export_approve(handle, kemPk, true), handle, kemPk);

const imports = (P, handle, k = P.F.shared, told = true) =>
  watcher.pool[`${P.name}_anon_view_key_import`](handle, watcher.scope(P, k), told);
const shownOf = (P, view) => watcher.sdk[`${P.name}_anon_view_key_shown`](view);
const confirms = (P, view, check) => watcher.pool[`${P.name}_anon_view_key_check_confirm`](view, check);

const start = (P) => watcher.sdk.pool_receive_start(P.name);
const open = (session, s) => watcher.sdk.pool_receive_open(session, s);
const bound = (session) => watcher.sdk.pool_ciphertext_max(session);

/** `run` fails with `want` and the watcher's node is asked nothing. */
async function refused(want, run, what) {
  watcher.reads.length = 0;
  let given;
  assert.equal(await code(async () => (given = await run())), want, what);
  assert.equal(given, undefined, `${what}: no handle`);
  assert.deepEqual(watcher.reads, [], `${what}: no read`);
}

/** What a refused receive changes in a valid seal. */
const longer = (b) => Uint8Array.of(...b, 0);
const flipped = (b) => b.map((x, i) => (i === b.length - 1 ? x ^ 1 : x));
const change = (f, by) => (s) => ({ ...s, [f]: by(s[f]) });
const LENGTHS = [
  ["mlkemCt", "short", (b) => b.subarray(1)],
  ["mlkemCt", "long", longer],
  ["x25519Eph", "short", (b) => b.subarray(1)],
  ["x25519Eph", "long", longer],
];

for (const P of POOLS) {
  test(`${P.name}: a view key crosses to a watching device: only the seal is delivered`, async () => {
    for (const k of [P.F.shared, P.F.version, P.F.full]) {
      const what = `tier ${k.tier}, version ${k.version}`;
      const e = await exported(P, k);
      assert.equal(e.check, k.check, `${what}: the exporter's display`);
      await refused("Argument", () => imports(P, e.handle, k), `${what}: the exporter's handle alone`);
      const { session, kemPk } = start(P);
      assert.equal(kemPk.length, 1601);
      const s = JSON.parse(JSON.stringify(sealed(e.handle, kemPk), (_, v) => (v instanceof Uint8Array ? [...v] : v)));
      assert.deepEqual(Object.keys(s), ["version", "scheme", "mlkemCt", "x25519Eph", "ciphertext"]);
      for (const f of ["mlkemCt", "x25519Eph", "ciphertext"]) s[f] = Uint8Array.from(s[f]);
      const got = open(session, s);
      // the nodes' notice comes before the registry read
      await refused("ConfirmationMissing", () => imports(P, got, k, false), `${what}: the notice`);
      const view = await imports(P, got, k);
      assert.ok(watcher.reads.includes(P.registryRead), `${what}: the registry is read after it`);
      assert.deepEqual(watcher.sdk[`${P.name}_anon_view_key_scope`](view), {
        ...watcher.scope(P, k),
        version: k.version === null ? undefined : BigInt(k.version),
      });
      const shown = shownOf(P, view);
      assert.equal(shown.check, k.check, `${what}: the watcher's display`);
      for (const [f, want] of Object.entries(P.shown)) assert.equal(shown[f], want, `${what}: ${f}`);
      // the token's own version is 7, on every tier
      const ask = () => P.request(watcher.pool, view);
      assert.equal(await code(ask), "ViewKeyCheckUnconfirmed", what);
      await confirms(P, view, shown.check);
      assert.equal(await code(ask), "Ok", what);
    }
  });

  test(`${P.name}: a substituted key shows its own check, which the exporter's does not confirm`, async () => {
    for (const [name, form, want] of [
      ["genuine", P.F.genuine, "Ok"],
      ["altered", P.F.altered, "Argument"],
    ]) {
      const { session, kemPk } = start(P);
      const view = await imports(P, open(session, seal(kemPk, P.purpose, bytes(form))));
      const { check } = shownOf(P, view);
      const body = bytes(form).subarray(0, -32);
      assert.equal(check, "0x" + P.digest(body), name);
      assert.equal(await code(() => confirms(P, view, P.F.shared.check)), want, name);
    }
  });

  test(`${P.name}: the exporter: one approval, one export, one recipient, one seal`, async () => {
    const { sdk } = exporter;
    const [one, other] = [await exported(P, P.F.shared), await exported(P, P.F.version)];
    const [mine, theirs] = [start(P).kemPk, start(P).kemPk];
    assert.equal(await code(() => sdk.pool_export_approve(one.handle, mine, false)), "Argument", "declined");
    const approve = () => sdk.pool_export_approve(one.handle, mine, true);
    assert.equal(await code(() => sdk.pool_seal(approve(), one.handle, theirs)), "Argument", "another recipient");
    assert.equal(await code(() => sdk.pool_seal(approve(), other.handle, mine)), "Argument", "another export");
    const a = approve();
    assert.equal(await code(() => sdk.pool_seal(a, one.handle, mine)), "Ok", "the control");
    assert.equal(await code(() => sdk.pool_seal(a, one.handle, mine)), "Argument", "a second seal");
    assert.equal(await code(() => sdk.pool_receive_start("near")), "Argument", "a family without a pool");
  });

  test(`${P.name}: the watcher: one attempt per session, whatever comes of it`, async () => {
    const { handle } = await exported(P, P.F.shared);
    // the pool's longest view key: what this one holds, both lists at their caps
    const versions = Array.from({ length: 2048 }, (_, i) => word(i + 1).slice(-16));
    const entries = versions.slice(0, 1024).map((v) => F.chainUid.slice(2) + word("0x" + v).slice(-40) + v);
    const own = bytes(P.F.genuine).subarray(0, -112); // before its one entry, its two versions and `check`
    const body = Buffer.concat([own, Buffer.from("0400" + entries.join("") + "0800" + versions.join(""), "hex")]);
    const plain = Buffer.concat([body, Buffer.from(P.digest(body), "hex")]);
    const at = start(P);
    const full = seal(at.kemPk, P.purpose, plain);
    assert.equal(plain.length, P.longest);
    assert.equal(full.ciphertext.length, bound(at.session), "the bound is its seal");
    const longest = open(at.session, full);
    assert.equal(await code(() => imports(P, longest)), "Ok", "the control: the longest view key");
    assert.equal(bound(at.session), 0, "a spent session opens nothing");
    await refused("Argument", () => open(at.session, full), "a retry after it");

    const cases = [
      ["a changed tag", "SealOpen", change("ciphertext", flipped)],
      ["one byte over the bound", "Argument", (s) => ({ ...s, ciphertext: new Uint8Array(P.longest + 17) })],
      ...LENGTHS.map(([f, name, by]) => [`${f} one byte ${name}`, "Argument", change(f, by)]),
      ["another version", "SealVersion", (s) => ({ ...s, version: 2 })],
      ["no byte for a version", "Argument", (s) => ({ ...s, version: 257 })],
    ];
    for (const [what, want, by] of cases) {
      const { session, kemPk } = start(P);
      const s = sealed(handle, kemPk);
      await refused(want, () => open(session, by(s)), what);
      await refused("Argument", () => open(session, s), `${what}: the valid seal after it`);
      const next = start(P);
      assert.equal(await code(() => open(next.session, sealed(handle, next.kemPk))), "Ok", `${what}: the control`);
    }

    const [a, b] = [start(P), start(P)];
    const s = sealed(handle, a.kemPk);
    await refused("SealOpen", () => open(b.session, s), "another receiver");
    assert.equal(await code(() => open(a.session, s)), "Ok", "its own receiver");
  });

  test(`${P.name}: a receive copies no field before every length is checked`, async () => {
    const { handle } = await exported(P, P.F.shared);
    const { asked } = watcher;
    /** The sizes the glue asked for while it opened `s` (a changed valid seal, or one at the bound). */
    const copies = async (make) => {
      const { session, kemPk } = start(P);
      const s = make(kemPk);
      asked.length = 0;
      const got = await code(() => open(session, s));
      return { asked: [...asked], got, session: session.length };
    };
    const full = await copies((pk) => seal(pk, P.purpose, new Uint8Array(P.longest)));
    assert.equal(full.got, "Ok");
    // the session's text once for its pool's bound, once for the call itself
    const all = [full.session, full.session, 1568, 32, P.longest + 16];
    assert.deepEqual(full.asked, all, "the control: the session's text and every field");
    for (const [f, name, by] of [...LENGTHS, ["ciphertext", "over the bound", () => new Uint8Array(P.longest + 17)]]) {
      const r = await copies((pk) => change(f, by)(sealed(handle, pk)));
      assert.equal(r.got, "Argument", `${f} ${name}`);
      const text = f === "ciphertext" ? [r.session, r.session] : [r.session];
      assert.deepEqual(r.asked, text, `${f} ${name}: the ended session's text alone`);
    }
  });

  test(`${P.name}: no copy call reaches a pool handle, and no other secret is imported`, async () => {
    const { sdk } = watcher;
    const e = await exported(P, P.F.shared);
    const { session, kemPk } = start(P);
    const size = bytes(P.F.genuine).length;
    /** Both copy calls on the pool handle `h` of the device `d`, one after the other: refused, nothing read or written. */
    const closed = async (d, h, what) => {
      for (const len of [32, 96, size]) {
        const into = new Uint8Array(len).fill(0xa5);
        assert.equal(await code(() => d.sdk.secret_read(h, into)), "Argument", `${what}: read`);
        assert.ok(
          into.every((x) => x === 0xa5),
          `${what}: the buffer untouched`,
        );
        assert.equal(await code(() => d.sdk.secret_write(h, new Uint8Array(len))), "Argument", `${what}: write`);
      }
      for (const f of ["secret_id", "secret_len"])
        assert.equal(await code(() => d.sdk[f](h)), "Argument", `${what}: ${f}`);
    };
    await closed(exporter, e.handle, "the export");
    const s = sealed(e.handle, kemPk);
    await closed(watcher, session, "a live session");
    const got = open(session, s); // the session's key is as it was
    await closed(watcher, got, "the received key");
    const view = await imports(P, got);
    assert.equal(shownOf(P, view).check, P.F.shared.check, "the received key is as it was");
    await closed(watcher, view, "the imported view");
    assert.equal(shownOf(P, view).check, P.F.shared.check, "the view is as it was");

    // the ordinary handle holding the same bytes: both copies work, the import refuses it
    const plain = secret(sdk, bytes(P.F.genuine));
    const back = new Uint8Array(size);
    assert.equal(sdk.secret_read(plain, back), size);
    assert.deepEqual(back, bytes(P.F.genuine), "the control: the ordinary copies");
    await refused("Argument", () => imports(P, plain), "an ordinary handle");
    await refused("Argument", () => imports(P, bytes(P.F.genuine)), "raw bytes");
    await refused("Argument", () => imports(P, [...bytes(P.F.genuine)]), "raw bytes in an array");
    // the exporter's handle beside one of the watcher's with the same use and number
    const n = (h) => Number(h.split("/").at(-1));
    const last = await exported(P, P.F.shared);
    let mine = got;
    while (n(mine) < n(last.handle)) mine = start(P).session;
    await refused("Argument", () => imports(P, last.handle), "the exporter's handle");
    await refused("Argument", () => imports(P, session), "a session's handle");
    await refused("Argument", () => imports(P, view), "a view's handle");
    // released, a handle is gone; the export was never moved by any of it
    assert.ok(sdk.release(got) && !sdk.release(got));
    await refused("Argument", () => imports(P, got), "a released handle");
    assert.equal(await code(() => sealed(e.handle, start(P).kemPk)), "Ok", "the export is as it was");
  });

  test(`${P.name}: a released handle leaves no view key in wasm memory, a lock no secret`, async () => {
    const [from, to] = [await exporting(), await watching()];
    // the shared key's three secrets: `ivkSeed`, `o` and the KEM root, each by its second half: the allocator writes its free list
    // over the first bytes of a block given back and leaves the rest
    const own = P.secrets.map((at) => bytes(P.F.genuine).subarray(at + 16, at + 32));
    const held = ({ instance }) => own.map((part) => copies(instance, part));
    const all = (d, what) =>
      assert.ok(
        held(d).every((n, i) => n > (d === from ? P.own[i] : 0)),
        what,
      );
    const none = [0, 0, 0];
    // released with nothing run after it: no later call's stack lies over what the export left
    const first = await exported(P, P.F.shared, from);
    all(from, "the control: the live export");
    assert.ok(from.sdk.release(first.handle));
    assert.deepEqual(held(from), P.own, "the released export");
    const e = await exported(P, P.F.shared, from);
    const { session, kemPk } = to.sdk.pool_receive_start(P.name);
    const s = from.sdk.pool_seal(from.sdk.pool_export_approve(e.handle, kemPk, true), e.handle, kemPk);
    assert.ok(from.sdk.release(e.handle));
    assert.deepEqual(held(from), P.own, "the sealed export, released");

    assert.deepEqual(held(to), none, "the sealed key");
    const got = to.sdk.pool_receive_open(session, s);
    all(to, "the control: the live received key");
    const taken = (key) => to.pool[`${P.name}_anon_view_key_import`](key, to.scope(P, P.F.shared), true);
    const view = await taken(got);
    const second = await taken(got);
    assert.ok(to.sdk.release(got));
    all(to, "the control: the live view");
    assert.ok(to.sdk.release(view));
    all(to, "the control: another view of the same key");
    assert.ok(to.sdk.release(second));
    assert.deepEqual(held(to), none, "the released key and views");

    // `lock` leaves nothing of the wallet's either: its BIP-39 seed and the root its spend slot held
    const seed = pbkdf2Sync(WORDS, "mnemonic", 2048, 64, "sha512");
    assert.ok(copies(from.instance, seed) > 0, "the control: the open wallet's seed");
    for (const d of [from, to]) await d.s.vault().lock(d.seed);
    assert.deepEqual([copies(from.instance, seed), held(from), held(to)], [0, none, none], "after lock");
  });
}

test("each field crosses as a slice the glue copies through the allocator, never as a JS value", () => {
  const g = glue("pool_receive_open");
  const params = /\(([^)]*)\)/.exec(g)[1].split(", ");
  assert.deepEqual(params, ["session", "version", "scheme", "mlkem_ct", "x25519_eph", "ciphertext"]);
  assert.match(g, new RegExp(`passStringToWasm0\\(session, wasm\\.${MALLOC}`));
  for (const f of params.slice(3))
    assert.ok(g.includes(`passArray8ToWasm0(${f}, wasm.${MALLOC})`), `${f} is not copied by the glue`);
  assert.doesNotMatch(g, /addHeapObject|addToExternrefTable|addBorrowedObject/, "a JS value handed to the Rust body");
  const call = /wasm\.pool_receive_open\(([^)]*)\)/.exec(g)[1];
  assert.doesNotMatch(call, /\b(mlkem_ct|x25519_eph|ciphertext)\b/, "a field handed over uncopied");
});

test("one pool's session, key and view are refused by the other's calls", async () => {
  const views = {};
  for (const [P, O] of [
    [ZETHER, PQZ],
    [PQZ, ZETHER],
  ]) {
    const what = `${P.name}'s in ${O.name}'s`;
    const e = await exported(P, P.F.shared);
    // the exporter's seal is under its own pool's purpose, whichever session's key it went to
    const [mine, theirs] = [start(P), start(O)];
    await refused("SealOpen", () => open(theirs.session, sealed(e.handle, theirs.kemPk)), `${what}: a seal`);
    const got = open(mine.session, sealed(e.handle, mine.kemPk));
    await refused("Argument", () => imports(O, got), `${what}: a received key`);
    const view = await imports(P, got);
    // the exporter's own export handle, in the other pool's import on its own device
    const back = () => exporter.pool[`${O.name}_anon_view_key_import`](e.handle, exporter.scope(O, O.F.shared), true);
    assert.equal(await code(back), "Argument", `${what}: an export`);
    const control = () =>
      exporter.pool[`${P.name}_anon_view_key_import`](e.handle, exporter.scope(P, P.F.shared), true);
    assert.equal(await code(control), "Ok", `${what}: the control: an export in its own`);
    assert.equal(await code(() => shownOf(O, view)), "Argument", `${what}: a view, by its accessor`);
    await refused("Argument", () => O.request(watcher.pool, view), `${what}: a view`);
    await refused("Argument", () => confirms(O, view, P.F.shared.check), `${what}: a view's check`);
    assert.equal(shownOf(P, view).check, P.F.shared.check, `${what}: the view is as it was`);
    views[P.name] = view;
    // under the session's own purpose, the other pool's bytes open and are no key of it
    const s = start(P);
    const foreign = open(s.session, seal(s.kemPk, P.purpose, bytes(O.F.genuine)));
    assert.equal(await code(() => imports(P, foreign)), "Argument", `${what}: the other's bytes`);
  }
  assert.ok(views.zether.startsWith("zether/view/") && views.pqz.startsWith("pqz/view/"));
});

test("each session has its own pool's bound", async () => {
  const sizes = { zether: ZETHER.longest + 16, pqz: PQZ.longest + 16 };
  assert.ok(sizes.zether < sizes.pqz);
  const { asked } = watcher;
  for (const P of POOLS) assert.equal(bound(start(P).session), sizes[P.name], P.name);
  // a seal PQZ's session opens is over the bound of Zether's, and nothing of it is copied
  const plain = new Uint8Array(PQZ.longest);
  const pqz = start(PQZ);
  assert.equal(await code(() => open(pqz.session, seal(pqz.kemPk, PQZ.purpose, plain))), "Ok", "the control");
  const zether = start(ZETHER);
  const s = seal(zether.kemPk, ZETHER.purpose, plain);
  asked.length = 0;
  await refused("Argument", () => open(zether.session, s), "PQZ's length on Zether's session");
  assert.ok(!asked.includes(sizes.pqz), "not copied");
  for (const no of ["", "pqz/session/0/1", (await exported(PQZ, PQZ.F.shared)).handle])
    assert.equal(bound(no), 0, "no live session of this instance");
});

test("the browser package gives no way to the instance or its memory", async () => {
  const f = await fresh();
  const { instance, sdk } = f;
  assert.equal(f.result, undefined, "the loader gives nothing");
  // no other file of the package is an entry
  for (const at of ["scaas_sdk_js.js", "scaas_sdk_js_bg.wasm", "index.js"])
    assert.throws(() => f.require.resolve(`scaas-sdk-js/${at}`), { code: "ERR_PACKAGE_PATH_NOT_EXPORTED" }, at);
  // loaded already, wasm-bindgen's own loaders answer with the instance's exports
  assert.equal(await sdk.default(), undefined, "nor a second load");
  const module = readFileSync(join(PKG, "scaas_sdk_js_bg.wasm"));
  assert.equal(sdk.initSync({ module }), undefined, "nor the synchronous loader");
  // the control: the check sees each of them
  const { exports } = instance;
  for (const [what, v] of Object.entries({
    instance,
    exports,
    memory: exports.memory,
    call: exports.pool_receive_open,
    view: { a: [new Uint8Array(exports.memory.buffer, 0, 1)] },
    getter: {
      get memory() {
        return exports.memory;
      },
    },
    "a getter that throws": {
      get memory() {
        throw new Error("no word of what it gives");
      },
    },
  }))
    assert.notEqual(alias(v, instance), null, `the control: ${what}`);

  /** Every export, and what each one without a parameter gives. */
  const walk = async () => {
    for (const [name, v] of Object.entries(sdk)) {
      assert.equal(alias(v, instance), null, name);
      if (typeof v !== "function" || v.length > 0 || Function.prototype.toString.call(v).startsWith("class")) continue;
      assert.equal(alias(await v(), instance), null, `${name}()`);
    }
  };
  await walk();
  // the byte results, before and after the memory grew
  const { kemPk, session } = sdk.pool_receive_start(ZETHER.name);
  const p = seal(kemPk, ZETHER.purpose, bytes(ZETHER.F.genuine));
  assert.equal(typeof sdk.pool_receive_open(session, p), "string");
  const e = await exported(ZETHER, ZETHER.F.shared);
  const s = sealed(e.handle, start(ZETHER).kemPk);
  const results = [
    [instance, { kemPk }],
    [exporter.instance, s],
  ];
  for (const [i, v] of results) assert.equal(alias(v, i), null, "a byte result");
  const held = structuredClone({ kemPk, s });
  for (const i of new Set(results.map((r) => r[0]))) i.exports.memory.grow(1);
  for (const [i, v] of results) assert.equal(alias(v, i), null, "a byte result after growth");
  assert.deepEqual({ kemPk, s }, held, "its bytes are its own");
  await walk();
});
