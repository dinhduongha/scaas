#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2 Task 28 Steps 1-2: the pool's deploy e2e on the local Nethermind copy (pqz-core/nethermind/chain/copy.sh,
the plugin with ops 8-15 and the pool schedule), with REAL proofs over the statements the deployed tokens' views return.

script/pqz/e2e.py is imported unchanged and deploys (its sections 1-3: verifiers, registry, factory, the releases of
Task 27 with the sink pointer, the PQZ holders with real R_REG proofs); its section 7 is replaced by `pool`:
  - the pool tokens, each created on e2e's factory with every PqzPoolConfig field named, the depositor (alice) funded by
    one proof-free shield (the TRIVIAL account the stage reads, controller Q3);
  - the fixture file of those tokens, written from their views in the schema of entries-fixture.json into a `mktemp -d`
    directory (never into smartcontracts/vectors/), and Task 9's stage `pqz-pool-vectors entries --dir` run on it: the
    stage's rows, its statements and its pool proofs (ops 8-12 and 14); step 1's op-1 proof by `pqz_prove`;
  - every row sent in its token's order: each statement view equal to the stage's statement before the send, each
    accepted call alone in its block, every root read from the token after a tree write equal to the stage's and to a
    rebuild from the token's own leaves by the hash generator's reference permutation (gen_pool_hash.py), which is not
    the plugin's code; each refusal row answering its named error by eth_call;
  - the gas of each accepted entry from its receipt (Step 2's rows).
Progress lines per step (`ok N/M`, `FAIL`); addresses and transaction hashes only; the full log in a git-ignored file.
  python3 -I script/pqz/pool_e2e.py --rpc http://<copy signer>:8545 --log <git-ignored log> [--summary <file>]
Env: EVM_OUT (the release build, as e2e.py), POOL_VECTORS (the stage binary built at the copy's set with features
prove,test-hooks,pqzh), PQZ_PROVE (pqz_prove). Test keys 0x…01-0x…03 and e2e's test seeds only. UNAUDITED."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import e2e as E  # noqa: E402

K = E.K
ROOT, EVM = E.ROOT, E.EVM
SET = K.SET
VEC = os.path.join(ROOT, "smartcontracts/vectors/pqz-pool")
sys.path.insert(0, os.path.join(ROOT, "pqz-core/params/sets"))
import gen_pool_hash as GH  # noqa: E402  (the reference permutation; not the plugin's code)

MAX_SHIELDED, FUND, MAX_FEE = 1 << 60, 1 << 50, 1 << 32
DENOMS = [1_000_000, 1_000_000_000]
GAS = []  # (token, entry, relation, tx, regular, state, total) per accepted call
DEP = []

_dinit0 = E.Deployer.__init__


def _dinit(self, *a, **k):
    _dinit0(self, *a, **k)
    DEP.append(self)


E.Deployer.__init__ = _dinit
_send0 = E.Sender.send


def _send(self, to, data, what, gas=None):
    """e2e's limit (estimate x 1.5 + 300 k, at most the head's gas limit), kept under the next blocks' limit: the copy's
    signer moves the limit from its genesis 200 M toward its target, about 1/1024 a block, so a transaction asked at
    the head's limit stays pending once the limit falls (seen on this copy: registration bob, nonce 0xca)."""
    if gas is None:
        tx = {"from": self.addr, "data": "0x" + data.hex(), **({"to": to} if to else {})}
        try:
            est = int(E.rpc("eth_estimateGas", [tx]), 16)
            lim = int(E.rpc("eth_getBlockByNumber", ["latest", False])["gasLimit"], 16)
            gas = min(lim - lim // 128, int(est * 1.5) + 300_000)
        except RuntimeError:
            gas = None  # e2e's own path reports the refused estimate
    return _send0(self, to, data, what, gas)


E.Sender.send = _send


# ------------------------------------------------------------------ the ABI, from the release build's artifacts


def _abi(name, src=None):
    return json.load(open(os.path.join(EVM, E.OUT_DIR, (src or name) + ".sol", name + ".json")))["abi"]


def ty(p):
    """An ABI parameter as e2e's encoder notation ("w", "b", ("a", T), ("t", [...]); a fixed array is a static tuple)."""
    t = p["type"]
    if t.endswith("]"):
        base, n = t[: t.rindex("[")], t[t.rindex("[") + 1 : -1]
        e = ty(dict(p, type=base))
        return ("a", e) if n == "" else ("t", [e] * int(n))
    if t == "tuple":
        return ("t", [ty(c) for c in p["components"]])
    return "b" if t in ("bytes", "string") else "w"


def canon(p):
    t = p["type"]
    if t.startswith("tuple"):
        return "(" + ",".join(canon(c) for c in p["components"]) + ")" + t[5:]
    return t


def val(p, v):
    """A JSON value (the stage's rows, named fields) as e2e's encoder value for ABI parameter `p`."""
    t = p["type"]
    if t.endswith("]"):
        base = dict(p, type=t[: t.rindex("[")])
        return [val(base, x) for x in v]
    if t == "tuple":
        # a field the row leaves out is empty (the stage refuses openings: `openingTo` / `openingAuditor` are absent)
        return [val(c, v[c["name"]]) if c["name"] in v else zero_of(c) for c in p["components"]]
    if t in ("bytes", "string"):
        return v if t == "string" else bytes.fromhex(v[2:])
    if t == "bool":
        return 1 if v else 0
    if t.startswith("bytes"):
        return bytes.fromhex(v[2:]).ljust(32, b"\0")
    return int(v, 0) if isinstance(v, str) else int(v)


def unval(p, raw):
    """A decoded value (e2e.adec) of ABI parameter `p` as a JSON-like value: tuples as dicts by field name."""
    t = p["type"]
    if t.endswith("]"):
        base = dict(p, type=t[: t.rindex("[")])
        return [unval(base, x) for x in raw]
    if t == "tuple":
        return {c["name"]: unval(c, x) for c, x in zip(p["components"], raw, strict=True)}
    if t in ("bytes",):
        return "0x" + raw.hex()
    if t == "string":
        return raw.decode()
    if t == "bool":
        return raw != bytes(32)
    if t == "address":
        return "0x" + raw[12:].hex()
    if t.startswith("bytes"):
        return "0x" + raw.hex()
    return int.from_bytes(raw, "big")


class Abi:
    def __init__(self, *arts):
        self.fs = {}
        for a in arts:
            for f in _abi(*a):
                if f["type"] == "function":
                    self.fs.setdefault((f["name"], len(f["inputs"])), f)

    def f(self, name, n=None):
        hits = [f for (k, m), f in self.fs.items() if k == name and (n is None or m == n)]
        if n is None and len(hits) > 1:  # the direct entry, not its signed twin (a UAEnvelope first)
            hits = [f for f in hits if "UAEnvelope" not in f["inputs"][0].get("internalType", "")]
        if len(hits) != 1:
            raise KeyError(f"ABI: {name}/{n}: {len(hits)} matches")
        return hits[0]

    def sig(self, f):
        return f"{f['name']}({','.join(canon(i) for i in f['inputs'])})"

    def cd(self, name, *vals, n=None):
        f = self.f(name, len(vals) if n is None else n)
        return E.cd(self.sig(f), [ty(i) for i in f["inputs"]], *vals)

    def view(self, to, name, *vals, block="latest"):
        f = self.f(name, len(vals))
        d = bytes.fromhex(E.rpc("eth_call", [{"to": to, "data": "0x" + self.cd(name, *vals).hex()}, block])[2:])
        out = E.adec(("t", [ty(o) for o in f["outputs"]]), d)
        r = [unval(o, x) for o, x in zip(f["outputs"], out, strict=True)]
        return r[0] if len(r) == 1 else r


TOK = None  # Abi of the kind 4 face (every pool entry and view)


def dg(d):
    """A PqzPoolDigest (w0, w1) as a pair of 32-byte words."""
    w = d if isinstance(d, (list, tuple)) else (d["w0"], d["w1"])
    return tuple(int(x, 0) if isinstance(x, str) else int(x) for x in w)


# ------------------------------------------------------------------ the tokens


def create_pool(sd, fac, aud, kind, name, pool, amode, cfg_reg=None):
    """`createToken` of kind 4 or 12 / 13 on e2e's factory: e2e's TokenConfig with `maxShielded` 2^60 and the pool's
    nine fields named (`pool`: mode, hashMatrix, hashKind, ragequitMode, associationMode, aspUA, auditorLink,
    denominations, maxFee). PRECOMPILE verifying, proofStore NONE, no fee, no own key."""
    conf = [aud.ua if amode else b"", E.SCALE, MAX_SHIELDED, E.FEE, 0, amode, E.MIN_DECOY] + [0] * 8
    p = [
        pool["mode"],
        pool["hashMatrix"],
        pool.get("hashKind", 0),
        pool["ragequitMode"],
        pool["associationMode"],
        pool.get("aspUA", 0),
        1 if pool.get("auditorLink") else 0,
        pool.get("denominations", []),
        pool.get("maxFee", 0),
    ]
    c = [
        name,
        name[:8],
        6,
        1 | 2 | 4 | (1 << 24),
        0,
        sd.addr,
        [sd.addr, 0, 0, 0, 0, 0],
        0,
        0,
        [],
        [0, 0],
        conf + [p, [0, []] + [0] * 5],
        0,
        0,
        0,
        0,
        cfg_reg or [0, 0, 0, 0, 0],
    ]
    data = E.cd(
        "createToken(uint8,uint64,bytes,bytes32)", ["w", "w", "b", "w"], kind, 1, E.encs([E.CFG], [c]), salt_of(name)
    )
    r = sd.send(fac, data, f"createToken {name} (kind {kind})")
    lg = next(x for x in r["logs"] if x["address"].lower() == fac.lower())
    t = "0x" + lg["topics"][1][-40:]
    E.log(f"      {name} at {t}")
    return t


RUN = str(time.time_ns()).encode()  # this run's salt part: a rerun on the same factory (--reuse) creates fresh tokens


def salt_of(name):
    return E.kc(name, RUN)


def fund(sd, t, ua, units):
    """The depositor's TRIVIAL account (controller Q3): public units minted to the deployer, one proof-free shield."""
    sd.send(
        t, E.cd("mint(address,uint256,bytes32)", ["w", "w", "w"], sd.addr, units * E.SCALE, E.chain_word(t)), "mint"
    )
    sd.send(t, E.cd(E.API["shield"], ["w", "w"], ua, units), f"mtxShield({units:#x}) to the depositor")


# ------------------------------------------------------------------ the fixture file (entries-fixture.schema.json)


def _data(ptr):
    return bytes.fromhex(E.rpc("eth_getCode", [ptr, "latest"])[2:])[1:]


def separator(t):
    _, name, ver, cid, vc, salt, _ = TOK.view(t, "eip712Domain")
    th = E.keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)")
    head = th + E.keccak256(name.encode()) + E.keccak256(ver.encode())
    return E.keccak256(head + E.W(cid) + E.W(int(vc, 16)) + bytes.fromhex(salt[2:]))


def key_of(reg, t, ua):
    """The key version and pointer `t` reads for `ua` (PqzCore._keyOf): the registry key on a PRECOMPILE token."""
    w = E.words(E.call(reg, E.cd("pqzKeyOf(bytes32)", ["w"], ua)))
    return int.from_bytes(w[0], "big"), "0x" + w[1][12:].hex()


def account(reg, t, ua):
    kv, _ = key_of(reg, t, ua)
    a = TOK.view(t, "pqzAccount", ua, kv)
    pend = [TOK.view(t, "pqzPendingCt", ua, kv, i) for i in range(a["rolled"], a["pendingCount"])]
    return {
        "ua": "0x" + ua.hex(),
        "keyVersion": kv,
        "sendCounter": a["sendCounter"],
        "pendingCount": a["pendingCount"],
        "rolled": a["rolled"],
        "floor": a["floor"],
        "accUnits": a["accUnits"],
        "acc": TOK.view(t, "pqzAcc", ua, kv),
        "pending": pend,
    }


def fixture(reg, toks, uas):
    """The fixture file's object, every word read from the live tokens and the registry (as PqzPoolEntriesFixture's
    `_render`); `toks`: [(variant, kind, address, depositor UA)], `uas`: [(UA, label)]."""
    ts = []
    for variant, kind, t, dep in toks:
        vc = TOK.view(t, "pqzVerifyConfig")
        _, ptr, _ = TOK.view(t, "poolSink")
        ts.append(
            {
                "variant": variant,
                "kind": kind,
                "address": t.lower(),
                "create3Salt": "0x" + salt_of(variant).hex(),
                "domainSeparator": "0x" + separator(t).hex(),
                "verifyMode": vc["pqzVerifyMode"],
                "auditorMode": TOK.view(t, "auditorMode"),
                "valuePsid": TOK.view(t, "proofSystemId"),
                "verifierFee": vc["verifierFee"],
                "opening": vc["pqzOpening"],
                "poolConfig": TOK.view(t, "poolConfig"),
                "pi": [str(x) for x in TOK.view(t, "poolConstant")],
                "poolPsid": TOK.view(t, "poolPsid"),
                "sinkPointerDataHash": "0x" + E.keccak256(_data(ptr)).hex(),
                "withdrawForm": TOK.view(t, "poolWithdrawForm"),
                "assocStep": TOK.view(t, "poolAssocStep"),
                "auditorUA": TOK.view(t, "auditorUA"),
                "auditorEpoch": TOK.view(t, "auditorState")["epoch"]
                if isinstance(TOK.view(t, "auditorState"), dict)
                else TOK.view(t, "auditorState")[0],
                "shieldScale": str(TOK.view(t, "shieldScale")),
                "depositor": account(reg, t, dep),
                "holderKeys": [],
            }
        )
    us = []
    for u, label in uas:
        kv, ptr = key_of(reg, None, u.ua)
        us.append(
            {
                "ua": "0x" + u.ua.hex(),
                "seedLabel": label,
                "kind": int.from_bytes(E.words(E.call(reg, E.cd("kindOf(bytes32)", ["w"], u.ua)))[0], "big"),
                "signingKeyHash": "0x" + E.keccak256(u.mlpk).hex(),
                "pqzKey": "0x" + _data(ptr).hex(),
                "pqzKeyVersion": kv,
            }
        )
    return {
        "comment": "Written by smartcontracts/evm/script/pqz/pool_e2e.py from the deployed tokens' views (Task 28 Step 1). UNAUDITED.",
        "set": SET,
        "chainId": E.CTX[0],
        "chainUid": "0x" + E.CTX[1].hex(),
        "registry": reg.lower(),
        "tokens": ts,
        "uas": us,
    }


def stage(fx, tokens=None):
    """Task 9's stage on the fixture: entries.json and its row files, in a run-time temp directory."""
    d = tempfile.mkdtemp(prefix="pool-e2e-")
    os.makedirs(os.path.join(d, SET))
    json.dump(fx, open(os.path.join(d, SET, "entries-fixture.json"), "w"), indent=1)
    for f, to in (
        ("entries-fixture.schema.json", "entries-fixture.schema.json"),
        (f"{SET}/typed.json", f"{SET}/typed.json"),
    ):
        with open(os.path.join(VEC, f), "rb") as i, open(os.path.join(d, to), "wb") as o:
            o.write(i.read())
    b = os.environ.get("POOL_VECTORS") or os.path.join(ROOT, f"pqz-core/ffi/target/{SET}/release/pqz-pool-vectors")
    if not os.access(b, os.X_OK):
        raise SystemExit(f"POOL_VECTORS_MISSING {b}: build pqz-pool-vectors at {SET} (features prove,test-hooks,pqzh)")
    cmd = [b, "entries", "--dir", d] + (["--tokens", ",".join(tokens)] if tokens else [])
    t0 = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ, PQZ_SET=SET))
    E.check(
        r.returncode == 0, f"stage entries on the chain's fixture ({time.time() - t0:.0f} s): {r.stdout.strip()[-300:]}"
    )
    if r.returncode:
        raise SystemExit(r.stderr[-2000:])
    return d, json.load(open(os.path.join(d, SET, "entries.json")))


# ------------------------------------------------------------------ EIP-712 (the pool's signed structs, PqzPoolTyped)

_DELIV = "PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)"
_DIG = "PqzPoolDigest(uint256 w0,uint256 w1)"
_RQ = (
    "PqzPoolRagequit(bytes32 chainUid,address token,bytes32 depositor,uint64 depositNo,uint32 leafIndex,"
    "PqzPoolDigest nullifier,uint8 payout,uint64 amount,uint64 keyVersion,bytes16 salt,bytes32 openingsHash,"
    "uint64 validUntilBlock)"
)
_PUB = (
    "PqzPoolPublicDeposit(bytes32 chainUid,address token,bytes32 depositor,uint64 denomination,uint8 passed,"
    "PqzPoolDigest precommitment,bytes16 salt,PqzPoolDelivery delivery,uint256 batch,uint256 nonce,uint64 validUntilBlock)"
)
_ASP = "PqzPoolAspRoot(bytes32 chainUid,address token,PqzPoolDigest root,uint256 batch,uint256 nonce,uint64 validUntilBlock)"
TYPES = {}
for _s in (_DELIV, _DIG, _RQ, _PUB, _ASP):
    TYPES[_s[: _s.index("(")]] = [tuple(x.split()) for x in _s[_s.index("(") + 1 : -1].split(",")]


def type_string(name):
    deps, todo = set(), [name]
    while todo:
        for t, _ in TYPES[todo.pop()]:
            if t in TYPES and t not in deps and t != name:
                deps.add(t)
                todo.append(t)
    enc = lambda n: f"{n}({','.join(f'{t} {f}' for t, f in TYPES[n])})"  # noqa: E731
    return enc(name) + "".join(enc(d) for d in sorted(deps))


def hash_struct(name, v):
    out = E.keccak256(type_string(name).encode())
    for t, f in TYPES[name]:
        x = v[f]
        if t in TYPES:
            out += hash_struct(t, x)
        elif t == "bytes":
            out += E.keccak256(bytes.fromhex(x[2:]))
        elif t.startswith("bytes") and t != "bytes32":
            out += bytes.fromhex(x[2:]).ljust(32, b"\0")
        else:
            out += E.W(x if not isinstance(x, bool) else int(x))
    return E.keccak256(out)


def typed(t, ctx):
    return E.keccak256(b"\x19\x01" + separator(t) + ctx)


P_POOL = E.keccak256(b"scaas.ua.purpose.pqz-pool.v1")


# ------------------------------------------------------------------ the rows


class Rows:
    """One fixture token's rows, sent in order (each accepted call alone in its block), checked as they land."""

    def __init__(self, pq, sd, reg, U, d, tk, by_ua):
        self.pq, self.sd, self.reg, self.U, self.d, self.tk = pq, sd, reg, U, d, tk
        self.t = tk["address"]
        self.by_ua = by_ua  # UA id (hex) -> e2e UA
        self.prev = None

    def file(self, r):
        return json.load(open(os.path.join(self.d, SET, r["rowFile"])))

    def stmt_ok(self, r, got):
        f = self.file(r)
        st = bytes.fromhex(f["stmt"][2:])
        E.check(
            got == st,
            f"{self.tk['variant']} row {r['k']} {r['entry']}: the token's statement view = the stage's ({len(st):,} B)",
        )
        return st, bytes.fromhex(f["proof"][2:]) if f.get("proof") else None

    def send(self, r, data, what):
        """`data` sent alone in a block of its own (transactionIndex 0), then its receipt's gas recorded."""
        E.wait_block(int(E.rpc("eth_blockNumber"), 16) + 1)
        rc = self.sd.send(self.t, data, f"{self.tk['variant']} row {r['k']} {what}")
        E.check(rc["transactionIndex"] == "0x0", f"row {r['k']}: alone in its block (transactionIndex 0)")
        GAS.append(
            dict(
                token=self.tk["variant"],
                k=r["k"],
                entry=r["entry"],
                relation=r["relation"],
                tx=rc["transactionHash"],
                gasUsed=int(rc["gasUsed"], 16),
                extra={k: v for k, v in rc.items() if "gas" in k.lower() and k not in ("gasUsed", "cumulativeGasUsed")},
                merkle=len(r["merkle"]),
            )
        )
        return rc

    def after(self, r):
        """The row's recorded words after it landed, read from the token: the note root, the association root,
        and the tree rebuilt from the token's own leaves by the reference permutation."""
        if "root" in r:
            roots, n = TOK.view(self.t, "poolRoots")
            got = roots[(n - 1) % 30]
            E.check(dg(got) == dg(r["root"]), f"row {r['k']}: poolRoots' latest = the stage's root")
            nxt = TOK.view(self.t, "poolNextIndex")
            leaves = TOK.view(self.t, "poolLeaves", 0, nxt)
            want = rebuild(self.tk["poolConfig"]["hashMatrix"], leaves)
            E.check(
                dg(got) == want, f"row {r['k']}: the note root = the rebuild of its {nxt} leaves (gen_pool_hash.py)"
            )
        if "assocRoot" in r:
            roots, n, _ = TOK.view(self.t, "poolAssocRoots")
            got = roots[(n - 1) % 30]
            E.check(dg(got) == dg(r["assocRoot"]), f"row {r['k']}: poolAssocRoots' latest = the stage's root")
        if "leafIndex" in r and r["entry"] != "mtxPoolRagequit":
            E.check(
                TOK.view(self.t, "poolNextIndex") == r["leafIndex"] + 1, f"row {r['k']}: poolNextIndex = leafIndex + 1"
            )

    def refusal(self, r):
        """A refusal row: the entry's call answering the named error by eth_call (the token's form refuses it first)."""
        name = r["refusal"][: r["refusal"].index("(")]
        f = TOK.f(r["entry"])
        zero = [zero_of(i) for i in f["inputs"]]
        if f["inputs"][0]["type"] == "tuple":
            names = [c["name"] for c in f["inputs"][0]["components"]]
            if "chainUid" in names:
                zero[0][names.index("chainUid")] = E.CTX[1]
            if "token" in names:
                zero[0][names.index("token")] = self.t
        data = E.cd(TOK.sig(f), [ty(i) for i in f["inputs"]], *zero)
        try:
            E.rpc("eth_call", [{"from": self.sd.addr, "to": self.t, "data": "0x" + data.hex()}, "latest"])
            E.check(False, f"row {r['k']} {r['entry']}: refused {r['refusal']}")
        except RuntimeError as e:
            want = E.sel(ERRS.get(name, name + "()")).hex()
            E.check(want in str(e), f"row {r['k']} {r['entry']}: refused {r['refusal']} ({str(e)[-120:]})")

    def run(self):
        for r in self.tk["rows"]:
            if r.get("refusal"):
                self.refusal(r)
                continue
            try:
                getattr(self, "e_" + r["entry"])(r)
            except Exception as e:  # noqa: BLE001  (a row's failure is recorded; the token's later rows depend on it)
                E.check(False, f"{self.tk['variant']} row {r['k']} {r['entry']}: {type(e).__name__}: {str(e)[:300]}")
                return
            self.after(r)

    # -- the entries

    def e_mtxPoolDepositHidden(self, r):
        a = r["args"]
        f = TOK.f("mtxPoolDepositHidden")
        ps = f["inputs"]
        tv, cv, dv = val(ps[0], a["t"]), val(ps[1], a["commitment"]), val(ps[2], a["delivery"])
        got = E.dec_bytes(E.call(self.t, TOK.cd("poolDepositHiddenStatement", tv, cv, dv, E.ZERO32)))
        st, _ = self.stmt_ok(r, got)
        dep = self.by_ua[a["t"]["fromUA"].lower()]
        wit = step1_witness(self.t, r["depositNo"], st, dep, self.tk)
        proof = self.pq.prove(1, st, wit)
        auth = E.ua_sig(self.pq, dep, E.P_ZAUTH, K.auth_digest(1, st, proof))
        data = TOK.cd("mtxPoolDepositHidden", tv, cv, dv, proof, auth, b"", E.NO_VERDICT)
        self.send(r, data, "step 1 (op 1 to the sink, pqz_prove)")

    def _proved(self, r, entry, view, n_view_args):
        f = TOK.f(entry)
        ps = f["inputs"]
        vals = [val(ps[0], r["args"])]
        if n_view_args == 2:
            vals.append(self.out(ps[1], r) if r["args"].get("payout", 2) == 2 else zero_of(ps[1]))
        got = E.dec_bytes(E.call(self.t, TOK.cd(view, *vals)))
        st, proof = self.stmt_ok(r, got)
        rest = [proof]
        if entry == "mtxPoolRagequit":
            dep = self.by_ua[r["args"]["depositor"].lower()]
            ctx = hash_struct_auth(r["args"], E.keccak256(proof))
            rest.append(E.ua_sig(self.pq, dep, P_POOL, typed(self.t, ctx)))
        data = TOK.cd(entry, *vals, *rest, E.NO_VERDICT)
        self.send(r, data, f"{r['relation']} (op {r['op']}, the stage's proof {len(proof):,} B)")

    def out(self, p, r):
        """PqzPoolOutput from the statement's tail (u ‖ vRecipient ‖ [vAuditor], packed; no openings), as the forge
        suites' `_rowOut`."""
        st = bytes.fromhex(self.file(r)["stmt"][2:])
        aud = self.tk["auditorMode"] != 0
        n = K.PK_BYTES + K.V_BYTES * (2 if aud else 1)
        tail = st[-n:]
        u, vr = tail[: K.PK_BYTES], tail[K.PK_BYTES : K.PK_BYTES + K.V_BYTES]
        va = tail[K.PK_BYTES + K.V_BYTES :]
        return [E.pack(u), E.pack(vr), E.pack(va) if va else b"", E.NO_OPENING, E.NO_OPENING]

    def e_mtxPoolDepositComplete(self, r):
        self._proved(r, "mtxPoolDepositComplete", "poolNoteInStatement", 1)

    def e_mtxPoolWithdraw(self, r):
        self._proved(r, "mtxPoolWithdraw", "poolWithdrawStatement", 1)

    def e_mtxPoolWithdrawHidden(self, r):
        self._proved(r, "mtxPoolWithdrawHidden", "poolWithdrawHiddenStatement", 2)

    def e_mtxPoolWithdrawStepA(self, r):
        self._proved(r, "mtxPoolWithdrawStepA", "poolStepAStatement", 1)

    def e_mtxPoolWithdrawStepB(self, r):
        self._proved(r, "mtxPoolWithdrawStepB", "poolStepBStatement", 2)

    def e_mtxPoolRagequit(self, r):
        self._proved(r, "mtxPoolRagequit", "poolRagequitStatement", 2)

    def e_mtxPoolLink(self, r):
        """The link's ciphertext (u, v) from the statement (the forge suite's `_rowLink`: at 304 + PK and 304 + 2 PK)."""
        st = bytes.fromhex(self.file(r)["stmt"][2:])
        PK, V = K.PK_BYTES, K.V_BYTES
        k = [E.pack(st[304 + PK : 304 + 2 * PK]), E.pack(st[304 + 2 * PK : 304 + 2 * PK + V])]
        f = TOK.f("mtxPoolLink")
        o = val(f["inputs"][0], r["args"])
        got = E.dec_bytes(E.call(self.t, TOK.cd("poolLinkStatement", o, k)))
        st, proof = self.stmt_ok(r, got)
        self.send(
            r, TOK.cd("mtxPoolLink", o, k, proof, E.NO_VERDICT), f"LINK (op 14, the stage's proof {len(proof):,} B)"
        )

    def e_mtxPoolDepositPublic(self, r):
        a = r["args"]
        dep = self.by_ua[a["depositor"].lower()]
        auth = E.ua_sig(self.pq, dep, P_POOL, typed(self.t, hash_struct("PqzPoolPublicDeposit", a)))
        f = TOK.f("mtxPoolDepositPublic")
        units = int(a["denomination"]) * E.SCALE  # the depositor's public units (the forge suite's `_give`)
        self.sd.send(
            self.t,
            E.cd("mint(address,uint256,bytes32)", ["w", "w", "w"], self.sd.addr, units, E.chain_word(self.t)),
            "mint",
        )
        self.sd.send(
            self.t, E.cd("transferToUA(bytes32,uint256)", ["w", "w"], dep.ua, units), "transferToUA(depositor)"
        )
        self.send(r, TOK.cd("mtxPoolDepositPublic", val(f["inputs"][0], a), auth), "public deposit")


def _asp(self, r):
    """The ASP's root (NAMED_ASP): signed by the token's aspUA under the pool's purpose (PqzPoolExitLib)."""
    a = r["args"]
    asp = self.by_ua[self.tk["poolConfig"]["aspUA"].lower()]
    auth = E.ua_sig(self.pq, asp, P_POOL, typed(self.t, hash_struct("PqzPoolAspRoot", a)))
    f = TOK.f("mtxPoolPostAspRoot")
    self.send(r, TOK.cd("mtxPoolPostAspRoot", val(f["inputs"][0], a), auth), "the ASP's root (aspUA's signature)")
    roots, seq = TOK.view(self.t, "poolAspRoots")
    E.check(dg(roots[(seq - 1) % 30]) == dg(a["root"]), f"row {r['k']}: poolAspRoots' latest = the posted root")


Rows.e_mtxPoolPostAspRoot = _asp


def hash_struct_auth(rq, proof_hash):
    """PqzPoolRagequitAuth(PqzPoolRagequit op, bytes32 proofHash)'s hashStruct."""
    th = E.keccak256(("PqzPoolRagequitAuth(PqzPoolRagequit op,bytes32 proofHash)" + _DIG + _RQ).encode())
    return E.keccak256(th + hash_struct("PqzPoolRagequit", rq) + proof_hash)


def zero_of(p):
    t = p["type"]
    if t.endswith("]"):
        n = t[t.rindex("[") + 1 : -1]
        return [] if n == "" else [zero_of(dict(p, type=t[: t.rindex("[")]))] * int(n)
    if t == "tuple":
        return [zero_of(c) for c in p["components"]]
    return b"" if t in ("bytes", "string") else 0


ERRS = {}  # error name -> canonical signature, from the token's closure


def load_errors():
    for d in os.listdir(os.path.join(EVM, E.OUT_DIR)):
        if not (d.startswith("Pqz") or d.startswith("NormalPqz") or d.startswith("WrappedPqz")):
            continue
        for f in os.listdir(os.path.join(EVM, E.OUT_DIR, d)):
            for x in json.load(open(os.path.join(EVM, E.OUT_DIR, d, f))).get("abi", []):
                if x["type"] == "error":
                    ERRS.setdefault(x["name"], f"{x['name']}({','.join(canon(i) for i in x['inputs'])})")


HASH = {}


def rebuild(matrix, leaves):
    """The note root of `leaves` by gen_pool_hash.py's reference permutation (not the plugin's code)."""
    if matrix not in HASH:
        h = GH.derive(GH.set_toml(SET)["q"], ("mds", "p2")[matrix])
        HASH[matrix] = (h, GH.zeros(h))
    h, z = HASH[matrix]
    ls = [lanes(x) for x in leaves]
    root = GH.tree_root(ls, h, z)
    return (
        "0x" + b"".join(v.to_bytes(8, "big") for v in root[:4]).hex(),
        "0x" + b"".join(v.to_bytes(8, "big") for v in root[4:]).hex(),
    )


def lanes(d):
    w = b"".join(x.to_bytes(32, "big") for x in dg(d))
    return [int.from_bytes(w[8 * i : 8 * i + 8], "big") for i in range(8)]


def step1_witness(t, dep_no, st, dep, tk):
    """Op 1's witness of step 1 (R_TX to the sink): the depositor's key, the stage's encryption randomness (its seed
    keccak256("SCAAS-PQZ-L2-ENTRIES-STEP1" ‖ token ‖ be8(depositNo)), pqz_kat's Enc), the deposit and the rest. The
    rest is decrypted from the depositor's own leg; the re-encryption must equal the statement's `out`, byte for byte."""
    aud = tk["auditorMode"] != 0
    H, PK, V = K.HEADER_BYTES, K.PK_BYTES, K.V_BYTES
    n = 3 if aud else 2
    pks = [st[H + PK * i : H + PK * (i + 1)] for i in range(n)]  # pk_pool (the sink), pk_f, [pk_a]
    out = st[-(PK + V * n) :]
    seed = E.keccak256(b"SCAAS-PQZ-L2-ENTRIES-STEP1" + bytes.fromhex(t[2:]) + int(dep_no).to_bytes(8, "big"))
    r_, e1, e2, _ = K.enc_sample(seed, n)
    rest = K.dec(dep.s, out[:PK] + out[PK + V : PK + 2 * V])[2]
    bal = trivial_balance(tk)
    v = bal - rest
    u, vs = K.encrypt(pks, [K.digits(x) for x in ([v, rest] + ([v] if aud else []))], r_, e1, e2)
    E.check(
        u + b"".join(vs) == out, f"step 1 of deposit {dep_no}: Enc(seed) = the statement's out (v {v:,}, rest {rest:,})"
    )
    return (
        K.i8(dep.s)
        + K.i16(dep.e)
        + K.i8(r_)
        + K.i16(e1)
        + b"".join(K.i16(x) for x in e2)
        + bytes(K.digits(v))
        + bytes(K.digits(rest))
    )


def trivial_balance(tk):
    return FUND


# ------------------------------------------------------------------ main


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--summary")
    ap.add_argument("--reuse", help="<registry>,<factory> of a previous run on the same copy: skip e2e.py's deploy")
    a = ap.parse_args()
    E.RPC = a.rpc
    E.PROOF_PATH_ONLY = True
    E.proof_path = pool
    try:
        if a.reuse:
            reuse(a.reuse)
        else:
            E.run(1, 2, 3)
    except Exception as e:  # noqa: BLE001
        import traceback

        E.check(False, f"aborted: {type(e).__name__}: {e}\n{traceback.format_exc()}")
    finally:
        os.makedirs(os.path.dirname(os.path.abspath(a.log)), exist_ok=True)
        with open(a.log, "w") as f:
            f.write("\n".join(E.LOG) + f"\n\nresult: {len(E.FAILS)} failure(s)\n")
        E.log(f"result: {len(E.FAILS)} failure(s); log {a.log}")
        if a.summary:
            summary(a.summary)
    sys.exit(1 if E.FAILS else 0)


def summary(path):
    """Step 2's rows (no machine path): one line per accepted entry, its receipt's gas, the op 13 calls the stage lists."""
    head = E.rpc("eth_getBlockByNumber", ["latest", False])
    commit = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=False
    ).stdout.strip()
    ok = sum(1 for x in E.LOG if x.startswith("ok"))
    lines = [
        "# pqz-pool L2 Task 28 Steps 1-2: the deploy e2e on the local Nethermind copy (script/pqz/pool_e2e.py). UNAUDITED.",
        f"# chain {E.CTX[0]}, set {SET}, head {int(head['number'], 16)}, block gas limit {int(head['gasLimit'], 16):,}",
        "step | commit | rc | counts",
        f"pool_e2e | {commit} | {1 if E.FAILS else 0} | {ok} ok, {len(E.FAILS)} FAIL, {len(GAS)} accepted pool entries",
        "",
        "token | k | entry | relation | op 13 calls | gasUsed | other receipt gas fields | tx",
    ]
    for g in GAS:
        ex = ", ".join(
            f"{k}={int(v, 16):,}" if isinstance(v, str) and v.startswith("0x") else f"{k}={v}"
            for k, v in g["extra"].items()
        )
        lines.append(
            f"{g['token']} | {g['k']} | {g['entry']} | {g['relation']} | {g['merkle']} | {g['gasUsed']:,} | {ex or '-'} | {g['tx']}"
        )
    lines += ["", "FAIL lines:"] + [x.split("\n")[0][:300] for x in E.FAILS] if E.FAILS else []
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def reuse(addrs):
    """Skip e2e.py's deploy (a rerun on the same copy): `addrs` = "<registry>,<factory>" of a previous run, the UAs
    rebuilt from e2e's own test seeds (`sk`: keccak256("p6g-e2e-7622/" ‖ tag)), their ids read from the registry."""
    reg, fac = addrs.split(",")
    chain = int(E.rpc("eth_chainId"), 16)
    E.set_ctx(chain, E.rpc("eth_getBlockByNumber", ["0x0", False])["hash"])
    E.REG[0] = reg
    sk = lambda tag: E.kc("p6g-e2e-7622/", tag)  # noqa: E731
    pq = E.PQ()
    U = {}
    for n in ("alice", "bob", "aud", "carol"):
        mlseed = sk("ml-" + n)
        pk, s_, e_, _ = K.keygen(sk("pqz-" + n))
        mlpk = pq.ml_pk(65, mlseed)
        ua = E.words(E.call(reg, E.cd("uaOf(uint16,bytes)", ["w", "b"], E.MLDSA65, mlpk)))[0]
        E.check(key_of(reg, None, ua)[1] != "0x" + "00" * 20, f"reuse: {n} {ua.hex()[:10]}… holds a PQZ key")
        U[n] = E.UA(name=n, kind=E.MLDSA65, seed=mlseed, pk=pk, s=s_, e=e_, ua=ua)
    sd = E.Sender(1)
    E.VERIFIER[0] = sd
    FAC[0] = fac
    pool(pq, sd, reg, None, U, U["aud"], None, sk, None)


FAC = [None]


def default_token(sd, fac, aud):
    """A kind 4 PRECOMPILE token created with DEFAULT (mode 0): poolOn() true on this chain (the pool rows are in its
    schedule), and a public deposit the named refusal PoolDenomination(d) (the defaults have no denominations)."""
    t = create_pool(
        sd, fac, aud, 4, "k4-precompile-default", dict(mode=0, hashMatrix=0, ragequitMode=0, associationMode=0), 2
    )
    E.check(TOK.view(t, "poolOn"), "DEFAULT: poolOn() true")
    f = TOK.f("mtxPoolDepositPublic")
    d = zero_of(f["inputs"][0])
    names = [c["name"] for c in f["inputs"][0]["components"]]
    d[names.index("chainUid")], d[names.index("token")], d[names.index("denomination")] = E.CTX[1], t, DENOMS[0]
    d[names.index("validUntilBlock")] = 10**9
    data = TOK.cd("mtxPoolDepositPublic", d, zero_of(f["inputs"][1]))
    try:
        E.rpc("eth_call", [{"from": sd.addr, "to": t, "data": "0x" + data.hex()}, "latest"])
        E.check(False, "DEFAULT: a public deposit refused PoolDenomination(d)")
    except RuntimeError as e:
        want = E.sel("PoolDenomination(uint64)").hex()
        E.check(want in str(e), f"DEFAULT: a public deposit refused PoolDenomination(d) ({str(e)[-100:]})")


def pool(pq, sd, reg, create, U, aud, DEC, sk, tusd):
    global TOK
    E.log("\n## pool (Task 28 Step 1): tokens, the fixture, the stage, the rows")
    TOK = Abi(("NormalPqzToken",), ("IPqzPool", "IPqzPool"))
    fac = FAC[0] or next(v for k, v in DEP[-1].addr.items() if k.startswith("OpenFactory"))
    E.log(f"registry {reg}, factory {fac} (a rerun: --reuse {reg},{fac})")
    for n in ("alice", "bob", "aud", "carol"):
        U[n].mlpk = pq.ml_pk(65, U[n].seed)
    alice = U["alice"]
    toks = []
    # the fixture tokens (kind 4, PRECOMPILE, CUSTOM with the fixture's two denominations): the stage spreads its spend
    # kinds over them; the names are the forge fixture's (PqzPoolEntriesBase._name)
    for name, matrix, assoc, c, link, u in (
        ("k4-precompile-mds-all-A0C1L0U1", 0, 0, 1, 0, 1),
        ("k4-precompile-mds-all-A0C0L0U0", 0, 0, 0, 0, 0),
        ("k4-precompile-mds-all-A0C0L1U1", 0, 0, 0, 1, 1),
        ("k4-precompile-mds-named-A1C0L0U1", 0, 2, 0, 0, 1),
        ("k4-precompile-p2-all-A0C0L0U1", 1, 0, 0, 0, 1),
    ):
        cfg = dict(mode=1, hashMatrix=matrix, ragequitMode=c, associationMode=assoc, auditorLink=link,
                   denominations=DENOMS, maxFee=MAX_FEE, aspUA=U["carol"].ua if assoc == 2 else 0)  # fmt: skip
        t = create_pool(sd, fac, aud, 4, name, cfg, 2 if u else 0)
        E.check(TOK.view(t, "poolOn"), f"{name}: poolOn() true")
        fund(sd, t, alice.ua, FUND)
        toks.append((name, 4, t, alice.ua))
    default_token(sd, fac, aud)
    fx = fixture(reg, toks, [(U[n], f"pool_e2e: e2e's {n}") for n in ("alice", "bob", "aud", "carol")])
    d, ent = stage(fx)
    E.log(f"stage: {sum(len(x['rows']) for x in ent['tokens'])} rows in {d}")
    load_errors()
    by_ua = {"0x" + U[n].ua.hex(): U[n] for n in ("alice", "bob", "aud", "carol")}
    fxt = {x["address"]: x for x in fx["tokens"]}
    for tk in ent["tokens"]:
        Rows(pq, sd, reg, U, d, dict(fxt[tk["address"]], **tk), by_ua).run()


if __name__ == "__main__":
    main()
