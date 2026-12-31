#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2 Task 28 Steps 1-2: the pool's deploy e2e on the local Nethermind copy (pqz-core/nethermind/chain/copy.sh,
the plugin with the pool ops and the pool schedule), with REAL proofs over the statements the deployed tokens' views return.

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
import re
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

sys.path.insert(0, os.path.join(EVM, "script/onchain"))
from ragequitfit import floor_of, split  # noqa: E402  (a receipt's standard and state gas, its calldata floor)

MAX_SHIELDED, FUND, MAX_FEE = 1 << 60, 1 << 50, 1 << 32
DENOMS = [1_000_000, 1_000_000_000]
GAS = []  # (token, entry, relation, tx, regular, state, total) per accepted call
DEP = []
LAST = [None]  # the last transaction this process saw mined, as a saved state names it (`tx_there`)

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
    rc = _send0(self, to, data, what, gas)
    LAST[0] = {"tx": rc["transactionHash"], "block": rc["blockHash"]}
    return rc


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


VERSION = 1  # the release `create_pool` requests, and the one `require_release` compares
TOK = None  # Abi of the kind 4 face (every pool entry and view)


def dg(d):
    """A PqzPoolDigest (w0, w1) as a pair of 32-byte words."""
    w = d if isinstance(d, (list, tuple)) else (d["w0"], d["w1"])
    return tuple(int(x, 0) if isinstance(x, str) else int(x) for x in w)


# ------------------------------------------------------------------ the tokens


def create_pool(
    sd,
    fac,
    aud,
    kind,
    name,
    pool,
    amode,
    cfg_reg=None,
    off=False,
    issuer=0,
    feat=1 | 2 | 4 | (1 << 24),
    legs=(),
    probe=False,
):
    """`createToken` of kind 4 or 12 / 13 on e2e's factory: e2e's TokenConfig with `maxShielded` 2^60 and the pool's
    nine fields named (`pool`: mode, hashMatrix, hashKind, ragequitMode, associationMode, aspUA, auditorLink,
    denominations, maxFee). PRECOMPILE verifying (or `off`: OFFCHAIN, the deployer EOA its verifier UA, its own key:
    class offchain-token, as the forge fixture's `_make`), proofStore NONE, no fee."""
    conf = [aud.ua if amode else b"", E.SCALE, MAX_SHIELDED, E.FEE, 0, amode, E.MIN_DECOY]
    conf += [1, E.pad(sd.addr), 0, 0, 0, 0, 1, 0, 0] if off else [0] * 9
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
        feat,
        0,
        sd.addr,
        [sd.addr if feat & 2 else 0, 0, 0, issuer, 0, 0],
        0,
        0,
        [list(x) for x in legs],
        [0, 0],
        conf + [p, [0, []] + [0] * 5],
        0,
        0,
        0,
        0,
        cfg_reg or [0, 0, 0, 0, 0],
    ]
    data = E.cd(
        "createToken(uint8,uint64,bytes,bytes32)",
        ["w", "w", "b", "w"],
        kind,
        VERSION,
        E.encs([E.CFG], [c]),
        salt_of(name),
    )
    if probe:  # a refusal row: eth_call only, its error raised
        return E.call(fac, data)
    r = sd.send(fac, data, f"createToken {name} (kind {kind})")
    lg = next(x for x in r["logs"] if x["address"].lower() == fac.lower())
    t = "0x" + lg["topics"][1][-40:]
    E.log(f"      {name} at {t}")
    return t


RUN = str(time.time_ns()).encode()  # this run's salt part: a rerun on the same factory (--reuse) creates fresh tokens


def salt_of(name):
    return E.kc(name, RUN)


WRAPPED = {}  # kind 13 token (lower) -> its leg's ERC-20 (a MockERC20, rate 1:1)


def give(sd, t, ua, units):
    """`units` public units of `t` to `ua`: minted to the deployer and sent (kind 4 / 12), or the leg's ERC-20 minted,
    approved and wrapped to the UA (kind 13: no minter)."""
    if t.lower() in WRAPPED:
        e = WRAPPED[t.lower()]
        sd.send(e, E.cd("mint(address,uint256)", ["w", "w"], sd.addr, units), "tUSD mint")
        sd.send(e, E.cd("approve(address,uint256)", ["w", "w"], t, units), "tUSD approve")
        sd.send(t, E.cd("wrapToUA(address,uint256,bytes32)", ["w", "w", "w"], e, units, ua), "wrapToUA(depositor)")
        return
    sd.send(t, E.cd("mint(address,uint256,bytes32)", ["w", "w", "w"], sd.addr, units, E.chain_word(t)), "mint")
    sd.send(t, E.cd("transferToUA(bytes32,uint256)", ["w", "w"], ua, units), "transferToUA(depositor)")


def fund(sd, t, ua, units):
    """The depositor's TRIVIAL account (controller Q3): public units minted to the deployer, one proof-free shield (kind
    13: the leg wrapped and shielded in one call)."""
    if t.lower() in WRAPPED:
        e = WRAPPED[t.lower()]
        sd.send(e, E.cd("mint(address,uint256)", ["w", "w"], sd.addr, units * E.SCALE), "tUSD mint")
        sd.send(e, E.cd("approve(address,uint256)", ["w", "w"], t, units * E.SCALE), "tUSD approve")
        sd.send(t, E.cd(E.API["wrapShield"], ["w", "w", "w"], e, units * E.SCALE, ua), f"mtxWrapShield({units:#x})")
        return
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
    """The key version and pointer `t` reads for `ua` (PqzCore._keyOf): the registry key on a PRECOMPILE token, the
    holder's record of the token (`pqzScopedKeyOf(ua, t)`, class offchain-token) on an OFFCHAIN one."""
    if t is not None and t.lower() in OFF:
        w = E.words(E.call(reg, E.cd("pqzScopedKeyOf(bytes32,address)", ["w", "w"], ua, t)))
    else:
        w = E.words(E.call(reg, E.cd("pqzKeyOf(bytes32)", ["w"], ua)))
    return int.from_bytes(w[0], "big"), "0x" + w[1][12:].hex()


OFF = set()  # the OFFCHAIN tokens (lower-case addresses)
SCOPED = {}  # (UA id, token lower) -> (pk, s, e): the holders' records of an OFFCHAIN token
P_SCOPED = E.kc(b"scaas.ua.purpose.pqz-scoped-key.v1")
REC_S = "pqzScopedKeyRecordDigest(bytes32,uint8,bytes32,address,uint64,bytes32,bytes32,bytes32,uint64)"
SET_SCOPED = f"setPqzScopedKey(bytes32,address,uint64,bytes,bytes32,(uint8,bytes,bytes32),uint64,{E.UASIG_S})"


def records(pq, sd, tok, xs):
    """CTR-PQZ-0037 (as script/onchain/pq.py's `records`): on an OFFCHAIN token with its own key each holder's record of
    the token, a fresh PQZ key from a test seed, signed by the holder's ML-DSA key; no proof stored."""
    vub = int(E.rpc("eth_blockNumber"), 16) + 100_000
    for x in xs:
        pk, s_, e_, _ = K.keygen(E.kc("pool_e2e scoped/", x.ua + bytes.fromhex(tok[2:])))
        ph = E.kc(b"pool_e2e scoped pop " + x.ua + bytes.fromhex(tok[2:]))
        kh = E.kc(E.kc(b"scaas.ua.group.pqz-mlwe.v1") + pk)
        d = E.words(E.call(E.REG[0], E.cd(REC_S, ["w"] * 9, x.ua, 3, E.CTX[1], tok, 0, kh, ph, E.ZERO32, vub)))[0]
        sd.send(
            E.REG[0],
            E.cd(
                SET_SCOPED,
                ["w", "w", "w", "b", "w", ("t", ["w", "b", "w"]), "w", E.UASIG_T],
                x.ua,
                tok,
                0,
                pk,
                ph,
                [0, b"", E.ZERO32],
                vub,
                E.ua_sig(pq, x, P_SCOPED, d),
            ),
            f"setPqzScopedKey {x.name} of {tok[:10]}…",
        )
        SCOPED[(x.ua, tok.lower())] = (pk, s_, e_)


def holder_keys(reg, t, uas):
    if t.lower() not in OFF:
        return []
    out = []
    for u in uas:
        kv, ptr = key_of(reg, t, u.ua)
        out.append(
            {"ua": "0x" + u.ua.hex(), "scope": t.lower(), "pqzKey": "0x" + _data(ptr).hex(), "pqzKeyVersion": kv}
        )
    return out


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
    holders = [u for u, _ in uas]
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
                "holderKeys": holder_keys(reg, t, holders),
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
    sc = {
        v: {k: y for k, y in x.items() if k != "named"}
        for v, x in SCRIPT.items()
        if any(t["variant"] == v for t in fx["tokens"])
    }
    if sc:  # the chain scripts (owner ruling 2026-12-17, controller call 27)
        json.dump(sc, open(os.path.join(d, "script.json"), "w"), indent=1)
        cmd += ["--script", os.path.join(d, "script.json")]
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


def tx_cap(reg):
    """The chain's per-transaction cap, as its registry holds it (never a constant: another chain may have another)."""
    return int(E.call(reg, E.cd("txGasCap()", [])), 16)


class Rows:
    """One fixture token's rows, sent in order (each accepted call alone in its block), checked as they land."""

    def __init__(self, pq, sd, reg, U, d, tk, by_ua):
        self.pq, self.sd, self.reg, self.U, self.d, self.tk = pq, sd, reg, U, d, tk
        self.t = tk["address"]
        self.by_ua = by_ua  # UA id (hex) -> e2e UA
        self.pub_args, self.extra = None, 0

    def verdict(self, st, proof, pool=True):
        """The empty verdict on a PRECOMPILE token; on an OFFCHAIN one the verifier UA's (the deployer EOA) `PqzVerdict`
        over the statement and the proof, under the pool's id for a pool op (step 1: the token's value id)."""
        if self.t.lower() not in OFF:
            return E.NO_VERDICT
        psid = int(self.tk["poolPsid"], 16) if pool else int(self.tk["valuePsid"], 16)
        c = TOK.view(self.t, "pqzVerifyConfig")
        v = [
            self.t,
            E.CTX[0],
            psid,
            E.keccak256(st),
            E.keccak256(proof),
            c["pqzVerifierEpoch"],
            int(time.time()) + 3600,
        ]
        d = E.words(
            E.call(
                E.REG[0],
                E.cd(
                    "uaAuthDigest(bytes32,bytes32,bytes32)",
                    ["w", "w", "w"],
                    E.pad(self.sd.addr),
                    E.P_VERDICT,
                    E.verdict_hashes(v, E.CTX[1])[2],
                ),
            )
        )[0]
        return [v, [b"", E.ecdsa(self.sd.key, d), []]]

    def file(self, r):
        return json.load(open(os.path.join(self.d, SET, r["rowFile"])))

    def stmt_ok(self, r, got):
        """The row file's statement, and its proof. The node's answer is compared with it and never used: a mismatch stops
        the token's rows before anything is decrypted, proved or sent (review F-4)."""
        f = self.file(r)
        st = bytes.fromhex(f["stmt"][2:])
        what = f"{self.tk['variant']} row {r['k']} {r['entry']}: the token's statement view = the stage's"
        if got != st:
            raise RuntimeError(f"STATEMENT_MISMATCH {what}")
        E.check(True, f"{what} ({len(st):,} B)")
        return st, bytes.fromhex(f["proof"][2:]) if f.get("proof") else None

    def send(self, r, data, what, to=None):
        """`data` sent alone in a block of its own, then its gas recorded: the regular part as charged (the standard term or
        the calldata floor) and the state part, None where the receipt, the block and the trace do not name it (G-7)."""
        E.wait_block(int(E.rpc("eth_blockNumber"), 16) + 1)
        blk = int(E.rpc("eth_blockNumber"), 16)
        rc = self.sd.send(to or self.t, data, f"{self.tk['variant']} row {r['k']} {what}")
        b = E.rpc("eth_getBlockByNumber", [rc["blockNumber"], False])
        E.check(b["transactions"] == [rc["transactionHash"]], f"row {r['k']}: alone in its block")
        try:
            tr = E.rpc("trace_transaction", [rc["transactionHash"]])
        except RuntimeError:
            tr = None
        cap = tx_cap(self.reg)
        room = int(E.rpc("eth_getTransactionByHash", [rc["transactionHash"]])["gas"], 16) - cap
        std, state, floor = split(rc, b, data, tr, cap, room)
        regular = max(std or 0, floor) if std is not None or int(b["gasUsed"], 16) == floor else None
        GAS.append(
            dict(
                token=self.tk["variant"],
                k=r["k"],
                entry=r["entry"],
                relation=r["relation"],
                tx=rc["transactionHash"],
                gasUsed=int(rc["gasUsed"], 16),
                regular=regular,
                state=state,
                pre=blk,
                extra={k: v for k, v in rc.items() if "gas" in k.lower() and k not in ("gasUsed", "cumulativeGasUsed")},
                merkle=len(r.get("merkle") or []),
            )
        )
        return rc

    def after(self, r):
        """The row's recorded words after it landed, read from the token: the note root, the association root,
        and the tree rebuilt from the token's own leaves by the reference permutation."""
        if "root" in r and not self.extra:
            roots, n = TOK.view(self.t, "poolRoots")
            got = roots[(n - 1) % 30]
            E.check(dg(got) == dg(r["root"]), f"row {r['k']}: poolRoots' latest = the stage's root")
        if "assocRoot" in r and not self.extra:  # a deposit the driver added moves it: the rebuild below still holds
            roots, n, _ = TOK.view(self.t, "poolAssocRoots")
            got = roots[(n - 1) % 30]
            E.check(dg(got) == dg(r["assocRoot"]), f"row {r['k']}: poolAssocRoots' latest = the stage's root")
        if "leafIndex" in r and r["entry"] != "mtxPoolRagequit":
            E.check(
                TOK.view(self.t, "poolNextIndex") == r["leafIndex"] + 1, f"row {r['k']}: poolNextIndex = leafIndex + 1"
            )
        self.trees(r["k"])

    def trees(self, k):
        """Every root the token holds after a tree write against a rebuild by gen_pool_hash.py (not the plugin's code):
        the note root from `poolLeaves`, and under CHAIN_DERIVED the association root from the deposit records (a
        deposit's leaf H_5(π, H_6(π, n)) where it is in the tree, `0^8` where excluded, PQP-0037)."""
        m = self.tk["poolConfig"]["hashMatrix"]
        roots, n = TOK.view(self.t, "poolRoots")
        if n:
            nxt = TOK.view(self.t, "poolNextIndex")
            E.check(
                dg(roots[(n - 1) % 30]) == rebuild(m, TOK.view(self.t, "poolLeaves", 0, nxt)),
                f"{self.tk['variant']} row {k}: the note root = the rebuild of its {nxt} leaves (gen_pool_hash.py)",
            )
        if self.tk["poolConfig"]["associationMode"] != 1:
            return
        roots, n, _ = TOK.view(self.t, "poolAssocRoots")
        if not n:
            return
        cnt = TOK.view(self.t, "poolDepositCount")
        recs = TOK.view(self.t, "poolDeposits", 0, cnt) if cnt else []
        pi = [int(x) for x in TOK.view(self.t, "poolConstant")]
        h, z = hashes(m)
        step = self.tk["assocStep"]
        leaves = []
        for i, d in enumerate(recs):
            on = not d["excluded"] and (step == 1 or d["status"] == 2)
            leaves.append(GH.sponge(5, pi, GH.sponge(6, pi, [i], h), h) if on else [0] * 8)
        want = to_dg(GH.tree_root(leaves, h, z))
        ex = sum(1 for d in recs if d["excluded"])
        E.check(
            dg(roots[(n - 1) % 30]) == want,
            f"{self.tk['variant']} row {k}: the association root = the rebuild of {cnt} deposit records ({ex} excluded)",
        )

    def refusal(self, r):
        """A refusal row: the entry's call answering the named error, its arguments too, by eth_call (the token's form refuses
        it first)."""
        f = TOK.f(r["entry"])
        zero = [zero_of(i) for i in f["inputs"]]
        if f["inputs"][0]["type"] == "tuple":
            names = [c["name"] for c in f["inputs"][0]["components"]]
            if "chainUid" in names:
                zero[0][names.index("chainUid")] = E.CTX[1]
            if "token" in names:
                zero[0][names.index("token")] = self.t
            if "validUntilBlock" in names:  # live, so the form's refusal comes before PoolExpired()
                zero[0][names.index("validUntilBlock")] = int(E.rpc("eth_blockNumber"), 16) + 1000
        data = E.cd(TOK.sig(f), [ty(i) for i in f["inputs"]], *zero)
        try:
            E.rpc("eth_call", [{"from": self.sd.addr, "to": self.t, "data": "0x" + data.hex()}, "latest"])
            E.check(False, f"row {r['k']} {r['entry']}: refused {r['refusal']}")
        except RuntimeError as e:
            E.check(
                E.revert_data(str(e)) == E.named_error(named(r["refusal"])),
                f"row {r['k']} {r['entry']}: refused {r['refusal']} ({str(e)[-120:]})",
            )

    def run(self):
        """The token's rows in the order they land (the stage's `order`: a link before its step B, PoolLinkPending).
        True when every row ran and no check of them failed."""
        n0, rows = len(E.FAILS), self.tk["rows"]
        assert sorted(self.tk["order"]) == list(range(len(rows))), self.tk["order"]
        for r in (rows[k] for k in self.tk["order"]):
            if r.get("refusal"):
                self.refusal(r)
                continue
            try:
                getattr(self, "e_" + r["entry"])(r)
            except Exception as e:  # noqa: BLE001  (a row's failure is recorded; the token's later rows depend on it)
                E.check(False, f"{self.tk['variant']} row {r['k']} {r['entry']}: {type(e).__name__}: {str(e)[:300]}")
                return False
            self.after(r)
            if r["entry"] in ("poolExclude", "mtxPqzPoolExclude") and not SCRIPT.get(self.tk["variant"], {}).get(
                "depositAfterExclusion"
            ):
                try:
                    self.extra_public(f"after the exclusion of deposit {r['args']['depositNo']}")
                except Exception as e:  # noqa: BLE001
                    E.check(False, f"{self.tk['variant']} a deposit after the exclusion: {type(e).__name__}: {e}")
                    return False
        return len(E.FAILS) == n0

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
        data = TOK.cd("mtxPoolDepositHidden", tv, cv, dv, proof, auth, b"", self.verdict(st, proof, False))
        self.send(r, data, "step 1 (op 1 to the sink, pqz_prove)")

    def _proved(self, r, entry, view, n_view_args):
        f = TOK.f(entry)
        ps = f["inputs"]

        def build(args, proof, sv=None, auth_args=None, auth_proof=None):
            vals = [val(ps[0], args)]
            if n_view_args == 2:
                vals.append(self.out(ps[1], r) if args.get("payout", 2) == 2 else zero_of(ps[1]))
            st = E.dec_bytes(E.call(self.t, TOK.cd(view, *vals)))
            rest = [proof]
            if entry == "mtxPoolRagequit":
                dep = self.by_ua[args["depositor"].lower()]
                ctx = hash_struct_auth(auth_args or args, E.keccak256(auth_proof or proof))
                rest.append(E.ua_sig(self.pq, dep, P_POOL, typed(self.t, ctx)))
            return st, TOK.cd(entry, *vals, *rest, sv if sv is not None else self.verdict(st, proof))

        got, _ = build(r["args"], b"")
        st, proof = self.stmt_ok(r, got)
        _, data = build(r["args"], proof)
        self.negatives(r, build, st, proof, entry == "mtxPoolRagequit")
        self.send(r, data, f"{r['relation']} (op {r['op']}, the stage's proof {len(proof):,} B)")

    def negatives(self, r, build, st, proof, signed):
        """Task 28 Step 1's negatives, by eth_call at the row's own state before it is sent: one proof byte flipped and
        one statement input changed (`validUntilBlock` - 1: the entry's ctx, so the statement the token builds), each
        `ProofRejected()` on a PRECOMPILE token (a signed entry re-signed over the change; its old signature, its own
        row, `AuthRejected()`); on an OFFCHAIN token the honest verdict kept, so refused by the verdict's check, field 4
        (proofHash) and field 3 (statementHash)."""
        bad = bytearray(proof)
        bad[len(bad) // 2] ^= 1
        bad = bytes(bad)
        a2 = dict(r["args"], validUntilBlock=int(r["args"]["validUntilBlock"]) - 1)
        off = self.t.lower() in OFF
        sv = None
        if off:
            sv = self.verdict(st, proof)
        cases = [("a proof byte flipped", r["args"], bad, None), ("validUntilBlock - 1", a2, proof, None)]
        if signed:
            cases += [
                ("a proof byte flipped, the old signature", r["args"], bad, (r["args"], proof)),
                ("validUntilBlock - 1, the old signature", a2, proof, (r["args"], proof)),
            ]
        for what, args, pf, old in cases:
            st2, data = build(args, pf, sv, *(old or (None, None)))
            if args is a2:
                E.check(st2 != st, f"{self.tk['variant']} row {r['k']} negative: {what} changes the statement")
            verdict = ("PqzVerdictMismatch(uint8)", 3 if args is a2 else 4)
            want = "AuthRejected()" if old else (verdict if off else "ProofRejected()")
            self.refused(r, data, what, want)

    def refused(self, r, data, what, want):
        try:
            E.rpc("eth_call", [{"from": self.sd.addr, "to": self.t, "data": "0x" + data.hex()}, "latest"])
            E.check(False, f"{self.tk['variant']} row {r['k']} negative ({what}) refused: it ran")
        except RuntimeError as e:
            got = E.revert_data(str(e))
            name = next((n for n, sg in ERRS.items() if got and got.startswith(E.sel(sg).hex())), got or str(e)[-120:])
            ok = got == E.named_error(want)
            E.check(ok, f"{self.tk['variant']} row {r['k']} negative ({what}): {name}, want {want}")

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

        def build(args, pf, sv=None, *_):
            o2 = val(f["inputs"][0], args)
            st2 = E.dec_bytes(E.call(self.t, TOK.cd("poolLinkStatement", o2, k)))
            return st2, TOK.cd("mtxPoolLink", o2, k, pf, sv if sv is not None else self.verdict(st2, pf))

        self.negatives(r, build, st, proof, False)
        self.send(
            r,
            TOK.cd("mtxPoolLink", o, k, proof, self.verdict(st, proof)),
            f"LINK (op 14, the stage's proof {len(proof):,} B)",
        )

    def e_mtxPoolDepositPublic(self, r, why="public deposit"):
        a = r["args"]
        if self.pub_args is None:
            self.pub_args = a
        dep = self.by_ua[a["depositor"].lower()]
        auth = E.ua_sig(self.pq, dep, P_POOL, typed(self.t, hash_struct("PqzPoolPublicDeposit", a)))
        f = TOK.f("mtxPoolDepositPublic")
        give(self.sd, self.t, dep.ua, int(a["denomination"]) * E.SCALE)  # the forge suite's `_give`
        self.send(r, TOK.cd("mtxPoolDepositPublic", val(f["inputs"][0], a), auth), why)


EXCL_S = "poolExclude(uint64,bytes32,(uint256,uint256)[],bytes32)"
EXCL_T = ["w", "w", ("a", ("t", ["w", "w"])), "w"]
T_EXCL = (
    "UAPqzPoolExclude(bytes32 from,address target,uint64 depositNo,bytes32 ref,PqzPoolDigest[] path,bytes32 chainUid,"
    "uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    "PqzPoolDigest(uint256 w0,uint256 w1)"
)
ROLES = {}  # "issuer" -> the OnchainForwarder holding bit 5, "wallet" -> the OnchainWallet granted bit 5 once, "router"


def domain_of(a):
    """`a`'s EIP-712 domain separator from `eip712Domain()` (salted or not, as script/onchain/pq.py's `domain`)."""
    h = E.call(a, E.cd("eip712Domain()", []))
    w = E.words(h)
    name, ver = E.dec_bytes(h, 1), E.dec_bytes(h, 2)
    if w[5] == bytes(32):
        th = E.kc("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
        return E.kc(th, E.kc(name), E.kc(ver), w[3], w[4])
    th = E.kc("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)")
    return E.kc(th, E.kc(name), E.kc(ver), w[3], w[4], w[5])


def _path(a):
    return [[int(x["w0"], 16), int(x["w1"], 16)] for x in a["path"]]


def _exclude(self, r):
    """PQP-0037, direct: the issuer seat (an OnchainForwarder of the deployer) calls
    `poolExclude` with the stage's siblings (32 where poolAssocStep() = 1, none where 2)."""
    a = r["args"]
    inner = E.cd(EXCL_S, EXCL_T, a["depositNo"], bytes.fromhex(a["ref"][2:]), self.asp_path(a), E.chain_word(self.t))
    data = E.cd("forwardCall(address,bytes)", ["w", "b"], self.t, inner)
    self.send(r, data, f"poolExclude({a['depositNo']}) by the issuer seat", to=ROLES["issuer"])
    self.excluded(r)


def _exclude_relayed(self, r):
    """PQP-0110: `mtxPqzPoolExclude` through the deploy's GovernanceRouter at fee 0, signed by an OnchainWallet (ERC-1271,
    the deployer's key) the admin granted bit 5 once (maxUses 1)."""
    a = r["args"]
    rt, w = ROLES["router"], ROLES["wallet"]
    frm, batch, path = E.pad(w), 0, self.asp_path(a)
    n = int.from_bytes(E.words(E.call(rt, E.cd("mtxNonce(bytes32,uint256)", ["w", "w"], frm, batch)))[0], "big")
    env = [frm, batch, n, int(time.time()) + 3600, 0, 0, 0, 0]
    ph = E.keccak256(b"".join(E.kc(E.kc("PqzPoolDigest(uint256 w0,uint256 w1)"), E.W(x), E.W(y)) for x, y in path))
    cu = E.chain_word(self.t)
    sh = E.kc(
        E.kc(T_EXCL), frm, E.W(int(self.t, 16)), E.W(a["depositNo"]), bytes.fromhex(a["ref"][2:]), ph, cu,
        *[E.W(x) for x in env[1:]],
    )  # fmt: skip
    d = E.kc(b"\x19\x01", domain_of(rt), sh)
    data = E.cd(
        f"mtxPqzPoolExclude({E.UEVL_S},address,uint64,bytes32,(uint256,uint256)[],bytes32,{E.UASIG_S})",
        [E.EVL_T, "w", "w", "w", ("a", ("t", ["w", "w"])), "w", E.UASIG_T],
        env, self.t, a["depositNo"], bytes.fromhex(a["ref"][2:]), path, cu, [b"", E.ecdsa(self.sd.key, d), []],
    )  # fmt: skip
    self.send(r, data, f"mtxPqzPoolExclude({a['depositNo']}) through the GovernanceRouter, fee 0", to=rt)
    self.excluded(r)


def _excluded(self, r):
    n = r["args"]["depositNo"]
    E.check(TOK.view(self.t, "poolDeposit", n)["excluded"], f"{self.tk['variant']}: deposit {n} excluded (its record)")


def _asp_path(self, a):
    """The exclusion's siblings: the stage's, unless a deposit the driver added since moved them (Task 28 Step 1: a
    deposit after each exclusion), then rebuilt from the token's deposit records (as `trees`); none where step 2."""
    if self.tk["assocStep"] != 1:
        return _path(a)
    m = self.tk["poolConfig"]["hashMatrix"]
    h, z = hashes(m)
    pi = [int(x) for x in TOK.view(self.t, "poolConstant")]
    cnt = TOK.view(self.t, "poolDepositCount")
    lv = [
        [0] * 8 if d["excluded"] else GH.sponge(5, pi, GH.sponge(6, pi, [i], h), h)
        for i, d in enumerate(TOK.view(self.t, "poolDeposits", 0, cnt))
    ]
    got = siblings(lv, a["depositNo"], h, z)
    if not self.extra:
        E.check(
            got == _path(a), f"{self.tk['variant']}: the rebuilt siblings of deposit {a['depositNo']} = the stage's"
        )
    return got


def siblings(lv, i, h, z):
    """Leaf `i`'s 32 siblings in the tree of `lv` (gen_pool_hash.py's `tree_root` order), as digest word pairs."""
    out = []
    for k in range(GH.DEPTH):
        out.append(list(to_dg(lv[i ^ 1] if (i ^ 1) < len(lv) else z[k])))
        lv = [GH.compress(lv[j], lv[j + 1] if j + 1 < len(lv) else z[k], h) for j in range(0, len(lv), 2)]
        i >>= 1
    return out


def _extra_public(self, why):
    """A public deposit the driver signs (no proof) after an exclusion: its leaf lands in both trees, whose roots
    `trees` rebuilds after it (the repaired frontier read by the next APPEND)."""
    a = dict(self.pub_args)
    nn = self.extra
    self.extra += 1
    a["precommitment"] = {"w0": "0x" + E.W(nn + 1).hex(), "w1": "0x" + E.W(nn + 7).hex()}
    a["batch"] = 7_000 + nn
    a["nonce"] = 0
    a["validUntilBlock"] = int(E.rpc("eth_blockNumber"), 16) + 1000
    r = {"k": f"x{nn}", "entry": "mtxPoolDepositPublic", "relation": "none", "args": a, "merkle": []}
    self.e_mtxPoolDepositPublic(r, why)
    self.trees(r["k"])


Rows.e_poolExclude, Rows.e_mtxPqzPoolExclude, Rows.excluded, Rows.extra_public, Rows.asp_path = (
    _exclude,
    _exclude_relayed,
    _excluded,
    _extra_public,
    _asp_path,
)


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


def named(text):
    """The stage's `Name(1,2)` as `E.named_error` takes it: the error's signature, then every argument's value."""
    name, args = re.fullmatch(r"(\w+)\((.*)\)", text).groups()
    args, sig = [int(x, 0) for x in args.split(",") if x], ERRS.get(name, name + "()")
    if len(args) != len([t for t in sig[len(name) + 1 : -1].split(",") if t]):
        raise RuntimeError(f"{text}: not the arguments of {sig}")
    return (sig, *args)


def load_errors():
    for d in os.listdir(os.path.join(EVM, E.OUT_DIR)):
        if not (d.startswith("Pqz") or d.startswith("NormalPqz") or d.startswith("WrappedPqz")):
            continue
        for f in os.listdir(os.path.join(EVM, E.OUT_DIR, d)):
            for x in json.load(open(os.path.join(EVM, E.OUT_DIR, d, f))).get("abi", []):
                if x["type"] == "error":
                    ERRS.setdefault(x["name"], f"{x['name']}({','.join(canon(i) for i in x['inputs'])})")


HASH = {}


def hashes(matrix):
    if matrix not in HASH:
        h = GH.derive(GH.set_toml(SET)["q"], ("mds", "p2")[matrix])
        HASH[matrix] = (h, GH.zeros(h))
    return HASH[matrix]


def to_dg(lanes8):
    return dg(
        [int.from_bytes(b"".join(v.to_bytes(8, "big") for v in lanes8[4 * i : 4 * i + 4]), "big") for i in (0, 1)]
    )


def rebuild(matrix, leaves):
    """The note root of `leaves` by gen_pool_hash.py's reference permutation (not the plugin's code)."""
    h, z = hashes(matrix)
    return to_dg(GH.tree_root([lanes(x) for x in leaves], h, z))


def lanes(d):
    w = b"".join(x.to_bytes(32, "big") for x in dg(d))
    return [int.from_bytes(w[8 * i : 8 * i + 8], "big") for i in range(8)]


def step1_witness(t, dep_no, st, dep, tk):
    """Op 1's witness of step 1 (R_TX to the sink): the depositor's key, the stage's encryption randomness (its seed
    keccak256("SCAAS-PQZ-L2-ENTRIES-STEP1" ‖ token ‖ be8(depositNo)), pqz_kat's Enc), the deposit and the rest. The
    rest is decrypted from the depositor's own leg of `st`, which is the row file's statement or built from it here, never
    a node's answer (ARCH-POS-0013, review F-4); the re-encryption must equal its `out`, byte for byte, else no witness."""
    aud = tk["auditorMode"] != 0
    H, PK, V = K.HEADER_BYTES, K.PK_BYTES, K.V_BYTES
    n = 3 if aud else 2
    # the statement holds pk_f ‖ pk_t ‖ [pk_a] after its header; Enc's recipients are [pk_t = pk_pool, pk_f, (pk_a)]
    pks = [st[H + PK : H + 2 * PK], st[H : H + PK]] + ([st[H + 2 * PK : H + 3 * PK]] if aud else [])
    out = st[-(PK + V * n) :]
    seed = E.keccak256(b"SCAAS-PQZ-L2-ENTRIES-STEP1" + bytes.fromhex(t[2:]) + int(dep_no).to_bytes(8, "big"))
    r_, e1, e2, _ = K.enc_sample(seed, n)
    sk, ek = SCOPED[(dep.ua, t.lower())][1:] if t.lower() in OFF else (dep.s, dep.e)
    rest = K.dec(sk, out[:PK] + out[PK + V : PK + 2 * V])[2]
    bal = BAL.get(t.lower(), trivial_balance(tk))  # a later deposit's T is the last one's rest (a chain script)
    v = bal - rest - int.from_bytes(st[256:288], "big")  # header word 8: an OFFCHAIN token's verifier fee (review F-6)
    BAL[t.lower()] = rest
    u, vs = K.encrypt(pks, [K.digits(x) for x in ([v, rest] + ([v] if aud else []))], r_, e1, e2)
    if u + b"".join(vs) != out:
        raise RuntimeError(f"step 1 of deposit {dep_no}: Enc(seed) is not the statement's out")
    E.check(True, f"step 1 of deposit {dep_no}: Enc(seed) = the statement's out")
    return (
        K.i8(sk)
        + K.i16(ek)
        + K.i8(r_)
        + K.i16(e1)
        + b"".join(K.i16(x) for x in e2)
        + bytes(K.digits(v))
        + bytes(K.digits(rest))
    )


BAL = {}  # token -> the depositor's balance after its last step 1


def trivial_balance(tk):
    return FUND


# ------------------------------------------------------------------ main


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--summary")
    ap.add_argument(
        "--deploy-only", action="store_true", help="stop after e2e.py's deploy (its registry and factory logged)"
    )
    ap.add_argument("--reuse", help="<registry>,<factory> of a previous run on the same copy: skip e2e.py's deploy")
    ap.add_argument(
        "--group",
        choices=("A", "B", "C", "R", "P", "N", "S", "T"),
        default="B",
        help="B: the fixture's tokens (a precompile-profile registry); A: CHAIN_DERIVED p2 on the cache path; C: kind 13 "
        "CHAIN_DERIVED with the link; P: the precompile's rows by eth_call; N: a chain without the pool rows",
    )
    ap.add_argument("--state", help="the group's state file: written as the run goes, read to resume a cut-off run")
    ap.add_argument("--only", help="group B: run these variants only (the others created without rows, for the plan)")
    a = ap.parse_args()
    E.RPC = a.rpc
    E.PROOF_PATH_ONLY = True
    E.proof_path = pool
    DEPLOY_ONLY[0] = a.deploy_only
    GROUP[0] = a.group
    STATE[0], ONLY[0] = a.state, (a.only.split(",") if a.only else None)
    if a.group == "N":  # the kind 4 / 5 releases' guard refusal is the row there (controller call 27 (1))
        E.EXPECT_REFUSED.update({4: E.PG.SCHEDULE_NOT_IN_FORCE, 5: E.PG.SCHEDULE_NOT_IN_FORCE})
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
        "regular / state: one transaction per block, so the block's gasUsed is max(regular, state) (EIP-8037), the regular",
        "one the larger of its standard term and its calldata floor, and the receipt's the larger of standard + state and the",
        "floor; the trace's top frame names the standard one, `unknown` where they name none. pins: Task 26,",
        "test/vectors/pqz-pool-gas/<set>.json (regular as charged `_tx`, `_state`). over = the receipt above the pin's",
        "tx + state (a finding); '-' no pin of the row.",
        "token | k | entry | relation | op 13 calls | receipt | regular | state | pin tx | pin state | over | tx",
    ]
    pins = json.load(open(os.path.join(EVM, "test/vectors/pqz-pool-gas", f"{SET}.json")))
    for g in GAS:
        lines.append(gas_row(g, pins))
    lines += ["", "FAIL lines:"] + [x.split("\n")[0][:300] for x in E.FAILS] if E.FAILS else []
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def gas_row(g, pins):
    key = f"pqz_pool_{g['entry']}_{g['token'].replace('-', '_')}"
    pt, ps = pins.get(key + "_tx"), pins.get(key + "_state")
    over = "-" if pt is None else ("OVER" if g["gasUsed"] > pt + ps else "no")
    f = lambda x, none="-": none if x is None else f"{x:,}"  # noqa: E731
    return (
        f"{g['token']} | {g['k']} | {g['entry']} | {g['relation']} | {g['merkle']} | {g['gasUsed']:,} | "
        f"{f(g['regular'], 'unknown')} | {f(g['state'], 'unknown')} | {f(pt)} | {f(ps)} | {over} | {g['tx']}"
    )


def reuse(addrs):
    """Skip e2e.py's deploy (a rerun on the same copy): `addrs` = "<registry>,<factory>" of a previous run, the UAs
    rebuilt from e2e's own test seeds (`sk`: keccak256("p6g-e2e-7622/" ‖ tag)), their ids read from the registry."""
    reg, fac = addrs.split(",")
    chain = int(E.rpc("eth_chainId"), 16)
    E.set_ctx(chain, E.rpc("eth_getBlockByNumber", ["0x0", False])["hash"])
    E.REG[0] = reg
    require_release(fac)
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


def require_release(fac):
    """A reused factory's PQZ releases are this build's (review G-6, R1-2): per enabled kind the release `create_pool`
    requests, with the env version that release records: the implementation's code, its linked libraries' and its body
    modules' (the env's libraries, the modules last) against the pinned release build. Returns them: per kind the
    versions, and each contract's address and code hash."""
    out = {}
    E.pin_release(os.path.join(EVM, E.OUT_DIR))
    ab = Abi(("OpenFactory",))
    for kind, name in E.RELEASES:
        if not (4 <= kind and ab.view(fac, "latestVersion", kind) and ab.view(fac, "tokenKindEnabled", kind)):
            continue
        rel = ab.view(fac, "releaseOf", kind, VERSION)
        mods = [m for _, m in E.kind_modules(kind)]
        names = [x for x in E.release_closure(kind, name) if x not in mods] + mods  # publish_releases' order
        libs = ab.view(fac, "tokenEnvOf", kind, rel["envVersion"])["libs"]
        if len(libs) != len(names):
            raise SystemExit(f"RELEASE_ENV_MISMATCH kind {kind}: {len(libs)} libraries, this build's {len(names)}")
        at = dict(zip(names, libs, strict=True))
        for n, a in [(name, rel["implementation"]), *at.items()]:
            E.require_pinned(n, a, at)
        E.check(
            True, f"reused release of kind {kind} {name}: its code and its {len(names)} libraries' are this build's"
        )
        out[str(kind)] = {"version": VERSION, "env": rel["envVersion"],
                          "code": {n: [a.lower(), code_hash(a)] for n, a in [(name, rel["implementation"]), *at.items()]}}  # fmt: skip
    return out


def code_hash(a):
    return "0x" + E.keccak256(E.code_bytes(a)).hex()


STATE_KEYS = ("chainId", "genesis", "registry", "factory", "regCode", "facCode", "set", "release")


def state_id(reg, fac, **plan):
    """What a saved state belongs to (R2-6): the chain, the deploy with its release's whole closure, and the run's plan
    (the group or configuration, its planned rows). As JSON reads it back."""
    rel = require_release(fac)
    if not rel:
        raise SystemExit(f"RUN_STATE: the factory {fac} holds no release of this build")
    chain, genesis = int(E.rpc("eth_chainId"), 16), E.rpc("eth_getBlockByNumber", ["0x0", False])["hash"]
    vals = (chain, genesis, reg, fac, code_hash(reg), code_hash(fac), SET, rel)
    return json.loads(json.dumps(dict(zip(STATE_KEYS, vals, strict=True)) | plan))


def same_state(path, saved, now, last):
    """A resumed run continues its own state or none: the identities compared whole, then the last transaction of the saved
    one looked up (a restored copy of the chain has its genesis and its deploy, not that transaction). Refused by name."""
    saved, name = saved or {}, os.path.basename(path)
    for k in sorted(set(saved) | set(now)):
        if k not in saved or k not in now or saved[k] != now[k]:
            raise SystemExit(
                f"RUN_STATE {name}: {k}: the file's {str(saved.get(k))[:200]}, this run's {str(now.get(k))[:200]}"
            )
    rc = last and E.rpc("eth_getTransactionReceipt", [last["tx"]])
    if not rc or rc["blockHash"] != last["block"]:
        raise SystemExit(f"RUN_STATE {name}: its last transaction {last and last['tx']} is not on this chain")


FAC = [None]
DEPLOY_ONLY = [False]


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
        want = E.named_error(("PoolDenomination(uint64)", DENOMS[0]))
        E.check(
            E.refused_with(str(e), want), f"DEFAULT: a public deposit refused PoolDenomination(d) ({str(e)[-100:]})"
        )


ALL, CHAIN, NAMED = 0, 1, 2
# the forge fixture's variants (PqzPoolEntriesBase._variants at n2304-kmax4096, in its order): (kind, OFFCHAIN, matrix,
# association, C, L, U), then a kind 4 token of one denomination (Task 28 Step 1, K4). Group B (a registry whose mldsa65
# verifier answers PRECOMPILE(), the precompile profile) runs all but the last; group A (the cache path: no PRECOMPILE(),
# so CHAIN_DERIVED reads poolAssocStep() = 2) runs the last, the p2 tokens before it created for the stage's plan only.
VARIANTS = [
    (4, False, 0, ALL, False, False, False),
    (4, False, 0, ALL, False, False, True),
    (4, False, 0, ALL, True, False, False),
    (4, False, 0, ALL, True, False, True),
    (4, True, 0, ALL, False, False, False),
    (4, True, 0, ALL, True, False, True),
    (4, False, 0, ALL, False, True, True),
    (4, False, 0, ALL, True, True, True),
    (4, False, 0, NAMED, False, False, True),
    (4, False, 0, NAMED, False, True, True),
    (12, False, 0, CHAIN, True, False, True),
    (12, False, 0, CHAIN, True, True, True),
    (4, False, 0, ALL, False, False, False, "d1"),
    (4, False, 1, ALL, True, False, True),
    (4, False, 1, ALL, False, False, True),
    (4, False, 1, NAMED, True, True, True),
    (12, False, 1, CHAIN, True, False, True),
]
GROUP = ["B"]


def vname(v):
    kind, off, m, a, c, l, u = v[:7]
    an = {ALL: "all-A0", CHAIN: "chain-A1", NAMED: "named-A1"}[a]
    n = f"k{kind}-{'offchain' if off else 'precompile'}-{('mds', 'p2')[m]}-{an}C{int(c)}L{int(l)}U{int(u)}"
    return n + (f"-{v[7]}" if len(v) > 7 else "")


def seats(sd):
    """Bit 5 (FREEZE): the issuer seat an OnchainForwarder of the deployer (the direct
    `poolExclude`), the router's signer an OnchainWallet (ERC-1271 over the deployer's key) the admin grants bit 5."""
    if ROLES:
        return
    for n in ("OnchainForwarder", "OnchainWallet"):
        j = json.load(open(os.path.join(HELPERS, f"{n}.sol", f"{n}.json")))
        r = sd.send(None, bytes.fromhex(j["bytecode"]["object"].removeprefix("0x")), f"deploy {n}")
        ROLES[{"OnchainForwarder": "issuer", "OnchainWallet": "wallet"}[n]] = r["contractAddress"]
        E.log(f"      {n} at {r['contractAddress']}")


HELPERS = os.environ.get("POOL_HELPERS_OUT", "")


def _pc():
    """PQP-0003's read: the registry's mldsa65 verifier answers a non-zero PRECOMPILE() word (assocStep 1), else 2."""
    v = "0x" + E.words(E.call(E.REG[0], E.cd("verifierOf(uint16)", ["w"], E.MLDSA65)))[0][12:].hex()
    try:
        return int.from_bytes(E.words(E.call(v, E.cd("PRECOMPILE()", [])))[0], "big") != 0
    except Exception:  # noqa: BLE001
        return False


def make(pq, sd, fac, aud, U, v, plan_only=False):
    kind, off, matrix, assoc, c, link, u = v[:7]
    name = vname(v)
    cfg = dict(mode=1, hashMatrix=matrix, ragequitMode=int(c), associationMode=assoc, auditorLink=link,
               denominations=DENOMS[:1] if len(v) > 7 else DENOMS, maxFee=0 if len(v) > 7 else MAX_FEE,
               aspUA=U["carol"].ua if assoc == NAMED else 0)  # fmt: skip
    if kind == 12:
        t = create_pool(sd, fac, aud, 12, name, cfg, 2 if u else 0, [0, 0, 0, E.kc("scaas.onchain.terms"), 0],
                        issuer=E.pad(ROLES["issuer"]), feat=1 | 2 | 4 | (1 << 5) | (1 << 24))  # fmt: skip
    elif kind == 13:
        if "tusd" not in ROLES:
            j = json.load(open(os.path.join(EVM, E.OUT_DIR, "Mocks.sol", "MockERC20.json")))
            code = bytes.fromhex(j["bytecode"]["object"][2:]) + E.encs(["b", "b", "w"], [b"Test USD", b"tUSD", 6])
            ROLES["tusd"] = sd.send(None, code, "deploy tUSD (MockERC20)")["contractAddress"]
        t = create_pool(sd, fac, aud, 13, name, cfg, 2 if u else 0, [0, 0, 0, E.kc("scaas.onchain.terms"), 0],
                        issuer=E.pad(ROLES["issuer"]), feat=1 | (1 << 5) | (1 << 24), legs=[(ROLES["tusd"], 1, 1)])  # fmt: skip
        WRAPPED[t.lower()] = ROLES["tusd"]
    else:
        t = create_pool(sd, fac, aud, 4, name, cfg, 2 if u else 0, off=off)
    want = 0 if assoc != CHAIN else (1 if _pc() else 2)
    E.check(TOK.view(t, "poolAssocStep") == want, f"{name}: poolAssocStep() = {want}")
    E.check(TOK.view(t, "poolOn"), f"{name}: poolOn() true")
    if off:
        OFF.add(t.lower())
        records(pq, sd, t, [U[n] for n in ("alice", "bob", "aud", "carol")])
    if kind in (12, 13):
        g = [0, (1 << 128) - 1, 0, 0, 0, 0, 1, False, E.ZERO32]  # max unbounded, one use
        sd.send(
            t,
            E.cd(
                "setGrant(uint8,bytes32,(uint128,uint128,uint128,uint128,uint32,uint64,uint32,bool,bytes32),bytes32)",
                ["w", "w", ("t", ["w"] * 9), "w"],
                5,
                E.pad(ROLES["wallet"]),
                g,
                E.chain_word(t),
            ),
            f"{name}: setGrant(FREEZE, the OnchainWallet, one use) by the admin (grantDelay 0)",
        )
    if not plan_only:
        fund(sd, t, U["alice"].ua, FUND)
    return name, kind, t


def pool(pq, sd, reg, create, U, aud, DEC, sk, tusd):
    global TOK
    E.log(f"\n## pool (Task 28 Step 1), group {GROUP[0]}: tokens, the fixture, the stage, the rows")
    TOK = Abi(("NormalPqzToken",), ("IPqzPool", "IPqzPool"))
    fac = FAC[0] or next(v for k, v in DEP[-1].addr.items() if k.startswith("OpenFactory"))
    E.log(f"registry {reg}, factory {fac} (a rerun: --reuse {reg},{fac})")
    if DEPLOY_ONLY[0]:
        return
    for n in ("alice", "bob", "aud", "carol"):
        U[n].mlpk = pq.ml_pk(65, U[n].seed)
    if GROUP[0] == "P":
        precompile_rows(tx_cap(reg))
        return
    if GROUP[0] == "N":
        no_pool_rows(sd, fac, aud, U)
        return
    if GROUP[0] in ("S", "T"):
        seats(sd)
        ROLES["router"] = "0x" + E.words(E.call(fac, E.cd("govRouter()", [])))[0][12:].hex()
        toks = scripted(pq, sd, fac, aud, U)
        fx = fixture(reg, [(n, k, t, U["alice"].ua) for n, k, t in toks], [(U[n], f"pool_e2e: e2e's {n}") for n in
                     ("alice", "bob", "aud", "carol")])  # fmt: skip
        d, ent = stage(fx)
        E.log(f"stage: {sum(len(x['rows']) for x in ent['tokens'])} rows in {d}")
        load_errors()
        by_ua = {"0x" + U[n].ua.hex(): U[n] for n in ("alice", "bob", "aud", "carol")}
        fxt = {x["address"]: x for x in fx["tokens"]}
        for tk in ent["tokens"]:
            E.check(
                tk["spends"] == SCRIPT[tk["variant"]]["named"], f"{tk['variant']}: the stage's spends = the script's"
            )
            Rows(pq, sd, reg, U, d, dict(fxt[tk["address"]], **tk), by_ua).run()
        return
    # groups A, C, R run their last token; the ones before it are created without rows for the stage's plan (group
    # C: WITHDRAW-HIDDEN, both ragequits, WITHDRAW, so kind 13 takes step A, the link, step B; group R:
    # WITHDRAW-HIDDEN and RAGEQUIT-HID, so the third takes RAGEQUIT-PUB)
    vs = {
        "B": VARIANTS[:-1],
        "A": VARIANTS[-4:],
        "C": VARIANTS[:4] + [(13, False, 0, CHAIN, True, True, True)],
        "R": VARIANTS[:3],
    }[GROUP[0]]
    names = [vname(v) for v in vs]
    planned = [n for n in names if not ONLY[0] or n in ONLY[0]] if GROUP[0] == "B" else names[-1:]
    st = json.load(open(STATE[0])) if STATE[0] and os.path.exists(STATE[0]) else None
    ident = state_id(reg, fac, group=GROUP[0], tokens=names, rows=planned) if STATE[0] else None
    if st is not None:
        same_state(STATE[0], st.get("id"), ident, st.get("last"))
    if (
        st is not None
    ):  # a resumed run (--state): the tokens and seats of the first, their records rebuilt from the test seeds
        ROLES.update(st["roles"])
        toks = [tuple(x) for x in st["tokens"]]
        for n, k, t in toks:
            if "-offchain-" in n:
                OFF.add(t.lower())
                for x in ("alice", "bob", "aud", "carol"):
                    u = U[x].ua
                    pk, s_, e_, _ = K.keygen(E.kc("pool_e2e scoped/", u + bytes.fromhex(t[2:])))
                    SCOPED[(u, t.lower())] = (pk, s_, e_)
            if k == 13:
                WRAPPED[t.lower()] = ROLES["tusd"]
        E.log(f"resumed {STATE[0]}: {len(toks)} tokens, done {st['done']}, to replay {st['started']}")
    else:
        seats(sd)
        po = lambda i, v: (GROUP[0] != "B" and i < len(vs) - 1) or bool(ONLY[0] and vname(v) not in ONLY[0])  # noqa: E731
        toks = [make(pq, sd, fac, aud, U, v, plan_only=po(i, v)) for i, v in enumerate(vs)]
        st = {"id": ident, "roles": dict(ROLES), "tokens": [list(x) for x in toks], "started": [], "done": []}
        if GROUP[0] == "B":
            default_token(sd, fac, aud)
    ROLES["router"] = "0x" + E.words(E.call(fac, E.cd("govRouter()", [])))[0][12:].hex()  # IOpenFactory
    run = [n for n in planned if n not in st["done"]]
    save(st)
    if not run:  # a resumed group with nothing left: no twin, no stage (an empty --tokens is every token)
        E.log(f"group {GROUP[0]}: all {len(planned)} planned variants done")
        return
    # a token already touched no longer reads as fresh to the stage (NONTRIVIAL_T): its place in the plan is held by a
    # fresh twin of the same variant, created without rows when it is done; a failed or cut-off one runs on the twin
    twins = {}
    for n, _, _ in toks:
        if n in st["done"] + st["started"]:
            v = next(v for v in VARIANTS + [(13, False, 0, CHAIN, True, True, True)] if vname(v) == n)
            twins[n] = make(pq, sd, fac, aud, U, v, plan_only=n in st["done"])[2]
    fx = fixture(
        reg,
        [(n, k, twins.get(n, t), U["alice"].ua) for n, k, t in toks],
        [(U[n], f"pool_e2e: e2e's {n}") for n in ("alice", "bob", "aud", "carol")],
    )
    d, ent = stage(fx, run)
    E.check([x["variant"] for x in ent["tokens"]] == run, f"group {GROUP[0]}: the stage's tokens = {len(run)} to run")
    E.log(f"stage: {sum(len(x['rows']) for x in ent['tokens'])} rows in {d}")
    load_errors()
    by_ua = {"0x" + U[n].ua.hex(): U[n] for n in ("alice", "bob", "aud", "carol")}
    fxt = {x["address"]: x for x in fx["tokens"]}
    for tk in ent["tokens"]:
        ran(st, tk["variant"], Rows(pq, sd, reg, U, d, dict(fxt[tk["address"]], **tk), by_ua).run)
    missing = [n for n in planned if n not in st["done"]]
    E.check(not missing, f"group {GROUP[0]}: every planned variant ran whole without a failure (missing: {missing})")


STATE, ONLY = [None], [None]
SCRIPT = {}  # variant -> its chain script for the stage (`entries --script`; owner ruling 2026-12-17, call 27)
# the note `WITHDRAW` spends at A0C0L0U0 (pqzh fixture.rs `spend_note`: W + FEE + CHANGE): the one-denomination token's
# denomination, so its public deposit's note is the one the public withdraw spends; the stage refuses another value
W_NOTE = 0x0012_3456_789A + 12_345 + 600_000_123_456


def _script(name, **x):
    x["named"] = ([x["excluded"]] if "excluded" in x else []) + x.get("spends", [])
    SCRIPT[name] = x


def scripted(pq, sd, fac, aud, U):
    """The flows the one-spend plan does not take (Task 28 Step 1), each token with its chain script. Group S (registry
    B, the precompile path): a kind 4 DEFAULT token (its form's hidden withdraw, a ragequit of each payout, no public
    deposit), a kind 4 token of one denomination (a public deposit, then the public withdraw of its note), kind 13
    CHAIN_DERIVED with the link (the excluded depositor's ragequit, a deposit after each exclusion). Group T (registry A,
    the cache path): CHAIN_DERIVED p2 at poolAssocStep() = 2, two step 2s out of order, the exclusions' empty paths."""
    out = []
    form = lambda t: "WITHDRAW-HIDDEN" if TOK.view(t, "poolWithdrawForm") == 1 else "WITHDRAW-COMMIT"  # noqa: E731
    if GROUP[0] == "S":
        n = "k4-precompile-default"
        t = create_pool(sd, fac, aud, 4, n, dict(mode=0, hashMatrix=0, ragequitMode=0, associationMode=0), 2)
        E.check(TOK.view(t, "poolOn"), f"{n}: poolOn() true")
        fund(sd, t, U["alice"].ua, FUND)
        _script(n, spends=[form(t), "RAGEQUIT-PUB", "RAGEQUIT-HID"], public=False)
        out.append((n, 4, t))
        n = "k4-precompile-mds-all-A0C0L0U0-d2"
        cfg = dict(mode=1, hashMatrix=0, ragequitMode=0, associationMode=0, denominations=[W_NOTE], maxFee=MAX_FEE)
        t = create_pool(sd, fac, aud, 4, n, cfg, 0)
        fund(sd, t, U["alice"].ua, FUND)
        _script(n, spends=["WITHDRAW@public"])
        out.append((n, 4, t))
        n, k, t = make(pq, sd, fac, aud, U, (13, False, 0, CHAIN, True, True, True))
        _script(n, spends=[form(t)], excluded="RAGEQUIT-PUB", depositAfterExclusion=True)
        out.append((n, k, t))
    else:
        n, k, t = make(pq, sd, fac, aud, U, (12, False, 1, CHAIN, True, False, True))
        E.check(TOK.view(t, "poolAssocStep") == 2, f"{n}: poolAssocStep() = 2 first")
        _script(n, spends=["WITHDRAW", "RAGEQUIT-PUB"], excluded="RAGEQUIT-PUB", outOfOrder=True,
                depositAfterExclusion=True)  # fmt: skip
        out.append((n, k, t))
    return out


def ran(st, variant, rows):
    """One variant's rows under the state file: `started` before them, `done` only when they all passed. A failed or
    cut-off variant stays in `started`, and a resumed run replays it whole on a fresh token (review G-8)."""
    if variant not in st["started"]:
        st["started"].append(variant)
    save(st)
    if rows():
        st["started"].remove(variant)
        st["done"].append(variant)
        save(st)


def save(st):
    """The group's state (--state, git-ignored scratch): whose it is (`state_id`), its tokens and seats, the variants
    started and done (`ran`), the last transaction mined."""
    if STATE[0]:
        st["last"] = LAST[0] or st.get("last")
        with open(STATE[0], "w") as f:
            json.dump(st, f, indent=1)


def _pre(op, stmt, proof):
    return bytes([op]) + len(stmt).to_bytes(4, "big") + stmt + proof


RELAY = "0x00000000000000000000000000000000000c0de1"  # an empty address the relay code is overridden at


def relay_code(inp):
    """Runtime code that STATICCALLs the precompile with `inp` (held in its own code: CODECOPY) and returns the word."""
    n = len(inp).to_bytes(3, "big")
    head = lambda pre: (  # noqa: E731
        b"\x62" + n + b"\x61" + pre.to_bytes(2, "big") + b"\x60\x00\x39"  # CODECOPY(0, pre, n)
        + b"\x60\x20\x60\x00\x62" + n + b"\x60\x00\x73" + bytes.fromhex(E.PQZ[2:]) + b"\x5a\xfa"  # STATICCALL
        + b"\x50\x3d\x60\x00\x60\x00\x3e\x3d\x60\x00\xf3"  # RETURNDATACOPY(0, 0, rds), RETURN(0, rds)
    )  # fmt: skip
    return head(len(head(0))) + inp


def _pcall(inp, what, want, cap):
    """The precompile by eth_call (gas: `cap`, the chain's, `tx_cap`); `want` its last byte (1 accepts, 0 refuses). A frame whose
    calldata floor passes the cap (EIP-7825 on eth_call; op 10's frames, 264 KB and more) goes through a relay whose
    code (a state override) holds the frame: the precompile reads the same bytes, the calldata is empty."""
    try:
        if floor_of(len(inp)) <= cap:
            r = E.rpc("eth_call", [{"to": E.PQZ, "data": "0x" + inp.hex(), "gas": hex(cap)}, "latest"])
        else:
            what += f", {len(inp):,} B through the relay"
            ov = {RELAY: {"code": "0x" + relay_code(inp).hex()}}
            r = E.rpc("eth_call", [{"to": RELAY, "data": "0x", "gas": hex(cap)}, "latest", ov])
        got = bytes.fromhex(r[2:])
        E.check(len(got) == 32 and got[-1] == want and got[:-1] == bytes(31), f"precompile {what}: …{got.hex()[-2:]}")
        return len(got) == 32 and got[-1] == want
    except RuntimeError as e:
        E.check(False, f"precompile {what} ({len(inp):,} B): {str(e)[-160:]}")
        return False


def precompile_rows(cap):
    """Task 28 Step 1's precompile rows (CTR-PQZ's frame u8(op) ‖ be4(len(statement)) ‖ statement ‖ proof): per op the
    smallest positive of stmts.json and stmts-aud2.json answers …01, only then one cheat row of the op …00; the op 22 tags an
    opening alone uses …00 (SAU-0028); forced.json's four rows …00. cheat-aud2.json is the design set's alone."""
    V = os.path.join(VEC, SET)
    rows = lambda f: json.load(open(os.path.join(V, f)))["rows"]
    st, aud2 = rows("stmts.json"), rows("stmts-aud2.json")
    pos = {}
    for r in st + aud2:
        if not r.get("proofFile"):
            continue
        pf = json.load(open(os.path.join(V, r["proofFile"])))["proof"]
        inp = _pre(int(r["op"]), bytes.fromhex(r["stmt"][2:]), bytes.fromhex(pf[2:]))
        if r.get("openingOnly"):
            _pcall(inp, f"op {r['op']} opening-only {r['relation']} {r['flags']} {r['matrix']}", 0, cap)
        elif int(r["op"]) not in pos or len(inp) < len(pos[int(r["op"])][1]):
            pos[int(r["op"])] = (f"{r['relation']} {r['flags']} {r['matrix']}", inp)
    ok = {op: _pcall(inp, f"op {op} positive {n}", 1, cap) for op, (n, inp) in sorted(pos.items())}
    none = set() if SET == "n2304-kmax4096" else {int(r["op"]) for r in aud2}  # by name: a lost file is an error there
    cheat = rows("cheat.json") + ([] if none else rows("cheat-aud2.json"))
    done = set()
    for r in cheat:
        op = int(r["op"])
        if op in done or not ok.get(op):
            continue
        pf = r.get("proof") or json.load(open(os.path.join(V, r["proofFile"])))["proof"]
        inp = _pre(op, bytes.fromhex(r["stmt"][2:]), bytes.fromhex(pf[2:]))
        done.add(op)
        _pcall(inp, f"op {op} cheat {r['name']}", 0, cap)
    E.check(
        done == {op for op, v in ok.items() if v} - none,
        f"precompile: a cheat row for every op ({sorted(done)})",
    )
    for r in rows("forced.json"):
        if ok.get(int(r["op"])):
            inp = _pre(int(r["op"]), bytes.fromhex(r["stmt"][2:]), bytes.fromhex(r["proof"][2:]))
            _pcall(inp, f"forced {r['matrix']} {r['circuit']} as {r['opTag']} (reaches {r['reaches']})", 0, cap)


def no_pool_rows(sd, fac, aud, U):
    """A chain whose schedule has no pool rows (controller call 27 (1)): the kind 4 / 5 releases refused by the publish
    guard (e2e.py's rows, `PUBLISH_POOL_SCHEDULE_NOT_IN_FORCE`); a DEFAULT token of kind 12, which the deploy publishes
    there, created with poolOn() false; a CUSTOM one refused at creation."""
    for k in (4, 5):
        E.check(k in E.SKIP_KINDS, f"no pool rows: kind {k}'s release not published (the guard's refusal)")
    seats(sd)
    reg, iss, feat = [0, 0, 0, E.kc("scaas.onchain.terms"), 0], E.pad(ROLES["issuer"]), 1 | 2 | 4 | (1 << 5) | (1 << 24)
    t = create_pool(sd, fac, aud, 12, "k12-nopool-default", dict(mode=0, hashMatrix=0, ragequitMode=0,
                    associationMode=0), 2, reg, issuer=iss, feat=feat)  # fmt: skip
    E.check(not TOK.view(t, "poolOn"), "no pool rows: kind 12 DEFAULT created, poolOn() false")
    cfg = dict(mode=1, hashMatrix=0, ragequitMode=0, associationMode=0, denominations=DENOMS, maxFee=MAX_FEE)
    try:
        create_pool(sd, fac, aud, 12, "k12-nopool-custom", cfg, 2, reg, issuer=iss, feat=feat, probe=True)
        E.check(False, "no pool rows: kind 12 CUSTOM refused at creation")
    except RuntimeError as e:
        want = E.named_error("PoolUnsupportedOnThisChain()")
        E.check(
            E.refused_with(str(e), want),
            "no pool rows: kind 12 CUSTOM refused at creation, PoolUnsupportedOnThisChain()",
        )


if __name__ == "__main__":
    main()
