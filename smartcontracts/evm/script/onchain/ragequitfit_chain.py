#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2 Task 30, the chain part of ragequitfit.py: each of its rows on a local Nethermind copy, with real proofs and a
depositor of the row's kind. Through script/pqz/e2e.py (its deploy up to the releases, `AFTER_RELEASES`: the registry with
the five post-quantum kinds and secp256k1, kind 4's release alone) and script/pqz/pool_e2e.py (the token, the fixture from
its views, Task 9's stage `entries --script`, the deposit and ragequit calls). Three configurations, each its own deploy:
  soft        the copy with the pool schedule, no precompile for the kinds: ML-DSA on the cached key, Falcon in Solidity,
              the msig; PRECOMPILE tokens
  precompile  the same copy, the five kinds on their precompiles (PQ_TEST_PROFILE_JSON); PRECOMPILE tokens
  offchain    a node with no plugin: OFFCHAIN tokens, the holders' keys unproven, no 0x0142 verifier in the registry
One kind 4 token a row, at the row's hash matrix, ragequit mode and auditor flag, its one denomination the value of the
stage's ragequit note: a public deposit by the row's depositor (so a hidden deposit's own limit never stops a row), then the
ragequit of that note (the script's `<relation>@public`). An unfit row and its control therefore share the release, the
shape and the configuration, not the address. Each row: the proof, then the signed `mtxPoolRagequit` offered by
eth_estimateGas and by eth_call with 2^24 and ROOM of state gas above it; a call that runs is sent alone in its block and
its nullifier read spent, a refused one's read unspent. Controls first, so a refusal's control has landed before it.
  ragequitfit_chain.py run --config <c> --set <set> --rpc <url> --state <file.jsonl> [--only <part of a row's name>]
  ragequitfit_chain.py report --set <set> --state <file.jsonl> [...] [--partial]
  ragequitfit_chain.py self-test
The state file (git-ignored) holds whose it is (pool_e2e.py's `state_id`: the chain, the deploy with its release's closure,
the configuration, the planned rows), then one line a finished row with the last transaction mined: a run cut off resumes
on that state alone (RUN_STATE) and runs again every row that did not pass. `report` needs one state file of
each configuration, every row passed; `--partial` prints what there is and certifies nothing (rc 3). Local test chains only:
genesis test keys 1, 2, 3 and seeds derived from fixed labels. Env: EVM_OUT (the release build at the set), PQZ_SET,
PQZ_PROVE, POOL_VECTORS, DEPLOY_NAME, as e2e.py. Addresses and hashes only in the log. UNAUDITED."""

import argparse
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ragequitfit as R  # noqa: E402

sys.path.insert(0, os.path.join(R.EVM, "script/pqz"))
import pool_e2e as P  # noqa: E402  (e2e.py's set: PQZ_SET)

E, K = P.E, P.K
CONFIGS = ("soft", "precompile", "offchain")
NOTE = 0x0012_3456_789A  # the stage's ragequit note (pqz-core/pqzh/ligero fixture.rs rq_note's W)
KIND = {"mldsa44": E.MLDSA44, "mldsa65": E.MLDSA65, "mldsa87": E.MLDSA87, "fndsa512": E.FNDSA512,
        "fndsa1024": E.FNDSA1024, "secp256k1": E.SECP256K1, "p256": 0x0101, "bls12381-minsig": 0x0106}  # fmt: skip
SIG = {"mldsa44": 2_420, "mldsa65": 3_309, "mldsa87": 4_627, "fndsa512": 666, "fndsa1024": 1_280}
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
CLASSICAL_SIG = 1_024  # UARegistryRegLib._sigBytes of every classical kind
VERIFIERS = {"p256": ("P256Verifier", None), "bls12381-minsig": ("BlsMinSigBls12381Verifier", "PairingVerifiers")}
SCHEMES_JS = """
const c = process.argv[1], S = await import(c + '/scripts/ua-signers.mjs'), V = await import(c + '/src/ua-verify.js');
const a = JSON.parse((await import('node:fs')).readFileSync(0, 'utf8')), h = (x) => Uint8Array.from(Buffer.from(x, 'hex'));
const s = S.SCHEMES[a.name], hex = (b) => Buffer.from(b).toString('hex'), sk = a.seed && BigInt('0x' + a.seed) % s.n;
console.log(a.op === 'key' ? hex(s.keyData(sk)) : a.op === 'sign' ? hex(s.sign(sk, h(a.msg), { pop: a.pop }))
  : V.verify(s.kind, a.pk, a.msg, a.sig, a.pop));
"""


def name_of(r):
    """A row's name: `<config>/<PUB|HID>-<flags>-<matrix>/<kind>`."""
    rel, flags, mx = r["variant"].split()
    return f"{r['config']}/{rel.split('-')[1]}-{flags}-{mx}/{r['kind']}"


def plan(set_, config):
    """The configuration's rows in the order run: per shape the dearest fitting control first, then the other fitting
    rows, then the unfit ones; `precompile` adds the kinds the record has no bound for."""
    rs = [r for r in R.rows(set_, offchain=config == "offchain") if r["config"] == config]
    if config == "precompile":
        rs += R.new_rows(set_)
    for r in rs:
        r["name"] = name_of(r)
        c = R.control_of(r, rs) if r["expected"] == "unfit" else None
        r["control"] = name_of(c) if c else None
    ctl = {r["control"] for r in rs}
    return sorted(rs, key=lambda r: (r["variant"], r["expected"] == "unfit", r["name"] not in ctl, r["name"]))


def token_cfg(r):
    """(the token's pool config, its auditor mode) of a row."""
    _, flags, mx = r["variant"].split()
    if flags[:2] != "A0" or flags[4:6] != "L0":
        raise SystemExit(f"FIT_SHAPE {r['variant']}: a ragequit shape with an association or a link")
    cfg = dict(mode=1, hashMatrix=("mds", "p2").index(mx), ragequitMode=int(flags[3]), associationMode=0,
               denominations=[NOTE], maxFee=P.MAX_FEE)  # fmt: skip
    return cfg, 2 if flags[7] == "1" else 0


# ------------------------------------------------------------------ the holders


def seed(label, n=32):
    return (E.kc(b"scaas.ragequitfit/", label) + E.kc(b"scaas.ragequitfit/2/", label))[:n]


def scheme(op, name, **a):
    """The classical kinds past secp256k1, by clientkeys: `key` (seed) and `sign` (seed, msg, pop) through its vector signers
    (scripts/ua-signers.mjs), `verify` (pk, msg, sig, pop) through src/ua-verify.js, another code path. Test keys only."""
    a = {k: v.hex() if isinstance(v, bytes) else v for k, v in a.items()} | {"op": op, "name": name}
    r = subprocess.run(["node", "--input-type=module", "-e", SCHEMES_JS, "--", E.CK], input=json.dumps(a),
                       capture_output=True, text=True)  # fmt: skip
    if r.returncode:
        raise RuntimeError(f"clientkeys {op} {name}: {r.stderr.strip()[-400:]}")
    return r.stdout.strip() if op == "verify" else bytes.fromhex(r.stdout.strip())


class Holders:
    """The run's UAs, each from a fixed label: registered once (a resumed run finds them by `kindOf`)."""

    def __init__(self, pq, sd, reg, proven):
        self.pq, self.sd, self.reg, self.proven, self.have = pq, sd, reg, proven, {}

    def known(self, ua):
        return int.from_bytes(E.words(E.call(self.reg, E.cd("kindOf(bytes32)", ["w"], ua)))[0], "big") != 0

    def key(self, kind, label):
        """(key data, signer fields) of a single key."""
        if kind == E.SECP256K1:
            k = int.from_bytes(seed(label), "big") % SECP_N
            x, y = E._mul(k)
            return x.to_bytes(32, "big") + y.to_bytes(32, "big"), dict(key=k)
        name = next(n for n, k in KIND.items() if k == kind)
        if name in VERIFIERS:
            s = seed(label)
            return scheme("key", name, seed=s), dict(
                sign=lambda m, pop=False: scheme("sign", name, seed=s, msg=m, pop=pop)
            )
        s = seed(label, 48 if kind in (E.FNDSA512, E.FNDSA1024) else 32)
        return self.pq.ml_pk(E.LEVEL[kind], s), dict(seed=s)

    def single(self, name, label, pqz=True):
        """A UA of one key; `pqz`: a PQZ holder, its key proven (`storePqzPop`) where the registry holds 0x0142."""
        if label in self.have:
            return self.have[label]
        kind = KIND[name]
        pk, sk = self.key(kind, label)
        ua = E.words(E.call(self.reg, E.cd("uaOf(uint16,bytes)", ["w", "b"], kind, pk)))[0]
        u = E.UA(name=label, kind=kind, ua=ua, mlpk=pk, **sk)
        a, proof = self.pqz_key(u, kind, label) if pqz else ({}, None)
        if not self.known(ua):
            for part in range(E.ML_PARTS.get(kind, 0) if kind in E.ML_CACHED else 0):
                self.sd.send(self.reg, E.cd("cacheExpandedKey(uint16,bytes,uint256)", ["w", "b", "w"], kind, pk, part),
                             f"cacheExpandedKey {label} part {part}")  # fmt: skip
            h = {k: v for k, v in a.items() if k != "pqzPop"}
            m = E.portable("pop", kind=kind, ua=ua, **h)
            if name in VERIFIERS:
                pop = u.sign(m, pop=True)
            elif kind == E.SECP256K1:
                pop = E.ecdsa(u.key, m)
            else:
                pop = self.pq.ml_sign(E.LEVEL[kind], u.seed, m if kind in E.FALCON else E.kc(E.TAG[kind], m))
            g = E.reg_args(kind, pk, pop=pop, **({"pqzKey": a["pqzKey"], "pqzPop": proof} if pqz else {}))
            self.sd.send(self.reg, E.register_cd(g["args"], b""), f"register {label} ({kind:#06x})")
        self.prove(u, proof)
        self.have[label] = u
        return u

    def pqz_key(self, u, kind, label):
        pk, s, e, _ = K.keygen(seed("pqz/" + label))
        u.pk, u.s, u.e = pk, s, e
        proof = self.pq.prove(
            3, K.build_register(E.portable("reg", kind=kind, ua=u.ua, pqzKey=pk), pk), K.i8(s) + K.i16(e)
        )
        return dict(pqzKey=pk, pqzPopHash=E.kc(proof)), proof

    def prove(self, u, proof):
        """`storePqzPop` where the key is not proven yet (the hash registered is this proof's only on a fresh UA: on a
        resumed run a proven key is left as it is, an unproven one is refused by the registry, by name)."""
        if proof is None or not self.proven:
            return
        if int.from_bytes(E.words(E.call(self.reg, E.cd("pqzKeyOf(bytes32)", ["w"], u.ua)))[3], "big") == 1:
            return
        self.sd.send(self.reg, E.cd("storePqzPop(bytes32,uint64,bytes)", ["w", "w", "b"], u.ua, 0, proof),
                     f"storePqzPop {u.name}")  # fmt: skip

    def msig(self):
        """The msig depositor: n-of-n over new single keys, the member kinds those of the largest worst case the registry
        admits (ragequitfit.msig_shape on this registry's own caps and limits); the registration is the check."""
        if "msig" in self.have:
            return self.have["msig"]
        get = lambda sig, *a: int(E.call(self.reg, E.cd(sig, ["w"] * len(a), *a)), 16)  # noqa: E731
        caps = {n: (get("verifyCap(uint16)", k), SIG.get(n, CLASSICAL_SIG), n in SIG) for n, k in KIND.items()}
        lim = get("verifyBudget()"), get("txGasCap()"), E.PG.debit_min_gas(K.SET), E.PG.debit_retention_gas(K.SET)
        w, ms = R.msig_shape(caps, *lim)
        if (w, ms) != R.msig_row(K.SET, cap=lim[1]):
            raise SystemExit(
                f"FIT_MSIG_ROW: w {w:,} of {ms} on this registry, {R.msig_row(K.SET, cap=lim[1])} on the deployed caps"
            )
        E.log(f"msig depositor: {len(ms)}-of-{len(ms)} {', '.join(ms)}; worst case w {w:,} (registrable: "
              f"{R.registrable(K.SET):,})")  # fmt: skip
        us = sorted((self.single(n, f"msig-{i}-{n}", pqz=False) for i, n in enumerate(ms)), key=lambda u: u.ua)
        data = E.hb(E._ck("msig", threshold=len(us), members=[dict(kind=u.kind, id=E.js(u.ua), weight=1) for u in us]))
        ua = E.words(E.call(self.reg, E.cd("uaOf(uint16,bytes)", ["w", "b"], E.MSIG, data)))[0]
        u = E.UA(name="msig", kind=E.MSIG, ua=ua, mlpk=data, members=us, w=w)
        a, proof = self.pqz_key(u, E.MSIG, "msig")
        if not self.known(ua):
            md = E.hb(E._ck("popmd", kind=E.MSIG, ua=ua, keyData=data, kemPk=b"", **a))
            pop = [dict(index=i, sig=E.js(E.ml_sig(self.pq, m, E.P_MEMBER, md)[1])) for i, m in enumerate(us)]
            g = E.reg_args(E.MSIG, data, pqzKey=a["pqzKey"], pqzPop=proof, kemPk=b"", pop=pop)
            self.sd.send(self.reg, E.register_msig_cd(g["args"], b""), f"registerMsig ({len(us)} members, w {w:,})")
        self.prove(u, proof)
        self.have["msig"] = u
        return u

    def of(self, kind):
        return self.msig() if kind == "msig" else self.single(kind, "dep-" + kind)


# ------------------------------------------------------------------ one row


class Offer(P.Rows):
    """pool_e2e's rows with the ragequit kept back: its call is built there and offered by `offer`."""

    call = None

    def negatives(self, *a):
        """Task 28's rows; not this task's."""

    def after(self, r):
        if r["entry"] != "mtxPoolRagequit":
            super().after(r)

    def send(self, r, data, what, to=None):
        if r["entry"] != "mtxPoolRagequit":
            return super().send(r, data, what, to)
        self.call = (r["args"], data, len(bytes.fromhex(self.file(r)["proof"][2:])))


def ask(method, tx, gas=None):
    """The node's answer to `tx`: "runs", a revert's data (0x...), else its message."""
    try:
        E.rpc(method, [tx | ({"gas": hex(gas)} if gas else {}), "latest"])
        return "runs"
    except RuntimeError as e:
        return error_of(str(e))


def error_of(m):
    """The revert data of an `e2e.rpc` error, its `data` field alone; else the whole message."""
    d = E.revert_data(m)
    return "0x" + d if d else m


def spent(t, nf):
    """The nullifier's record in the token: True when any of its words is set."""
    v = P.TOK.view(t, "poolNullifier", P.val(P.TOK.f("poolNullifier")["inputs"][0], nf))
    flat = lambda x: [y for z in (x.values() if isinstance(x, dict) else x) for y in flat(z)] if isinstance(  # noqa: E731
        x, (dict, list)) else [x]  # fmt: skip
    return any(x not in (0, False, "0x" + "00" * 32, "0x" + "00" * 20) for x in flat(v))


def run_row(c, r):
    """The row's token, deposit, proof and offer; returns its evidence, every figure and answer as the node gave it
    (`ragequitfit.judge` reads it)."""
    dep = c["H"].of(r["kind"])
    cfg, amode = token_cfg(r)
    off = r["config"] == "offchain"
    n = "fit-" + r["name"].split("/", 1)[1].replace("/", "-")
    t = P.create_pool(c["sd"], c["fac"], c["aud"], 4, n, cfg, amode, off=off)
    uas = [dep, c["aud"], c["spare"]]
    if off:
        P.OFF.add(t.lower())
        P.records(c["pq"], c["sd"], t, uas)
    P.fund(c["sd"], t, dep.ua, P.FUND)
    P._script(n, spends=[r["variant"].split()[0] + "@public"])
    fx = P.fixture(c["reg"], [(n, 4, t, dep.ua)], [(u, f"ragequitfit: {u.name}") for u in uas])
    d, ent = P.stage(fx)
    tk = ent["tokens"][0]
    by = {"0x" + u.ua.hex(): u for u in uas}
    o = Offer(c["pq"], c["sd"], c["reg"], None, d, dict(fx["tokens"][0], **tk), by)
    f0 = len(E.FAILS)
    o.run()
    if len(E.FAILS) != f0 or o.call is None:
        return {"fail": "the row's deposit or statement: " + "; ".join(str(x) for x in E.FAILS[f0:])[:300]}
    args, data, plen = o.call
    tx, gas = {"from": c["sd"].addr, "to": t, "data": "0x" + data.hex()}, c["cap"] + R.ROOM
    x = {"token": t, "bind": R.bind_of(r), "calldata": len(data), "dataHash": "0x" + E.keccak256(data).hex(),
         "proofLen": plen, "estimate": ask("eth_estimateGas", tx),
         "callGas": gas, "call": ask("eth_call", tx, gas)} | ({"w": dep.w} if r["kind"] == "msig" else {})  # fmt: skip
    if r["expected"] == "unfit":  # R3-6: the control's landing this refusal follows, by its transaction
        x["controlTx"] = c.get("res", {}).get(r["control"] or "", {}).get("tx")
    if x["call"] == "runs":
        E.wait_block(int(E.rpc("eth_blockNumber"), 16) + 1)
        try:
            rc = c["sd"].send(t, data, f"mtxPoolRagequit {r['name']}", gas=gas)
        except RuntimeError as e:
            x["send"] = error_of(str(e))
        else:
            blk = E.rpc("eth_getBlockByNumber", [rc["blockNumber"], False])
            tr = E.rpc("trace_transaction", [rc["transactionHash"]])
            vs = ["0x" + E.words(E.call(c["reg"], E.cd("verifierOf(uint16)", ["w"], m.kind)))[0][12:].hex()
                  for m in getattr(dep, "members", [dep])]  # fmt: skip
            x |= {
                "tx": rc["transactionHash"],
                "block": rc["blockHash"],
                "offer": int(E.rpc("eth_getTransactionByHash", [rc["transactionHash"]])["gas"], 16),
            }  # R3-4
            try:
                x |= R.evidence(rc, blk, data, tr, c["reg"], dep.ua.hex(), vs)
            except ValueError as e:  # a landed row without its measurements is a failure by name (R1-5)
                x["fail"] = str(e)
    return x | {"spent": spent(t, args["nullifier"])}


# ------------------------------------------------------------------ the run


def tag(dep):
    """The deploy a row line belongs to (R3-5): a digest of the state's deploy line."""
    return hashlib.sha256(json.dumps(dep, sort_keys=True).encode()).hexdigest()[:32]


def load(path):
    """(whose it is, {row name: result}, the last transaction mined) of a state file: one deploy line, the rows after it,
    each bound to that deploy (`tag`), a row's last line winning; a file of another form is refused by name."""
    dep, res, last = None, {}, None
    for i, ln in enumerate(open(path) if os.path.exists(path) else (), 1):
        bad = lambda why: SystemExit(f"RUN_STATE {os.path.basename(path)} line {i}: {why}")  # noqa: B023, E731
        try:
            x = json.loads(ln)
        except ValueError:
            raise bad("not a whole line of JSON") from None
        if "deploy" in x:
            if dep:
                raise bad("a second deploy")
            dep = x["deploy"]
            lost = [k for k in (*P.STATE_KEYS, "config", "cached", "rows") if k not in dep]
            if lost:
                raise bad(f"a deploy without {', '.join(lost)}")
        elif not dep:
            raise bad("a row before the deploy")
        elif x.get("deployTag") != tag(dep):
            raise bad("a row of another deploy")
        else:
            res[x["name"]] = x
        last = x.get("last")
    return dep, res, last


def ident(reg, fac, set_, config, cached):
    return P.state_id(reg, fac, config=config, cached=sorted(cached), rows=rows_of(set_, config))


def rows_of(set_, config):
    return sorted(r["name"] for r in plan(set_, config))


def append(state, x):
    dep = load(state)[0] if "deploy" not in x else None
    with open(state, "a") as f:
        f.write(json.dumps(x | {"last": P.LAST[0]} | ({"deployTag": tag(dep)} if dep else {})) + "\n")


def retained(c, r, x):
    """Whether a passing result of a resumed run still stands on this chain (R3-5): its landing (or, for a refusal, its
    control's) and its checkpoint in the blocks it names, an msig's w the one registered for this run; else it runs again."""

    def mined(tx, block):
        rc = E.rpc("eth_getTransactionReceipt", [tx])
        return bool(rc) and rc.get("blockHash") == block

    if x.get("tx") and not mined(x["tx"], x.get("block")):
        return False
    if x.get("controlTx") and not E.rpc("eth_getTransactionReceipt", [x["controlTx"]]):
        return False
    if x.get("last") and not mined(x["last"].get("tx"), x["last"].get("block")):
        return False
    return r["kind"] != "msig" or not x.get("tx") or x.get("w") == c["H"].of("msig").w


def run_rows(c, set_, config, state, only):
    P.TOK = P.Abi(("NormalPqzToken",), ("IPqzPool", "IPqzPool"))
    P.load_errors()
    if "0x" + E.sel(E.REQ_AUTH).hex() != R.SEL_AUTH or "0x" + E.sel("UAVerifyGas()").hex() != R.STARVED:
        raise SystemExit("FIT_SELECTORS: ragequitfit.py's selectors are not the ABI's")
    c["cap"] = P.tx_cap(c["reg"])
    if c["cap"] != R.CAP:
        raise SystemExit(
            f"FIT_CAP: txGasCap() {c['cap']:,}; the record's figures (pool-ceilings.json) are at {R.CAP:,}"
        )
    c["H"] = Holders(c["pq"], c["sd"], c["reg"], config != "offchain")
    c["aud"], c["spare"] = (c["H"].single("fndsa512", x) for x in ("auditor", "spare"))
    res = c["res"] = load(state)[1]
    by = {r["name"]: r for r in plan(set_, config)}
    rs = [r for r in by.values() if not only or only in r["name"]]
    for i, r in enumerate(rs):
        v = R.judge(r, by, res, c["cap"])[0] if r["name"] in res else ""
        if v in R.PASS and retained(c, r, res[r["name"]]):
            E.log(f"done {i + 1}/{len(rs)} {r['name']}: {v}")
            continue
        try:
            x = run_row(c, r)
        except Exception as e:  # noqa: BLE001  (a row's failure is its verdict; the next row has its own token)
            E.log(traceback.format_exc())
            x = {"fail": f"{type(e).__name__}: {str(e)[:300]}"}
        res[r["name"]] = {"name": r["name"], "set": set_} | x
        v = R.judge(r, by, res, c["cap"])[0]  # beside the evidence for a reader of the file, never read back
        append(state, res[r["name"]] | {"verdict": v})
        print(f"[fit] {'ok' if v in R.PASS else 'FAIL'} {i + 1}/{len(rs)} {r['name']}: {v}", flush=True)
    return 0


def run(a):
    if a.config != "precompile" and os.environ.get("PQ_TEST_PROFILE_JSON"):
        raise SystemExit("FIT_PROFILE: only `precompile` takes PQ_TEST_PROFILE_JSON")
    if a.config == "precompile" and not os.environ.get("PQ_TEST_PROFILE_JSON"):
        raise SystemExit("FIT_PROFILE: `precompile` needs PQ_TEST_PROFILE_JSON")
    if a.set != K.SET:
        raise SystemExit(f"FIT_SET: --set {a.set}, PQZ_SET {K.SET}")
    E.RPC = a.rpc
    E.EXTRA_KINDS, E.NO_PQZ, E.ZERO_DEP = (2, 3, 4), a.config == "offchain", a.config == "offchain"
    dk = R.deployed_kinds()
    E.EXTRA_CLASSICAL = tuple((KIND[n], *v, dk[n][0]) for n, v in VERIFIERS.items())
    E.SKIP_KINDS |= {0, 5, 12, 13}
    dep, _, last = load(a.state)

    def rows_on(c):
        if a.config != "precompile" and E.ML_CACHED != {E.MLDSA44, E.MLDSA65, E.MLDSA87}:
            raise SystemExit("FIT_CONFIG: an ML-DSA kind is not on the cached key")
        if a.config == "precompile" and E.ML_CACHED:
            raise SystemExit("FIT_CONFIG: an ML-DSA kind is on the cached key")
        return run_rows(c, a.set, a.config, a.state, a.only)

    def deployed(c):
        append(a.state, {"deploy": ident(c["reg"], c["fac"], a.set, a.config, E.ML_CACHED)})
        return rows_on(c)

    if not dep:
        E.AFTER_RELEASES = deployed
        E.run(1, 2, 3)
    else:
        E.set_ctx(int(E.rpc("eth_chainId"), 16), E.rpc("eth_getBlockByNumber", ["0x0", False])["hash"])
        P.same_state(a.state, dep, ident(dep["registry"], dep["factory"], a.set, a.config, dep["cached"]), last)
        P.LAST[0], E.REG[0] = last, dep["registry"]
        E.ML_CACHED.update(dep["cached"])
        sd = E.VERIFIER[0] = E.Sender(1)
        rows_on(dict(reg=dep["registry"], fac=dep["factory"], sd=sd, pq=E.PQ()))
    rs = plan(a.set, a.config)
    rep = R.coverage(rs, load(a.state)[1], R.CAP)
    print(f"[fit] {a.config} {a.set}: {rep['ok']}/{len(rs)} as expected, {len(rep['missing'])} not run, "
          f"{len(rep['findings'])} findings", flush=True)  # fmt: skip
    return 0 if rep["ok"] == len(rs) or (a.only and not rep["findings"]) else 1


def report(set_, states, partial=False):
    """The record's table: `config | set | kind | shape | payout | expected | chain's answer | standard | state | floor |
    authorization | partial overhead | bound | figure | gap | at the maximum length`, then the coverage against
    pool-ceilings.json. The overhead is the registry frame's alone, its verifiers taken out: the key lookup before it and the
    signed digest are work of the token's frame, outside this figure (R1-5). One state file of each configuration, or
    `partial` (rc 3 whatever it holds)."""
    n, rc = 0, 0
    have = sorted((load(p)[0] or {}).get("config", os.path.basename(p) + " (no deploy)") for p in states)
    if have != sorted(CONFIGS) and not partial:
        raise SystemExit(f"FIT_CONFIGS: the report needs one state file of each of {', '.join(CONFIGS)}; got {have}")
    f = lambda v: "-" if v is None else f"{v:,}"  # noqa: E731
    for p in states:
        dep, res, _ = load(p)
        if not dep or dep["set"] != set_ or dep["rows"] != rows_of(set_, dep["config"]):
            raise SystemExit(f"RUN_STATE {os.path.basename(p)}: no deploy of {set_}'s rows in pool-ceilings.json")
        rs = plan(set_, dep["config"])
        by = {r["name"]: r for r in rs}
        for r in rs:
            x = res.get(r["name"])
            if x is None:
                continue
            ans, m = R.judge(r, by, res, R.CAP)
            if ans == "REFUSED_CAP":
                ans += f" ({x['call']}; estimate: {x['estimate']})"
            over = x["auth"] - x["verify"] if m else None
            print(" | ".join([dep["config"], set_, r["kind"] + (" (new row)" if r.get("new") else ""), r["variant"],
                              r["payout"], r["expected"], ans, f(m.get("standard")), f(m.get("state")), f(m.get("floor")),
                              f(x.get("auth")), f(over), f(r["bound"]), f(r["figure"]), f(m.get("gap")),
                              f(m.get("atMax"))]))  # fmt: skip
        rep = R.coverage(rs, res, R.CAP)
        if dep["config"] != "offchain":
            n += sum(1 for r in rs if not r.get("new") and r["name"] in res)
        rc |= bool(rep["missing"] or rep["findings"])
        for m in rep["missing"]:
            print(f"not run: {m}")
        for m in rep["findings"]:
            print(f"finding: {m}")
    print(f"rows of pool-ceilings.json run at {set_}: {n} of {len(R.rows(set_))}")
    if partial:
        print(f"PARTIAL ({', '.join(have)}): certifies nothing")
    return 3 if partial else rc


def refusal(f, *a, **k):
    """(the return value, the named refusal or ""), nothing printed."""
    with contextlib.redirect_stdout(io.StringIO()):
        try:
            return f(*a, **k), ""
        except SystemExit as e:
            return None, str(e)


def header(set_, config):
    """A self-test's deploy line."""
    return {"deploy": dict.fromkeys(P.STATE_KEYS, "0x0") | {
        "set": set_, "config": config, "cached": [], "rows": rows_of(set_, config)}}  # fmt: skip


def self_test_resume(want, d):
    """R1-7, R2-5: a resumed run takes the rows its evidence proves alone as done, the others again, controls first."""
    s, p = "n2304-kmax4096", os.path.join(d, "resume.jsonl")
    rs = plan(s, "soft")
    fits = [r for r in rs if r["expected"] == "fit"]
    unfit = [r for r in rs if r["expected"] == "unfit"][-1]
    again = sorted((fits[1], fits[2], fits[-1], unfit), key=rs.index)
    t = tag(header(s, "soft")["deploy"])
    ctl = {r["control"] for r in rs}
    gone = [r for r in rs if r["expected"] == "fit" and r not in again and r["name"] not in ctl][:2]  # R3-5: a landing
    msr = next(
        r for r in rs if r["kind"] == "msig" and r["expected"] == "fit" and r not in again + gone
    )  # not held, ...
    again = sorted(again + gone + [msr], key=rs.index)
    lines = [header(s, "soft")] + [R.sample(r) | {"deployTag": t} for r in rs if r not in again]
    lines += [{"name": fits[1]["name"], "set": s, "verdict": "LANDED"}, R.sample(fits[2]) | {"top": 1, "verdict": "LANDED"},
              {"name": fits[-1]["name"], "set": s, "fail": "the node"}, R.sample(unfit) | {"spent": None}]  # fmt: skip
    lines += [R.sample(gone[0]), R.sample(gone[1]) | {"last": {"tx": "0x" + "ee" * 32, "block": "0x02"}},
              R.sample(msr) | {"w": R.sample(msr)["w"] - 1}]  # fmt: skip
    lines = lines[:1] + [x | {"deployTag": t} for x in lines[1:]]
    chain = {x["tx"]: x["block"] for x in lines[1:] if x.get("tx") and x["name"] != gone[0]["name"]}
    with open(p, "w") as f:
        f.writelines(json.dumps(x) + "\n" for x in lines)
    g, ran = globals(), []
    old = {n: g[n] for n in ("Holders", "run_row")}, {n: getattr(P, n) for n in ("Abi", "load_errors", "tx_cap")}
    rpc0 = E.rpc
    msig = type("U", (), {"w": R.sample(msr)["w"]})()
    g["Holders"] = lambda *a: type("H", (), {"single": lambda self, *x: None, "of": lambda self, k: msig})()
    g["run_row"] = lambda c, r: ran.append(r["name"]) or R.sample(r)
    P.Abi, P.load_errors, P.tx_cap = lambda *a: None, lambda: None, lambda reg: R.CAP
    E.rpc = lambda m, p=(): {"blockHash": chain[p[0]]} if m == "eth_getTransactionReceipt" and p[0] in chain else None
    n0 = len(E.LOG)
    try:
        refusal(run_rows, {"pq": None, "sd": None, "reg": ""}, s, "soft", p, None)
    finally:
        g.update(old[0])
        for n, v in old[1].items():
            setattr(P, n, v)
        E.rpc = rpc0
        del E.LOG[n0:]
    want(
        ran == [r["name"] for r in again],
        "a resumed run: a verdict alone, a landing whose trace names another figure, a failure, a refusal without its "
        "nullifier, a landing this chain does not hold, one whose checkpoint it does not hold and an msig of another w "
        "run again, in order",
    )
    rep = R.coverage(rs, load(p)[1], R.CAP)
    want(rep["ok"] == len(rs), "a resumed run: the last line of each row is its retry")
    self_test_state(want, d)


def self_test_state(want, d):
    """R2-6: a state file is one deploy of one plan on one chain; `run` continues it whole or refuses it by name."""
    s, p = "n2304-kmax4096", os.path.join(d, "state.jsonl")
    chain = {"eth_chainId": "0x1", "genesis": "0x" + "9e" * 32, "0xa": "0x60", "0xb": "0x61", "0xt": "0xb1"}
    rel, g, ran = {"4": {"version": 1, "env": 1, "code": {"L": ["0xc", "0xd"]}}}, globals(), []

    def rpc(m, p=()):
        if m == "eth_getTransactionReceipt":
            return p[0] in chain and {"blockHash": chain[p[0]]}
        return {"eth_chainId": chain["eth_chainId"], "eth_getBlockByNumber": {"hash": chain["genesis"]}}.get(
            m
        ) or chain[p[0]]

    old = [(E, n, getattr(E, n)) for n in ("rpc", "run", "Sender", "PQ", "RPC", "EXTRA_KINDS", "NO_PQZ", "ZERO_DEP",
           "EXTRA_CLASSICAL", "ML_CACHED", "SKIP_KINDS", "AFTER_RELEASES")] + [(P, "require_release", P.require_release)]  # fmt: skip
    rows0, last0, ctx0, K0 = g["run_rows"], P.LAST[0], list(E.CTX), K.SET
    ver0, reg0 = E.VERIFIER[0], E.REG[0]
    E.rpc, E.Sender, E.PQ, P.require_release = rpc, lambda *a: None, lambda: None, lambda fac: rel
    E.run = lambda *a: E.AFTER_RELEASES({"reg": "0xa", "fac": "0xb"})
    E.ML_CACHED, E.SKIP_KINDS, K.SET = {E.MLDSA44, E.MLDSA65, E.MLDSA87}, set(), s
    g["run_rows"] = lambda c, *a: ran.append((c["reg"], c["fac"]))
    env0 = os.environ.pop("PQ_TEST_PROFILE_JSON", None)
    a = argparse.Namespace(config="soft", set=s, rpc="", state=p, only=None)
    try:
        P.SET, set0 = s, P.SET
        head = {"deploy": ident("0xa", "0xb", s, "soft", E.ML_CACHED), "last": {"tx": "0xt", "block": "0xb1"}}
        row = {"name": "a", "last": head["last"], "deployTag": tag(head["deploy"])}

        def go(*lines):
            with open(p, "w") as f:
                f.writelines(x if isinstance(x, str) else json.dumps(x) + "\n" for x in lines)
            ran.clear()
            return refusal(run, a)[1], list(ran)

        dep = lambda **x: head | {"deploy": head["deploy"] | x}  # noqa: E731
        want(go(head, row) == ("", [("0xa", "0xb")]), "a resumed run on its own deploy")
        P.LAST[0] = head["last"]
        want(go() == ("", [("0xa", "0xb")]) and open(p).read() == json.dumps(head) + "\n",
             "a fresh run writes whose the state is, with the last transaction")  # fmt: skip
        for what, lines in (
            ("a second deploy line", (head, row, head)),
            ("a row before the deploy", (row, head)),
            ("rows without a deploy", (row,)),
            ("a row of another deploy", (head, row | {"deployTag": tag(head["deploy"] | {"set": "x"})})),
            ("a row bound to no deploy", (head, {k: v for k, v in row.items() if k != "deployTag"})),
            ("a cut-off line", (head, '{"name": "a", "se')),
            ("a deploy without its release", (head | {"deploy": {k: v for k, v in head["deploy"].items() if k != "release"}},)),
            ("another set", (dep(set="n2048-kmax1024"),)),
            ("another configuration", (dep(config="offchain"),)),
            ("other planned rows", (dep(rows=head["deploy"]["rows"][1:]),)),
            ("a key this run does not know", (dep(more=1),)),
            ("no last transaction", (head, {"name": "a", "deployTag": row["deployTag"]})),
            ("a last transaction this chain does not hold", (head, row | {"last": {"tx": "0xu", "block": "0xb1"}})),
            ("a last transaction in another block", (head, row | {"last": {"tx": "0xt", "block": "0xb2"}})),
        ):  # fmt: skip
            got = go(*lines)
            want(got[0].startswith("RUN_STATE state.jsonl") and got[1] == [], f"a resumed run refused: {what}")
        for k, v in (
            ("eth_chainId", "0x2"),
            ("genesis", "0x" + "9f" * 32),
            ("0xa", "0x62"),
            ("0xb", "0x62"),
            ("0xb", "0x"),
        ):
            good, chain[k] = chain[k], v
            got = go(head, row)
            want(got[0].startswith("RUN_STATE") and got[1] == [], f"a resumed run refused: another {k} ({v[:6]})")
            chain[k] = good
        rel["4"]["code"]["L"][1] = "0xe"
        want("release" in go(head, row)[0], "a resumed run refused: another code of one library of the release")
        rel.clear()
        want(go(head, row)[0].startswith("RUN_STATE"), "a factory without a release of this build refused")
    finally:
        P.SET = set0
        for m, n, v in old:
            setattr(m, n, v)
        g["run_rows"], P.LAST[0], K.SET = rows0, last0, K0
        E.CTX[:], E.VERIFIER[0], E.REG[0] = ctx0, ver0, reg0
        if env0 is not None:
            os.environ["PQ_TEST_PROFILE_JSON"] = env0


def self_test_report(want, d):
    """R1-6: the record's report needs one state file of each configuration and every row passed; a partial one certifies
    nothing."""
    s, ps = "n2304-kmax4096", {}
    for c in CONFIGS:
        ps[c] = os.path.join(d, c + ".jsonl")
        with open(ps[c], "w") as f:
            f.write(json.dumps(header(s, c)) + "\n")
            f.writelines(
                json.dumps(R.sample(r) | {"deployTag": tag(header(s, c)["deploy"])}) + "\n" for r in plan(s, c)
            )
    every = list(ps.values())
    want(refusal(report, s, every) == (0, ""), "report: the three configurations whole")
    for what, st in (("one alone", every[:1]), ("one missing", every[:2]), ("one twice", every[:2] + every[:1])):
        want("FIT_CONFIGS" in refusal(report, s, st)[1], f"report refused: {what}")
    want(
        "FIT_CONFIGS" in refusal(report, s, every[:2] + [os.path.join(d, "absent")])[1],
        "report refused: a state file not there",
    )
    want(refusal(report, s, every[:1], partial=True) == (3, ""), "a partial report certifies nothing: rc 3")
    with open(ps["soft"]) as f:
        ls = f.readlines()
    h = header(s, "soft")
    dep = h["deploy"]
    for what, x in (("other planned rows", dep | {"rows": dep["rows"][1:]}), ("another set", dep | {"set": "n2048-kmax1024"}),
                    ("a deploy without its release", {k: v for k, v in dep.items() if k != "release"})):  # fmt: skip
        with open(ps["soft"], "w") as f:  # the rows re-bound to it: the deploy itself is what is refused
            f.writelines([json.dumps({"deploy": x}) + "\n", *(json.dumps(json.loads(ln) | {"deployTag": tag(x)}) + "\n"
                                                              for ln in ls[1:])])  # fmt: skip
        want("RUN_STATE soft.jsonl" in refusal(report, s, every)[1], f"report refused: {what}")
    with open(ps["soft"], "w") as f:
        f.writelines(ls[:-1])
    want(refusal(report, s, every)[0] == 1, "report: a row not run is no success")
    last = json.loads(ls[-1])
    for what, x in (("a verdict alone", {"name": last["name"], "set": s, "verdict": "LANDED", "deployTag": last["deployTag"]}),
                    ("its evidence without the state of the nullifier", last | {"spent": None, "verdict": "LANDED"})):  # fmt: skip
        with open(ps["soft"], "w") as f:
            f.writelines([*ls[:-1], json.dumps(x) + "\n"])
        want(refusal(report, s, every)[0] == 1, f"report: a row of {what} is no success")


def self_test():
    import tempfile

    bad = []

    def want(ok, what):
        print(("ok    " if ok else "FAIL  ") + what)
        if not ok:
            bad.append(what)

    for s in ("n2048-kmax1024", "n2304-kmax4096"):
        ps = {c: plan(s, c) for c in ("soft", "precompile", "offchain")}
        old = sum(1 for c in ("soft", "precompile") for r in ps[c] if not r.get("new"))
        want(old == len(R.rows(s)), f"{s}: soft and precompile hold the record's {old} rows once")
        want(all(len({r["name"] for r in p}) == len(p) for p in ps.values()), f"{s}: no two rows share a name")
        for c, p in ps.items():
            at = {r["name"]: i for i, r in enumerate(p)}
            want(all(r["control"] and at[r["control"]] < at[r["name"]] for r in p if r["expected"] == "unfit"),
                 f"{s} {c}: each unfit row after its control")  # fmt: skip
    r = next(x for x in plan("n2304-kmax4096", "soft") if x["variant"] == "RAGEQUIT-HID A0C1L0U1 p2")
    cfg, am = token_cfg(r)
    want((cfg["hashMatrix"], cfg["ragequitMode"], cfg["denominations"], am) == (1, 1, [NOTE], 2),
         "token_cfg: the matrix, the ragequit mode, the one denomination and the auditor of the shape")  # fmt: skip
    try:
        token_cfg(dict(r, variant="RAGEQUIT-HID A1C1L0U1 p2"))
        want(False, "a ragequit shape with an association refused")
    except SystemExit as e:
        want("FIT_SHAPE" in str(e), "a ragequit shape with an association refused FIT_SHAPE")
    want(error_of('eth_call: {"code": 3, "data": "0xc3b0d8cd"}') == "0xc3b0d8cd", "error_of: a revert's data")
    for m in ("eth_call: out of gas", 'eth_call: {"code": -32000, "message": "no trace of 0xedd8d6f8"}'):
        want(error_of(m) == m, f"error_of: the node's words as they are ({m})")
    want("0x" + E.sel(E.REQ_AUTH).hex() == R.SEL_AUTH, "requireAuthorized's selector = the ABI's")
    want("0x" + E.sel("UAVerifyGas()").hex() == R.STARVED, "UAVerifyGas()'s selector")
    # every kind signs what its verifier checks: the signed message, the lengths, and the signature by a second code path
    pq = E.PQ()
    H = Holders(pq, None, None, False)
    dg = E.kc(b"ragequitfit self-test")
    for n, k in KIND.items():
        pk, f = H.key(k, "self-test")
        u = E.UA(name=n, kind=k, mlpk=pk, ua=dg, **f)
        sig = E.ml_sig(pq, u, P.P_POOL, dg)[1]
        if n in SIG:
            ok = len(sig) == SIG[n] and E._ck("verify", name=n, pk=pk, purpose=P.P_POOL, digest=dg, sig=sig) == "true"
            want(ok, f"{n}: {len(sig)} B over (purpose, digest), clientkeys verifyUA accepts it")
        elif n in VERIFIERS:
            m, pm = E.ua_msg(k, P.P_POOL, dg), E.kc(b"a pop message")
            ok = scheme("verify", n, pk=pk, msg=m, sig=sig, pop=False) == "true"
            ok &= scheme("verify", n, pk=pk, msg=pm, sig=u.sign(pm, pop=True), pop=True) == "true"
            ok &= scheme("verify", n, pk=pk, msg=pm, sig=sig, pop=False) == "false"
            want(
                ok,
                f"{n}: the signature and the PoP, clientkeys ua-verify.js accepts both and neither for another message",
            )
        else:
            want(len(sig) == 65, f"{n}: a 65-byte ECDSA signature")
    ms = [E.UA(name=str(i), kind=KIND[n], ua=bytes([i]) * 32, **H.key(KIND[n], f"m{i}")[1])
          for i, n in enumerate(("fndsa1024", "mldsa44", "secp256k1"))]  # fmt: skip
    sv = E.ua_sig(pq, E.UA(name="msig", kind=E.MSIG, ua=dg, members=ms), P.P_POOL, dg)
    want(
        [(x[0], len(x[2])) for x in sv[2]] == [(0, 1_280), (1, 2_420), (2, 65)],
        "msig: every member's signature, by index",
    )
    # the holders' registrations against a registry stand-in (the soft path's caps): what is sent, in order
    sent, call0 = [], E.call
    caps = {E.MLDSA44: 4_250_000, E.MLDSA65: 5_950_000, E.MLDSA87: 8_850_000, E.FNDSA512: 2_500_000,
            E.FNDSA1024: 5_250_000, E.SECP256K1: 50_000, KIND["p256"]: 400_000, KIND["bls12381-minsig"]: 200_000}  # fmt: skip

    def stand_in(to, data, frm=None):
        sg, a = data[:4], data[4:]
        kind = int.from_bytes(a[:32], "big")
        if sg == E.sel("uaOf(uint16,bytes)"):
            n = int.from_bytes(a[64:96], "big")
            return "0x" + E.kc(E.TAG.get(kind, b"another tag"), a[96 : 96 + n]).hex()
        out = {"kindOf(bytes32)": 0, "verifyCap(uint16)": caps.get(kind, 0), "verifyBudget()": E.BUDGET,
               "txGasCap()": 1 << 24, "pqzKeyOf(bytes32)": 0}  # fmt: skip
        v = next(v for k, v in out.items() if E.sel(k) == sg)
        return "0x" + v.to_bytes(32, "big").hex() * (4 if sg == E.sel("pqzKeyOf(bytes32)") else 1)

    class Sent:
        def send(self, to, data, what, gas=None):
            sent.append((data[:4], what, data))

    E.call = stand_in
    cached0 = set(E.ML_CACHED)
    E.ML_CACHED.update((E.MLDSA44, E.MLDSA65, E.MLDSA87))
    try:
        H = Holders(pq, Sent(), None, True)
        u = H.of("mldsa87")
        sels = [
            E.sel(x)
            for x in ("cacheExpandedKey(uint16,bytes,uint256)", E.REGISTER, "storePqzPop(bytes32,uint64,bytes)")
        ]
        want([x[0] for x in sent] == [sels[0]] * 3 + sels[1:] and H.of("mldsa87") is u and len(sent) == 5,
             "mldsa87 holder: its three key parts cached, register, storePqzPop; asked again, nothing sent")  # fmt: skip
        del sent[:]
        H = Holders(pq, Sent(), None, False)
        H.of("fndsa1024")
        want(
            [x[0] for x in sent] == [sels[1]],
            "fndsa1024 holder without a 0x0142 verifier: register alone, its key unproven",
        )
        del sent[:]
        u = H.of("msig")
        ok = R.msig_fits([next(n for n, k in KIND.items() if k == m.kind) for m in u.members], {
            n: (caps[k], SIG.get(n, CLASSICAL_SIG), n in SIG) for n, k in KIND.items()}, E.BUDGET, 1 << 24,
            E.PG.debit_min_gas(K.SET), E.PG.debit_retention_gas(K.SET))  # fmt: skip
        want(ok and sent[-1][0] == E.sel(E.REGISTER_MSIG) and sum(x[0] == sels[1] for x in sent) == len(u.members),
             f"msig holder: its {len(u.members)} members registered, then registerMsig, w {u.w:,} of "
             f"{R.registrable(K.SET):,} registrable")  # fmt: skip
        caps[E.FNDSA512] -= 50_000
        try:
            Holders(pq, Sent(), None, False).of("msig")
            want(False, "a registry whose caps are not the deployed ones refused")
        except SystemExit as e:
            want("FIT_MSIG_ROW" in str(e), "a registry whose caps are not the deployed ones refused FIT_MSIG_ROW")
    finally:
        E.call = call0
        E.ML_CACHED.clear()
        E.ML_CACHED.update(cached0)
    with tempfile.TemporaryDirectory() as d:
        p, h = os.path.join(d, "s.jsonl"), header("n2304-kmax4096", "soft")
        with open(p, "w") as f:
            t = tag(h["deploy"])
            f.write(
                json.dumps(h)
                + f'\n{{"name": "a", "tx": 1, "deployTag": "{t}"}}\n{{"name": "a", "tx": 2, "last": 3, "deployTag": "{t}"}}\n'
            )
        want(
            load(p) == (h["deploy"], {"a": {"name": "a", "tx": 2, "last": 3, "deployTag": t}}, 3),
            "the state file: a row's last line wins",
        )
        want(load(os.path.join(d, "none")) == (None, {}, None), "no state file: a fresh run")
        self_test_resume(want, d)
        self_test_report(want, d)
    print(f"ragequitfit_chain self-test: {f'{len(bad)} FAIL' if bad else 'ok'}")
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    x = sub.add_parser("run")
    x.add_argument("--config", required=True, choices=CONFIGS)
    x.add_argument("--set", required=True)
    x.add_argument("--rpc", required=True)
    x.add_argument("--state", required=True)
    x.add_argument("--only")
    x = sub.add_parser("report")
    x.add_argument("--set", required=True)
    x.add_argument("--state", required=True, nargs="+")
    x.add_argument("--partial", action="store_true")
    sub.add_parser("self-test")
    a = ap.parse_args()
    return {"run": lambda: run(a), "report": lambda: report(a.set, a.state, a.partial), "self-test": self_test}[a.cmd]()


if __name__ == "__main__":
    sys.exit(main())
