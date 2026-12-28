#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2 Task 29, group `pqzpool` of the on-chain run: the PQZ pool entries of kinds 4, 5, 12 and 13 on the local
Nethermind copy (the plugin with ops 8-15 and the pool schedule), with real proofs. As `pq.py` (imported: e2e.py's sends
recorded, the book writer) and through `script/pqz/pool_e2e.py` (imported unchanged: the tokens, the fixture written
from their views into a `mktemp -d` directory, Task 9's stage `entries --script` on it, the rows). Two deploys of
`script/pqz/e2e.py` (sections 1-3), each its own phase, its records `records-<net>-pqzpool-<phase>.jsonl` and book
`deployments/onchain-<net>-pqzpool-<phase>.json`:
  - `precompile`: the registry's ML-DSA kinds on their precompiles (a copy of the SCaaS testnet: its chain-uids.json
    row keyed to the copy, PQ_TEST_PROFILE_JSON); the tokens of the plan's table: D (kinds 4, 5: DEFAULT), D0 (12, 13:
    DEFAULT, pool off), R (12, 13: CUSTOM, the other fields the default), C (each kind: one denomination, the public
    deposit and the public withdraw of its note), L (12, 13: CHAIN_DERIVED, the auditor link, bit 5, the exclusions
    direct and through the GovernanceRouter, the excluded depositor's ragequit), T (12, 13: the taxed step B, op 17,
    PPX-0040: a public fee of the record or a hidden fee leg, with and without an auditor; one more OFFCHAIN), A (each kind that takes NAMED_ASP), O
    (each kind: OFFCHAIN, a verdict per proof); a paid relayer's form on D and R (`+relay` spends: relayer the sender,
    the fee to bob's UA) and step 1's signed twin (a UAEnvelope, fee to the sender) on D;
  - `cache`: the registry's ML-DSA-65 verifier on the expanded-key cache (MLDSA_PRECOMPILE=off), so CHAIN_DERIVED reads
    poolAssocStep() = 2: kind 12 p2, the step 2s out of order, the exclusions' empty paths.
Each accepted call alone in its block; its negatives by eth_call before it (the state it met), recorded as the
on-chain run's negatives (status 2 = refused as expected): one proof byte, one statement input, the old signature
(pool_e2e), a sibling chain word, an expired call, an OFFCHAIN verdict under the PQZL id, PAUSE and FREEZE on kinds
12 / 13, poolExclude by a stranger and on a token without bit 5, the second exclusion of an excluded deposit, the
one-use grant's second exclusion, PoolDisabled, PoolDenomination, PoolFieldForMode, PageTooLarge (100 its control); the
replay (NullifierSpent) on the final state. Every pool view each token answers is recorded (the statement views at the
state their call met). Progress lines per step; addresses and transaction hashes only.
  python3 -I script/onchain/pqzpool.py --net local --rpc http://<copy signer>:8545
  python3 -I script/onchain/pqzpool.py self-test
  python3 -I script/onchain/pqzpool.py split <rpc> <records.jsonl>   (the EIP-8037 split of each landed record over 2^24)
--offchain-only on a node without the plugin (OP_SELFTEST unanswered): e2e's deploy with NO_PQZ and ZERO_DEP (no
PqzKeyVerifier, no 0x0142 kind, the releases on deps [0, sink], ML-DSA on the cached key, no PQ_TEST_PROFILE_JSON), the
holders registered with their pqz-mlwe keys unproven (CTR-PQZ-0030), then the O tokens.
Env: EVM_OUT (the release build), POOL_VECTORS (default pqz-core/ffi/target/<set>/release/pqz-pool-vectors, built at the
copy's set with prove,test-hooks,pqzh), PQZ_PROVE (default pqz-core/ffi/target/release/examples/pqz_prove), POOL_HELPERS_OUT
(the OnchainForwarder / OnchainWallet artifacts, default EVM_OUT). A missing or stale build is refused by name
(POOL_VECTORS_MISSING, POOL_VECTORS_STALE, PQZ_PROVE_MISSING, PQZ_PROVE_STALE). Test keys 0x…01-0x…03 and e2e's test
seeds only. UNAUDITED."""

import json
import os
import subprocess
import sys
import tempfile
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
EVM = os.path.abspath(os.path.join(HERE, "../.."))
ROOT = os.path.abspath(os.path.join(EVM, "../.."))
SEED = os.path.join(EVM, "runs/2026-12-26-onchain-tax/entries/coverage.json")
KINDS = ("NormalPqzToken", "WrappedPqzToken", "NormalPqzRegulatedToken", "WrappedPqzRegulatedToken")
GROUP = "pqzpool"


class Refused(SystemExit):
    """A named refusal: the message starts with its name."""


# ------------------------------------------------------------------ the builds (refused by name, no chain needed)


def _srcs(b, dirs):
    """The sources cargo compiled into `b` (its dep-info `b.d`, first line), else every file under `dirs`."""
    if os.path.exists(b + ".d"):
        return open(b + ".d").readline().split(":", 1)[1].split()
    return [os.path.join(r, f) for d in dirs for r, _, fs in os.walk(d) for f in fs]


def builds(pv=None, pp=None, set_=None):
    """(POOL_VECTORS, PQZ_PROVE): each present and newer than every source it was built from, else refused by name."""
    set_ = set_ or os.environ.get("PQZ_SET") or "n2304-kmax4096"
    ffi = os.path.join(ROOT, "pqz-core/ffi")
    pv = pv or os.environ.get("POOL_VECTORS") or os.path.join(ffi, f"target/{set_}/release/pqz-pool-vectors")
    pp = pp or os.environ.get("PQZ_PROVE") or os.path.join(ffi, "target/release/examples/pqz_prove")
    how = {
        "POOL_VECTORS": f"CARGO_TARGET_DIR=target/{set_} cargo build --release --locked --features prove,test-hooks,pqzh "
        f"(--no-default-features --features pqzl-rust,set-{set_} off the default set) --bin pqz-pool-vectors (pqz-core/ffi)",
        "PQZ_PROVE": "cargo build --release --locked --features prove (off the default set CARGO_TARGET_DIR=target/<set> "
        "--no-default-features --features pqzl-rust,set-<set>,prove) --example pqz_prove (pqz-core/ffi)",
    }
    # Fable G-4: a pqz_prove off the default set is built in target/<set>/, the default set's in no other set's directory
    sets = ("n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384", "n2816-kmax65536")
    at = [x for x in sets if f"{os.sep}target{os.sep}{x}{os.sep}" in os.path.abspath(pp)]
    if (at != [set_]) if set_ != "n2304-kmax4096" else (at and at != [set_]):
        raise Refused(f"PQZ_PROVE_OTHER_SET: {os.path.relpath(pp, ROOT)} is no pqz_prove of {set_}; {how['PQZ_PROVE']}")
    for name, b in (("POOL_VECTORS", pv), ("PQZ_PROVE", pp)):
        if not os.access(b, os.X_OK):
            raise Refused(f"{name}_MISSING: {os.path.relpath(b, ROOT)}; {how[name]}")
        t = os.path.getmtime(b)
        new = [s for s in _srcs(b, [os.path.join(ffi, "src")]) if os.path.exists(s) and os.path.getmtime(s) > t]
        if new:
            raise Refused(
                f"{name}_STALE: {os.path.relpath(b, ROOT)} is older than {os.path.relpath(new[0], ROOT)}; {how[name]}"
            )
    return pv, pp


def seed_rows(seed=SEED, entries=None):
    """The pool rows the seed list must hold: every entry of the four PQZ kinds whose name holds `pool` (entries.json,
    the count read there), and the router's mtxPqzPoolExclude; returns (missing, count)."""
    ks = json.load(open(entries or os.path.join(EVM, "script/modules/entries.json")))["kinds"]
    want = {(k, r["sig"]) for k in KINDS for r in ks[k] if "pool" in r["sig"].split("(")[0].lower()}
    cov = json.load(open(seed))["groups"]
    have = {(lb, e["sig"]) for cs in cov.values() for lb, c in cs.items() for e in c["entries"]}
    gr = {e["sig"] for e in cov.get("governance", {}).get("GovernanceRouter", {}).get("entries", [])}
    miss = sorted(want - have) + ([("GovernanceRouter", "mtxPqzPoolExclude")] if not any(
        s.startswith("mtxPqzPoolExclude(") for s in gr) else [])  # fmt: skip
    return miss, len(want) + 1


def declared(kind):
    """The selectors kind 4, 5, 12 or 13 declares (entries.json): the taxed views are on 12 and 13 alone (CTR-PQZ-0081)."""
    ks = json.load(open(os.path.join(EVM, "script/modules/entries.json")))["kinds"]
    return {r["sel"].removeprefix("0x") for r in ks[KINDS[(4, 5, 12, 13).index(kind)]]}


def self_test():
    bad = []

    def want(c, what):
        if not c:
            bad.append(what)

    miss, n = seed_rows()
    want(not miss and n > 1, f"the seed list holds every pool row of the four kinds and mtxPqzPoolExclude ({miss[:3]})")
    with tempfile.TemporaryDirectory() as d:
        ks = json.load(open(os.path.join(EVM, "script/modules/entries.json")))
        x = ks["kinds"]["NormalPqzToken"]
        ks["kinds"]["NormalPqzToken"] = x + [dict(x[0], sig="poolAddedRow(uint64)", sel="00000000", mut="view")]
        json.dump(ks, open(os.path.join(d, "entries.json"), "w"))
        m2, n2 = seed_rows(entries=os.path.join(d, "entries.json"))
        want(
            ("NormalPqzToken", "poolAddedRow(uint64)") in m2 and n2 == n + 1,
            "a pool row added to entries.json is missed",
        )
        src = os.path.join(d, "a.rs")
        open(src, "w").write("//")
        bins = {}
        for nm in ("pv", "pp"):
            bins[nm] = os.path.join(d, nm)
            open(bins[nm], "w").write("#!/bin/sh\n")
            os.chmod(bins[nm], 0o755)
            open(bins[nm] + ".d", "w").write(f"{bins[nm]}: {src}\n")
        old = time.time() - 100
        os.utime(src, (old, old))

        def refused(name, **k):
            try:
                builds(**k)
            except Refused as e:
                return str(e).startswith(name + ":")
            return False

        want(builds(bins["pv"], bins["pp"]) == (bins["pv"], bins["pp"]), "current builds pass")
        want(
            refused("POOL_VECTORS_MISSING", pv=os.path.join(d, "none"), pp=bins["pp"]), "a missing pool-vectors refused"
        )
        want(refused("PQZ_PROVE_MISSING", pv=bins["pv"], pp=os.path.join(d, "none")), "a missing pqz_prove refused")
        # Fable G-4: the prover's directory names its set
        at = os.path.join(d, "target", "n2048-kmax1024", "release", "examples")
        os.makedirs(at)
        pp2 = os.path.join(at, "pp")
        os.link(bins["pp"], pp2)
        open(pp2 + ".d", "w").write(f"{pp2}: {src}\n")
        want(builds(bins["pv"], pp2, "n2048-kmax1024")[1] == pp2, "a pqz_prove in target/<set>/ passes at that set")
        want(refused("PQZ_PROVE_OTHER_SET", pv=bins["pv"], pp=bins["pp"], set_="n2048-kmax1024"),
             "the default set's pqz_prove refused at another set")  # fmt: skip
        want(
            refused("PQZ_PROVE_OTHER_SET", pv=bins["pv"], pp=pp2), "another set's pqz_prove refused at the default set"
        )
        os.utime(src, None)
        os.utime(bins["pv"], (old - 10, old - 10))
        want(refused("POOL_VECTORS_STALE", pv=bins["pv"], pp=bins["pp"]), "a stale pool-vectors refused")
        os.utime(bins["pv"], None)
        os.utime(bins["pp"], (old - 10, old - 10))
        want(refused("PQZ_PROVE_STALE", pv=bins["pv"], pp=bins["pp"]), "a stale pqz_prove refused")
    tax = _kc(b"poolTaxPsid()")[:4].hex()
    want([tax in declared(k) for k in (4, 5, 12, 13)] == [False, False, True, True], "poolTaxPsid() on 12 and 13 alone")
    want(all(_kc(b"poolPsid()")[:4].hex() in declared(k) for k in (4, 5, 12, 13)), "poolPsid() on the four kinds")
    mis = "0x" + _kc(b"PqzVerdictMismatch(uint8)")[:4].hex()
    field = lambda i: f'{{"code": -32015, "data": "Reverted {mis}{i:064x}"}}'  # noqa: E731
    v4 = ("PqzVerdictMismatch(uint8)", 4)
    want(classify(field(4), v4)[0], "the verdict's refusal, the proof's field")
    want(not classify(field(3), v4)[0], "another field of the verdict refused as unexpected")
    for m in (
        '{"code": -32000, "message": "gas limit 0x1c9c3805 exceeded"}',
        "eth_call: timed out",
        f'{{"data": "{mis}"}}',
    ):
        want(not classify(m, v4)[0], f"no contract refusal: {m}")
    want(not classify("ran", "PoolDisabled()")[0], "a call that ran is no refusal")
    sel = "0x" + _kc(b"PoolDisabled()")[:4].hex()
    want(classify(f'... "data": "{sel}"', "PoolDisabled()") == (True, sel), "the named error's selector")
    want(not classify(f'... "data": "{sel}{1:064x}"', "PoolDisabled()")[0], "words after an error without arguments")
    want(not classify(field(4), "PqzVerdictMismatch(uint8)")[0], "an error whose arguments the row does not name")
    want(classify(field(4), None) == (False, mis), "the refusal a probe names")
    want(
        all(sg.endswith("()") for sg in ERR.values() if isinstance(sg, str)), "ERR: an error with arguments names them"
    )
    want(not classify(f'... "data": "{sel}"', "PoolExpired()")[0], "another error refused as unexpected")
    print("pqzpool self-test: " + ("ok" if not bad else "FAIL " + "; ".join(bad)))
    return 1 if bad else 0


def _kc(b):
    """Keccak-256 (e2e.py's; the stdlib has none)."""
    sys.path.insert(0, os.path.join(EVM, "script/pqz"))
    import e2e as _E  # noqa: E402

    return _E.keccak256(b)


def classify(msg, want):
    """An eth_call's answer `msg` (its error text, or "ran") against the named error `want` (a canonical signature without
    arguments, or (signature, argument words...); None: only read): (refused with its whole data, the revert selector
    seen). Only the node's revert data counts
    (review G-10): a transport error, a gas limit or another refusal is no expected one."""
    if msg == "ran":
        return False, "ran"
    sys.path.insert(0, os.path.join(EVM, "script/pqz"))
    import e2e as _E  # noqa: E402

    d = _E.revert_data(msg)
    return bool(d and want) and d == _E.named_error(want), "0x" + d[:8] if d else msg[-80:]


# ------------------------------------------------------------------ the run (a phase: one e2e deploy, its tokens)

E = Q = P = None
ERR = {
    "FeatureNotSet": ("FeatureNotSet(uint8)", 5),  # FREEZE
    "GrantExhausted": ("GrantExhausted(uint8)", 5),  # the grant's field 5, its uses
    "NullifierSpent": "NullifierSpent()",
    "PoolExpired": "PoolExpired()",
    "PoolDisabled": "PoolDisabled()",
    "PqzVerdictMismatch": ("PqzVerdictMismatch(uint8)", 2),  # the verdict's field 2, proofSystemId
    "PoolAlreadyExcluded": "PoolAlreadyExcluded()",
    "PoolFieldForMode": "PoolFieldForMode()",
    "PageTooLarge": ("PageTooLarge(uint256)", 101),
}


def sibling(own, other):
    """The refusal of a sibling chain's word: the contract's own, then the one given."""
    return ("ChainUidMismatch(bytes32,bytes32)", own, other)


TAGS = {}  # token (lower) -> (tag, kind)
DONE = set()  # (token, negative) already checked once
LASTSPEND = {}  # token (lower) -> (data, what) of its last accepted spend: the replay at the end
VIEWED = set()  # (token, selector) recorded as answered
TWIN = {}  # token (lower) -> the deposit number step 1 sends through its signed twin
SPENDS = ("mtxPoolWithdraw", "mtxPoolWithdrawHidden", "mtxPoolWithdrawStepA", "mtxPoolRagequit")


def neg(to, data, want, what, frm=None, tok=None):
    """One negative by eth_call at the latest block (the state the accepted call next to it meets): recorded as the
    on-chain run's negative (status 2 = refused with `want`), checked."""
    try:
        E.rpc("eth_call", [{"from": frm or SD[0].addr, "to": to, "data": "0x" + data.hex()}, "latest"])
        msg = "ran"
    except RuntimeError as e:
        msg = str(e)
    ok, got = classify(msg, want)
    lab = TAGS.get((tok or to).lower(), ("", 0))  # tok: the token a forwarder's call reaches (the issuer seat)
    Q.REC.append(
        {
            "net": Q.NET,
            "to": to.lower(),
            "sel": data[:4].hex(),
            "tx": "",
            "gas": 0,
            "status": 2 if ok else 0,
            "what": f"negative: {lab[0]}-k{lab[1]} {what}",
            "expected": str(want),
            "got": got,
            "script": Q.GROUP,
        }  # fmt: skip
    )
    E.check(ok, f"negative {lab[0]}-k{lab[1]} {what}: {want} (got {got})")
    return ok


def once(t, key):
    k = (t.lower(), key)
    if k in DONE:
        return False
    DONE.add(k)
    return True


def _rpc_views(method, params=()):
    """e2e's rpc, every answered eth_call of a pool view on a token of this run recorded once (`views reached`)."""
    r = _RPC0[0](method, params)
    if method == "eth_call" and params and isinstance(params[0], dict):
        to, d = (params[0].get("to") or "").lower(), params[0].get("data") or ""
        if to in TAGS and len(d) >= 10 and d[2:10] in POOLVIEW and (to, d[2:10]) not in VIEWED:
            VIEWED.add((to, d[2:10]))
            Q.REC.append({"net": Q.NET, "to": to, "sel": d[2:10], "tx": "", "gas": 0, "status": 1,
                          "what": f"view {POOLVIEW[d[2:10]]}", "script": Q.GROUP})  # fmt: skip
    return r


_RPC0, SD, POOLVIEW = [None], [None], {}


def _hooks():
    """pool_e2e's Rows with this group's negatives beside each accepted call (subclassed; pool_e2e unchanged)."""

    class Rows(P.Rows):
        def refused(self, r, data, what, want):
            neg(self.t, data, want, f"row {r['k']} {r['entry']}: {what}")

        def refusal(self, r):
            # the stage's named refusal rows (the token's form refuses the other form's entry): as pool_e2e builds them
            n0 = len(E.FAILS)
            P.Rows.refusal(self, r)
            f = P.TOK.f(r["entry"])
            Q.REC.append({"net": Q.NET, "to": self.t.lower(), "sel": E.sel(P.TOK.sig(f)).hex(), "tx": "", "gas": 0,
                          "status": 2 if len(E.FAILS) == n0 else 0, "what": f"negative: row {r['k']} {r['entry']}: "
                          f"refused {r['refusal']}", "expected": r["refusal"], "script": Q.GROUP})  # fmt: skip

        def negatives(self, r, build, st, proof, signed):
            P.Rows.negatives(self, r, build, st, proof, signed)
            off = self.t.lower() in P.OFF
            cases = []
            if once(self.t, "chain"):
                sib = E.kc("sibling", self.t)
                cases.append(("a sibling chain word", dict(r["args"], chainUid="0x" + sib.hex()),
                              None, sibling(E.chain_word(self.t), sib)))  # fmt: skip
            if once(self.t, "expired"):
                head = int(E.rpc("eth_blockNumber"), 16)
                cases.append(("expired (validUntilBlock below the head)", dict(r["args"], validUntilBlock=head - 1),
                              None, ERR["PoolExpired"]))  # fmt: skip
            if off and once(self.t, "verdict-id"):
                cases.append(("the verdict under the PQZL id", r["args"], self.verdict(st, proof, False),
                              ERR["PqzVerdictMismatch"]))  # fmt: skip
            if r["entry"] == TAXED:
                taxed_refusals(self, r, build, st, proof)
            for what, args, sv, err in cases:
                try:
                    _, data = build(args, proof, sv)
                except RuntimeError as e:  # the statement view refuses the changed input itself: its answer is the row
                    ok, got = classify(str(e), err)
                    Q.REC.append({"net": Q.NET, "to": self.t.lower(), "sel": "", "tx": "", "gas": 0,
                                  "status": 2 if ok else 0, "what": f"negative: row {r['k']} {r['entry']} (its "
                                  f"statement view): {what}", "expected": str(err), "got": got, "script": Q.GROUP})  # fmt: skip
                    E.check(ok, f"negative row {r['k']} {r['entry']} (statement view) {what}: {err} (got {got})")
                    continue
                neg(self.t, data, err, f"row {r['k']} {r['entry']}: {what}")

        def send(self, r, data, what, to=None):
            tag, kind = TAGS[self.t.lower()]
            if kind in (12, 13) and tag == "R" and r["entry"] == "mtxPoolDepositHidden" and once(self.t, "admit"):
                regulated_admission(self.t, data)
            if (
                kind in (12, 13)
                and tag == "L"
                and r["entry"] in ("mtxPoolWithdraw", "mtxPoolWithdrawStepA")
                and once(self.t, "pause-withdraw")
            ):
                paused(self.t, data, f"row {r['k']} {r['entry']}")
            rc = P.Rows.send(self, r, data, what, to)
            if r["entry"] == TAXED:
                neg(self.t, data, "PoolStepAConsumed()", f"row {r['k']} {r['entry']}: a second payment of the record")
            if r["entry"] in SPENDS:
                LASTSPEND[self.t.lower()] = (data, f"row {r['k']} {r['entry']}")
            return rc

        def e_mtxPoolDepositHidden(self, r):
            if TWIN.get(self.t.lower()) != r["depositNo"]:
                return P.Rows.e_mtxPoolDepositHidden(self, r)
            return twin_step1(self, r)

        def out(self, p, r):
            return P.val(p, self.file(r)["out"]) if r["entry"] == TAXED else P.Rows.out(self, p, r)

        def e_mtxPoolPayWithTax(self, r):
            tk = self.tk
            self.tk = dict(tk, poolPsid=P.TOK.view(self.t, "poolTaxPsid"))  # the id an OFFCHAIN token's verdict names
            try:
                self._proved(r, TAXED, "poolPayWithTaxStatement", 2)
            finally:
                self.tk = tk
            taxed_record(self, r)

        def e_poolExclude(self, r):
            a = r["args"]
            inner = lambda cw: E.cd(P.EXCL_S, P.EXCL_T, a["depositNo"], bytes.fromhex(a["ref"][2:]),  # noqa: E731
                                    self.asp_path(a), cw)  # fmt: skip
            fw = lambda d: E.cd("forwardCall(address,bytes)", ["w", "b"], self.t, d)  # noqa: E731
            own, sib = E.chain_word(self.t), E.kc("sibling", self.t)
            neg(self.t, inner(own), ("MissingRole(uint8,bytes32)", 5, E.pad(SD[0].addr)),
                "poolExclude by a stranger (the sender's EOA)")  # fmt: skip
            neg(P.ROLES["issuer"], fw(inner(sib)), sibling(own, sib),
                "poolExclude with a sibling chain word (the issuer seat)", tok=self.t)  # fmt: skip
            P.Rows.e_poolExclude(self, r)
            Q.REC[-1]["frames"] = [[self.t.lower(), E.sel(P.EXCL_S).hex(), "CALL", 1]]  # the seat's inner call
            neg(P.ROLES["issuer"], fw(inner(E.chain_word(self.t))), ERR["PoolAlreadyExcluded"],
                f"poolExclude({a['depositNo']}) again (the issuer seat)", tok=self.t)  # fmt: skip

        def e_mtxPqzPoolExclude(self, r):
            P.Rows.e_mtxPqzPoolExclude(self, r)
            nxt = TOKEN_DEPOSITS(self.t) - 1
            neg(P.ROLES["router"], relayed_exclude(self, nxt), ERR["GrantExhausted"],
                f"mtxPqzPoolExclude({nxt}) through the router, the one-use grant's second exclusion", tok=self.t)  # fmt: skip

    return Rows


TAXED = "mtxPoolPayWithTax"


def taxed_refusals(rows, r, build, st, proof):
    """The taxed step B's own refusals, one change each from the call that lands next: a wrong tax amount (the payee's
    ciphertext in the tax leg), each rule word, the tax account, a class never added."""
    a, o, t = r["args"], rows.file(r)["out"], rows.t
    ps = P.TOK.f(TAXED)["inputs"]
    sv = rows.verdict(st, proof)
    off = t.lower() in P.OFF
    cd = P.TOK.cd(TAXED, P.val(ps[0], a), P.val(ps[1], dict(o, vTax=o["vNet"])), proof, sv)
    neg(
        t,
        cd,
        ("PqzVerdictMismatch(uint8)", 3) if off else "ProofRejected()",
        f"row {r['k']} {TAXED}: another tax amount",
    )
    alice = rows.U["alice"].ua
    acct = ("TaxAccountMismatch(bytes32,bytes32)", bytes.fromhex(a["taxAccount"][2:]), alice)
    for what, ch, err in (
        ("a tax rate below the class's", dict(taxRateLo=int(a["taxRateLo"]) - 1), "TaxTermsMismatch()"),
        ("a minAmt that is not in force", dict(minAmt=int(a["minAmt"]) - 1), "TaxTermsMismatch()"),
        ("another tax account", dict(taxAccount="0x" + alice.hex()), acct),
        ("a class never added", dict(taxClass=9), ("ConfTaxClassUnknown(uint8)", 9)),
    ):
        neg(t, build(dict(a, **ch), proof, sv)[1], err, f"row {r['k']} {TAXED}: {what}")


def taxed_record(rows, r):
    """After the taxed step B: the entry's record, its blobs by hash, and the amounts the payee, the tax account and a fee
    payee decrypt from their newest pending credit: the tax exactly 8 % of the net amount, the fee at least 1 %."""
    t, a, what = rows.t, r["args"], f"{rows.tk['variant']} row {r['k']} {TAXED}"
    blob, rec, _ = P.TOK.view(t, "taxedEntry", bytes.fromhex(r["entryRef"][2:]))
    same = {k: rec[k] for k in r["record"]} == {
        k: v if not isinstance(v, str) else v.lower() for k, v in r["record"].items()
    }
    E.check(same, f"{what}: taxedEntry's record = the stage's")
    E.check(E.kc(E.code_bytes(blob)[1:]).hex() == r["mainBlobKeccak"][2:], f"{what}: the main blob = the stage's")
    fee_to = int(a["feePayee"], 16)

    def got(ua):
        u = rows.by_ua[ua.lower()]
        sk = P.SCOPED.get((u.ua, t.lower()), (0, u.s))[1]
        n = E.Client(t, "").state(u)["pendingCount"] - 1
        ct = E.call(t, E.cd("pqzPendingCt(bytes32,uint64,uint64)", ["w"] * 3, u.ua, E.kv_of(u), n))
        return E.bal(sk, E.dec_bytes(ct))

    n, x = got(r["payee"]), got(a["taxAccount"])
    E.check(x == n * 80_000 // 10**6 > 0, f"{what}: the payee opens {n}, the tax account {x}")
    if fee_to:
        f = got(a["feePayee"])
        E.check(f >= n * 10_000 // 10**6 > 0, f"{what}: the fee payee opens {f}")


def tax_terms(sd, t, account):
    """Class 1 (T1, 8 %), minAmt 10, the fee floor 1 % and the tax account, by the issuer seat: the stage's terms."""
    sd.send(t, E.cd("grantRole(uint8,bytes32,bytes32)", ["w"] * 3, 33, E.pad(P.ROLES["issuer"]), E.chain_word(t)),
            "grantRole(RELAY_FEE_MIN, the issuer seat)")  # fmt: skip
    for sig, args in (
        ("setConfTaxAccount(bytes32,bytes32)", (account,)),
        ("setConfTaxClass(uint8,uint8,uint32,uint32,bool,uint64,bytes32)", (1, 1, 80_000, 0, 0, 0)),
        ("setConfMinAmt(uint64,bytes32)", (10,)),
        ("setConfFeeFloors(uint32,uint64,bytes32)", (10_000, 0)),
    ):
        _seat(t, sig, ["w"] * len(args), *args, what=f"{sig.split('(')[0]} (the issuer seat)")


def TOKEN_DEPOSITS(t):  # noqa: N802
    return P.TOK.view(t, "poolDepositCount")


def relayed_exclude(rows, n):
    """`mtxPqzPoolExclude` of deposit `n` signed by the OnchainWallet (pool_e2e's form), its path the rebuilt siblings."""
    rt, w, t = P.ROLES["router"], P.ROLES["wallet"], rows.t
    frm, batch = E.pad(w), 0
    m = rows.tk["poolConfig"]["hashMatrix"]
    h, z = P.hashes(m)
    pi = [int(x) for x in P.TOK.view(t, "poolConstant")]
    cnt = P.TOK.view(t, "poolDepositCount")
    lv = [[0] * 8 if d["excluded"] else P.GH.sponge(5, pi, P.GH.sponge(6, pi, [i], h), h)
          for i, d in enumerate(P.TOK.view(t, "poolDeposits", 0, cnt))]  # fmt: skip
    path = P.siblings(lv, n, h, z) if rows.tk["assocStep"] == 1 else []
    nonce = int.from_bytes(E.words(E.call(rt, E.cd("mtxNonce(bytes32,uint256)", ["w", "w"], frm, batch)))[0], "big")
    env = [frm, batch, nonce, int(time.time()) + 3600, 0, 0, 0, 0]
    ph = E.keccak256(b"".join(E.kc(E.kc("PqzPoolDigest(uint256 w0,uint256 w1)"), E.W(x), E.W(y)) for x, y in path))
    cu, ref = E.chain_word(t), E.kc("pqzpool second exclusion")
    sh = E.kc(E.kc(P.T_EXCL), frm, E.W(int(t, 16)), E.W(n), ref, ph, cu, *[E.W(x) for x in env[1:]])
    d = E.kc(b"\x19\x01", P.domain_of(rt), sh)
    return E.cd(
        f"mtxPqzPoolExclude({E.UEVL_S},address,uint64,bytes32,(uint256,uint256)[],bytes32,{E.UASIG_S})",
        [E.EVL_T, "w", "w", "w", ("a", ("t", ["w", "w"])), "w", E.UASIG_T],
        env, t, n, ref, path, cu, [b"", E.ecdsa(SD[0].key, d), []],
    )  # fmt: skip


def _seat(t, sig, types, *args, what):
    """A role call by the issuer seat (the OnchainForwarder), the token's chain word last."""
    inner = E.cd(sig, types + ["w"], *args, E.chain_word(t))
    return SD[0].send(P.ROLES["issuer"], E.cd("forwardCall(address,bytes)", ["w", "b"], t, inner), what)


def paused(t, data, what):
    """PAUSE on `t` (the issuer seat, until head time + 10 min), the call refused TokenPaused(until), then unpaused."""
    ref = E.kc("pqzpool pause")
    until = int(E.rpc("eth_getBlockByNumber", ["latest", False])["timestamp"], 16) + 600
    _seat(t, "pause(bytes32,uint64,bytes32)", ["w", "w"], ref, until, what=f"pause (the issuer seat) before {what}")
    neg(t, data, ("TokenPaused(uint64)", until), f"{what} under PAUSE")
    _seat(t, "unpause(bytes32,bytes32)", ["w"], ref, what="unpause (the issuer seat)")


def regulated_admission(t, data):
    """Step 1 of a paused, then of a frozen depositor (kinds 12 / 13: the sender rows' own errors, PQP-0024), each
    refused by eth_call at the state step 1 then meets; the pause and the freeze lifted before it is sent."""
    paused(t, data, "step 1")
    ref = E.kc("pqzpool freeze")
    alice = U[0]["alice"].ua
    _seat(t, "freeze(bytes32,bytes32,bytes32,bytes32)", ["w", "w", "w"], alice, ref, E.ZERO32,
          what="freeze(alice) (the issuer seat)")  # fmt: skip
    neg(t, data, ("Frozen(bytes32)", alice), "step 1 of a frozen depositor")
    _seat(t, "unfreeze(bytes32,bytes32,bytes32)", ["w", "w"], alice, ref, what="unfreeze(alice) (the issuer seat)")


U = [None]
DEPOSIT_HIDDEN_TH = None
H_ENVELOPE, BUNDLE = 17, 1  # pqz-stmt's header word of the binding; a single transfer's mode (PqzCore._bindMode, D15)


def bound_statement(st, binding):
    """A direct call's statement `st` under an envelope's `binding`: header word 17 `keccak256(abi.encode(binding, mode))`."""
    w = E.keccak256(binding + E.W(BUNDLE))
    return st[: 32 * H_ENVELOPE] + w + st[32 * (H_ENVELOPE + 1) :]


def twin_step1(rows, r):
    """Step 1 through its signed twin (PQP-0020): the UAEnvelope first, alice's `auth` over UAPqzPoolDepositHidden, a
    fee to the sender (mode FIXED); op 1 proved over the statement the token builds with the envelope's binding."""
    a, f = r["args"], P.TOK.f("mtxPoolDepositHidden", 7)
    ps = f["inputs"]
    tv, cv, dv = P.val(ps[0], a["t"]), P.val(ps[1], a["commitment"]), P.val(ps[2], a["delivery"])
    got = E.dec_bytes(E.call(rows.t, P.TOK.cd("poolDepositHiddenStatement", tv, cv, dv, E.ZERO32)))
    base, _ = rows.stmt_ok(r, got)
    dep = rows.by_ua[a["t"]["fromUA"].lower()]
    fee = 1_000
    P.give(SD[0], rows.t, dep.ua, 10 * fee)
    n = int(E.call(rows.t, E.cd("mtxNonce(bytes32,uint256)", ["w", "w"], dep.ua, 0)), 16)
    env = [dep.ua, 0, n, int(time.time()) + 3600, 0x20, 0, fee, 0]
    # review F-4: the bound statement is the row file's with its envelope word rebuilt here, and the token must agree
    binding = E.ua_binding(rows.t, E.CTX, [dep.ua, b""] + env[1:])
    st = bound_statement(base, binding)
    if E.dec_bytes(E.call(rows.t, P.TOK.cd("poolDepositHiddenStatement", tv, cv, dv, binding))) != st:
        raise RuntimeError(
            f"STATEMENT_MISMATCH row {r['k']} step 1's twin: the token's bound statement is not this one"
        )
    E.check(st != got, f"row {r['k']} step 1's twin: the envelope's binding changes the statement")
    wit = P.step1_witness(rows.t, r["depositNo"], st, dep, rows.tk)
    proof = rows.pq.prove(1, st, wit)
    pqz_auth = E.ua_sig(rows.pq, dep, E.P_ZAUTH, E.K.auth_digest(1, st, proof))
    words = [hash_transfer(a["t"]), P.hash_struct("PqzPoolDigest", a["commitment"]),
             P.hash_struct("PqzPoolDelivery", a["delivery"]), E.keccak256(proof), E.keccak256(b"")]  # fmt: skip
    sh = E.kc(DEPOSIT_HIDDEN_TH, dep.ua, *words, *[E.W(x) for x in env[1:]])
    d = E.kc(b"\x19\x01", P.separator(rows.t), sh)
    auth = E.ua_sig(rows.pq, dep, E.P_METATX, d)
    data = P.TOK.cd("mtxPoolDepositHidden", env, tv, cv, dv, proof, pqz_auth, b"", auth,
                    rows.verdict(st, proof, False), n=9)  # fmt: skip
    rows.send(r, data, f"step 1 through its signed twin (a UAEnvelope, fee {fee} to the sender)")


_TA = (
    "PqzTransferArgs(uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 toUA,"
    "bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes u,bytes vTo,bytes vFrom,bytes vAuditor,bytes uFrom,"
    "bytes sealedMemo,PqzOpening openingTo,PqzOpening openingAuditor)"
)
_OP = "PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)"


def hash_transfer(t):
    """PqzViewLib.hashTransfer over the stage's JSON args (an absent opening is empty)."""
    th = E.keccak256((_TA + _OP).encode())
    oth = E.keccak256(_OP.encode())
    b = lambda k: E.keccak256(bytes.fromhex(str(t.get(k) or "0x")[2:]))  # noqa: E731

    def op(x):
        x = x or {}
        return E.keccak256(oth + b2(x, "mlkemCt") + bytes.fromhex(str(x.get("x25519Eph") or "0x" + "00" * 32)[2:])
                           + b2(x, "sealedSeed"))  # fmt: skip

    def b2(x, k):
        return E.keccak256(bytes.fromhex(str(x.get(k) or "0x")[2:]))

    num = lambda k: E.W(int(t[k], 0) if isinstance(t[k], str) else int(t[k]))  # noqa: E731
    w32 = lambda k: bytes.fromhex(t[k][2:]).ljust(32, b"\0")  # noqa: E731
    head = th + num("p") + num("validUntilBlock") + num("shieldIn") + w32("fromUA") + num("keyVersion") + w32("toUA")
    head += w32("beneficiaryUA") + w32("salt") + w32("ownTag")
    tail = b"".join(b(k) for k in ("u", "vTo", "vFrom", "vAuditor", "uFrom", "sealedMemo"))
    return E.keccak256(head + tail + op(t.get("openingTo")) + op(t.get("openingAuditor")))


# ------------------------------------------------------------------ the tokens of the plan's table

W_NOTE = None
REGF = None


def tusd(sd):
    if "tusd" not in P.ROLES:
        j = json.load(open(os.path.join(EVM, E.OUT_DIR, "Mocks.sol", "MockERC20.json")))
        code = bytes.fromhex(j["bytecode"]["object"][2:]) + E.encs(["b", "b", "w"], [b"Test USD", b"tUSD", 6])
        P.ROLES["tusd"] = sd.send(None, code, "deploy tUSD (MockERC20)")["contractAddress"]
    return P.ROLES["tusd"]


def mk(
    pq, sd, fac, aud, U_, tag, kind, cfg, amode, *, off=False, freeze=False, pause=False, fund=True, probe=False, tax=""
):
    """A pool token of `kind` (4, 5, 12, 13) named `<tag>-k<kind>`: kinds 5 and 13 wrap the tUSD leg, 12 and 13 the
    issuer seat with FREEZE (bit 5) / PAUSE (bit 7) where asked; OFFCHAIN: the holders' scoped records; funded. `tax`: the
    name's suffix, by which the stage takes the form of the taxed step B; features 23 and 33 and the stage's terms."""
    name = f"{tag}-k{kind}{tax}"
    feat = {4: 1 | 2 | 4, 5: 1, 12: 1 | 2 | 4, 13: 1}[kind] | (1 << 24) | ((1 << 5) if freeze else 0) | (
        (1 << 7) if pause else 0) | ((1 << 23 | 1 << 33) if tax else 0)  # fmt: skip
    legs = [(tusd(sd), 1, 1)] if kind in (5, 13) else []
    reg = [*REGF[:4], E.pad(sd.addr) if tax else 0] if kind in (12, 13) else None
    iss = E.pad(P.ROLES["issuer"]) if kind in (12, 13) else 0
    kw = dict(cfg_reg=reg, off=off, issuer=iss, feat=feat, legs=legs)
    if probe:
        try:
            P.create_pool(sd, fac, aud, kind, name, cfg, amode, probe=True, **kw)
        except RuntimeError as e:
            return name, kind, None, classify(str(e), None)[1]
        return name, kind, None, None
    t = P.create_pool(sd, fac, aud, kind, name, cfg, amode, **kw)
    TAGS[t.lower()] = (tag, kind)
    if legs:
        P.WRAPPED[t.lower()] = legs[0][0]
    if off:
        P.OFF.add(t.lower())
        P.records(pq, sd, t, [U_[n] for n in ("alice", "bob", "aud", "carol")])
    if freeze:  # bit 5 granted once to the OnchainWallet (the router's signer), as pool_e2e's `make`
        g = [0, (1 << 128) - 1, 0, 0, 0, 0, 1, False, E.ZERO32]
        sd.send(t, E.cd("setGrant(uint8,bytes32,(uint128,uint128,uint128,uint128,uint32,uint64,uint32,bool,bytes32),"
                        "bytes32)", ["w", "w", ("t", ["w"] * 9), "w"], 5, E.pad(P.ROLES["wallet"]), g,
                        E.chain_word(t)), f"{name}: setGrant(FREEZE, the OnchainWallet, one use) by the admin")  # fmt: skip
    if tax:
        tax_terms(sd, t, U_["carol"].ua)
    if fund:
        P.fund(sd, t, U_["alice"].ua, P.FUND)
    return name, kind, t, None


def script(name, **x):
    P._script(name, **x)


def tokens(pq, sd, fac, aud, U_):
    """The plan's table on this phase's deploy; returns the staged tokens [(name, kind, address)] and the pool-off ones."""
    A, C, N = P.ALL, P.CHAIN, P.NAMED
    rl = {"relayer": sd.addr, "feeRecipient": "0x" + U_["bob"].ua.hex()}
    custom = lambda **k: dict(dict(mode=1, hashMatrix=0, ragequitMode=0, associationMode=A,  # noqa: E731
                                   denominations=[], maxFee=P.MAX_FEE), **k)  # fmt: skip
    staged, off, notrun = [], [], []
    form = lambda t: "WITHDRAW-HIDDEN" if P.TOK.view(t, "poolWithdrawForm") == 1 else "WITHDRAW-COMMIT"  # noqa: E731
    if PHASE[0] == "cache":
        n, k, t, _ = mk(pq, sd, fac, aud, U_, "P2", 12, custom(hashMatrix=1, ragequitMode=1, associationMode=C,
                        denominations=P.DENOMS), 2, freeze=True)  # fmt: skip
        E.check(P.TOK.view(t, "poolAssocStep") == 2, f"{n}: poolAssocStep() = 2 (the cache path)")
        script(
            n, spends=["WITHDRAW", "RAGEQUIT-PUB"], excluded="RAGEQUIT-PUB", outOfOrder=True, depositAfterExclusion=True
        )
        return [(n, k, t)], off, notrun
    default = dict(mode=0, hashMatrix=0, ragequitMode=0, associationMode=0)
    # ONCHAIN_PQZ=offchain: the O tokens only; PQZPOOL_ONLY=<tags> (a rerun, the mutants): those token groups only
    only = set(os.environ.get("PQZPOOL_ONLY", "").replace(",", " ").split())
    if os.environ.get("PQZPOOL_OFFCHAIN_ONLY"):
        only = {"O"}

    def ks(tag, *k):
        return k if not only or tag in only else ()

    # D: DEFAULT, the pool on (PQP-0002); the hidden withdraw of its form, both ragequits, relayed
    for kind in ks("D", 4, 5):
        n, k, t, _ = mk(pq, sd, fac, aud, U_, "D", kind, default, 2)
        E.check(P.TOK.view(t, "poolOn"), f"{n}: DEFAULT, poolOn() true")
        fm = form(t)
        script(n, spends=[fm, "WITHDRAW", "RAGEQUIT-PUB", "RAGEQUIT-HID", fm + "+relay", "WITHDRAW+relay"], public=False,
               **rl)  # fmt: skip
        TWIN[t.lower()] = 1
        staged.append((n, k, t))
    # D0: DEFAULT resolves to off on the regulated kinds
    for kind in ks("D0", 12, 13):
        n, k, t, _ = mk(pq, sd, fac, aud, U_, "D0", kind, default, 2, fund=False)
        E.check(not P.TOK.view(t, "poolOn"), f"{n}: DEFAULT, poolOn() false (PQP-0002)")
        off.append((n, k, t))
    # R: CUSTOM, the other fields the default (maxFee != 0, L-11); PAUSE and FREEZE at step 1
    for kind in ks("R", 12, 13):
        n, k, t, _ = mk(pq, sd, fac, aud, U_, "R", kind, custom(), 2, freeze=True, pause=True)
        fm = form(t)
        script(n, spends=[fm, "WITHDRAW", "RAGEQUIT-PUB", "RAGEQUIT-HID", fm + "+relay", "WITHDRAW+relay"], public=False,
               **rl)  # fmt: skip
        TWIN[t.lower()] = 1
        staged.append((n, k, t))
    # C: one denomination, the public deposit and the public withdraw of its note
    for kind in ks("C", 4, 5, 12, 13):
        n, k, t, _ = mk(pq, sd, fac, aud, U_, "C", kind, custom(denominations=[W_NOTE]), 0 if kind in (4, 5) else 2)
        script(n, spends=["WITHDRAW@public"])
        staged.append((n, k, t))
    # L: CHAIN_DERIVED, the link, bit 5 held by the seat and granted once to the wallet
    for kind in ks("L", 12, 13):
        n, k, t, _ = mk(pq, sd, fac, aud, U_, "L", kind, custom(ragequitMode=1, associationMode=C, auditorLink=True,
                        denominations=P.DENOMS), 2, freeze=True, pause=True)  # fmt: skip
        E.check(P.TOK.view(t, "poolAssocStep") == 1, f"{n}: poolAssocStep() = 1 (the precompile path)")
        script(n, spends=[form(t)], excluded="RAGEQUIT-PUB", depositAfterExclusion=True)
        staged.append((n, k, t))
    # T: feature 23, so the two-step form (PPX-0002); its step B is op 17
    for kind, tax, aud_, o in (
        (12, "-TAX", 2, {}),
        (12, "-TAX-FEE", 0, {}),
        (13, "-TAX", 0, {}),
        (13, "-TAX-FEE", 2, {}),
        (12, "-off-TAX", 2, dict(off=True)),
    ):
        if only and not only & ({"T"} if not o else {"T", "O"}):
            continue
        n, k, t, _ = mk(pq, sd, fac, aud, U_, "T", kind, custom(), aud_, tax=tax, **o)
        script(n, spends=["WITHDRAW-COMMIT+relay"], public=False, **rl)
        staged.append((n, k, t))
    # A: NAMED_ASP, aspUA carol, on each kind that takes it
    for kind in ks("A", 4, 5, 12, 13):
        cfg = custom(associationMode=N, aspUA=U_["carol"].ua, denominations=P.DENOMS)
        n, k, t, err = mk(pq, sd, fac, aud, U_, "A", kind, cfg, 2, probe=True)
        if err:
            notrun.append((n, f"createToken refused {err}"))
            E.log(f"      {n}: NAMED_ASP not taken by kind {kind} (createToken {err})")
            continue
        n, k, t, _ = mk(pq, sd, fac, aud, U_, "A", kind, cfg, 2)
        script(n, spends=["WITHDRAW"])
        staged.append((n, k, t))
    # O: OFFCHAIN, every pool-op entry (the link: the auditor link on)
    for kind in ks("O", 4, 5, 12, 13):
        cfg = custom(ragequitMode=1, auditorLink=True, denominations=P.DENOMS)
        n, k, t, err = mk(pq, sd, fac, aud, U_, "O", kind, cfg, 2, off=True, probe=True)
        if err:
            notrun.append((n, f"createToken refused {err}"))
            E.check(False, f"{n}: OFFCHAIN pool token refused at creation ({err})")
            continue
        n, k, t, _ = mk(pq, sd, fac, aud, U_, "O", kind, cfg, 2, off=True)
        # step A first: the stage links the first withdraw of either form, and step B needs its link (PoolLinkPending);
        # the public withdraw takes none
        script(n, spends=["WITHDRAW-COMMIT", "WITHDRAW", "RAGEQUIT-PUB"])
        staged.append((n, k, t))
    return staged, off, notrun


def entry_probe(t, entry, what, want, **over):
    """`entry` with zero arguments but the chain word, the token and a live validUntilBlock (and `over`), by eth_call."""
    f = P.TOK.f(entry)
    z = [P.zero_of(i) for i in f["inputs"]]
    names = [c["name"] for c in f["inputs"][0]["components"]]
    for k, v in dict(
        chainUid=E.CTX[1], token=t, validUntilBlock=int(E.rpc("eth_blockNumber"), 16) + 1000, **over
    ).items():
        if k in names:
            z[0][names.index(k)] = v
    neg(t, E.cd(P.TOK.sig(f), [P.ty(i) for i in f["inputs"]], *z), want, what)


def finals(staged, off):
    """The final state's rows: the replay of each token's last spend (NullifierSpent), the pool-off tokens'
    PoolDisabled, a DEFAULT token's PoolDenomination, PoolFieldForMode, a token without bit 5, PageTooLarge, and every
    pool view of each token not yet read (static arguments)."""
    for n, k, t in staged:
        if t.lower() in LASTSPEND:
            data, what = LASTSPEND[t.lower()]
            neg(t, data, ERR["NullifierSpent"], f"{what} replayed on the final state")
    for n, k, t in off:
        entry_probe(t, "mtxPoolDepositPublic", "a public deposit on a pool-off token", ERR["PoolDisabled"])
    by = {(TAGS[t.lower()][0], k): t for _, k, t in staged}
    for kind in (4, 5):
        if ("D", kind) in by:
            entry_probe(by[("D", kind)], "mtxPoolDepositPublic", "a public deposit on DEFAULT (no denominations)",
                        ("PoolDenomination(uint64)", P.DENOMS[0]), denomination=P.DENOMS[0])  # fmt: skip
            entry_probe(by[("D", kind)], "mtxPoolPostAspRoot", "an ASP root on a token that is not NAMED_ASP",
                        ERR["PoolFieldForMode"])  # fmt: skip
    for kind in (12, 13):  # C has no bit 5: poolExclude through the issuer seat refused FeatureNotSet(5)
        if ("C", kind) in by:
            t = by[("C", kind)]
            inner = E.cd(P.EXCL_S, P.EXCL_T, 0, E.kc("pqzpool"), [], E.chain_word(t))
            neg(P.ROLES["issuer"], E.cd("forwardCall(address,bytes)", ["w", "b"], t, inner), ERR["FeatureNotSet"],
                "poolExclude on a token without bit 5 (the issuer seat)", tok=t)  # fmt: skip
    if staged:
        t = staged[0][2]
        P.TOK.view(t, "poolLeaves", 0, 100)
        E.check(True, f"{staged[0][0]}: poolLeaves(0, 100) answers (PageTooLarge's control)")
        neg(t, P.TOK.cd("poolLeaves", 0, 101), ERR["PageTooLarge"], "poolLeaves(0, 101)")
    alice = U[0]["alice"].ua
    for n, k, t in staged:
        own = declared(k)
        for (nm, ni), f in P.TOK.fs.items():
            sel = E.sel(P.TOK.sig(f)).hex()
            if f.get("stateMutability") != "view" or "pool" not in nm.lower() or (t.lower(), sel) in VIEWED:
                continue
            if sel not in own:  # P.TOK holds the entries of all four kinds
                continue
            args = {0: [], 1: [0], 2: [0, 1]}.get(ni)
            ins = [P.ty(i) for i in f["inputs"]]
            if ni == 1 and f["inputs"][0]["type"] == "tuple":
                args = [P.zero_of(f["inputs"][0])]
            if ni == 1 and f["inputs"][0]["type"] == "bytes32":
                args = [alice]
            if ni == 2 and f["inputs"][0]["type"] == "bytes32":
                args = [alice, 0]
            if args is None or "Statement" in nm:
                continue  # a statement view: read at the state its call met, by the rows
            try:
                E.rpc("eth_call", [{"to": t, "data": "0x" + E.cd(P.TOK.sig(f), ins, *args).hex()}, "latest"])
            except RuntimeError as e:
                E.check(False, f"{n}: view {P.TOK.sig(f)} answers ({str(e)[-100:]})")


PHASE = ["precompile"]


def flows(pq, sd, reg, create, U_, aud, DEC, sk, tusd_):
    """e2e.py's section 7 replaced: this phase's tokens, the fixture, the stage, the rows, the final checks."""
    global W_NOTE, REGF, DEPOSIT_HIDDEN_TH
    P.TOK = P.Abi(("NormalPqzToken",), ("IPqzPool", "IPqzPool"), ("IPqzPoolTax",), ("IPqzTaxedPayment",))
    W_NOTE, REGF = P.W_NOTE, [0, 0, 0, E.kc("scaas.onchain.terms"), 0]
    DEPOSIT_HIDDEN_TH = E.keccak256(
        ("UAPqzPoolDepositHidden(bytes32 from,PqzTransferArgs args,PqzPoolDigest commitment,PqzPoolDelivery delivery,"
         "bytes proof,bytes accHint,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,"
         "uint256 fee,address feeRecipient)" + _OP + P._DELIV + P._DIG + _TA).encode())  # fmt: skip
    for f in P.TOK.fs.values():
        if f.get("stateMutability") == "view" and "pool" in f["name"].lower():
            POOLVIEW[E.sel(P.TOK.sig(f)).hex()] = P.TOK.sig(f)
    SD[0], U[0] = sd, U_
    fac = P.FAC[0] or next(v for k, v in P.DEP[-1].addr.items() if k.startswith("OpenFactory"))
    E.log(f"\n## pqzpool, phase {PHASE[0]}: registry {reg}, factory {fac}")
    for n in ("alice", "bob", "aud", "carol"):
        U_[n].mlpk = pq.ml_pk(65, U_[n].seed)
    P.seats(sd)
    P.ROLES["router"] = "0x" + E.words(E.call(fac, E.cd("govRouter()", [])))[0][12:].hex()
    staged, off, notrun = tokens(pq, sd, fac, aud, U_)
    for n, why in notrun:
        E.log(f"not run: {n}: {why}")
    fx = P.fixture(reg, [(n, k, t, U_["alice"].ua) for n, k, t in staged],
                   [(U_[n], f"pqzpool: e2e's {n}") for n in ("alice", "bob", "aud", "carol")])  # fmt: skip
    d, ent = P.stage(fx)
    E.log(f"stage: {sum(len(x['rows']) for x in ent['tokens'])} rows for {len(ent['tokens'])} tokens")
    P.load_errors()
    by_ua = {"0x" + U_[n].ua.hex(): U_[n] for n in ("alice", "bob", "aud", "carol")}
    fxt = {x["address"]: x for x in fx["tokens"]}
    Rows = _hooks()
    for i, tk in enumerate(ent["tokens"]):
        E.check(tk["spends"] == P.SCRIPT[tk["variant"]]["named"], f"{tk['variant']}: the stage's spends = the script's")
        E.log(f"[pqzpool/{PHASE[0]}] token {i + 1}/{len(ent['tokens'])} {tk['variant']}: {len(tk['rows'])} rows")
        Rows(pq, sd, reg, U_, d, dict(fxt[tk["address"]], **tk), by_ua).run()
    finals(staged, off)


def on_deploy(reg):
    """This group's flows on a deploy's registry: its PQZ holders rebuilt from e2e's seeds."""
    E.REG[0] = reg
    sk = lambda tag: E.kc("p6g-e2e-7622/", tag)  # noqa: E731
    pq, U_ = E.PQ(), {}
    for n in ("alice", "bob", "aud", "carol"):
        pk, s_, e_, _ = P.K.keygen(sk("pqz-" + n))
        mlpk = pq.ml_pk(65, sk("ml-" + n))
        ua = E.words(E.call(reg, E.cd("uaOf(uint16,bytes)", ["w", "b"], E.MLDSA65, mlpk)))[0]
        U_[n] = E.UA(name=n, kind=E.MLDSA65, seed=sk("ml-" + n), pk=pk, s=s_, e=e_, ua=ua)
    sd = E.Sender(1)
    E.VERIFIER[0] = sd
    flows(pq, sd, reg, None, U_, U_["aud"], None, sk, None)


def unproven(c):
    """A node without the PQZ precompile (ARCH-POS-0018; CTR-PQZ-0030): e2e's deploy ran to the releases with NO_PQZ and
    ZERO_DEP (no PqzKeyVerifier, no 0x0142 kind, the releases on deps [0, sink]). Each holder registers as e2e's `pqz_ua`
    (ML-DSA-65, its pqz-mlwe key, KEM v0, the R_REG proof's hash), the proof not sent: its key stays unproven, as an
    OFFCHAIN token takes it. Then this group's flows on that registry."""
    reg, sd, pq = c["reg"], c["sd"], c["pq"]
    sk = lambda tag: E.kc("p6g-e2e-7622/", tag)  # noqa: E731
    E.log("\n## 2. holders without the PQZ precompile: register alone, the pqz-mlwe key unproven")
    for n in ("alice", "bob", "aud", "carol"):
        pk, s_, e_, _ = P.K.keygen(sk("pqz-" + n))
        ms = sk("ml-" + n)
        mlpk = pq.ml_pk(65, ms)
        ua = E.words(E.call(reg, E.cd("uaOf(uint16,bytes)", ["w", "b"], E.MLDSA65, mlpk)))[0]
        kem = E.admitted(b"\x01" + (E.kc("kem", ms) * 50)[:1600])
        rs = E.portable("reg", kind=E.MLDSA65, ua=ua, pqzKey=pk, kemPk=kem)
        proof = pq.prove(3, P.K.build_register(rs, pk), P.K.i8(s_) + P.K.i16(e_))
        for part in range(E.ML_PARTS[E.MLDSA65] if E.MLDSA65 in E.ML_CACHED else 0):
            sd.send(reg, E.cd("cacheExpandedKey(uint16,bytes,uint256)", ["w", "b", "w"], E.MLDSA65, mlpk, part),
                    f"cacheExpandedKey {n} part {part}")  # fmt: skip
        m = E.portable("pop", kind=E.MLDSA65, ua=ua, pqzKey=pk, pqzPopHash=E.kc(proof), kemPk=kem)
        g = E.reg_args(
            E.MLDSA65, mlpk, pqzKey=pk, pqzPop=proof, kemPk=kem, pop=pq.ml_sign(65, ms, E.kc(E.TAG[E.MLDSA65], m))
        )
        sd.send(reg, E.register_cd(g["args"], b""), f"register {n} (0x0131 + pqz-mlwe key unproven + KEM v0)")
        if g["kemFill"]:
            f = g["kemFill"]
            sd.send(reg, E.cd(E.SET_KEM, E.SET_KEM_T, E.hb(f["ua"]), 0, E.kem_v(f["kem"]), E.sig_v(f["sig"])),
                    f"setKemKey {n} v0 (fills the hash commit)")  # fmt: skip
        w = E.words(E.call(reg, E.cd("pqzKeyOf(bytes32)", ["w"], ua)))
        E.check(w[2] == E.kc(proof) and int.from_bytes(w[3], "big") == 0, f"{n} pqzKeyOf: version 0, unproven")
    E.check(E.words(E.call(reg, E.cd("uaCount(uint16)", ["w"], E.PQZ_MLWE)))[0] == bytes(32), "uaCount(0x0142) = 0")
    on_deploy(reg)


def phase(net, rpc, ph, reuse=None):
    global E, Q, P
    sys.path.insert(0, HERE)
    import pq as Q  # noqa: E402  (e2e.py's sends recorded, the book writer)

    E = Q.E
    sys.path.insert(0, os.path.join(EVM, "script/pqz"))
    import pool_e2e as P  # noqa: E402

    os.environ.setdefault("POOL_HELPERS_OUT", os.path.join(EVM, E.OUT_DIR))
    P.HELPERS = os.environ["POOL_HELPERS_OUT"]
    Q.NET, Q.GROUP = net, f"{GROUP}-{ph}"
    PHASE[0] = ph
    if ph == "cache":  # a chain of chain-uids.json has the wrappers: without the flag e2e.py's `ml_path` takes them
        os.environ["MLDSA_PRECOMPILE"] = "off"
    os.makedirs(Q.OUTD, exist_ok=True)
    E.RPC = rpc
    _RPC0[0] = E.rpc
    E.rpc = _rpc_views
    E.PROOF_PATH_ONLY = True
    E.proof_path = flows
    if os.environ.get("ONCHAIN_PQ_KEYS"):
        os.environ["E2E_KEYS"] = os.environ["ONCHAIN_PQ_KEYS"]
    if os.environ.get("PQZPOOL_NO_PQZ"):
        E.NO_PQZ = E.ZERO_DEP = True
        E.AFTER_RELEASES = unproven
    rc = 0
    try:
        if reuse:  # a rerun on an earlier phase's deploy (pool_e2e's `reuse`, this group's flows)
            reg, P.FAC[0] = reuse.split(",")
            E.set_ctx(int(E.rpc("eth_chainId"), 16), E.rpc("eth_getBlockByNumber", ["0x0", False])["hash"])
            P.require_release(P.FAC[0])
            on_deploy(reg)
        else:
            E.run(*(int(k, 0) for k in (os.environ.get("E2E_KEYS") or "1,2,3").split(",")))
    except SystemExit as e:
        rc = e.code or 0
    except Exception as e:  # noqa: BLE001
        import traceback

        E.check(False, f"aborted: {type(e).__name__}: {e}\n{traceback.format_exc()}")
    deps = Q.DEP
    if reuse:  # no Deployer ran: book the reused deploy's contracts by name, so the router's call counts in the note
        names = {"UARegistry": reg, "OpenFactory": P.FAC[0], "governance_router": P.ROLES.get("router")}
        deps = [types.SimpleNamespace(addr={k: v for k, v in names.items() if v}, libs={})]
    Q.write(Q.REC, deps)
    with open(os.path.join(Q.OUTD, f"{GROUP}-{ph}-{net}.log"), "w") as f:
        f.write("\n".join(E.LOG) + f"\n\nresult: {len(E.FAILS)} failure(s)\n")
    bad = sum(1 for r in Q.REC if r["status"] == 0)
    print(f"[pqzpool/{ph}] {len(Q.REC)} records, {bad} failed, {len(E.FAILS)} FAIL lines; e2e rc {rc}", flush=True)
    return 1 if rc or bad or E.FAILS else 0


def _call(rpc, m, p):
    import urllib.request

    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode()
    x = json.load(urllib.request.urlopen(urllib.request.Request(rpc, body, {"content-type": "application/json"})))
    if "error" in x:
        raise RuntimeError(x["error"].get("message", ""))
    return x["result"]


def plugin(rpc):
    """Whether the node answers the PQZ precompile's OP_SELFTEST (an account without code answers an empty word)."""
    return _call(rpc, "eth_call", [{"to": "0x000000000000000000000000000000005caa0f01", "data": "0x0600000000"},
                                   "latest"]) != "0x"  # fmt: skip


def profile(rpc):
    """A copy of the SCaaS testnet keeps its ML-DSA precompiles: its chain-uids.json row keyed to the copy's chain id
    and block 0 (a test chain only; e2e.py and pq_verifiers.py read it as PQ_TEST_PROFILE_JSON)."""
    call = lambda m, p: _call(rpc, m, p)  # noqa: E731
    row = next(
        c for c in json.load(open(os.path.join(EVM, "chain-uids.json")))["chains"] if c["key"] == "scaas-testnet"
    )
    return json.dumps({"chainId": int(call("eth_chainId", []), 16), "genesisHash": call("eth_getBlockByNumber", ["0x0", False])[
        "hash"], "keepsOwnPrecompiles": True, "ownPrecompiles": row["ownPrecompiles"]})  # fmt: skip


def split(rpc, recs, cap=1 << 24):
    """The EIP-8037 split of every landed record above `cap` (each alone in its block): ragequitfit.split on the receipt,
    the block and the node's trace (`trace_transaction`; this node's frames count the regular gas only, so the trace names
    the standard term). A trace the node no longer holds (pruned state) or a creation leaves the trace out: the side at or
    below `cap` is then the standard term when only one is (both at most `cap`: unnamed, and both fit). Checks max(standard, calldata floor) <= `cap` (EIP-7825) and
    standard + state <= the block's gas limit (inclusion); a record the reading cannot split is printed SPLIT_UNREAD."""
    sys.path.insert(0, HERE)
    import ragequitfit as R  # noqa: E402

    c = lambda m, *p: _call(rpc, m, list(p))  # noqa: E731
    print("what | tx | block | receipt | standard | state | floor | trace | block limit | verdict")
    bad = 0
    for r in map(json.loads, open(recs)):
        if r.get("status") != 1 or r.get("gas", 0) <= cap:
            continue
        rc = c("eth_getTransactionReceipt", r["tx"])
        b = c("eth_getBlockByNumber", rc["blockNumber"], False)
        tx = c("eth_getTransactionByHash", r["tx"])
        data, lim, total = bytes.fromhex(tx["input"][2:]), int(b["gasLimit"], 16), int(rc["gasUsed"], 16)
        tr, how = None, "a creation"
        if tx.get("to"):
            try:
                tr, how = c("trace_transaction", r["tx"]), "read"
            except RuntimeError as e:
                how = f"none ({str(e)[:40]})"
        head = f"{r.get('what', '')} | {r['tx']} | {int(rc['blockNumber'], 16)} | {total:,}"
        try:
            std, st, fl = R.split(rc, b, data, tr, cap)
        except ValueError as e:
            std, st, fl = None, None, R.floor_of(len(data))
            how += f"; {e}"
        blk = int(b["gasUsed"], 16)
        if std is None and max(blk, fl) <= cap and total <= lim:  # both parts at most the block's, at most `cap`
            print(f"{head} | <= {blk:,} | <= {blk:,} | {fl:,} | {how} | {lim:,} | fits (parts unnamed, both <= cap)")
            continue
        if std is None:
            print(f"SPLIT_UNREAD {head} | - | - | {fl:,} | {how} | {lim:,} | block {blk:,}")
            bad += 1
            continue
        ok = max(std, fl) <= cap and std + (st or 0) <= lim
        print(f"{head} | {std:,} | {'-' if st is None else f'{st:,}'} | {fl:,} | {how} | {lim:,} | "
              f"{'fits' if ok else 'FINDING'}")  # fmt: skip
        bad += not ok
    return 1 if bad else 0


def main():
    a = sys.argv[1:]
    if a == ["self-test"]:
        return self_test()
    if a[:1] == ["split"] and len(a) == 3:
        return split(a[1], a[2])
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--net", required=True)
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--phase", choices=("precompile", "cache"))
    ap.add_argument("--reuse", help="with --phase: <registry>,<factory> of an earlier deploy on this chain (a rerun)")
    ap.add_argument("--offchain-only", action="store_true", help="ONCHAIN_PQZ=offchain: the OFFCHAIN tokens only")
    x = ap.parse_args(a)
    builds()
    if x.phase:
        return phase(x.net, x.rpc, x.phase, x.reuse)
    rc = 0
    if x.offchain_only:
        os.environ["PQZPOOL_OFFCHAIN_ONLY"] = "1"
        # a node without the plugin (no PQZ, no ML-DSA precompiles): e2e's deploy without them, the holders unproven
        if not plugin(x.rpc):
            os.environ["PQZPOOL_NO_PQZ"] = "1"
            os.environ.pop("PQ_TEST_PROFILE_JSON", None)
            print("[pqzpool] no PQZ precompile on the node: NO_PQZ + ZERO_DEP, ML-DSA on the cached key", flush=True)
    for ph in ("precompile",) if x.offchain_only else ("precompile", "cache"):
        env = dict(os.environ, DEPLOY_SALT=os.environ.get("PQZPOOL_SALT_" + ph.upper()) or "0x" + _kc(
            f"scaas.onchain.pqzpool.{ph}.{time.time_ns()}".encode()).hex())  # fmt: skip
        if (
            ph == "precompile"
            and x.net == "local"
            and not env.get("PQ_TEST_PROFILE_JSON")
            and not env.get("PQZPOOL_NO_PQZ")
        ):
            env["PQ_TEST_PROFILE_JSON"] = profile(x.rpc)
        if ph == "cache":
            env.pop("PQ_TEST_PROFILE_JSON", None)
        print(f"[pqzpool] phase {ph} …", flush=True)
        r = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "--net", x.net, "--rpc", x.rpc, "--phase",
                            ph], env=env)  # fmt: skip
        print(f"[pqzpool] phase {ph}: rc {r.returncode}", flush=True)
        rc = rc or r.returncode
    return rc


if __name__ == "__main__":
    sys.exit(main())
