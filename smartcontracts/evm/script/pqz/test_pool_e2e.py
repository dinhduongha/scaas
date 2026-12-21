# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pool_e2e.py's and pqzpool.py's checks with no chain (L2 review F-4, F-6, G-6, G-7, G-8, G-10): the rows' order and
result, the resume state, the statement never taken from the node, step 1's witness with a verifier fee, the named
refusals, the gas split, a reused deploy's release. UNAUDITED tooling.
Run: python3 -I smartcontracts/evm/script/pqz/test_pool_e2e.py [case ...]"""

import json
import os
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pool_e2e as P  # noqa: E402

sys.path.insert(0, os.path.join(HERE, "../onchain"))
import pqzpool as Z  # noqa: E402

E, K = P.E, P.K
E_NEG = E.neg  # e2e.py's own, before pq.py replaces it
T = "0x" + "ab" * 20


def raises(f, want):
    try:
        f()
    except Exception as e:  # noqa: BLE001
        return want in str(e)
    return False


def rows_run_in_the_stages_order():
    """The link lands before its step B by the stage's `order`; a failed check or an aborted row is no success."""
    rows = [{"k": k, "entry": e, "args": {}} for k, e in enumerate(("a", "mtxPoolWithdrawStepB", "mtxPoolLink"))]
    tk = {"variant": "v", "rows": rows, "order": [0, 2, 1], "address": T}
    for bad, want in ((None, True), ("check", False), ("raise", False)):
        E.FAILS.clear()
        seen = []
        R = types.new_class("R", (P.Rows,), {}, lambda ns: ns.update(after=lambda s, r: None))

        def entry(s, r):
            seen.append(r["k"])  # noqa: B023
            if r["k"] == 2 and bad == "raise":  # noqa: B023
                raise RuntimeError("refused")
            E.check(not (r["k"] == 2 and bad == "check"), "a row's check")  # noqa: B023

        for r in rows:
            setattr(R, "e_" + r["entry"], entry)
        x = R.__new__(R)
        x.tk, x.t = tk, T
        assert x.run() is want, bad
        assert seen == ([0, 2] if bad == "raise" else [0, 2, 1]), seen
    E.FAILS.clear()


def resume_replays_what_did_not_pass():
    """G-8: only a variant whose rows all passed is done; a failed and a cut-off one stay to be replayed."""
    with tempfile.TemporaryDirectory() as d:
        P.STATE[0] = os.path.join(d, "state.json")
        st = {"started": [], "done": []}
        P.ran(st, "ok", lambda: True)
        P.ran(st, "failed", lambda: False)

        def cut():
            raise KeyboardInterrupt

        try:
            P.ran(st, "cut", cut)
        except KeyboardInterrupt:
            pass
        st = json.load(open(P.STATE[0]))
        assert st == {"started": ["failed", "cut"], "done": ["ok"], "last": None}, st
        P.ran(st, "failed", lambda: True)  # the replay
        assert st == {"started": ["cut"], "done": ["ok", "failed"], "last": None}, st
    P.STATE[0] = None


def statement(v, rest, fee, dep_no, key, aud=False):
    """A step 1 statement of a fresh token T as the stage builds it (the words the witness reads)."""
    pk, pool, a = key[0], K.keygen(b"pool".ljust(32, b"\0"))[0], K.keygen(b"aud".ljust(32, b"\0"))[0]
    n = 3 if aud else 2
    seed = E.keccak256(b"SCAAS-PQZ-L2-ENTRIES-STEP1" + bytes.fromhex(T[2:]) + dep_no.to_bytes(8, "big"))
    r_, e1, e2, _ = K.enc_sample(seed, n)
    u, vs = K.encrypt([pool, pk, a][:n], [K.digits(x) for x in (v, rest, v)[:n]], r_, e1, e2)
    h = bytearray(K.HEADER_BYTES)
    h[256:288] = E.W(fee)
    return bytes(h) + pk + pool + (a if aud else b"") + u + b"".join(vs)


def step1_witness_pays_the_fee():
    """F-6, F-4: v = balance - rest - the header's fee; a statement whose out is another encryption stops, and no amount
    is printed."""
    key = K.keygen(b"dep".ljust(32, b"\0"))
    dep = types.SimpleNamespace(ua=b"\1" * 32, s=key[1], e=key[2])
    for aud in (False, True):
        P.BAL.clear()
        n0 = len(E.LOG)
        tk = {"auditorMode": int(aud)}
        st = statement(1_000, P.FUND - 1_000 - 77, 77, 0, key, aud)
        wit = P.step1_witness(T, 0, st, dep, tk)
        assert bytes(K.digits(1_000)) + bytes(K.digits(P.FUND - 1_077)) == wit[-2 * len(K.digits(0)) :]
        assert not [x for x in E.LOG[n0:] if "1,000" in x or f"{P.FUND - 1_077:,}" in x], E.LOG[n0:]
        P.BAL.clear()
        bad = statement(1_000, P.FUND - 1_000, 77, 0, key, aud)  # the fee not paid by the rest
        assert raises(lambda: P.step1_witness(T, 0, bad, dep, tk), "Enc(seed) is not the statement's out")  # noqa: B023
    assert not E.FAILS, E.FAILS


def a_nodes_statement_is_never_used():
    """F-4: another statement from the node stops the row before any decryption, proof or send; the twin's bound
    statement is built here."""
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, P.SET))
        json.dump({"stmt": "0x" + "11" * 64, "proof": "0x22"}, open(os.path.join(d, P.SET, "r.json"), "w"))
        x = P.Rows.__new__(P.Rows)
        x.d, x.tk = d, {"variant": "v"}
        r = {"k": 0, "entry": "e", "rowFile": "r.json"}
        assert x.stmt_ok(r, b"\x11" * 64) == (b"\x11" * 64, b"\x22")
        assert raises(lambda: x.stmt_ok(r, b"\x12" * 64), "STATEMENT_MISMATCH")
    Z.E = E
    # the envelope word is pqz-stmt's H_ENVELOPE, and the mode folded is BUNDLE (pqz_kat's typed rows: CTR-PQZ-0021)
    src = open(os.path.join(P.ROOT, "pqz-core/stmt/src/lib.rs")).read()
    assert f"pub const H_ENVELOPE: usize = {Z.H_ENVELOPE};" in src
    st, b = bytes(range(256)) * 4, b"\x07" * 32
    got = Z.bound_statement(st, b)
    assert got[544:576] == E.keccak256(b + bytes(31) + b"\1") and got[:544] + got[576:] == st[:544] + st[576:]


def named_refusals_only():
    """G-10: an OFFCHAIN negative is the verdict's field refused; a gas limit, a transport error, another field or another
    error is a failed check."""
    x = P.Rows.__new__(P.Rows)
    x.t, x.tk, x.sd = T, {"variant": "v"}, types.SimpleNamespace(addr=T)
    sel = E.sel("PqzVerdictMismatch(uint8)").hex()
    want = ("PqzVerdictMismatch(uint8)", 4)
    rpc0 = E.rpc
    try:
        for msg, ok in (
            (f'{{"code": -32015, "data": "0x{sel}{4:064x}"}}', True),
            (f'{{"code": -32015, "data": "Reverted 0x{sel}{4:064x}"}}', True),
            (f'{{"code": -32015, "data": "0x{sel}{3:064x}"}}', False),
            (f'{{"code": -32000, "message": "{sel}{4:064x}: gas limit"}}', False),
            ("timed out", False),
            (None, False),
        ):

            def rpc(*_a):
                if msg is None:  # noqa: B023
                    return "0x"
                raise RuntimeError("eth_call: " + msg)  # noqa: B023

            E.rpc = rpc
            E.FAILS.clear()
            x.refused({"k": 0}, b"", "a proof byte flipped", want)
            assert (not E.FAILS) is ok, (msg, E.FAILS)
        # the cases' named refusals on an OFFCHAIN token: the proof's field, the statement's
        P.OFF.add(T)
        got = []
        x.refused = lambda r, data, what, w: got.append((what, w))
        x.verdict = lambda st, pf: None
        x.negatives(
            {"k": 0, "args": {"validUntilBlock": 9}}, lambda a, pf, *z: (str(a).encode(), b""), b"", b"123", False
        )
        assert got == [("a proof byte flipped", want), ("validUntilBlock - 1", ("PqzVerdictMismatch(uint8)", 3))], got
        P.OFF.clear()
        got.clear()
        x.negatives(
            {"k": 0, "args": {"validUntilBlock": 9}}, lambda a, pf, *z: (str(a).encode(), b""), b"", b"123", False
        )
        assert [w for _, w in got] == ["ProofRejected()"] * 2, got
    finally:
        E.rpc = rpc0
        E.FAILS.clear()


def gas_split_from_the_trace():
    """G-7, R1-4, R2-4: a row's gas by ragequitfit.py's split (its self-test holds the cases), with the registry's
    txGasCap(), the call's own bytes and the room its gas limit leaves above the cap; the regular part as charged."""
    data = bytes(1_000) + b"\1" * 500  # standard 27,000 before the execution, floor 111,000
    txs, names = {"n": 0}, ("wait_block", "rpc", "call", "check")
    old = {n: getattr(E, n) for n in names}
    x = P.Rows.__new__(P.Rows)
    x.reg, x.t, x.tk = "0x" + "ee" * 20, T, {"variant": "v"}
    x.sd = types.SimpleNamespace(send=lambda *a: {"blockNumber": "0x2", "transactionHash": "0x1", "blockHash": "0x3",
                                 "status": "0x1", "transactionIndex": "0x0", "gasUsed": hex(txs["total"])})  # fmt: skip
    E.wait_block = E.check = lambda *a: None
    E.call = lambda to, d, frm=None: hex(txs["cap"]) if (to, d) == (x.reg, E.sel("txGasCap()")) else 1 / 0

    def rpc(m, p=()):
        if m == "trace_transaction":
            if txs["top"] is None:
                raise RuntimeError("no trace module")
            return [
                {"action": {"input": "0x" + data.hex()}, "traceAddress": [], "result": {"gasUsed": hex(txs["top"])}}
            ]
        return {"eth_blockNumber": "0x1", "eth_getTransactionByHash": {"gas": hex(txs["gas"])}}.get(m) or {
            "transactions": ["0x1", *txs.get("more", ())], "hash": "0x3", "gasUsed": hex(txs["blk"])}  # fmt: skip

    E.rpc = rpc
    cap = 1 << 24
    try:
        for total, blk, top, c, gas, want in (
            (27_956_814, 22_243_140, 5_686_674, cap, 45 * 10**6, (5_713_674, 22_243_140)),
            (27_956_814, 22_243_140, None, cap, 45 * 10**6, (5_713_674, 22_243_140)),  # one side under the cap
            (27_956_814, 22_243_140, 22_216_140, 2 * cap, 45 * 10**6, (22_243_140, 5_713_674)),  # another chain's cap
            (27_956_814, 22_243_140, 22_216_140, cap, 45 * 10**6, "GAS_SPLIT_CONTRADICTION"),
            (27_956_814, 22_243_140, 7_700_000, cap, 45 * 10**6, "GAS_SPLIT_CONTRADICTION"),
            (27_956_814, 22_243_140, 7_700_000, cap, 37 * 10**6, (5_713_674, 22_243_140)),  # 2 M of state past the room
            (9_000_000, 7_000_000, None, cap, 15 * 10**6, (None, None)),
            (9_000_000, 7_000_000, 8_973_000, cap, 15 * 10**6, (None, None)),  # no room: the trace names neither
            (111_000, 111_000, None, cap, 10**6, (111_000, None)),  # the floor is what it was charged
            (111_000, 111_000, 60_000, cap, 45 * 10**6, (111_000, None)),
            (121_000, 111_000, 60_000, cap, 45 * 10**6, (111_000, 34_000)),
        ):
            txs.update(total=total, blk=blk, top=top, cap=c, gas=gas)
            P.GAS.clear()
            send = lambda: x.send({"k": 0, "entry": "e", "relation": "r"}, data, "w")  # noqa: E731
            if isinstance(want, str):
                assert raises(send, want), (total, blk, top, want)
                continue
            send()
            assert (P.GAS[0]["regular"], P.GAS[0]["state"]) == want, (total, blk, top, P.GAS[0], want)
        # first in its block, with another transaction after it: not alone, by that name (mutant g7-not-alone)
        txs.update(more=["0x9"])
        assert raises(send, "GAS_NOT_ALONE"), "a block with another transaction after this one"
    finally:
        P.GAS.clear()
        for n in names:
            setattr(E, n, old[n])
    g = dict(token="k4-x", k=0, entry="e", relation="r", merkle=0, gasUsed=3, regular=None, state=None, tx="0x")
    assert " | unknown | unknown | - | - | - | " in P.gas_row(g, {})
    g = dict(g, regular=1, state=2)
    assert " | 1 | 2 | 1 | 1 | OVER | " in P.gas_row(g, {"pqz_pool_e_k4_x_tx": 1, "pqz_pool_e_k4_x_state": 1})


def a_reused_release_is_this_build():
    """G-6, R1-2: `--reuse` compares the release `create_pool` requests (its version, the env version it recorded) with the
    pinned build: the face, each linked library, each body module; a newer release or env of the kind says nothing."""
    face, lib, mod = ("0x" + c * 40 for c in "abc")
    code = {face: b"\x01", lib: b"\x03", mod: b"\x02"}
    rel = {1: {"implementation": face, "envVersion": 3}, 2: {"implementation": "0x" + "9" * 40, "envVersion": 4}}
    envs = {3: {"libs": [lib, mod]}, 4: {"libs": ["0x" + "8" * 40, "0x" + "7" * 40]}}
    views = {
        "latestVersion": lambda k: 2,
        "tokenKindEnabled": lambda k: True,
        "releaseOf": lambda k, v: rel[v],
        "implementationOf": lambda k, v: rel[v]["implementation"],
        "latestTokenEnvVersion": lambda k: 4,
        "tokenEnvOf": lambda k, v: envs[v],
    }
    ab0, pin0, km0, cb0, rc0 = P.Abi, E.pin_release, E.kind_modules, E.code_bytes, E.release_closure
    P.Abi = lambda *a: types.SimpleNamespace(view=lambda to, name, *v: views[name](*v))
    E.kind_modules = lambda k: [("Mods", "M")]
    E.release_closure = lambda k, n: ["L", "M"]
    E.code_bytes = lambda a: code.get(a, b"\x08")

    def pin(_out):
        E.PIN.clear()
        E.PIN.update(
            {n: {"object": "0x01"} for _, n in E.RELEASES} | {"M": {"object": "0x02"}, "L": {"object": "0x03"}}
        )

    E.pin_release = pin
    try:
        clo = P.require_release("0x00")  # the closure a saved state names (R2-6)
        assert {(k, x["version"], x["env"]) for k, x in clo.items()} == {
            (str(k), 1, 3) for k, _ in E.RELEASES if k >= 4
        }
        assert clo["4"]["code"]["L"] == [lib, "0x" + E.keccak256(b"\x03").hex()] and len(clo["4"]["code"]) == 3, clo[
            "4"
        ]
        for a in list(code):
            good, code[a] = code[a], b"\x09"
            assert raises_exit(lambda: P.require_release("0x00"), "RELEASE_CODE_MISMATCH"), a
            code[a] = good
        envs[3]["libs"].append(mod)  # an env of another closure
        assert raises_exit(lambda: P.require_release("0x00"), "RELEASE_ENV_MISMATCH")
        envs[3]["libs"].pop()
        # `create_pool` asks for the version compared above
        sent = []
        sd = types.SimpleNamespace(addr="0x" + "11" * 20, send=lambda to, d, what, **k: sent.append(d) or 1 / 0)
        cfg = dict(mode=0, hashMatrix=0, ragequitMode=0, associationMode=0)
        for P.VERSION in (1, 7):
            raises(lambda: P.create_pool(sd, "0x" + "fa" * 20, None, 4, "t", cfg, 0), "")
            assert int.from_bytes(sent[-1][36:68], "big") == P.VERSION, sent[-1][:68].hex()
        # a link of a reused deploy is skipped, the bytes around it compared
        lnk = {"linkReferences": {"s": {"L": [{"start": 1, "length": 20}]}}, "object": "0xaa__$" + "0" * 34 + "$__bb"}
        E.PIN["M"] = lnk
        assert E.code_differs("M", T, b"\xaa" + b"\7" * 20 + b"\xbb", None) == ""
        assert E.code_differs("M", T, b"\xaa" + b"\7" * 20 + b"\xbc", None) != ""
    finally:
        P.Abi, E.pin_release, E.kind_modules, E.code_bytes, E.release_closure = ab0, pin0, km0, cb0, rc0
        P.VERSION = 1
        E.PIN.clear()
        E.FAILS.clear()


def a_finished_group_resumes_to_success():
    """R1-7: a group whose every planned variant is done makes no twin, calls no stage and fails nothing. R2-6: a state of
    another chain, deploy, release, group or plan, or whose last transaction the chain does not hold, is refused."""
    names = ("make", "stage", "fixture")
    old, g0 = {n: getattr(P, n) for n in names}, P.GROUP[0]
    calls = []
    for n in names:
        setattr(P, n, lambda *a, _n=n, **k: calls.append(_n) or ("0x", {"tokens": []}, "0x"))
    vs = [P.vname(v) for v in P.VARIANTS[:-1]]
    rpc0, call0, P.FAC[0], rel0, cb0, last0 = E.rpc, E.call, T, P.require_release, E.code_bytes, P.LAST[0]
    E.call = lambda *a: "0x" + "00" * 32
    chain = {"id": "0x1", "hash": "0x9e", "code": b"\1", "rel": {"4": {"L": 1}}, "tx": {"blockHash": "0xb1"}}
    E.rpc = lambda m, p=(): {"eth_chainId": chain["id"], "eth_getTransactionReceipt": p and p[0] == "0xt" and chain["tx"],
                             "eth_getBlockByNumber": {"hash": chain["hash"]}}[m]  # fmt: skip
    E.code_bytes, P.require_release = lambda a: chain["code"], lambda fac: chain["rel"]
    with tempfile.TemporaryDirectory() as d:
        P.STATE[0], P.GROUP[0] = os.path.join(d, "s.json"), "B"
        with open(P.STATE[0], "w") as f:
            json.dump({"id": P.state_id(T, T, group="B", tokens=vs, rows=vs), "roles": {}, "started": [], "done": vs,
                       "tokens": [[n, 4, T] for n in vs], "last": {"tx": "0xt", "block": "0xb1"}}, f)  # fmt: skip
        U = {n: E.UA(name=n, kind=E.MLDSA65, seed=bytes(32), ua=b"\1" * 32) for n in ("alice", "bob", "aud", "carol")}
        E.FAILS.clear()
        try:
            P.LAST[0] = None
            go = lambda: P.pool(types.SimpleNamespace(ml_pk=lambda *a: b""), None, T, None, U, None, None, None, None)  # noqa: E731
            go()
            assert calls == [] and not E.FAILS, (calls, E.FAILS)
            go()  # the state a resumed run saves holds the same identity and last transaction
            with open(P.STATE[0]) as f:
                text = f.read()
            for k, v in (("id", "0x2"), ("hash", "0x9f"), ("code", b"\2"), ("rel", {"4": {"L": 2}}), ("rel", {}),
                         ("tx", None), ("tx", {"blockHash": "0xb2"})):  # fmt: skip
                good, chain[k] = chain[k], v
                assert raises_exit(go, "RUN_STATE"), (k, v)
                chain[k] = good
            P.ONLY[0] = vs[:1]
            assert raises_exit(go, "RUN_STATE s.json: rows"), "other planned rows"
            P.ONLY[0] = None
            for k in ("id", "last"):
                with open(P.STATE[0], "w") as f:
                    json.dump({x: y for x, y in json.loads(text).items() if x != k}, f)
                assert raises_exit(go, "RUN_STATE"), k
            with open(P.STATE[0], "w") as f:
                f.write("{}")
            assert raises_exit(go, "RUN_STATE") and calls == [], "an empty state is no fresh run"
        finally:
            P.STATE[0], P.GROUP[0], P.FAC[0], P.ONLY[0], P.LAST[0] = None, g0, None, None, last0
            E.rpc, E.call, P.require_release, E.code_bytes = rpc0, call0, rel0, cb0
            P.OFF.clear()
            P.SCOPED.clear()
            P.WRAPPED.clear()
            E.FAILS.clear()
            for n in names:
                setattr(P, n, old[n])


def a_refusal_row_names_its_arguments():
    """R2-9: the stage's `PoolWithdrawForm(1)` is that form's refusal; another form, no form or a word more is none."""
    rpc0, tok0, errs0 = E.rpc, P.TOK, dict(P.ERRS)
    P.ERRS["PoolWithdrawForm"] = "PoolWithdrawForm(uint8)"
    P.TOK = types.SimpleNamespace(f=lambda n: {"inputs": [{"type": "uint256"}]}, sig=lambda f: "e(uint256)")
    x = P.Rows.__new__(P.Rows)
    x.sd, x.t = types.SimpleNamespace(addr=T), T
    sel = E.sel("PoolWithdrawForm(uint8)").hex()
    try:
        for d, ok in ((f"{1:064x}", True), (f"{2:064x}", False), ("", False), (f"{1:064x}" + "00" * 32, False)):

            def rpc(m, p=()):
                raise RuntimeError(f'eth_call: {{"code": 3, "data": "0x{sel}{d}"}}')  # noqa: B023

            E.rpc = rpc
            E.FAILS.clear()
            x.refusal({"k": 0, "entry": "e", "refusal": "PoolWithdrawForm(1)"})
            assert (not E.FAILS) is ok, (d, E.FAILS)
        for t in ("PoolWithdrawForm()", "PoolWithdrawForm(1,2)", "Unknown(1)"):
            assert raises(lambda: P.named(t), "not the arguments of"), t  # noqa: B023
    finally:
        E.rpc, P.TOK = rpc0, tok0
        P.ERRS.clear()
        P.ERRS.update(errs0)
        E.FAILS.clear()


def precompile_calls_take_the_chains_cap():
    """R2-8: group P's calls offer the registry's txGasCap() and go through the relay above the calldata floor of that cap
    (15,000 + 64 a byte), not of 2^24."""
    rpc0, call0, pr0, g0, sent = E.rpc, E.call, P.precompile_rows, P.GROUP[0], []
    fac0, abi0, tok0 = P.FAC[0], P.Abi, P.TOK
    E.rpc = lambda m, p=(): sent.append(p) or "0x" + f"{1:064x}"
    at = lambda cap: (cap - 15_000) // 64  # the longest frame whose floor fits  # noqa: E731
    try:
        for cap in (10_000_000, 1 << 24, 1 << 25):
            for n, direct in ((at(cap), True), (at(cap) + 1, False)):
                sent.clear()
                assert P._pcall(bytes(n), "w", 1, cap)
                assert sent[0][0]["gas"] == hex(cap), (cap, sent[0][0]["gas"])
                assert (sent[0][0]["to"] == E.PQZ, len(sent[0]) == 2) == (direct, direct), (cap, n)
        got = []
        P.precompile_rows, P.GROUP[0], P.FAC[0], P.Abi = got.append, "P", T, lambda *a: None
        E.call = lambda to, d, frm=None: hex(1 << 25) if (to, d) == (T, E.sel("txGasCap()")) else 1 / 0
        U = {n: types.SimpleNamespace(seed=b"") for n in ("alice", "bob", "aud", "carol")}
        P.pool(types.SimpleNamespace(ml_pk=lambda *a: b""), None, T, None, U, None, None, None, None)
        assert got == [1 << 25], got
    finally:
        E.rpc, E.call, P.precompile_rows, P.GROUP[0], P.FAC[0], P.Abi = rpc0, call0, pr0, g0, fac0, abi0
        P.TOK = tok0
        E.FAILS.clear()


def negatives_compare_revert_data():
    """R1-9: every driver's negative reads the node's revert data alone: the wanted error's whole data, or any arguments
    behind a bare selector; another field, the wanted bytes elsewhere in the answer, a transport error are no refusal."""
    sel = E.sel("PqzVerdictMismatch(uint8)").hex()
    full = "0x" + E.named_error(("PqzVerdictMismatch(uint8)", 2))
    data = lambda h: f'eth_call: {{"code": -32015, "data": "Reverted 0x{h}"}}'  # noqa: E731
    cases = (
        (data(full[2:]), full, True),
        (data(full[2:]), "0x" + sel, True),
        (data(f"{sel}{4:064x}"), full, False),
        (data("08c379a0" + full[2:]), full, False),
        (data("08c379a0" + full[2:]), "0x" + sel, False),
        (f'eth_call: {{"code": -32000, "message": "{full} gas limit"}}', full, False),
        (f"eth_call: timed out {full}", "0x" + sel, False),
        (None, full, False),
    )
    import pq as Q  # noqa: E402

    q_neg = Q.neg  # its own, before mldsa_on.py replaces it
    import mldsa_on as M  # noqa: E402

    rpc0, q0, rec0, args0 = E.rpc, Q._rpc0, len(Q.REC), getattr(M, "ARGS", None)
    M.ARGS = types.SimpleNamespace(set="s")
    try:
        for msg, want, ok in cases:

            def rpc(*_a):
                if msg is None:  # noqa: B023
                    return "0x"
                raise RuntimeError(msg)  # noqa: B023

            E.rpc = Q._rpc0 = rpc
            for f in (E_NEG, q_neg, M.neg):
                E.FAILS.clear()
                f(T, T, b"\0" * 4, want, "w")
                assert (not E.FAILS) is ok, (f.__module__, msg, want, E.FAILS)
        # the verdict under the PQZL id is refused on its field 2, proofSystemId, and no other
        assert Z.classify(data(full[2:]), Z.ERR["PqzVerdictMismatch"])[0]
        assert not Z.classify(data(f"{sel}{4:064x}"), Z.ERR["PqzVerdictMismatch"])[0]
    finally:
        E.rpc, Q._rpc0, M.ARGS = rpc0, q0, args0
        del Q.REC[rec0:]
        E.FAILS.clear()


def raises_exit(f, want):
    try:
        f()
    except SystemExit as e:
        return want in str(e)
    return False


for t in (
    rows_run_in_the_stages_order,
    resume_replays_what_did_not_pass,
    step1_witness_pays_the_fee,
    a_nodes_statement_is_never_used,
    named_refusals_only,
    gas_split_from_the_trace,
    a_reused_release_is_this_build,
    a_finished_group_resumes_to_success,
    a_refusal_row_names_its_arguments,
    precompile_calls_take_the_chains_cap,
    negatives_compare_revert_data,
):
    if sys.argv[1:] and t.__name__ not in sys.argv[1:]:
        continue
    t()
    print("ok", t.__name__)
print("test_pool_e2e: ok")
