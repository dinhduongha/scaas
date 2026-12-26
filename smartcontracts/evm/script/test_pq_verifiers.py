#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Offline checks of pq_verifiers.py, the chain step as a sender (fndsa-precompile FP-9, FP-13), against a counting RPC
stub (no chain; the forge artifacts of out/ are read, so build src first):
  python3 -I script/test_pq_verifiers.py [case ...]      (from smartcontracts/evm; default every case)
The sender's address against DeployBase's and its test-chain list against `_isTestChain` are compared in
test/ua/UADeploy.t.sol (forge test --ffi). The cases that pinned the moved probe, candidates and cap check are in
legacy/fndsa-precompile/u4/script/, the differential and Draft probes' cases in legacy/fndsa-precompile/script/."""

import contextlib
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pq_verifiers as P  # noqa: E402

E = P.E
KEY = 1
B0 = "0x" + "b0" * 32
HASH = "0x" + "11" * 32
TESTNET = next(
    r for r in json.load(open(os.path.join(HERE, "..", "chain-uids.json")))["chains"] if r["chainId"] == 22779
)
SELFTEST = "0x" + json.load(open(os.path.join(E.K.VEC_DIR, "selftest.json")))["hash"]
TRANSPORT = {"error": {"message": "no answer (URLError)", "transport": True}}


def rlp_list(b):
    """The items of a top-level RLP list (enough for a legacy transaction)."""

    def item(i):
        p = b[i]
        if p < 0x80:
            return b[i : i + 1], i + 1
        if p < 0xB8:
            return b[i + 1 : i + 1 + p - 0x80], i + 1 + p - 0x80
        if p < 0xC0:
            n = int.from_bytes(b[i + 1 : i + 1 + p - 0xB7], "big")
            s = i + 1 + p - 0xB7
            return b[s : s + n], s + n
        raise ValueError("nested list")

    p = b[0]
    i = 1 if p < 0xF8 else 1 + p - 0xF7
    out = []
    while i < len(b):
        x, i = item(i)
        out.append(x)
    return out


class Chain:
    """`answers`: per address, apart from its code (KP-21), `f(input bytes, gas) -> a JSON-RPC answer` for its eth_calls."""

    def __init__(self, chain_id=31337, block0=B0, ts=1000, code=(), revert=(), pqz=False, answers=None):
        self.chain_id, self.block0, self.ts, self.pqz = chain_id, block0, ts, pqz
        self.codes = {a.lower(): "0x60" for a in code}
        self.revert = {a.lower() for a in revert}
        self.answers = {a.lower(): f for a, f in (answers or {}).items()}
        self.mined = set()


class Node:
    def __init__(self, chain, fail_after=None, fail=(), hash_at=HASH):
        self.c, self.fail_after, self.fail, self.hash_at, self.calls = chain, fail_after, set(fail), hash_at, []

    def __call__(self, method, params):
        self.calls.append((method, params))
        if self.fail_after is not None and len(self.calls) > self.fail_after or method in self.fail:
            return TRANSPORT
        c = self.c
        if method == "eth_blockNumber":
            return {"result": hex(100)}
        if method == "eth_chainId":
            return {"result": hex(c.chain_id)}
        if method == "eth_getBlockByNumber":
            if params[0] == "0x0":
                return {"result": {"hash": c.block0, "number": "0x0", "timestamp": "0x0"}}
            h = {"number": hex(100), "hash": self.hash_at, "timestamp": hex(c.ts), "gasLimit": hex(200_000_000)}
            return {"result": dict(h, baseFeePerGas="0x7")}
        if method == "eth_getCode":
            return {"result": c.codes.get(params[0].lower(), "0x")}
        if method == "eth_call":
            data = bytes.fromhex(params[0]["data"][2:])
            # as Nethermind: a call whose gas is below its input's EIP-7623 floor is refused, not run (the copy's
            # answer to a top-level call of a precompile under the probe gas, pq-kind-path Task 19)
            floor = 21_000 + 10 * sum(1 if b == 0 else 4 for b in data)
            if "gas" in params[0] and int(params[0]["gas"], 16) < floor:
                return {"error": {"code": -32000, "message": f"err: gas below floor data cost: want {floor}"}}
            if "to" not in params[0]:  # a reading (read_init): STATICCALL of `at` under its gas, 0x00 || its answer
                assert data[: P.READ_STUB_LEN] == P.read_init(
                    "0x" + data[16:36].hex(), int.from_bytes(data[37:41]), b""
                )
                at, gas, inp = "0x" + data[16:36].hex(), hex(int.from_bytes(data[37:41])), data[P.READ_STUB_LEN :]
                a = c.answers[at](inp, gas) if at in c.answers else {"result": "0x" + "00" * 31 + "01"}
                return {"result": "0x00" + a["result"][2:]} if "result" in a else a
            to = params[0]["to"].lower()
            if to == E.CREATE2_DEPLOYER:
                at = E.create2_address(to, data[:32], data[32:])
                if at in c.revert:
                    return {"error": {"code": 3, "message": "execution reverted"}}
                return {"result": at}
            if to == E.PQZ.lower():
                return {"result": SELFTEST if c.pqz else "0x"}
            if to in c.answers:
                return c.answers[to](data, params[0].get("gas"))
            return {"result": "0x" + "00" * 31 + "01"}
        if method == "eth_getTransactionCount":
            return {"result": "0x0"}
        if method == "eth_estimateGas":
            return {"result": hex(1_000_000)}
        if method == "eth_sendRawTransaction":
            raw = bytes.fromhex(params[0][2:])
            h = "0x" + E.keccak256(raw).hex()
            if h not in c.mined:
                c.mined.add(h)
                data = rlp_list(raw)[5]
                c.codes[E.create2_address(E.CREATE2_DEPLOYER, data[:32], data[32:])] = "0x60"
            return {"result": h}
        if method == "eth_getTransactionReceipt":
            return {"result": {"status": "0x1", "blockNumber": "0x65", "gasUsed": "0x1"}}
        raise AssertionError(method)


def addr(j):
    return P.wrapper_address(j, P.own(j), P.CAPS[j])


def listing(kinds=range(5), activation=0):
    return {P.KINDS[j][1]: {"address": P.own(j), "activation": activation} for j in kinds}


def env(chain_id=31337, genesis=B0, own=None, **kw):
    p = {"chainId": chain_id, "genesisHash": genesis, "keepsOwnPrecompiles": True, "ownPrecompiles": own or listing()}
    return dict({"PQ_TEST_PROFILE_JSON": json.dumps(p)}, **kw)


def go(nodes, e, agree=False, pair=None):
    """(refusal text or None, sends per node, simulations per node). No `pair`: the first node's chain's (the step is
    always bound to a gated pair)."""
    pair = pair or (nodes[0].c.chain_id, nodes[0].c.block0)
    E.FAILS.clear()
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            P.run(nodes, KEY, agree, e, pair)
        err = None
    except SystemExit as x:
        err = str(x.code)
    sends = [sum(m == "eth_sendRawTransaction" for m, _ in n.calls) for n in nodes]
    sims = [
        sum(m == "eth_call" and p[0].get("to", "").lower() == E.CREATE2_DEPLOYER for m, p in n.calls) for n in nodes
    ]
    return err, sends, sims


def revert_refused_zero_sends():
    """One kind's simulation reverts, another's passes, the 0x0142 verifier still to create: PQ_PROBE_FAILED of that
    kind, zero sends; the positive control sends every creation."""
    n = Node(Chain(pqz=True, revert=[addr(1)]))
    err, sends, sims = go([n], env())
    assert err and "PQ_PROBE_FAILED mldsa65" in err and sends == [0] and sims == [5], (err, sends, sims)
    n = Node(Chain(pqz=True))
    err, sends, sims = go([n], env())
    assert err is None and sends == [6] and sims == [5], (err, sends, sims)


def no_send_when_code_present_before_activation_unlisted_or_off():
    """fndsa512 alone, each case on its own: code at its wrapper, the activation after the pinned block, unlisted, its
    flag off: no simulation and no send; the control (listed, active, no code) simulates and sends it."""
    one = listing([3])
    for what, chain, e in (
        ("code present", Chain(code=[addr(3)]), env(own=one)),
        ("before activation", Chain(ts=1000), env(own=listing([3], activation=1001))),
        ("unlisted", Chain(), env(own=listing([4]))),
        ("flag off", Chain(), env(own=one, FNDSA_PRECOMPILE="off")),
    ):
        if what == "unlisted":
            chain.codes[addr(4)] = "0x60"
        err, sends, sims = go([Node(chain)], e)
        assert err is None and sends == [0] and sims == [0], (what, err, sends, sims)
    err, sends, sims = go([Node(Chain(ts=1001))], env(own=listing([3], activation=1001)))
    assert err is None and sends == [1] and sims == [1], (err, sends, sims)


def read_failure_not_probe_failed():
    """A read no node completes (each fails on its simulations; or on every call) is PQ_READ_FAILED, never
    PQ_PROBE_FAILED, nothing sent."""
    for kw in ({"fail": ["eth_call"]}, {"fail_after": 0}):
        c = Chain(pqz=True)
        nodes = [Node(c, **kw), Node(c, **kw)]
        err, sends, _ = go(nodes, env())
        assert err and "PQ_READ_FAILED" in err and "PQ_PROBE_FAILED" not in err and sends == [0, 0], (kw, err, sends)


def failover_mid_read_restarts():
    """Node 1 fails after its identity (two calls, `on_pair`) and its read's first call: the whole read on node 2, from
    its pin, every block-bound call at its one pinned block hash; then the creations go out."""
    c = Chain()
    n1, n2 = Node(c, fail_after=3, hash_at="0x" + "22" * 32), Node(c)
    err, sends, sims = go([n1, n2], env())
    assert err is None and sims == [0, 5] and sends[1] == 5, (err, sends, sims)
    assert n2.calls[2] == ("eth_getBlockByNumber", ["latest", False]), n2.calls[2]
    end = next(i for i, (m, _) in enumerate(n2.calls) if m == "eth_estimateGas")
    tags = [p[-1] for m, p in n2.calls[:end] if m in ("eth_getCode", "eth_call", "eth_getTransactionCount")]
    assert tags and all(t == {"blockHash": HASH} for t in tags), tags
    assert n1.calls[2] == ("eth_getBlockByNumber", ["latest", False]), n1.calls[2]


def run_bound_to_gated_pair():
    """Review V-1 (KP-23, ARCH-POS-0015): bound to the gated (chain id, block 0), the step reads and sends on that pair
    only. Node 1 on the pair failing mid-read, node 2 on another test chain: FORK_GATE_CHAIN before any read past the
    identity, zero sends on either (unbound, the read restarted on node 2 and sent there); under --rpc-agree one node of
    three on another chain refuses alike. A node whose identity read fails is never sent to; the read and the sends go to
    the nodes on the pair (positive control)."""
    # review R2-E-8: no run without a gated pair (it sent to every node unchecked): refused, no call
    n = Node(Chain())
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            P.run([n], KEY, False, env())
        err = None
    except SystemExit as x:
        err = str(x.code)
    assert err and "FORK_GATE_CHAIN" in err and "no gated pair" in err and n.calls == [], (err, n.calls)
    other = Chain(chain_id=1337, block0="0x" + "cc" * 32)
    for agree, nodes in (
        (False, [Node(Chain(), fail_after=1), Node(other)]),
        (True, [Node(Chain()), Node(Chain()), Node(other)]),
    ):
        err, sends, sims = go(nodes, env(chain_id=1337, genesis=other.block0), agree, (31337, B0))
        assert err and "FORK_GATE_CHAIN" in err and sends == [0] * len(nodes) and sims == [0] * len(nodes), (err, sends)
    c = Chain()
    nodes = [Node(c, fail=["eth_chainId"]), Node(c)]
    err, sends, sims = go(nodes, env(), False, (31337, B0))
    assert err is None and sends == [0, 5] and sims == [0, 5], (err, sends, sims)

    class Turn(Node):
        """On the pair when identified, another chain id in the read: the read's own pair is checked too."""

        def __call__(self, method, params):
            if method == "eth_chainId":
                self.calls.append((method, params))
                return {"result": hex(31337 if len(self.calls) == 1 else 1337)}
            return super().__call__(method, params)

    err, sends, _ = go([Turn(Chain())], env(), False, (31337, B0))
    assert err and "FORK_GATE_CHAIN" in err and sends == [0], (err, sends)

    class Fork(Node):
        """On the pair when identified; another block 0 in the read (review R1-E-7)."""

        def __call__(self, method, params):
            if (
                method == "eth_getBlockByNumber"
                and params[0] == "0x0"
                and any(m == "eth_blockNumber" for m, _ in self.calls)
            ):
                self.calls.append((method, params))
                return {"result": {"hash": "0x" + "cc" * 32, "number": "0x0", "timestamp": "0x0"}}
            return super().__call__(method, params)

    # review R1-E-7: under --rpc-agree a minority node whose block 0 changes in the pinned read refuses the run by name,
    # outside the vote, zero sends (it was outvoted and still got the signed creation)
    c = Chain()
    err, sends, _ = go([Node(c), Node(c), Fork(c)], env(), True, (31337, B0))
    assert err and "FORK_GATE_CHAIN" in err and sends == [0, 0, 0], (err, sends)

    class Flaky(Node):
        """Fails its first chain id read only: unidentified, it is not on the pair."""

        def __call__(self, method, params):
            if method == "eth_chainId" and not self.calls:
                self.calls.append((method, params))
                return TRANSPORT
            return super().__call__(method, params)

    # review R1-2: under --rpc-agree the sends go to the nodes on the pair only, never the whole list
    err, sends, _ = go([Node(c), Node(c), Flaky(c)], env(), True, (31337, B0))
    assert err is None and sends == [5, 5, 0], (err, sends)


class Turn(Node):
    """A node whose chain id and block-0 read answer, per phase of the step, "ok" (the gated pair's), "other" (chain 1337
    / block 0 cc..) or "err" (no answer): `plan` = {phase: (id, block 0)}, a phase left out all "ok". The phase is the
    chain's, moved by any node: `identity` (on_pair) until a read pins its block, `read` until the first send's gas
    estimate, then `send` (the re-identification right before each send)."""

    def __init__(self, chain, plan=None):
        super().__init__(chain)
        self.plan = plan or {}

    def __call__(self, method, params):
        c = self.c
        if c.phase == "identity" and (
            method == "eth_blockNumber" or (method == "eth_getBlockByNumber" and params[0] != "0x0")
        ):
            c.phase = "read"
        if method == "eth_estimateGas" and "to" in params[0]:
            c.phase = "send"
        ident, b0 = self.plan.get(c.phase, ("ok", "ok"))
        what = (
            ident
            if method == "eth_chainId"
            else b0
            if method == "eth_getBlockByNumber" and params[0] == "0x0"
            else None
        )
        if what in ("other", "err"):
            self.calls.append((method, params))
            if what == "err":
                return TRANSPORT
            if method == "eth_chainId":
                return {"result": hex(1337)}
            return {"result": {"hash": "0x" + "cc" * 32, "number": "0x0", "timestamp": "0x0"}}
        return super().__call__(method, params)


def reidentified_before_every_send():
    """Review R2-E-8, the class (KP-23, KP-25, ARCH-POS-0015): a node that leaves the gated pair at any point of the step,
    or whose identity read fails, never receives a signed creation. Every order (another chain id then an error, another
    block 0 then an error, an error then another id or block 0, a change or an error only at the send, a change then an
    error at the identity) in every position (the minority and the majority under --rpc-agree, the first node in
    failover, failover alone): the refusal's name, and zero sends to the node `X` in every case (zero everywhere on a
    refusal). A node off the pair refuses the step (FORK_GATE_CHAIN); one unverified right before a send is left out."""
    X = "X"
    positions = {
        "minority": (True, ["N", "N", X]),
        "majority": (True, ["N", X, X]),
        "failover first": (False, [X, "N"]),
        "failover alone": (False, [X]),
    }
    FGC, RF = "FORK_GATE_CHAIN", "PQ_READ_FAILED"
    table = (  # order, plan, per position (minority, majority, failover first, failover alone): refusal or sends
        ("id then error", {"read": ("other", "err"), "send": ("other", "err")}, (FGC, FGC, FGC, FGC)),
        ("block 0 then error", {"read": ("ok", "other"), "send": ("ok", "err")}, (FGC, FGC, FGC, FGC)),
        ("error then id", {"read": ("ok", "err"), "send": ("other", "ok")}, (FGC, RF, FGC, RF)),
        ("error then block 0", {"read": ("ok", "err"), "send": ("ok", "other")}, (FGC, RF, FGC, RF)),
        ("id at the send", {"send": ("other", "ok")}, (FGC, FGC, FGC, FGC)),
        ("error at the send", {"send": ("err", "ok")}, ([5, 5, 0], [5, 0, 0], [0, 5], RF)),
        ("id then error at identity", {p: ("other", "err") for p in ("identity", "read", "send")}, (FGC,) * 4),
    )
    for order, plan, want in table:
        for (where, (agree, shape)), w in zip(positions.items(), want):
            c = Chain()
            c.phase = "identity"
            nodes = [Turn(c, plan if k == X else None) for k in shape]
            err, sends, _ = go(nodes, env(), agree, (31337, B0))
            case = (order, where, err, sends)
            assert all(n == 0 for n, k in zip(sends, shape) if k == X), case  # never to X
            if isinstance(w, list):
                assert err is None and sends == w, case
            else:
                assert err and w in err and sends == [0] * len(shape), case
    assert len(table) * len(positions) == 28
    # the one send site: pq_verifiers.py sends a signed transaction in `send` alone, after the re-identification
    src = open(os.path.join(HERE, "pq_verifiers.py")).read()
    method = '"eth_send' + 'RawTransaction"'  # split: no send site of this file for test_send_sites' scan
    assert src.count(method) == 1, "pq_verifiers.py: one send site"
    assert f"for n in FG.recipients(nodes, *pair, say=" in src and f"took.append(n({method}, [raw]))" in src, (
        "the send not re-identified"
    )


class Late(Node):
    """A node on the gated pair until the chain mined a creation (another node's send), then on block 0 `other`."""

    def __call__(self, method, params):
        if method == "eth_getBlockByNumber" and params[0] == "0x0" and self.c.mined:
            self.calls.append((method, params))
            return {"result": {"hash": "0x" + "cc" * 32, "number": "0x0", "timestamp": "0x0"}}
        return super().__call__(method, params)


class Unread(Turn):
    """Turn's node whose identity read fails at the send; its receipt reads `status`, its code reads none (it never
    sees a creation it was not sent)."""

    def __init__(self, chain, status):
        super().__init__(chain, {"send": ("err", "ok")})
        self.status = status

    def __call__(self, method, params):
        if method == "eth_getTransactionReceipt":
            self.calls.append((method, params))
            return {"result": {"status": self.status, "blockNumber": "0x65", "gasUsed": "0x1"}}
        if method == "eth_getCode":
            self.calls.append((method, params))
            return {"result": "0x"}
        return super().__call__(method, params)


def each_recipient_identified_before_its_send():
    """Review R3-E-10 (KP-23; owner ruling 2026-12-22): each recipient is identified right before its own send, not once
    for the list: a node that leaves the pair while an earlier node takes the creation gets no send (FORK_GATE_CHAIN),
    in failover and under --rpc-agree. Review R3-2: the receipt and code reads after a send ask only the nodes sent to
    (a node left out answering status 0 does not fail a creation the others mined). Review R3-5: each node left out is
    said."""
    for agree, shape in ((False, "NL"), (True, "NNL")):
        c = Chain()
        nodes = [Late(c) if k == "L" else Node(c) for k in shape]
        err, sends, _ = go(nodes, env(), agree, (31337, B0))
        assert err and "FORK_GATE_CHAIN" in err and "right before its send" in err and sends[-1] == 0, (err, sends)
        assert sends[0] == 1, sends  # the node before it took the first creation (on the pair when sent)
    for agree, shape in ((False, "XN"), (True, "XNN")):
        c = Chain()
        c.phase = "identity"
        nodes = [Unread(c, "0x0") if k == "X" else Turn(c) for k in shape]
        err, sends, _ = go(nodes, env(), agree, (31337, B0))
        reads = [sum(m == "eth_getTransactionReceipt" for m, _ in n.calls) for n in nodes]
        assert err is None and sends[0] == 0 and min(sends[1:]) == 5 and reads[0] == 0, (agree, err, sends, reads)
    c = Chain()
    nodes = [Unread(c, "0x1"), Node(c)]
    c.phase = "identity"
    lines = io.StringIO()
    held = P.say
    P.say = lambda m: lines.write(m + "\n")
    try:
        go(nodes, env(), False, (31337, B0))
    finally:
        P.say = held
    assert lines.getvalue().count("node 1 left out of the send: its identity read failed") == 5, lines.getvalue()
    c = Chain()
    lines = io.StringIO()
    P.say = lambda m: lines.write(m + "\n")
    try:
        go([Node(c, fail=("eth_chainId",)), Node(c)], env(), False, (31337, B0))
    finally:
        P.say = held
    assert "node 1 left out: its identity read failed" in lines.getvalue(), lines.getvalue()


def majority_compares_at_one_block_hash():
    """--rpc-agree: every node reads at the block number a strict majority reaches, and the complete answers, the block
    hash included, need a strict majority: one node on another hash is outvoted; two of three on other hashes: no
    agreement, PQ_READ_FAILED, nothing sent."""
    c = Chain()
    nodes = [Node(c), Node(c), Node(c, hash_at="0x" + "33" * 32)]
    err, sends, _ = go(nodes, env(), agree=True)
    assert err is None and sends == [5, 5, 5], (err, sends)
    pins = [next(p for m, p in n.calls if m == "eth_getBlockByNumber" and p[0] != "0x0") for n in nodes]
    assert pins == [[hex(100), False]] * 3, pins
    c = Chain()
    nodes = [Node(c), Node(c, hash_at="0x" + "33" * 32), Node(c, hash_at="0x" + "44" * 32)]
    err, sends, _ = go(nodes, env(), agree=True)
    assert err and "PQ_READ_FAILED" in err and sends == [0, 0, 0], (err, sends)


def same_signed_bytes_to_every_node():
    """Each creation is signed once: every node gets the same raw bytes, in the same order."""
    c = Chain(pqz=True)
    nodes = [Node(c), Node(c), Node(c)]
    err, sends, _ = go(nodes, env())
    raws = [[p[0] for m, p in n.calls if m == "eth_sendRawTransaction"] for n in nodes]
    assert err is None and sends == [6, 6, 6] and raws[0] == raws[1] == raws[2] and len(set(raws[0])) == 6, err


def sender_runtime_profile_confined():
    """R2-1: a profile listing the five as active, each case on its own: keyed to another block-zero hash; keyed to a
    chain chain-uids.json lists (its content against the row); keyed to an unlisted chain id outside the test list: no
    wrapper simulation and no send. The control, the same content keyed to a test chain id, simulates and sends every
    creation."""
    tn = TESTNET["genesisHash"]
    listed = Chain(chain_id=22779, block0=tn, ts=1000, code=[addr(0), addr(1), addr(2)])  # the row's three active kinds
    for what, chain, e in (
        ("another block 0", Chain(), env(genesis="0x" + "b1" * 32)),
        ("a listed chain", listed, env(chain_id=22779, genesis=tn)),
        ("not a test chain", Chain(chain_id=4_242_424_242), env(chain_id=4_242_424_242)),
    ):
        err, sends, sims = go([Node(chain)], e)
        assert err is None and sends == [0] and sims == [0], (what, err, sends, sims)
    err, sends, sims = go([Node(Chain())], env())
    assert err is None and sends == [5] and sims == [5], (err, sends, sims)


def kinds_only_five_no_0142():
    """FP-11: mldsaalt.sh's sender (PQ_VERIFIERS=kinds) covers the five kinds and leaves the 0x0142 verifier to the main
    deploy."""
    err, sends, sims = go([Node(Chain(pqz=True))], env(PQ_VERIFIERS="kinds"))
    assert err is None and sends == [5] and sims == [5], (err, sends, sims)


def importer_keeps_its_rpc():
    """R1-3: e2e.py's run calls `run` beside its own RPC wrapper (pq.py's, pqzpool.py's recorder): the wrapper is back
    after it, refused runs included, and records the next call."""
    seen, rpc0 = [], E.rpc
    mine = E.rpc = lambda method, params=(): seen.append(method) or "0x1"
    try:
        for chain in (Chain(), Chain(revert=[addr(1)])):
            go([Node(chain)], env(PQ_VERIFIERS="kinds"))
            assert E.rpc is mine and seen == [], seen
        E.call(addr(0), b"")
        assert seen == ["eth_call"], seen
    finally:
        E.rpc = rpc0


def no_probe_of_its_own():
    """FP-9, FP-16: no probe rows run, no candidate list, no cap check, no verify-only or Draft code."""
    for name in ("candidates", "held_call", "verify_only", "differential", "draft_allowed", "chain_draft", "edge_rows"):
        assert not hasattr(P, name), name


def cli_alone_gated():
    """KP-23, review V-6: the command line always passes the live fork gate before its first read that may lead to a
    send; no argument skips it (`--fork-gate-passed`, once deploy.sh's, is gone: a slope of 200 with it is refused).
    Five wrappers pending (a listing profile): a slope of 200 is refused FORK_NO_EIP8037 with zero sends and no
    chain-step read. Alone, the chain from its first node, the probe built into FOUNDRY_OUT; with `--chain` / `--block0`
    (deploy.sh, review V-1) the gate on that pair, nothing built, and another pair is FORK_GATE_CHAIN. A passing chain
    goes on to the chain step and sends the five."""
    import test_fork_live_gate as TG  # noqa: PLC0415  (its stub; it imports this module)

    class Sender(TG.GateNode):
        """The gate's stub, whose estimates of a transaction (a `to`: the chain step's sends) the counting stub answers."""

        def __call__(self, method, params):
            if method == "eth_estimateGas" and "to" in params[0]:
                return Node.__call__(self, method, params)
            return super().__call__(method, params)

    keys = ("FOUNDRY_OUT", "PRIVATE_KEY", "PQ_VERIFIERS", "PQ_TEST_PROFILE_JSON")
    held = (P.F.http_node, P.FG.build_probe, *(os.environ.get(k) for k in keys), E.OUT_DIR)  # main() moves OUT_DIR
    built = []
    P.FG.build_probe = built.append
    for src in ("MlDsa.sol", "FnDsa.sol"):  # the wrappers' artifacts beside the stand-in probe (FOUNDRY_OUT is both)
        if not os.path.exists(os.path.join(TG.OUT, src)):
            os.symlink(os.path.abspath(os.path.join(E.EVM, E.OUT_DIR, src)), os.path.join(TG.OUT, src))
    os.environ.update(FOUNDRY_OUT=TG.OUT, PRIVATE_KEY="0x01", PQ_VERIFIERS="kinds", **env())
    gate_calls = lambda n: [m for m, p in n.calls if m == "eth_estimateGas" or (m == "eth_call" and "to" not in p[0])]  # noqa: E731
    pair = ["--chain", "31337", "--block0", B0]
    try:
        for per_byte, extra, want, build in (
            (200, [], "FORK_NO_EIP8037", 1),
            (200, ["--fork-gate-passed"], "FORK_NO_EIP8037", 1),
            (200, pair, "FORK_NO_EIP8037", 0),
            (1530, ["--chain", "1", "--block0", B0], "FORK_GATE_CHAIN", 0),
            (1530, [], None, 1),
            (1530, pair, None, 0),
        ):
            n = Sender(per_byte=per_byte)
            P.F.http_node = lambda url, n=n: n
            E.FAILS.clear()
            built.clear()
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    P.main(["http://stub"] + extra)
                err = None
            except SystemExit as x:
                err = str(x.code)
            sent = len([m for m, _ in n.calls if m == "eth_sendRawTransaction"])
            if want:
                assert err and want in err and "pq-verifiers FAIL" in err and sent == 0, (extra, err, sent)
                assert not [m for m, _ in n.calls if m == "eth_getTransactionCount"], (
                    "a chain-step read before the gate"
                )
            else:
                assert err is None and sent == 5, (extra, err, sent)
            assert bool(gate_calls(n)) == (want != "FORK_GATE_CHAIN"), (extra, gate_calls(n))
            assert built == [TG.OUT] * build, (extra, built)
        # review R1-3: a trailing --chain or --block0 without its value is refused, no call (it read as absent and the
        # run gated on the first node's chain)
        # R2-A-10: a repeated --chain or --block0 refused (the first pair ran); R2-2: a flag taken as the value, a chain id
        # not decimal, a block 0 not 0x and 64 hex digits refused by name (deploy_sh ended in a bare ValueError); zero calls
        for fn in (P.main, P.deploy_sh):
            for extra, want in (
                (["--chain"], "needs a value"),
                (pair[:3], "needs a value"),
                (pair + ["--chain"], "--chain given twice"),
                (pair + ["--block0"], "--block0 given twice"),
                (pair + ["--chain", "1"], "--chain given twice"),
                (["--chain", "--block0", B0], "--chain needs a value"),
                (["--chain", "0x7a69", "--block0", B0], "a decimal chain id"),
                (["--chain", "31337", "--block0", B0[:-2]], "0x and 64 hex digits"),
                (["--chain", "31337", "--block0", "b0" * 32], "0x and 64 hex digits"),
            ):
                n = Sender()
                P.F.http_node = lambda url, n=n: n
                try:
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        fn(["http://stub"] + extra)
                    err = None
                except SystemExit as x:
                    err = str(x.code)
                assert err and want in err and n.calls == [], (fn.__name__, extra, err)
        # review R1-A-9: one gate per deploy. The command line on the pair: one probe and two estimates; deploy.sh's
        # chain step (`deploy_sh`, after deploy.sh's own gate on that pair): none, bound to the pair (another refused)
        probes = lambda n: (  # noqa: E731
            len([m for m, p in n.calls if m == "eth_call" and "to" not in p[0]]),
            len([m for m, p in n.calls if m == "eth_estimateGas" and "to" not in p[0]]),
        )
        for run, extra, want, gate in (
            (P.main, pair, None, (1, 2)),
            (P.deploy_sh, pair, None, (0, 0)),
            (P.deploy_sh, ["--chain", "1", "--block0", B0], "FORK_GATE_CHAIN", (0, 0)),
            (P.deploy_sh, [], "needs the gated", (0, 0)),
        ):
            n = Sender()
            P.F.http_node = lambda url, n=n: n
            E.FAILS.clear()
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    run(["http://stub"] + extra)
                err = None
            except SystemExit as x:
                err = str(x.code)
            sent = len([m for m, _ in n.calls if m == "eth_sendRawTransaction"])
            assert (err is None) == (want is None) and (want or "") in (err or ""), (run.__name__, extra, err)
            assert sent == (5 if want is None else 0) and probes(n) == gate, (run.__name__, extra, sent, probes(n))
        # deploy.sh evm: its gate on the pair once, then the chain step through `deploy_sh` on the same pair, never the
        # command line (which would gate a second time)
        sh = open(os.path.join(HERE, "..", "..", "scripts", "deploy.sh")).read()
        evm = 'script/fork_live_gate.py "${TX_CAP_NODES:-$NET}"'  # the evm arm's (the hedera arm gates its own)
        gate_at, step_at = sh.index(evm), sh.index('P.deploy_sh(sys.argv[1:])\' "${TX_CAP_NODES:-$NET}"')
        assert sh.count(evm) == 1 and gate_at < step_at, "deploy.sh: one gate, before the step"
        assert 'script/pq_verifiers.py "' not in sh, "deploy.sh runs the chain step's command line (a second gate)"
        assert '--chain "$C" --block0 "$G0" 2>>"$DL"' in sh[step_at:], "deploy.sh: the step not on the gated pair"
    finally:
        P.F.http_node, P.FG.build_probe, E.OUT_DIR = held[0], held[1], held[-1]
        for k, v in zip(keys, held[2:-1]):
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def step_callers_pinned():
    """Review R2-1 (KP-23): the gate-less ways into the chain step (`deploy_sh`, `run`, `_run`, `send`) are called by the
    two gated entries alone: deploy.sh evm (`deploy_sh`, after its own gate) and e2e.py's `run` (`run`, after its own
    gate). A new importer calling one turns this red. Tests, legacy/ and runs/ are not entries."""
    import re  # noqa: PLC0415
    import subprocess  # noqa: PLC0415

    root = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
    files = subprocess.run(
        ["git", "ls-files", "*.py", "*.sh"], cwd=root, capture_output=True, text=True, check=True
    ).stdout.split()
    got = set()
    for f in files:
        if "/legacy/" in f or f.startswith("runs/") or "/runs/" in f or os.path.basename(f).startswith("test_"):
            continue
        src = open(os.path.join(root, f), errors="replace").read()
        for alias in set(re.findall(r"import pq_verifiers as (\w+)", src)):
            for fn in re.findall(rf"\b{alias}\.(deploy_sh|run|_run|send)\(", src):
                got.add((f, fn))
    want = {("smartcontracts/scripts/deploy.sh", "deploy_sh"), ("smartcontracts/evm/script/pqz/e2e.py", "run")}
    assert got == want, got


# ------------------------------------------------------------------ spec 2026-12-21-pq-kind-path KP-2 to KP-7, KP-21, KP-22

EDGE = json.load(open(os.path.join(HERE, "..", "..", "vectors", "ua", "pq_precompile_edge.json")))["rows"]
SOFT = {"mldsa44": "cache", "mldsa65": "cache", "mldsa87": "cache", "fndsa512": "solidity", "fndsa1024": "solidity"}
DECL = "0x" + "00" * 17 + "0b0b65"  # mldsa65's declared address, not 0x…5caa
DECLF = "0x" + "00" * 17 + "0b0f51"  # fndsa512's
DRAFT = "0x" + "00" * 19 + "12"  # a Draft EIP's number (owner ruling 1: passes the profile check)
WORD = lambda w: {"result": "0x" + f"{w:064x}"}  # noqa: E731
REVERTED = {"error": {"code": 3, "message": "execution reverted"}}


def paths(**decl):
    """The five kinds on their software paths, `decl` (kind = address) on `precompile`."""
    p = {k: {"path": v} for k, v in SOFT.items()}
    for k, a in decl.items():
        p[k] = {"path": "precompile", "address": a, "source": "the test chain's spec"}
    return p


def penv(pq, chain_id=31337, genesis=B0, **kw):
    """A run-time profile declaring `pq` (its text when a str, as written)."""
    head = json.dumps({"chainId": chain_id, "genesisHash": genesis})[:-1]
    body = pq if isinstance(pq, str) else json.dumps(pq)
    return dict({"PQ_TEST_PROFILE_JSON": f'{head}, "pqPaths": {body}}}'}, **kw)


def rows(name, expect=None):
    return [r for r in EDGE if r["kind"] == name and (expect is None or r["expect"] == expect)]


def inp(r):
    return bytes.fromhex(r["input"][2:])


def standin(j, lax=(), wrong=None, gas=None):
    """A precompile of kind j answering as a sound one: the word 1 on the probe's valid row and the kind's 1 rows, the
    word 0 on anything else; `lax`: inputs answered 1 anyway; `wrong`: {input: answer} overriding. Each call's gas is
    recorded in `gas` (a list) when given."""
    valid, _ = P.probe_rows(j)
    ones = {valid} | {inp(r) for r in rows(P.KINDS[j][1], 1)}

    def answer(data, g):
        if gas is not None:
            gas.append(g)
        if wrong and data in wrong:
            return wrong[data]
        return WORD(int(data in ones or data in lax))

    return answer


def daddr(j, a):
    return P.wrapper_address(j, a, P.CAPS[j])


def target(p):
    """An eth_call's address: its `to`, or the address a reading's init code calls (pq_verifiers.read_init)."""
    return p[0]["to"].lower() if "to" in p[0] else "0x" + p[0]["data"][2 + 32 : 2 + 72]


def call_input(p):
    """An eth_call's input to its target: its data, or what follows a reading's init code."""
    return bytes.fromhex(p[0]["data"][2:])[0 if "to" in p[0] else P.READ_STUB_LEN :]


def touched(n, a):
    """The calls of node `n` that read or call address `a` (a reading's STATICCALL counted as a call of `a`)."""
    a = a.lower()
    return [
        (m, p) for m, p in n.calls if (m == "eth_getCode" and p[0].lower() == a) or (m == "eth_call" and target(p) == a)
    ]


def declared_one_wrapper_siblings_untouched():
    """KP-3, KP-5, KP-6, KP-22: mldsa65 declared precompile at a non-5caa address, the rest software: one wrapper sent,
    at the CREATE2 address from the declared address, its creation sent byte for byte as simulated; the declared
    address read for code once and every mldsa65 edge row called there under the kind's probe gas; no 0x…5caa address
    and no sibling's wrapper touched, no activation read."""
    gas = []
    n = Node(Chain(answers={DECL: standin(1, gas=gas)}))
    err, sends, sims = go([n], penv(paths(mldsa65=DECL)))
    assert err is None and sends == [1] and sims == [1], (err, sends, sims)
    for j in range(5):
        assert not touched(n, P.own(j)), P.KINDS[j][1]
        assert not touched(n, P.wrapper_address(j, P.own(j), P.CAPS[j])), P.KINDS[j][1]
    assert len([c for c in touched(n, DECL) if c[0] == "eth_getCode"]) == 1
    called = [call_input(p) for m, p in touched(n, DECL) if m == "eth_call"]
    assert called == [inp(r) for r in rows("mldsa65")], len(called)
    assert set(gas) == {hex(P.probe_gas(0x0131, P.CAPS[1]))}, gas
    sim = [p[0]["data"] for m, p in n.calls if m == "eth_call" and p[0].get("to", "").lower() == E.CREATE2_DEPLOYER]
    raw = [bytes.fromhex(p[0][2:]) for m, p in n.calls if m == "eth_sendRawTransaction"]
    assert sim == ["0x" + rlp_list(raw[0])[5].hex()], "sent = simulated"
    assert touched(n, daddr(1, DECL)), "the wrapper at the declared address's CREATE2 address"


def declared_absent_probe_failed():
    """KP-4: the declared precompile absent (the wrapper's creation reverts): PQ_PROBE_FAILED mldsa65, zero sends, never
    the software path, no other address tried, no edge row called."""
    n = Node(Chain(revert=[daddr(1, DECL)]))
    err, sends, _ = go([n], penv(paths(mldsa65=DECL)))
    assert err and "PQ_PROBE_FAILED mldsa65" in err and sends == [0], (err, sends)
    assert not [c for c in touched(n, DECL) if c[0] == "eth_call"], "an edge row after a failed probe"


def declared_has_code():
    """KP-21: a declared address with code, answering every row right, is refused PQ_PRECOMPILE_HAS_CODE before any
    simulation, zero sends; a Draft-number address too (it reaches KP-21)."""
    for a in (DECL, DRAFT):
        n = Node(Chain(code=[a], answers={a: standin(1)}))
        err, sends, sims = go([n], penv(paths(mldsa65=a)))
        assert err and "PQ_PRECOMPILE_HAS_CODE mldsa65" in err and sends == [0] and sims == [0], (a, err, sends, sims)


def code_read_strict():
    """Review V-3 (KP-21, ARCH-POS-0044): only `0x` from eth_getCode is no code; null or malformed data is a failed read
    (PQ_READ_FAILED, zero sends), at the declared address and at a wrapper's alike (a listing profile). Under --rpc-agree
    such a node gives no answer: one of three passes with the other two, two of three refuse."""

    class Code(Node):
        def __init__(self, chain, at, answer):
            super().__init__(chain)
            self.at, self.answer = at.lower(), answer

        def __call__(self, method, params):
            if method == "eth_getCode" and params[0].lower() == self.at:
                self.calls.append((method, params))
                return {"result": self.answer}
            return super().__call__(method, params)

    decl = penv(paths(mldsa65=DECL))
    for bad in (None, "0xzz", "0x0", 5):
        for at, e in ((DECL, decl), (daddr(1, DECL), decl), (addr(3), env(own=listing([3])))):
            err, sends, _ = go([Code(Chain(answers={DECL: standin(1)}), at, bad)], e)
            assert err and "PQ_READ_FAILED" in err and sends == [0], (bad, at, err, sends)

    def nodes(k):
        return [Code(Chain(answers={DECL: standin(1)}), DECL, None) for _ in range(k)] + [
            Node(Chain(answers={DECL: standin(1)})) for _ in range(3 - k)
        ]

    err, sends, _ = go(nodes(1), decl, agree=True)
    assert err is None and sends == [1, 1, 1], (err, sends)
    err, sends, _ = go(nodes(2), decl, agree=True)
    assert err and "PQ_READ_FAILED" in err and sends == [0, 0, 0], (err, sends)


def declared_edge_rows():
    """KP-22: right on both probe rows, wrong on one edge row: PQ_EDGE_FAILED <kind> <row>, zero sends; per kind family,
    every 0 row answered 1 and every 1 row answered 0; a revert on a 0 row passes; the reading (A-11): a 1 row answered
    by 64 bytes whose first word is 1, or by the word 2, refused; a 0 row answered by the word 2 or empty, passes; a
    Draft-number address reaches KP-22."""
    for j, name, a in ((1, "mldsa65", DECL), (3, "fndsa512", DECLF), (1, "mldsa65", DRAFT)):
        decl = paths(**{name: a})
        err, sends, _ = go([Node(Chain(answers={a: standin(j)}))], penv(decl))
        assert err is None and sends == [1], (name, err, sends)
        for r in rows(name) if a != DRAFT else rows(name)[:1]:
            bad = standin(j, lax={inp(r)}) if r["expect"] == 0 else standin(j, wrong={inp(r): WORD(0)})
            err, sends, _ = go([Node(Chain(answers={a: bad}))], penv(decl))
            assert err and f"PQ_EDGE_FAILED {name} {r['id']}" in err and sends == [0], (r["id"], err, sends)
    one, zero = rows("mldsa65", 1)[0], rows("mldsa65", 0)[0]
    for ans, ok in (
        ({inp(zero): REVERTED}, True),
        ({inp(zero): WORD(2)}, True),
        ({inp(zero): {"result": "0x"}}, True),
        ({inp(zero): {"result": "0x" + "00" * 63 + "01"}}, True),  # 64 bytes ending in 1: no word 1
        ({inp(zero): WORD(0x101)}, True),  # the last byte 1, the word not 1
        ({inp(one): {"result": "0x" + "00" * 31 + "01" + "00" * 32}}, False),
        ({inp(one): WORD(2)}, False),
    ):
        err, sends, _ = go([Node(Chain(answers={DECL: standin(1, wrong=ans)}))], penv(paths(mldsa65=DECL)))
        assert (err is None and sends == [1]) if ok else (err and "PQ_EDGE_FAILED mldsa65" in err), (ans.keys(), err)


def declared_kind_without_rows():
    """Review E-2 / A-3 / F-3 (KP-22, fail closed): a declared kind whose rows in the edge file lack a 1 row or a 0 row
    (a truncated file, a kind renamed in one place) is PQ_EDGE_FAILED, zero sends; never installed on the probe alone."""
    import tempfile  # noqa: PLC0415

    held = P.EDGE_FILE
    try:
        for keep in (lambda r: r["kind"] != "mldsa65", lambda r: r["kind"] != "mldsa65" or r["expect"] == 1):
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
                json.dump({"rows": [r for r in EDGE if keep(r)]}, f)
            P.EDGE_FILE = f.name
            try:
                err, sends, _ = go([Node(Chain(answers={DECL: standin(1)}))], penv(paths(mldsa65=DECL)))
            finally:
                os.remove(f.name)
            assert err and "PQ_EDGE_FAILED mldsa65" in err and sends == [0], (err, sends)
    finally:
        P.EDGE_FILE = held


def declared_flags_refused():
    """KP-7: MLDSA_PRECOMPILE or FNDSA_PRECOMPILE set (either value), or DEPLOY_SET, on a declaring profile:
    PQ_FLAG_WITH_PATHS before any simulation, zero sends; none set: the positive control above."""
    for kw in (
        {"MLDSA_PRECOMPILE": "on"},
        {"MLDSA_PRECOMPILE": "off"},
        {"FNDSA_PRECOMPILE": "on"},
        {"FNDSA_PRECOMPILE": "off"},
        {"DEPLOY_SET": "mldsa-on"},
    ):
        err, sends, sims = go([Node(Chain(answers={DECL: standin(1)}))], penv(paths(mldsa65=DECL), **kw))
        assert err and "PQ_FLAG_WITH_PATHS" in err and sends == [0] and sims == [0], (kw, err, sends, sims)


def declared_wrapper_present():
    """KP-4 on a wrapper already there: its two probe rows called at the declared address first; a precompile that
    stopped answering: PQ_PROBE_FAILED (never PQ_EDGE_FAILED); one right on both probe rows and lax on a 0 row:
    PQ_EDGE_FAILED (A-10); right everywhere: present, nothing sent."""
    w = daddr(1, DECL)
    for ans, want in (
        (lambda d, g: {"result": "0x"}, "PQ_PROBE_FAILED mldsa65"),
        (standin(1, lax={inp(rows("mldsa65", 0)[0])}), "PQ_EDGE_FAILED mldsa65"),
        (standin(1), None),
    ):
        err, sends, sims = go([Node(Chain(code=[w], answers={DECL: ans}))], penv(paths(mldsa65=DECL)))
        assert (want in (err or "") if want else err is None) and sends == [0] and sims == [0], (want, err, sends, sims)


def present_wrapper_probe_exact():
    """Review V-4 (KP-4, KP-10, ARCH-POS-0044): a present wrapper's two probe rows are read as its constructor reads them
    (`PqUA._answer`: success, exactly 32 bytes, the word): the valid row exactly 1, then the invalid row exactly 0. Each
    bad answer alone (on the invalid row: a revert, empty, the word 2, 64 bytes; on the valid row: 64 bytes whose first
    word is 1) is PQ_PROBE_FAILED, zero sends, both families; right on both: present, nothing sent."""
    for j, name, a in ((1, "mldsa65", DECL), (3, "fndsa512", DECLF)):
        valid, bad = P.probe_rows(j)
        for row, ans in (
            (bad, REVERTED),
            (bad, {"result": "0x"}),
            (bad, WORD(2)),
            (bad, {"result": "0x" + "00" * 64}),
            (valid, {"result": "0x" + "00" * 31 + "01" + "00" * 32}),
        ):
            n = Node(Chain(code=[daddr(j, a)], answers={a: standin(j, wrong={row: ans})}))
            err, sends, sims = go([n], penv(paths(**{name: a})))
            assert err and f"PQ_PROBE_FAILED {name}" in err and sends == [0], (name, row == bad, ans, err, sends)
        err, sends, _ = go([Node(Chain(code=[daddr(j, a)], answers={a: standin(j)}))], penv(paths(**{name: a})))
        assert err is None and sends == [0], (name, err, sends)


def declared_majority():
    """ARCH-POS-0015 under --rpc-agree, three nodes (A-9): the code read and the edge calls are each node's, and the
    strict majority's answer decides: code on one node passes, on two refuses; an edge answer wrong on one node passes,
    on two refuses."""
    lax = standin(1, lax={inp(rows("mldsa65", 0)[0])})
    for chains, want in (
        ([Chain(code=[DECL], answers={DECL: standin(1)}), *(Chain(answers={DECL: standin(1)}) for _ in "ab")], None),
        (
            [Chain(answers={DECL: standin(1)}), *(Chain(code=[DECL], answers={DECL: standin(1)}) for _ in "ab")],
            "PQ_PRECOMPILE_HAS_CODE",
        ),
        ([Chain(answers={DECL: lax}), *(Chain(answers={DECL: standin(1)}) for _ in "ab")], None),
        ([Chain(answers={DECL: standin(1)}), *(Chain(answers={DECL: lax}) for _ in "ab")], "PQ_EDGE_FAILED"),
    ):
        err, sends, _ = go([Node(c) for c in chains], penv(paths(mldsa65=DECL)), agree=True)
        assert (want in err and sends == [0, 0, 0]) if want else (err is None and sends == [1, 1, 1]), (want, err)


def profile_checked_before_reads():
    """KP-2 for the sender: the run-time profile passes deploybook's check before use: each malformed declaration (Task
    8's cases, the duplicated key among them) is CHAIN_ROW_PQ_PATHS with zero reads; the valid one passes."""
    ok = paths(mldsa65=DECL)
    q = lambda f: (lambda p: (f(p), p)[1])(json.loads(json.dumps(ok)))  # noqa: E731
    cases = [
        "[1]",
        q(lambda p: p.pop("mldsa87")),
        q(lambda p: p.update(slhdsa128={"path": "cache"})),
        q(lambda p: p["mldsa44"].update(path="solidity")),
        q(lambda p: p["fndsa512"].update(path="cache")),
        q(lambda p: p["mldsa65"].pop("address")),
        q(lambda p: p["mldsa65"].update(address="0x" + "00" * 20)),
        q(lambda p: p["mldsa65"].pop("source")),
        q(lambda p: p["mldsa87"].update(address=DECL)),
        q(
            lambda p: p.update(
                mldsa44={"path": "precompile", "address": DECL.upper().replace("0X", "0x"), "source": "s"}
            )
        ),
        json.dumps(ok).replace('"mldsa44": {', '"mldsa44": {"path": "cache", ', 1),
        json.dumps(ok).replace('"mldsa44": {', '"mldsa44": {"path": "cache"}, "mldsa44": {', 1),
    ]
    for c in cases:
        n = Node(Chain(answers={DECL: standin(1)}))
        err, sends, _ = go([n], penv(c))
        assert err and "CHAIN_ROW_PQ_PATHS" in err and n.calls == [], (c if isinstance(c, str) else c.keys(), err)
    beside = json.dumps({"chainId": 31337, "genesisHash": B0, "keepsOwnPrecompiles": True, "pqPaths": ok})
    n = Node(Chain())
    err, _, _ = go([n], {"PQ_TEST_PROFILE_JSON": beside})
    assert err and "CHAIN_ROW_PQ_PATHS" in err and n.calls == [], err
    err, sends, _ = go([Node(Chain(answers={DECL: standin(1)}))], penv(ok))
    assert err is None and sends == [1], err


def profile_text_and_genesis_checked():
    """Review A-4, D-4 (KP-2): the run-time profile's text, before any read: a non-empty text that is no JSON object is
    PQ_PROFILE_JSON; a profile whose genesisHash is not 32 bytes of 0x-hex is PQ_PROFILE_GENESIS (it matched no chain and
    was dropped, the flags deciding); zero calls each. Through deploybook.py pq-paths (deploy.sh's) alike."""
    import subprocess  # noqa: PLC0415

    good = json.loads(penv(paths(mldsa65=DECL))["PQ_TEST_PROFILE_JSON"])
    for text, name in (
        ('{"chainId": 31337,}', "PQ_PROFILE_JSON"),
        ("[1]", "PQ_PROFILE_JSON"),
        (json.dumps(dict(good, genesisHash="")), "PQ_PROFILE_GENESIS"),
        (json.dumps(dict(good, genesisHash="0x1234")), "PQ_PROFILE_GENESIS"),
    ):
        n = Node(Chain(answers={DECL: standin(1)}))
        err, sends, _ = go([n], {"PQ_TEST_PROFILE_JSON": text})
        assert err and name in err and n.calls == [], (text, err)
        r = subprocess.run(
            [sys.executable, "-I", os.path.join(HERE, "deploybook.py"), "pq-paths"],
            input=text,
            capture_output=True,
            text=True,
        )
        assert r.returncode != 0 and name in r.stdout + r.stderr, (text, r.stdout, r.stderr)
    err, sends, _ = go([Node(Chain(answers={DECL: standin(1)}))], {"PQ_TEST_PROFILE_JSON": json.dumps(good)})
    assert err is None and sends == [1], err


def deploy_sh_profile_checked():
    """KP-2 in deploy.sh evm: the run-time profile (PQ_TEST_PROFILE's content, or PQ_TEST_PROFILE_JSON as a caller
    exported it) through deploybook's check before any forge run, in both arms of UA_GEN_BOOK: a duplicated key (forge
    cannot see it) refused CHAIN_ROW_PQ_PATHS, forge never started; the valid profile goes past the check."""
    import subprocess  # noqa: PLC0415
    import tempfile  # noqa: PLC0415

    sh = os.path.join(HERE, "..", "..", "scripts", "deploy.sh")
    ok = json.dumps({"chainId": 31337, "genesisHash": B0, "pqPaths": paths(mldsa65=DECL)})
    dup = ok.replace('"mldsa44": {', '"mldsa44": {"path": "cache"}, "mldsa44": {', 1)
    with tempfile.TemporaryDirectory() as t:
        shim = os.path.join(t, "bin")
        os.makedirs(shim)
        ran = os.path.join(t, "forge-ran")
        for tool in ("forge", "cast"):
            with open(os.path.join(shim, tool), "w") as f:
                f.write(f"#!/bin/sh\necho {tool} >> {ran}\nexit 1\n")
            os.chmod(os.path.join(shim, tool), 0o755)
        prof = os.path.join(t, "profile.json")
        for text, refused in ((dup, True), (ok, False)):
            with open(prof, "w") as f:
                f.write(text)
            for gen in ("", "deployments/none.json"):
                for how in ({"PQ_TEST_PROFILE": prof}, {"PQ_TEST_PROFILE_JSON": text}):
                    if os.path.exists(ran):
                        os.remove(ran)
                    env = dict(os.environ, PATH=shim + os.pathsep + os.environ["PATH"], PRIVATE_KEY="0x01", **how)
                    env.pop("PQ_TEST_PROFILE" if "PQ_TEST_PROFILE_JSON" in how else "PQ_TEST_PROFILE_JSON", None)
                    if gen:
                        env["UA_GEN_BOOK"] = gen
                    else:
                        env.pop("UA_GEN_BOOK", None)
                    r = subprocess.run(
                        ["bash", sh, "evm", "http://127.0.0.1:9"], env=env, capture_output=True, text=True
                    )
                    out = r.stdout + r.stderr
                    forge = os.path.exists(ran) and "forge" in open(ran).read()
                    if refused:
                        assert r.returncode != 0 and "CHAIN_ROW_PQ_PATHS" in out and not forge, (gen, how.keys(), out)
                    else:
                        assert "CHAIN_ROW_PQ_PATHS" not in out, (gen, how.keys(), out)


CASES = (
    revert_refused_zero_sends,
    no_send_when_code_present_before_activation_unlisted_or_off,
    read_failure_not_probe_failed,
    failover_mid_read_restarts,
    majority_compares_at_one_block_hash,
    run_bound_to_gated_pair,
    reidentified_before_every_send,
    each_recipient_identified_before_its_send,
    same_signed_bytes_to_every_node,
    sender_runtime_profile_confined,
    kinds_only_five_no_0142,
    importer_keeps_its_rpc,
    no_probe_of_its_own,
    cli_alone_gated,
    step_callers_pinned,
    declared_one_wrapper_siblings_untouched,
    declared_absent_probe_failed,
    declared_has_code,
    code_read_strict,
    declared_edge_rows,
    declared_kind_without_rows,
    declared_flags_refused,
    declared_wrapper_present,
    present_wrapper_probe_exact,
    declared_majority,
    profile_checked_before_reads,
    profile_text_and_genesis_checked,
    deploy_sh_profile_checked,
)

if __name__ == "__main__":  # imported by test_fork_live_gate.py for its counting stub
    for t in CASES:
        if sys.argv[1:] and t.__name__ not in sys.argv[1:]:  # named cases only (the mutant runner's)
            continue
        t()
        print("ok", t.__name__)
    print("test_pq_verifiers: ok")
