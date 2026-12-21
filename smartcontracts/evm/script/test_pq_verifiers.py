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
    def __init__(self, chain_id=31337, block0=B0, ts=1000, code=(), revert=(), pqz=False):
        self.chain_id, self.block0, self.ts, self.pqz = chain_id, block0, ts, pqz
        self.codes = {a.lower(): "0x60" for a in code}
        self.revert = {a.lower() for a in revert}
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
            to, data = params[0]["to"].lower(), bytes.fromhex(params[0]["data"][2:])
            if to == E.CREATE2_DEPLOYER:
                at = E.create2_address(to, data[:32], data[32:])
                if at in c.revert:
                    return {"error": {"code": 3, "message": "execution reverted"}}
                return {"result": at}
            if to == E.PQZ.lower():
                return {"result": SELFTEST if c.pqz else "0x"}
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


def go(nodes, e, agree=False):
    """(refusal text or None, sends per node, simulations per node)."""
    E.FAILS.clear()
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            P.run(nodes, KEY, agree, e)
        err = None
    except SystemExit as x:
        err = str(x.code)
    sends = [sum(m == "eth_sendRawTransaction" for m, _ in n.calls) for n in nodes]
    sims = [sum(m == "eth_call" and p[0]["to"].lower() == E.CREATE2_DEPLOYER for m, p in n.calls) for n in nodes]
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
    """Node 1 fails after its first call: the whole read on node 2, from its pin, every block-bound call at its one
    pinned block hash; then the creations go out."""
    c = Chain()
    n1, n2 = Node(c, fail_after=1, hash_at="0x" + "22" * 32), Node(c)
    err, sends, sims = go([n1, n2], env())
    assert err is None and sims == [0, 5] and sends[1] == 5, (err, sends, sims)
    assert n2.calls[0] == ("eth_getBlockByNumber", ["latest", False]), n2.calls[0]
    end = next(i for i, (m, _) in enumerate(n2.calls) if m == "eth_estimateGas")
    tags = [p[-1] for m, p in n2.calls[:end] if m in ("eth_getCode", "eth_call", "eth_getTransactionCount")]
    assert tags and all(t == {"blockHash": HASH} for t in tags), tags
    assert n1.calls[0] == ("eth_getBlockByNumber", ["latest", False]), n1.calls[0]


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
    listed = Chain(chain_id=22779, block0=tn, ts=1000, code=[addr(0), addr(1)])  # the row's two active kinds there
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
    """KP-23: run alone (mldsaalt.sh), the command line passes the live fork gate before its first read that may lead to a
    send, on the chain its first node names: a slope of 200 is refused FORK_NO_EIP8037 with zero sends and no chain-step
    read; `--fork-gate-passed` (deploy.sh's alone) asks no gate call; a passing chain goes on to the chain step."""
    import test_fork_live_gate as TG  # noqa: PLC0415  (its stub; it imports this module)

    held = (
        P.F.http_node,
        P.FG.build_probe,
        *(os.environ.get(k) for k in ("FOUNDRY_OUT", "PRIVATE_KEY", "PQ_VERIFIERS")),
    )
    built = []
    P.FG.build_probe = lambda out, release=False: built.append((out, release))
    # kinds only: the stub's chain lists no kind, so the step reads and sends nothing past the gate
    os.environ["FOUNDRY_OUT"], os.environ["PRIVATE_KEY"], os.environ["PQ_VERIFIERS"] = TG.OUT, "0x01", "kinds"
    gate_calls = lambda n: [m for m, p in n.calls if m == "eth_estimateGas" or (m == "eth_call" and "to" not in p[0])]  # noqa: E731
    try:
        for per_byte, extra, want in (
            (200, [], "FORK_NO_EIP8037"),
            (1530, [], None),
            (200, ["--fork-gate-passed"], None),
        ):
            n = TG.GateNode(per_byte=per_byte)
            P.F.http_node = lambda url, n=n: n
            E.FAILS.clear()
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    P.main(["http://stub"] + extra)
                err = None
            except SystemExit as x:
                err = str(x.code)
            assert not [m for m, _ in n.calls if m == "eth_sendRawTransaction"]
            if want:
                assert err and want in err and "pq-verifiers FAIL" in err, err
                assert not [m for m, _ in n.calls if m == "eth_getTransactionCount"], (
                    "a chain-step read before the gate"
                )
            else:
                assert err is None, err
            assert bool(gate_calls(n)) == (extra == []), (extra, gate_calls(n))
        assert built == [(TG.OUT, False), (TG.OUT, False)], built
    finally:
        P.F.http_node, P.FG.build_probe = held[0], held[1]
        for k, v in zip(("FOUNDRY_OUT", "PRIVATE_KEY", "PQ_VERIFIERS"), held[2:]):
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


CASES = (
    revert_refused_zero_sends,
    no_send_when_code_present_before_activation_unlisted_or_off,
    read_failure_not_probe_failed,
    failover_mid_read_restarts,
    majority_compares_at_one_block_hash,
    same_signed_bytes_to_every_node,
    sender_runtime_profile_confined,
    kinds_only_five_no_0142,
    importer_keeps_its_rpc,
    no_probe_of_its_own,
    cli_alone_gated,
)

if __name__ == "__main__":  # imported by test_fork_live_gate.py for its counting stub
    for t in CASES:
        if sys.argv[1:] and t.__name__ not in sys.argv[1:]:  # named cases only (the mutant runner's)
            continue
        t()
        print("ok", t.__name__)
    print("test_pq_verifiers: ok")
