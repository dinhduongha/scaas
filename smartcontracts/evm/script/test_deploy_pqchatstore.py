#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Offline checks of deploy_pqchatstore.py (CTR-CHAT-0022's deploy path, spec 2026-11-21-avax-polkadot-arweave §5.3, C23) on a
fake chain and synthetic artifacts (no anvil; the anvil run is contract-evm-build's `deploy_pqchatstore.py local`, at amsterdam).
The live fork gate (spec 2026-12-21-pq-kind-path KP-23) is a stand-in here but in `fork_gate_on_the_stub`, which runs it
over test_fork_live_gate.py's stub. Books go to a temp dir,
never the real deployments/. `cast keccak` hashes.
  python3 -I script/test_deploy_pqchatstore.py [<test name>…]      (from smartcontracts/evm)
A failing test prints `FAIL <name>` and exits 1. UNAUDITED tooling."""

import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import deploy_pqchatstore as d  # noqa: E402
import fork_live_gate as G  # noqa: E402
import forkcheck as f  # noqa: E402
from test_forkcheck import STOP, art, write  # noqa: E402

ENV = {"DEPLOY_NAME": "local-testnet"}  # a chain outside chain-uids.json names itself (NET-EVM-0013)
UID = "0x" + "ab" * 32
CANCUN = {"evmFork": "cancun", "codeSizeLimit": 24576, "initCodeSizeLimit": 49152}
SEL = {"storeMessage(uint8,bytes8,bytes)": "95660a78", "storedAt(bytes8,uint256)": "905a8035"}


def artifact(tag=0x01):
    """A scannable artifact (runtime PUSH1 <tag> STOP) with the store's selectors."""
    a = art([0x60, tag, STOP], 2, name="PqChatStore")
    a["methodIdentifiers"].update(SEL)
    return a


def release_of(a, **over):
    init, rt = a["bytecode"]["object"], a["deployedBytecode"]["object"]
    ih = d.keccak(init)
    r = {"initCodeHash": ih, "runtimeCodeHash": d.keccak(rt), "address": d.create2_address(ih), "precompiles": []}
    r.update(over)
    return r


class Chain:
    """A fake chain: the deterministic deployer's code (unless `deployer` is False or other code), `at` code already at the
    pinned address, `place` the code a deploy through the deployer leaves there, a store that keeps its payloads."""

    def __init__(self, addr, place, at=None, deployer=d.DEPLOYER_CODE, read_back=None, chain_id=31337, uid=UID):
        self.addr, self.place, self.read_back = addr.lower(), place, read_back
        self.chain_id, self.uid = chain_id, uid
        self.price, self.tip = 25 * GWEI, GWEI
        self.final = None  # the final block's number (None: the head)
        self.placed = {}  # address -> the block its code landed in
        self.code = {d.DEPLOYER: deployer} if deployer else {}
        if at:
            self.code[self.addr] = at
        self.sent, self.receipts, self.stored = [], {}, []

    def __call__(self, method, params):
        if method == "eth_chainId":
            return {"result": hex(self.chain_id)}
        if method == "eth_blockNumber":
            return {"result": hex(0x40)}
        if method == "eth_getBlockByNumber":
            n = (0x40 if self.final is None else self.final) if params[0] == "finalized" else int(params[0], 16)
            h = self.uid if n == 0 else "0x%064x" % n
            return {"result": {"number": hex(n), "hash": h, "gasLimit": hex(30_000_000)}}
        if method == "eth_getCode":  # the n-th write lands in block 4 + n: at "finalized" once the final block is there
            a = params[0].lower()
            if params[1] == "finalized" and self.final is not None and self.placed.get(a, 0) > self.final:
                return {"result": "0x"}
            return {"result": self.code.get(a, "0x")}
        if method == "eth_estimateGas":
            return {"result": hex(500_000)}
        if method == "eth_getTransactionCount":
            return {"result": hex(len(self.sent))}
        if method == "eth_gasPrice":
            return {"result": hex(self.price)}
        if method == "eth_maxPriorityFeePerGas":
            return {"result": hex(self.tip)}
        if method == "eth_call":
            tx = params[0]
            if tx.get("to", "").lower() == self.addr and tx["data"].startswith("0x" + SEL["storedAt(bytes8,uint256)"]):
                i = int(tx["data"][10 + 64 :], 16)
                return {"result": "0x" + d.abi_bytes(self.read_back or self.stored[i]).hex()}
            return {"result": "0x"}
        if method == "eth_sendRawTransaction":  # the same bytes again: the same hash, applied once
            h = "0x" + hashlib.sha256(params[0].encode()).hexdigest()
            if h in self.receipts:
                return {"result": h}
            tx = json.loads(bytes.fromhex(params[0][2:]))
            self.sent.append(tx)
            logs = []
            if tx["to"].lower() == d.DEPLOYER:
                self.code[self.addr], self.placed[self.addr] = self.place, 4 + len(self.sent)
            elif tx["to"].lower() == self.addr:
                p = bytes.fromhex(tx["data"][10:])
                self.stored.append(p)
                logs = [
                    {
                        "address": self.addr,
                        "topics": [d.STORED_TOPIC, "0x" + p[32:40].hex() + "00" * 24],
                        "data": "0x" + d.word(len(self.stored) - 1).hex(),
                    }
                ]
            self.receipts[h] = {"status": "0x1", "gasUsed": hex(400_000), "blockNumber": hex(4 + len(self.sent)), "blockHash": "0x" + "5b" * 32,
                                "logs": logs}  # fmt: skip
            return {"result": h}
        if method == "eth_getTransactionReceipt":
            return {"result": self.receipts.get(params[0])}
        return {"error": {"message": "unknown"}}


GWEI = 10**9
SENDER = "0x" + "5e" * 20


def sign(tx):
    return "0x" + json.dumps(tx).encode().hex()


sign.address = lambda: SENDER


def refused(name, fn, *a, **k):
    try:
        fn(*a, **k)
    except d.StoreError as e:
        assert str(e).startswith(name + ":"), (name, str(e))
        return str(e)
    raise AssertionError(f"{name} expected")


def setup(t, a, rel=None, chain_profile=None):
    write(t, "out/PqChatStore.sol/PqChatStore.json", a)
    write(t, "release-data/PqChatStore.json", rel or release_of(a))
    if chain_profile:
        write(t, "src/chains/local-testnet/chain-profile.json", chain_profile)
    return {
        "out": os.path.join(t, "out"),
        "release": os.path.join(t, "release-data/PqChatStore.json"),
        "books": t,
        "chain_profiles": t,
        "env": ENV,
        "say": lambda s: None,
        "live": lambda *x: "[fork-gate] ok (stand-in)",
    }


def run(chain, o, **k):
    return d.deploy([chain], sign, **dict(o, **k))


# ---- the release data


def release_pins_the_create2_address():
    a = artifact()
    r = release_of(a)
    assert d.release_data(r) == r
    refused("CHATSTORE_RELEASE", d.release_data, release_of(a, address="0x" + "11" * 20))  # not CREATE2 at salt 0
    refused("CHATSTORE_RELEASE", d.release_data, {k: v for k, v in r.items() if k != "runtimeCodeHash"})
    refused("CHATSTORE_RELEASE", d.release_data, {k: v for k, v in r.items() if k != "precompiles"})
    # the committed release data: its address is the deployer's CREATE2 of the pinned init-code hash with salt 0
    c = json.load(open(os.path.join(f.EVM, d.RELEASE)))
    assert d.release_data(c) == c and c["precompiles"] == []
    assert d.create2_address(c["initCodeHash"]) == c["address"].lower()


def salt_is_zero():
    assert d.SALT == "00" * 32
    a = artifact()
    with tempfile.TemporaryDirectory() as t:
        o = setup(t, a)
        ch = Chain(release_of(a)["address"], a["deployedBytecode"]["object"])
        run(ch, o)
        assert [x["to"].lower() for x in ch.sent] == [d.DEPLOYER]
        assert ch.sent[0]["data"] == "0x" + "00" * 32 + a["bytecode"]["object"][2:]
        assert ch.sent[0]["gas"] == 500_000  # the chain's estimate, checked by NET-EVM-0018 (2)


# ---- the local build against the release data


def local_init_hash_differs_refused():
    a, b = artifact(), artifact()
    b["bytecode"]["object"] += "00"  # another init code (e.g. another compiler setting), the same runtime
    with tempfile.TemporaryDirectory() as t:
        o = setup(t, b, rel=release_of(a))
        ch = Chain(release_of(a)["address"], a["deployedBytecode"]["object"])
        refused("CHATSTORE_INIT_HASH", run, ch, o)
        assert not ch.sent
        o = setup(t, a)  # positive twin
        run(ch, o)
        assert len(ch.sent) == 1


def local_runtime_hash_differs_refused():
    a = artifact()
    rel = release_of(a, runtimeCodeHash=d.keccak(artifact(0x02)["deployedBytecode"]["object"]))
    with tempfile.TemporaryDirectory() as t:
        ch = Chain(rel["address"], a["deployedBytecode"]["object"])
        refused("CHATSTORE_RUNTIME_HASH", run, ch, setup(t, a, rel=rel))
        assert not ch.sent


# ---- the chain


def pinned_code_there_is_done():
    a = artifact()
    rt = a["deployedBytecode"]["object"]
    with tempfile.TemporaryDirectory() as t:
        o = setup(t, a)
        ch = Chain(release_of(a)["address"], None, at=rt)
        assert run(ch, o)["tx"] is None
        assert not ch.sent  # anyone may have deployed it first: no send
        ch = Chain(release_of(a)["address"], rt)  # positive twin: empty, so one send, then done on a second run
        assert run(ch, o)["tx"] and run(ch, o)["tx"] is None and len(ch.sent) == 1


def deployed_code_hash_differs_refused():
    a = artifact()
    addr, other = release_of(a)["address"], artifact(0x02)["deployedBytecode"]["object"]
    with tempfile.TemporaryDirectory() as t:
        o = setup(t, a)
        ch = Chain(addr, None, at=other)  # other code at the pinned address before the send
        refused("CHATSTORE_CODE_HASH", run, ch, o)
        assert not ch.sent
        ch = Chain(addr, other)  # the chain leaves other code after the send
        refused("CHATSTORE_CODE_HASH", run, ch, o)
        assert len(ch.sent) == 1


def deployer_missing_refused():
    a = artifact()
    with tempfile.TemporaryDirectory() as t:
        o = setup(t, a)
        for dep in (None, "0x00"):
            ch = Chain(release_of(a)["address"], a["deployedBytecode"]["object"], deployer=dep)
            refused("CHATSTORE_NO_DEPLOYER", run, ch, o)
            assert not ch.sent


def fork_gates_run_before_the_send():
    """KP-23, KP-24: a chain profile whose fork is not amsterdam is refused FORKCHECK_SET_FORK before the live gate and any
    send; on amsterdam the live gate runs before the send, and its refusal (named) stops it; NET-EVM-0018's five checks
    no longer gate the send (their code stays forkcheck.py's backup)."""
    a = artifact()
    with tempfile.TemporaryDirectory() as t:
        o = setup(t, a, chain_profile=CANCUN)
        ch = Chain(release_of(a)["address"], a["deployedBytecode"]["object"])
        asked = []
        e = refused("CHATSTORE_FORKCHECK", run, ch, o, live=lambda *x: asked.append(1) or "ok")
        assert "FORKCHECK_SET_FORK" in e and not ch.sent and not asked, e
        for fn in (run, lambda c, oo, **k: d.probe([c], sign, **dict(oo, **k))):
            e = refused("CHATSTORE_FORKCHECK", fn, ch, o, live=lambda *x: asked.append(1) or "ok")
            assert "FORKCHECK_SET_FORK" in e and not ch.sent and not asked, e
    with tempfile.TemporaryDirectory() as t:
        o = setup(t, a)
        ch = Chain(release_of(a)["address"], a["deployedBytecode"]["object"])
        ran = []
        run(ch, o, live=lambda *x: ran.append(len(ch.sent)) or "ok")
        assert ran == [0] and len(ch.sent) == 1, ran  # the gate before the send

        def red(*x):
            raise G.Refused("FORK_NO_EIP8037: at block 1: the chain answers no")

        ch = Chain(release_of(a)["address"], a["deployedBytecode"]["object"])
        e = refused("CHATSTORE_FORKCHECK", run, ch, o, live=red)
        assert "FORK_NO_EIP8037" in e and not ch.sent, e
        run(ch, o)
        e = refused("CHATSTORE_FORKCHECK", d.probe, [ch], sign, **dict(o, live=red))
        assert "FORK_NO_EIP8037" in e and len(ch.sent) == 1, e  # the probe sends nothing


FUJI = (
    43113,
    "0x31ced5b9beb7f8782b014660da0cb18cc409f121f408186886e1ca3e8eeca96b",
)  # avalanche-testnet in chain-uids.json


def fuji_dry_run_needs_a_profile():
    """A Fuji deploy (its key from chain-uids.json) with no chain profile is refused by name before any send; with the committed
    chain profile (cancun) it is refused FORKCHECK_SET_FORK before any send (KP-23: no sender runs before Amsterdam; was
    NET-EVM-0018's five checks, ARCH-POS-0033)."""
    a = artifact()
    with tempfile.TemporaryDirectory() as t:
        o = setup(t, a)
        ch = Chain(release_of(a)["address"], a["deployedBytecode"]["object"], chain_id=FUJI[0], uid=FUJI[1])
        e = refused("CHATSTORE_FORKCHECK", run, ch, o, env={})
        assert "FORKCHECK_PROFILE: avalanche-testnet" in e and not ch.sent, e
        e = refused("CHATSTORE_FORKCHECK", run, ch, o, env={}, chain_profiles=None)
        assert "FORKCHECK_SET_FORK: avalanche-testnet" in e and not ch.sent, e
        assert not os.path.exists(os.path.join(t, "deployments/avalanche-testnet.json"))


def fork_gate_on_the_stub():
    """The live gate itself (no stand-in): a local key (no exemption) over test_fork_live_gate.py's stub at a slope of 200
    is refused FORK_NO_EIP8037 with nothing sent; at 1,530 it passes. The probe's build is skipped (a stand-in artifact)."""
    import test_fork_live_gate as TG  # noqa: PLC0415  (its stub; imported here, not at load)

    held = G.build_probe
    G.build_probe = lambda *a, **k: None
    try:
        for per_byte, ok in ((200, False), (1530, True)):
            n = TG.GateNode(per_byte=per_byte)
            try:
                line = d.gates([n], sign, TG.OUT, "local-testnet", (31337, TG.T.B0), None, lambda s: None)
                assert ok, line
            except d.StoreError as e:
                assert not ok and str(e).startswith("CHATSTORE_FORKCHECK: FORK_NO_EIP8037"), str(e)
            assert not [m for m, _ in n.calls if m in TG.SENDS]
    finally:
        G.build_probe = held


class Gated:
    """A node of the fake chain answering the live gate's two calls (a probe of 1, a slope of 1,530); its block-0 read
    per `b0(chain)`: None the chain's own, "err" no answer, else that hash (another genesis, one chain id)."""

    def __init__(self, chain, b0=lambda c: None):
        self.c, self.b0, self.calls = chain, b0, []

    def __call__(self, method, params):
        self.calls.append(method)
        if method == "eth_getBlockByNumber" and params[0] == "0x0" and self.b0(self.c) is not None:
            w = self.b0(self.c)
            return {"error": {"message": "no answer", "transport": True}} if w == "err" else {"result": {"hash": w}}
        if method == "eth_call" and "to" not in params[0]:
            return {"result": "0x" + "00" * 31 + "01" + "00" * 32}
        if method == "eth_estimateGas" and set(params[0]) == {"from", "data"}:
            return {"result": hex(50_000 + 1530 * int(params[0]["data"][4:8], 16))}
        return self.c(method, params)


def send_bound_to_the_gated_pair():
    """Review R3-E-11 (KP-23, ARCH-POS-0015; owner ruling 2026-12-22), with the real live gate (--rpc-agree) over three
    nodes of one chain id: a node whose block-0 read fails at the gate gives no verdict (the list stays the denominator)
    and gets no send, wherever it stands; a node reporting another block 0 only once the fees are read, or right after
    the first node's send, refuses FORK_GATE_CHAIN with no send to it (the gated pair carried from the gate to the send,
    each node identified right before its own send)."""
    other = "0x" + "cc" * 32
    a = artifact()
    held = G.build_probe
    G.build_probe = lambda *x, **k: None
    import test_fork_live_gate as TG  # noqa: PLC0415  (its stand-in probe artifact)

    try:
        with tempfile.TemporaryDirectory() as t:
            o = dict(setup(t, a), say=lambda s: None)
            o.pop("live")
            shutil.copytree(
                os.path.join(TG.OUT, "UAPrecompileProbe.sol"), os.path.join(o["out"], "UAPrecompileProbe.sol")
            )
            err = lambda c: "err"  # noqa: E731
            at_send = lambda c: other if getattr(c, "fees", False) else None  # noqa: E731
            after_first = lambda c: other if c.sent else None  # noqa: E731
            for x, plan, want in (
                (2, err, [1, 1, 0]),
                (0, err, [0, 1, 1]),
                (2, at_send, "FORK_GATE_CHAIN"),
                (1, after_first, "FORK_GATE_CHAIN"),
            ):
                ch = Chain(release_of(a)["address"], a["deployedBytecode"]["object"])
                ch0 = ch.__call__

                def fees(method, params, ch=ch, ch0=ch0):
                    ch.fees = ch.fees or method == "eth_gasPrice"
                    return ch0(method, params)

                ch.fees, ch.__class__ = False, type("C", (Chain,), {"__call__": lambda self, m, p: fees(m, p)})
                nodes = [Gated(ch, plan if i == x else (lambda c: None)) for i in range(3)]
                try:
                    with contextlib.redirect_stdout(io.StringIO()):
                        d.deploy(nodes, sign, **o)
                    e = None
                except d.StoreError as z:
                    e = str(z)
                sends = [n.calls.count("eth_sendRawTransaction") for n in nodes]
                case = (x, want, e, sends)
                assert sends[x] == 0, case
                if isinstance(want, list):
                    assert e is None and sends == want, case
                else:
                    assert e and e.startswith("CHATSTORE_FORKCHECK:") and want in e, case
                    assert sends == ([1, 0, 0] if plan is after_first else [0, 0, 0]), case
    finally:
        G.build_probe = held


def local_runs_amsterdam():
    """`local` starts its anvil at amsterdam (KP-23: no sender runs before Amsterdam), never cancun."""
    seen = []

    class Stop(Exception):
        pass

    class FakeAnvil:
        def __init__(self, fork, *a):
            seen.append(fork)

        def __enter__(self):
            raise Stop

        def __exit__(self, *a):
            return False

    held = d.f.Anvil
    d.f.Anvil = FakeAnvil
    try:
        d.local("x")
    except Stop:
        pass
    finally:
        d.f.Anvil = held
    assert seen == ["amsterdam"], seen


def noisy(ch, i):
    """A second honest node of the chain `ch`: other values in the fields outside consensus of every object it answers
    (size, totalDifficulty, a provider's extra), another gas estimate."""

    def rpc(method, params):
        a = ch(method, params)
        if method == "eth_estimateGas":
            return {"result": hex(500_000 + 1000 * i)}
        r = a.get("result")
        return {"result": dict(r, size=hex(i), totalDifficulty=hex(i), provider=i)} if isinstance(r, dict) else a

    return rpc


def three_honest_nodes_agree():
    """Three honest nodes that differ outside consensus: the deploy and the probe run (the strict majority on the fields used,
    review P2-2); the deploy's gas is the estimate a strict majority reaches."""
    a = artifact()
    with tempfile.TemporaryDirectory() as t:
        o = setup(t, a)
        ch = Chain(release_of(a)["address"], a["deployedBytecode"]["object"])
        nodes = [noisy(ch, i) for i in range(3)]
        assert d.deploy(nodes, sign, **o)["tx"] and len(ch.sent) == 1 and ch.sent[0]["gas"] == 501_000
        d.probe(nodes, sign, **o)
        assert len(ch.sent) == 2


def liar(ch, **over):
    """A node of the chain `ch` that answers `over` ({method: result}) instead."""
    return lambda m, p: {"result": over[m]} if m in over else ch(m, p)


def the_transaction_from_the_majority():
    """The signed transaction's chain id, nonce and fees come from the strict majority, never the first node: a first node
    that lies about them is outvoted; a split nonce, or a priority fee above the cap, is refused before signing (review
    P2-1). A node that reports another chain id refuses the send by name, nothing sent (review R3-E-11: it was outvoted,
    then sent to)."""
    a = artifact()
    with tempfile.TemporaryDirectory() as t:
        o = setup(t, a)
        ch = Chain(release_of(a)["address"], a["deployedBytecode"]["object"])
        e = refused("CHATSTORE_FORKCHECK", d.deploy, [liar(ch, eth_chainId=hex(1)), ch, ch], sign, **o)
        assert "FORK_GATE_CHAIN: node 1" in e and not ch.sent, e
        lie = liar(ch, eth_gasPrice=hex(10**15), eth_maxPriorityFeePerGas=hex(10**14), eth_getTransactionCount=hex(9))
        d.deploy([lie, ch, ch], sign, **o)
        tx = ch.sent[0]
        assert (tx["chainId"], tx["nonce"], tx["maxFeePerGas"], tx["maxPriorityFeePerGas"]) == (
            31337,
            0,
            50 * GWEI,
            GWEI,
        )
        d.probe([ch, lie, ch], sign, **o)
        assert ch.sent[1]["nonce"] == 1 and ch.sent[1]["chainId"] == 31337
        ch = Chain(release_of(a)["address"], a["deployedBytecode"]["object"])
        refused("CHATSTORE_SEND", d.deploy, [ch, liar(ch, eth_getTransactionCount=hex(9))], sign, **o)
        ch.tip = 50 * GWEI + 1
        refused("CHATSTORE_FEE", d.deploy, [ch], sign, **o)
        assert not ch.sent
        n = {"c": 0}

        def turn(m, p):  # the chain id changes between the key's read and the send's
            n["c"] += m == "eth_chainId"
            return {"result": hex(1)} if m == "eth_chainId" and n["c"] > 1 else ch(m, p)

        ch.tip = GWEI
        e = refused("CHATSTORE_SEND", d.deploy, [turn], sign, **o)
        assert "now answer chain id 1" in e and not ch.sent, e
        ch.tip = 50 * GWEI  # twin: at the cap
        d.deploy([ch], sign, **o)
        assert ch.sent[0]["maxPriorityFeePerGas"] == 50 * GWEI


ANVIL_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"  # anvil's first test account, public


def cast_signs_what_was_asked():
    """cast mktx gets the chain id, nonce and fees explicitly (no node consulted: the URL here answers nothing), and the
    signed bytes are decoded and compared with what was asked; a wallet option that changes them is refused."""
    sg = d.cast_signer("http://127.0.0.1:9", ["--private-key", ANVIL_KEY])
    assert sg.address() == "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
    tx = {"to": d.DEPLOYER, "data": "0x00", "gas": 100_000, "chainId": 43113, "nonce": 7, "maxFeePerGas": 50 * GWEI,
          "maxPriorityFeePerGas": GWEI}  # fmt: skip
    raw = sg(tx)
    assert raw.startswith("0x02") and d.decoded(raw)["chainId"] == "0xa869"
    refused("CHATSTORE_SEND", d.cast_signer("http://127.0.0.1:9", ["--private-key", ANVIL_KEY, "--legacy"]), tx)


def answers_of_another_type_named():
    """A node's answer of another JSON type, where the script reads a field, is a named refusal, never a traceback (review
    P3-3): a transaction hash that is a number, a probe event whose data is no word."""
    a = artifact()
    with tempfile.TemporaryDirectory() as t:
        o = setup(t, a)
        ch = Chain(release_of(a)["address"], a["deployedBytecode"]["object"])
        num = liar(ch, eth_sendRawTransaction=5)
        assert "no hash" in refused("CHATSTORE_SEND", d.deploy, [num], sign, **o)
        run(ch, o)
        real = ch.__call__

        def no_word(m, p):
            r = real(m, p)
            if m == "eth_getTransactionReceipt" and r.get("result") and r["result"]["logs"]:
                r = {"result": dict(r["result"], logs=[dict(r["result"]["logs"][0], data="0x")])}
            return r

        refused("CHATSTORE_PROBE", d.probe, [no_word], sign, **o)


def book_written_at_the_final_block():
    """The book is written from reads at the final block (`finalized`): the code hash once the deploy's block is final, the
    probe's storedAt once the store's block is final; not final within the wait, no book entry and a named refusal; a rerun
    sees the code at latest, sends nothing, and writes the book when it is final (review P3-8)."""
    a = artifact()
    with tempfile.TemporaryDirectory() as t:
        o = setup(t, a)
        book = os.path.join(t, "deployments/local-testnet.json")
        ch = Chain(release_of(a)["address"], a["deployedBytecode"]["object"])
        ch.final = 4
        e = refused("CHATSTORE_SEND", run, ch, o, final_wait=3)
        assert "not final" in e and len(ch.sent) == 1 and not os.path.exists(book), e
        e = refused("CHATSTORE_CODE_HASH", run, ch, o, final_wait=3)  # code at latest, none at the final block yet
        assert "no code" in e and len(ch.sent) == 1 and not os.path.exists(book), e
        ch.final = None
        assert run(ch, o)["tx"] is None and len(ch.sent) == 1 and os.path.exists(book)
        ch.final = 5  # the deploy's block final, the probe's (6) not
        e = refused("CHATSTORE_SEND", d.probe, [ch], sign, final_wait=3, **o)
        assert "not final" in e and "probe" not in json.load(open(book))["PqChatStore"], e
        ch.final = None
        d.probe([ch], sign, **o)
        assert json.load(open(book))["PqChatStore"]["probe"]["index"] == 1


def book_entry_under_the_chain_key():
    a = artifact()
    rel = release_of(a)
    with tempfile.TemporaryDirectory() as t:
        o = setup(t, a)
        ch = Chain(rel["address"], a["deployedBytecode"]["object"])
        e = run(ch, o)
        b = json.load(open(os.path.join(t, "deployments/local-testnet.json")))
        # the header's chainUid is the derived word of the chain's block 0 and chain id (NET-ALL-0022), not block 0
        want = ["local-testnet", 31337, d.deploybook.chain_uid(UID, 31337), "testnet"]
        assert [b[k] for k in ("key", "chainId", "chainUid", "network")] == want, b
        assert b["PqChatStore"] == e and e["address"] == rel["address"].lower() and e["salt"] == "0x" + "00" * 32
        assert e["runtimeCodeHash"] == rel["runtimeCodeHash"] and e["initCodeHash"] == rel["initCodeHash"]
        b["other"] = 1  # a second run keeps the book's other fields
        write(t, "deployments/local-testnet.json", b)
        run(ch, o)
        assert json.load(open(os.path.join(t, "deployments/local-testnet.json")))["other"] == 1
        refused("CHATSTORE_BOOK", run, ch, dict(o, env={}))  # a chain outside chain-uids.json without DEPLOY_NAME


# ---- the probes before a chain profile lists the store


def probes_write_and_read():
    a = artifact()
    rel = release_of(a)
    with tempfile.TemporaryDirectory() as t:
        o = setup(t, a)
        ch = Chain(rel["address"], a["deployedBytecode"]["object"])
        refused("CHATSTORE_CODE_HASH", d.probe, [ch], sign, **o)  # nothing deployed yet
        run(ch, o)
        p = d.probe([ch], sign, **o)
        assert ch.stored == [d.payload(1, d.PROBE_HINT, d.PROBE_ENV)] and p["index"] == 0
        assert json.load(open(os.path.join(t, "deployments/local-testnet.json")))["PqChatStore"]["probe"] == p
        ch.read_back = d.payload(1, d.PROBE_HINT, b"other")  # a chain whose SSTORE2 read gives other bytes
        refused("CHATSTORE_PROBE", d.probe, [ch], sign, **o)
        ch.read_back = None
        ch.code[d.DEPLOYER] = "0x"
        refused("CHATSTORE_NO_DEPLOYER", d.probe, [ch], sign, **o)


def abi_encoding():
    assert d.keccak("0x" + b"PqChatStored(bytes8,uint256)".hex()) == d.STORED_TOPIC
    assert d.keccak("0x" + b"scaas.pqchatstore.probe".hex())[:18] == "0x" + d.PROBE_HINT.hex()
    h = bytes.fromhex("0102030405060708")
    p = d.payload(1, h, bytes.fromhex("abcdef"))
    assert p.hex() == (
        "00" * 31 + "01" + "0102030405060708" + "00" * 24 + "00" * 31 + "60" + "00" * 31 + "03" + "abcdef" + "00" * 29
    )
    assert d.abi_bytes(b"\x01").hex() == "00" * 31 + "20" + "00" * 31 + "01" + "01" + "00" * 31
    assert d.abi_bytes_array([]).hex() == "00" * 31 + "20" + "00" * 32
    two = d.abi_bytes_array([b"\x01", b""]).hex()  # offset, count, the two offsets (past the count), then each element
    assert two[: 64 * 4] == "20".rjust(64, "0") + "2".rjust(64, "0") + "40".rjust(64, "0") + "80".rjust(64, "0")
    assert two[64 * 4 :] == "1".rjust(64, "0") + "01".ljust(64, "0") + "0" * 64


def the_ipqchat_id_is_the_forge_pin():
    """The path-less review's A-2: the id the deploy probes as one PqChatStore must not answer is IPqChat's, the forge pin
    of PqChatTreeViews.t.sol (a stale literal would pass the negative probe); the control: another id is not the pin."""
    import re

    t = open(os.path.join(HERE, "..", "test", "pqchat", "PqChatTreeViews.t.sol")).read()
    pins = re.findall(r"type\(IPqChat\)\.interfaceId, bytes4\(0x([0-9a-f]{8})\)", t)
    assert pins == [d.IPQCHAT_ID], (pins, d.IPQCHAT_ID)
    assert "7b7acc12" not in pins


def local_rpc_refusals():
    """`local --out <dir> --rpc <url>` (review C-2, C-3): an empty <url> or a fifth argument other than `--rpc` is the usage,
    nothing started; a node that answers no account (none listening) is CHATSTORE_SEND, rc 1, no traceback."""
    for argv in (["local", "--out", "x", "--rpc", ""], ["local", "--out", "x", "--url", "http://127.0.0.1:9"]):
        try:
            d.main(argv)
        except SystemExit as e:
            assert e.code == d.__doc__, argv
        else:
            raise AssertionError(f"{argv}: not refused")
    err = io.StringIO()
    with tempfile.TemporaryDirectory() as t, contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        rc = d.main(["local", "--out", t, "--rpc", "http://127.0.0.1:9"])
    assert rc == 1 and "CHATSTORE_SEND" in err.getvalue(), (rc, err.getvalue())


TESTS = [
    release_pins_the_create2_address,
    salt_is_zero,
    local_init_hash_differs_refused,
    local_runtime_hash_differs_refused,
    pinned_code_there_is_done,
    deployed_code_hash_differs_refused,
    deployer_missing_refused,
    fork_gates_run_before_the_send,
    fuji_dry_run_needs_a_profile,
    fork_gate_on_the_stub,
    send_bound_to_the_gated_pair,
    local_runs_amsterdam,
    three_honest_nodes_agree,
    the_transaction_from_the_majority,
    cast_signs_what_was_asked,
    answers_of_another_type_named,
    book_written_at_the_final_block,
    book_entry_under_the_chain_key,
    probes_write_and_read,
    abi_encoding,
    the_ipqchat_id_is_the_forge_pin,
    local_rpc_refusals,
]


def main(names):
    tests = [t for t in TESTS if not names or t.__name__ in names]
    assert tests, f"no test named {names}"
    passed = 0
    for t in tests:
        try:
            t()
        except Exception:
            traceback.print_exc()
            print(f"FAIL {t.__name__}")
            continue
        passed += 1
        print(f"ok {t.__name__}")
    print(f"ok {passed}/{len(tests)}" if passed == len(tests) else f"FAILED {passed}/{len(tests)}")
    return 0 if passed == len(tests) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
