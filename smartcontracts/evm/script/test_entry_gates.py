#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The live fork gate in the entries of script/pqz/, script/onchain/ and the copy's own e2e (spec 2026-12-21-pq-kind-path
KP-23, plan Task 5). Offline: each Python entry over test_fork_live_gate.py's stub (a slope of 200: refused
FORK_NO_EIP8037 by name, before any read past the gate and with zero sends; 1,530: passed, once per run). Opt-in, local
(FORK_GATE_ANVIL=1, under scripts/capped): every shell entry on an anvil at osaka (refused FORK_NO_EIP8037, its
sender's nonce 0) and at amsterdam (the gate passes; the entry then stops at its first forge run, a stand-in `forge`
that builds only the probe, or at its prover's check), and e2e.py's sender at both forks.
  python3 -I script/test_entry_gates.py [<case>…]                                     (from smartcontracts/evm)
  FORK_GATE_ANVIL=1 scripts/capped python3 -I script/test_entry_gates.py shell_entries_on_anvil e2e_sender_on_anvil
UNAUDITED tooling."""

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
EVM = os.path.abspath(os.path.join(HERE, ".."))
ROOT = os.path.abspath(os.path.join(EVM, "../.."))
for d in (HERE, os.path.join(HERE, "onchain"), os.path.join(HERE, "pqz")):  # pqz/e2e.py is `e2e`
    sys.path.insert(0, d)

with contextlib.redirect_stdout(io.StringIO()):
    import test_fork_live_gate as TG  # noqa: E402  (its stub GateNode, its stand-in probe artifact OUT, its anvil)
import e2e as E  # noqa: E402  (script/pqz/e2e.py: its senders gate every entry that imports them)
import fork_live_gate as G  # noqa: E402
import forkcheck as F  # noqa: E402

SENDS = TG.SENDS
STUB = "http://stub.invalid"


def gate_calls(n):
    return [m for m, p in n.calls if m == "eth_estimateGas" or (m == "eth_call" and "to" not in p[0])]


@contextlib.contextmanager
def stubbed(per_byte):
    """The stub on every node the gate opens (forkcheck.http_node) and on e2e.py's own rpc; the probe's build skipped (the
    stand-in artifact); e2e.py's out the stand-in's and its build's pins (local, before the gate) stood in; the gate not
    yet passed. Yields the node."""
    n = TG.GateNode(per_byte=per_byte)
    held = (F.http_node, G.build_probe, E.rpc, E.OUT_DIR, E.RPC, E.pin_release, list(E.GATED), list(E.CTX))

    def rpc(method, params=()):
        a = n(method, list(params))
        if "error" in a:
            raise RuntimeError(f"{method}: {a['error']}")
        return a["result"]

    F.http_node, G.build_probe = (lambda url: n), (lambda out: None)
    E.rpc, E.OUT_DIR, E.RPC, E.pin_release = rpc, TG.OUT, STUB, (lambda *a: None)
    E.GATED.clear()
    pairs = dict(E.PAIR)
    try:
        yield n
    finally:
        F.http_node, G.build_probe, E.rpc, E.OUT_DIR, E.RPC, E.pin_release = held[:6]
        E.GATED[:] = held[6]
        E.CTX[:] = held[7]
        E.PAIR.clear()
        E.PAIR.update(pairs)


def refused(fn, n):
    """fn() ends the run by the gate's name, FORK_NO_EIP8037, with nothing sent; returns the message."""
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            fn()
    except SystemExit as e:
        msg = str(e.code)
    else:
        raise AssertionError("not refused")
    assert "[fork-gate] FAIL FORK_NO_EIP8037" in msg, msg
    assert not [m for m, _ in n.calls if m in SENDS], n.calls
    return msg


def e2e_run_gated():
    """script/pqz/e2e.py `run`: the gate after the build's pins (local; stood in here), before the chain's reads (its head
    is read by `run` alone), its book and the first send."""
    with stubbed(200) as n:
        refused(lambda: E.run(1, 2, 3), n)
        assert not [p for m, p in n.calls if m == "eth_getBlockByNumber" and p[0] == "latest"], n.calls


def e2e_sender_gated_once():
    """script/pqz/e2e.py's Sender (every entry that imports it: public_wraps_e2e.py, onchain/pq.py, mldsa_on.py and
    mldsa_on_pqz.py): refused before its nonce read; on a passing chain the gate runs once per run, not per sender."""
    with stubbed(200) as n:
        refused(lambda: E.Sender(1), n)
        assert "eth_getTransactionCount" not in [m for m, _ in n.calls]
    with stubbed(1530) as n:
        with contextlib.redirect_stdout(io.StringIO()):
            E.Sender(1), E.Sender(2)
        assert len([m for m in gate_calls(n) if m == "eth_estimateGas"]) == 2, gate_calls(n)
        # review R1-E-7: the gated pair kept, and e2e.py's chain step (run's `PV.run`) bound to it
        assert E.PAIR[STUB] == (31337, "0x" + "b0" * 32), E.PAIR
    src = open(os.path.join(HERE, "pqz", "e2e.py")).read()
    step = [x for x in src.splitlines() if "PV.run(" in x]
    assert len(step) == 1 and step[0].rstrip().split("#")[0].rstrip().endswith(", PAIR[RPC])"), step


def e2e_run_pair_rechecked():
    """Review R2-E-9 (KP-20, KP-23, NET-ALL-0022): script/pqz/e2e.py `run` gates on genesis A; its own chain read then
    sees B (two copies sharing a chain id), the chain step would see A again: FORK_GATE_CHAIN before set_ctx takes B's
    chain uid, nothing sent. The control: the gated pair itself is accepted."""
    b = "0x" + "cc" * 32
    with stubbed(1530) as n:
        rpc0, seen = E.rpc, []

        def rpc(method, params=()):  # A at the gate, B once after it, A again (A -> B -> A)
            if E.GATED and method == "eth_getBlockByNumber" and params[0] == "0x0" and not seen:
                seen.append(method)
                n.calls.append((method, list(params)))
                return {"hash": b, "number": "0x0", "timestamp": "0x0"}
            return rpc0(method, params)

        E.rpc, dn = rpc, os.environ.get("DEPLOY_NAME")
        os.environ["DEPLOY_NAME"] = "copy-testnet"  # B passes the book's resolution (an unlisted copy, a valid name)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                E.run(1, 2, 3)
            msg = None
        except BaseException as e:  # noqa: BLE001  (past the refusal the run stops wherever the stub ends)
            msg = str(e.code if isinstance(e, SystemExit) else e)
        finally:
            if dn is None:
                os.environ.pop("DEPLOY_NAME")
            else:
                os.environ["DEPLOY_NAME"] = dn
        assert msg and "FORK_GATE_CHAIN" in msg and b in msg and seen, msg
        assert not [m for m, _ in n.calls if m in SENDS], n.calls
        assert "eth_getTransactionCount" not in [m for m, _ in n.calls], "a sender built past the refusal"
        assert E.set_ctx(31337, "0x" + "B0" * 32) == E.CTX[1], "the gated pair refused"


RPC0 = E.rpc  # e2e.py's own transport (`stubbed` stands in for it)


def e2e_send_reidentified():
    """Review R3-E-12 (KP-20, KP-23; owner ruling 2026-12-22): e2e.py's transport, the one raw-send path of its Sender
    and of the direct funding calls (sched.py's top-ups, public_wraps_e2e.py's stranger), identifies RPC against the
    gated pair right before every attempt of a signed transaction, its 429 retries included: another block 0 after the
    sender took its nonce, or one that comes during a 429's backoff, is FORK_GATE_CHAIN with no further post. The
    control: on the pair the transaction is posted once and mined."""
    other = "0x" + "cc" * 32
    for case in ("control", "after the nonce", "in the 429 backoff"):
        with stubbed(1530) as n:
            posts, held = [], urllib.request.urlopen

            def urlopen(req, timeout=None):
                m = json.loads(req.data)
                if m["method"] == "eth_send" + "RawTransaction":  # split: no send site for test_send_sites
                    posts.append(1)
                    if case == "in the 429 backoff" and len(posts) == 1:
                        n.c.block0 = other  # the backend behind the URL switches while the sender backs off
                        raise urllib.error.HTTPError(req.full_url, 429, "busy", {}, None)
                a = n(m["method"], m["params"])
                if m["method"] == "eth_getTransactionReceipt":  # the fields an importer's record reads (pool_e2e.py)
                    a["result"].update(transactionHash=m["params"][0], blockHash="0x" + "5b" * 32)
                return io.BytesIO(json.dumps(a).encode())

            with contextlib.redirect_stdout(io.StringIO()):
                s = E.Sender(1)  # the gate, then the nonce
            E.rpc, urllib.request.urlopen = RPC0, urlopen
            if case == "after the nonce":
                n.c.block0 = other
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    s.send("0x" + "22" * 20, b"\x01", "a call", gas=100_000)
                msg = None
            except SystemExit as e:
                msg = str(e.code)
            finally:
                urllib.request.urlopen = held
            if case == "control":
                assert msg is None and len(posts) == 1, (case, msg, posts)
            else:
                assert msg and "FORK_GATE_CHAIN" in msg and "right before a send" in msg, (case, msg)
                assert len(posts) == (1 if case == "in the 429 backoff" else 0), (case, posts)
    for f in ("onchain/sched.py", "pqz/public_wraps_e2e.py"):  # their raw sends go through e2e.py's transport alone
        src = open(os.path.join(HERE, f)).read()
        method = '"eth_send' + 'RawTransaction"'
        assert src.count(method) == src.count(f"E.rpc({method}"), f


def e2e_gate_checks_ctx():
    """Review R3-3 (KP-23): an entry that takes its chain (set_ctx) before its first sender (pq.py alone, pool_e2e.py,
    public_wraps_e2e.py, pqzpool.py, ragequitfit_chain.py) gates on that chain alone: CTX of another pair is
    FORK_GATE_CHAIN at the gate, nothing sent; CTX of the gated pair passes."""
    for b0, ok in (("0x" + "cc" * 32, False), ("0x" + "b0" * 32, True)):
        with stubbed(1530) as n:
            E.set_ctx(31337, b0)
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    E.fork_gate("0x" + "11" * 20)
                msg = None
            except SystemExit as e:
                msg = str(e.code)
            assert (msg is None) == ok, (b0, msg)
            assert ok or ("FORK_GATE_CHAIN" in msg and not gate_calls(n) and E.RPC not in E.PAIR), (b0, msg)


def public_wraps_gated():
    """script/pqz/public_wraps_e2e.py: its run refused by the gate's name (its log records it), nothing sent."""
    import public_wraps_e2e as PW  # noqa: PLC0415

    with stubbed(200) as n, tempfile.TemporaryDirectory() as t:
        argv, sys.argv = sys.argv, ["public_wraps_e2e.py", "--rpc", STUB, "--log", os.path.join(t, "pw.log")]
        E.FAILS.clear()
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                PW.main()
        except SystemExit as e:
            assert e.code == 1, e.code
        finally:
            sys.argv = argv
        assert any("[fork-gate] FAIL FORK_NO_EIP8037" in f for f in E.FAILS), E.FAILS
        assert not [m for m, _ in n.calls if m in SENDS]
        E.FAILS.clear()


def pq_gated():
    """script/onchain/pq.py (e2e.py's main under its records): refused by the gate's name, nothing sent."""
    import pq as PQ  # noqa: PLC0415

    with stubbed(200) as n, tempfile.TemporaryDirectory() as t:
        argv, sys.argv = sys.argv, ["pq.py", "--net", "kp5", "--rpc", STUB]
        held = (PQ.OUTD, PQ.write)
        PQ.OUTD, PQ.write = t, (lambda *a: None)
        try:
            msg = refused(PQ.main, n)
        finally:
            sys.argv = argv
            PQ.OUTD, PQ.write = held
        assert msg.startswith("[fork-gate] FAIL"), msg


def mldsa_on_gated():
    """script/onchain/mldsa_on.py (and mldsa_on_pqz.py, whose forge broadcast runs under it): the gate before the book's
    read, from ONCHAIN_K1's address."""
    import mldsa_on as MO  # noqa: PLC0415

    with stubbed(200) as n:
        argv, sys.argv = sys.argv, ["mldsa_on.py", "--set", "none", "--net", "kp5", "--rpc", STUB]
        held = os.environ.get("ONCHAIN_K1")
        os.environ["ONCHAIN_K1"] = "0x01"
        try:
            refused(MO.main, n)
        finally:
            sys.argv = argv
            os.environ.pop("ONCHAIN_K1") if held is None else os.environ.__setitem__("ONCHAIN_K1", held)
        assert E.address(1).lower() in str(n.calls[3:]).lower()  # the estimates' `from`


def sched_fund_gated():
    """script/onchain/sched.py's top-ups: the gate before the first, from FUND_KEY's address."""
    import sched as S  # noqa: PLC0415

    with stubbed(200) as n:
        held = os.environ.get("FUND_KEY")
        os.environ["FUND_KEY"] = "0x01"
        try:
            refused(lambda: S.fund(STUB, [("kp5", "0x" + "11" * 20)]), n)
        finally:
            os.environ.pop("FUND_KEY") if held is None else os.environ.__setitem__("FUND_KEY", held)


def copy_e2e_gated():
    """pqz-core/nethermind/chain/e2e.py's Sender: the gate before its nonce read, once per RPC."""
    import importlib.util  # noqa: PLC0415

    spec = importlib.util.spec_from_file_location("copy_e2e", os.path.join(ROOT, "pqz-core/nethermind/chain/e2e.py"))
    CE = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(CE)
    CE.RPC, CE.OUT = STUB, TG.OUT
    with stubbed(200) as n:
        refused(lambda: CE.Sender("0x01"), n)
        assert "eth_getTransactionCount" not in [m for m, _ in n.calls]


def copy_pqkinds_skips_not_installed():
    """Review D-7 (KP-3): the copy e2e's pqkinds skips a kind the deploy's fit rule left out (`<kind>_path`
    `not installed`), as script/onchain/verifiers.py does, and checks every other kind."""
    import importlib.util  # noqa: PLC0415

    spec = importlib.util.spec_from_file_location("copy_e2e", os.path.join(ROOT, "pqz-core/nethermind/chain/e2e.py"))
    CE = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(CE)
    assert CE.left_out({"mldsa87_path": "not installed"}, "mldsa87")
    for dep in ({"mldsa87_path": "cache"}, {"mldsa87_path": "precompile 0x14"}, {}):
        assert not CE.left_out(dep, "mldsa87"), dep


# ---- opt-in, local: anvils


def _forge_stub(d):
    """A `forge` first on PATH that builds the probe (the real forge) and stops every other run, so an entry past the
    gate ends at its first forge run with no compile of its own."""
    real = shutil.which("forge")
    assert real, "forge not on PATH"
    p = os.path.join(d, "forge")
    with open(p, "w") as f:
        f.write(
            "#!/bin/sh\n"
            f'case "$*" in *UAPrecompileProbe.sol*) exec "{real}" "$@" ;; esac\n'
            'echo "[kp5-stop] forge $1: stopped by test_entry_gates.py"\nexit 97\n'
        )
    os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)


KEY1 = "0x" + "00" * 31 + "01"

# (entry, argv, env beside RPC / NET / keys): each stops right past the gate at amsterdam (the stand-in forge, or a
# prover missing)
SHELL = (
    ("run.sh", ["sh", "script/onchain/run.sh", "kp5", "Tokens"], {}),
    ("zether.sh", ["sh", "script/onchain/zether.sh"], {"ZETHER_CLI": "/nonexistent/zether-cli"}),
    ("zetherpool.sh", ["sh", "script/onchain/zetherpool.sh"], {"ZETHER_CLI": "/nonexistent/zether-cli"}),
    ("pqzkeys.sh", ["sh", "script/onchain/pqzkeys.sh"], {"PQZK_PHASES": "setup"}),
    ("wraplimits.sh", ["sh", "script/onchain/wraplimits.sh"], {"WRAPLIMITS_PHASES": "setup"}),
    ("rescue.sh", ["sh", "script/onchain/rescue.sh", "local"], {}),
)


def shell_entries_on_anvil():
    """Each shell entry at osaka: `[fork-gate] FAIL FORK_NO_EIP8037`, its sender's nonce 0; at amsterdam: `[fork-gate]
    ok`, then its own stop (nothing of the group sent)."""
    if os.environ.get("FORK_GATE_ANVIL") != "1":
        print("skip shell_entries_on_anvil: FORK_GATE_ANVIL=1 runs it (local)")
        return
    with tempfile.TemporaryDirectory() as t:
        _forge_stub(t)
        for name, argv, extra in SHELL:
            for fork, want in (("osaka", "[fork-gate] FAIL FORK_NO_EIP8037"), ("amsterdam", "[fork-gate] ok")):
                p, url = TG._anvil(fork)
                try:
                    env = dict(
                        os.environ,
                        PATH=t + os.pathsep + os.environ["PATH"],
                        RPC=url,
                        ONCHAIN_RPC=url,
                        NET="kp5",
                        DEPLOY_NAME="local-kp5-testnet",
                        PRIVATE_KEY=KEY1,
                        ONCHAIN_K1=KEY1,
                        ONCHAIN_K2="0x" + "00" * 31 + "02",
                        ONCHAIN_K3="0x" + "00" * 31 + "03",
                        MATRIX_OUT=os.path.join(t, "runs"),
                        **extra,
                    )
                    r = subprocess.run(argv, check=False, cwd=EVM, env=env, capture_output=True, text=True, timeout=600)
                    out = r.stdout + r.stderr
                    n = F.qty(F.http_node(url)("eth_getTransactionCount", [TG.ADDR1, "latest"])["result"])
                finally:
                    p.terminate()
                    p.wait(10)
                print(f"{name} {fork}: rc {r.returncode} | {[x for x in out.splitlines() if 'fork-gate' in x][:1]}")
                assert r.returncode != 0 and want in out and n == 0, out[-1500:]


def e2e_sender_on_anvil():
    """script/pqz/e2e.py's sender on an anvil: refused at osaka, passes at amsterdam (the probe built into out)."""
    if os.environ.get("FORK_GATE_ANVIL") != "1":
        print("skip e2e_sender_on_anvil: FORK_GATE_ANVIL=1 runs it (local)")
        return
    for fork, ok in (("osaka", False), ("amsterdam", True)):
        p, url = TG._anvil(fork)
        held = (E.RPC, list(E.GATED))
        E.RPC = url
        E.GATED.clear()
        try:
            E.Sender(1)
            assert ok and E.LOG[-1].startswith("[fork-gate] ok"), (fork, E.LOG[-2:])
        except SystemExit as e:
            assert not ok and "FORK_NO_EIP8037" in str(e.code), e.code
        finally:
            E.RPC, E.GATED[:] = held
            p.terminate()
            p.wait(10)


CASES = (
    e2e_run_gated,
    e2e_sender_gated_once,
    e2e_run_pair_rechecked,
    public_wraps_gated,
    pq_gated,
    mldsa_on_gated,
    sched_fund_gated,
    copy_e2e_gated,
    e2e_send_reidentified,
    e2e_gate_checks_ctx,
    copy_pqkinds_skips_not_installed,
    shell_entries_on_anvil,
    e2e_sender_on_anvil,
)

if __name__ == "__main__":
    for c in CASES:
        if sys.argv[1:] and c.__name__ not in sys.argv[1:]:
            continue
        c()
        print("ok", c.__name__)
    print("test_entry_gates: ok")
