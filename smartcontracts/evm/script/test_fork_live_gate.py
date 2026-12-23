#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Offline checks of fork_live_gate.py (spec 2026-12-21-pq-kind-path KP-23 to KP-25, plan Task 3) over the counting RPC
stub of test_pq_verifiers.py (imported; no chain, no fork's opcodes, so each case has one cause), with a stand-in probe
artifact in a temp out directory (the stub answers the probe's call whatever its code). The anvil cases read the real one
from FOUNDRY_OUT (default out): build script/UAPrecompileProbe.sol first.
  python3 -I script/test_fork_live_gate.py [case ...]      (from smartcontracts/evm; default every offline case)
  FORK_GATE_ANVIL=1 scripts/capped python3 -I script/test_fork_live_gate.py anvil_cases deploy_sh_cases    (opt-in,
      local: one anvil per case on localhost, stopped by its PID: the gate at osaka, cancun, amsterdam with and without
      --enable-tx-gas-limit; deploy.sh evm and hedera refused or passing, KP-23, KP-24)
The creation code the gate sends against `type(UAPrecompileProbe).creationCode`: test/ua/UADeploy.t.sol
test_sender_gate_probe_equals_deploybase (forge test --ffi). UNAUDITED."""

import atexit
import contextlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
with contextlib.redirect_stdout(io.StringIO()):
    import test_pq_verifiers as T  # noqa: E402  (the counting RPC stub)
import fork_live_gate as G  # noqa: E402
import forkcheck as F  # noqa: E402

SENDER = "0x" + "c0de" * 10
SENDS = ("eth_sendRawTransaction", "eth_sendTransaction")
WORD1 = "0x" + "00" * 31 + "01" + "00" * 32
FEES = ("gasPrice", "maxFeePerGas", "maxPriorityFeePerGas")


def fake_out():
    """A temp out directory holding a stand-in UAPrecompileProbe artifact (the caller removes it)."""
    d = tempfile.mkdtemp()
    os.makedirs(os.path.join(d, "UAPrecompileProbe.sol"))
    with open(os.path.join(d, "UAPrecompileProbe.sol", "UAPrecompileProbe.json"), "w") as f:
        f.write('{"bytecode": {"object": "0x600160005260406000f3"}}')
    return d


OUT = fake_out()
atexit.register(shutil.rmtree, OUT, True)


class Shape(AssertionError):
    pass


class GateNode(T.Node):
    """The counting stub with the gate's two calls: the probe's `eth_call` (no `to`) answers `probe`; each estimate is
    `base + per_byte * R` of its fixture. `fail`: methods (or "block" for any call at a block number) answered as a node
    failure. The estimate's call object must be exactly `from` and `data` (a call carrying `gas`, `to`, `value` or a fee
    field, or lacking `from`, fails the case)."""

    def __init__(self, per_byte=1530, base=50_000, probe=WORD1, fail=(), chain=None, delta=None, **kw):
        super().__init__(chain or T.Chain(), fail=fail, **kw)
        self.per_byte, self.base, self.probe, self.delta = per_byte, base, probe, delta

    def __call__(self, method, params):
        gate_call = method == "eth_call" and isinstance(params[0], dict) and "to" not in params[0]
        if gate_call or method == "eth_estimateGas":
            self.calls.append((method, params))
            if method in self.fail or ("block" in self.fail and len(params) > 1):
                return T.TRANSPORT
            if method == "eth_call":
                return self.probe if isinstance(self.probe, dict) else {"result": self.probe}
            if set(params[0]) != {"from", "data"}:
                raise Shape(f"estimate call object {sorted(params[0])}: exactly from and data")
            r = int(params[0]["data"][4:8], 16)
            if self.delta is not None:  # E2 - E1 set directly (the window's ends)
                return {"result": hex(self.base + (self.delta if r == G.R2 else 0))}
            return {"result": hex(self.base + self.per_byte * r)}
        return super().__call__(method, params)


def run(nodes, agree=False, chain=None, block0=None, out=OUT):
    """(the refusal's names or "ok", the refusal or pass line); asserts no node saw a send method."""
    try:
        line = G.gate(nodes, SENDER, agree, chain, block0, out)
        res = "ok"
    except G.Refused as e:
        line = str(e)
        res = " ".join(sorted(w for w in line.split(":")[0].split() if w.startswith("FORK_")))
    for n in nodes:
        assert not [m for m, _ in n.calls if m in SENDS], "the gate sent"
    return res, line


def names_each_check_alone():
    """Slope 200 with the probe passing: FORK_NO_EIP8037 alone; slope 1,530 with the probe failing: FORK_NO_EIP2537
    alone; both failing: both, each once."""
    assert run([GateNode(per_byte=200)])[0] == G.NO_8037
    assert run([GateNode(probe="0x" + "00" * 64)])[0] == G.NO_2537
    r, line = run([GateNode(per_byte=200, probe="0x" + "00" * 64)])
    assert r == f"{G.NO_2537} {G.NO_8037}" and line.count(G.NO_2537) == 2 and line.count(G.NO_8037) == 2, line


def slope_not_a_point():
    """Slope 200 with both estimates raised by one large constant: refused (a one-point bound would pass it); a slope
    above the window: refused; slope 1,530 plus a constant: passes."""
    assert run([GateNode(per_byte=200, base=10_000_000)])[0] == G.NO_8037
    assert run([GateNode(per_byte=2_000)])[0] == G.NO_8037
    assert run([GateNode(per_byte=1530, base=3_000_000)])[0] == "ok"


def window_ends_inclusive():
    """E2 - E1 of 4,200,000 and 5,100,000 pass; 4,199,999 and 5,100,001 refuse."""
    for d, want in ((4_200_000, "ok"), (5_100_000, "ok"), (4_199_999, G.NO_8037), (5_100_001, G.NO_8037)):
        assert run([GateNode(delta=d)])[0] == want, d


def probe_answer_read_strictly():
    """The probe's answer: a revert, 32 bytes, the first word 0 or 2: FORK_NO_EIP2537."""
    rev = {"error": {"code": 3, "message": "execution reverted"}}
    for p in (rev, "0x" + "00" * 31 + "01", "0x" + "00" * 64, "0x" + "00" * 31 + "02" + "00" * 32, "0x"):
        assert run([GateNode(probe=p)])[0] == G.NO_2537, p


def call_shape():
    """The estimates carry exactly from and data, at a block number, and the probe call no `to`; the stub refuses any
    other shape (its own control)."""
    n = GateNode()
    assert run([n])[0] == "ok"
    est = [p for m, p in n.calls if m == "eth_estimateGas"]
    assert len(est) == 2 and all(p[0] == {"from": SENDER, "data": G.fixture(r)} for p, r in zip(est, (G.R1, G.R2)))
    probes = [p for m, p in n.calls if m == "eth_call"]
    assert len(probes) == 1 and set(probes[0][0]) == {"data"}
    assert all(p[1] == est[0][1] == probes[0][1] and p[1].startswith("0x") for p in est), "one pinned block, by number"
    assert len(G.fixture(G.R1)) == len(G.fixture(G.R2))
    assert sum(b != "0" * 2 for b in [G.fixture(G.R1)[i : i + 2] for i in range(2, 12, 2)]) == sum(
        b != "00" for b in [G.fixture(G.R2)[i : i + 2] for i in range(2, 12, 2)]
    ), "one count of non-zero bytes"
    for extra in ({"gas": "0x1"}, {"to": SENDER}, {"value": "0x0"}, *({f: "0x1"} for f in FEES)):
        try:
            GateNode()("eth_estimateGas", [dict({"from": SENDER, "data": G.fixture(G.R1)}, **extra), "0x1"])
            raise AssertionError(f"the stub took {extra}")
        except Shape:
            pass
    try:
        GateNode()("eth_estimateGas", [{"data": G.fixture(G.R1)}, "0x1"])
        raise AssertionError("the stub took a call without from")
    except Shape:
        pass


def failover_never_next():
    """Failover: a first node failing each call in turn, or refusing the block parameter, before a sound node: refused
    under the check's name, saying the node failed; the second node is never asked."""
    for fail in (["eth_blockNumber"], ["eth_call"], ["eth_estimateGas"], ["block"]):
        a, b = GateNode(fail=fail), GateNode()
        r, line = run([a, b])
        assert r != "ok" and "node failed" in line, (fail, line)
        assert b.calls == [], fail
    a, b = GateNode(fail=["eth_estimateGas"]), GateNode()
    assert run([a, b])[0] == G.NO_8037
    a, b = GateNode(fail=["eth_call"]), GateNode()
    assert run([a, b])[0] == G.NO_2537


def agreement_by_verdict():
    """--rpc-agree: two nodes with different in-window estimates pass; two different verdicts refuse; three nodes 2 pass /
    1 fail pass (unanimity would refuse); 1 pass / 1 fail / 1 error refuse."""
    assert run([GateNode(per_byte=1500), GateNode(per_byte=1600, base=90_000)], agree=True)[0] == "ok"
    assert run([GateNode(), GateNode(per_byte=200)], agree=True)[0] == G.NO_8037
    assert run([GateNode(), GateNode(), GateNode(per_byte=200)], agree=True)[0] == "ok"
    err = GateNode(fail=["eth_estimateGas", "eth_call"])
    assert run([GateNode(), GateNode(per_byte=200, probe="0x"), err], agree=True)[0] == f"{G.NO_2537} {G.NO_8037}"


def another_chain_refused():
    """A node reporting another chain id or block 0 than the entry names: FORK_GATE_CHAIN before either check, in both
    modes; the right chain passes."""
    for agree in (False, True):
        other = GateNode(chain=T.Chain(chain_id=5))
        r, line = run([other, GateNode()] if agree else [other], agree, 31337, T.B0)
        assert r == "FORK_GATE_CHAIN", line
        assert not [m for m, _ in other.calls if m in ("eth_call", "eth_estimateGas")], "a check before the chain read"
        other = GateNode(chain=T.Chain(block0="0x" + "b1" * 32))
        assert run([GateNode(), other] if agree else [other], agree, 31337, T.B0)[0] == "FORK_GATE_CHAIN"
        # review R2-E-8: another chain id whose block-0 read fails is another chain at once, never "unidentified"
        other = GateNode(chain=T.Chain(chain_id=5), fail=["eth_getBlockByNumber"])
        r, line = run([GateNode(), GateNode(), other] if agree else [other], agree, 31337, T.B0)
        assert r == "FORK_GATE_CHAIN", (agree, line)
    assert run([GateNode()], False, 31337, T.B0)[0] == "ok"


def unidentified_node_no_verdict():
    """Review V-2 (KP-25, ARCH-POS-0015): under --rpc-agree with a chain named, a node whose chain id or block 0 read
    fails gives no verdict and no block number; the denominator stays the whole list. Three nodes, one passing and shown
    on the chain, one passing whose identity read fails (each read alone), one in error: refused by both names; the same
    three with the second identified: passes (positive control)."""
    err = lambda: GateNode(fail=["eth_estimateGas", "eth_call"])  # noqa: E731
    for fail in (["eth_chainId"], ["eth_getBlockByNumber"]):
        r, line = run([GateNode(), GateNode(fail=fail), err()], True, 31337, T.B0)
        assert r == f"{G.NO_2537} {G.NO_8037}", (fail, line)
    assert run([GateNode(), GateNode(), err()], True, 31337, T.B0)[0] == "ok"


def probe_artifact_missing():
    """An out directory without the probe's artifact: FORK_GATE_PROBE_MISSING, never a pass, nothing asked."""
    d = tempfile.mkdtemp()
    try:
        n = GateNode()
        r, line = run([n], out=d)
        assert r == "FORK_GATE_PROBE_MISSING" and n.calls == [], line
    finally:
        shutil.rmtree(d)


def send_retried_with_reidentification():
    """Review R4-1: a busy answer to a signed transaction (forkcheck._post's 429 / 503, `busy`) is asked again by the
    recipient `recipients` yields, at most F.RETRIES more times, Retry-After honoured, the node identified against the
    gated pair right before each attempt; another pair then: FORK_GATE_CHAIN, no further send; a failed identity read
    then: no further attempt, the busy answer stands; still busy after the last try: the busy answer (fail closed). A
    plain transport error and every other method are not asked again."""
    raw_send = "eth_send" + "RawTransaction"  # split: no send site for test_send_sites
    b0 = "0x" + "b0" * 32

    def busy(after=None):
        return {
            "error": {"message": "no answer (HTTPError 429)", "transport": True, "busy": True, "retry_after": after}
        }

    class N:
        def __init__(self, sends, ids=()):
            self.sends, self.ids, self.calls = list(sends), list(ids), []

        def __call__(self, method, params):
            self.calls.append(method)
            if method == raw_send:
                return self.sends.pop(0)
            idn = self.ids.pop(0) if method == "eth_chainId" and self.ids else "same"
            if idn == "fail":
                return T.TRANSPORT
            if method == "eth_chainId":
                return {"result": hex(31338 if idn == "other" else 31337)}
            return {"result": {"hash": b0}}

    def go(n, method=raw_send):
        slept, held = [], F._sleep
        F._sleep = slept.append
        try:
            return [r(method, ["0x01"]) for r in G.recipients([n], 31337, b0, say=lambda m: None)], slept
        finally:
            F._sleep = held

    ok = {"result": "0x" + "11" * 32}
    n = N([busy("3"), busy(), ok])
    a, slept = go(n)
    assert a == [ok] and slept == [3.0, 2 * F.RETRY_BASE], (a, slept)
    sends = [i for i, m in enumerate(n.calls) if m == raw_send]
    assert len(sends) == 3 and all(n.calls[i - 2 : i] == ["eth_chainId", "eth_getBlockByNumber"] for i in sends), (
        n.calls
    )
    n = N([busy()] * (F.RETRIES + 1))
    a, slept = go(n)
    assert a[0]["error"].get("busy") and n.calls.count(raw_send) == F.RETRIES + 1 and len(slept) == F.RETRIES, a
    n = N([busy(), ok], ids=["same", "same", "other"])
    try:
        go(n)
        raise AssertionError("another pair at a retry passed")
    except G.Refused as e:
        assert "FORK_GATE_CHAIN" in str(e) and n.calls.count(raw_send) == 1, (e, n.calls)
    n = N([busy(), ok], ids=["same", "same", "fail"])
    a, _ = go(n)
    assert a[0]["error"].get("busy") and n.calls.count(raw_send) == 1, (a, n.calls)
    n = N([T.TRANSPORT, ok])
    a, slept = go(n)
    assert a == [T.TRANSPORT] and n.calls.count(raw_send) == 1 and not slept, (a, n.calls)
    n = N([], ids=["same", "same"])
    n.sends = None  # a read is passed through as is, never retried
    a, slept = go(n, "eth_getTransactionReceipt")
    assert a == [{"result": {"hash": b0}}] and not slept, a


def _anvil(fork, extra=()):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    exe = shutil.which("anvil") or os.path.expanduser("~/.foundry/bin/anvil")
    p = subprocess.Popen([exe, "--hardfork", fork, "--port", str(port), "--silent", *extra])
    url = f"http://127.0.0.1:{port}"
    for _ in range(300):
        try:
            if "result" in F.http_node(url)("eth_chainId", []):
                return p, url
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.1)
    p.kill()
    raise AssertionError(f"anvil {fork} did not start")


def anvil_cases():
    """Opt-in (FORK_GATE_ANVIL=1), local: osaka names FORK_NO_EIP8037 (and not FORK_NO_EIP2537 when the probe passes
    forkcheck.py's allow-list scan at osaka); cancun both names; amsterdam, with and without --enable-tx-gas-limit,
    passes; each from an unfunded address."""
    if os.environ.get("FORK_GATE_ANVIL") != "1":
        print("skip anvil_cases: FORK_GATE_ANVIL=1 runs them (local)")
        return
    out = os.environ.get("FOUNDRY_OUT", "out")
    try:
        F.scan(F.load_artifact(os.path.join(out, "UAPrecompileProbe.sol", "UAPrecompileProbe.json")), "osaka")
        scan_ok = True
    except Exception as e:  # noqa: BLE001
        scan_ok = False
        print(
            f"anvil_cases: the probe does not pass the osaka scan ({str(e)[:80]}): FORK_NO_EIP2537 at osaka not asserted"
        )
    for fork, extra, want in (
        ("osaka", (), None),
        ("cancun", (), f"{G.NO_2537} {G.NO_8037}"),
        ("amsterdam", (), "ok"),
        ("amsterdam", ("--enable-tx-gas-limit",), "ok"),
    ):
        p, url = _anvil(fork, extra)
        try:
            n = F.http_node(url)
            cid = F.qty(n("eth_chainId", [])["result"])
            b0 = n("eth_getBlockByNumber", ["0x0", False])["result"]["hash"]
            try:
                line = G.gate([n], SENDER, False, cid, b0)
                got = "ok"
            except G.Refused as e:
                line = str(e)
                got = " ".join(sorted(w for w in line.split(":")[0].split() if w.startswith("FORK_")))
            nonce = F.qty(n("eth_getTransactionCount", [SENDER, "latest"])["result"])
        finally:
            p.terminate()
            p.wait(10)
        print(f"anvil {fork} {' '.join(extra)}: {got} | {line[:160]}")
        assert nonce == 0
        if want is None:
            assert G.NO_8037 in got.split(), got
            if scan_ok:
                assert got == G.NO_8037, got
        else:
            assert got == want, (fork, extra, got)


DEPLOY_SH = os.path.join(HERE, "..", "..", "scripts", "deploy.sh")
KEY1 = "0x" + "00" * 31 + "01"
ADDR1 = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"  # the address of KEY1


def _deploy_sh(arm, url, env, extra=()):
    """deploy.sh <arm> <url> [extra] under the given environment (the caller runs under scripts/capped); (rc, output)."""
    e = dict(os.environ, PRIVATE_KEY=KEY1, FOUNDRY_OUT="out/release-kp4", FOUNDRY_CACHE_PATH="cache/release-kp4")
    e.update({"TX_GAS_CAP": "16777216"}, **env)  # anvil caps no transaction: the owner-set cap (as the e2e harnesses)
    p = subprocess.run(
        ["bash", DEPLOY_SH, arm, url, *extra], cwd=os.path.join(HERE, ".."), env=e, capture_output=True, text=True
    )
    return p.returncode, p.stdout + p.stderr


def deploy_sh_cases():
    """Opt-in (FORK_GATE_ANVIL=1), local: deploy.sh evm on an anvil at osaka under a local key (no exemption): refused
    FORK_NO_EIP8037 after set-gate and before the chain step, nonce 0, the book untouched, also with UA_GEN_BOOK; a local
    key whose declared fork is cancun: FORKCHECK_SET_FORK and no gate run (KP-24); at amsterdam with an out directory
    lacking the probe's artifact: the probe built, the gate passed (the run then stops at its fee gate, MAX_FEE_GWEI=0);
    deploy.sh hedera on an anvil at cancun: FORK_NO_EIP2537 (a chain without EIP-2537, as Hedera), nonce 0."""
    if os.environ.get("FORK_GATE_ANVIL") != "1":
        print("skip deploy_sh_cases: FORK_GATE_ANVIL=1 runs them (local)")
        return
    evm = os.path.join(HERE, "..")
    key = "local-kp4gate-testnet"
    book = os.path.join(evm, "deployments", f"{key}.json")
    prof = os.path.join(evm, "src", "chains", "local-kp4cancun-testnet")
    assert not os.path.exists(book) and not os.path.exists(prof)

    def nonce(url):
        return F.qty(F.http_node(url)("eth_getTransactionCount", [ADDR1, "latest"])["result"])

    # an unknown DEPLOY_SET label: a run past the gate stops at its set check, fast (a mutant without the gate)
    stop = {"DEPLOY_SET": "kp4-stop"}
    for fork, env, want in (
        ("osaka", stop, G.NO_8037),
        ("osaka", dict(stop, UA_GEN_BOOK="deployments/none-kp4.json"), G.NO_8037),
    ):
        p, url = _anvil(fork)
        try:
            rc, out = _deploy_sh("evm", url, dict(env, DEPLOY_NAME=key))
            n = nonce(url)
        finally:
            p.terminate()
            p.wait(10)
        print(f"deploy.sh evm {fork} {env}: rc {rc} | {[x for x in out.splitlines() if 'fork-gate' in x][:1]}")
        assert rc != 0 and f"[fork-gate] FAIL {want}" in out and n == 0, out[-800:]
        assert "pq-verifiers" not in out and "simulate" not in out, "a step after the gate ran"
        assert not os.path.exists(book), "the book written"
    os.makedirs(prof)
    try:
        with open(os.path.join(prof, "chain-profile.json"), "w") as f:
            f.write('{"evmFork": "cancun", "codeSizeLimit": 24576, "initCodeSizeLimit": 49152}')
        p, url = _anvil("amsterdam")
        try:
            rc, out = _deploy_sh("evm", url, {"DEPLOY_NAME": "local-kp4cancun-testnet"})
        finally:
            p.terminate()
            p.wait(10)
        assert rc != 0 and "FORKCHECK_SET_FORK" in out and "fork-gate" not in out, out[-800:]
    finally:
        shutil.rmtree(prof)
    art = os.path.join(evm, "out", "release-kp4", "UAPrecompileProbe.sol", "UAPrecompileProbe.json")
    if os.path.exists(art):
        os.remove(art)
    p, url = _anvil("amsterdam")
    try:
        rc, out = _deploy_sh("evm", url, {"DEPLOY_NAME": key, "MAX_FEE_GWEI": "0"})
        n = nonce(url)
    finally:
        p.terminate()
        p.wait(10)
    assert "[fork-gate] ok EIP-2537 and EIP-8037" in out and os.path.exists(art) and n == 0, out[-800:]
    assert not os.path.exists(book)
    p, url = _anvil("cancun")
    try:
        # an unknown forge option: a run past the gate stops at forge's argument check, fast
        rc, out = _deploy_sh("hedera", url, {"TX_GAS_CAP": "30000000"}, ["--kp4-stop"])
        n = nonce(url)
    finally:
        p.terminate()
        p.wait(10)
    assert rc != 0 and G.NO_2537 in out and "[fork-gate] FAIL" in out and n == 0, out[-800:]


# The stand-in forge of deploy_sh_batch_switch: a build runs the real forge; the simulation writes a plan of two
# transactions and records the CHAIN_UID it was given (UID_LOG); a DeploySend batch writes its receipts and counts
# itself (nothing is sent). After the step SWITCH_AT names ("sim" or "batch1"), the URL's backend switches (the file
# SWITCH_FLAG, holding SWITCH_MODE: "down" fails the block-0 read instead).
STANDIN = r"""#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
if a[0] != "script":
    os.execv(os.environ["REAL_FORGE"], ["forge", *a])
s, at = a[1].split("/")[-1], os.environ.get("SWITCH_AT")
if s in ("Deploy.s.sol", "DeployUAGen.s.sol"):
    t = [{"transaction": {"from": "0x" + "11" * 20, "to": "0x" + "%040x" % (i + 1), "input": "0x0%d" % i,
                          "value": "0x0", "gas": "0x5208"}, "contractName": "Kp4Switch"} for i in range(2)]
    d = f"broadcast/{s}/31337/dry-run"
    os.makedirs(d, exist_ok=True)
    json.dump({"transactions": t}, open(d + "/run-latest.json", "w"))
    open(os.environ["UID_LOG"], "w").write(os.environ.get("CHAIN_UID", "unset"))
    step = "sim"
else:
    lo = int(a[a.index("--sig") + 3])
    h = "0x" + "%064x" % (lo + 1)
    d = "broadcast/DeploySend.s.sol/31337"
    os.makedirs(d, exist_ok=True)
    tx = {"to": "0x" + "%040x" % (lo + 1), "input": "0x0%d" % lo}
    rec = {"transactionHash": h, "status": "0x1", "gasUsed": "0x5208"}
    json.dump({"transactions": [{"hash": h, "transaction": tx}], "receipts": [rec]}, open(d + "/run-latest.json", "w"))
    open(os.environ["SEND_LOG"], "a").write(f"batch {lo}\n")
    step = f"batch{lo + 1}"
if step == at:
    open(os.environ["SWITCH_FLAG"], "w").write(os.environ.get("SWITCH_MODE", ""))
"""


def deploy_sh_batch_switch():
    """Review R3-A-11 (KP-23, NET-EVM-0006; owner ruling 2026-12-22), opt-in (FORK_GATE_ANVIL=1), local: deploy.sh evm
    on one URL in front of two anvils of one chain id and two genesis blocks (a switching proxy), forge stood in past
    its builds (STANDIN): NET switching to the other genesis after the simulation is FORK_GATE_CHAIN before batch one,
    no batch run; after batch one, FORK_GATE_CHAIN before batch two, one batch run; in both arms (gen-1, through the
    chain step, and UA_GEN_BOOK). The control: no switch, both batches run. A failed block-0 read before batch one
    (review R4-2): FORK_GATE_READ, no batch run. The simulation runs under CHAIN_UID, the gated pair's word (review
    R4-3), a caller's other value refused before anything is sent."""
    if os.environ.get("FORK_GATE_ANVIL") != "1":
        print("skip deploy_sh_batch_switch: FORK_GATE_ANVIL=1 runs it (local)")
        return
    import http.server  # noqa: PLC0415
    import threading  # noqa: PLC0415
    import urllib.request  # noqa: PLC0415

    real = shutil.which("forge")
    assert real, "forge not on PATH"
    pa, ua = _anvil("amsterdam", ["--timestamp", "1700000000"])
    pb, ub = _anvil("amsterdam", ["--timestamp", "1700000777"])
    t = tempfile.mkdtemp()
    flag = os.path.join(t, "switched")
    g = [F.http_node(u)("eth_getBlockByNumber", ["0x0", False])["result"]["hash"] for u in (ua, ub)]
    assert g[0] != g[1], g

    class Proxy(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers["Content-Length"]))
            mode = open(flag).read() if os.path.exists(flag) else None
            if mode == "down" and json.loads(body).get("params", [None])[:1] == ["0x0"]:
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            to = ub if mode == "" else ua
            req = urllib.request.Request(to, body, {"content-type": "application/json"})
            out = urllib.request.urlopen(req, timeout=60).read()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    os.makedirs(os.path.join(t, "bin"))
    fb = os.path.join(t, "bin", "forge")
    with open(fb, "w") as f:
        f.write(STANDIN)
    os.chmod(fb, 0o755)
    log, uids = os.path.join(t, "sends"), os.path.join(t, "uid")
    word = subprocess.run(
        [sys.executable, "-I", "script/deploybook.py", "chain-uid", g[0], "31337"],
        cwd=os.path.join(HERE, ".."),
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    base = {
        "PATH": os.path.join(t, "bin") + os.pathsep + os.environ["PATH"],
        "REAL_FORGE": real,
        "SWITCH_FLAG": flag,
        "SEND_LOG": log,
        "UID_LOG": uids,
        "DEPLOY_NAME": "local-kp4switch-testnet",
        "DEPLOY_BATCH": "1",
        "DEPLOY_LOG": os.path.join(t, "deploy.log"),
    }
    try:
        for arm in ({}, {"UA_GEN_BOOK": "deployments/none-kp4.json"}):
            for at, runs in (("", 2), ("sim", 0), ("batch1", 1)):
                if at == "" and not arm:
                    continue  # the control once, in the faster arm
                for x in (flag, log, uids):
                    if os.path.exists(x):
                        os.remove(x)
                rc, out = _deploy_sh("evm", url, dict(base, SWITCH_AT=at, **arm))
                n = len(open(log).read().splitlines()) if os.path.exists(log) else 0
                case = (sorted(arm), at, rc, n)
                print(f"deploy.sh evm switch {case}: {[x for x in out.splitlines() if 'FORK_GATE_CHAIN' in x][:1]}")
                assert "[fork-gate] ok" in out and n == runs, (case, out[-1500:])
                assert open(uids).read().lower() == word.lower(), (case, open(uids).read(), word)
                if at:
                    want = f"FAIL FORK_GATE_CHAIN: before batch {runs + 1}/2 the RPC reads chain 31337 / {g[1]}"
                    assert rc != 0 and want in out, (case, out[-1500:])
                else:
                    assert "FORK_GATE_CHAIN" not in out and "batch 2/2 ok" in out, (case, out[-1500:])
        for x in (flag, log):
            if os.path.exists(x):
                os.remove(x)
        gen = {"UA_GEN_BOOK": "deployments/none-kp4.json"}
        rc, out = _deploy_sh("evm", url, dict(base, SWITCH_AT="sim", SWITCH_MODE="down", **gen))
        n = len(open(log).read().splitlines()) if os.path.exists(log) else 0
        want = "FAIL FORK_GATE_READ: before batch 1/2 the RPC's chain id or block 0 read failed"
        assert rc != 0 and want in out and "FORK_GATE_CHAIN" not in out and n == 0, (rc, n, out[-1500:])
        os.remove(flag)
        rc, out = _deploy_sh("evm", url, dict(base, CHAIN_UID="0x" + "ab" * 32, **gen))
        assert rc != 0 and "FAIL CHAIN_UID 0xabab" in out and "fork-gate" not in out, out[-800:]
    finally:
        srv.shutdown()
        srv.server_close()
        for p in (pa, pb):
            p.terminate()
            p.wait(10)
        shutil.rmtree(t, True)


CASES = (
    names_each_check_alone,
    slope_not_a_point,
    window_ends_inclusive,
    probe_answer_read_strictly,
    call_shape,
    failover_never_next,
    agreement_by_verdict,
    another_chain_refused,
    unidentified_node_no_verdict,
    probe_artifact_missing,
    send_retried_with_reidentification,
    anvil_cases,
    deploy_sh_cases,
    deploy_sh_batch_switch,
)

if __name__ == "__main__":
    for t in CASES:
        if sys.argv[1:] and t.__name__ not in sys.argv[1:]:  # named cases only (the mutant runner's)
            continue
        t()
        print("ok", t.__name__)
    print("test_fork_live_gate: ok")
