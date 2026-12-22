#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The live fork gate (NET-EVM-0006's Change of 2026-12-21, spec 2026-12-21-pq-kind-path KP-23 to KP-25): before any
transaction of a run, the chain itself must show EIP-2537 and EIP-8037, at one pinned block named by its number.
  - EIP-2537: an `eth_call` with no `to` of `UAPrecompileProbe`'s creation code, as `DeployBase._precompiles` asks it; the
    answer must be 64 bytes whose first word is 1. Anything else (a revert, another length, the word 0): FORK_NO_EIP2537.
  - EIP-8037: two `eth_estimateGas` of the fixture init code `PUSH2 R, PUSH0, RETURN` (R zero bytes of runtime; one length
    and one count of non-zero bytes for both sizes) at R1 = 1,000 and R2 = 4,000, each call object exactly `from` (the
    run's sender) and `data`. Passes iff 4,200,000 <= E2 - E1 <= 5,100,000 (the slope 1,400 to 1,700 gas per runtime byte,
    both ends inclusive, in integers; owner 2026-12-21, only the owner widens it); else FORK_NO_EIP8037.
Both checks always run; a refusal names every check that failed, once each. Nodes (ARCH-POS-0015): failover (default), one
node answers the whole gate and a call it fails refuses the run under that check's name (the next node is never asked);
`--rpc-agree`, each node a verdict per check from its own answers (a failed call: none), a check passing only on a strict
majority of "passes" among the listed nodes, at the block number a strict majority reaches; verdicts compared, never an
estimate's number. With `--chain` and `--block0`, a node reporting another chain is refused (FORK_GATE_CHAIN) before either
check; under `--rpc-agree` a node whose chain read fails gives no verdict and no block number (the list stays the
denominator). No exemption: every chain key is gated alike (the module takes no key). It sends nothing.
The probe's creation code is read from the forge artifact of script/UAPrecompileProbe.sol in the caller's out directory
(FOUNDRY_OUT, default out; deploy.sh exports out/release); a missing artifact is FORK_GATE_PROBE_MISSING. It builds
nothing: each entry builds the probe into that directory first (`build_probe`), or calls `entry`, which does it.
  python3 -I script/fork_live_gate.py <rpc>[,<rpc>…] --from <address> [--rpc-agree] [--chain <id> --block0 <hash>]
  python3 -I script/fork_live_gate.py <rpc>[,<rpc>…] --from <address> [--rpc-agree] --out <forge out>
      an entry that knows no chain of its own (plan Task 5): the probe built into <forge out>, the chain id and block 0
      hash read from the first node, then the gate on that chain
  python3 -I script/fork_live_gate.py probe-code     the probe's creation code the gate sends (UADeploy.t.sol, --ffi)
exit 0 with one line naming both checks passed, else 1 with the refusal names. UNAUDITED tooling."""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EVM = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import forkcheck as F  # noqa: E402

R1, R2 = 1_000, 4_000
LO, HI = 1_400 * (R2 - R1), 1_700 * (R2 - R1)  # 4,200,000 and 5,100,000
NO_2537, NO_8037 = "FORK_NO_EIP2537", "FORK_NO_EIP8037"


class Refused(Exception):
    """A named refusal: the message starts with the names of the checks that failed."""


def fixture(r):
    """PUSH2 r, PUSH0, RETURN: r zero bytes of runtime."""
    return "0x" + bytes([0x61, r >> 8, r & 0xFF, 0x5F, 0xF3]).hex()


def probe_code(out=None):
    """UAPrecompileProbe's creation code from the forge artifact in `out` (relative to smartcontracts/evm)."""
    out = out or os.environ.get("FOUNDRY_OUT", "out")
    path = os.path.join(EVM, out, "UAPrecompileProbe.sol", "UAPrecompileProbe.json")
    try:
        with open(path) as f:
            code = json.load(f)["bytecode"]["object"]
        if not code.startswith("0x") or len(code) < 4:
            raise ValueError("no bytecode")
        return code.lower()
    except (OSError, ValueError, KeyError, TypeError):
        raise Refused(
            f"FORK_GATE_PROBE_MISSING: no UAPrecompileProbe artifact in {out} (build script/UAPrecompileProbe.sol first)"
        ) from None


def build_probe(out):
    """An entry's build of script/UAPrecompileProbe.sol into its own forge out directory `out`, before the gate, on the
    default profile with a cache of its own (`<out>/.probe-cache`): a build of one file on the entry's cache drops the
    entry's script sources from it, so its next forge run would compile again (a remote run refuses that), and a release
    pair's cache is release.sh's stamp. Runs in the caller's scope (never a capped of its own)."""
    env = dict(os.environ, FOUNDRY_OUT=out, FOUNDRY_CACHE_PATH=os.path.join(out, ".probe-cache"))
    env.pop("FOUNDRY_PROFILE", None)
    p = subprocess.run(
        ["forge", "build", "script/UAPrecompileProbe.sol"], cwd=EVM, env=env, capture_output=True, text=True
    )
    if p.returncode != 0:
        raise Refused(f"FORK_GATE_PROBE_MISSING: the probe's build into {out} failed: {(p.stdout + p.stderr)[-300:]}")


def _call(node, method, params):
    """One call's result; None when the node fails or refuses it (an error, no answer, a malformed one)."""
    try:
        a = node(method, params)
    except Exception:  # noqa: BLE001 (a node that raises is a node that failed)
        return None
    if not isinstance(a, dict) or "error" in a or "result" not in a:
        return None
    return a["result"]


def eip2537(node, code, tag):
    """True / False, or None when the node failed the call (a revert is the node's answer: False)."""
    try:
        a = node("eth_call", [{"data": code}, tag])
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(a, dict) or ("error" not in a and "result" not in a):
        return None
    if "error" in a:
        return False if _revert(a["error"]) else None
    try:
        out = bytes.fromhex(F.data(a["result"])[2:])
    except F.BAD_ANSWER:
        return None
    return len(out) == 64 and int.from_bytes(out[:32], "big") == 1


def _revert(err):
    return (
        isinstance(err, dict)
        and not err.get("transport")
        and (err.get("code") == 3 or "revert" in str(err.get("message", "")).lower())
    )


def eip8037(node, sender, tag):
    """(verdict, E2 - E1): True / False, or None when an estimate failed."""
    est = []
    for r in (R1, R2):
        e = _call(node, "eth_estimateGas", [{"from": sender, "data": fixture(r)}, tag])
        try:
            est.append(F.qty(e))
        except F.BAD_ANSWER:
            return None, None
    d = est[1] - est[0]
    return LO <= d <= HI, d


def _same_chain(node, chain, block0):
    """True when the node reports (chain, block0); False when it reports another; None when it fails the read. Another
    chain id is False at once, whatever its block-0 read would do (review R2-E-8)."""
    try:
        cid = F.qty(_call(node, "eth_chainId", []))
    except (*F.BAD_ANSWER,):
        return None
    if cid != int(chain):
        return False
    try:
        b0 = F.data((_call(node, "eth_getBlockByNumber", ["0x0", False]) or {})["hash"])
    except (*F.BAD_ANSWER,):
        return None
    return b0 == block0.lower()


def recipients(nodes, chain, block0, say=print):
    """The senders' recipients of one signed transaction (KP-23, ARCH-POS-0015; owner ruling 2026-12-22, reviews
    R3-E-10, R3-E-11, R4-1): every node identified first (a node on another pair refuses before any send), then each
    yielded only right after its own identity read, so the caller's first attempt follows it; a busy answer to the send
    is asked again by the node yielded (`_retrying`), identified again before each attempt. Another pair: Refused
    FORK_GATE_CHAIN; a failed identity read: the node left out, said.
    Accepted residual (spec §7): a backend switch to the same chain id between this read and the write."""
    ids = [_same_chain(n, chain, block0) for n in nodes]
    if False in ids:
        raise Refused(
            f"FORK_GATE_CHAIN: node {ids.index(False) + 1} reports another chain than {chain} / {block0}; nothing sent"
        )
    for i, n in enumerate(nodes):
        same = _same_chain(n, chain, block0) if ids[i] else None
        if same is False:
            raise Refused(
                f"FORK_GATE_CHAIN: node {i + 1} reports another chain than {chain} / {block0} right before its send"
            )
        if same:
            yield _retrying(n, i, chain, block0)
        else:
            say(f"[fork-gate] node {i + 1} left out of the send: its identity read failed")


def _retrying(n, i, chain, block0):
    """Node `n` (number i + 1 of the list), whose busy answer (forkcheck._post: a 429 / 503 to a signed transaction) is
    asked again as script/pqz/e2e.py's transport does (review R4-1): at most F.RETRIES more attempts, Retry-After
    honoured (F._retry_delay), the node identified against the pair right before each. Another pair: Refused
    FORK_GATE_CHAIN, no further send; a failed identity read: no further attempt. The last answer stands: still busy is
    a failed send (fail closed). Every other answer and method passes through."""

    def node(method, params):
        a = n(method, params)
        for attempt in range(F.RETRIES):
            e = a.get("error") if isinstance(a, dict) else None
            if not (isinstance(e, dict) and e.get("busy") is True):
                break
            F._sleep(F._retry_delay(e.get("retry_after"), attempt))
            same = _same_chain(n, chain, block0)
            if same is False:
                raise Refused(
                    f"FORK_GATE_CHAIN: node {i + 1} reports another chain than {chain} / {block0} before a retried send"
                )
            if same is None:
                break
            a = n(method, params)
        return a

    return node


def _unidentified(method, params):
    """A node whose chain read failed, under --rpc-agree: it answers nothing (no block number, no verdict)."""
    return {"error": {"message": "the node's chain read failed: no verdict", "transport": True}}


def gate(nodes, sender, agree=False, chain=None, block0=None, out=None):
    """The gate over `nodes` (callables method, params -> JSON-RPC answer). Returns the pass line; raises Refused."""
    if not nodes:
        raise Refused(f"{NO_2537} {NO_8037}: no node")
    code = probe_code(out)
    nodes = list(nodes)
    asked = nodes if agree else nodes[:1]  # failover: one node answers the whole gate, the next is never asked
    if chain is not None:
        for i, n in enumerate(asked):
            same = _same_chain(n, chain, block0)
            if same is False:
                raise Refused(
                    f"FORK_GATE_CHAIN: node {i + 1} reports another chain than {chain} / {block0}, nothing asked"
                )
            if same is None and not agree:
                raise Refused(f"{NO_2537} {NO_8037}: the node failed the chain read (failover: the next is not asked)")
            if same is None:  # review V-2: not shown on the chain, no vote; the list stays the denominator
                asked[i] = _unidentified
    if agree:
        try:
            number = F.majority_number(nodes, "eth_blockNumber", [])
        except F.ForkError as e:
            raise Refused(f"{NO_2537} {NO_8037}: no pinned block ({e})") from None
    else:
        try:
            number = F.qty(_call(nodes[0], "eth_blockNumber", []))
        except F.BAD_ANSWER:
            raise Refused(
                f"{NO_2537} {NO_8037}: the node failed eth_blockNumber (failover: the next is not asked)"
            ) from None
    tag = hex(number)
    v2537, v8037, deltas = [], [], []
    for n in asked:
        v2537.append(eip2537(n, code, tag))
        v, d = eip8037(n, sender, tag)
        v8037.append(v)
        deltas.append(d)
    failed = []
    for name, vs in ((NO_2537, v2537), (NO_8037, v8037)):
        if agree:
            ok = 2 * sum(v is True for v in vs) > len(nodes)
            why = f"{sum(v is True for v in vs)} of {len(nodes)} nodes pass, {sum(v is None for v in vs)} failed"
        else:
            ok = vs[0] is True
            why = (
                "the node failed the call (failover: the next is not asked)"
                if vs[0] is None
                else "the chain answers no"
            )
        if not ok:
            failed.append((name, why))
    if failed:
        d = ", ".join(str(x) for x in deltas)
        raise Refused(
            " ".join(n for n, _ in failed)
            + f": at block {number}: "
            + "; ".join(f"{n} {w}" for n, w in failed)
            + f" (E2 - E1: {d}; window {LO:,} to {HI:,}); nothing sent"
        )
    return f"[fork-gate] ok EIP-2537 and EIP-8037 at block {number} ({len(asked)} node(s); E2 - E1: {deltas})"


def first_chain(nodes):
    """(chain id, block 0 hash) read from the first node; a failed read refuses by both names."""
    try:
        cid = F.qty(_call(nodes[0], "eth_chainId", [])) if nodes else None
        b0 = F.data((_call(nodes[0], "eth_getBlockByNumber", ["0x0", False]) or {})["hash"]) if nodes else None
    except (*F.BAD_ANSWER,):
        cid = None
    if cid is None:
        raise Refused(f"{NO_2537} {NO_8037}: the first node gave no chain (chain id, block 0); nothing sent")
    return cid, b0


def entry(nodes, sender, out, agree=False):
    """An entry's gate (plan Task 5): the chain id and block 0 hash read from the first node (`first_chain`), the probe
    built into `out`, then `gate` on that chain. Returns the pass line; raises Refused."""
    cid, b0 = first_chain(nodes)
    build_probe(out)
    return gate(nodes, sender, agree, cid, b0, out)


def main(argv):
    if argv == ["probe-code"]:  # the creation code the gate sends (UADeploy.t.sol compares it, --ffi)
        try:
            print(probe_code())
        except Refused as e:
            sys.exit(f"[fork-gate] FAIL {e}")
        return
    if not argv or argv[0].startswith("-") or "--from" not in argv:
        sys.exit(__doc__)
    a = argv[1:]

    def opt(name):
        if name not in a:
            return None
        i = a.index(name)
        if i + 1 >= len(a):
            sys.exit(f"{name} needs a value")
        return a[i + 1]

    chain, block0 = opt("--chain"), opt("--block0")
    if (chain is None) != (block0 is None):
        sys.exit("--chain and --block0 go together")
    nodes = [F.http_node(u) for u in argv[0].split(",") if u]
    out = opt("--out")
    if out is not None and chain is not None:
        sys.exit("--out reads the chain from the first node: no --chain / --block0 with it")
    try:
        if out is not None:
            print(entry(nodes, opt("--from"), out, "--rpc-agree" in a), flush=True)
        else:
            print(gate(nodes, opt("--from"), "--rpc-agree" in a, chain, block0), flush=True)
    except Refused as e:
        print(f"[fork-gate] FAIL {e}", flush=True)
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
