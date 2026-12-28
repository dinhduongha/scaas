#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""deploy.sh evm's chain step, a sender (fndsa-precompile FP-9 "The chain step is a sender" and "Reads", FP-13's same rule;
owner 2026-11-15 for the `0x0142` verifier). Run before Deploy.s.sol: forge's EVM has none of the chain's own precompiles.
  - The PQ verify kinds' wrappers (`MldsaVerifier` for mldsa44 / 65 / 87, `FndsaVerifier` for fndsa512 / 1024): for each
    kind whose flag is `on` (MLDSA_PRECOMPILE, FNDSA_PRECOMPILE: on|off, default on), whose candidate the chain profile
    lists and has activated, and whose wrapper address holds no code, the creation is simulated by `eth_call` with the
    transaction it would send, at one pinned block. A revert refuses by name, `PQ_PROBE_FAILED <kind>`, nothing sent,
    never a fall back to Solidity. The address is `DeployBase._pqWrapper`'s (`wrapper_address`; UADeploy.t.sol compares
    the two per kind and cap): the CREATE2 through the deterministic deployer with DEPLOY_SALT of the wrapper's init code
    with the kind, the kind's own address, its probe rows and `PqUA.probeGas` of the precompile cap. The chain profile is
    `DeployBase._chainProfile`'s: the `chain-uids.json` row of (chain id, block-zero hash); else, only on a chain id of
    `DeployBase._isTestChain`'s list (`is_test_chain`, compared by UADeploy.t.sol), the run-time profile
    PQ_TEST_PROFILE_JSON whose key is that pair; else none. It runs no probe rows of its own, checks no cap and prints
    nothing `DeployBase` reads: `DeployBase` finds each wrapper by its address.
  - The `0x0142` verifier (`PqzKeyVerifier`) keeps its selection (the `PQZ` precompile answers OP_SELFTEST with the
    set's hash), its release gas gate, its check (`isSupportedOnThisChain()`) and its env line `PQZ_KEY_VERIFIER=`; its
    creation goes after every simulation.
Reads (ARCH-POS-0015): the node list `<rpc>[,<rpc>…]`; one read takes the chain id, block 0, the pinned block (number
and hash), the code at each address and the simulations, every block-bound call at the pinned block's hash. Failover (the
default): one node answers the whole read; a node that fails restarts the whole read on the next one. `--rpc-agree`:
every node reads at the block number a strict majority reaches, and a strict majority must give the same complete
answer, the block hash included. A read no node completes, or one without agreement, is `PQ_READ_FAILED`, nothing sent;
`PQ_PROBE_FAILED` names only a revert a read returned. A creation is signed once and the same bytes go to every node.
With UA_GEN_BOOK deploy.sh does not run this step (FP-9: a later generation sends no wrapper).
  PRIVATE_KEY=<deployer> [DEPLOY_SALT=…] [FOUNDRY_OUT=out] python3 -I script/pq_verifiers.py <rpc>[,<rpc>…] [--rpc-agree]
      [--chain <id> --block0 <hash>]: an entry (KP-23): the live fork gate (fork_live_gate.py) first, always; alone on
      the chain its first node names (the probe built into FOUNDRY_OUT), with --chain / --block0 on that pair; the run is
      then bound to the gated pair: read and sent only through the nodes reporting it, each node's own pair checked in
      the read too and every node again right before each send, another pair refused FORK_GATE_CHAIN, nothing sent
      (review V-1, V-6, R1-E-7, R2-E-8). deploy.sh evm gates
      the pair itself and imports `deploy_sh`, the same step bound to it without a second gate (review R1-A-9)
  PQ_VERIFIERS=kinds: the five kinds' wrappers only, no 0x0142 verifier (mldsaalt.sh, FP-11)
  python3 -I script/pq_verifiers.py address <j> <candidate> <cap>    the wrapper address of kind j (0-4) (UADeploy.t.sol)
  python3 -I script/pq_verifiers.py is-test-chain <id>...           y / n per id (UADeploy.t.sol)
stdout: `PQZ_KEY_VERIFIER=<address>` for deploy.sh and `[deploy] pq-verifiers …` progress lines; e2e.py's check lines go
to stderr. Never a key, never a URL. Exit 1 on a refusal. UNAUDITED tooling."""

import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "pqz"))
sys.path.insert(0, HERE)
import e2e as E  # noqa: E402  (before deploybook, whose path holds pqz-core/nethermind/chain's e2e.py)
import deploybook  # noqa: E402
import forkcheck as F  # noqa: E402
import fork_live_gate as FG  # noqa: E402
from pq_probe_gas import probe_gas  # noqa: E402

E.log = lambda s: (print(s, file=sys.stderr, flush=True), E.LOG.append(s))  # e2e.py's lines off stdout

# DeployBase._pqKind / _pqName / _pqPrecompileCap, index j
KINDS = ((0x0130, "mldsa44"), (0x0131, "mldsa65"), (0x0134, "mldsa87"), (0x0132, "fndsa512"), (0x0135, "fndsa1024"))
CAPS = (200_000, 200_000, 250_000, 2_500_000, 5_250_000)
# DeployBase._isTestChain (owner 2026-10-20): every other chain is a mainnet
TEST_CHAINS = frozenset(
    (31337, 1337, 22779, 11155111, 560048, 17000, 63, 97, 10200, 80002, 84532, 11142220, 44787, 11155420, 421614, 43113)
    + (22780, 22781, 59141)
)
REVERT = "revert"
# spec 2026-12-21-pq-kind-path KP-22: the edge rows run at a declared precompile address before any send
EDGE_FILE = os.path.join(HERE, "..", "..", "vectors", "ua", "pq_precompile_edge.json")
# KP-7: on a declaring profile, none of these may be set
PATH_FLAGS = ("MLDSA_PRECOMPILE", "FNDSA_PRECOMPILE", "DEPLOY_SET")


def is_test_chain(c):
    return c in TEST_CHAINS or 31900 <= c <= 31999 or 296 <= c <= 298


def own(j):
    """DeployBase._pqOwn: the chain's own precompile of kind j (CTR-UA-0069, NET-EVM-0015)."""
    return "0x" + f"{0x5CAA0012 + j if j < 3 else 0x5CAA0015 + j - 3:040x}"


def say(s):
    print(f"[deploy] pq-verifiers {s}", flush=True)


def probe_rows(j):
    """DeployBase._pqProbeRows: ML-DSA's pq_kat.json EIP-8355 probe; Falcon's verify.json `ua` rows marked positive / twin."""
    name = KINDS[j][1]
    if j < 3:
        k = json.load(open(os.path.join(E.EVM, "../vectors/ua/pq_kat.json")))["kinds"][name]
        return bytes.fromhex(k["eip8355_probe_valid"][2:]), bytes.fromhex(k["eip8355_probe_invalid"][2:])
    rows = json.load(open(os.path.join(E.EVM, "../vectors/fndsa/verify.json")))["ua"]
    got = {r["probe"]: bytes.fromhex(r["input"].removeprefix("0x")) for r in rows if r["kind"] == name and "probe" in r}
    return got["positive"], got["twin"]


def creation(name, src=None):
    code, links = E.artifact(name, src)
    if links:
        raise SystemExit(f"[deploy] pq-verifiers FAIL {name} links libraries: not a single CREATE2")
    return bytes.fromhex(code)


def wrapper_init(j, cand, cap):
    """DeployBase._pqWrapperInit."""
    kind = KINDS[j][0]
    valid, bad = probe_rows(j)
    code = creation("MldsaVerifier", "MlDsa") if j < 3 else creation("FndsaVerifier", "FnDsa")
    return code + E.encs(["w", "w", "b", "b", "w"], [kind, cand, valid, bad, probe_gas(kind, cap)])


def wrapper_address(j, cand, cap):
    """DeployBase._pqWrapper."""
    return E.create2_address(E.CREATE2_DEPLOYER, E.DEPLOY_SALT, wrapper_init(j, cand, cap))


def profile(chain_id, block0, env):
    """DeployBase._chainProfile: the chain-uids.json row; else, on a test chain only, the run-time profile keyed to this
    (chain id, block 0); else None."""
    row = deploybook.row(chain_id, block0)
    if row is not None:
        return row
    if not is_test_chain(chain_id):
        return None
    try:
        p = json.loads(env.get("PQ_TEST_PROFILE_JSON") or "null")
        if (
            isinstance(p, dict)
            and int(p["chainId"]) == chain_id
            and deploybook.chain_uid(p["genesisHash"], chain_id) == deploybook.chain_uid(block0, chain_id)
        ):
            return p
    except (KeyError, TypeError, ValueError):
        pass
    return None


def candidate(p, j):
    """DeployBase._pqCandidate: (address, activation) of kind j listed at its own address on a profile that keeps its own
    precompiles, else None."""
    if not p or p.get("keepsOwnPrecompiles") is not True:
        return None
    q = (p.get("ownPrecompiles") or {}).get(KINDS[j][1])
    if not isinstance(q, dict) or str(q.get("address", "")).lower() != own(j):
        return None
    return own(j), int(q["activation"])


def declared(p):
    """KP-2, KP-3: the profile's `pqPaths` (checked by deploybook.pq_paths), else None (the flags and the listing decide)."""
    return p.get("pqPaths") if isinstance(p, dict) else None


def check_runtime_profile(env):
    """KP-2 for the sender: the run-time profile through deploybook's check before any chain-step read (review A-4, D-4:
    `runtime_profile_text`, deploy.sh's own): a text that is no JSON object is PQ_PROFILE_JSON, a genesisHash that is
    not 32 bytes PQ_PROFILE_GENESIS, a malformed declaration (a repeated key included) CHAIN_ROW_PQ_PATHS."""
    try:
        deploybook.runtime_profile_text(env.get("PQ_TEST_PROFILE_JSON") or "")
    except deploybook.BookError as e:
        raise SystemExit(f"[deploy] pq-verifiers FAIL {e}") from None


def edge_file_rows(name):
    """KP-22: the edge rows of kind `name` (pq_precompile_edge.json): (id, expected reading, input)."""
    with open(EDGE_FILE) as f:
        rows = json.load(f)["rows"]
    return [(r["id"], r["expect"], bytes.fromhex(r["input"][2:])) for r in rows if r["kind"] == name]


# The reading's caller: an init code `eth_call`ed with no `to`, the input appended. It STATICCALLs the address under the
# probe gas, as the wrapper's own call runs it (not the transaction's gas: a top-level call would also pay the
# input's intrinsic and EIP-7623 floor cost, which a node refuses below its floor, Nethermind among them), reverts when
# the call fails, else returns 0x00 || the return data (the leading zero: no 0xEF first byte, EIP-3541).
#   PUSH2 64 CODESIZE SUB DUP1 PUSH2 64 PUSH0 CODECOPY            the input to memory 0
#   PUSH0 PUSH0 DUP3 PUSH0 PUSH20 <at> PUSH4 <gas> STATICCALL     staticcall(gas, at, 0, len, 0, 0)
#   PUSH2 49 JUMPI PUSH0 PUSH0 REVERT JUMPDEST                    a failed call reverts
#   PUSH0 PUSH0 MSTORE8 RETURNDATASIZE PUSH0 PUSH1 1 RETURNDATACOPY RETURNDATASIZE PUSH1 1 ADD PUSH0 RETURN
READ_STUB_LEN = 64
READ_GAS = 1 << 24  # the outer call's gas (EIP-7825's cap): the input's floor and the creation's own costs


def read_init(at, gas, data):
    """The init code of one reading (READ_STUB_LEN bytes), then the input."""
    stub = (
        bytes.fromhex("6100403803806100405f395f5f825f73")
        + bytes.fromhex(at[2:])
        + b"\x63"
        + gas.to_bytes(4, "big")
        + bytes.fromhex("fa610031575f5ffd5b5f5f533d5f60013e3d6001015ff3")
    )
    assert len(stub) == READ_STUB_LEN, len(stub)
    return stub + data


def answer(call, tag, at, data, gas):
    """`PqUA._answer` of one call of `at` under `gas` (read_init's STATICCALL): the word when the call succeeds with
    exactly 32 bytes, else 2 (a revert, another length). A node that fails is no answer (NodeFail upstream)."""
    try:
        r = call("eth_call", [{"data": "0x" + read_init(at, gas, data).hex(), "gas": hex(READ_GAS)}, tag])
    except Rpc as e:
        if is_revert(e.err):
            return 2
        raise
    r = F.data(r)[4:]  # past 0x and the leading zero byte
    return int(r, 16) if len(r) == 64 else 2


def reading(call, tag, at, data, gas):
    """`PqUA.callBool`'s reading (KP-22's edge rows): 1 on the word 1, anything else (a revert, another length, another
    word) 0."""
    return int(answer(call, tag, at, data, gas) == 1)


def flags(env):
    out = []
    for n in ("MLDSA_PRECOMPILE", "FNDSA_PRECOMPILE"):
        v = env.get(n, "on")
        if v not in ("on", "off"):
            raise SystemExit(f"[deploy] pq-verifiers FAIL {n}: on or off")
        out.append(v == "on")
    return out


# ------------------------------------------------------------------ reads (ARCH-POS-0015)


class ReadError(Exception):
    pass


class NodeFail(Exception):
    """This node did not complete the read: the read starts over on the next one."""


class Rpc(Exception):
    def __init__(self, err):
        super().__init__(str(err)[:200])
        self.err = err


def is_revert(err):
    """A revert the node returned (an answer), as against a node that failed (transport, other errors)."""
    if not isinstance(err, dict) or err.get("transport"):
        return False
    return err.get("code") == 3 or REVERT in str(err.get("message", "")).lower()


def caller(node):
    def call(method, params):
        a = node(method, params)
        if not isinstance(a, dict) or ("error" not in a and "result" not in a):
            raise NodeFail(f"{method}: no answer")
        if "error" in a:
            raise Rpc(a["error"])
        return a["result"]

    return call


def one(node, body, number):
    """The whole read on one node: the pinned block (`number`, else its latest), then `body` at its hash."""
    call = caller(node)
    try:
        h = call("eth_getBlockByNumber", [hex(number) if number is not None else "latest", False])
        head = {"number": F.qty(h["number"]), "hash": F.data(h["hash"]), "timestamp": F.qty(h["timestamp"])}
        tag = {"blockHash": head["hash"]}
        return dict(body(call, tag, head), block=head)
    except (Rpc, *F.BAD_ANSWER) as e:
        raise NodeFail(str(e)) from None


def read(nodes, agree, body):
    if not agree:
        for n in nodes:
            try:
                return one(n, body, None)
            except NodeFail:
                continue
        raise SystemExit(f"[deploy] pq-verifiers FAIL PQ_READ_FAILED: no node of {len(nodes)} completed the read")
    try:
        number = F.majority_number(nodes, "eth_blockNumber", [])
    except F.ForkError as e:
        raise SystemExit(f"[deploy] pq-verifiers FAIL PQ_READ_FAILED: {e}") from None
    got = []
    for n in nodes:
        try:
            got.append(json.dumps(one(n, body, number), sort_keys=True))
        except NodeFail:
            got.append(None)
    for g in set(got) - {None}:
        if 2 * got.count(g) > len(nodes):
            return json.loads(g)
    raise SystemExit(
        f"[deploy] pq-verifiers FAIL PQ_READ_FAILED: no strict majority of {len(nodes)} nodes on one answer at block {number}"
    )


def has_code(call, at, tag):
    """Review V-3: the code read at the pinned block; only `0x` is no code, null or malformed data a failed read
    (F.data raises: the node did not complete the read)."""
    return F.data(call("eth_getCode", [at, tag])) != "0x"


def simulate(call, tag, frm, init, at):
    """The creation's `eth_call` at the pinned block: "ok" when the deployer answers the address, REVERT when it reverts
    (or answers another address)."""
    tx = {"from": frm, "to": E.CREATE2_DEPLOYER, "data": "0x" + (E.DEPLOY_SALT + init).hex()}
    try:
        r = call("eth_call", [tx, tag])
    except Rpc as e:
        if is_revert(e.err):
            return REVERT
        raise
    return "ok" if F.data(r)[-40:] == at[2:].lower() and len(r) == 42 else REVERT


def chain_read(frm, env, fl, pqz_init, pair):
    """The read's body: what is listed, what is there, what each creation would do; one complete JSON answer. Bound to
    the gated `pair`, each node's own (chain id, block 0) in the read: another is FORK_GATE_CHAIN, a SystemExit that
    neither failover nor the vote catches (review V-1, R1-E-7: an outvoted node stayed a send target); another chain id
    at once, before the block-0 read (R2-E-8). The read is not what keeps a node off the send: `send` identifies every
    node again before it sends."""

    def body(call, tag, head):
        cid = F.qty(call("eth_chainId", []))
        if cid != pair[0]:  # review R2-E-8: another chain id refuses at once, before a block-0 read that may fail
            raise SystemExit(
                f"[deploy] pq-verifiers FAIL FORK_GATE_CHAIN: a node reads chain {cid}, not the gated "
                f"{pair[0]} / {pair[1]}; nothing sent"
            )
        block0 = F.data(call("eth_getBlockByNumber", ["0x0", False])["hash"])
        if block0 != pair[1].lower():
            raise SystemExit(
                f"[deploy] pq-verifiers FAIL FORK_GATE_CHAIN: a node reads chain {cid} / {block0}, not the gated "
                f"{pair[0]} / {pair[1]}; nothing sent"
            )
        p = profile(cid, block0, env)
        dec = declared(p)
        if dec is not None and any(env.get(n) for n in PATH_FLAGS):
            raise SystemExit(
                f"[deploy] pq-verifiers FAIL PQ_FLAG_WITH_PATHS: {', '.join(n for n in PATH_FLAGS if env.get(n))} set "
                "on a profile that declares pqPaths (spec 2026-12-21-pq-kind-path KP-7); nothing sent"
            )
        kinds = []
        for j, (kind, name) in enumerate(KINDS):
            if dec is not None:  # KP-3: the declaration decides; no flag, no activation
                if dec[name]["path"] != deploybook.PQ_PRECOMPILE:
                    continue
                kinds.append(declared_kind(call, tag, frm, j, dec[name]["address"]))
                continue
            c = candidate(p, j) if fl[0 if j < 3 else 1] else None
            if c is None or head["timestamp"] < c[1]:
                continue
            init = wrapper_init(j, c[0], CAPS[j])
            at = E.create2_address(E.CREATE2_DEPLOYER, E.DEPLOY_SALT, init)
            there = has_code(call, at, tag)
            sim = None if there else simulate(call, tag, frm, init, at)
            kinds.append({"j": j, "address": at, "there": there, "sim": sim})
        pqz = None
        if pqz_init is not None:
            try:
                st = call("eth_call", [{"to": E.PQZ, "data": "0x0600000000"}, tag])
            except Rpc as e:
                if not is_revert(e.err):
                    raise
                st = "0x"
            at = E.create2_address(E.CREATE2_DEPLOYER, E.DEPLOY_SALT, pqz_init)
            pqz = {"selftest": F.data(st), "address": at, "there": has_code(call, at, tag)}
        nonce = F.qty(call("eth_getTransactionCount", [frm, tag]))
        return {"chainId": cid, "block0": block0, "kinds": kinds, "pqz": pqz, "nonce": nonce}

    return body


def declared_kind(call, tag, frm, j, cand):
    """One kind declared `precompile` at `cand`, at the pinned block (R1-1's order): KP-21, the code at `cand` (any is
    the end); the probe (a fresh wrapper's creation simulated, or a present wrapper's two probe rows called at `cand`
    under the probe gas); then, the probe passed, KP-22's edge rows at `cand` under the same gas: the first whose reading
    is not its expectation."""
    kind, name = KINDS[j]
    cand = cand.lower()  # a mixed-case spelling is no EIP-55 claim: every node takes the lower-case one
    init = wrapper_init(j, cand, CAPS[j])
    at = E.create2_address(E.CREATE2_DEPLOYER, E.DEPLOY_SALT, init)
    k = {"j": j, "address": at, "cand": cand, "code": has_code(call, cand, tag)}
    if k["code"]:
        return k
    gas = probe_gas(kind, CAPS[j])
    k["there"] = has_code(call, at, tag)
    if k["there"]:
        valid, bad = probe_rows(j)
        # review V-4: as the constructor's `PqUA.probe`, exactly the word 1 then exactly the word 0
        ok = answer(call, tag, cand, valid, gas) == 1 and answer(call, tag, cand, bad, gas) == 0
        k["sim"] = "ok" if ok else REVERT
    else:
        k["sim"] = simulate(call, tag, frm, init, at)
    if k["sim"] == "ok":
        rows = edge_file_rows(name)
        if {want for _, want, _ in rows} != {0, 1}:  # review E-2: no 1 row or no 0 row of the kind is no pass
            k["edge"] = "(the edge file holds no 1 row and 0 row of the kind)"
            return k
        k["edge"] = next((rid for rid, want, data in rows if reading(call, tag, cand, data, gas) != want), None)
    return k


def first(nodes, method, params):
    """One call answered by the first node that answers (failover): the post-send waits and the 0x0142 step's helpers."""
    for n in nodes:
        a = n(method, list(params))
        if isinstance(a, dict) and "result" in a:
            return a["result"]
        if isinstance(a, dict) and "error" in a and not a["error"].get("transport"):
            raise RuntimeError(f"{method}: {json.dumps(a['error'])[:600]}")
    raise RuntimeError(f"{method}: no node answered")


def send(nodes, pair, key, nonce, init, what):
    """Signs the creation once for the gated `pair`'s chain and sends the same bytes to every node of `nodes` that
    reports the pair right before its own send (fork_live_gate.recipients, review R3-E-10); waits for its receipt from
    the nodes sent to (review R3-2). Returns them."""
    data = E.DEPLOY_SALT + init
    tx = {"from": E.address(key), "to": E.CREATE2_DEPLOYER, "data": "0x" + data.hex()}
    head = E.rpc("eth_getBlockByNumber", ["latest", False])
    gas = min(int(head["gasLimit"], 16), int(int(E.rpc("eth_estimateGas", [tx]), 16) * 1.5) + 300_000)
    raw = (
        "0x"
        + E.legacy_tx(
            key, nonce, 2 * int(head["baseFeePerGas"], 16) + 10**9, gas, E.CREATE2_DEPLOYER, 0, data, pair[0]
        ).hex()
    )
    h = "0x" + E.keccak256(bytes.fromhex(raw[2:])).hex()
    # review R2-E-8, the class: the one way a signed transaction leaves the chain step. Every node of the list is
    # identified again here, after every read before it, then each right before each of its attempts (R3-E-10; a busy
    # answer asked again by the recipient, R4-1): one on another pair refuses the step (FORK_GATE_CHAIN, no send anywhere
    # when it shows before the first); one whose identity read fails is not sent to, said
    sent, took = [], []
    try:
        for n in FG.recipients(nodes, *pair, say=lambda m: say(m.removeprefix("[fork-gate] "))):
            took.append(n("eth_sendRawTransaction", [raw]))
            sent.append(n)
    except FG.Refused as e:
        raise SystemExit(f"[deploy] pq-verifiers FAIL {e}") from None
    if not sent:
        raise SystemExit(f"[deploy] pq-verifiers FAIL PQ_READ_FAILED: no node of {len(nodes)} reports the gated chain")
    if not any(isinstance(a, dict) and str(a.get("result", "")).lower() == h for a in took):
        raise SystemExit(f"[deploy] pq-verifiers FAIL {what}: no node took {h}")
    t0 = time.time()
    while True:
        r = first(sent, "eth_getTransactionReceipt", [h])
        if r:
            break
        if time.time() - t0 > 300:
            raise SystemExit(f"[deploy] pq-verifiers FAIL {what}: no receipt for {h}")
        time.sleep(1)
    if r["status"] != "0x1":
        raise SystemExit(f"[deploy] pq-verifiers FAIL {what}: {h} reverted")
    say(f"{what} sent {h} block {int(r['blockNumber'], 16)} gasUsed {int(r['gasUsed'], 16):,}")
    return sent


def gate(name, init):
    """The release gas gate of `name` before its CREATE2 (NET-EVM-0006), by the declared `RELEASE_GAS_GATE` as DeployBase's
    `_requireReleaseGas(name, to, data)`: `testnet`, e2e.py's formula; `public`, the declared code limit (`CHAIN_CODE_LIMIT`,
    default 65,536), then the transaction measured: `eth_estimateGas` (regular + state) x 1.05 within the block gas limit,
    and regular x 1.05 < 2^24, regular bounded above by the estimate less the code deposit (runtime x 1,530, EIP-8037),
    which `eth_estimateGas` does not give apart."""
    if os.environ.get("RELEASE_GAS_GATE", "testnet") != "public":
        return E.require_release_gas(name)
    src = {"MldsaVerifier": "MlDsa", "FndsaVerifier": "FnDsa"}.get(name, name)
    j = json.load(open(os.path.join(E.EVM, E.OUT_DIR, src + ".sol", name + ".json")))
    runtime = len(j["deployedBytecode"]["object"].removeprefix("0x")) // 2
    limit_code = int(os.environ.get("CHAIN_CODE_LIMIT", "65536"))
    if runtime > limit_code:
        raise SystemExit(
            f"[deploy] pq-verifiers FAIL {name} runtime {runtime:,} B > CHAIN_CODE_LIMIT {limit_code:,} (NET-EVM-06)"
        )
    tx = {"from": E.SENDER, "to": E.CREATE2_DEPLOYER, "data": "0x" + (E.DEPLOY_SALT + init).hex()}
    total = int(E.rpc("eth_estimateGas", [tx]), 16)
    regular = max(total - runtime * 1530, 0)
    limit = int(E.rpc("eth_getBlockByNumber", ["latest", False])["gasLimit"], 16)
    if regular * 105 // 100 >= 1 << 24:
        raise SystemExit(
            f"[deploy] pq-verifiers FAIL {name} release: regular gas x 1.05 = {regular * 105 // 100:,} >= 2^24 "
            "(EIP-7825, NET-EVM-06)"
        )
    if limit < total * 105 // 100:
        raise SystemExit(
            f"[deploy] pq-verifiers FAIL block gas limit {limit:,} < {total * 105 // 100:,} asked by the {name} "
            "release (measured regular + state x 1.05, NET-EVM-06)"
        )
    say(f"gate public {name}: runtime {runtime:,} B, estimate {total:,}, regular <= {regular:,}, block {limit:,}")


def pqz_init():
    """The `0x0142` verifier's init code (its probe: the set's self-test R_REG vector)."""
    reg_stmt = bytes.fromhex(json.load(open(os.path.join(E.K.VEC_DIR, "statement_register.json")))["rows"][0]["stmt"])
    reg_proof = bytes.fromhex(json.load(open(os.path.join(E.K.VEC_DIR, "proof_pqzl.json")))["rows"][4]["proof"])
    args = E.encs(["w", "w", "b", "w", "b"], [E.PQZ, E.PQZL_ID, reg_stmt[96:], reg_stmt[64:96], reg_proof])
    return creation("PqzKeyVerifier") + args


def on_pair(nodes, pair):
    """Review V-1 (KP-23, ARCH-POS-0015): the nodes that report the gated (chain id, block 0); a node reporting another
    chain refuses the run (FORK_GATE_CHAIN, as the gate), one whose identity read fails is left out. Before the read and
    again before every send (review R2-E-8). No pair is refused: the step is always bound to a gated one."""
    if pair is None:
        raise SystemExit("[deploy] pq-verifiers FAIL FORK_GATE_CHAIN: the chain step has no gated pair; nothing sent")
    on = []
    for i, n in enumerate(nodes):
        same = FG._same_chain(n, *pair)
        if same is False:
            raise SystemExit(
                f"[deploy] pq-verifiers FAIL FORK_GATE_CHAIN: node {i + 1} reports another chain than the gated "
                f"{pair[0]} / {pair[1]}; nothing sent"
            )
        if same:
            on.append(n)
        else:  # review R3-5: the operator sees each node left out
            say(f"node {i + 1} left out: its identity read failed")
    if not on:
        raise SystemExit(f"[deploy] pq-verifiers FAIL PQ_READ_FAILED: no node of {len(nodes)} reports the gated chain")
    return on


def run(nodes, key, agree=False, env=os.environ, pair=None):
    """The chain step over `nodes`, bound to the gated `pair` (chain id, block 0 hash; none is refused): read (failover)
    and sent only through the nodes on it, each identified again before every send (review R2-E-8). E.rpc is the caller's again when it ends, however it ends: an importer's own
    wrapper (pq.py's and pqzpool.py's records) keeps reading what follows."""
    check_runtime_profile(env)  # KP-2: before any read of the step (the gate reads first, sends nothing)
    held = E.rpc
    try:
        on = on_pair(nodes, pair)
        E.rpc = lambda method, params=(): first(on, method, params)
        _run(nodes if agree else on, on, key, agree, env, pair)
    finally:
        E.rpc = held


def _run(nodes, on, key, agree, env, pair):
    """`nodes`: the read's (under --rpc-agree the whole list, its denominator); `on`: the sends' and the later reads'."""
    E.SENDER = E.address(key)
    kinds_only = env.get("PQ_VERIFIERS") == "kinds"  # mldsaalt.sh: the five kinds' wrappers, no 0x0142 (FP-11)
    fl = flags(env)
    k142 = None if kinds_only else pqz_init()
    r = read(nodes, agree, chain_read(E.SENDER, env, fl, k142, pair))
    E.set_ctx(r["chainId"], r["block0"])
    sends = []
    want = json.load(open(os.path.join(E.K.VEC_DIR, "selftest.json")))["hash"]
    q = r["pqz"]
    if q is not None and q["selftest"][2:] != want:
        say(
            f"skip PqzKeyVerifier: no PQZ precompile at {E.PQZ} (OP_SELFTEST {q['selftest'][:18]}, want {want[:16]}...)"
        )
        q = None
    if q is not None and not q["there"]:
        sends.append(("PqzKeyVerifier", k142, q["address"]))
    for k in r["kinds"]:  # a declared kind (KP-21, KP-4, KP-22, in that order per kind)
        if "code" not in k:
            continue
        name = KINDS[k["j"]][1]
        if k["code"]:
            raise SystemExit(
                f"[deploy] pq-verifiers FAIL PQ_PRECOMPILE_HAS_CODE {name}: the declared address {k['cand']} holds code at "
                f"block {r['block']['number']} (KP-21); nothing sent"
            )
        if k["sim"] == REVERT:
            raise SystemExit(
                f"[deploy] pq-verifiers FAIL PQ_PROBE_FAILED {name}: the declared precompile {k['cand']} does not answer "
                f"the probe at block {r['block']['number']}; nothing sent, never the software path (KP-4)"
            )
        if k.get("edge"):
            raise SystemExit(
                f"[deploy] pq-verifiers FAIL PQ_EDGE_FAILED {name} {k['edge']}: the declared precompile {k['cand']} "
                f"answers it otherwise than expected at block {r['block']['number']} (KP-22); nothing sent"
            )
    for k in r["kinds"]:
        name = KINDS[k["j"]][1]
        if k["there"]:
            say(f"{name} wrapper {k['address']} present")
        else:
            sends.append(
                (
                    "MldsaVerifier" if k["j"] < 3 else "FndsaVerifier",
                    wrapper_init(k["j"], k.get("cand") or own(k["j"]), CAPS[k["j"]]),  # the bytes simulated
                    k["address"],
                    name,
                )
            )
    failed = [KINDS[k["j"]][1] for k in r["kinds"] if k["sim"] == REVERT]
    if failed:
        raise SystemExit(
            f"[deploy] pq-verifiers FAIL PQ_PROBE_FAILED {failed[0]}: its wrapper's creation reverts at block "
            f"{r['block']['number']} ({', '.join(failed)}); nothing sent, never Solidity (fndsa-precompile FP-9)"
        )
    for s in sends:
        gate(s[0], s[1])
    nonce = r["nonce"]
    for s in sends:
        sent = send(on, pair, key, nonce, s[1], f"{s[0]} {s[2]}")
        nonce += 1
        if first(sent, "eth_getCode", [s[2], "latest"]) in ("0x", None):
            raise SystemExit(f"[deploy] pq-verifiers FAIL {s[0]}: no code at {s[2]} after its creation")
        if len(s) == 4:
            say(f"{s[3]} wrapper {s[2]} created")
    out = {}
    if q is not None:
        a = q["address"]
        ok = E.words(E.call(a, E.cd("isSupportedOnThisChain()", [])))[0][-1] == 1
        E.check(ok, f"PqzKeyVerifier {a}: isSupportedOnThisChain()")
        if not ok:
            raise SystemExit(1)
        out["PQZ_KEY_VERIFIER"] = a
        say(f"PqzKeyVerifier ok {a} (PQZ {E.PQZ}, PQZL {E.PQZL_ID.hex()[:16]}...)")
    if E.FAILS:
        raise SystemExit(f"[deploy] pq-verifiers FAIL {E.FAILS[0]}")
    for n, a in out.items():
        print(f"{n}={a}")


def main(argv):
    # the script's artifact directory; an importer (e2e.py's run) keeps its own, validated one (L2 review G-6)
    E.OUT_DIR = os.environ.get("FOUNDRY_OUT", "out")
    if argv[:1] == ["address"]:
        print(wrapper_address(int(argv[1]), argv[2].lower(), int(argv[3])))
        return
    if argv[:1] == ["is-test-chain"]:
        print("".join("y" if is_test_chain(int(c)) else "n" for c in argv[1:]))
        return
    nodes, key, agree, chain, block0 = args(argv)
    run(nodes, key, agree, pair=fork_gate(nodes, key, agree, chain, block0))


def args(argv):
    """The command line: (nodes, key, agree, chain, block0); `--chain` or `--block0` without its value is refused, never
    read as absent (review R1-3); given twice, refused (R2-A-10); a chain id not decimal or a block 0 not 0x and 64 hex
    digits, refused by name (R2-2). Each refusal before any call."""
    if not argv or argv[0].startswith("-"):
        sys.exit(__doc__)
    a = argv[1:]
    for o in ("--chain", "--block0"):
        if a.count(o) > 1:
            sys.exit(f"{o} given twice")
        if o in a and (a.index(o) + 1 >= len(a) or a[a.index(o) + 1].startswith("--")):
            sys.exit(f"{o} needs a value")
    chain, block0 = (a[a.index(o) + 1] if o in a else None for o in ("--chain", "--block0"))
    if (chain is None) != (block0 is None):
        sys.exit("--chain and --block0 go together")
    if chain is not None and not (chain.isdecimal() and chain.isascii()):
        sys.exit(f"--chain {chain!r}: a decimal chain id")
    if block0 is not None and not re.fullmatch(r"0x[0-9a-fA-F]{64}", block0):
        sys.exit(f"--block0 {block0!r}: 0x and 64 hex digits")
    nodes = [F.http_node(u) for u in argv[0].split(",") if u]
    return nodes, int(os.environ["PRIVATE_KEY"], 16), "--rpc-agree" in a, chain, block0


def deploy_sh(argv):
    """deploy.sh evm's chain step (review R1-A-9: one gate per deploy): deploy.sh gated `--chain` / `--block0` itself,
    over the same node list, earlier in the same run, so the step does not gate again; it is bound to that pair (V-1).
    Reached only by an import (deploy.sh's `python3 -c`), as e2e.py's `run` after its own gate: no command-line argument
    skips `main`'s gate."""
    E.OUT_DIR = os.environ.get("FOUNDRY_OUT", "out")
    nodes, key, agree, chain, block0 = args(argv)
    if chain is None:
        sys.exit("deploy.sh's chain step needs the gated --chain and --block0")
    run(nodes, key, agree, pair=(int(chain), block0.lower()))


def fork_gate(nodes, key, agree, chain=None, block0=None):
    """KP-23, review V-6: the chain step is an entry: the live fork gate over its node list before its first read that may
    lead to a send, always (no argument skips it). With `--chain` / `--block0` (deploy.sh evm, which built the probe into
    FOUNDRY_OUT) on that pair; alone (mldsaalt.sh) on the chain its first node names, the probe built into FOUNDRY_OUT
    first. Returns the gated (chain id, block 0 hash): the run is bound to it (review V-1)."""
    out = os.environ.get("FOUNDRY_OUT", "out")
    try:
        if chain is None:
            chain, block0 = FG.first_chain(nodes)
            FG.build_probe(out)
        say(FG.gate(nodes, E.address(key), agree, int(chain), block0, out))
    except (FG.Refused, ValueError) as e:
        raise SystemExit(f"[deploy] pq-verifiers FAIL {e}") from None
    return int(chain), block0.lower()


if __name__ == "__main__":
    main(sys.argv[1:])
