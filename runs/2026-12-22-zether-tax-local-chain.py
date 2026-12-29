# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Zether taxed payment, tasks Z24 and P18: each fee mode of the taxed payment (`mtxConfidentialPayWithTax`) and of the one
from the pool (`mtxPoolPayWithTax`) as a real transaction on a local chain that enforces EIP-7825's transaction cap (anvil
--hardfork amsterdam --enable-tx-gas-limit). Forge builds the state and the call (`test_localChain_*` of
ZetherTaxGas.t.sol and PoolWithdrawTaxGas.t.sol, proofs real), this script starts one anvil on that state and sends the call
with a gas limit of 2^24 + the state gas its row needs, so the regular part has 2^24 and no more (EIP-8037). Control first:
an endless loop sent with 40,000,000 must stop at 2^24. Test only, UNAUDITED.
From the repository's root: scripts/capped python3 -I runs/2026-12-22-zether-tax-local-chain.py
The pool rows rose by 19,092, 27,744 and 27,874 on 2026-12-26: eca9d3604, the link's verifier refuses the identity in every
point it needs, one check a point and leg (the only change of `src/zether/pool` since the first record, d0920d616).
Record: runs/2026-12-22-zether-tax-local-chain.txt; forge's and anvil's output in the git-ignored .log beside it."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVM = ROOT / "smartcontracts" / "evm"
FIX = EVM / "cache" / "test-fixtures"
OUT = Path(__file__).with_suffix(".txt")
CAP, BLOCK, LOOP_GAS = 1 << 24, 60_000_000, 40_000_000
LOOP = "0x" + "a11ce".rjust(40, "0")
SUITES = ["test/zether/ZetherTaxGas.t.sol", "test/zether/pool/PoolWithdrawTaxGas.t.sol"]
# the state gas of each form (the state pins of the two suites): what the gas limit adds to 2^24
STATE = {
    "public_fee": 5_888_970,
    "hidden_fee_floor": 7_847_370,
    "hidden_fee_rate": 7_847_370,
    "pool_public_fee": 9_195_300,
    "pool_hidden_fee_floor": 11_349_540,
    "pool_hidden_fee_rate": 11_349_540,
}


def tool(name):
    p = Path.home() / ".foundry" / "bin" / name
    return str(p) if p.exists() else name


def rpc(url, method, *params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        d = json.load(r)
    if "error" in d:
        raise RuntimeError(f"{method}: {d['error'].get('message')}")
    return d["result"]


def send(url, frm, to, data, gas):
    """The transaction's status and the gas its receipt counts."""
    h = rpc(url, "eth_sendTransaction", {"from": frm, "to": to, "data": data, "gas": hex(gas)})
    for _ in range(240):  # mined after the hash is returned
        r = rpc(url, "eth_getTransactionReceipt", h)
        if r:
            return int(r["status"], 16), int(r["gasUsed"], 16)
        time.sleep(0.25)
    raise RuntimeError(f"no receipt of {h}")


def on_chain(name, log, tmp):
    call = json.loads((FIX / f"ztax-{name}.json").read_text())
    alloc = {}
    for a, code in zip(call["accounts"], call["codes"], strict=True):
        if code != "0x":
            alloc.setdefault(a.lower(), {"balance": "0x0", "nonce": "0x1", "code": code, "storage": {}})
    for a, slot, value in zip(call["slotAccounts"], call["slots"], call["values"], strict=True):
        if a.lower() in alloc:
            alloc[a.lower()]["storage"].setdefault(slot, value)  # the first access holds the value before the call
    if not {a.lower() for a in call["slotAccounts"]} <= set(alloc):
        raise SystemExit(f"[ztax chain] FAIL {name}: a slot of an account without code")
    alloc[call["to"].lower()]["nonce"] = hex(int(call["nonce"]))  # the addresses it creates at
    alloc[LOOP] = {"balance": "0x0", "code": "0x5b600056"}  # JUMPDEST, PUSH1 0, JUMP
    genesis = {
        "config": {"chainId": int(call["chainId"])},
        "timestamp": hex(int(call["timestamp"])),
        "gasLimit": hex(BLOCK),
        "difficulty": "0x0",
        "alloc": alloc,
    }
    g = Path(tmp) / f"{name}.json"
    g.write_text(json.dumps(genesis))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    args = ["--hardfork", "amsterdam", "--enable-tx-gas-limit", "--auto-impersonate", "--gas-limit", str(BLOCK)]
    args += ["--code-size-limit", "131072", "--init", str(g), "--port", str(port), "--silent"]
    args += ["--timestamp", str(call["timestamp"]), "--chain-id", str(call["chainId"])]
    p = subprocess.Popen([tool("anvil"), *args], stdout=log, stderr=log)
    url = f"http://127.0.0.1:{port}"
    try:
        for i in range(120):
            try:
                rpc(url, "eth_chainId")
                break
            except OSError:
                if p.poll() is not None or i == 119:
                    raise SystemExit(f"[ztax chain] FAIL {name}: anvil is not up") from None
                time.sleep(0.5)
        rpc(url, "anvil_setBalance", call["from"], hex(10**24))
        control = send(url, call["from"], LOOP, "0x", LOOP_GAS)
        return control, send(url, call["from"], call["to"], call["data"], CAP + STATE[name])
    finally:
        p.terminate()
        p.wait()


def main():
    lines, bad = [], 0
    with open(OUT.with_suffix(".log"), "w") as log, tempfile.TemporaryDirectory() as tmp:
        for s in SUITES:
            print(f"[ztax chain] forge {s}", flush=True)
            cmd = [tool("forge"), "test", "--match-path", s, "--match-test", "^test_localChain_"]
            env = dict(os.environ, ZTAX_LOCAL_CHAIN="true")
            if subprocess.run(cmd, cwd=EVM, env=env, stdout=log, stderr=log, check=False).returncode:
                raise SystemExit(f"[ztax chain] FAIL forge {s} (see the .log)")
        for name, state in STATE.items():
            (cs, cg), (st, used) = on_chain(name, log, tmp)
            regular = used - state
            ok = cs == 0 and cg == CAP and st == 1 and 0 < regular <= CAP
            bad += not ok
            lines.append(
                f"{name} | {st} | {used:,} | {regular:,} | {state:,} | control stopped at {cg:,} | "
                f"{'ok' if ok else 'FAIL'}"
            )
            print(f"[ztax chain] {len(lines)}/{len(STATE)} {lines[-1]}", flush=True)
    ver = subprocess.run([tool("anvil"), "--version"], capture_output=True, text=True, check=True).stdout.splitlines()[
        0
    ]
    head = [
        "# The taxed Zether payment on a local chain that enforces the transaction cap (tasks Z24, P18); UNAUDITED code",
        f"# {ver}, --hardfork amsterdam --enable-tx-gas-limit, block gas limit {BLOCK:,}; set n2304-kmax4096; real proofs",
        "# the dearest tax mode (T2 within bounds) of each fee mode; pool rows: circuit 15; gas limit = 2^24 + the state gas",
        "# control: an endless loop sent with 40,000,000 gas stops at 2^24 = 16,777,216",
        "form | status | receipt gas | regular (receipt less state) | state gas (forge's pin) | control | result",
    ]
    OUT.write_text("\n".join([*head, *lines, f"ok {len(STATE) - bad}/{len(STATE)}"]) + "\n")
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
