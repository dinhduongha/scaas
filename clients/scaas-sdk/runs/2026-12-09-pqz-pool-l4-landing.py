#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""PQZ pool L4 Task 36's chain part, run by the .sh of the same name through ragequitfit.sh over its copy: the deploy of
ragequitfit_chain.py (the registry with its kinds, kind 4's release), two pool tokens, one with the auditor link, the SDK test's
payer funded with coins and with public units of both; then each ignored test of tests/pqz_pool_landing.rs, told where all that
is by one JSON file. A fresh deploy a run. Local test chains only; addresses and hashes only in the log. UNAUDITED.

Two passes over one deploy, each with keys of its own. The reference gas table has no row for two variants the tests run
(`ROWS`) nor for an `mldsa65` signature checked in software (`CHECKS`), and without one the SDK neither quotes nor prepares
them. `measure` lands them under ceilings and takes their rows
from the transactions themselves (receipt, block, trace: ragequitfit.py's split); `run` holds the tests to those rows, which are
this copy's and not the reference table's."""

import argparse
import json
import os
import subprocess
import sys

ROOT = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
sys.path.insert(0, os.path.join(ROOT, "smartcontracts/evm/script/onchain"))
import ragequitfit as R  # noqa: E402
import ragequitfit_chain as C  # noqa: E402

E, P = C.E, C.P
SDK = os.path.join(ROOT, "clients/scaas-sdk")
FEATURES = "account,wallet,pqz,pqz-set-n2304-kmax4096,evm"
TESTS = (
    "capped_step_two_has_no_path",
    "deposit_withdraw_and_ragequit_land",
    "a_hidden_deposit_and_its_step_two_land",
    "a_linked_withdraw_and_its_link_land",
    "unfit_exit_refused_before_any_send_then_public_lands",
)
DENOMINATION = 1_000_000
CAP = 1 << 24
# the variants without a reference row: (entry, token, payout) -> (variant, the first pass's ceiling: regular, regular + state)
ROWS = {
    ("mtxPoolWithdraw", "linked", None): (
        "A=0,C=1,L=1,hashMatrix=mds,delivery=empty,path=precompile", 14_000_000, 17_000_000),
    ("mtxPoolRagequit", "plain", 2): ("payout=hidden,C=1,U=0,hashMatrix=mds,path=precompile", 10_000_000, 36_000_000),
}  # fmt: skip
# a configuration's signature checks without a reference row: signer kind -> (the ceiling, its calldata as the reference's row)
CHECKS = {"soft": {0x0131: (6_000_000, 3_328)}, "precompile": {}}
PAYOUT_WORD = 7
PAYOUT = {1: "public", 2: "hidden", None: "-"}
# the repository's public test words (tests/common/anvil.rs)
WORDS = (
    "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice "
    "deposit sauce coconut afford frown better"
)


def holder():
    r = subprocess.run(["cast", "wallet", "address", "--mnemonic", WORDS], capture_output=True, text=True, check=True)
    return r.stdout.strip()


def tokens(c, to, aud, n):
    """The two tokens of pass `n`, each with public units of the payer's: an audit lists a pool's every spend."""
    out = {}
    for name, link in (("plain", False), ("linked", True)):
        cfg = dict(mode=1, hashMatrix=0, ragequitMode=1, associationMode=0, denominations=[DENOMINATION], maxFee=P.MAX_FEE,
                   auditorLink=link)  # fmt: skip
        t = P.create_pool(c["sd"], c["fac"], aud, 4, f"landing-{name}-{n}", cfg, 2 if link else 0)
        mint = E.cd("mint(address,uint256,bytes32)", ["w", "w", "w"], to, 100 * DENOMINATION * E.SCALE, E.chain_word(t))
        c["sd"].send(t, mint, f"mint to the payer ({name})")
        out[name] = t
    return out


def gas_rows(found=None):
    """The chain profile's rows: `found`, a landed (regular, regular + state, tx) by key, else the ceilings."""
    out = []
    for k, (variant, regular, gas) in ROWS.items():
        src = "a ceiling, for the pass that measures"
        if found is not None:
            if k not in found:
                continue
            regular, gas, tx = found[k]
            src = f"this copy, transaction {tx}"
        out.append({"entry": k[0], "variant": variant, "regular": regular, "gas": gas, "source": src})
    return out


def checks(config, found=None):
    """The chain profile's verify rows: the dearest authorization `found` by signer kind, else the ceilings."""
    rows = CHECKS[config].items()
    return [{"signer": k, "gas": up(found[k]) if found else c, "sigBytes": n} for k, (c, n) in rows if not found or k in found]


def up(n):
    return -(-n // 1000) * 1000


def figures(x, at):
    """(the row's key, its figures) of a landed transaction, `x` the test's line: what the node says it used, split by
    ragequitfit.py; `exec` the execution without the depositor's authorization, a base row's regular part; `most` the state
    gas, or where the calldata's floor hides it the most it can be. `fit` is price.rs's rule, max(floor, standard), over the
    quote's own parts (the quote is half as much again as execution + 21,000 + 64 a byte) at 16 gas a byte in place of 64."""
    tx = E.rpc("eth_getTransactionByHash", [x["tx"]])
    rc = E.rpc("eth_getTransactionReceipt", [x["tx"]])
    blk = E.rpc("eth_getBlockByNumber", [rc["blockNumber"], False])
    tr = E.rpc("trace_transaction", [x["tx"]])
    data = bytes.fromhex(tx["input"][2:])
    used, room = int(rc["gasUsed"], 16), max(0, int(tx["gas"], 16) - CAP)
    # state gas past the room is drawn from the regular gas and the trace counts it: none is where the trace's account and the
    # room together pass the receipt, and the split may then take the room as wide as it asks for (the floor)
    if 15_000 + R.data_gas(data) + R.top_of(tr, data) + room > used + R.TOL:
        room = max(room, R.floor_of(len(data)))
    std, state, floor = R.split(rc, blk, data, tr, CAP, room)
    auth = [f for f in tr if (f["action"].get("to") or "").lower() == at["registry"].lower()
            and f["action"].get("input", "").startswith(R.SEL_AUTH)]  # fmt: skip
    names = {v.lower(): k for k, v in at["tokens"].items()}
    # PqzPoolRagequit: chainUid, token, depositor, depositNo, leafIndex, the nullifier (two words), payout
    payout = None
    if x["entry"] == "mtxPoolRagequit":
        payout = int.from_bytes(data[4 + 32 * PAYOUT_WORD : 36 + 32 * PAYOUT_WORD], "big")
        if payout not in (1, 2):
            raise ValueError(f"LANDING_PAYOUT {payout}")
    key = (x["entry"], names[tx["to"].lower()], payout)
    apart = std is not None
    if not apart:
        # a limit under the cap has no room of its own for state gas, and the trace counts both together: the larger of the two
        if key in ROWS:
            raise ValueError(f"LANDING_SPLIT_UNKNOWN {x['entry']} {x['tx']}")
        std = int(blk["gasUsed"], 16)
    n, parts = len(data), x["quoteRegular"] * 2 // 3
    return key, {
        "tx": x["tx"], "bytes": n, "used": used, "standard": std, "state": state, "floor": floor,
        "apart": apart, "most": max(0, floor - std) if state is None else state, "auth": R.used(auth[0]) if auth else 0,
        "exec": R.top_of(tr, data) - (R.used(auth[0]) if auth else 0), "fit": max(21_000 + 64 * n, parts - 48 * n),
        "signer": x["signer"], "quote": x["quote"], "quoteRegular": x["quoteRegular"], "row": x["row"],
    }  # fmt: skip


def say(config, n, k, f):
    g = lambda v: f"{v:,}" if v is not None else "under the floor" if f["apart"] else "not told apart"  # noqa: E731
    who = {0x0131: "mldsa65", 0x0132: "fndsa512"}[f["signer"]] if f["auth"] else "-"
    print(f"[fit] landed {config} {n} | {k[0]} | {k[1]} | {PAYOUT[k[2]]} | {who} | {f['bytes']:,} | {f['used']:,} | "
          f"{'' if f['apart'] else '<= '}{f['standard']:,} | {g(f['state'])} | {f['floor']:,} | {f['auth']:,} | {f['exec']:,} | {f['fit']:,} | "
          f"{f['quoteRegular']:,} | {f['quote']:,}", flush=True)  # fmt: skip


def one(cmd, t, path, at):
    """(its return code, its landed transactions' figures by key) of the test `t`, its output passed on line by line."""
    env = os.environ | {"SCAAS_POOL_LANDING": path}
    out, bad = {}, 0
    with subprocess.Popen([*cmd, "--ignored", "--exact", t, "--nocapture"], cwd=SDK, env=env, text=True,
                          stdout=subprocess.PIPE) as p:  # fmt: skip
        for ln in p.stdout:
            print(ln, end="", flush=True)
            # libtest prints the test's name before its first line without a line break
            at_ = ln.find('landing {"')
            if at_ >= 0:
                try:
                    k, f = figures(json.loads(ln[at_ + len("landing ") :]), at)
                    out.setdefault(k, []).append(f)
                except ValueError as e:  # no figures is a failure of the run, and the test goes on
                    print(f"[fit] FAIL figures {t}: {e}", flush=True)
                    bad = 1
    return p.returncode or bad, out


def run(a):
    if a.set != C.K.SET or f"pqz-set-{a.set}" not in FEATURES:
        raise SystemExit(f"LANDING_SET: --set {a.set}, the test's features name another")
    E.RPC, E.EXTRA_KINDS = a.rpc, (2, 3, 4)
    dk = R.deployed_kinds()
    E.EXTRA_CLASSICAL = tuple((C.KIND[n], *v, dk[n][0]) for n, v in C.VERIFIERS.items())
    E.SKIP_KINDS |= {0, 5, 12, 13}
    rc = []

    def deployed(c):
        to = holder()
        # genesis test key 2: the deploy's own sender counts its nonces itself
        coins = ["cast", "send", "--rpc-url", a.rpc, "--private-key", f"0x{2:064x}", "--value", "50ether", to]
        subprocess.run(coins, stdout=subprocess.DEVNULL, check=True)
        at = {
            "rpc": a.rpc, "chainId": int(E.rpc("eth_chainId"), 16), "registry": c["reg"], "factory": c["fac"], "scale": E.SCALE,
            "denomination": DENOMINATION, "config": a.config,
        }  # fmt: skip
        cmd = ["cargo", "test", "--locked", "--offline", "-j2", "--features", FEATURES, "--test", "pqz_pool_landing", "--"]
        aud = C.Holders(c["pq"], c["sd"], c["reg"], True).single("fndsa512", "auditor")
        found, signed = {}, {}
        for n, name in enumerate(("measure", "run")):
            at["tokens"] = tokens(c, to, aud, n)
            path = f"{os.path.splitext(a.state)[0]}.{name}.landing.json"
            with open(path, "w") as f:
                json.dump(at | {"accounts": 100 * n, "gas": gas_rows(found if n else None),
                                "verify": checks(a.config, signed if n else None)}, f, indent=1)
            for i, t in enumerate(TESTS):
                # the cap's own case lands nothing to measure
                if (a.only and a.only not in t) or (not n and i == 0):
                    continue
                code, landed = one(cmd, t, path, at)
                rc.append(code)
                print(f"[fit] {'ok' if code == 0 else 'FAIL'} {i + 1}/{len(TESTS)} {a.config} {name} {t}", flush=True)
                for k, all_ in landed.items():
                    for f in all_:
                        say(a.config, name, k, f)
                        signed[f["signer"]] = max(signed.get(f["signer"], 0), f["auth"])
                    if not n and k in ROWS:
                        # one row for every signer: the dearest execution
                        regular, most = max(f["exec"] for f in all_), max(f["most"] for f in all_)
                        old = found.get(k, (0, 0, ""))
                        if up(regular) > old[0]:
                            found[k] = (up(regular), up(regular) + up(most), all_[0]["tx"])
            if any(rc):
                break
        return 0

    E.AFTER_RELEASES = deployed
    E.run(1, 2, 3)
    return 0 if rc and not any(rc) else 1


def main():
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["run"])
    for k in ("config", "set", "rpc", "state"):
        p.add_argument(f"--{k}", required=True)
    p.add_argument("--only")
    return run(p.parse_args())


if __name__ == "__main__":
    sys.exit(main())
