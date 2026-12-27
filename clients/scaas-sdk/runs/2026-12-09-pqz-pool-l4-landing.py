#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""PQZ pool L4 Task 36's chain part, run by the .sh of the same name through ragequitfit.sh over its copy: the deploy of
ragequitfit_chain.py (the registry with its kinds, kind 4's release), two pool tokens, one with the auditor link, the SDK test's
payer funded with coins and with public units of both; then each ignored test of tests/pqz_pool_landing.rs, told where all that
is by one JSON file. A fresh deploy a run. Local test chains only; addresses and hashes only in the log. UNAUDITED."""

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
    "a_linked_withdraw_and_its_link_land",
    "unfit_exit_refused_before_any_send_then_public_lands",
)
DENOMINATION = 1_000_000
# the repository's public test words (tests/common/anvil.rs)
WORDS = (
    "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice "
    "deposit sauce coconut afford frown better"
)


def holder():
    r = subprocess.run(["cast", "wallet", "address", "--mnemonic", WORDS], capture_output=True, text=True, check=True)
    return r.stdout.strip()


def tokens(c, to):
    """The two tokens, each with public units of the payer's."""
    out = {}
    aud = C.Holders(c["pq"], c["sd"], c["reg"], True).single("fndsa512", "auditor")
    for name, link in (("plain", False), ("linked", True)):
        cfg = dict(mode=1, hashMatrix=0, ragequitMode=2, associationMode=0, denominations=[DENOMINATION], maxFee=P.MAX_FEE,
                   auditorLink=link)  # fmt: skip
        t = P.create_pool(c["sd"], c["fac"], aud, 4, f"landing-{name}", cfg, 2 if link else 0)
        mint = E.cd("mint(address,uint256,bytes32)", ["w", "w", "w"], to, 100 * DENOMINATION * E.SCALE, E.chain_word(t))
        c["sd"].send(t, mint, f"mint to the payer ({name})")
        out[name] = t
    return out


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
            "denomination": DENOMINATION, "config": a.config, "tokens": tokens(c, to),
        }  # fmt: skip
        path = os.path.splitext(a.state)[0] + ".landing.json"
        with open(path, "w") as f:
            json.dump(at, f, indent=1)
        cmd = ["cargo", "test", "--locked", "--offline", "-j2", "--features", FEATURES, "--test", "pqz_pool_landing", "--"]
        for i, t in enumerate(TESTS):
            if a.only and a.only not in t:
                continue
            env = os.environ | {"SCAAS_POOL_LANDING": path}
            r = subprocess.run([*cmd, "--ignored", "--exact", t, "--nocapture"], cwd=SDK, env=env, check=False)
            rc.append(r.returncode)
            print(f"[fit] {'ok' if r.returncode == 0 else 'FAIL'} {i + 1}/{len(TESTS)} {a.config} {t}", flush=True)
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
