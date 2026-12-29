#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""gas-8037 T1 (ARCH-POS-33 "Checked first"): the site probes of test/gas8037/Gas8037Probe.sol as real transactions at two
`tx.gas` values, 2^24 (an empty EIP-8037 state-gas reservoir) and 30,000,000 (a full one), on any RPC (anvil 1.9.0
--hardfork amsterdam, the local Nethermind copy). Per case: the receipt's status, the probe's event, the verdict against
the site's rule (`holds`) and against EIP-8037's text (`expect`). Test only.
  python3 -I runs/2026-11-30-gas8037-sites.py <rpc> <Gas8037Probe artifact json> <private key> <label>
One line per case on stdout, `ok N/M` and the broken site rules at the end; exit 1 on a case that differs from `expect`
or a site rule that does not hold (the red case kept until the release decides it, plan task 3)."""

import json
import subprocess
import sys

EMPTY, FULL = 2**24, 30_000_000
CAPS = [
    (50_000, 5_000, "ERC1271_GAS"),
    (400_000, 5_000, "SMART_KEY_1271_GAS"),
    (158_000, 5_000, "PAIRING_GAS"),
    (30_000, 5_000, "_PROBE_GAS"),
]
TOPICS = {
    "Entry(uint256)": ["uint256"],
    "Floor(uint256,uint256,uint256,uint256)": ["uint256"] * 4,
    "Infer(uint256,bool,bool)": ["uint256", "bool", "bool"],
    "Capped(uint256,uint256,bool)": ["uint256", "uint256", "bool"],
    "Drained(uint256,uint256)": ["uint256", "uint256"],
    "Rise(uint256,uint256)": ["uint256", "uint256"],
}


def cast(*a):
    r = subprocess.run(["cast", *a], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip()[-300:])
    return r.stdout.strip()


def event(rcpt):
    for lg in rcpt.get("logs", []):
        for sig, types in TOPICS.items():
            if lg["topics"][0] == cast("keccak", sig):
                d = bytes.fromhex(lg["data"][2:])
                vals = [int.from_bytes(d[32 * i : 32 * i + 32], "big") for i in range(len(types))]
                return sig.split("(")[0], vals
    return None, []


def main(rpc, artifact, key, label):
    with open(artifact) as f:
        code = json.load(f)["bytecode"]["object"]
    dep = json.loads(
        cast("send", "--rpc-url", rpc, "--private-key", key, "--gas-limit", str(FULL), "--json", "--create", code)
    )
    probe = dep["contractAddress"]
    print(f"[sites {label}] probe {probe} (deploy status {int(dep['status'], 16)}, gasUsed {int(dep['gasUsed'], 16)})")
    cases = []  # (name, gas, sig, args, expect(fields) -> bool, holds(fields) -> bool)
    for g in (EMPTY, FULL):
        cases.append(("entry", g, "entry()", [], lambda v: v[0] <= 2**24 - 15_000, lambda v, u: True))
        for cap, margin, name in CAPS:
            for k in (0, 5):
                salt = int(cast("keccak", f"floor{cap}-{k}-{g}"), 16)
                cases.append(
                    (
                        f"floor {name} k={k}",
                        g,
                        "floor(uint256,uint256,uint256,uint256)",
                        [cap, margin, salt, k],
                        lambda v: v[3] == v[2],
                        lambda v, u: v[3] == v[2],
                    )
                )
        for m, starved in ((0, 1), (1, 0), (2, 1), (3, 0)):
            salt = int(cast("keccak", f"infer{m}-{g}"), 16)
            cases.append(
                (
                    f"infer mode {m}",
                    g,
                    "infer(uint256,uint256)",
                    [m, salt],
                    lambda v, s=starved: v[2] == s,
                    lambda v, u, s=starved: v[2] == s,
                )
            )
        for n in (3, 4, 5):
            salt = int(cast("keccak", f"capped{n}-{g}"), 16)
            # EIP-8037: an empty reservoir funds the callee's state gas from the cap (5 slots do not fit 500,000)
            ok = 0 if (g == EMPTY and n == 5) else 1
            cases.append(
                (
                    f"TokenCall n={n}",
                    g,
                    "capped(uint256,uint256,uint256)",
                    [500_000, n, salt],
                    lambda v, o=ok: v[2] == o,
                    lambda v, u: True,
                )
            )
        salt = int(cast("keccak", f"drain-{g}"), 16)
        # C6-1's bound as re-stated (ARCH-POS-33, owner 2026-11-30): TOKEN_GAS caps the call's REGULAR gas only; with a full
        # reservoir the slots' state gas exceeds it (expect), the regular part (the receipt's gas less the slots' state
        # gas) stays within TOKEN_GAS and the outer frame's 50,000 (holds). Was: the whole call within TOKEN_GAS (broken
        # at a full reservoir, T1).
        cases.append(
            (
                "TokenCall drain",
                g,
                "cappedDrain(uint256,uint256)",
                [500_000, salt],
                lambda v, gg=g: (v[1] * 97_920 > 500_000) == (gg == FULL),
                lambda v, u: u - v[1] * 97_920 <= 500_000 + 50_000,
            )
        )
        salt = int(cast("keccak", f"rise-{g}"), 16)
        # EIP-8037 "gas_left can increase": across the clearing call when the reservoir was empty
        cases.append(
            ("rise", g, "rise(uint256)", [salt], lambda v, gg=g: (v[1] > v[0]) == (gg == EMPTY), lambda v, u: True)
        )
    good, broken = 0, []
    for name, g, sig, args, expect, holds in cases:
        try:
            r = json.loads(
                cast(
                    "send",
                    "--rpc-url",
                    rpc,
                    "--private-key",
                    key,
                    "--gas-limit",
                    str(g),
                    "--json",
                    probe,
                    sig,
                    *map(str, args),
                )
            )
            st, used, (ev, v) = int(r["status"], 16), int(r["gasUsed"], 16), event(r)
        except RuntimeError as e:
            print(f"[sites {label}] {name} gas={g}: FAIL send refused: {e}")
            continue
        if st != 1 or ev is None:
            print(f"[sites {label}] {name} gas={g}: FAIL status {st}, no event")
            continue
        e_ok, h_ok = expect(v), holds(v, used)
        good += e_ok
        if not h_ok:
            broken.append(f"{name} gas={g}")
        print(
            f"[sites {label}] {name} gas={g}: {ev} {v} gasUsed {used} | expect {'ok' if e_ok else 'FAIL'} | "
            f"site rule {'holds' if h_ok else 'BROKEN'}"
        )
    print(
        f"[sites {label}] ok {good}/{len(cases)} (as EIP-8037's text predicts); site rules broken: {len(broken)}"
        + (f" ({', '.join(broken)})" if broken else "")
    )
    sys.exit(0 if good == len(cases) and not broken else 1)


if __name__ == "__main__":
    main(*sys.argv[1:5])
