#!/usr/bin/env python3
"""P6f: patch-chainspec.py <genesis.json> <engine-pqz.json> <timestamp> <out.json> [--testnet-reset]
        [--rescue-vault-alloc <alloc.json>]

Writes <out> = <genesis> with engine.Pqz = <engine-pqz.json> whose first schedule's timestamp is <timestamp>
(decimal or 0x hex; later schedules keep theirs and must be later). Refuses if engine.Pqz is already there or a
precompile address has an allocation (PQ_ALLOC_RESERVED, fndsa-precompile FP-4: the PQZ, ML-DSA and Falcon addresses).
A row marked `provisional` (provisional-rows.py: priced from its nearest built op, never measured) is refused by name
(PQ_PROVISIONAL_ROW) but by --testnet-reset, which takes chain id 22779 alone.
Prints the diff: exactly one added key, engine.Pqz.

The first timestamp must lie at least 5 minutes in the future (wall clock, as in add-schedule.py): an activation at a
block already made would change history and split a re-synced node from the chain (review CHAIN-02, 2026-10-19). Only
--testnet-reset activates at genesis, and there the timestamp must equal the genesis timestamp. Without it the first
timestamp must also lie after the genesis timestamp (a fresh chain whose genesis is still in the future: activating
at its genesis needs the reset params; review Minor-7, 2026-10-20).

--testnet-reset (path B: a fresh chain from this genesis, owner 2026-10-15) also sets three params that leave the
genesis block unchanged: eip4895TransitionTimestamp 1 (withdrawals from block 1: without them a follower rejects every
block of a chain with eip4844 at 0), maximumExtraDataSize 0xffff (Clique's 97 B extraData; the default 32 B makes a
follower reject every header) and maxCodeSizeTransition 0 (the 64 KiB code size from block 0, not from block 6432 of the
old history). It also sets the genesis gasLimit to 200,000,000 (0xbebc200, TODO "SCaaS testnet at the next reset",
plan fs3 Task 13): under Amsterdam (EIP-8037) a transaction's gas limit (regular + state) must fit the block gas limit,
and from the old 0x1000000 the 1/1024-per-block ramp took ~2.5 h to reach the 110 M a 64 KiB deploy needs. This changes
the genesis header, so the genesis hash (smartcontracts/evm/chain-uids.json's genesisHash, and the chainUid derived from it,
NET-ALL-0022) changes with the reset. It sets
maxCodeSize 0x20000 (131,072 B) and removes eip7954TransitionTimestamp from params, every other Amsterdam key kept (owner
2026-11-03, CTR-GOV-0019, NET-EVM-0006's Change): with EIP-7954 active the code limit is 65,536 B whatever maxCodeSize says,
without it maxCodeSize carries the code and the init code limit is 2 x maxCodeSize (pqz-core/nethermind/runs/
2026-11-03-code-size-probe.txt, arms C and D). Neither changes the genesis header. A
genesis that already has engine.Pqz (the live chainspec) gets it replaced, on a reset only. --testnet-reset refuses any
chain but the SCaaS testnet (params.chainId 0x58fb = 22779; never 22777, the future mainnet).

--rescue-vault-alloc <alloc.json> (NET-EVM-0014, owner 2026-11-14; with --testnet-reset only) adds one genesis account, the
RescueVault at RescueLib.SCAAS_DEV_RESCUE with its runtime code and test-key storage, from
smartcontracts/vectors/governance/rescue_vault_testnet_alloc.json (made by test_testnetGenesisAlloc). Only test networks
get it: a genesis with chain id 22777 (scaas-mainnet) or an alloc file whose chain key ends in -mainnet is refused with
RESCUE_VAULT_ALLOC_MAINNET_REFUSED before any other check; on every mainnet the vault comes through the public CREATE2
deployer with the real dev admin, never an alloc. The alloc changes the genesis state root, so the genesis hash (and
the derived chainUid) moves. patch-chainspec.py --check runs the self-check. Run with python3 -I."""

import difflib
import json
import os
import sys
import tempfile
import time

ADDR = [
    "000000000000000000000000000000005caa0f01",
    "000000000000000000000000000000005caa0012",
    "000000000000000000000000000000005caa0013",
    "000000000000000000000000000000005caa0014",
    "000000000000000000000000000000005caa0015",
    "000000000000000000000000000000005caa0016",
    "000000000000000000000000000000005caa0f02",
]  # 0014: MLDSA87, CTR-UA-0039; 0015 / 0016: FNDSA512 / FNDSA1024 (fndsa-precompile FP-4); 0f02: FNDSA_MULTI (CTR-PQZ-0052);
# the plugin's PqzAddresses.Reserved
RESET = {
    "eip4895TransitionTimestamp": 1,
    "maximumExtraDataSize": "0xffff",
    "maxCodeSizeTransition": 0,
    "maxCodeSize": "0x20000",
}
RESET_REMOVE = (
    "eip7954TransitionTimestamp"  # the one key a reset removes (CTR-GOV-0019): EIP-7954 caps the code at 65,536 B
)
TESTNET = 22779  # the only chain --testnet-reset may touch (owner 2026-10-15; 22777 is the future mainnet)
RESET_GAS_LIMIT = "0xbebc200"  # 200,000,000 = config.json Blocks.TargetBlockGasLimit: no ramp after the reset
# The Amsterdam keys of the SCaaS testnet (runs/2026-10-21-testnet-reset-2.2.0.sh); the self-check's chainspec carries them
AMSTERDAM = [2780, 7708, 7778, 7928, 7954, 7976, 7981, 8024, 8037, 8038, 8246]
# spec §9 item 21: fndsaMulti[k=10] at exactly this figure is the placeholder of the test fixtures (no calibrated row
# equals it: Calibrate writes no schedule at or above it); defined below with its refusal
PLACEHOLDER = 8_000_000
PLACEHOLDER_NAME = "PQ_PLACEHOLDER_ROW fndsaMulti[k=10]"


def placeholder(where, schedules):
    """the refusal of the first schedule holding fndsaMulti[k=10] at PLACEHOLDER, or a fndsaMulti row whose k or gas is a
    string (review B-1: "0x7a1200" or "8000000" is no JSON integer this check compares, and the plugin may read it as
    8,000,000), or None"""
    for s in schedules or []:
        for r in s.get("fndsaMulti") or [] if isinstance(s, dict) else []:
            if isinstance(r, dict) and r.get("k") == 10 and r.get("gas") == PLACEHOLDER:
                return f"{PLACEHOLDER_NAME} {where} schedule {s.get('timestamp')}: {PLACEHOLDER} is the test fixtures' placeholder, never a price"
            if isinstance(r, dict) and (isinstance(r.get("k"), str) or isinstance(r.get("gas"), str)):
                return f"{PLACEHOLDER_NAME} {where} schedule {s.get('timestamp')}: fndsaMulti row {r!r}: a string k or gas, which could hide {PLACEHOLDER}; JSON integers only"
    return None


PROVISIONAL_NAME = "PQ_PROVISIONAL_ROW"


def provisional(where, schedules):
    """the refusal of the first row marked `provisional` (provisional-rows.py: a price nobody measured), or None. Only a
    reset of the SCaaS testnet (chain id 22779) takes such a row; the plugin itself starts on it and warns"""
    for s in schedules or []:
        for r in s.get("pqz") or []:
            if "provisional" in r:
                return (
                    f"{PROVISIONAL_NAME} {where} schedule {s.get('timestamp')}: op {r.get('op')} id {str(r.get('id'))[:10]} stmtLen"
                    f" {r.get('stmtLen')}: no measured price; only --testnet-reset of chain {TESTNET} takes it"
                )
    return None


MAINNET = 22777  # scaas-mainnet, the owner's only: never a RescueVault alloc (NET-EVM-0014)
RESCUE_VAULT = "ea6267e8e26fee29babcd5da1aeedaa02168d099"  # RescueLib.SCAAS_DEV_RESCUE
RESCUE_ALLOC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "../../../smartcontracts/vectors/governance/rescue_vault_testnet_alloc.json",
)


def rescue_alloc(g, path, reset):
    """NET-EVM-0014: the RescueVault genesis account from <path>, for a test network only. The mainnet guard runs first."""
    v = json.load(open(path))
    cid, key = int(str(g["params"].get("chainId", "0")), 0), str(v.get("chain", ""))
    if cid == MAINNET or key.endswith("-mainnet"):
        sys.exit(
            f"RESCUE_VAULT_ALLOC_MAINNET_REFUSED: chain id {cid}, alloc chain {key!r}: a mainnet gets the RescueVault "
            f"through the public CREATE2 deployer with the real dev admin, never a genesis alloc (NET-EVM-14)"
        )
    if not reset:
        sys.exit("RESCUE_VAULT_ALLOC_NEEDS_RESET: a genesis alloc is for a fresh chain (--testnet-reset)")
    if v.get("chainId") != cid:
        sys.exit(f"RESCUE_VAULT_ALLOC_CHAIN_MISMATCH: alloc for chain id {v.get('chainId')}, genesis {cid}")
    if v["address"].lower().removeprefix("0x") != RESCUE_VAULT:
        sys.exit(f"RESCUE_VAULT_ALLOC_ADDRESS: {v['address']} is not RescueLib.SCAAS_DEV_RESCUE")
    if any(k.lower().removeprefix("0x") == RESCUE_VAULT for k in g.get("accounts", {})):
        sys.exit("RESCUE_VAULT_ALLOC_PRESENT: the genesis already has an account at SCAAS_DEV_RESCUE")
    return v["address"], v["account"]


def main(src, eng, ts, out, *flags):
    reset = "--testnet-reset" in flags
    g = json.load(open(src))
    vault = None
    if "--rescue-vault-alloc" in flags:
        vault = rescue_alloc(g, flags[flags.index("--rescue-vault-alloc") + 1], reset)
    e = json.load(open(eng))
    for where, sch in (("chainspec", g.get("engine", {}).get("Pqz", {}).get("schedules")), (eng, e.get("schedules"))):
        if why := placeholder(where, sch):
            sys.exit(why)
    if "Pqz" in g.get("engine", {}) and not reset:
        sys.exit("engine.Pqz already present")
    alloc = {k.lower().removeprefix("0x") for k in g.get("accounts", {})}
    if alloc & set(ADDR):
        sys.exit(f"PQ_ALLOC_RESERVED 0x{min(alloc & set(ADDR))}: a precompile address has an allocation")
    t = int(ts, 0)
    g0 = int(str(g["genesis"]["timestamp"]), 0)
    if reset and int(str(g["params"].get("chainId", "0")), 0) != TESTNET:
        sys.exit(f"--testnet-reset: chainId {g['params'].get('chainId')} is not the SCaaS testnet's {TESTNET} (0x58fb)")
    # past this line a reset is chain 22779's: every other way, and every other chain, refuses a provisional row
    if not reset and (why := provisional(eng, e.get("schedules"))):
        sys.exit(why)
    if reset and t != g0:
        sys.exit(f"--testnet-reset: timestamp {t} is not the genesis timestamp {g0}")
    if not reset and t < time.time() + 300:
        sys.exit(
            f"timestamp {t} is not at least 5 minutes in the future (now {int(time.time())}); "
            f"activation at genesis is --testnet-reset's"
        )
    if not reset and t <= g0:
        sys.exit(f"timestamp {t} is not after the genesis timestamp {g0}; activation at genesis is --testnet-reset's")
    e["schedules"][0]["timestamp"] = hex(t)
    if any(int(str(s["timestamp"]), 0) <= t for s in e["schedules"][1:]):
        sys.exit("later schedules must be after the first")
    g2 = json.loads(json.dumps(g))
    g2["engine"]["Pqz"] = e
    want = dict(g["accounts"])
    if vault:
        want[vault[0]] = vault[1]
        g2["accounts"][vault[0]] = vault[1]
    if reset:
        g2["params"].update(RESET)
        g2["params"].pop(RESET_REMOVE, None)
        g2["genesis"]["gasLimit"] = RESET_GAS_LIMIT
    a, b = json.dumps(g, indent=1, sort_keys=True).splitlines(), json.dumps(g2, indent=1, sort_keys=True).splitlines()
    d = [l for l in difflib.unified_diff(a, b, "genesis", "patched", lineterm="", n=0)]
    removed = [l for l in d if l.startswith("-") and not l.startswith("---")]
    changed = {k for k in set(g["params"]) | set(g2["params"]) if g["params"].get(k) != g2["params"].get(k)}
    header = {k for k in set(g["genesis"]) | set(g2["genesis"]) if g["genesis"].get(k) != g2["genesis"].get(k)}
    others = lambda x: {k: v for k, v in x["engine"].items() if k != "Pqz"}
    if (
        set(g2) != set(g)
        or others(g2) != others(g)
        or header - ({"gasLimit"} if reset else set())
        or g2["accounts"] != want
        or changed - (set(RESET) | {RESET_REMOVE} if reset else set())
    ):
        sys.exit("unexpected diff")
    json.dump(g2, open(out, "w"), indent=1)
    print(
        f"{out}: engine.Pqz {'replaced' if 'Pqz' in g['engine'] else 'added'} (first timestamp {t} = {hex(t)}, {len(e['schedules'])} schedule(s), "
        f"{len(e['schedules'][0]['pqz'])} rows); diff: {len([l for l in d if l.startswith('+') and not l.startswith('+++')])} added lines, "
        f"{len(removed)} removed; params changed: {', '.join(f'{k} {g['params'].get(k)} -> {g2['params'].get(k, 'removed')}' for k in sorted(changed)) or 'none'}"
        f"; genesis header changed: {', '.join(f'{k} {g['genesis'].get(k)} -> {g2['genesis'][k]}' for k in sorted(header)) or 'none'}"
        f"; alloc added: {vault[0] + ' (RescueVault, NET-EVM-14)' if vault else 'none'}"
    )


def check():
    """--check (review CHAIN-02): a future first timestamp passes, a past one or genesis without --testnet-reset is
    refused, and so is one at or before a still-future genesis; --testnet-reset takes exactly the genesis timestamp,
    sets the genesis gasLimit to 200 M and replaces an existing engine.Pqz (refused without it). Each refusal must give its expected reason (review Minor-6)."""
    now = int(time.time())
    with tempfile.TemporaryDirectory() as d:
        src, eng, out = (os.path.join(d, f) for f in ("g.json", "e.json", "o.json"))
        src2 = os.path.join(d, "g2.json")  # a fresh chain whose genesis is still an hour ahead
        for f, g0 in ((src, "0x0"), (src2, hex(now + 3600))):
            json.dump(
                {
                    "params": {"networkID": 1, "chainId": "0x58fb"},
                    "engine": {"clique": {}},
                    "genesis": {"timestamp": g0},
                    "accounts": {"0x1": {}},
                },
                open(f, "w"),
            )
        json.dump({"schedules": [{"timestamp": "0x0", "pqz": []}]}, open(eng, "w"))
        main(src, eng, str(now + 900), out)
        main(src, eng, "0", out, "--testnet-reset")
        assert json.load(open(out))["genesis"]["gasLimit"] == RESET_GAS_LIMIT
        # a reset of a chain that already has engine.Pqz (the live chainspec, plan fs3 Task 13) replaces it
        live, out2 = os.path.join(d, "live.json"), os.path.join(d, "o2.json")
        os.replace(out, live)
        json.dump({"schedules": [{"timestamp": "0x0", "pqz": [{"op": 1}]}]}, open(eng, "w"))
        main(live, eng, "0", out2, "--testnet-reset")
        assert json.load(open(out2))["engine"]["Pqz"]["schedules"][0]["pqz"] == [{"op": 1}]
        try:
            main(live, eng, str(now + 900), out2)
            raise AssertionError("engine.Pqz replaced without --testnet-reset")
        except SystemExit as e:
            assert e.code == "engine.Pqz already present", e.code
            print(f"  refused (engine.Pqz present, no --testnet-reset): {e.code}")
        main(src2, eng, str(now + 3600), out, "--testnet-reset")
        other = os.path.join(d, "g22776.json")  # review amsterdam-node L2: a reset of any other chain is refused
        g = json.load(open(src))
        g["params"]["chainId"] = hex(22777)
        json.dump(g, open(other, "w"))
        try:
            main(other, eng, "0", out, "--testnet-reset")
            raise AssertionError("reset of chain 22777")
        except SystemExit as e:
            assert "not the SCaaS testnet's 22779" in str(e.code), e.code
            print(f"  refused (chainId 22777, --testnet-reset): {e.code}")
        main(src2, eng, str(now + 3601), out)
        # CTR-GOV-0019: a reset of an Amsterdam chainspec sets maxCodeSize 0x20000 and removes eip7954TransitionTimestamp, and
        # nothing else of the Amsterdam keys; without --testnet-reset both stay as they are
        ams = os.path.join(d, "ams.json")
        g = json.load(open(src))
        keys = [f"eip{e}TransitionTimestamp" for e in AMSTERDAM]
        g["params"].update({k: 1 for k in keys} | {"maxCodeSize": "0x10000"})
        json.dump(g, open(ams, "w"))
        main(ams, eng, "0", out, "--testnet-reset")
        p = json.load(open(out))["params"]
        assert p["maxCodeSize"] == "0x20000" and RESET_REMOVE not in p, p
        assert all(p[k] == 1 for k in keys if k != RESET_REMOVE), "every other Amsterdam key kept"
        print(f"  reset: maxCodeSize 0x20000, {RESET_REMOVE} removed, {len(keys) - 1} Amsterdam keys kept")
        main(ams, eng, str(now + 900), out)
        p = json.load(open(out))["params"]
        assert p[RESET_REMOVE] == 1 and p["maxCodeSize"] == "0x10000", (
            "no removal, no code size without --testnet-reset"
        )
        print(f"  no --testnet-reset: {RESET_REMOVE} and maxCodeSize unchanged")
        g["params"]["chainId"] = hex(22777)
        json.dump(g, open(other, "w"))
        try:
            main(other, eng, "0", out, "--testnet-reset")
            raise AssertionError("reset of chain 22777")
        except SystemExit as e:
            assert "not the SCaaS testnet's 22779" in str(e.code), e.code
            print(f"  refused (chainId 22777, Amsterdam chainspec, --testnet-reset): {e.code}")
        # NET-EVM-0014: the RescueVault alloc on the SCaaS testnet adds exactly that account; a mainnet is refused by name,
        # first (chain id 22777 would otherwise meet --testnet-reset's chain refusal; a -mainnet key would otherwise pass)
        main(src, eng, "0", out, "--testnet-reset", "--rescue-vault-alloc", RESCUE_ALLOC)
        acc = json.load(open(out))["accounts"]
        va = json.load(open(RESCUE_ALLOC))
        assert acc == json.load(open(src))["accounts"] | {va["address"]: va["account"]}, "exactly the vault added"
        print(
            f"  alloc: {va['address']} added, code {len(va['account']['code']) // 2 - 1} B, {len(va['account']['storage'])} slots"
        )
        mkey = os.path.join(d, "alloc-mainnet.json")
        json.dump(va | {"chain": "scaas-mainnet"}, open(mkey, "w"))
        for gs, fl, why in (
            (other, ["--testnet-reset", "--rescue-vault-alloc", RESCUE_ALLOC], "MAINNET_REFUSED"),
            (other, ["--rescue-vault-alloc", RESCUE_ALLOC], "MAINNET_REFUSED"),
            (src, ["--testnet-reset", "--rescue-vault-alloc", mkey], "MAINNET_REFUSED"),
            (src, ["--rescue-vault-alloc", RESCUE_ALLOC], "NEEDS_RESET"),
            (out, ["--testnet-reset", "--rescue-vault-alloc", RESCUE_ALLOC], "ALLOC_PRESENT"),
        ):
            try:
                main(gs, eng, "0" if "--testnet-reset" in fl else str(now + 900), out2, *fl)
                raise AssertionError(("alloc accepted", gs, fl))
            except SystemExit as e:
                assert isinstance(e.code, str) and e.code.startswith(
                    "RESCUE_VAULT_ALLOC_" + why.removeprefix("ALLOC_")
                ), (fl, e.code)
                print(
                    f"  refused (alloc, {os.path.basename(gs)}, {' '.join(os.path.basename(f) for f in fl)}): {e.code[:60]}"
                )
        # fndsa-precompile FP-4: a genesis allocation at each Falcon address (as at the ML-DSA ones) is refused; CTR-PQZ-0052
        # FNDSA_MULTI's too
        for a in (
            "000000000000000000000000000000005caa0015",
            "000000000000000000000000000000005caa0016",
            "000000000000000000000000000000005caa0f02",
        ):
            g = json.load(open(src))
            g["accounts"]["0x" + a] = {"balance": "0x1"}
            json.dump(g, open(other, "w"))
            for fl in ([], ["--testnet-reset"]):
                try:
                    main(other, eng, "0" if fl else str(now + 900), out2, *fl)
                    raise AssertionError(("allocation accepted", a, fl))
                except SystemExit as e:
                    assert isinstance(e.code, str) and e.code.startswith(f"PQ_ALLOC_RESERVED 0x{a}"), (a, e.code)
                    print(f"  refused (allocation at 0x{a[-4:]}{' ' + fl[0] if fl else ''}): {e.code}")
        for g, bad, why in (
            (src, [str(now - 60)], "5 minutes"),
            (src, [str(now + 60)], "5 minutes"),
            (src, ["0"], "5 minutes"),
            (src, [str(now + 900), "--testnet-reset"], "not the genesis"),
            (src2, [str(now + 900)], "not after the genesis"),
            (src2, [str(now + 3600)], "not after the genesis"),
        ):
            try:
                main(g, eng, bad[0], out, *bad[1:])
                raise AssertionError(bad)
            except SystemExit as e:
                assert isinstance(e.code, str) and why in e.code, (bad, e.code)
                print(f"  refused ({' '.join(bad)}): {e.code}")
        # a row marked provisional: taken by a reset of 22779 only; the mainnet (22777) refuses it with and without the reset
        # flag, a first activation on any chain by name; the same row without the mark passes
        json.dump(json.load(open(src)) | {"params": {"chainId": hex(MAINNET)}}, open(other, "w"))
        later = str(now + 900)
        for gs, args, why in (
            (src, ["0", "--testnet-reset"], None),
            (src, [later], PROVISIONAL_NAME),
            (other, [later], PROVISIONAL_NAME),
            (other, ["0", "--testnet-reset"], "--testnet-reset: chainId 0x58f9 is not the SCaaS testnet's"),
        ):
            for mark in ({}, {"provisional": "x 1.3"}):
                row = {"op": 18, "id": "0xfdc98ccd", "stmtLen": 93344, "gas": 5000} | mark
                json.dump({"schedules": [{"timestamp": "0x0", "pqz": [row]}]}, open(eng, "w"))
                want = why if mark or gs == other and "--testnet-reset" in args else None
                open(out, "w").write("before")
                try:
                    main(gs, eng, args[0], out, *args[1:])
                    assert want is None, f"provisional row accepted: {os.path.basename(gs)} {args}"
                    assert json.load(open(out))["engine"]["Pqz"]["schedules"][0]["pqz"] == [row]
                except SystemExit as e:
                    assert want and str(e.code).startswith(want) and open(out).read() == "before", (want, e.code)
                    print(f"  refused (a provisional row, {os.path.basename(gs)}, {' '.join(args)}): {e.code[:72]}")
        # spec §9 item 21 (plan Task 20): fndsaMulti[k=10] at 8,000,000 is the placeholder of the test fixtures; no
        # chainspec holds it. Refused by name in the chainspec read and in the result, whatever the chain id or the reset
        # mode, before anything is written; each case beside its control at 7,999,999, which passes
        multi = lambda g10: [{"k": k, "gas": 3_000_000 + k} for k in range(3, 10)] + [{"k": 10, "gas": g10}]
        menv = lambda g10, g10b=None: {
            "schedules": [{"timestamp": "0x0", "pqz": [], "fndsaMulti": multi(g10), "fndsaMultiSelftestGas": 3_000_003}]
            + (
                []
                if g10b is None
                else [
                    {
                        "timestamp": hex(now + 7200),
                        "pqz": [],
                        "fndsaMulti": multi(g10b),
                        "fndsaMultiSelftestGas": 3_000_003,
                    }
                ]
            )
        }
        neither = os.path.join(d, "g1337.json")
        g = json.load(open(src))
        g["params"]["chainId"] = hex(1337)
        json.dump(g, open(neither, "w"))
        marked_live = os.path.join(d, "marked-live.json")
        g = json.load(open(src))
        g["engine"]["Pqz"] = menv(PLACEHOLDER)
        json.dump(g, open(marked_live, "w"))
        cases = (
            ("a first activation on chain id 1337", neither, [str(now + 900)], menv),
            ("--testnet-reset on 22779", src, ["0", "--testnet-reset"], menv),
            ("the mark in a schedule that is not the last", neither, [str(now + 900)], lambda g10: menv(g10, g10 - 1)),
        )
        for name, gs, args, env in cases:
            for g10, refused in ((PLACEHOLDER - 1, False), (PLACEHOLDER, True)):
                json.dump(env(g10), open(eng, "w"))
                open(out, "w").write("before")
                try:
                    main(gs, eng, args[0], out, *args[1:])
                    assert not refused, f"placeholder accepted: {name}"
                    assert json.load(open(out))["engine"]["Pqz"]["schedules"][0]["fndsaMulti"][-1]["gas"] == g10, name
                except SystemExit as e:
                    assert refused, (name, e.code)
                    assert isinstance(e.code, str) and e.code.startswith(PLACEHOLDER_NAME), (name, e.code)
                    assert open(out).read() == "before", f"{name}: the output written"
                    print(f"  refused ({name}): {e.code[:72]}")
        # review B-1: a k = 10 row written as a string ("0x7a1200", "8000000") would hide the mark: refused, nothing written
        for g10 in ("0x7a1200", "8000000"):
            json.dump(menv(g10), open(eng, "w"))
            open(out, "w").write("before")
            try:
                main(neither, eng, str(now + 900), out)
                raise AssertionError(f"a string row {g10!r} accepted")
            except SystemExit as e:
                assert isinstance(e.code, str) and e.code.startswith(PLACEHOLDER_NAME), (g10, e.code)
                assert open(out).read() == "before", f"a string row {g10!r}: the output written"
                print(f"  refused (a string row {g10!r}): {e.code[:72]}")
        # the chainspec given holds the mark and the result would not (a reset replaces engine.Pqz)
        json.dump(menv(PLACEHOLDER - 1), open(eng, "w"))
        open(out, "w").write("before")
        try:
            main(marked_live, eng, "0", out, "--testnet-reset")
            raise AssertionError("a marked chainspec given to --testnet-reset accepted")
        except SystemExit as e:
            assert isinstance(e.code, str) and e.code.startswith(PLACEHOLDER_NAME) and open(out).read() == "before", (
                e.code
            )
            print(f"  refused (the chainspec given holds the mark, --testnet-reset): {e.code[:60]}")
    print("patch-chainspec --check: ok")


if __name__ == "__main__":
    check() if sys.argv[1:] == ["--check"] else main(*sys.argv[1:])
