#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The SDK gas pins, one file per measured contract (owner 2026-12-06): test/vectors/sdk_gas/<Contract>.json, a key's
contract by test/vectors/sdk_gas_map.json (the longest prefix; the rule test/gas/SdkGasOps.sol's `sgContractOf` reads).

  sdk_gas.py check [--seen LOG]   every key in its contract's file only, every file in forge's form; with --seen (a run
                                  under SDK_GAS_SEEN=true): every key some test pinned, every pinned key in its file
  sdk_gas.py split <old.json>     write the files from one table (the move from test/vectors/sdk_gas.json)
  sdk_gas.py union <old.json>     the files' union equals the table, key for key and value for value
  sdk_gas.py self-test

`load()` is every reader's table: the files merged (a key is in one file only). UNAUDITED tooling."""

import json
import os
import re
import sys

EVM = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
DIR = os.path.join(EVM, "test", "vectors", "sdk_gas")
MAP = os.path.join(EVM, "test", "vectors", "sdk_gas_map.json")


# The parts of 23 rows that the count rows (`_bothN`, `_twiceN`) pin as a sum only: in their files, pinned by no test,
# allowed by name until those helpers pin the parts too (owner 2026-12-06; the list then goes, empty). A listed key that a
# test pins, or one no longer in a file, is refused: the list is exact.
ORPHANS = frozenset(
    {
        "dex_mtxCancelOrders_fresh_dex_regular",
        "dex_mtxCancelOrders_fresh_dex_state",
        "dex_mtxCancelOrders_used_dex_regular",
        "dex_mtxCancelOrders_used_dex_state",
        "gov_router_mtxPublishClassEnv_fresh_factory_regular",
        "gov_router_mtxPublishClassEnv_fresh_factory_state",
        "gov_router_mtxPublishClassEnv_ua_factory_regular",
        "gov_router_mtxPublishClassEnv_ua_factory_state",
        "gov_router_mtxPublishClassEnv_used_factory_regular",
        "gov_router_mtxPublishClassEnv_used_factory_state",
        "gov_router_mtxPublishDexEnv_fresh_factory_regular",
        "gov_router_mtxPublishDexEnv_fresh_factory_state",
        "gov_router_mtxPublishDexEnv_ua_factory_regular",
        "gov_router_mtxPublishDexEnv_ua_factory_state",
        "gov_router_mtxPublishDexEnv_used_factory_regular",
        "gov_router_mtxPublishDexEnv_used_factory_state",
        "gov_router_mtxPublishTokenEnv_fresh_factory_regular",
        "gov_router_mtxPublishTokenEnv_fresh_factory_state",
        "gov_router_mtxPublishTokenEnv_ua_factory_regular",
        "gov_router_mtxPublishTokenEnv_ua_factory_state",
        "gov_router_mtxPublishTokenEnv_used_factory_regular",
        "gov_router_mtxPublishTokenEnv_used_factory_state",
        "gov_router_mtxSetAllowed_fresh_regulated_regular",
        "gov_router_mtxSetAllowed_fresh_regulated_state",
        "gov_router_mtxSetAllowed_ua_regulated_regular",
        "gov_router_mtxSetAllowed_ua_regulated_state",
        "gov_router_mtxSetAllowed_used_regulated_regular",
        "gov_router_mtxSetAllowed_used_regulated_state",
        "gov_router_mtxSetCompliance_fresh_registry_regular",
        "gov_router_mtxSetCompliance_fresh_registry_state",
        "gov_router_mtxSetCompliance_ua_registry_regular",
        "gov_router_mtxSetCompliance_ua_registry_state",
        "gov_router_mtxSetCompliance_used_registry_regular",
        "gov_router_mtxSetCompliance_used_registry_state",
        "gov_router_mtxSetDenied_fresh_regulated_regular",
        "gov_router_mtxSetDenied_fresh_regulated_state",
        "gov_router_mtxSetDenied_ua_regulated_regular",
        "gov_router_mtxSetDenied_ua_regulated_state",
        "gov_router_mtxSetDenied_used_regulated_regular",
        "gov_router_mtxSetDenied_used_regulated_state",
        "gov_router_mtxSetWrapLimits_fresh_hybrid_regular",
        "gov_router_mtxSetWrapLimits_fresh_hybrid_state",
        "gov_router_mtxSetWrapLimits_ua_hybrid_regular",
        "gov_router_mtxSetWrapLimits_ua_hybrid_state",
        "gov_router_mtxSetWrapLimits_used_hybrid_regular",
        "gov_router_mtxSetWrapLimits_used_hybrid_state",
    }
)


def rules(path=MAP):
    with open(path) as fh:
        m = json.load(fh)
    p, c = m["prefixes"], m["contracts"]
    if len(p) != len(c) or len(set(p)) != len(p) or not all(p):
        raise SystemExit(f"{path}: prefixes and contracts must pair up, each prefix once")
    return list(zip(p, c))


def contract_of(key, rs):
    best = max((p for p, _ in rs if key.startswith(p)), key=len, default=None)
    if best is None:
        raise SystemExit(f"sdk_gas: no contract for key {key} (add its prefix to sdk_gas_map.json)")
    return dict(rs)[best]


def form(d):
    """forge's `vm.writeJson` form: sorted keys, two spaces, no newline at the end."""
    return json.dumps(dict(sorted(d.items())), indent=2)


def files(d=DIR):
    return sorted(f for f in os.listdir(d) if f.endswith(".json"))


def load(d=DIR):
    out = {}
    for f in files(d):
        with open(os.path.join(d, f)) as fh:
            for k, v in json.load(fh).items():
                if k in out:
                    raise SystemExit(f"sdk_gas: {k} in two files")
                out[k] = v
    return out


def check(d=DIR, seen=None, rs=None, orphans=ORPHANS):
    rs = rs or rules()
    bad, have = [], {}
    for f in files(d):
        p = os.path.join(d, f)
        with open(p) as fh:
            text = fh.read()
        t = json.loads(text)
        if text != form(t):
            bad.append(f"{f}: not in forge's form (sorted keys, indent 2, no final newline)")
        for k in t:
            if k in have:
                bad.append(f"{k}: in {have[k]} and {f}")
            have[k] = f
            want = contract_of(k, rs) + ".json"
            if want != f:
                bad.append(f"{k}: in {f}, its contract's file is {want}")
    if seen is not None:
        pinned = {}
        with open(seen) as fh:
            log = fh.read()
        for file, key in re.findall(r"\|([^|\t\n]+)\t([^|\t\n]+)\|", log):
            pinned.setdefault(key, set()).add(file)
        for k, fs in sorted(pinned.items()):
            if fs != {contract_of(k, rs)}:
                bad.append(f"{k}: pinned as {sorted(fs)}, its contract is {contract_of(k, rs)}")
            if k not in have:
                bad.append(f"{k}: pinned by a test, in no file")
        for k in sorted(set(have) - set(pinned) - orphans):
            bad.append(f"{k}: in {have[k]}, pinned by no test")
        for k in sorted(orphans & set(pinned)):
            bad.append(f"{k}: on the orphan list, pinned by a test (take it off the list)")
        for k in sorted(orphans - set(have)):
            bad.append(f"{k}: on the orphan list, in no file")
    return bad


def split(old, d=DIR, rs=None):
    rs = rs or rules()
    with open(old) as fh:
        t = json.load(fh)
    by = {}
    for k, v in t.items():
        by.setdefault(contract_of(k, rs), {})[k] = v
    os.makedirs(d, exist_ok=True)
    for c, part in sorted(by.items()):
        with open(os.path.join(d, c + ".json"), "w") as fh:
            fh.write(form(part))
    return {c: len(p) for c, p in sorted(by.items())}


def union(old, d=DIR):
    with open(old) as fh:
        t = json.load(fh)
    u = load(d)
    bad = [f"{k}: missing" for k in sorted(set(t) - set(u))]
    bad += [f"{k}: not in the table" for k in sorted(set(u) - set(t))]
    bad += [f"{k}: {t[k]} -> {u[k]}" for k in sorted(set(t) & set(u)) if t[k] != u[k]]
    return bad, len(t), len(u)


def self_test():
    import tempfile

    rs = [("a_", "A"), ("a_b", "B"), ("c_", "C")]
    assert contract_of("a_x", rs) == "A" and contract_of("a_bx", rs) == "B" and contract_of("c_", rs) == "C"
    try:
        contract_of("z", rs)
        raise AssertionError("an unmapped key passed")
    except SystemExit:
        pass
    with tempfile.TemporaryDirectory() as t:
        old = os.path.join(t, "old.json")
        with open(old, "w") as fh:
            fh.write(form({"a_x": 1, "a_bx": 2, "c_y": 3}))
        d = os.path.join(t, "d")
        assert split(old, d, rs) == {"A": 1, "B": 1, "C": 1}
        assert union(old, d)[0] == [] and check(d, rs=rs, orphans=frozenset()) == []
        log = os.path.join(t, "seen.log")
        with open(log, "w") as fh:  # interleaved line ends, the tokens whole
            fh.write("|A\ta_x||B\ta_bx|\n\n|C\tc_y|\n")
        assert check(d, log, rs, frozenset()) == []
        assert check(d, log, rs, frozenset({"a_x"})) == [
            "a_x: on the orphan list, pinned by a test (take it off the list)"
        ]
        assert check(d, log, rs, frozenset({"z_"})) == ["z_: on the orphan list, in no file"]
        with open(log, "w") as fh:
            fh.write("|A\ta_x|\n|B\ta_bx|\n")
        assert check(d, log, rs, frozenset()) == ["c_y: in C.json, pinned by no test"]
        assert check(d, log, rs, frozenset({"c_y"})) == []
        with open(os.path.join(d, "A.json"), "w") as fh:  # a key in another contract's file, and in two files
            fh.write(form({"a_x": 1, "c_y": 3}))
        b = check(d, rs=rs, orphans=frozenset())
        assert "c_y: in A.json and C.json" in b and "c_y: in A.json, its contract's file is C.json" in b, b
        with open(os.path.join(d, "C.json"), "w") as fh:  # a value moved
            fh.write(form({"c_y": 4}))
        with open(os.path.join(d, "A.json"), "w") as fh:
            fh.write(form({"a_x": 1}))
        assert union(old, d)[0] == ["c_y: 3 -> 4"]
    print("sdk_gas self-test ok")


def main(a):
    if a[:1] == ["check"] and len(a) in (1, 3) and (len(a) == 1 or a[1] == "--seen"):
        bad = check(seen=a[2] if len(a) == 3 else None)
        for b in bad:
            print("sdk_gas FAIL", b)
        if bad:
            sys.exit(1)
        print(
            f"sdk_gas check ok: {len(load())} keys in {len(files(DIR))} files"
            + (f" (every key pinned but the {len(ORPHANS)} listed)" if len(a) == 3 else "")
        )
    elif a[:1] == ["split"] and len(a) == 2:
        for c, n in split(a[1]).items():
            print(f"sdk_gas: {c}.json {n} keys")
    elif a[:1] == ["union"] and len(a) == 2:
        bad, n, m = union(a[1])
        for b in bad:
            print("sdk_gas FAIL", b)
        if bad:
            sys.exit(1)
        print(f"sdk_gas union ok: {m} keys in the files = {n} keys of {a[1]}, every value equal")
    elif a == ["self-test"]:
        self_test()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
