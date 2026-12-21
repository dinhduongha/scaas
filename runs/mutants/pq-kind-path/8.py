# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 8 (the profile check, CHAIN_ROW_PQ_PATHS): each refusal removed in turn, the address compare made case-sensitive,
# a Draft-number refusal added; all killed by test_deploybook.py's pq_paths_checked.
_DB = f"{S}/deploybook.py"
_T8 = py("test_deploybook.py")
_K8 = "FAIL pq_paths_checked"


def _r8(name, old, new):
    return (name, [(_DB, old, new)], _T8, _K8)


TASKS["8"] = [
    _r8("not-object-passes", '        no("pqPaths is not an object")', '        return'),
    _r8("beside-own-passes", '        no("pqPaths beside keepsOwnPrecompiles or ownPrecompiles")', "        pass"),
    _r8("dup-key-passes", '            no(f"{at} repeats the key {o.dups[0]}")', "            pass"),
    _r8("unknown-kind-passes", '            no(f"{k} is no kind ({\', \'.join(PQ_KINDS)})")', "            pass"),
    _r8("missing-kind-passes", '            no(f"{k} missing (a row declares all five kinds)")', "            continue"),
    _r8("kind-not-object-passes", '            no(f"{k} is not an object")', "            continue"),
    _r8("wrong-path-passes", '            no(f"{k}.path {path!r} is not {PQ_PRECOMPILE} or {PQ_SOFTWARE[k]}")', "            pass"),
    _r8("software-address-passes", '                no(f"{k}: the software path {path} with an address")', "                pass"),
    _r8("no-address-passes", '            no(f"{k}: precompile without a 20-byte non-zero address")', "            continue"),
    _r8("no-source-passes", '            no(f"{k}: precompile without its source")', "            pass"),
    _r8("shared-address-passes", '            no(f"{seen[a.lower()]} and {k} at one address {a}")', "            pass"),
    _r8("address-case-sensitive", "        if a.lower() in seen:", "        if a in seen:"),
    _r8("draft-number-refused", '        if not (isinstance(e.get("source"), str) and e["source"]):',
        '        if int(a, 16) in (0x12, 0x13, 0x14):\n            no(f"{k}: a Draft EIP number")\n'
        '        if not (isinstance(e.get("source"), str) and e["source"]):'),
]
