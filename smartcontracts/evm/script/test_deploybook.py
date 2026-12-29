#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Offline checks of deploybook.py (NET-EVM-0013; test/governance/DeployBook.t.sol is the forge twin) and of basebook.py
on a fixture book in the new format, in a temp dir (no chain, no live book):
  python3 -I script/test_deploybook.py      (from smartcontracts/evm)"""

import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "onchain"))
import deploybook as d  # noqa: E402
import basebook  # noqa: E402

SCAAS = (22779, "0xA9962A6F3FA82855DE575EF258272B5265B709D3C104100B930623A15986D87D")  # case does not matter
HOODI = (560048, "0xbbe312868b376a3001692a646dd2d7d1e4406380dfd86b98aa8a34d1557c971b")
OTHER = "0x" + "01" * 32


def fails(name, f, *a, **k):
    try:
        f(*a, **k)
    except d.BookError as e:
        assert str(e).startswith(name + ":"), (name, str(e))
        return
    raise AssertionError(f"{name} expected")


# a known chain resolves; DEPLOY_NAME may only repeat its key
assert d.resolve(*SCAAS, env={}) == ("scaas-testnet", "SCaaS testnet", "testnet")
assert d.resolve(*SCAAS, env={"DEPLOY_NAME": "scaas-testnet"})[0] == "scaas-testnet"
fails("DEPLOY_NAME_MISMATCH", d.resolve, *SCAAS, env={"DEPLOY_NAME": "other-testnet"})
assert d.resolve(*HOODI, env={}) == ("ethereum-hoodi", "Ethereum Hoodi", "testnet")
# an unknown chain (a listed chain id with another genesis too) needs DEPLOY_NAME: no chain-id fallback
fails("DEPLOY_NAME_REQUIRED", d.resolve, 31337, OTHER, env={})
fails("DEPLOY_NAME_REQUIRED", d.resolve, 22779, OTHER, env={})
assert d.resolve(31337, OTHER, env={"DEPLOY_NAME": "local-testnet"}) == ("local-testnet", "local-testnet", "testnet")
assert d.resolve(31337, OTHER, env={"DEPLOY_NAME": "lab-mainnet"})[2] == "mainnet"
for bad in ("local", "Local-testnet", "local_testnet", "local-devnet"):
    fails("DEPLOY_NAME_INVALID", d.resolve, 31337, OTHER, env={"DEPLOY_NAME": bad})
fails("DEPLOY_NAME_TAKEN", d.resolve, 31337, OTHER, env={"DEPLOY_NAME": "polygon-testnet"})

# a book's header: the network against the key's suffix (or the table's), one change at a time
h = d.header("scaas-testnet", "SCaaS testnet", *SCAAS, "testnet")
assert list(h) == list(d.HEADER) and h["chainUid"] == SCAAS[1].lower()
d.check(dict(h, token_factory="0x" + "00" * 19 + "01"), "book")
fails("BOOK_NETWORK_MISMATCH", d.check, dict(h, network="mainnet"), "book")
d.check(dict(h, key="ethereum-hoodi"), "book")
fails("BOOK_NETWORK_MISMATCH", d.check, dict(h, key="ethereum-hoodi", network="mainnet"), "book")
fails("BOOK_KEY_INVALID", d.check, dict(h, key="local"), "book")
for f in d.HEADER:
    fails("BOOK_HEADER_MISSING", d.check, {k: v for k, v in h.items() if k != f}, "book")

# basebook.py on a fixture (its deploy plan, its release list, its book) in a temp dir; then a book without its header
with tempfile.TemporaryDirectory() as t:
    os.makedirs(os.path.join(t, "deployments"))
    a = lambda n: "0x" + f"{n:040x}"  # noqa: E731
    head = d.header("fixture-testnet", "fixture-testnet", 31337, OTHER, "testnet")
    book = dict(head, token_factory=a(1), ua_registry=a(2), chain_uid=OTHER)
    rel = dict(head, NormalToken={"address": a(3)}, NormalTokenP={"address": a(4)}, Unlisted={"address": a(5)})
    # a taxed release's row carries more fields (DeployBase._taxFields); an older one none: read the same
    rel["NormalZetherRegulatedToken"] = {
        "address": a(7),
        "taxedEntry": "mtxConfidentialPayWithTax",
        "proofSystemIdTax": OTHER,
    }
    rel["WrappedZetherRegulatedToken"] = {"address": a(8)}
    plan = {"transactions": [{"contractName": "GovernanceRouter", "contractAddress": a(6)}]}
    for n, v in (
        ("book.json", book),
        ("rel.json", rel),
        ("plan.json", plan),
    ):  # a book's form: the header first, indent 2
        json.dump(v, open(os.path.join(t, "deployments", n), "w"), indent=2)
    assert (
        open(os.path.join(t, "deployments/book.json")).read().startswith('{\n  "key": "fixture-testnet",\n  "name": ')
    )
    os.environ.update(
        DEPLOY_JSON=os.path.join(t, "deployments/book.json"),
        RELEASES_JSON=os.path.join(t, "deployments/rel.json"),
        PLAN=os.path.join(t, "deployments/plan.json"),
    )
    os.environ.pop("NOTE", None)
    basebook.EVM = t
    sys.argv = ["basebook.py", "fixture"]
    basebook.main()
    got = json.load(open(os.path.join(t, "deployments/onchain-fixture-base.json")))
    assert got == {
        a(6): "GovernanceRouter",
        a(3): "NormalToken",
        a(4): "NormalToken",
        a(1): "OpenFactory",
        a(2): "UARegistry",
        a(7): "NormalZetherRegulatedToken",
        a(8): "WrappedZetherRegulatedToken",
    }, got
    json.dump(
        {k: v for k, v in book.items() if k != "network"}, open(os.path.join(t, "deployments/book.json"), "w"), indent=2
    )
    fails("BOOK_HEADER_MISSING", basebook.main)
    json.dump(dict(book, network="mainnet"), open(os.path.join(t, "deployments/book.json"), "w"), indent=2)
    fails("BOOK_NETWORK_MISMATCH", basebook.main)

    # find(): the new name, or BOOK_OLD_NAME when only the old book by chain id is there
    shutil.copy(os.path.join(d.EVM, "chain-uids.json"), t)
    d.EVM = t
    env = {"DEPLOY_NAME": "fixture-testnet"}
    assert d.find(31337, OTHER, env=env) == "deployments/fixture-testnet.json"
    open(os.path.join(t, "deployments/31337-releases.json"), "w").write("{}")
    fails("BOOK_OLD_NAME", d.find, 31337, OTHER, "-releases.json", env=env)
    open(os.path.join(t, "deployments/fixture-testnet-releases.json"), "w").write("{}")
    assert d.find(31337, OTHER, "-releases.json", env=env) == "deployments/fixture-testnet-releases.json"

# deploy sets (owner 2026-11-16: option 2, one chain, two deploy sets): the labels, the merge, a reader's book
H = d.header("scaas-testnet", "SCaaS testnet", 22779, SCAAS[1], "testnet")
assert d.set_label("mldsa-off") == "mldsa-off" and d.set_label("mldsa-on", "on") == "mldsa-on"
assert d.set_label("mldsa-on", "") == "mldsa-on"  # MLDSA_PRECOMPILE unset: on (deploy.sh's default)
fails("DEPLOY_SET_UNKNOWN", d.set_label, "mldsa")
fails("DEPLOY_SET_UNKNOWN", d.set_label, "MLDSA-OFF")
fails("DEPLOY_SET_UNKNOWN", d.set_label, "")
fails("DEPLOY_SET_MISMATCH", d.set_label, "mldsa-off", "on")
fails("DEPLOY_SET_MISMATCH", d.set_label, "mldsa-off", "")
fails("DEPLOY_SET_MISMATCH", d.set_label, "mldsa-on", "off")


def set_label_either_flag_other_refused():
    """fndsa-precompile FP-11 "The deploy sets": a label fixes both flags; each label with each flag at the other value
    is refused by name, the control (both at the label's value) passes."""
    for label, want in (("mldsa-off", "off"), ("mldsa-on", "on")):
        other = "on" if want == "off" else "off"
        assert d.set_label(label, want, want) == label
        fails("DEPLOY_SET_MISMATCH", d.set_label, label, other, want)
        fails("DEPLOY_SET_MISMATCH", d.set_label, label, want, other)
    assert d.set_label("mldsa-on", "", "") == "mldsa-on"  # both unset: on (deploy.sh's default)
    fails("DEPLOY_SET_MISMATCH", d.set_label, "mldsa-off", "off", "")


set_label_either_flag_other_refused()
on = dict(H, ua_registry="0x" + "0a" * 20, mldsa_precompile="on")
off = dict(H, ua_registry="0x" + "0b" * 20, mldsa_precompile="off")
b1 = d.set_merge(on, None, "mldsa-on", "deployments/scaas-testnet-mldsa-on-t66b-releases.json")
assert b1["default_set"] == "mldsa-on" and b1["ua_registry"] == on["ua_registry"]  # no default set yet: this one on top
assert list(b1)[:5] == list(d.HEADER) and set(b1["sets"]) == {"mldsa-on"}
b2 = d.set_merge(off, b1, "mldsa-off", "deployments/scaas-testnet-t66b-releases.json")
assert b2["default_set"] == "mldsa-off" and b2["ua_registry"] == off["ua_registry"]  # the default set on top
assert b2["sets"]["mldsa-on"]["ua_registry"] == on["ua_registry"] and b2["sets"]["mldsa-off"]["set"] == "mldsa-off"
b3 = d.set_merge(
    dict(on, ua_registry="0x" + "0c" * 20), b2, "mldsa-on", "r.json"
)  # a set again: replaced, the default kept
assert b3["ua_registry"] == off["ua_registry"] and b3["sets"]["mldsa-on"]["ua_registry"] == "0x" + "0c" * 20
r = d.set_book(b2, "mldsa-on")
assert r["ua_registry"] == on["ua_registry"] and r["set"] == "mldsa-on" and "sets" not in r and d.check(r, "r")
fails("DEPLOY_SET_MISSING", d.set_book, b1, "mldsa-off")
fails("DEPLOY_SET_UNKNOWN", d.set_book, b2, "mldsa-x")
fails("DEPLOY_SET_UNKNOWN", d.set_merge, on, None, "mldsa-x", "r.json")
fails("BOOK_SET_CHAIN", d.set_merge, on, dict(b1, chainUid=OTHER), "mldsa-on", "r.json")
# review A-1 (spec 2026-12-02-chain-uid-derived §5 "Books"): a set deploy's previous book is kept when it is this chain's
# (its chainUid the derived word), dropped when another chain's (a local chain restarted), and refused by name when it is
# this chain's book under the old word, the raw block 0 hash (red until deploybook.set_prev exists)
UID = d.chain_uid(SCAAS[1], SCAAS[0])
assert d.set_prev(dict(b1, chainUid=UID), UID.upper().replace("0X", "0x"), SCAAS[1]) is True
assert d.set_prev(dict(b1, chainUid=OTHER), UID, SCAAS[1]) is False
assert d.set_prev({"key": "x"}, UID, SCAAS[1]) is False  # no chainUid: a book from before NET-EVM-0013, no chain's
fails("BOOK_SET_CHAIN", d.set_prev, dict(b1, chainUid=SCAAS[1].lower()), UID, SCAAS[1])
fails("BOOK_SET_CHAIN", d.set_prev, dict(b1, chainUid=SCAAS[1]), UID, SCAAS[1].lower())

# plan 2026-11-19-registry-verify-only-kinds Task 13 (spec §9, F14): the later-generation book fields round-trip (red until
# deploybook.gen_fields / gen_check exist)
GEN = {
    "ua_registry": "0x" + "0d" * 20,
    "ua_registry_generation": 2,
    "ua_registry_predecessor": "0x" + "0a" * 20,
    "ua_registry_codehash": "0x" + "11" * 32,
    "ua_registry_libraries": {"UARegistryCoreLib": {"address": "0x" + "0e" * 20, "codehash": "0x" + "12" * 32}},
    "tx_gas_cap": 16777216,
    "tx_gas_cap_probe_rows": [{"gas": 16777216, "accepted": True}, {"gas": 16777217, "accepted": False}],
    "gen_pqz": True,
    "verify_only": {
        "0x0131": {
            "kind": "0x0131",
            "verifier": "0x" + "0f" * 20,
            "cap": 250000,
            "keyForm": 0,
            "precompile": "0x000000000000000000000000000000005caa0013",
            "eip": "EIP-8355",
            "status": "chain-own",
            "probe_rows_hash": "0x" + "13" * 32,
        }
    },
    "owner_overrides": [],
}


def book_fields_roundtrip():
    b = d.gen_fields(dict(H), GEN)
    assert d.gen_check(b, "gen") and {k: b[k] for k in GEN} == GEN
    fails("BOOK_GEN_FIELD", d.gen_check, {k: v for k, v in b.items() if k != "tx_gas_cap"}, "gen")


book_fields_roundtrip()

# NET-ALL-0022, NET-ALL-0025: chain-uids.json as read refuses a row whose chainUid is not the derived word of its genesisHash
# (or whose genesisHash is zero), two rows with one chainUid, and a private chain's genesisHash in any other row; the
# resolver finds a chain's row by the word derived from its block 0 and chain id, and refuses a chain with no row whose
# block 0 is a private row's genesisHash. Each refusal beside its positive twin.
AVAX = "0x31ced5b9beb7f8782b014660da0cb18cc409f121f408186886e1ca3e8eeca96b"  # avalanche-mainnet 43114, avalanche-testnet 43113
ETH = "0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"  # ethereum-mainnet 1, etc-mainnet 61
EVM0 = d.EVM = os.path.abspath(os.path.join(HERE, ".."))  # the find() block above left d.EVM on its temp dir


def with_table(edit, f):
    """`f()` against a copy of chain-uids.json changed by `edit(table)`, in a temp dir."""
    t = json.load(open(os.path.join(EVM0, "chain-uids.json")))
    edit(t)
    with tempfile.TemporaryDirectory() as tmp:
        json.dump(t, open(os.path.join(tmp, "chain-uids.json"), "w"), indent=2)
        d.EVM = tmp
        try:
            return f()
        finally:
            d.EVM = EVM0


def row(key, chain_id, genesis, private=False):
    return {
        "key": key,
        "name": key,
        "chainId": chain_id,
        "network": key.rsplit("-", 1)[1],
        "testnet": True,
        "private": private,
        "genesisHash": genesis,
        "chainUid": d.chain_uid(genesis, chain_id),
    }


def shared_genesis_rows_resolve():
    # one genesis, two chain ids, two words, two rows: each resolves to its own key
    assert d.resolve(43114, AVAX, env={}) == ("avalanche-mainnet", "Avalanche C-Chain", "mainnet")
    assert d.resolve(43113, AVAX, env={}) == ("avalanche-testnet", "Avalanche Fuji", "testnet")
    assert d.resolve(1, ETH, env={})[0] == "ethereum-mainnet"
    assert d.resolve(61, ETH, env={})[0] == "etc-mainnet"
    by = {r["key"]: r for r in d.rows()}
    assert by["ethereum-mainnet"]["chainUid"] != by["etc-mainnet"]["chainUid"]
    assert by["avalanche-mainnet"]["chainUid"] != by["avalanche-testnet"]["chainUid"]


def derivation_checked():
    raw = lambda t: t["chains"][1].update(chainUid=t["chains"][1]["genesisHash"])  # noqa: E731  the old word
    fails("CHAIN_UID_DERIVATION", with_table, raw, d.rows)
    zero = lambda t: t["chains"].append(row("zero-testnet", 7, "0x" + "00" * 32))  # noqa: E731
    fails("CHAIN_UID_DERIVATION", with_table, zero, d.rows)
    other = lambda t: t["chains"][1].update(chainUid=d.chain_uid(ETH, 61))  # noqa: E731  ETC's word on Ethereum's row
    fails("CHAIN_UID_DERIVATION", with_table, other, d.rows)
    assert len(with_table(lambda t: t["chains"].append(row("x-testnet", 7, OTHER)), d.rows)) == len(d.rows()) + 1


def pair_taken_refused():
    dup = lambda t: t["chains"].append(row("avalanche-copy-testnet", 43113, AVAX))  # noqa: E731
    fails("CHAIN_PAIR_TAKEN", with_table, dup, lambda: d.resolve(43114, AVAX, env={}))
    # twin: the same genesis under a new chain id is a public chain's sharing, accepted
    ok = lambda t: t["chains"].append(row("avalanche-copy-testnet", 43112, AVAX))  # noqa: E731
    assert with_table(ok, lambda: d.resolve(43112, AVAX, env={}))[0] == "avalanche-copy-testnet"


def private_genesis_refused():
    assert [r["key"] for r in d.rows() if r["private"]] == [
        "scaas-testnet",
        "scaas-testnet-pre",
        "scaas-testnet-noprecompile",
    ]
    # the resolver: a chain with no row whose block 0 is a private chain's genesis (a fork, a copy), even with DEPLOY_NAME
    fails("CHAIN_UID_PRIVATE", d.resolve, 7623, SCAAS[1], env={"DEPLOY_NAME": "fork-testnet"})
    fails("CHAIN_UID_PRIVATE", d.resolve, 7623, SCAAS[1], env={})
    assert d.resolve(7623, OTHER, env={"DEPLOY_NAME": "fork-testnet"})[0] == "fork-testnet"  # twin: its own genesis
    assert d.resolve(*SCAAS, env={})[0] == "scaas-testnet"  # twin: the private chain itself
    # a public chain's genesis under a new chain id: no private refusal (DEPLOY_NAME as for any unlisted chain)
    assert d.resolve(43112, AVAX, env={"DEPLOY_NAME": "avax-copy-testnet"})[0] == "avax-copy-testnet"
    # the table: a second row repeating a private chain's genesisHash under another chain id (its own, derived, word)
    rep = lambda t: t["chains"].append(row("fork-testnet", 7623, SCAAS[1].lower()))  # noqa: E731
    fails("CHAIN_UID_PRIVATE", with_table, rep, d.rows)
    pub = lambda t: (rep(t), t["chains"][0].update(private=False))  # noqa: E731
    assert len(with_table(pub, d.rows)) == len(d.rows()) + 1  # twin: the same rows with the chain public
    # a private row whose genesis an earlier public row holds
    late = lambda t: t["chains"].append(row("avax-own-testnet", 7624, AVAX, private=True))  # noqa: E731
    fails("CHAIN_UID_PRIVATE", with_table, late, d.rows)
    # every row says private true | false
    fails("CHAIN_ROW_PRIVATE", with_table, lambda t: t["chains"][3].pop("private"), d.rows)
    fails("CHAIN_ROW_PRIVATE", with_table, lambda t: t["chains"][3].update(private="no"), d.rows)


def own_precompiles_checked():
    """FP-9's profile fields: the SCaaS testnet row passes; a wrong address, a kind outside the five, a negative or missing
    activation, a non-bool keepsOwnPrecompiles are refused."""
    assert d.row(*SCAAS)["ownPrecompiles"]["fndsa512"]["activation"] == 0x6B1E8D70
    own = lambda f: lambda t: f(t["chains"][0]["ownPrecompiles"])  # noqa: E731
    fails(
        "CHAIN_ROW_PRECOMPILES", with_table, own(lambda o: o["mldsa44"].update(address="0x" + "00" * 19 + "12")), d.rows
    )
    fails(
        "CHAIN_ROW_PRECOMPILES",
        with_table,
        own(lambda o: o.update(slhdsa={"address": "0x12", "activation": 0})),
        d.rows,
    )
    fails("CHAIN_ROW_PRECOMPILES", with_table, own(lambda o: o["mldsa65"].update(activation=-1)), d.rows)
    fails("CHAIN_ROW_PRECOMPILES", with_table, own(lambda o: o["mldsa65"].pop("activation")), d.rows)
    fails("CHAIN_ROW_PRECOMPILES", with_table, own(lambda o: o["mldsa65"].update(activation=True)), d.rows)
    fails("CHAIN_ROW_PRECOMPILES", with_table, lambda t: t["chains"][0].update(keepsOwnPrecompiles="yes"), d.rows)
    with_table(own(lambda o: o.update(fndsa512={"address": "0x" + "00" * 16 + "5caa0015", "activation": 7})), d.rows)


# KP-1, KP-2 (spec 2026-12-21-pq-kind-path): the valid declaring row, the positive control: mldsa65 on its precompile at a
# chain's own address, the rest software
PQ_AT = "0x" + "00" * 18 + "0b0b"
PQ_VALID = {
    "mldsa44": {"path": "cache"},
    "mldsa65": {"path": "precompile", "address": PQ_AT, "source": "the chain's precompile spec (a pointer)"},
    "mldsa87": {"path": "cache"},
    "fndsa512": {"path": "solidity"},
    "fndsa1024": {"path": "solidity"},
}


def _hoodi(t):
    return next(r for r in t["chains"] if r["key"] == "ethereum-hoodi")


def with_paths(change):
    """A table whose ethereum-hoodi row declares PQ_VALID changed by `change(paths, row)`; returns the rows' check."""

    def edit(t):
        r = _hoodi(t)
        r["pqPaths"] = json.loads(json.dumps(PQ_VALID))
        change(r["pqPaths"], r)

    return lambda: with_table(edit, d.rows)


def with_text(edit, f):
    """`f()` against chain-uids.json's text changed by `edit(text)` (a repeated key json.dump cannot write)."""
    text = open(os.path.join(EVM0, "chain-uids.json")).read()
    with tempfile.TemporaryDirectory() as tmp:
        open(os.path.join(tmp, "chain-uids.json"), "w").write(edit(text))
        d.EVM = tmp
        try:
            return f()
        finally:
            d.EVM = EVM0


def pq_paths_checked():
    """KP-2: the valid declaring row passes (and a row without pqPaths is untouched: every committed row); one change
    each is refused CHAIN_ROW_PQ_PATHS naming the row and the case; a Draft-number address passes (owner ruling 1)."""
    d.rows()  # every committed row passes
    with_paths(lambda p, r: None)()  # the positive control
    one = "0x" + "00" * 19
    cases = {
        "not an object": lambda p, r: r.update(pqPaths=["mldsa65"]),
        "mldsa87 missing": lambda p, r: p.pop("mldsa87"),
        "slhdsa128 is no kind": lambda p, r: p.update(slhdsa128={"path": "cache"}),
        "mldsa44.path 'solidity'": lambda p, r: p["mldsa44"].update(path="solidity"),
        "fndsa512.path 'cache'": lambda p, r: p["fndsa512"].update(path="cache"),
        "mldsa44.path 'Cache'": lambda p, r: p["mldsa44"].update(path="Cache"),
        "mldsa65: precompile without a 20-byte non-zero address": lambda p, r: p["mldsa65"].pop("address"),
        "a 19-byte address": lambda p, r: p["mldsa65"].update(address="0x" + "00" * 17 + "0b0b"),
        "the zero address": lambda p, r: p["mldsa65"].update(address="0x" + "00" * 20),
        "mldsa65: precompile without its source": lambda p, r: p["mldsa65"].pop("source"),
        "an empty source": lambda p, r: p["mldsa65"].update(source=""),
        "mldsa87: the software path cache with an address": lambda p, r: p["mldsa87"].update(address=PQ_AT),
        "fndsa1024 is not an object": lambda p, r: p.update(fndsa1024="solidity"),
        # the later kind in PQ_KINDS' order in upper case: a case-sensitive compare would miss it (review focus 2)
        "at one address": lambda p, r: p.update(
            mldsa87={"path": "precompile", "address": PQ_AT.upper().replace("0X", "0x"), "source": "s"}
        ),
        "beside keepsOwnPrecompiles": lambda p, r: r.update(keepsOwnPrecompiles=False),
        "beside keepsOwnPrecompiles or ownPrecompiles": lambda p, r: r.update(ownPrecompiles={}),
    }
    for case, change in cases.items():
        try:
            with_paths(change)()
        except d.BookError as e:
            assert str(e).startswith("CHAIN_ROW_PQ_PATHS: ethereum-hoodi: "), (case, str(e))
            continue
        raise AssertionError(f"{case}: not refused")
    for n in ("12", "13", "14"):  # EIP-8355's numbers: no refusal (owner 2026-12-21, the spec's §10 item 3)
        with_paths(lambda p, r, n=n: p["mldsa65"].update(address=one + n))()
    for at, twice in (  # a repeated key at each level of pqPaths (json keeps the last and says nothing)
        ('"pqPaths": {', '"pqPaths": {"mldsa44": {"path": "cache"}, '),
        ('"mldsa65": {', '"mldsa65": {"path": "cache", '),
    ):

        def edit(text, at=at, twice=twice):
            t = json.loads(text)
            _hoodi(t)["pqPaths"] = PQ_VALID
            out = json.dumps(t, indent=2)
            i = out.index('"pqPaths"')  # the repeat inside pqPaths, not in another row's field of that name
            return out[:i] + out[i:].replace(at, twice, 1)

        fails("CHAIN_ROW_PQ_PATHS", with_text, edit, d.rows)
    p = d.loads(json.dumps({"pqPaths": PQ_VALID}).replace('"mldsa44": {', '"mldsa44": {"path": "cache", ', 1))
    fails("CHAIN_ROW_PQ_PATHS", d.pq_paths, p, "run-time profile")  # the same function on a run-time profile
    # review V-7: pqPaths itself repeated on the row (a second, all-software declaration replaced the first, silently)
    soft = json.dumps({k: {"path": v} for k, v in d.PQ_SOFTWARE.items()})

    def twice(text):
        t = json.loads(text)
        _hoodi(t)["pqPaths"] = PQ_VALID
        out = json.dumps(t, indent=2)
        i = out.index('"pqPaths"')
        return out[:i] + f'"pqPaths": {soft}, ' + out[i:]

    fails("CHAIN_ROW_PQ_PATHS", with_text, twice, d.rows)
    p = d.loads(f'{{"genesisHash": "0x{"11" * 32}", "pqPaths": {json.dumps(PQ_VALID)}, "pqPaths": {soft}}}')
    fails("CHAIN_ROW_PQ_PATHS", d.runtime_profile, p)
    d.pq_paths({"pqPaths": PQ_VALID}, "run-time profile")
    d.pq_paths({"key": "x", "keepsOwnPrecompiles": True}, "no pqPaths: untouched")
    assert d.PQ_KINDS == tuple(PQ_VALID) and set(d.PQ_SOFTWARE.values()) == {"cache", "solidity"}


def block0_required():
    for g in (None, "", "0x", "0x" + "00" * 32, "0x1234"):
        fails("BLOCK0_MISSING", d.resolve, 22779, g, env={})
        fails("BLOCK0_MISSING", d.row, 22779, g)
    fails("BLOCK0_MISSING", d.find, 22779, "0x" + "00" * 32)


def kind_check_retired():
    import subprocess

    p = subprocess.run(
        [sys.executable, "-I", os.path.join(HERE, "deploybook.py"), "kind-check", "PqChat", "22779", SCAAS[1]],
        capture_output=True,
        text=True,
    )
    assert p.returncode != 0 and "kind-check" not in p.stdout and not hasattr(d, "kind_check"), p
    assert "homeChainKinds" not in d.table()


def row_finds_by_derived_word():
    # pq_verifiers.py's lookup: a flagged row is found by deploybook.row (chain id + block 0, derived); the old match,
    # (chainId, chainUid == block 0), misses it
    flag = lambda t: t["chains"].append(dict(row("draft-testnet", 7625, OTHER), probe_draft_precompiles=True))  # noqa: E731

    def look():
        r = d.row(7625, OTHER)
        old = next((x for x in d.rows() if x["chainId"] == 7625 and x["chainUid"].lower() == OTHER), None)
        return r, old

    r, old = with_table(flag, look)
    assert r["key"] == "draft-testnet" and r["probe_draft_precompiles"] and old is None
    assert d.row(7625, OTHER) is None  # twin: the real table has no such row


def test_chain_uid_kat():
    """NET-ALL-0022: chain_uid(genesisHash, chainId) against every row of smartcontracts/vectors/chainuid/chain_uid.json; a
    negative row's word for its inputs is not the word of its named mistake."""
    kat = json.load(open(os.path.join(EVM0, "../vectors/chainuid/chain_uid.json")))
    pos = neg = 0
    for r in kat["rows"]:
        assert d.chain_uid(r["genesisHash"], int(r["chainId"], 16)) == r["chainUid"], r["name"]
        pos += 1
    for r in kat["negatives"]:
        assert d.chain_uid(r["genesisHash"], int(r["chainId"], 16)) != r["wrongChainUid"], r["mistake"]
        neg += 1
    assert (pos, neg) == (kat["positive"], kat["negative"]) == (42, 13), (pos, neg)


def test_chain_uid_family():
    """NET-ALL-0022, non-EVM: chain_uid_family against the `family` section of chain_uid.json (positive rows equal, a negative
    row's word not its mistake's); the spec's two known answers; an unknown label and a wrong width refused by name, also
    through the kept CLI."""
    import subprocess

    kat = json.load(open(os.path.join(EVM0, "../vectors/chainuid/chain_uid.json")))["family"]
    pos = neg = 0
    for r in kat["rows"]:
        assert d.chain_uid_family(r["family"], bytes.fromhex(r["identity"][2:])) == r["chainUid"], r["name"]
        pos += 1
    for r in kat["negatives"]:
        assert d.chain_uid_family(r["family"], bytes.fromhex(r["identity"][2:])) != r["wrongChainUid"], r["mistake"]
        neg += 1
    assert (pos, neg) == (kat["positive"], kat["negative"]) == (29, 8), (pos, neg)
    kat32 = bytes(range(32))
    assert d.chain_uid_family("solana", kat32) == "0x6e535a2187d121e2de7435660d0362247b9c298a748da5e113f3ead96029ca71"
    assert d.chain_uid_family("near", kat32) == "0xadd4cb9389d411f7b216da5cdf409931b38ab9be282398100e5ff95a00c2c6ae"
    # NET-ICP-0004: the 96-byte root key 00 01 … 5f (the DER form's 133 bytes refused below)
    assert (
        d.chain_uid_family("icp", bytes(range(96)))
        == "0x43e80763a206b8099f4aed2013daba0e6345d3c5fabc463144198701e56c459f"
    )
    for label in ("gram", "stellar", "SOLANA"):
        fails("CHAIN_UID_FAMILY_UNKNOWN", d.chain_uid_family, label, kat32)
    for label, n in (("solana", 31), ("near", 33), ("aptos", 32), ("ton", 32), ("icp", 133), ("icp", 32)):
        fails("CHAIN_UID_IDENTITY_WIDTH", d.chain_uid_family, label, bytes(n))
    cli = [sys.executable, "-I", os.path.join(EVM0, "script/deploybook.py"), "chain-uid-family"]
    out = subprocess.run(cli + ["near", "0x" + kat32.hex()], capture_output=True, text=True)
    assert out.stdout.strip() == "0xadd4cb9389d411f7b216da5cdf409931b38ab9be282398100e5ff95a00c2c6ae", out
    out = subprocess.run(cli + ["gram", kat32.hex()], capture_output=True, text=True)
    assert out.returncode != 0 and "CHAIN_UID_FAMILY_UNKNOWN" in out.stderr, out
    out = subprocess.run(cli + ["aptos", "0x0404"], capture_output=True, text=True)
    assert out.returncode != 0 and "CHAIN_UID_IDENTITY_WIDTH" in out.stderr, out


def test_deployBook_holdsSinkPointer_perChainAndSet():
    """pqz-pool L2 Task 27: the sink pointer DeployBase writes (`pqz_pool_sink_<PQZ set>`) is read per chain (its book) and
    per set (the PQZ parameter set, and the deploy set by its label); a set or label without one: POOL_SINK_MISSING."""
    hdr = {"key": "scaas-testnet", "name": "SCaaS testnet", "chainId": 22779, "network": "testnet"}
    hdr["chainUid"] = d.chain_uid(SCAAS[1], SCAAS[0])
    a, b = "0x" + "a1" * 20, "0x" + "b2" * 20
    off = dict(hdr, **{"pqz_pool_sink_n2304-kmax4096": a})
    on = dict(hdr, **{"pqz_pool_sink_n2304-kmax4096": b, "pqz_pool_sink_n2048-kmax1024": a})
    book = d.set_merge(on, d.set_merge(off, None, "mldsa-off", "r-off.json"), "mldsa-on", "r-on.json")
    assert d.pool_sink(book, "n2304-kmax4096") == a, "the top level: the default set's"
    assert d.pool_sink(book, "n2304-kmax4096", "mldsa-off") == a
    assert d.pool_sink(book, "n2304-kmax4096", "mldsa-on") == b, "per deploy set"
    assert d.pool_sink(book, "n2048-kmax1024", "mldsa-on") == a, "per PQZ set"
    fails("POOL_SINK_MISSING", d.pool_sink, book, "n2048-kmax1024", "mldsa-off")
    fails(
        "POOL_SINK_MISSING",
        d.pool_sink,
        dict(hdr, **{"pqz_pool_sink_n2304-kmax4096": "0x" + "00" * 20}),
        "n2304-kmax4096",
    )
    other = dict(book, key="ethereum-hoodi", chainId=HOODI[0], chainUid=d.chain_uid(HOODI[1], HOODI[0]))
    fails("BOOK_SET_CHAIN", d.set_merge, on, other, "mldsa-on", "r.json")  # another chain's book is not this one's


def runtime_profile_keyed():
    """deploy.sh evm's `pq-paths` on the run-time profile: a genesisHash that is empty, missing or not 32 bytes of hex is
    refused PQ_PROFILE_GENESIS before forge (such a profile matches no chain and would be dropped silently, the flags
    deciding); the 32-byte one passes; a text that is no JSON object is PQ_PROFILE_JSON, an empty one no profile."""
    import subprocess  # noqa: PLC0415

    def cli(text):
        r = subprocess.run(
            [sys.executable, "-I", os.path.join(HERE, "deploybook.py"), "pq-paths"],
            input=text,
            capture_output=True,
            text=True,
            cwd=os.path.join(HERE, ".."),
        )
        return r.returncode, r.stderr

    ok = {"chainId": 31337, "genesisHash": "0x" + "ab" * 32, "pqPaths": PQ_VALID}
    assert cli(json.dumps(ok)) == (0, ""), cli(json.dumps(ok))
    for g in ("", "0x", "0x" + "ab" * 31, "0x" + "ab" * 33, "0x" + "zz" * 32, "ab" * 32, None, 7):
        bad = dict(ok, genesisHash=g)
        rc, err = cli(json.dumps(bad))
        assert rc != 0 and "PQ_PROFILE_GENESIS" in err and "nothing sent" in err, (g, rc, err)
    rc, err = cli(json.dumps({k: v for k, v in ok.items() if k != "genesisHash"}))
    assert rc != 0 and "PQ_PROFILE_GENESIS" in err, (rc, err)
    rc, err = cli("not json")  # review A-4: refused by name (it was no profile, the flags deciding)
    assert rc != 0 and "PQ_PROFILE_JSON" in err, (rc, err)
    assert cli("")[0] == 0  # no text: no profile


def deploysend_rerun_start_fresh():
    """deploy.sh evm: every DeploySend batch run passes forge's --start-fresh, so a rerun after a send that timed out or
    failed archives forge 1.9's unfinished journal (cache/release) instead of refusing "has unfinished operations"; it
    archives only an unfinished previous broadcast of this script on this chain (forge script --help)."""
    with open(os.path.join(HERE, "..", "..", "scripts", "deploy.sh")) as f:
        sh = f.read()
    sends = [i for i, ln in enumerate(sh.splitlines()) if "script script/DeploySend.s.sol" in ln]
    assert sends, "deploy.sh runs no DeploySend"
    lines = sh.splitlines()
    for i in sends:
        cmd = lines[i] + lines[i + 1]
        assert "--broadcast" in cmd and "--start-fresh" in cmd, cmd


for t in (
    test_deployBook_holdsSinkPointer_perChainAndSet,
    shared_genesis_rows_resolve,
    derivation_checked,
    pair_taken_refused,
    private_genesis_refused,
    own_precompiles_checked,
    pq_paths_checked,
    block0_required,
    kind_check_retired,
    row_finds_by_derived_word,
    test_chain_uid_kat,
    test_chain_uid_family,
    runtime_profile_keyed,
    deploysend_rerun_start_fresh,
):
    try:
        t()
    except BaseException as e:  # noqa: BLE001  the test's name in the failing output (the mutants' `expect`)
        sys.exit(f"FAIL {t.__name__}: {type(e).__name__}: {e}")
print("test_deploybook: ok")
