#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Offline checks of vcheck.py's classification and decoding (no chain, no explorer):
python3 -I script/onchain/test_vcheck.py      (from smartcontracts/evm)"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vcheck as v  # noqa: E402

IMPL = "ab" * 20
CLONE = "0x" + v.CLONE_HEAD + IMPL + v.CLONE_TAIL
META = "a2646970667358221220" + "11" * 32 + "64736f6c6343000825" + "0033"
CODE = "0x6080604052" + "00" * 8 + META

# classification: positive controls first, then one change at a time
assert (
    v.classify(CODE, {"is_verified": True, "is_partially_verified": False, "is_fully_verified": True})[0] == "verified"
)
assert v.classify(CODE, {"is_verified": True, "is_partially_verified": True})[0] == "unverified"  # partial match
assert v.classify(CODE, {"is_verified": True, "is_fully_verified": False})[0] == "unverified"
assert v.classify(CODE, {})[0] == "unverified"
# ARCH-POS-0029: a contract whose linked library must be shown passes only when the explorer lists it (control, then one change)
LIB = "0x" + "cd" * 20
assert (
    v.classify(
        CODE,
        dict(
            VER0 := {"is_verified": True, "is_fully_verified": True},
            external_libraries=[{"name": "L", "address_hash": LIB.upper().replace("0X", "0x")}],
        ),
        shown=[LIB],
    )[0]
    == "verified"
)
assert v.classify(CODE, VER0, shown=[LIB])[0] == "unverified"  # the library not listed
assert v.classify(CODE, VER0)[0] == "verified"  # nothing to show
assert v.classify(CODE, {"is_verified": True}, genesis=True)[0] == "genesis"
# NET-EVM-0014: a genesis account of ours passes only verified or with its expected runtime byte for byte
VER = {"is_verified": True, "is_partially_verified": False, "is_fully_verified": True}
assert v.classify(CODE, {}, genesis=True, ours=CODE)[0] == v.GENESIS_OURS  # control: the expected code
assert v.classify(CODE, VER, genesis=True, ours=CODE)[0] == v.GENESIS_OURS
assert v.classify(CODE, {}, genesis=True, ours=CODE[:-1] + "1")[0] == "unverified"  # mutant: a wrong expected code
assert v.classify(CODE, VER, genesis=True, ours="0x6080")[0] == v.GENESIS_OURS  # verified passes whatever the bytes
assert (
    v.classify(CODE, {"is_verified": True, "is_partially_verified": True}, genesis=True, ours="0x6080")[0]
    == "unverified"
)
rv = v.ours_at_genesis(22779)
assert list(rv) == ["0xea6267e8e26fee29babcd5da1aeedaa02168d099"] and v.ours_at_genesis(
    22777
) == {} == v.ours_at_genesis(31337)
assert v.classify("0x", {})[0] == "no code"
assert v.classify("0x00" + "ff" * 40, {})[0] == "data"
assert v.classify("0x363d3d37363d34f0", {})[0] == "create3 proxy"
assert v.classify("0x363d3d37363d34f000", {})[0] == "unverified"
linked = {"proxy_type": "eip1167", "implementations": [{"address_hash": "0x" + IMPL.upper()}]}
assert v.classify(CLONE, linked, impl_verified=True)[0] == "linked clone"
assert v.classify(CLONE + "beef", dict(linked, proxy_type="clone_with_immutable_arguments"), True)[0] == "linked clone"
# a clone with appended data the explorer does not link (Blockscout 9.0.2: proxy_type unknown): vcheck links it
# (owner 2026-11-10) when the first 45 bytes are exactly the EIP-1167 proxy and its implementation is verified
UNK = {"proxy_type": "unknown", "implementations": []}
APP = "linked (clone, appended data)"
assert v.classify(CLONE + "beef", UNK, True) == (
    APP,
    f"EIP-1167 proxy of 0x{IMPL} (verified), 2 B appended; the explorer: unknown",
)
assert v.classify(CLONE + "beef", {}, True)[0] == APP
assert v.classify(CLONE + "beef", UNK, False)[0] == "unverified"  # mutant: implementation not verified
for k in (0, 19, 60, 89):  # mutant: one nibble of the proxy's head or tail changed
    bad = CLONE[: 2 + k] + ("0" if CLONE[2 + k] != "0" else "1") + CLONE[3 + k :]
    assert v.classify(bad + "beef", UNK, True)[0] == "unverified", k
assert v.classify(CLONE, UNK, True)[0] == "unverified"  # no data appended: the explorer must link a plain clone
assert v.classify(CLONE, linked, impl_verified=False)[0] == "unverified"  # implementation not verified
assert v.classify(CLONE, dict(linked, proxy_type="unknown"), True)[0] == "unverified"  # not linked
assert v.classify(CLONE, dict(linked, implementations=[]), True)[0] == "unverified"
assert (
    v.classify(CLONE, {"is_verified": True, "is_partially_verified": False}, True)[0] == "unverified"
)  # a clone is never "verified"
# a partial match is accepted for a harness contract only (owner 2026-11-10): its metadata names a script/ artifact
PART = {"is_verified": True, "is_partially_verified": True, "is_fully_verified": False, "name": "OnchainForwarder"}
HIT = (
    "root",
    "out/OnchainForwarder.sol/OnchainForwarder.json",
    "script/onchain/OnchainForwarder.sol",
    "OnchainForwarder",
)
assert v.harness(HIT, PART) and v.classify(CODE, PART, harness=True)[0] == "verified (partial, harness)"
assert not v.harness(HIT[:2] + ("src/metatx/X.sol", "OnchainForwarder"), PART)  # mutant: a src contract
assert not v.harness(HIT, dict(PART, name="Other")) and not v.harness(None, PART)  # another name; no artifact
assert v.classify(CODE, PART, harness=False)[0] == "unverified"
assert v.classify(CODE, dict(PART, is_verified=None), harness=True)[0] == "unverified"  # not verified at all
assert v.classify(CODE, dict(PART, is_partially_verified=False, is_fully_verified=True), harness=True)[0] == "verified"

# clone, metadata
assert v.clone_impl(CLONE) == "0x" + IMPL and v.clone_impl(CLONE + "00") == "0x" + IMPL
assert v.clone_impl("0x" + v.CLONE_HEAD + IMPL + "00" * 15) is None and v.clone_impl(CODE) is None
assert v.cbor(CODE) == META[:-4] and v.cbor("0x6080") is None and v.cbor("0x60806040" + "ff" * 4 + "0033") is None

# constructor arguments after the creation bytecode; a library placeholder is a wildcard of its length
ph = "__$" + "0" * 34 + "$__"
bc = "0x6080" + ph + "6000"
lib = "12" * 20
assert v.init_args(bc, "0x6080" + lib + "6000" + "aa" * 32) == "aa" * 32
assert v.init_args(bc, "0x6080" + lib + "6000") == ""
assert v.init_args(bc, "0x6081" + lib + "6000" + "aa" * 32) is None  # a different contract
assert v.init_args(bc, "0x6080" + lib + "6001") is None
assert v.init_args("0x", "0x6080") is None

# ABI decoding: address[], Env, contractsPage
w = lambda x: f"{x:064x}"
a1, a2 = int("11" * 20, 16), int("22" * 20, 16)
assert v.dyn_addrs("0x" + w(32) + w(2) + w(a1) + w(a2)) == ["0x" + "11" * 20, "0x" + "22" * 20]
assert v.word_addr("0x" + w(a1)) == "0x" + "11" * 20 and v.word_addr("0x" + w(0)) is None
env = w(32) + w(a1) + w(a2) + w(1) + w(7 * 32) + w(9 * 32) + w(10 * 32) + w(12 * 32)
env += w(1) + w(a1 + 1) + w(0) + w(1) + w(a2 + 1) + w(1) + w(5)  # deps [a1+1], params [], libs [a2+1], hashes [5]
assert v.env_addrs("0x" + env) == ["0x" + "11" * 20, "0x" + "22" * 20, f"0x{a1 + 1:040x}", f"0x{a2 + 1:040x}"]
page = w(64) + w(2) + w(2) + w(a1) + w(0) * 7 + w(a2) + w(0) * 7
assert v.page_addrs("0x" + page) == ["0x" + "11" * 20, "0x" + "22" * 20]
assert v.addr_words("0x" + w(a1) + w(5) + w(0)) == ["0x" + "11" * 20]
assert v.COMPILES.search("Compiling 3 files with Solc 0.8.38") and not v.COMPILES.search(
    "No files changed, compilation skipped"
)


# explorer config (NET-EVM-0012): a remote target names its explorer, else VERIFY_NOT_CONFIGURED
def nc(net, env):
    try:
        v.config(net, env)
    except v.NotConfigured as e:
        return str(e)
    return None


c = v.config("scaas-testnet", {})
assert (c["kind"], c["url"], c["rpc"], c["scan"]) == (
    "blockscout",
    "http://127.0.0.1:8548/api",
    "http://127.0.0.1:8545",
    True,
)
assert v.config("scaas-testnet", {"RPC_SCAAS_TESTNET": "http://h:1", "VERIFY_SCAN": "0"})["rpc"] == "http://h:1"
assert "no explorer" in nc("base-sepolia", {"VERIFY_RPC": "https://rpc.example"})
assert "not one of" in nc(
    "x", {"VERIFY_EXPLORER": "routescan", "VERIFY_URL": "https://e.example/api", "VERIFY_RPC": "https://r"}
)
assert "VERIFY_URL" in nc("x", {"VERIFY_EXPLORER": "blockscout", "VERIFY_RPC": "https://r"})
assert "VERIFY_RPC" in nc("x", {"VERIFY_EXPLORER": "blockscout", "VERIFY_URL": "https://e.example/api"})
ES = {"VERIFY_EXPLORER": "etherscan", "VERIFY_URL": "https://api.etherscan.io/v2/api", "VERIFY_RPC": "https://r"}
assert "API key" in nc("x", ES)  # etherscan without a key
assert "API key" in nc("x", dict(ES, VERIFY_API_KEY_ENV="MY_KEY"))  # the named var unset
assert "not an env var name" in nc("x", dict(ES, VERIFY_API_KEY_ENV="$(id)"))
c = v.config("x", dict(ES, VERIFY_API_KEY_ENV="MY_KEY", MY_KEY="k123"))
assert c["key"] == "k123" and not c["scan"]
assert (
    nc("x", {"VERIFY_EXPLORER": "sourcify", "VERIFY_URL": "https://sourcify.dev/server/", "VERIFY_RPC": "https://r"})
    is None
)

# request shapes, offline
A = "0x" + "11" * 20
assert (
    v.lookup_url("blockscout", "http://127.0.0.1:8548/api", 22779, A)
    == f"http://127.0.0.1:8548/api/v2/smart-contracts/{A}"
)
u = v.lookup_url("etherscan", "https://api.etherscan.io/v2/api", 8453, A, "k123")
assert u.startswith("https://api.etherscan.io/v2/api?") and "chainid=8453" in u and "module=contract" in u
assert "action=getsourcecode" in u and f"address={A}" in u and "apikey=k123" in u
assert (
    v.lookup_url("sourcify", "https://sourcify.dev/server", 100, A)
    == f"https://sourcify.dev/server/v2/contract/100/{A}"
)
for kind, url in (
    ("blockscout", "http://127.0.0.1:8548/api"),
    ("etherscan", "https://api.etherscan.io/v2/api"),
    ("sourcify", "https://sourcify.dev/server"),
):
    fa = v.forge_args(kind, url, 8453)
    assert fa[:2] == ["--verifier", kind] and fa[fa.index("--chain-id") + 1] == "8453" and fa[3].startswith(url)
    assert not any("k123" in x for x in fa)  # the key never on the command line
e = v.forge_env({"PATH": "/bin", "FOUNDRY_OUT": "o", "ETHERSCAN_API_KEY": "stale"}, "k123")
assert (
    e["VERIFIER_API_KEY"] == e["ETHERSCAN_API_KEY"] == "k123"
    and "FOUNDRY_OUT" not in e
    and e["FOUNDRY_PROFILE"] == "scaas-testnet"
)
assert "ETHERSCAN_API_KEY" not in v.forge_env({"ETHERSCAN_API_KEY": "stale"}, "")

# answers, normalized to Blockscout's fields, then classified
es = lambda r: v.normalize("etherscan", {"status": "1", "result": [r]}, CODE)
assert v.classify(CODE, es({"SourceCode": "pragma solidity", "ContractName": "X"}))[0] == "verified"
assert v.classify(CODE, es({"SourceCode": "", "ContractName": ""}))[0] == "unverified"
assert v.classify(CODE, es({"SourceCode": "pragma", "SimilarMatch": "0xabc"}))[0] == "unverified"  # similar, not exact
assert (
    v.classify(CODE, v.normalize("etherscan", {"status": "0", "result": "Max rate limit reached"}, CODE))[0]
    == "unverified"
)
so = lambda m: v.normalize("sourcify", {"match": m}, CODE)
assert v.classify(CODE, so("exact_match"))[0] == "verified" and v.classify(CODE, so("match"))[0] == "unverified"
assert v.classify(CODE, v.normalize("sourcify", {}, CODE))[0] == "unverified"
assert v.classify(CLONE, v.normalize("sourcify", {}, CLONE), True)[0] == "linked clone"  # the code is the link
assert v.classify(CLONE, v.normalize("etherscan", {"result": [{}]}, CLONE), False)[0] == "unverified"
# deploy sets (owner 2026-11-16): every set's entries with DEPLOY_SET all, one set's with a label, named refusals
import deploybook as _db  # noqa: E402

_h = _db.header("scaas-testnet", "SCaaS testnet", 22779, "0x" + "9a" * 32, "testnet")
_on, _off = dict(_h, ua_registry="0x" + "0a" * 20), dict(_h, ua_registry="0x" + "0b" * 20)
_bk = _db.set_merge(_off, _db.set_merge(_on, None, "mldsa-on", ""), "mldsa-off", "")
_rel = dict(_h, NormalToken={"address": "0x" + "0c" * 20})
_addrs = lambda bs: {v for b in bs for v in b.values() if isinstance(v, str) and len(v) == 42}
assert {"0x" + "0a" * 20, "0x" + "0b" * 20} <= _addrs(v.set_books([_bk, _rel], "all"))
assert "0x" + "0a" * 20 in _addrs(v.set_books([_bk, _rel], "mldsa-on"))
assert "0x" + "0b" * 20 not in _addrs(v.set_books([_bk, _rel], "mldsa-on"))
for _ds, _name in (("mldsa-x", "DEPLOY_SET_UNKNOWN"), ("mldsa-on", "DEPLOY_SET_MISSING")):
    try:
        v.set_books([_rel] if _name == "DEPLOY_SET_MISSING" else [_bk], _ds)
        raise AssertionError(_name + " expected")
    except _db.BookError as e:
        assert str(e).startswith(_name + ":"), str(e)
print("test_vcheck: ok")

# linked_libraries: only for the names of VERIFY_LIBRARIES, the address read at the artifact's link offset
import json as _j
import tempfile as _t

with _t.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
    _j.dump({"deployedBytecode": {"linkReferences": {"src/L.sol": {"L": [{"start": 3, "length": 20}]}}}}, f)
dep = "0x" + "11" * 3 + "cd" * 20 + "22" * 4
os.environ.pop("VERIFY_LIBRARIES", None)
assert v.linked_libraries(("r", f.name, "src/P.sol", "PqChat"), dep) == [("src/L.sol", "L", "0x" + "cd" * 20)]
assert v.linked_libraries(("r", f.name, "src/T.sol", "NormalToken"), dep) == []  # not a VERIFY_LIBRARIES name
os.unlink(f.name)
print("test_vcheck: linked libraries ok")

# controller call 21 (owner 2026-12-13): a snapshot with [profile.release] verifies under it (FOUNDRY_PROFILE, when set,
# wins), one without under scaas-testnet; each contract names the compilation profile its artefact was built by (via-ir
# for a face of kinds 5 and 13, default for the rest: forge refuses a contract the two profiles both compiled unnamed)
import json  # noqa: E402
import tempfile  # noqa: E402

with tempfile.TemporaryDirectory() as r:
    open(os.path.join(r, "foundry.toml"), "w").write(
        '[profile.default]\nsrc = "src"\n\n[profile.release]\nvia_ir = false\n'
    )
    assert v.forge_env({}, "", r)["FOUNDRY_PROFILE"] == "release"
    assert v.forge_env({"FOUNDRY_PROFILE": "x"}, "", r)["FOUNDRY_PROFILE"] == "x"
    open(os.path.join(r, "foundry.toml"), "w").write('[profile.default]\nsrc = "src"\n\n[profile.releasex]\n')
    assert v.forge_env({}, "", r)["FOUNDRY_PROFILE"] == "scaas-testnet"
    a = os.path.join(r, "A.json")
    json.dump({"metadata": {"settings": {"viaIR": True}}}, open(a, "w"))
    assert v.compilation_profile(a) == "via-ir"
    json.dump({"metadata": {"settings": {}}}, open(a, "w"))
    assert v.compilation_profile(a) == "default"
    # forge_verify names the profile and runs under the snapshot's (Popen recorded, nothing run)
    seen = []

    class P:
        returncode = 0
        stdout = iter(())

        def __init__(self, cmd, **kw):
            seen.append((cmd, kw["env"]["FOUNDRY_PROFILE"]))

        def wait(self, timeout=None):
            return 0

    popen, v.subprocess.Popen = v.subprocess.Popen, P
    v.CFG = {"kind": "blockscout", "url": "http://x", "key": ""}
    try:
        open(os.path.join(r, "foundry.toml"), "w").write("[profile.release]\n")
        json.dump({"metadata": {"settings": {"viaIR": True}}}, open(a, "w"))
        v.forge_verify("0x" + "11" * 20, (r, a, "src/F.sol", "F"), "", 1)
    finally:
        v.subprocess.Popen = popen
    cmd, prof = seen[0]
    assert cmd[cmd.index("--compilation-profile") + 1] == "via-ir" and prof == "release", (cmd, prof)
print("test_vcheck: release profile ok")
