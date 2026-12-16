"""`Deployer.linked` returns the transitive link closure, leaf first (metatx-split task 6); `Signed` signs and submits a named entry.
Run: python3 -I smartcontracts/evm/script/pqz/test_e2e_linked.py"""

import importlib.util
import json
import os
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("e2e", os.path.join(HERE, "e2e.py"))
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)


class FakeSession:
    def __init__(self):
        self.n = 0
        self.order = []

    def send(self, to, data, label):
        self.n += 1
        self.order.append(label)
        self.data = data
        return {"contractAddress": "0x" + "%040x" % self.n}


def art(root, name, links):
    """An artifact whose init code is 4 zero bytes per link slot; `links` = [(library, byte offset)]."""
    refs = {}
    for ln, off in links:
        refs.setdefault(f"src/{ln}.sol", {}).setdefault(ln, []).append({"start": off, "length": 20})
    d = os.path.join(root, "out", name + ".sol")
    os.makedirs(d)
    code = "00" * (max([o for _, o in links] + [0]) + 20)
    json.dump({"bytecode": {"object": "0x" + code, "linkReferences": refs}}, open(os.path.join(d, name + ".json"), "w"))


with tempfile.TemporaryDirectory() as root:
    art(root, "HederaLib", [])
    art(root, "MtxPipelineLib", [("HederaLib", 1), ("HederaLib", 30)])
    art(root, "TradeLib", [])
    art(root, "Token", [("MtxPipelineLib", 2), ("TradeLib", 40)])
    e2e.EVM = root
    s = FakeSession()
    D = e2e.Deployer(s)
    code, libs = D.linked("Token")
    hed, mtx, trd = D.libs["HederaLib"], D.libs["MtxPipelineLib"], D.libs["TradeLib"]
    assert libs == [hed, mtx, trd], libs  # both libraries of the closure, HederaLib before MtxPipelineLib
    assert s.order == ["library HederaLib", "library MtxPipelineLib", "library TradeLib"], s.order
    assert code[2:22] == bytes.fromhex(mtx[2:]) and code[40:60] == bytes.fromhex(trd[2:])
    # a second release shares the deployed libraries and still lists the whole closure
    art(root, "Token2", [("MtxPipelineLib", 0)])
    assert D.linked("Token2")[1] == [hed, mtx]
    assert s.n == 3, "no library deployed twice"
    # constructor arguments on linked code (UARegistry + UARegistryCoreLib, UARegistryAuxLib): the library first, its address in the init code
    art(root, "RegLib", [])
    art(root, "Reg", [("RegLib", 1)])
    D.deploy("Reg", b"\xaa")
    assert s.order[-2:] == ["library RegLib", "deploy Reg"], s.order
    assert s.data == bytes(1) + bytes.fromhex(D.libs["RegLib"][2:]) + bytes(0) + b"\xaa", s.data
    # pqz-pool L2 Task 6: a PQZ release's closure has `PqzPoolInitLib`, linked by `PqzStateLib` only (not by the face):
    # it is deployed first and listed before `PqzStateLib`, with the face's other libraries after
    art(root, "PqzPoolInitLib", [])
    art(root, "PqzStateLib", [("PqzPoolInitLib", 3)])
    art(root, "PqzViewLib", [])
    art(root, "NormalPqzToken", [("PqzStateLib", 0), ("PqzViewLib", 25)])
    code, libs = D.linked("NormalPqzToken")
    pil, psl, pvl = D.libs["PqzPoolInitLib"], D.libs["PqzStateLib"], D.libs["PqzViewLib"]
    assert libs == [pil, psl, pvl], libs
    assert s.order[-3:] == ["library PqzPoolInitLib", "library PqzStateLib", "library PqzViewLib"], s.order


# `Signed`: what is signed is the digest of the entry's own struct; the relayer submits `named_cd`. ua-mtx-merge T10, meaning:
# an EOA signs the merged entry's UA struct (`from` its address zero-padded) with its own key in `UASig.signature`, as a UA
# does (R1, B); `mtxShield` takes a `UASig` (R47); only `WrapShield` (no twin) keeps the address `Envelope` and `bytes sig`
class Echo:  # the "signature" is the message, so the test reads what was signed
    def ml_sign(self, lvl, seed, m):
        return m


class Relayer:
    def send(self, to, data, what):
        self.sent = data


class Eoa:
    key, addr = 1, e2e.address(1)


word = bytes(31) + b"\x05"
e2e.call = lambda to, data: "0x" + word.hex()
e2e.CTX[:] = [31337, bytes(32)]
TOK, R, PQ = "0x" + "ab" * 20, Relayer(), Echo()
A = bytes(31) + b"\xaa"
at = (TOK, 31337, bytes(32))
sg = e2e.Signed(TOK, Eoa, PQ, R, 3)
assert sg.binding == word and sg.e[0] == e2e.pad(Eoa.addr) and sg.e[2] == 5 and sg.e[4] == 0x20 and sg.e[6] == 3, sg.e
sg.send("Shield", [A, 7], "x")
d = e2e.typed_digest("UAShield", at, sg.e, [A, 7])
assert R.sent == e2e.named_cd("UAShield", sg.e, [A, 7], [b"", e2e.ecdsa(1, d), []])
assert R.sent[:4] == e2e.sel(f"mtxShield({e2e.UEVL_S},bytes32,uint256,{e2e.UASIG_S})")
assert e2e.Signed.spent[TOK, e2e.pad(Eoa.addr)] == 3
sg = e2e.Signed(TOK, Eoa, PQ, R, 0)
sg.send("WrapShield", ["0x" + "cd" * 20, 9, A], "x")
e = [Eoa.addr] + sg.e[1:]
assert R.sent == e2e.named_cd(
    "WrapShield",
    e,
    ["0x" + "cd" * 20, 9, A],
    e2e.ecdsa(1, e2e.typed_digest("WrapShield", at, e, ["0x" + "cd" * 20, 9, A])),
)
assert R.sent[:4] == e2e.sel(f"mtxWrapShield({e2e.EVL_S},address,uint256,bytes32,bytes)")


def ml(purpose, d):
    return e2e.kc(e2e.TAG[e2e.MLDSA65], e2e.ua_msg(e2e.MLDSA65, purpose, d))


m0, m1 = (e2e.UA(kind=e2e.MLDSA65, seed=b"", ua=bytes(31) + bytes([i])) for i in (1, 2))
sg = e2e.Signed(TOK, m0, PQ, R, 0)
assert sg.e[4] == 0, "no fee, no fee mode"
ro = [A, e2e.kv_of(m0), 1]  # `RollOver` is (ua, keyVersion, n) since 455f3e047; m0 never rotated, version 0
sg.send("RollOver", ro, "x")
d = e2e.typed_digest("UARollOver", at, sg.e, ro)
assert R.sent == e2e.named_cd("UARollOver", sg.e, ro, [b"", ml(e2e.P_METATX, d), []])
sg.send("Shield", [A, 7], "x")  # `mtxShield` takes a `UASig` (R47)
d = e2e.typed_digest("UAShield", at, sg.e, [A, 7])
assert R.sent == e2e.named_cd("UAShield", sg.e, [A, 7], [b"", ml(e2e.P_METATX, d), []])
ms = e2e.UA(kind=e2e.MSIG, ua=bytes(31) + b"\x09", members=[m0, m1])
sg = e2e.Signed(TOK, ms, PQ, R, 0)
sg.send("RollOver", ro, "x")
d = e2e.typed_digest("UARollOver", at, sg.e, ro)
md = e2e.kc(ms.ua, e2e.ua_msg(e2e.MSIG, e2e.P_METATX, d))
assert R.sent == e2e.named_cd(
    "UARollOver", sg.e, ro, [b"", b"", [[0, b"", ml(e2e.P_MEMBER, md)], [1, b"", ml(e2e.P_MEMBER, md)]]]
)


# pqz-pool L2 Task 27 (PWR-0016): the standalone run's release loop under the guard (`publish_releases`), on a fake chain
FAC, REG, PQV = "0x" + "fa" * 20, "0x" + "4e" * 20, "0x" + "9f" * 20
UID = bytes(31) + b"\x07"
C = e2e.PG.set_consts("n2304-kmax4096")  # a set with a pool
SINK = "0x" + "5e" * 20


def sel(sig):
    return e2e.keccak256(sig.encode())[:4]


class Chain:
    """The fake chain the guard reads: op 6 this set's self-test, op 15 `word`, the registry's 0x0142 list `count`."""

    def __init__(self, word):
        self.word, self.count = word, 0

    def call(self, to, data):
        if to == e2e.PG.PQZ:
            return "0x" + (C["SELFTEST"] if data[0] == 6 else self.word).hex()
        if data[:4] == sel("predecessor()"):
            return "0x" + bytes(32).hex()
        n = 1 if data[:4] == sel("kindEnabled(uint16)") else self.count
        return "0x" + n.to_bytes(32, "big").hex()


class Rel(FakeSession):
    def send(self, to, data, label):
        super().send(to, data, label)
        return {"logs": [{"address": FAC, "topics": [0, 0, 0, "0x" + "ab" * 32]}], "gasUsed": "0x1"}


class FakeD:
    def linked(self, name, src=None):
        return b"\xc0\xde", []

    def deploy2(self, *a, **k):
        return "0x" + "33" * 20


def release_run(word, zero_dep, skip=()):
    ch, sd = Chain(word), Rel()
    e2e.call, e2e.code_bytes = ch.call, lambda a: e2e.PG.sink_code(UID, C) if a == SINK else b"\x01"
    e2e.SETC, e2e.ZERO_DEP, e2e.SKIP_KINDS = C, zero_dep, skip
    e2e.require_release_gas = e2e.compliance_registry_codehash = lambda *a: bytes(32)
    e2e.kind_modules = lambda k: []

    def first_key():
        sd.order.append("first proven registration")
        ch.count = 1

    deps_of = lambda k: e2e.pqz_deps(PQV, SINK) if k else []  # noqa: E731
    try:
        e2e.publish_releases(sd, FakeD(), FAC, REG, UID, deps_of, first_key)
    except SystemExit as x:
        return sd.order, str(x)
    return sd.order, ""


def test_e2e_registers_before_kind5():
    """The standalone run's sends in order: one holder's proven registration before kind 5's release, under the verifier
    env; under --zero-dep no registration is waited for."""
    order, err = release_run(C["POOL_SELFTEST"], False)
    assert err == "", err
    reg = order.index("first proven registration")
    assert order.index("deployTokenImplementation(kind 4, 1) NormalPqzToken") < reg, order
    assert (
        reg
        < order.index("publishTokenEnv(kind 5, 1)")
        < order.index("deployTokenImplementation(kind 5, 1) WrappedPqzToken")
    )
    order, err = release_run(C["POOL_SELFTEST"], True)
    assert err == "" and "first proven registration" not in order, order
    assert "deployTokenImplementation(kind 5, 1) WrappedPqzToken" in order, order


def test_publishOrder_everyPath_e2e():
    """B-1, `e2e.py`'s release loop: in a refused row (the pre-pool schedule) nothing of kind 4 is sent and the run stops by
    the name; the control, the complete schedule, publishes kind 4 under the env holding the pointer."""
    order, err = release_run(bytes(32), False)
    assert err.startswith(e2e.PG.SCHEDULE_NOT_IN_FORCE), err
    assert not [x for x in order if "kind 4" in x], order
    assert order[-1] == "deployTokenImplementation(kind 0, 1) NormalToken", order
    order, err = release_run(C["POOL_SELFTEST"], False)
    assert err == "" and "deployTokenImplementation(kind 4, 1) NormalPqzToken" in order, (err, order)
    assert e2e.pqz_deps(PQV, SINK) == [PQV, SINK]


test_e2e_registers_before_kind5()
test_publishOrder_everyPath_e2e()
print("ok")
