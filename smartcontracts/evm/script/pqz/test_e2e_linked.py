"""`Deployer.linked` returns the transitive link closure, leaf first (metatx-split task 6); `Signed` signs and submits a named entry.
Run: python3 -I smartcontracts/evm/script/pqz/test_e2e_linked.py"""

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("e2e", os.path.join(HERE, "e2e.py"))
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)
e2e.OUT_DIR = "out"  # the fixtures below read the default build, whatever EVM_OUT a caller holds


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
    libs = {}

    def linked(self, name, src=None):
        return b"\xc0\xde", list(self.libs.values())

    def deploy2(self, *a, **k):
        return "0x" + "33" * 20


FACE = "0x" + "ab" * 20  # the release's address: `Rel`'s event's last topic


def pins(code="01"):
    return {n: {"object": "0x" + code} for _, n in e2e.RELEASES}


def release_run(word, zero_dep, skip=(), pin=None, code=None):
    ch, sd = Chain(word), Rel()
    e2e.PIN.clear()
    e2e.PIN.update(pin or pins())
    e2e.call = ch.call
    e2e.code_bytes = lambda a: e2e.PG.sink_code(UID, C) if a == SINK else (code or {}).get(a, b"\x01")
    e2e.SETC, e2e.ZERO_DEP, e2e.SKIP_KINDS = C, zero_dep, skip
    e2e.require_release_gas = e2e.compliance_registry_codehash = lambda *a: bytes(32)
    e2e.kind_modules = lambda k: [("Mods", "ModA")] if k == 4 and "ModA" in e2e.PIN else []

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


def test_release_bytes_at_the_point_of_use():
    """G-6: a deployed module or face whose code is not the pinned build's stops the run by name, the immutables and the
    links accounted for: a module of another build before its env is published, a face before its kind is enabled; the
    control, the pinned bytes with an immutable set and a library linked, publishes."""
    lib, mod = "0x" + "11" * 20, "0x" + "33" * 20
    ph = "__$" + "0" * 34 + "$__"
    pin = pins()
    pin["ModA"] = {
        "object": "0xaabb" + "00" * 32 + "cc" + ph + "dd",
        "immutableReferences": {"7": [{"start": 2, "length": 32}]},
        "linkReferences": {"src/L.sol": {"LibA": [{"start": 35, "length": 20}]}},
    }
    # a library's own address in its runtime (PUSH20 at byte 0, zero in the artifact)
    pin["LibA"] = {"object": "0x73" + "00" * 20 + "3014"}
    own = lambda a: bytes.fromhex("73" + a[2:] + "3014")  # noqa: E731
    good = bytes.fromhex("aabb" + "42" * 32 + "cc" + lib[2:] + "dd")
    FakeD.libs = {"LibA": lib}
    order, err = release_run(C["POOL_SELFTEST"], True, pin=pin, code={mod: good, lib: own(lib)})
    assert err == "" and "setTokenKindEnabled(4, true)" in order, (err, order)
    for what, bad in (
        ("a byte", good[:-1] + b"\xde"),
        ("another library", good.replace(bytes.fromhex(lib[2:]), b"\x12" * 20)),
        ("a longer build", good + b"\x00"),
        ("no code", b""),
    ):
        order, err = release_run(C["POOL_SELFTEST"], True, pin=pin, code={mod: bad, lib: own(lib)})
        assert err.startswith("RELEASE_CODE_MISMATCH ModA"), (what, err)
        assert not [x for x in order if "publishTokenEnv(kind 4" in x], (what, order)
    order, err = release_run(C["POOL_SELFTEST"], True, pin=pin, code={mod: good, lib: own(mod)})
    assert err.startswith("RELEASE_CODE_MISMATCH LibA") and not [x for x in order if "publishTokenEnv" in x], (
        err,
        order,
    )
    FakeD.libs = {}
    order, err = release_run(C["POOL_SELFTEST"], True, code={FACE: b"\x02"})
    assert err.startswith("RELEASE_CODE_MISMATCH NormalToken") and not [x for x in order if "Enabled" in x], (
        err,
        order,
    )


def test_pin_release_is_the_sets_build():
    """G-6: the pins are the build `run` validated, once: the release faces via-IR, every PQZ face and module compiled with
    this set's PqzSet.sol; another set's build and a default-profile one are refused by name."""
    e2e.EVM = e2e.os.path.join(HERE, "../..")
    src = "pragma solidity; // the set\n"
    e2e.kind_modules = lambda k: [("Mods", f"M{k}")]
    e2e.link_names = lambda *a: []
    with tempfile.TemporaryDirectory() as t:
        set_sol = os.path.join(t, "PqzSet.sol")
        open(set_sol, "w").write(src)

        def put(n, sf, ir, setc=src):
            os.makedirs(os.path.join(t, sf + ".sol"), exist_ok=True)
            j = {
                "metadata": {
                    "settings": {"viaIR": ir},
                    "sources": {"src/pqz/PqzSet.sol": {"keccak256": "0x" + e2e.keccak256(setc.encode()).hex()}},
                },
                "deployedBytecode": {"object": "0x" + n.encode().hex()},
            }
            json.dump(j, open(os.path.join(t, sf + ".sol", n + ".json"), "w"))

        for k, n in e2e.RELEASES:
            put(n, n, n in e2e.RELEASE_FACES)
            put(f"M{k}", "Mods", False)
        e2e.PIN.clear()
        e2e.pin_release(t, set_sol)
        assert e2e.PIN["WrappedPqzToken"]["object"] == "0x" + b"WrappedPqzToken".hex() and len(e2e.PIN) == 10
        for n, sf in (("NormalPqzRegulatedToken",) * 2, ("M12", "Mods")):
            put(n, sf, n in e2e.RELEASE_FACES, src + "// another set\n")
            e2e.PIN.clear()
            try:
                e2e.pin_release(t, set_sol)
                err = ""
            except SystemExit as x:
                err = str(x)
            assert err.startswith("RELEASE_BUILD_OF_ANOTHER_SET") and n in err and not e2e.PIN, (n, err)
            put(n, sf, n in e2e.RELEASE_FACES)
        put("WrappedPqzToken", "WrappedPqzToken", False)
        try:
            e2e.pin_release(t, set_sol)
            err = ""
        except SystemExit as x:
            err = str(x)
        assert "not a via-IR build" in err and not e2e.PIN, err


def test_one_artifact_directory():
    """G-6: importing pq_verifiers.py (as `run` does, after its release-build check) leaves the run's artifact directory:
    an artifact read after it comes from EVM_OUT; as a script it takes FOUNDRY_OUT."""
    with tempfile.TemporaryDirectory() as t:
        os.makedirs(os.path.join(t, "Only.sol"))
        json.dump({"bytecode": {"object": "0xc0de"}}, open(os.path.join(t, "Only.sol", "Only.json"), "w"))
        py = (
            f"import sys; sys.path[:0] = [{HERE!r}, {os.path.dirname(HERE)!r}]; import e2e as E; import pq_verifiers as P; "
            "assert P.E is E; print(E.artifact('Only')[0])"
        )
        for fo in ({}, {"FOUNDRY_OUT": "out"}):
            env = {k: v for k, v in os.environ.items() if k != "FOUNDRY_OUT"} | {"EVM_OUT": t} | fo
            r = subprocess.run([sys.executable, "-I", "-c", py], env=env, capture_output=True, text=True)
            assert r.stdout == "c0de\n", r.stderr[-400:]
        # the script: its wrapper address is of FOUNDRY_OUT's build, which is not there: refused, never another directory's
        cmd = [
            sys.executable,
            "-I",
            os.path.join(HERE, "../pq_verifiers.py"),
            "address",
            "0",
            "0x" + "12" * 20,
            "200000",
        ]
        env = dict(os.environ, FOUNDRY_OUT=t)
        r = subprocess.run(cmd, env=env, capture_output=True, text=True)
        assert r.returncode != 0 and os.path.join(t, "MlDsa.sol") in r.stderr, (r.returncode, r.stderr[-400:])


DRIVERS = ("pq", "pqzpool", "ragequitfit_chain", "pool_e2e", "mldsa_on")


def test_every_driver_keeps_EVM_OUT():  # noqa: N802
    """R2-11: through every driver that imports e2e.py, then pq_verifiers.py as `run` does, the run's artifact directory is
    EVM_OUT; and the release build's face of kind 5 (via-IR) is what `run` accepts at a deployed address, the default
    profile's face, which the old reset deployed, refused RELEASE_CODE_MISMATCH."""
    rel = os.path.join(HERE, "../../out/release")
    with tempfile.TemporaryDirectory() as t:
        for n in os.listdir(rel):
            os.symlink(os.path.join(rel, n), os.path.join(t, n))
        os.makedirs(os.path.join(t, "Only.sol"))
        json.dump({"bytecode": {"object": "0xc0de"}}, open(os.path.join(t, "Only.sol", "Only.json"), "w"))
        paths = [HERE, os.path.dirname(HERE), os.path.join(os.path.dirname(HERE), "onchain")]
        for d in DRIVERS:
            # as e2e.run: the import, then its chain step (no node here: it stops at its first read)
            py = (f"import sys, os; sys.path[:0] = {paths!r}; import {d}; import e2e as E; import pq_verifiers as PV\n"
                  "try: PV.run([], 1, False, dict(os.environ, PQ_VERIFIERS='kinds'))\nexcept BaseException: pass\n"
                  "assert E.OUT_DIR == os.environ['EVM_OUT'], E.OUT_DIR; print(E.artifact('Only')[0])")  # fmt: skip
            env = {k: v for k, v in os.environ.items() if k != "FOUNDRY_OUT"} | {"EVM_OUT": t, "FOUNDRY_OUT": "out"}
            r = subprocess.run([sys.executable, "-I", "-c", py], env=env, capture_output=True, text=True)
            assert r.stdout == "c0de\n", (d, r.stderr[-400:])
    face = "WrappedPqzToken"
    was, out0, evm0 = dict(e2e.PIN), e2e.OUT_DIR, e2e.EVM
    e2e.EVM = os.path.abspath(os.path.join(HERE, "../.."))
    try:
        e2e.PIN.clear()
        e2e.pin_release(rel)
        at = "0x" + "77" * 20
        for build, ok in ((rel, True), (os.path.join(HERE, "../../out"), False)):
            obj = json.load(open(os.path.join(build, face + ".sol", face + ".json")))["deployedBytecode"]["object"][2:]
            code = bytes.fromhex(
                re.sub(r"__\$\w{34}\$__", "0" * 40, obj)
            )  # an unlinked address: `code_differs` skips it
            assert (e2e.code_differs(face, at, code, None) == "") is ok, (build, e2e.code_differs(face, at, code, None))
    finally:
        e2e.PIN.clear()
        e2e.PIN.update(was)
        e2e.OUT_DIR, e2e.EVM = out0, evm0


def test_release_tail():
    """Review G-5: the constructor arguments verify-blockscout.sh reads from a release's own call are what
    `OpenFactory._deploy` appends to the init code, `abi.encode(factory, implArgs)`, for the four PQZ kinds (12, 13 with
    the registry pin); another call, and a call cut short, are refused."""
    s2 = importlib.util.spec_from_file_location("release_tail", os.path.join(HERE, "..", "release_tail.py"))
    rt = importlib.util.module_from_spec(s2)
    s2.loader.exec_module(rt)
    fac, pin = "0x" + "fa" * 20, bytes(range(32))
    was, e2e.compliance_registry_codehash = e2e.compliance_registry_codehash, lambda: pin
    try:
        for kind, n in ((4, 5), (5, 6), (12, 5), (13, 6)):
            args = e2e.impl_args(kind, [0x1000 + i for i in range(n)])
            assert (pin in args) == (kind >= 8)
            assert args[64 if kind < 8 else 96 :][:32] == (4).to_bytes(32, "big"), (
                "SAU-0022's payee cap, the last field"
            )
            data = e2e.cd(
                "deployTokenImplementation(uint8,uint64,uint16,bytes,bytes,bytes32)",
                ["w", "w", "w", "b", "b", "w"],
                kind,
                3,
                1,
                b"\x60" * 77,
                args,
                7,
            )
            k, v, tail = rt.tail(fac, "0x" + data.hex() + "\n")
            assert (k, v) == (kind, 3) and tail == e2e.encs(["w", "b"], [int(fac, 16), args]).hex(), kind
        h = data.hex()  # cut in the head of the arguments, then in their last word only
        for bad, why in (("0xdeadbeef" + h[8:], "selector"), (h[:-1200], "cut short"), (h[:-64], "cut short")):
            try:
                rt.tail(fac, bad)
            except SystemExit as x:
                assert "RELEASE_TAIL" in str(x) and why in str(x), x
            else:
                raise AssertionError(f"accepted: {why}, {len(bad)} digits")
    finally:
        e2e.compliance_registry_codehash = was


def test_blob_tail_and_origin():
    """PFS-0003 over the contract's own rows: the tail, and the reference its origin gives, which the blob is stored under."""
    d = json.load(open(os.path.join(HERE, "../../../vectors/pqz/n2304-kmax4096/state.json")))
    was, e2e.CTX[:] = list(e2e.CTX), [d["chainId"], bytes.fromhex(d["chainUid"][2:])]
    at = {e["entryPtr"][-40:]: e["entryRef"] for e in d["entries"]}
    seen = 0
    for t in d["tails"]:
        b = bytes.fromhex(t["code"][4:])
        _, tag, kv = e2e.tail_of(b)
        assert ("0x" + tag.hex(), kv) == (t["ownTag"], t["kv"]), t["name"]
        if not kv:
            assert e2e.origin_of(b) == b"", t["name"]
            continue
        ref = "0x" + e2e.entry_of(d["token"], b).hex()
        if t["blob"][2:] in at:  # one tail is of a payment that is no entry row
            assert ref == at.pop(t["blob"][2:]), t["name"]
        for old in (b[:-42] + b[-1:], b[:-2] + bytes([3]) + b[-1:]):
            try:
                e2e.tail_of(old)
                raise AssertionError("a blob without its origin accepted")
            except SystemExit as e:
                assert str(e.code).startswith("BLOB_ORIGIN"), e.code
        seen += 1
    assert seen > len(d["entries"]) and not at, at
    e2e.CTX[:] = was


test_blob_tail_and_origin()
test_release_tail()
test_one_artifact_directory()
test_every_driver_keeps_EVM_OUT()
test_e2e_registers_before_kind5()
test_publishOrder_everyPath_e2e()
test_release_bytes_at_the_point_of_use()
test_pin_release_is_the_sets_build()
print("ok")
