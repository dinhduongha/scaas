# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""zether-pool L3 Task 25 (ZAP-0076, ZAP-0079): the pool's command doors through scaas_ua.wallet (libscaas_ua_c, ctypes).

The rows whose expected value is a public output go through the product library and this binding; the rows that need fixed
randomness, the test string or a secret's value go through ua-c's test-only library (controller call 25d: feature `vectors`,
built apart in clients/ua-c/target/vectors, `cargo build --locked --features vectors --target-dir target/vectors`; override
SCAAS_UA_C_VECTORS_LIB), loaded here by ctypes beside the binding, never by it: the binding refuses a `vectors` library
(test_binding_refuses_the_test_only_library). A missing test-only library is a failure, never a skip. Each list's count is
asserted; each refusal row's exact code is read. From clients/ua-py: python3 -m unittest tests.test_pool. UNAUDITED."""

import ctypes as C
import json
import os
import re
import types
import unittest

import scaas_ua as ua
from scaas_ua import wallet as W

from tests import test_wallet as TW

ROOT = TW.ROOT
VEC = ROOT / "smartcontracts" / "vectors"
POOL = VEC / "zether-pool"
CMD_RS = ROOT / "clients" / "ua-rs" / "src" / "facade" / "zether_pool" / "cmd.rs"
VLIB = ROOT / "clients" / "ua-c" / "target" / "vectors" / "debug" / "libscaas_ua_c.so"
D = json.loads((POOL / "derivations.json").read_text())
R_POOL = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001  # BLS12-381's r: ctx is a digest mod r
b, hx, MN, SIGN = TW.b, TW.hx, TW.MN, TW.SIGN


def kk(data):
    return ua.keccak256(data)


def pj(f):
    """`(status name, the JSON answer or None)` of a binding call."""
    try:
        return "", json.loads(f())
    except W.WalletError as e:
        return e.code, None


def outcome_of(st_):
    """A row's outcome word of a status name: `accept`, else the code without its `UA` prefix."""
    return "accept" if st_ == "" else st_[2:]


def purpose(name):
    return hx(ua.purpose_tag(name))


# --- ua-c's test-only library (controller call 25d) ---

_V = []
u8, P, sz = C.c_char_p, C.c_void_p, C.c_size_t


def V():
    """The test-only library's calls, loaded once and unlocked (a `vectors` build makes no handle before it)."""
    if not _V:
        lib = C.CDLL(os.environ.get("SCAAS_UA_C_VECTORS_LIB", str(VLIB)))
        v = types.SimpleNamespace(lib=lib)
        for name, res, args in [
            ("features", C.c_uint64, []),
            ("status_name", C.c_char_p, [C.c_int32]),
            ("wallet_from_mnemonic", C.c_int32, [u8, u8, P]),
            ("wallet_free", None, [P]),
            ("wallet_pool_spend", C.c_int32, [P, u8, u8, u8, P]),
            ("pool_spend_free", None, [P]),
            ("vectors_pool_call", C.c_int32, [P, P, u8, u8, P, P]),
        ]:
            f = getattr(lib, "scaas_ua_" + name)
            f.restype, f.argtypes = res, args
            setattr(v, name, f)
        assert v.features() & W.FEATURE["vectors"], "the test-only library is not a vectors build"
        _V.append(v)
        vcall("unlock", {})
    return _V[0]


def vhandle(fn, *args):
    h = P()
    st_ = fn(*args, C.byref(h))
    assert st_ == 0, V().status_name(st_)
    return h


def vcall(cmd, body, w=None, s=None):
    """`(status name, the JSON answer or None)` of a test-door command on the test-only library."""
    v, cap = V(), 1 << 20
    buf, n = C.create_string_buffer(cap), sz(cap)
    st_ = v.vectors_pool_call(w, s, cmd.encode(), json.dumps(body).encode(), buf, C.byref(n))
    if st_ == W.ERR_BUFFER:
        buf = C.create_string_buffer(n.value)
        st_ = v.vectors_pool_call(w, s, cmd.encode(), json.dumps(body).encode(), buf, C.byref(n))
    if st_:
        return v.status_name(st_).decode(), None
    return "", json.loads(buf.raw[: n.value - 1].decode())


def vok(cmd, body, w=None, s=None):
    st_, o = vcall(cmd, body, w, s)
    assert st_ == "", f"{cmd}: {st_}"
    return o


class PoolRows(TW.Case):
    """The rows' helpers: handles of this binding (`pspend`) and of the test-only library (`vwallet`, `vspend`)."""

    def pspend(self, r, w=None):
        return self.keep((w or self.w(r["id"])).pool_spend(b(r["ua"]), b(r["chainUid"]), b(r["token"])))

    def vwallet(self, mid):
        m = MN[mid]
        w = vhandle(V().wallet_from_mnemonic, m["words"].encode(), m["passphrase"].encode())
        self.addCleanup(V().wallet_free, w)
        return w

    def vspend(self, r, w=None):
        w = w or self.vwallet(r["id"])
        s = vhandle(V().wallet_pool_spend, w, b(r["ua"]), b(r["chainUid"]), b(r["token"]))
        self.addCleanup(V().pool_spend_free, s)
        return s

    def spend_cmd(self, s, cmd, body, handles=None):
        return pj(lambda: s.call(cmd, body, handles))

    def free_call(self, cmd, body, handles=None):
        return pj(lambda: W.pool_call(cmd, body, handles))

    @staticmethod
    def seed_of(u):
        return next(r["id"] for r in D["seeds"] if r["ua"] == u)


class WalletPool(PoolRows):
    def test_door_one_call_and_typed_slots(self):
        # review B-6: an answer past POOL_OUT is UABuffer after one call, never the command run again at the asked size
        calls = []

        def fake(*a):
            calls.append(a)
            a[-1]._obj.value = W.POOL_OUT + 1
            return W.ERR_BUFFER

        with self.assertRaises(W.WalletError) as e:
            W._pool_run(fake, (), "poolCommitment", "{}", None)
        self.assertEqual((e.exception.code, len(calls)), ("UABuffer", 1))
        # review B-7: a handle of another type in a slot is UAArgument, before any call
        w = self.w(D["seeds"][0]["id"])
        k = self.keep(w.import_native_key("evm", bytearray(kk(b"custody.key.A"))))
        for h in (
            W.PoolHandles(ua_key=w),
            W.PoolHandles(signers=[w]),
            W.PoolHandles(signers=[None]),
            W.PoolHandles(zether_key=k),
            W.PoolHandles(payment_kem_key=k),
        ):
            with self.assertRaises(W.WalletError) as e:
                W._pool_run(fake, (), "poolCommitment", "{}", h)
            self.assertEqual(e.exception.code, "UAArgument", h)
        self.assertEqual(len(calls), 1)

    def test_status_codes_44_to_51(self):
        names = [
            "UAPoolTranscript",
            "UAPoolCircuit",
            "UAPoolKeyMismatch",
            "UAPoolProof",
            "UAKemHashMismatch",
            "UAAnonRequestForeign",
            "UALeafMismatch",
            "UAAnonRequestUnverified",
            "UAPqzSeedReused",
            "UAPqzSealerUnusable",
            "UAPqzOpeningUnsupported",
            "UAPqzScopedKeyUnsupported",
            "UAPqzSinkCreditNeeded",
            "UAHandoffMismatch",
            "UAProofNotValid",
            "UAPaymentKemFamily",
            "UAPaymentRequestToken",
            "UAPaymentRequestLength",
            "UAPqzFeeUnmatched",
            "UAPqzKeyMismatch",
            "UATokenKeyExposureNotAccepted",
        ]
        self.assertEqual([W.status_name(s) for s in range(44, 65)], names)
        self.assertEqual(W.status_name(65), "UAStatusUnknown")

    def test_binding_refuses_the_test_only_library(self):
        V()
        lib = W.load()
        with self.assertRaises(W.LibraryMismatch):
            W.load(os.environ.get("SCAAS_UA_C_VECTORS_LIB", str(VLIB)))
        self.assertIs(W._lib, lib, "a refused library is not kept")
        self.assertFalse(W.features() & W.FEATURE["vectors"])
        self.assertFalse(hasattr(lib, "scaas_ua_vectors_pool_call"), "the test door in the product library")

    def test_pool_commands_are_the_facade_list(self):
        # surface_is_full: the binding's list is ua-rs's POOL_COMMANDS, read from its source, not written here
        src = CMD_RS.read_text()
        block = src[src.index("pub const POOL_COMMANDS") :]
        names = re.findall(r'\bc\(\s*"([A-Za-z]+)",', block[: block.index("\n];")])
        lst = json.loads(W.pool_commands())
        self.assertEqual([c["name"] for c in lst], names)
        self.assertEqual(len(names), 55)
        self.assertEqual(len(set(names)), len(names))
        for c in lst:
            self.assertTrue(c["doors"] and c["doors"] & ~15 == 0, c)

    def test_pool_refusals_at_the_door(self):
        # an unknown field, a key or transcript field, a too-deep object, an oversized body, an unknown command
        self.assertEqual(self.free_call("poolTypeString", {"name": "ZetherPoolRagequit"})[0], "")
        for body in ({"name": "ZetherPoolRagequit", "transcript": {}}, {"name": "ZetherPoolRagequit", "key": {}}):
            self.assertEqual(self.free_call("poolTypeString", body), ("UAArgument", None), body)
        self.assertEqual(self.free_call("poolTypeString", {"name": [[[[[[[[["x"]]]]]]]]]})[0], "UAArgument")
        big = '{"name":"' + "a" * (1 << 20) + '"}'
        self.assertEqual(self.free_call("poolTypeString", big)[0], "UAArgument")
        self.assertEqual(self.free_call("poolNoSuchCommand", {})[0], "UAArgument")
        self.assertEqual(self.free_call("poolAddress", {"version": 1, "k": 1})[0], "UAArgument", "a spend command")
        s = self.pspend(D["seeds"][0])
        bad = {"version": 1, "k": 1, "transcript": {}}
        self.assertEqual(self.spend_cmd(s, "poolAddress", bad), ("UAArgument", None))

    def test_pool_keys_through_the_abi(self):
        # the transcript is a byte input of the binding, never a command field: one byte changed and one byte long refused
        t = (POOL / "srs" / "eip4844-2p15.json").read_bytes()
        changed = bytearray(t)
        changed[len(t) // 2] ^= 1
        for x in (bytes(changed), t + b"\0"):
            self.assertEqual(TW.code(lambda x=x: W.pool_keys_load(x)), "UAPoolTranscript")


class WalletPoolRelease(PoolRows):
    """proofs-release.json's ragequits verified under the release keys; a withdraw proof refused; one proving call end to
    end. Named to sort after WalletPool: the keys load once a process."""

    rows = json.loads((POOL / "proofs-release.json").read_text())["rows"]

    def setUp(self):
        t = (POOL / "srs" / "eip4844-2p15.json").read_bytes()
        W.pool_keys_load(t)
        W.pool_keys_load(t)

    def verify(self, c, r):
        body = {"circuitId": c, "public": "0x" + "".join(x[2:] for x in r["public"]), "proof": r["proof"]}
        return self.free_call("poolVerifyRagequit", body)

    def test_key_digests(self):
        rows, n = json.loads((POOL / "keys-release.json").read_text()), 0
        for r in rows:
            st_, o = self.free_call("poolKeyDigest", {"circuitId": r["circuitId"]})
            if st_ == "":
                self.assertEqual(o["digest"], r["digest"], r["circuitId"])
                n += 1
        self.assertEqual(n, len(rows))  # review B-9: every row's digest, none skipped

    def test_release_ragequits_accepted(self):
        for c in (16, 17):
            self.assertEqual(self.rows[c]["circuitId"], c)
            self.assertEqual(self.verify(c, self.rows[c]), ("", {"verified": True}), c)

    def test_withdraw_proof_refused(self):
        r = self.rows[0]
        self.assertEqual(r["circuitId"], 0)
        self.assertEqual(self.verify(0, r), ("UAPoolCircuit", None))
        self.assertEqual(self.verify(16, r), ("UAPoolProof", None))
        for other in (15, 18, 19, 20):
            self.assertEqual(self.verify(other, r), ("UAPoolCircuit", None), other)

    def test_proving_end_to_end(self):
        # seed 0's public deposit, then its ragequit (circuit 16) proved on the handle and verified by poolVerifyRagequit
        r = D["seeds"][0]
        s = self.pspend(r)
        dom = {"contract": r["token"], "chainId": 22779, "chainUid": r["chainUid"]}
        shown = {"amount": 1000, "fee": 0, "auditor": False, "payee": None, "groupTerms": False, "attesting": None}
        dep = {"domain": dom, "denomination": 1000, "payee": None, "nonce": 3, "validUntilBlock": 1}
        dep.update({"creator": False, "dummy": False})
        st_, d = self.spend_cmd(s, "poolDepositPublic", {"args": dep, "shown": shown})
        self.assertEqual(st_, "")
        opening = {"deposit": {"v": 1000, "label": d["label"], "source": 2, "nonce": 3, "salt": d["fields"]["salt"]}}
        args = {"domain": dom, "creator": False, "index": 0, "pages": [[d["leaf"]]], "opening": opening}
        args.update({"record": {"depositor": r["ua"], "source": 2, "nonce": 3}, "validUntilBlock": 1})
        rq_shown = {"depositor": r["ua"], "value": 1000}
        st_, q = self.spend_cmd(s, "poolRagequit", {"args": args, "shown": rq_shown})
        self.assertEqual((st_, q["circuitId"]), ("", 16))
        body = {"circuitId": 16, "public": q["public"], "proof": q["fields"]["proof"]}
        self.assertEqual(self.free_call("poolVerifyRagequit", body), ("", {"verified": True}))
        bad = {**args, "opening": {"deposit": {**opening["deposit"], "v": 999}}}
        self.assertNotEqual(self.spend_cmd(s, "poolRagequit", {"args": bad, "shown": rq_shown})[0], "")


class PoolDerivations(PoolRows):
    """derivations.json: the public outputs through the binding, the secrets through the test-only library."""

    def test_address_rows(self):
        n = 0
        for r in D["seeds"]:
            s = self.pspend(r)
            self.assertEqual(self.spend_cmd(s, "poolAddress", {"version": 0, "k": 0}), ("", {"address": r["a0"]}))
            for ver in r["versions"]:
                for a in ver["addresses"]:
                    got = self.spend_cmd(s, "poolAddress", {"version": ver["version"], "k": a["k"]})
                    self.assertEqual(got, ("", {"address": a["a"]}), (r["id"], ver["version"], a["k"]))
                    n += 1
        self.assertEqual(n, 8)

    def test_payment_kem_rows(self):
        n = 0
        for r in D["paymentKem"]:
            w = self.w(self.seed_of(r["ua"]))
            for ver in r["versions"]:
                k = self.keep(w.payment_kem_key(b(r["ua"]), r["family"], int(ver["version"])))
                pk, h = k.public()
                self.assertEqual((hx(pk), hx(h)), (ver["kemPk"], ver["kemPkHash"]), (r["family"], ver["version"]))
                n += 1
        self.assertEqual(n, 4)

    def test_view_key_rows(self):
        s = self.pspend(D["seeds"][0])
        rows = D["viewKeys"]
        self.assertEqual(len(rows), 8)
        for r in rows:
            body = {"tier": r["tier"], "dedications": r["dedications"]}
            if r["scope"] == 1:
                body["version"] = r["version"]
            if "knownVersions" in r:
                body["knownVersions"] = r["knownVersions"]
            st_, shown = self.spend_cmd(s, "poolViewKeyExport", body)
            self.assertEqual((st_, "bytes" in shown, shown["terms"]["check"]), ("", False, r["check"]), r["name"])
            confirmed = {**body, "confirmed": r["check"]}
            st_, o = self.spend_cmd(s, "poolViewKeyExport", confirmed)
            self.assertEqual((st_, "bytes" in o), ("", False), r["name"])  # review cx-F-7: never in JSON
            key = s.view_key_export(confirmed)
            self.assertEqual((type(key), hx(bytes(key))), (bytearray, r["bytes"]), r["name"])
            W.wipe(key)
            other = r["check"][:-1] + ("0" if r["check"][-1] != "0" else "1")
            with self.assertRaises(W.WalletError) as e:
                s.view_key_export({**body, "confirmed": other})
            self.assertEqual(e.exception.code, "UAPolicyRefused", r["name"])

    def test_view_key_import_rows(self):
        rows, refused = D["viewKeyImport"], 0
        self.assertEqual(len(rows), 16)
        for r in rows:
            body = {"named": r["named"], "kemRecords": r["kemRecords"]}
            try:
                v, out = W.pool_view_import(bytearray(b(r["bytes"])), body)
                st_, o = "", json.loads(out)
                if r["name"] == "genuine/full":  # the view handle's export: terms by JSON, the bytes apart
                    req = {"dedications": [], "knownVersions": ["1"]}
                    shown = json.loads(v.call("poolViewKeyExport", req))
                    self.assertNotIn("bytes", shown)
                    key = v.view_key_export({**req, "confirmed": shown["terms"]["check"]})
                    self.assertEqual(bytes(key[:2]), b"\x01\x00")
                v.close()
            except W.WalletError as e:
                st_, o = e.code, None
            if "error" in r:
                self.assertEqual((st_, o), ("UA" + r["error"], None), r["name"])
                refused += 1
                continue
            self.assertEqual(st_, "", r["name"])
            self.assertEqual(o["check"], r["check"], r["name"])
            self.assertEqual([int(x) for x in o["rebuilt"]], [int(x) for x in r["rebuilt"]], r["name"])
            self.assertEqual([int(x) for x in o["outside"]], [int(x) for x in r["outside"]], r["name"])
            known = o["knownVersions"]
            want = [int(x) for x in r["knownVersions"]] if "knownVersions" in r else None
            self.assertEqual(None if known is None else [int(x) for x in known], want, r["name"])
            if "genuineCheck" in r:
                self.assertNotEqual(o["check"], r["genuineCheck"], r["name"])
        self.assertEqual(refused, 11)

    # --- the test-only library ---

    def test_fs_rows(self):
        rows = D["fs"]
        self.assertEqual(len(rows), 2)
        for r in rows:
            body = {"s": r["s"], "info": r["info"], "injectedFirstZero": r.get("injectedFirstZero", False)}
            self.assertEqual(vok("fs", body)["out"], r["out"], r["name"])
        self.assertNotEqual(rows[0]["out"], rows[1]["out"])

    def test_seed_rows(self):
        self.assertEqual(len(D["seeds"]), 2)
        for r in D["seeds"]:
            w = self.vwallet(r["id"])
            self.assertEqual(vok("seed", {}, w=w)["bip39Seed"], r["bip39Seed"])
            s = self.vspend(r, w)
            c = vok("chain", {}, s=s)
            for k in ("poolSeed", "fvkSeed", "ivkSeed", "ask", "nk", "ak", "o", "d0"):
                self.assertEqual(c[k], r[k], (r["id"], k))
            for ver in r["versions"]:
                self.assertEqual(vok("ivkSeedV", {"version": ver["version"]}, s=s)["ivkSeedV"], ver["ivkSeedV"])
                for a in ver["addresses"]:
                    got = vok("diversifier", {"version": ver["version"], "k": a["k"]}, s=s)["d"]
                    self.assertEqual(got, a["d"], (r["id"], ver["version"], a["k"]))

    def test_rho_change_memo_rows(self):
        s = self.vspend(D["seeds"][0])
        rows = D["rho"]
        self.assertEqual(len(rows), 3)
        for r in rows:
            body = {k: r[k] for k in ("source", "nonce", "salt", "owner")}
            self.assertEqual(vok("rho", body, s=s)["rho"], r["rho"], r["name"])
        ch = D["change"]
        self.assertEqual(vok("rhoChange", {"nf": ch["nf"]}, s=s)["rho"], ch["lineage"])
        self.assertEqual(len(ch["free"]), 2)
        for f in ch["free"]:
            self.assertEqual(vok("rhoChange", {"nf": ch["nf"], "owner2": f["owner2"]}, s=s)["rho"], f["rho"])
        m = D["creatorMemoKey"]
        self.assertEqual(vok("creatorMemoKey", {"leaf": m["leaf"]}, s=s)["key"], m["key"])
        r_ = hx(R_POOL.to_bytes(32, "big"))  # a word >= r is refused, r - 1 the accept twin
        self.assertEqual(vcall("creatorMemoKey", {"leaf": r_}, s=s), ("UAArgument", None))
        self.assertEqual(vcall("creatorMemoKey", {"leaf": hx((R_POOL - 1).to_bytes(32, "big"))}, s=s)[0], "")

    def test_payment_kem_seed_rows(self):
        n = 0
        for r in D["paymentKem"]:
            w = self.vwallet(self.seed_of(r["ua"]))
            vs = [ver["version"] for ver in r["versions"]]
            o = vok("paymentKemRoot", {"ua": r["ua"], "family": r["family"], "versions": vs}, w=w)
            self.assertEqual(o["root"], r["root"])
            for got, ver in zip(o["seeds"], r["versions"], strict=True):
                self.assertEqual(got, ver["seed"], (r["family"], ver["version"]))
                n += 1
        self.assertEqual(n, 4)

    def test_box_and_record_key_rows(self):
        s = self.vspend(D["seeds"][0])
        bx = D["box"]
        self.assertEqual(bx["handles"][0]["name"], "spend")
        o = vok("boxKeyAad", {}, s=s)
        self.assertEqual((o["key"], o["aad"]), (bx["handles"][0]["key"], bx["handles"][0]["aad"]))
        rows = bx["handles"] + bx["changed"]["rows"]
        self.assertEqual(len(rows), 10)
        f = ("branchSeed", "ua", "chainUid", "token", "tier", "scope", "version")
        for r in rows:
            o = vok("boxKeyAad", {k: r[k] for k in f})
            self.assertEqual((o["key"], o["aad"]), (r["key"], r["aad"]), r.get("name", r.get("field")))
        rec = D["record"]
        for i, ua_scope in ((0, False), (1, True)):
            r = rec["handles"][i]
            o = vok("recordKeyAad", {"type": r["type"], "uaScope": ua_scope}, s=s)
            self.assertEqual((o["key"], o["aad"]), (r["key"], r["aad"]), r["name"])
        rows = rec["handles"] + rec["changed"]["rows"]
        self.assertEqual(len(rows), 5)
        for r in rows:
            o = vok("recordKeyAad", {k: r[k] for k in f + ("type", "recordScope", "label")})
            self.assertEqual((o["key"], o["aad"]), (r["key"], r["aad"]), r.get("name", r.get("field")))

    def test_view_key_malformed_rows(self):
        rows, accepted = D["viewKeyMalformed"], 0
        self.assertEqual(len(rows), 61)
        for r in rows:
            st_, o = vcall("viewKeyParse", {"bytes": r["bytes"]})
            if "accept" in r:
                self.assertEqual((st_, o), ("", {}), r["name"])
                accepted += 1
            else:
                self.assertEqual((st_, o), ("UA" + r["error"], None), r["name"])
        self.assertEqual(accepted, 10)


class PoolDelivery(PoolRows):
    """delivery.json `sealing`: the payer's checks and the control's open through the binding, the seals and opens at fixed
    randomness through the test-only library. `rows` has no ua-rs reader (controller call 25e)."""

    S = json.loads((POOL / "delivery.json").read_text())["sealing"]

    def test_request_rows(self):
        rows = self.S["requests"]
        self.assertEqual(len(rows), 30)
        for r in rows:
            body = {"request": r["fields"], "chainUid": r["paying"]["chainUid"], "token": r["paying"]["token"]}
            st_, o = self.free_call("poolRequestCheck", body)
            self.assertEqual(outcome_of(st_), r["outcome"], r["name"])
            if st_ == "":
                self.assertEqual((str(o["kemVersion"]), o["k"], o["aK"]), (r["kemVersion"], r["k"], r["aK"]), r["name"])
            else:
                self.assertIsNone(o, r["name"])

    def test_asp_rows(self):
        # review C-6 (RFP-0004): trees.json asp.rows through the free door's poolAspTree, the count and the exact code
        rows = json.loads((POOL / "trees.json").read_text())["asp"]["rows"]
        self.assertEqual(len(rows), 6)
        for r in rows:
            body = {"list": r["list"], **({"label": r["label"]} if "label" in r else {})}
            st_, o = self.free_call("poolAspTree", body)
            self.assertEqual(outcome_of(st_), r["outcome"], r["name"])
            if st_ == "":
                self.assertEqual((o["root"], o["path"]), (r["root"], r["path"]), r["name"])
            else:
                self.assertIsNone(o, r["name"])

    def test_resend_rows(self):
        rows = self.S["resends"]
        self.assertEqual(len(rows), 14)
        for r in rows:
            st_, o = self.free_call("poolResendCheck", {"resend": r["fields"]})
            self.assertEqual(outcome_of(st_), r["outcome"], r["name"])
            if st_ == "":
                self.assertEqual((str(o["leafIndex"]), str(o["kemVersion"])), (r["leafIndex"], r["kemVersion"]))
            else:
                self.assertIsNone(o, r["name"])

    def test_control_request_and_open(self):
        c = self.S["control"]
        q = c["request"]
        st_, o = self.free_call("poolRequestCheck", {"request": q, "chainUid": q["chainUid"], "token": q["token"]})
        self.assertEqual((st_, o["kemVersion"], o["k"]), ("", 1, 1))
        s = self.pspend(D["seeds"][0])
        body = {"version": 1, "leafIndex": 41, "leaf": c["leaf"], "kemCt": c["kemCt"], "sealedNote": c["sealedNote"]}
        st_, o = self.spend_cmd(s, "poolOpenDelivery", body)
        n = c["opened"]
        self.assertEqual(st_, "")
        self.assertEqual((o["position"], str(o["v"]), o["label"]), (41, n["v"], n["label"]))
        self.assertEqual((int(o["passed"]), o["k"]), (n["passed"], n["k"]))
        self.assertNotIn("rho", o)
        self.assertNotIn(n["rho"][2:], json.dumps(o), "the note's rho in the answer")

    def test_sealed_rows(self):
        rows = self.S["sealed"]
        self.assertEqual(len(rows), 3)
        for r in rows:
            o = vok("sealTo", {k: r[k] for k in ("kemSeed", "m", "e", "chainUid", "token", "note", "owner")})
            for k in ("kemPkHash", "kemCt", "sealedNote", "leaf", "aad"):
                self.assertEqual(o[k], r[k], (r["name"], k))
            body = {"kemSecret": r["kemSecret"], "chainUid": r["chainUid"], "token": r["token"], "anchor": o["leaf"]}
            key = vok("deliveryKey", body)
            self.assertEqual((key["key"], key["aad"]), (r["key"], r["aad"]), r["name"])
            if "creatorMemo" in r:
                m = r["creatorMemo"]
                body = {"fvkSeed": m["fvkSeed"], "chainUid": r["chainUid"], "token": r["token"], "leaf": o["leaf"]}
                body.update({"owner": r["owner"], "passed": r["note"]["passed"]})
                self.assertEqual(vok("creatorMemoSeal", body)["memo"], m["memo"], r["name"])

    def test_opening_rows(self):
        rows = self.S["openings"]
        self.assertEqual(len(rows), 26)
        for r in rows:
            mode = r["mode"]
            if mode == "delivery":
                st_, o = vcall(
                    "openWith",
                    {k: r[k] for k in ("kemSeed", "kemCt", "sealedNote", "chainUid", "token", "leaf", "owner")},
                )
                self.assertEqual(outcome_of(st_), r["outcome"], r["name"])
                if st_ == "":
                    n = r["note"]
                    self.assertEqual((o["v"], o["label"], o["rho"]), (str(n["v"]), n["label"], n["rho"]), r["name"])
                    self.assertEqual((o["passed"], o["k"]), (n["passed"], int(n["k"])), r["name"])
                else:
                    self.assertIsNone(o, r["name"])
            elif mode == "aead":
                body = {
                    "kemSecret": "0x" + "00" * 32,
                    "chainUid": r["chainUid"],
                    "token": r["token"],
                    "anchor": r["anchor"],
                }
                self.assertEqual(vok("deliveryKey", body)["aad"] == r["aad"], r["family"] == 1, r["name"])
                st_, pt = "", None
                try:
                    pt = W.aead_open(2, bytearray(b(r["key"])), bytes(12), b(r["aad"]), b(r["sealedNote"]))
                except W.WalletError as e:
                    st_ = e.code
                self.assertEqual(outcome_of(st_), r["outcome"], r["name"])
                if st_ == "":
                    self.assertEqual(hx(pt), r["plaintext"], r["name"])
            elif mode == "creatorMemo":
                st_, o = vcall("creatorMemoOpen", {k: r[k] for k in ("fvkSeed", "chainUid", "token", "leaf", "memo")})
                self.assertEqual(outcome_of(st_), r["outcome"], r["name"])
                if st_ == "":
                    self.assertEqual((o["owner"], o["passed"]), (r["owner"], r["passed"]), r["name"])
            else:
                self.fail(f"{r['name']}: mode {mode}")

    def test_control_sealed_byte_for_byte(self):
        c, fx = self.S["control"], self.S["sealed"][0]
        s = self.vspend(D["seeds"][0])
        body = {
            "request": c["request"],
            "note": {**c["note"], "passed": 0},
            "m": fx["m"],
            "e": fx["e"],
            "creator": False,
        }
        o = vok("sealDelivery", body, s=s)
        self.assertEqual((o["leaf"], o["kemCt"], o["sealedNote"]), (c["leaf"], c["kemCt"], c["sealedNote"]))


class GenStream:
    """typed.json's inputs rebuilt from the generator's word stream (`keccak256(tag)`), as zether_pool_typed.rs does."""

    @staticmethod
    def w(tag):
        return hx(kk(tag.encode()))

    @staticmethod
    def bytes_(tag, n):
        out, j = b"", 0
        while len(out) < n:
            out += kk(f"{tag}/{j}".encode())
            j += 1
        return hx(out[:n])

    @classmethod
    def g1(cls, tag):
        return {k: cls.w(f"{tag}.{k}") for k in ("x0", "x1", "y0", "y1")}

    @staticmethod
    def o():
        z = "0x" + "00" * 32
        return {"x0": z, "x1": z, "y0": z, "y1": z}

    @staticmethod
    def scalar(tag):
        return hx((int.from_bytes(kk(tag.encode()), "big") % R_POOL).to_bytes(32, "big"))

    @classmethod
    def pok(cls, tag):
        return {
            "a": cls.g1(f"{tag}.a"),
            "zV": cls.scalar(f"{tag}.zV"),
            "zR0": cls.scalar(f"{tag}.zR0"),
            "zR1": cls.scalar(f"{tag}.zR1"),
        }

    @classmethod
    def delivery(cls, populated):
        if populated:
            by = cls.bytes_
            return {
                "kemScheme": 1,
                "kemCt": by("kemCt", 1600),
                "sealedNote": by("sealedNote", 93),
                "creatorMemo": by("memo", 49),
            }
        return {"kemScheme": 0, "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"}

    @classmethod
    def link(cls, on):
        if on:
            d = {k: cls.g1(f"link.{k}") for k in ("cA", "dA", "cCp", "a1", "a2", "a3")}
            d.update({k: cls.scalar(f"link.{k}") for k in ("zL", "zT", "zR0", "zR1")})
            d["pok"] = cls.pok("link.pok")
            return d
        d = {k: cls.o() for k in ("cA", "dA", "cCp", "a1", "a2", "a3")}
        d.update({k: "0" for k in ("zL", "zT", "zR0", "zR1")})
        d["pok"] = {"a": cls.o(), "zV": "0", "zR0": "0", "zR1": "0"}
        return d

    @classmethod
    def deposit_hidden(cls, populated):
        g1, w, by, sc = cls.g1, cls.w, cls.bytes_, cls.scalar
        t = {"accSeq": 7, "sendCounter": 3, "validUntilBlock": "1000000", "salt": by("t.salt", 16)}
        t.update({"beneficiaryUA": w("t.beneficiaryUA"), "decoyFee": "0", "yFrom": g1("t.yFrom"), "dOut": g1("t.dOut")})
        t["cDeb"] = g1("t.cDeb")
        t["legs"] = [{"yTo": g1("hPool"), "cOut": g1("t.cOut"), "cAud": g1("t.cAud"), "dAud": g1("t.dAud")}]
        t["sealedMemo"] = by("t.sealedMemo", 77)
        sigma = {"cCp": g1("sigma.cCp"), "a1": g1("sigma.a1"), "a2": g1("sigma.a2")}
        sigma.update({k: sc(f"sigma.{k}") for k in ("zV", "zS", "zR0", "zR1")})
        sigma["pok"] = cls.pok("sigma.pok")
        return {
            "depositor": w("depositor"),
            "transfer": t,
            "leaf": w("leaf"),
            "label": w("label"),
            "delivery": cls.delivery(populated),
            "validUntilBlock": 999000,
            "transferProof": by("transferProof", 1312),
            "sigma": sigma,
            "depositProof": by("depositProof", 384),
        }

    @classmethod
    def deposit_public(cls):
        return {
            "depositor": cls.w("pub.depositor"),
            "denomination": 1000000,
            "rightPair": cls.w("pub.rightPair"),
            "salt": cls.bytes_("pub.salt", 16),
            "nonce": 4,
            "delivery": cls.delivery(True),
            "validUntilBlock": 998000,
        }

    @classmethod
    def withdraw(cls, leg, on, populated):
        w = cls.w
        x = {k: w(f"w.{k}") for k in ("root", "aspRoot", "nullifier", "changeLeaf")}
        x.update({"leg": leg, "recipient": w("w.recipient"), "amount": 250000, "relayer": w("w.relayer")})
        x.update({"fee": 1500, "validUntilBlock": 997000})
        return {"w": x, "delivery": cls.delivery(populated), "link": cls.link(on), "linkOn": on}

    @classmethod
    def withdraw_hidden(cls, on, populated):
        w, g1 = cls.w, cls.g1
        x = {k: w(f"wh.{k}") for k in ("root", "aspRoot", "nullifier", "changeLeaf", "recipient", "wMemo", "relayer")}
        x.update({"fee": 900, "validUntilBlock": 996000})
        credit = {"cW": g1("c.cW"), "dW": g1("c.dW"), "cWa": g1("c.cWa") if on else cls.o()}
        credit.update({"dWa": g1("c.dWa") if on else cls.o(), "cCpW": g1("c.cCpW")})
        return {"w": x, "credit": credit, "delivery": cls.delivery(populated), "link": cls.link(on), "linkOn": on}

    @classmethod
    def ragequit(cls):
        return {
            "label": cls.w("rq.label"),
            "leafIndex": 41,
            "amount": 500000,
            "nullifier": cls.w("rq.nullifier"),
            "validUntilBlock": 995000,
            "proof": cls.bytes_("rq.proof", 512),
        }

    @classmethod
    def asp_root(cls):
        return {"root": cls.w("asp.root"), "seq": 12, "validUntilBlock": 994000}

    @classmethod
    def row(cls, name):
        """(the builder command, the named fields) of a typed.json row."""
        return {
            "depositHidden/delivery": ("poolTypedDepositHidden", lambda: cls.deposit_hidden(True)),
            "depositHidden/self": ("poolTypedDepositHidden", lambda: cls.deposit_hidden(False)),
            "depositPublic": ("poolTypedDepositPublic", cls.deposit_public),
            "withdraw/public/link": ("poolTypedWithdraw", lambda: cls.withdraw(1, True, True)),
            "withdraw/zether/nolink": ("poolTypedWithdraw", lambda: cls.withdraw(2, False, False)),
            "withdrawHidden/link": ("poolTypedWithdrawHidden", lambda: cls.withdraw_hidden(True, True)),
            "withdrawHidden/nolink": ("poolTypedWithdrawHidden", lambda: cls.withdraw_hidden(False, False)),
            "ragequit": ("poolTypedRagequit", cls.ragequit),
            "aspRoot": ("poolTypedAspRoot", cls.asp_root),
        }[name]


class PoolTyped(PoolRows):
    """typed.json (typed_ops.json's exclusion row): type strings and typehashes, every row's statement digest, ctx, signed
    digest and purpose through the builders; the custody lists through the custody commands; each list's count asserted."""

    T = json.loads((POOL / "typed.json").read_text())

    def dom(self, src=None):
        d = (src or self.T)["domain"]
        return {"contract": d["verifyingContract"], "chainId": d["chainId"], "chainUid": d["salt"]}

    def test_typehashes(self):
        structs = self.T["structs"]
        self.assertEqual(len(structs), 10)
        for r in structs:
            st_, o = self.free_call("poolTypeString", {"name": r["name"]})
            self.assertEqual(st_, "", r["name"])
            self.assertEqual((o["typeString"], hx(kk(o["typeString"].encode()))), (r["typeString"], r["typehash"]))
        self.assertEqual(self.free_call("poolTypeString", {"name": "UAZetherPoolExclude"}), ("UAArgument", None))

    def test_digest_rows(self):
        rows, zp = self.T["rows"], purpose("zether-pool")
        self.assertEqual(len(rows), 9)
        for r in rows:
            cmd, fields = GenStream.row(r["name"])
            st_, o = self.free_call(cmd, {"domain": self.dom(), "fields": fields()})
            self.assertEqual(st_, "", r["name"])
            if "statementDigest" in r:
                self.assertEqual(o["statementDigest"], r["statementDigest"], r["name"])
                self.assertEqual(int(o["ctx"], 16), int(r["ctx"]), r["name"])
                self.assertEqual(int(o["ctx"], 16), int(o["statementDigest"], 16) % R_POOL, r["name"])
            else:
                self.assertEqual((o["statementDigest"], o["ctx"]), (None, None), r["name"])
            if "signedDigest" in r:
                self.assertEqual((o["signedDigest"], o["purpose"]), (r["signedDigest"], zp), r["name"])
            else:
                self.assertEqual((o["signedDigest"], o["purpose"]), (None, None), r["name"])

    def test_no_caller_supplied_hash(self):
        extra = ["deliveryHash", "sigmaHash", "creditHash", "auditorLinkHash", "transferProofHash", "depositProofHash"]
        for r in self.T["rows"]:
            cmd, fields = GenStream.row(r["name"])
            f = fields()
            self.assertFalse(any(k.endswith("Hash") for k in f), r["name"])
            for k in extra + ["proofHash", "chainUid"]:
                got = self.free_call(cmd, {"domain": self.dom(), "fields": {**f, k: "0x" + "01" * 32}})
                self.assertEqual(got, ("UAArgument", None), (r["name"], k))

    def test_exclusion_row(self):
        op = json.loads((VEC / "typed" / "typed_ops.json").read_text())["ops"]["UAZetherPoolExclude"]
        dm = op["domains"]["gov_router"]
        body = {"router": dm["domain"]["verifyingContract"], "chainId": dm["domain"]["chainId"]}
        body.update({"chainUid": dm["domain"]["salt"], "message": op["message"]})
        st_, o = self.free_call("poolTypedExclude", body)
        self.assertEqual((st_, o["signedDigest"], o["purpose"]), ("", dm["digest"], purpose("metatx")))
        self.assertEqual(op["message"]["mode"], 0)
        m = {**op["message"], "relayer": "0x" + "00" * 19 + "aa", "feeRecipient": "0x" + "00" * 19 + "bb"}
        st_, o = self.free_call("poolTypedExclude", {**body, "message": m})
        self.assertEqual((st_, o["signedDigest"]), ("", dm["digest"]), "an unbound relayer and fee recipient")
        self.assertEqual(o["signed"]["message"]["relayer"], "0x" + "00" * 20)

    def custody_deposit(self, payee, msig="0x" + "01" * 32, member="0x" + "02" * 32):
        body = {
            "msig": msig,
            "member": member,
            "domain": self.dom(),
            "deposit": GenStream.deposit_public(),
            "payee": payee,
        }
        st_, o = self.free_call("poolTypedCustodyDeposit", body)
        self.assertEqual(st_, "")
        return o

    def test_custody_rows(self):
        c, zp = self.T["custody"], purpose("zether-pool")
        st_, o = self.free_call("poolTypeString", {"name": "ZetherPoolCustody"})
        self.assertEqual((st_, o["typeString"], hx(kk(o["typeString"].encode()))), ("", c["typeString"], c["typehash"]))
        dep = self.free_call("poolTypedDepositPublic", {"domain": self.dom(), "fields": GenStream.deposit_public()})
        rows = c["rows"]
        self.assertEqual(len(rows), 6)
        for r in rows:
            m = r["message"]
            if m["role"] == 1:
                self.assertEqual(dep[1]["signedDigest"], r["depositRecord"]["depositDigest"])
                o = self.custody_deposit(r["depositRecord"]["payee"], m["msig"], m["member"])
                dg = o["signedDigest"]
                self.assertEqual(o["purpose"], zp)
                self.assertEqual(o["signed"]["message"]["recordDigest"], m["recordDigest"], r["name"])
            else:
                st_, o = self.free_call(
                    "poolTypedCustody", {k: m[k] for k in ("msig", "member", "role", "recordDigest")}
                )
                self.assertEqual(st_, "", r["name"])
                dg = o["digest"]
            self.assertEqual(dg, r["typedDigest"], r["name"])
            if "uaMessage" in r:
                self.assertEqual(hx(ua.ua_message(r["memberKind"], b(zp), b(dg))), r["uaMessage"], r["name"])
        asp = {
            "msig": "0x" + "01" * 32,
            "member": "0x" + "02" * 32,
            "domain": self.dom(),
            "deposit": GenStream.asp_root(),
        }
        self.assertEqual(self.free_call("poolTypedCustodyDeposit", {**asp, "payee": None}), ("UAArgument", None))

    def test_custody_deposit_record_rows(self):
        rec = self.T["custody"]["depositRecord"]
        st_, o = self.free_call("poolTypeString", {"name": "ZetherPoolCustodyDeposit"})
        self.assertEqual(
            (st_, o["typeString"], hx(kk(o["typeString"].encode()))), ("", rec["typeString"], rec["typehash"])
        )
        rows = rec["rows"]
        self.assertEqual(len(rows), 7)
        for r in rows:
            payee = (
                None if r["name"] == "self" else {k: r[k] for k in ("recipient", "kemVersion", "kemPkHash", "k", "aK")}
            )
            o = self.custody_deposit(payee)
            self.assertEqual(o["signed"]["message"]["recordDigest"], r["recordDigest"], r["name"])
            self.assertNotEqual(r["recordDigest"], r["depositDigest"])

    def check_body(self, r):
        sc = self.T["custody"]["scenario"]
        a = r["attestation"]
        att = {**a["message"], "signature": a["signature"]}
        if r["role"] == 1:
            asked = {"deposit": {**r["record"], "payee": r.get("payee")}}
        elif r["role"] == 2:
            asked = {"kemRecord": r["record"]}
        else:
            req = next(
                q
                for q in sc["requests"].values()
                if self.free_call("poolPaymentRequestRecord", {"record": q})[1]["digest"] == r["asked"]
            )
            kept = r.get("kept")
            kept = None if kept is None else {**kept["message"], "signature": kept["signature"]}
            asked = {"request": {"record": req, "kept": kept, "registered": r["registeredKemPkHash"]}}
        # review E-5: the msig's first structure and its current ones (the row's, none: the first); the members as
        # read (the row's `membersRead` when it names them) give key data only
        members = [{k: m[k] for k in ("kind", "id", "keyData")} for m in r.get("membersRead", sc["members"])]
        return {
            "msig": sc["msig"],
            "first": sc["first"],
            "structures": r.get("structures", []),
            "members": members,
            "asked": asked,
            "attestation": att,
        }

    def test_custody_check_rows(self):
        rows = self.T["custody"]["checks"]
        self.assertEqual(len(rows), 25)
        for r in rows:
            st_, o = self.free_call("poolCustodyCheck", self.check_body(r))
            if r["outcome"] == "verified":
                self.assertEqual((st_, o), ("", {"verified": r["member"]}), r["name"])
            elif r["outcome"] == "notVerified":
                self.assertEqual((st_, o), ("", "notVerified"), r["name"])
            else:
                self.assertEqual((st_, o), ("UA" + r["outcome"], None), r["name"])


class PoolRoutes(TW.Case):
    """The registration call held to Task 9's calldata rows (portable.json `registrationCalldata`); the class (b) routes of
    controller call 13 handed PURPOSE_ZETHER_POOL: refused, beside their controls. The binding's msig route (`uasig` with
    `msig`) takes no record, so the record half of R4-1 has no export here."""

    def test_registration_calldata_rows(self):
        rc = json.loads((VEC / "ua" / "portable.json").read_text())["registrationCalldata"]
        rows, seen = rc["rows"], set()
        for r in rows:
            n = r["paymentKemCount"]
            self.assertEqual(len(r["args"]["attrs"]["paymentKems"]), n)
            got = json.loads(W.registry_calldata(r["args"]))
            self.assertEqual((got["calldata"], got["calldata"][:10]), (r["calldata"], r["selector"]), (r["entry"], n))
            seen.add((r["entry"], n))
        self.assertEqual(len(seen), 18, "six entries x 0, 1, 2")
        sig = rc["uaRegistered"]["signature"]
        self.assertEqual(hx(kk(sig.encode())), rc["uaRegistered"]["topic0"])
        r = rows[0]
        self.assertEqual(TW.code(lambda: W.registry_calldata({**r["args"], "entry": "setKemKey"})), "UAArgument")
        self.assertEqual(TW.code(lambda: W.registry_calldata({**r["args"], "extra": 1})), "UAArgument")

    def test_class_b_routes_refuse_the_pool_purpose(self):
        zp, mt, digest = ua.purpose_tag("zether-pool"), ua.purpose_tag("metatx"), bytes([7]) * 32
        k = self.key("pq_kat", 0x0108)
        self.assertEqual(TW.code(lambda: k.sign_ua(zp, digest)), "UAArgument")
        self.assertEqual(TW.code(lambda: k.sign_ua(mt, digest)), "")
        for p, want in ((zp, "UAArgument"), (mt, "")):
            self.assertEqual(
                TW.code(lambda p=p: W.uasig({"purpose": hx(p), "digest": hx(digest), "key": 0}, [k])), want
            )
        self.assertEqual(TW.code(lambda: W.webauthn_challenge(zp, digest)), "UAArgument")
        self.assertEqual(TW.code(lambda: W.webauthn_challenge(mt, digest)), "")
        r = next(x for x in SIGN["msig"] if "refused" not in x)
        keys = []

        def pos(x):
            k = x["key"]
            keys.append(self.key(k["mnemonic"], k["kind"], k["account"], k["index"]))
            return len(keys) - 1

        slots = [
            {"index": s["index"], "members": [{"index": x["index"], "key": pos(x)} for x in s["members"]]}
            if "members" in s
            else {"index": s["index"], "key": pos(s)}
            for s in r["slots"]
        ]
        m = {"keyData": r["keyData"], "slots": slots, **({"inner": r["inner"]} if "inner" in r else {})}
        self.assertEqual(
            TW.code(lambda: W.uasig({"purpose": hx(zp), "digest": r["digest"], "msig": m}, keys)), "UAArgument"
        )
        self.assertEqual(
            TW.code(lambda: W.uasig({"purpose": r["purposeTag"], "digest": r["digest"], "msig": m}, keys)), ""
        )


class PoolPayment(PoolRows):
    """The two payment records' digests (ua/payment_request.json) and the published-request list
    (ua/payment_request_state.json) through the binding, each row with its outcome."""

    def test_payment_record_rows(self):
        p = json.loads((VEC / "ua" / "payment_request.json").read_text())
        self.assertEqual((len(p["rows"]), len(p["kemRecords"])), (4, 2))
        for r in p["rows"]:
            st_, o = self.free_call("poolPaymentRequestRecord", {"record": r["record"]})
            self.assertEqual((st_, o["hash"], o["digest"]), ("", r["hashStruct"], r["digest"]))
        for r in p["kemRecords"]:
            rec = {**r["record"], "kemPkHash": hx(kk(b(r["record"]["kemPk"])))}
            st_, o = self.free_call("poolPaymentKemRecord", {"record": rec})
            self.assertEqual((st_, o["digest"]), ("", r["digest"]))

    def test_published_request_rows(self):
        s = json.loads((VEC / "ua" / "payment_request_state.json").read_text())
        a_k = D["seeds"][0]["versions"][0]["addresses"][0]["a"]
        hashes = [hx(kk(b(v["kemPk"]))) for v in D["paymentKem"][0]["versions"][:2]]
        rows = s["rows"]
        self.assertEqual(len(rows), 23)
        for r in rows:
            body = {"words": r["words"], "code": r["code"], "chainUid": s["chainUid"], "payee": r["payee"]}
            body.update({"token": s["token"], "seq": r["seq"], "agreed": r["agreed"]})
            st_, o = self.free_call("poolPublishedRequestCheck", body)
            self.assertEqual("built" if st_ == "" else st_[2:], r["outcome"], r["name"])
            if st_ == "":
                key = 1 if r["name"].endswith("/B-record") else 0
                want = {"recipient": r["payee"], "kemVersion": 1, "kemPkHash": hashes[key], "k": 1, "aK": a_k}
                self.assertEqual(o, want, r["name"])
            else:
                self.assertIsNone(o, r["name"])


class PoolCustodyAttest(PoolRows):
    """typed.json `attesting` (7) on seed A's handle for the scenario's msig, signed by member A (its native key imported,
    `keccak256("custody.key.A")`) through the spend door: the own three each the cosigner row's; another seed's refused."""

    T, dom = PoolTyped.T, PoolTyped.dom

    def test_attesting_rows(self):
        sc = self.T["custody"]["scenario"]
        w = self.w(sc["seeds"]["A"])
        a = self.keep(w.import_native_key("evm", bytearray(kk(b"custody.key.A"))))
        s = self.keep(w.pool_spend(b(sc["msig"]), b(sc["chainUid"]), b(sc["token"])))
        h = W.PoolHandles(signers=[a])
        reg = hx(kk(b(sc["kemRecords"]["A1"]["kemPk"])))
        rows = self.T["custody"]["attesting"]
        self.assertEqual(len(rows), 7)
        for r in rows:
            role = r["role"]
            twin = next(x for x in self.T["custody"]["checks"] if x["name"] == f"role{role}/native")
            if role == 1:
                rec = {
                    "deposit": {
                        "domain": self.dom(r),
                        "deposit": r["deposit"],
                        "payee": None,
                        "delivery": r["delivery"],
                    }
                }
            elif role == 2:
                rec = {"kemRecord": {**r["record"], "kemPkHash": hx(kk(b(r["record"]["kemPk"])))}}
            else:
                rec = {"request": {"record": r["record"], "registered": reg}}
            shown = {"msig": sc["msig"], "member": twin["attestation"]["message"]["member"], "role": role}
            st_, o = self.spend_cmd(s, "poolCustodyAttest", {"record": rec, "shown": shown}, h)
            if st_ == "":  # the decoded record first, then the attestation over it (Codex P4-3)
                st_, o = self.spend_cmd(
                    s, "poolCustodyAttest", {"record": rec, "shown": {**shown, "record": o["record"]}}, h
                )
            if r["outcome"] == "Argument":
                self.assertEqual((st_, o), ("UAArgument", None), r["name"])
                continue
            want = {**twin["attestation"]["message"], "signature": twin["attestation"]["signature"]}
            self.assertEqual((st_, o["attestation"]), ("", want), r["name"])
            self.assertEqual(
                (o["attestation"]["recordDigest"], o["record"]["role"]), (r["recordDigest"], role), r["name"]
            )


def committed(e):
    """An entry file's row as the test door gives it (the PoKs by their bytes), as zether_pool_withdraw.rs's `committed`."""
    c = {k: e[k] for k in ("circuitId", "w", "deliveryHash", "digest", "ctx", "proof")}
    for k in ("link", "sigma"):
        if k in e:
            c[k] = {**e[k], "pok": e[k]["pok"]["bytes"]}
    for k in ("credit", "keyEpoch"):
        if k in e:
            c[k] = e[k]
    return c


class PoolEntryRows(PoolRows):
    """One row of each per-entry file proved through the test-only library at its fixture's seed, under the test string,
    byte for byte the file's."""

    def pair(self, f, i=0):
        fix = json.loads((POOL / f"{f}-fixture.json").read_text())["rows"][i]
        ent = json.loads((POOL / f"{f}-entries.json").read_text())["rows"][i]
        self.assertEqual(fix["name"], ent["name"], f)
        return fix, ent

    def test_deposit_hidden_row(self):
        fix = json.loads((POOL / "entries-fixture.json").read_text())["rows"][0]
        e = json.loads((POOL / "entries.json").read_text())["rows"][0]
        self.assertEqual((fix["name"], e["seed"]), (e["name"], 100))
        empty = {"kemScheme": 0, "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"}
        o = vok("depositHiddenRow", {"row": fix, "delivery": empty, "seed": 100})
        for k in (
            "D",
            "statement",
            "memo",
            "transferProof",
            "label",
            "leaf",
            "entryRef",
            "depositor",
            "cCp",
            "depositProof",
        ):
            self.assertEqual(o[k], e[k], k)
        self.assertEqual(o["D"], fix["D"])
        want = {k: e["sigma"][k] for k in ("a1", "a2", "zV", "zS", "zR0", "zR1")}
        self.assertEqual(o["sigma"], {**want, "pok": e["sigma"]["pok"]["bytes"]})

    def test_withdraw_rows(self):
        for f in ("withdraw", "link", "hidden", "asp", "exclude", "integrated"):
            fix, e = self.pair(f)
            self.assertEqual(vok("withdrawRow", {"row": fix}), committed(e), f)

    def test_ragequit_rows(self):
        for f in ("ragequit", "exclude-ragequit"):
            fix, e = self.pair(f)
            o = vok("ragequitRow", {"row": fix})
            self.assertEqual(o["circuitId"], e["circuitId"], f)
            self.assertEqual((o["public"][0], o["public"][4], o["public"][6]), (e["leaf"], e["nullifier"], e["ctx"]), f)
            self.assertEqual(
                (o["fields"]["nullifier"], o["fields"]["proof"], o["digest"]), (e["nullifier"], e["proof"], e["digest"])
            )


class PoolStateRead(PoolRows):
    """Review C-10 (ZAP-0079): every page set of state.json read at the pinned layout (namespaces.json `zetherPool`) and
    scanned by each handle its `expect` names: the answer is the page set's `expect` (the notes the forge writer stored
    from the prover's sealed notes, each nullifier the page set published), the counts asserted. Read page by page
    as the door takes a run (one page of PAGE leaves and its records), each call handed the box the one before returned
    (review C-10, controller call 1: `many_imports` does not fit one command)."""

    S = json.loads((POOL / "state.json").read_text())
    ROOT_ = json.loads((ROOT / "smartcontracts" / "evm" / "test" / "v2" / "layout" / "namespaces.json").read_text())
    PAGE = 100

    def field(self, n):
        return b(self.ROOT_["zetherPool"]["root"])[:31] + bytes([n])

    @staticmethod
    def at(i, slot):
        return kk(i.to_bytes(32, "big") + slot)

    def records_of(self, ps):
        """The page set's leaves and delivery records, read from its words and code."""
        words = {w[0]: w[1] for w in ps["words"]}
        code = {c[0].lower(): c[1] for c in ps["code"]}
        word = lambda slot: b(words.get(hx(slot), "0x" + "00" * 32))
        leaves = [hx(word(self.at(i, self.field(68)))) for i in range(ps["nextIndex"])]
        records = []
        for i in range(ps["deliveryFirst"], ps["deliveryEnd"]):
            w = word(self.at(i, self.field(75)))
            records.append({"leafIndex": int.from_bytes(w[28:], "big"), "code": code[hx(w[8:28]).lower()]})
        return leaves, records

    def scan(self, h, e, leaves, records):
        """The handle's poolScan page by page (the door's run: one page of PAGE leaves and its records), each call handed
        the box the one before returned: every call's notes, and the last box."""
        s = self.keep(self.w(e["seed"]).pool_spend(b(e["ua"]), b(h["chainUid"]), b(h["token"])))
        notes, kept = [], []
        for start in range(0, len(leaves), self.PAGE):
            page = {"start": start, "pages": [leaves[start : start + self.PAGE]], "nextIndex": len(leaves)}
            page["deliveries"] = [r for r in records if start <= r["leafIndex"] < start + self.PAGE]
            body = {"versions": [1], "creator": h["creator"], "run": page, "entries": kept}
            st_, o = self.spend_cmd(s, "poolScan", body)
            self.assertEqual((st_, o and o["stale"]), ("", []), f"{h['name']} {e['seed']} {e['ua']} page {start}")
            notes, kept = notes + o["notes"], o["kept"]
        return notes, kept

    def test_every_page_set(self):
        sets = handles = notes = 0
        for h in self.S["histories"]:
            for ps in h["pageSets"]:
                leaves, records = self.records_of(ps)
                for e in ps["expect"]:
                    f = f"{h['name']}/{ps['name']} {e['seed']} {e['ua']}"
                    got_notes, kept = self.scan(h, e, leaves, records)
                    self.assertEqual(len(got_notes), len(e["notes"]), f)
                    for n, x in zip(got_notes, e["notes"]):
                        got = {k: n[k] for k in ("position", "v", "label", "k", "kemVersion", "passed")}
                        got["nullifier"] = None if x["nullifier"] is None else n["nullifier"]
                        self.assertEqual(got, x, f)
                    self.assertEqual(len(kept), len(got_notes), f)
                    handles, notes = handles + 1, notes + len(e["notes"])
                sets += 1
        self.assertEqual((len(self.S["histories"]), sets, handles, notes), (19, 30, 126, 1061))


if __name__ == "__main__":
    unittest.main()
