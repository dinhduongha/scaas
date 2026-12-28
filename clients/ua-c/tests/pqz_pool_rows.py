# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L3 Tasks 22 and 23 (PQP-0115, PQP-0119, RFP-0004): the reader of the PQZ pool's rows, for the two Python callers
of libscaas_ua_c: ua-c's own test (tests/test_vectors.py) and ua-py's (tests/test_pqz_pool.py), each with its door `X`.

Every row of a list is read, its count asserted and its outcome compared by code; a refusal gives nothing. The rows whose
expected value is a public output go through the product library; those that need a secret or fixed randomness go through
the test-only build (feature `vectors`, clients/ua-c/target/vectors; a missing one is a failure, never a skip). UNAUDITED."""

import ctypes as C
import json
import os
import pathlib
import types

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VEC = ROOT / "smartcontracts" / "vectors"
CMD_RS = ROOT / "clients" / "ua-rs" / "src" / "facade" / "pqz_pool" / "cmd.rs"
VLIB = ROOT / "clients" / "ua-c" / "target" / "vectors" / "debug" / "libscaas_ua_c.so"
CHAIN = "0x" + "07" * 32
# the taxed step B (PPX-0041): counted apart, a set has rows of it for the forms it admits
PAY_WITH_TAX = "PqzPoolPayWithTax"
# refused by a length or by the anchor the pages give, before the KEM key is used; every other refusal of an open is the
# KEM's, the AEAD's or the note's
BEFORE_THE_KEY = {
    "kemCt/short",
    "kemCt/long",
    "sealedNote/short",
    "sealedNote/long",
    "anchor/word-q",
    "anchor/not-given",
} | {"anchor/leaf-not-given"}
P, u8, u32, st = C.c_void_p, C.c_char_p, C.c_uint32, C.c_int32


def rows(name, set_="n2304-kmax4096"):
    return json.loads((VEC / "pqz-pool" / set_ / name).read_text())


def b(x):
    return bytes.fromhex(x[2:])


def want(r):
    """A row's outcome: `accept`, else its error's code."""
    return r.get("error", "accept")


def _vectors():
    """The test-only library's calls, loaded once and unlocked."""
    lib = C.CDLL(os.environ.get("SCAAS_UA_C_VECTORS_LIB", str(VLIB)))
    v = types.SimpleNamespace()
    for name, res, args in [
        ("status_name", u8, [st]),
        ("wallet_from_mnemonic", st, [u8, u8, P]),
        ("wallet_free", None, [P]),
        ("wallet_pqz_pool_spend", st, [P, u8, P]),
        ("pqz_pool_spend_free", None, [P]),
        ("vectors_pqz_pool_call", st, [P, P, u8, u8, P, P]),
        ("wallet_lock", st, [P]),
        ("pqz_pool_view_import", st, [P, u8, C.c_size_t, u8, P, P, P]),
        ("pqz_pool_view_free", None, [P]),
    ]:
        f = getattr(lib, "scaas_ua_" + name)
        f.restype, f.argtypes = res, args
        setattr(v, name, f)
    return v


_V = []


def door(cmd, body, w=None, s=None):
    """`(outcome, answer or None)` of a test-door command on the test-only library."""
    if not _V:
        _V.append(_vectors())
        assert door("unlock", {})[0] == "accept"
    cap = C.c_size_t(1_052_672)
    out = C.create_string_buffer(cap.value)
    e = _V[0].vectors_pqz_pool_call(w, s, cmd.encode(), json.dumps(body).encode(), out, C.byref(cap))
    if e:
        return _V[0].status_name(e).decode()[2:], None
    return "accept", json.loads(out.value.decode())


class PqzPoolRows:
    """The rows' tests. A subclass is a `unittest.TestCase` and gives `X`, its door on the product library:
    `commands()`; `free(cmd, body)`; `wallet()` (mnemonic pq_kat); `spend(ua)`; `on(handle, cmd, body)`;
    `view_import(key bytes, body)` -> `(outcome, handle, answer)`; `export(handle, body)` -> `(outcome, bytes)`;
    `sign_ua(purpose, digest)`; `keys(ua, chain, token, version)`: the key handles by slot name (`signers` a kind-0x0131
    key, `pqz_key`, `auditor_key` the scoped key of these words); `public(key)` a PQZ key's bytes; `with_key(slot, key, cmd,
    body)` a free command beside one key handle; each other call answers `(outcome, answer or None)`."""

    X = None
    MNEMONIC = ("", "")  # the words and passphrase of pq_kat

    def ok(self, r):
        self.assertEqual(r[0], "accept")
        return r[-1]

    # ---- the surface ----

    def test_surface_is_full(self):
        # the binding's list is ua-rs's PQZ_POOL_COMMANDS, read from its source, not written here
        import re

        src = CMD_RS.read_text()
        block = src[src.index("pub const PQZ_POOL_COMMANDS") :]
        block = block[: block.index("\n];")]
        names = re.findall(r'\bc\(\s*"([A-Za-z]+)",', block)
        self.assertEqual([c["name"] for c in self.X.commands()], names)
        self.assertEqual((len(names), len(set(names))), (58, 58))

    def test_view_handle_refused_and_a_spend_command_on_no_handle(self):
        v = rows("delivery.json")
        view = self.view("full/default", CHAIN)
        for cmd in ("poolWithdraw", "poolLink", "poolDepositPublic", "poolRagequit"):
            self.assertEqual(self.X.on(view, cmd, {})[0], "Argument", cmd)
        self.assertEqual(self.X.free("poolAddress", {})[0], "Argument")
        body = {"token": self.token(), "version": 1, "k": 1}
        a = self.ok(self.X.on(view, "poolAddress", body))  # the control, on both
        self.assertEqual(a, self.ok(self.X.on(self.X.spend(v["payee"]), "poolAddress", body)))

    def test_refusals_at_the_door(self):
        body = {"token": self.token(), "depositNo": 7}
        self.ok(self.X.free("poolLabel", body))
        for extra in ("seed", "ask", "nk", "rho", "note"):
            self.assertEqual(self.X.free("poolLabel", {**body, extra: "0x01"})[0], "Argument", extra)
            deep = {**body, "token": {**body["token"], extra: "0x01"}}
            self.assertEqual(self.X.free("poolLabel", deep)[0], "Argument", extra)
        self.assertEqual(self.X.free("poolNoSuchCommand", {})[0], "Argument")
        self.assertEqual(self.X.free("poolLabel", {**body, "depositNo": [[[[[[[[1]]]]]]]]})[0], "Argument")

    def test_pool_purposes_refused_on_the_digest_door(self):
        t = rows("typed-signer.json")["poolSigned"][0]
        q = {"struct": t["struct"], "domain": t["domain"], "message": t["value"]}
        shown = self.ok(self.X.free("poolTypedData", q))
        r = rows("typed-signer.json")["verifyRequests"][0]
        for tag in (shown["purpose"], r["purposeTag"]):
            self.assertEqual(self.X.sign_ua(b(tag), b(shown["digest"])), "PurposeUnknown", tag)
        # the control: the relayed purpose the envelope is signed under
        t = rows("typed.json")["signed"][0]
        q = {"struct": t["struct"], "domain": t["domain"], "message": t["message"] if "message" in t else t["value"]}
        meta = self.ok(self.X.free("poolTypedData", q))
        self.assertEqual(self.X.sign_ua(b(meta["purpose"]), b(meta["digest"])), "accept")

    # ---- the typed rows ----

    def test_typed_rows(self):
        t, g, s = rows("typed.json"), rows("auth.json"), rows("typed-signer.json")
        n = signs = 0
        for r in t["signed"] + g["signed"] + s["poolSigned"]:
            q = {"struct": r["struct"], "domain": r["domain"], "message": r.get("message", r.get("value"))}
            o = self.ok(self.X.free("poolTypedData", q))
            self.assertEqual(o["digest"], r["digest"], r["struct"])
            n += 1
            for x in r.get("signs", []):
                o = self.ok(self.X.free("poolTypedData", {**q, "kind": x["kind"]}))
                self.assertEqual((o["message"], o["purpose"]), (x["message"], r["purposeTag"]))
                signs += 1
        self.assertEqual((n, signs), (8, 6))
        th = {x["name"]: x["typehash"] for x in t["typehashes"]}
        built = tax = 0
        for r in t["ctx"]:
            q = {"struct": r["struct"], "domain": t["signed"][0]["domain"], "message": r["value"]}
            tax += r["struct"] == PAY_WITH_TAX
            built += r["struct"] != PAY_WITH_TAX
            o = self.ok(self.X.free("poolTypedData", q))
            self.assertEqual((o["structHash"], o["typehash"]), (r["ctx"], th[r["struct"]]), r["struct"])
        self.assertEqual((built, tax >= 10, len(th)), (62, True, 12))
        for r in s["custody"]:
            o = self.ok(self.X.free("poolTypedCustody", r["value"]))
            self.assertEqual((o["digest"], o["structHash"]), (r["digest"], r["hashStruct"]), r["name"])
        role1 = [r for r in s["custody"] if "deposit" in r["record"]]
        for r in role1:  # role 1: the record over the deposit's digest and its payee, null for a self-deposit
            c = r["record"]
            o = self.ok(self.X.free("poolTypedCustodyDeposit", {"depositDigest": c["digest"], "payee": c["payee"]}))
            self.assertEqual(
                (o["structHash"], o["typed"]["message"]), (c["deposit"]["hashStruct"], c["deposit"]["value"]), r["name"]
            )
        self.assertEqual(len(role1), 8)
        for r in s["verifyRequests"]:
            o = self.ok(self.X.free("poolRequestId", {"request": r["request"]}))
            self.assertEqual(o["requestId"], r["requestId"])
            o = self.ok(
                self.X.free("poolTypedVerifyRequest", {k: r[k] for k in ("domain", "class", "requestId", "request")})
            )
            self.assertEqual(o["digest"], r["digest"], r["name"])
        for r in s["verifyWire"]:
            o = self.ok(self.X.free("poolRequestId", {"request": r["request"]}))
            self.assertEqual(o["requestId"], r["requestId"], r["name"])
        base = {r["name"]: r for r in s["verifyRequests"]}
        for r in s["verifyRefusals"]:
            q = {
                **{k: base[r["of"]][k] for k in ("domain", "request")},
                "class": r["class"],
                "requestId": r["requestId"],
            }
            got = self.X.free("poolTypedVerifyRequest", q)
            self.assertEqual((got[0], (got[1] or {}).get("digest")), (want(r), r.get("digest")), r["name"])
        for r in s["verifyIds"]:
            q = {**base[r["of"]]["request"], r["field"]: r["value"]}
            o = self.ok(self.X.free("poolRequestId", {"request": q}))
            self.assertEqual(o["requestId"], r["requestId"], r["field"])
        n = [len(s[k]) for k in ("custody", "verifyRequests", "verifyRefusals", "verifyIds", "verifyWire")]
        self.assertEqual(n, [14, 9, 3, 11, 18])

    def test_typed_ops_and_payment_rows(self):
        ops = json.loads((VEC / "typed" / "typed_ops.json").read_text())["ops"]
        r = ops["UAPqzPoolExclude"]
        d = r["domains"]["gov_router"]
        q = {
            "router": d["domain"]["verifyingContract"],
            "chainId": int(d["domain"]["chainId"]),
            "chainUid": d["domain"]["salt"],
            "message": r["message"],
        }
        o = self.ok(self.X.free("poolTypedExclude", q))
        self.assertEqual((o["digest"], o["structHash"], o["typehash"]), (d["digest"], r["structHash"], r["typehash"]))
        r = ops["UAPqzPoolDepositHidden"]
        d = r["domains"]["pqz"]
        dom = {
            k: d["domain"][v]
            for k, v in (("contract", "verifyingContract"), ("chainId", "chainId"), ("chainUid", "salt"))
        }
        dom["chainId"] = int(dom["chainId"])
        o = self.ok(
            self.X.free("poolTypedData", {"struct": "UAPqzPoolDepositHidden", "domain": dom, "message": r["message"]})
        )
        self.assertEqual((o["digest"], o["structHash"], o["typehash"]), (d["digest"], r["structHash"], r["typehash"]))
        p = json.loads((VEC / "ua" / "payment_request.json").read_text())
        n = 0
        for x in p["rows"]:
            o = self.ok(self.X.free("poolPaymentRequestRecord", {"record": x["record"]}))
            self.assertEqual((o["hash"], o["digest"]), (x["hashStruct"], x["digest"]))
            n += 1
        for x in p["kemRecords"]:
            o = self.ok(self.X.free("poolPaymentKemRecord", {"record": x["record"]}))
            self.assertEqual(o["digest"], x["digest"])
            n += 1
        self.assertEqual(n, 6)

    # ---- the derivation rows ----

    def test_derivation_rows(self):
        d = rows("derive.json")
        psid = {t["poolConfig"]["hashMatrix"]: t["poolPsid"] for t in rows("entries-fixture.json")["tokens"]}
        q = int(d["q"])
        for r in d["labels"]:
            m = {"mds": 0, "p2": 1}[r["matrix"]]
            t = {"chainUid": r["chainUid"], "token": r["token"], "set": d["set"], "hashMatrix": m, "poolPsid": psid[m]}
            o = self.ok(self.X.free("poolLabel", {"token": t, "depositNo": r["depositNo"]}))
            self.assertEqual(o["label"], "0x" + b"".join(int(w).to_bytes(8, "big") for w in r["label"]).hex())
            self.assertTrue(all(int(w) < q for w in r["label"]))
        self.assertEqual(len(d["labels"]), 6)
        s = rows("seeds.json")
        w, _ = self.vhandles()
        n = 0
        for x in s["ua"]:
            for r in x["lines"]:
                o = self.ok(door("line", {"set": s["set"], "ua": x["ua"], "row": r}, w))
                self.assertEqual(o["out"], r["out"], r["line"])
                n += 1
            v = x["kem"]["versions"]
            o = self.ok(door("paymentKem", {"ua": x["ua"], "versions": [k["version"] for k in v]}, w))
            self.assertEqual((o["root"], o["seeds"]), (x["kem"]["root"], [k["seed"] for k in v]))
        self.assertEqual(n, 48)
        n = 0
        for x in s["chainNotes"]:  # a note's key chain: ak, o and the payee's a_k
            for d_k, a_k in zip(x["d_k"], x["a_k"], strict=True):
                body = {"set": s["set"], "matrix": x["matrix"], "ask": x["ask"], "nk": x["nk"], "d": d_k}
                o = self.ok(door("chain", body))
                self.assertEqual((o["ak"], o["o"], o["a"]), (x["ak"], x["o"], a_k), x["matrix"])
                n += 1
        self.assertEqual(n, 4)

    def test_view_key_rows(self):
        v = json.loads((VEC / "pqz-pool" / "viewkeys.json").read_text())
        for r in v["viewKeyMalformed"]:
            body = {"ua": r["ua"], "chainUid": CHAIN, "records": v["kemRecords"], "readsAgreed": True}
            got = self.X.view_import(b(r["bytes"]), body)
            self.assertEqual(got[0], want(r), r["name"])
            self.assertEqual(got[1] is None, got[0] != "accept", "no handle on a refusal")
        s = self.X.spend(v["ua"])
        for r in v["viewKeys"]:
            body = {k: r[k] for k in ("tier", "dedications", "version", "knownVersions") if r.get(k) is not None}
            shown = self.ok(self.X.on(s, "poolViewKeyExport", body))
            self.assertEqual((list(shown), shown["terms"]["check"]), (["terms"], r["check"]), r["name"])
            self.assertEqual(self.X.export(s, body), ("Argument", None), "unconfirmed")
            self.assertEqual(self.X.export(s, {**body, "confirmed": shown["terms"]}), ("accept", b(r["bytes"])))
            other = {**shown["terms"], "publishStep": "another line"}
            self.assertEqual(self.X.export(s, {**body, "confirmed": other}), ("PolicyRefused", None))
        self.assertEqual((len(v["viewKeyMalformed"]), len(v["viewKeys"])), (32, 6))

    # ---- the delivery rows ----

    def test_wire_rows(self):
        q = rows("requests.json")
        for r in q["requests"]:
            got = self.X.free("poolRequestRead", {"request": r["fields"], "origin": r["origin"]})
            self.assertEqual(got[0], want(r), r["name"])
            if got[1]:
                self.assertEqual((got[1]["kemVersion"], got[1]["k"]), (str(r["kemVersion"]), r["k"]))
        for r in q["resends"]:
            got = self.X.free("poolResendRead", {"resend": r["fields"]})
            self.assertEqual(got[0], want(r), r["name"])
            if got[1]:
                self.assertEqual((got[1]["depositNo"], got[1]["leafIndex"]), (str(r["depositNo"]), r["leafIndex"]))
        self.assertEqual((len(q["requests"]), len(q["resends"])), (57, 19))

    def test_published_request_rows(self):
        # the registry's storage words of payment KEM family 2: each outcome; a built request is the payee's own, at the
        # record's k and aK (requests.json's published rows at the set the generator read, each below every set's q)
        s = json.loads((VEC / "ua" / "payment_request_state_family2.json").read_text())
        ak = {r["name"]: r["fields"].get("aK") for r in rows("requests.json", "n2048-kmax1024")["requests"]}
        token = self.token(chainUid=s["chainUid"], token=s["token"])
        for r in s["rows"]:
            body = {"token": token, **{k: r[k] for k in ("words", "code", "payee", "seq", "agreed")}}
            got = self.X.free("poolPublishedRequest", body)
            self.assertEqual("built" if got[0] == "accept" else got[0], r["outcome"], r["name"])
            if got[1]:
                q, top = got[1]["request"], r["name"] == "secp256k1/k-max"
                want_ = (r["payee"], 1, 2**32 - 1 if top else 1, ak["published/k-max" if top else "published/genuine"])
                self.assertEqual((q["recipient"], int(q["kemVersion"], 16), int(q["k"], 16), q["aK"]), want_, r["name"])
        self.assertEqual(len(s["rows"]), 25)

    def test_asp_rows(self):
        # an ASP's list on both hash instances: the root and the followed path, or the refusal
        t = rows("trees.json")
        psid = {x["poolConfig"]["hashMatrix"]: x["poolPsid"] for x in rows("entries-fixture.json")["tokens"]}
        e = lambda ws: "0x" + b"".join(int(w).to_bytes(8, "big") for w in ws).hex()
        for r in t["asp"]:
            m = {"mds": 0, "p2": 1}[r["matrix"]]
            token = {
                "chainUid": t["chainUid"],
                "token": t["token"],
                "set": t["set"],
                "hashMatrix": m,
                "poolPsid": psid[m],
            }
            body = {"token": token, "list": [{"position": x["position"], "label": e(x["label"])} for x in r["list"]]}
            p = r.get("path")
            got = self.X.free("poolAspTree", {**body, "follow": {"index": p["index"]}} if p else body)
            self.assertEqual(got[0], want(r), r["name"])
            if got[1]:
                path = p and {"index": p["index"], "leaf": e(p["leaf"]), "siblings": [e(x) for x in p["siblings"]]}
                self.assertEqual((got[1]["root"], got[1]["path"]), (e(r["root"]), path), r["name"])
        self.assertEqual(len(t["asp"]), 12)

    def test_delivery_rows(self):
        d = rows("delivery.json")
        w, spend = self.vhandles()
        payee, payer = spend(d["payee"]), spend(d["payer"])
        uses = lambda: self.ok(door("counters", {}))["kemUses"]
        for r in d["deliveries"]:
            before = uses()
            got = door("open", {"row": r}, w, payee)
            self.assertEqual(got[0], want(r), r["name"])
            self.assertEqual(uses() - before, int(r["name"] not in BEFORE_THE_KEY), f"{r['name']}: key uses")
            if got[1]:
                self.assertEqual((got[1]["v"], got[1]["k"]), (r["opened"]["v"], r["opened"]["k"]))
                o = self.ok(door("seal", {"row": r}, w, payer))
                self.assertEqual([o[k] for k in ("kemCt", "sealedNote", "creatorMemo")],
                                 [r[k] for k in ("kemCt", "sealedNote", "creatorMemo")])  # fmt: skip
        for r in d["memos"]:
            got = door("memoOpen", {"row": r}, w, payer)
            self.assertEqual(got[0], want(r), r["name"])
            if got[1]:
                self.assertEqual(got[1]["a"], r["opened"]["a"])
        self.assertEqual((len(d["deliveries"]), len(d["memos"])), (20, 13))

    # ---- one proving and one reading call, on a token of `entries.json` ----

    def test_proves_and_reads(self):
        fx = rows("entries-fixture.json")
        f = next(t for t in fx["tokens"] if t["poolConfig"]["hashMatrix"] == 0)
        ua = rows("delivery.json")["payee"]
        q = {
            "token": self.token(chainUid=fx["chainUid"], token=f["address"], poolPsid=f["poolPsid"]),
            "domain": {"contract": f["address"], "chainId": fx["chainId"], "chainUid": fx["chainUid"]},
            "denomination": 1_000_000,
        }
        w, spend = self.vhandles()
        body = self.ok(door("bodies", q, w, spend(ua)))
        s, view = self.X.spend(ua), self.view("full/default", fx["chainUid"])
        o = self.ok(self.X.on(s, "poolWithdraw", body["withdraw"]))
        self.assertEqual(str(o["op"]["amount"]), "400")
        self.assertGreater(len(o["proof"]), 1_000)
        self.assertEqual(self.X.on(view, "poolWithdraw", body["withdraw"]), ("Argument", None))
        for h in (s, view):
            line = self.ok(self.X.on(h, "poolRecover", body["recover"]))["lines"][0]
            self.assertEqual((line["end"], line["notes"][0]["v"]), ("live", "1000000"))
        # an imported handle reads no other chain's pool
        self.assertEqual(self.X.on(self.view("full/default", CHAIN), "poolRecover", body["recover"])[0], "Argument")

    # ---- the key handles beside a free command: each accepted in its slot, refused in the others on the same body ----

    def test_key_handles_in_their_slots(self):
        fx = rows("entries-fixture.json")
        f = next(t for t in fx["tokens"] if t["poolConfig"]["hashMatrix"] == 0)
        ua = rows("delivery.json")["payee"]
        q = {
            "token": self.token(chainUid=fx["chainUid"], token=f["address"], poolPsid=f["poolPsid"]),
            "domain": {"contract": f["address"], "chainId": fx["chainId"], "chainUid": fx["chainUid"]},
            "denomination": 1_000_000,
            "ua": ua,
        }
        w, spend = self.vhandles()
        body = self.ok(door("keyed", q, w, spend(ua)))
        k = self.X.keys(b(ua), b(fx["chainUid"]), b(f["address"]), 2)
        self.assertEqual("0x" + self.X.public(k["auditor_key"]).hex(), body["pk"], "the scope's own key")
        for cmd, slot in (("poolSignAspRoot", "signers"), ("poolLinkRead", "auditor_key")):
            b_ = body["signAspRoot" if slot == "signers" else "linkRead"]
            o = self.ok(self.X.with_key(slot, k[slot], cmd, b_))
            if slot == "auditor_key":
                self.assertEqual(o, {"depositNo": 7})
            self.assertEqual(self.X.free(cmd, b_)[0], "Argument", "no key")
            for s in k:
                for key in k if s != slot else set(k) - {slot}:
                    self.assertEqual(self.X.with_key(s, k[key], cmd, b_)[0], "Argument", f"{cmd}: {key} as {s}")

    # ---- helpers ----

    def token(self, **x):
        psid = rows("entries-fixture.json")["tokens"][0]["poolPsid"]
        t = {"chainUid": CHAIN, "token": "0x" + "11" * 20, "set": "n2304-kmax4096", "hashMatrix": 0, "poolPsid": psid}
        return {**t, **x}

    def view(self, name, chain):
        v = json.loads((VEC / "pqz-pool" / "viewkeys.json").read_text())
        r = next(r for r in v["viewKeys"] if r["name"] == name)
        body = {"ua": v["ua"], "chainUid": chain, "records": v["kemRecords"], "readsAgreed": True}
        got = self.X.view_import(b(r["bytes"]), body)
        self.assertEqual((got[0], got[2]["check"]), ("accept", r["check"]))
        return got[1]

    def vhandles(self):
        """The test-only library's wallet of pq_kat and its spend handles by UA."""
        door("counters", {})
        w = P()
        self.assertEqual(_V[0].wallet_from_mnemonic(self.MNEMONIC[0], self.MNEMONIC[1], C.byref(w)), 0)
        self.addCleanup(_V[0].wallet_free, w)

        def spend(ua):
            s = P()
            self.assertEqual(_V[0].wallet_pqz_pool_spend(w, b(ua), C.byref(s)), 0)
            self.addCleanup(_V[0].pqz_pool_spend_free, s)
            return s

        return w, spend
