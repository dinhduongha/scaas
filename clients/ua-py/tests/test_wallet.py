# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas_ua.wallet (libscaas_ua_c at ABI_VERSION, ctypes) against smartcontracts/vectors/ua/{keys,sign,kem,seal,vault,zether}.json,
clients/zether-prover/vectors/ and the PQZ facade; the load check, handle freeing and secret wiping of the binding itself.
Needs the library: cargo build --release in clients/ua-c (or SCAAS_UA_C_LIB). From clients/ua-py:
python3 -m unittest tests.test_wallet"""

import hashlib
import hmac
import json
import pathlib
import threading
import unittest

import scaas_ua as ua
from scaas_ua import wallet as W

ROOT = pathlib.Path(__file__).resolve().parents[3]
VEC = ROOT / "smartcontracts" / "vectors" / "ua"
ZV = ROOT / "clients" / "zether-prover" / "vectors"
KEYS, SIGN, KEMV, SEAL, VAULT, ZJ = (
    json.loads((VEC / f).read_text())
    for f in ("keys.json", "sign.json", "kem.json", "seal.json", "vault.json", "zether.json")
)
R33 = json.loads((ZV / "r33_keys.json").read_text())
STATE = ROOT / "smartcontracts" / "vectors"
MN = {m["id"]: m for m in KEYS["mnemonics"]}
DETERMINISTIC = {0x0101, 0x0102, 0x0106, 0x0107, 0x0108}  # RFC 6979, ed25519, BLS: byte-equal in a release build
FALCON = (0x0132, 0x0135)
PQZL_ID = {
    "n2048-kmax1024": "ef784a3afe1facd2ade10fd9ca7ee529eda93185cc8f42f6cc642711f5d7a68e",
    "n2304-kmax4096": "9c2af7b34ebe5caa56fdfc4b1e520a53aa2d23bcea20e94119c8ab15b0f1e0e2",
}


def b(h):
    return bytes.fromhex(h[2:] if h.startswith("0x") else h)


def hx(x):
    return "0x" + bytes(x).hex()


def code(f):
    """The status name a call raises, '' if it returns."""
    try:
        f()
    except W.WalletError as e:
        return e.code
    return ""


def commands(name):
    """scaas-ua `facade::<name>::COMMANDS` read from its source (T15g): (the release commands, the `vectors`-only raw forms).
    A test asserts that a command is in it, never that it equals a list (spec no-decryption-oracle §4.13)."""
    src = (ROOT / "clients" / "ua-rs" / "src" / "facade" / f"{name}.rs").read_text()
    body = src[src.index("pub const COMMANDS: &[&str] = &[") :]
    out, gated = ([], []), False
    for ln in body[: body.index("];")].splitlines()[1:]:
        ln = ln.strip()
        if ln == '#[cfg(feature = "vectors")]':
            gated = True
        elif ln.startswith('"'):
            out[gated].append(ln.strip('",'))
            gated = False
    return out


def abi_word(x):
    return x.to_bytes(32, "big")


def abi_bytes(x):
    return abi_word(len(x)) + x + bytes(-len(x) % 32)


def abi_list(items):
    offs, o = b"", 32 * len(items)
    for t in items:
        offs += abi_word(o)
        o += len(t)
    return abi_word(len(items)) + offs + b"".join(items)


def member_sigs(members):
    """`abi.encode(MemberSig[])` of a UASig JSON's members (ua_portable.rs `encode_member_sigs`)."""
    inner = lambda x: abi_word(x["index"]) + abi_word(64) + abi_bytes(b(x["sig"]))

    def slot(m):
        lst = abi_list([inner(x) for x in m["members"]])
        return abi_word(m["index"]) + abi_word(96) + abi_word(96 + len(lst)) + lst + abi_bytes(b(m["sig"]))

    return abi_word(32) + abi_list([slot(m) for m in members]) if members else b""


def secret(s):
    return bytearray(s.encode())


class Case(unittest.TestCase):
    wallets = {}

    @classmethod
    def tearDownClass(cls):
        for w in cls.wallets.values():
            w.close()
        cls.wallets.clear()

    def w(self, mid):
        if mid not in self.wallets:
            m = MN[mid]
            self.wallets[mid] = W.Wallet.from_mnemonic(secret(m["words"]), secret(m["passphrase"]))
        return self.wallets[mid]

    def new_wallet(self, mid):
        m = MN[mid]
        w = W.Wallet.from_mnemonic(secret(m["words"]), secret(m["passphrase"]))
        self.addCleanup(w.close)
        return w

    def keep(self, h):
        self.addCleanup(h.close)
        return h

    def key(self, mid, kind, account=0, index=0, w=None):
        return self.keep((w or self.w(mid)).ua_key(kind, account, index))

    def native(self, mid, net="evm", index=0, coin=None):
        return self.keep(self.w(mid).native_key(net, index, coin))

    def kem(self, r, w=None):
        return self.keep(
            self.key(r.get("mnemonic", "pq_kat"), r["kind"], r["account"], r["index"], w=w).kem_key(int(r["version"]))
        )


class Load(unittest.TestCase):
    def test_load_refuses_wrong_abi_or_features(self):
        lib = W.load()
        try:
            W._abi_hook = lambda v: W.ABI_VERSION - 1  # an older library
            with self.assertRaises(W.LibraryMismatch):
                W.load(W._default_path())
        finally:
            W._abi_hook = None
        self.assertIs(W._lib, lib, "a refused library is not kept")
        f = W.FEATURE
        # ua-rs-native (spec §10.2): a good build carries bit native-networks; a library without it is refused
        good = f["wallet"] | f["pq"] | f["pqz"] | f["pqz-set-n2304-kmax4096"] | f["native-networks"]
        W.check_build(W.ABI_VERSION, good)
        W.check_build(W.ABI_VERSION, f["wallet"] | f["pq"] | f["native-networks"])
        for label, abi, feats in [
            ("an older ABI", W.ABI_VERSION - 1, good),  # review C-2: ABI - 1, so a check loosened to >= fails
            ("a newer ABI", W.ABI_VERSION + 1, good),
            ("no wallet", W.ABI_VERSION, good & ~f["wallet"]),
            ("no pq", W.ABI_VERSION, good & ~f["pq"]),
            ("an unknown bit", W.ABI_VERSION, good | 1 << 13),
            ("a library without native-networks", W.ABI_VERSION, good & ~f["native-networks"]),
            ("a vectors build (C1)", W.ABI_VERSION, good | f["vectors"]),
            ("two sets", W.ABI_VERSION, good | f["pqz-set-n2048-kmax1024"]),
            ("pqz without a set", W.ABI_VERSION, f["wallet"] | f["pq"] | f["pqz"]),
            ("a set without pqz", W.ABI_VERSION, f["wallet"] | f["pq"] | f["pqz-set-n2304-kmax4096"]),
        ]:
            with self.subTest(label), self.assertRaises(W.LibraryMismatch):
                W.check_build(abi, feats)

    def test_abi_version_is_9_and_features_bits(self):
        self.assertEqual(W.abi_version(), 9)
        f = W.features()
        self.assertTrue(f & W.FEATURE["wallet"] and f & W.FEATURE["pq"])
        self.assertFalse(f & W.FEATURE["external"], "MD-13: no external key in this round")
        self.assertEqual(code(lambda: W.external_key_new({"kind": 0x0101, "keyData": "0x"})), "UAKindUnavailable")
        self.assertEqual(W.status_name(40), "UAPqzSetMismatch")


class Handles(unittest.TestCase):
    def test_handle_freed_exactly_once(self):
        freed = []
        h = W._Handle(1234, freed.append)
        h.close()
        h.close()
        with h:
            pass
        del h
        self.assertEqual(freed, [1234])
        with W._Handle(99, freed.append):
            pass
        self.assertEqual(freed, [1234, 99])

    def test_use_after_close_never_reaches_the_library(self):
        w = W.Wallet.from_mnemonic(secret(MN["pq_kat"]["words"]))
        k = w.ua_key(0x0102)
        k.close()
        w.close()
        with self.assertRaises(ValueError):
            k.key_data()
        with self.assertRaises(ValueError):
            w.ua_key(0x0102)

    def test_close_waits_for_a_call_in_flight(self):
        freed = []
        h = W._Handle(7, freed.append)
        h._acquire()
        t = threading.Thread(target=h.close)
        t.start()
        t.join(0.2)
        self.assertTrue(t.is_alive() and not freed, "close waits")
        h._release()
        t.join()
        self.assertEqual(freed, [7])


class Secrets(Case):
    def test_secret_buffer_wiped_after_call(self):
        """Each call that carries a secret allocates its buffers through the hook, and every one is zero after the call."""
        seen = []
        real = W._secret_buf

        def rec(n):
            buf = real(n)
            seen.append(buf)
            return buf

        def through(label, f):
            n = len(seen)
            out = f()
            with self.subTest(label):
                self.assertGreater(len(seen), n, "no secret buffer")
                for buf in seen[n:]:
                    self.assertEqual(buf.raw, bytes(len(buf.raw)), "not wiped")
            return out

        W._secret_buf = rec
        outs = []
        try:
            m = MN["pq_kat"]
            w = self.keep(
                through("from_mnemonic", lambda: W.Wallet.from_mnemonic(secret(m["words"]), secret(m["passphrase"])))
            )
            v = through("seal_vault", lambda: w.seal_vault(secret("correct horse 9")))
            self.keep(through("open_vault", lambda: W.Wallet.open_vault(v, secret("correct horse 9"))))
            self.keep(through("import_native_key", lambda: w.import_native_key("evm", bytearray(range(1, 33)))))
            outs.append(through("export_pqz_leaf_raw", lambda: w.export_pqz_leaf_raw(0, 0)))
            kk = self.kem(KEMV["keys"][0], w=w)
            ct, e, ss = through("kem_encaps", lambda: W.kem_encaps(b(KEMV["keys"][0]["kemPk"])))
            outs += [ss, through("decaps", lambda: kk.decaps(ct, e))]
            mct, eph, c = through("seal", lambda: W.seal(kk.kem_pk(), "test/p", b"aad", bytearray(b"plain secret")))
            outs.append(through("open", lambda: kk.open("test/p", b"aad", mct, eph, c)))
            r = SEAL["containers"][0]
            ok_ = self.kem(r["opener"]["kem"])
            outs.append(
                through(
                    "open_container",
                    lambda: ok_.open_container(r["container"], r["expect"], r.get("members"), r.get("accepted")),
                )
            )
            sealed = through(
                "aead_seal", lambda: W.aead_seal(1, bytearray(range(32)), bytes(12), b"", bytearray(b"data"))
            )
            outs.append(through("aead_open", lambda: W.aead_open(1, bytearray(range(32)), bytes(12), b"", sealed)))
            outs.append(through("hkdf", lambda: W.hkdf_sha256(bytearray(b"ikm"), b"", b"", 32)))
            through("hmac", lambda: W.hmac_sha256(bytearray(b"key"), b"data"))
            zk = self.keep(w.zether_key(60, 0, 7))
            zb = through("zether seal cache", lambda: zk.seal_balance_cache(bytearray(b'{"b":1}')))
            outs.append(through("zether open cache", lambda: zk.open_balance_cache(zb)))
            qk = self.keep(w.pqz_key(0, 0))
            qb = through("pqz seal cache", lambda: qk.seal_balance_cache(bytearray(b'{"b":2}')))
            outs.append(through("pqz open cache", lambda: qk.open_balance_cache(qb)))
            v2 = through("rewrap", lambda: W.vault_rewrap_pin(v, secret("correct horse 9"), secret("battery staple 7")))
            through(
                "enable_prf",
                lambda: W.vault_enable_prf(v2, secret("battery staple 7"), bytearray(range(32)), "c", b"s"),
            )
            through("seal_label_vault", lambda: w.seal_label_vault("native-import:evm:0", secret("correct horse 9")))
            g, sb = W.Wallet.generate()
            self.keep(g)
            self.keep(sb)
            words = through("reveal", sb.reveal)
            outs.append(words)
            pos = sb.challenge()
            ws = bytes(words).split()
            self.assertTrue(through("verify", lambda: sb.verify([bytearray(ws[i - 1]) for i in pos])))
            outs.append(through("take", sb.take))
        finally:
            W._secret_buf = real
        for o in outs:
            self.assertIsInstance(o, bytearray)
            self.assertTrue(any(o))
            W.wipe(o)
            self.assertFalse(any(o))

    def test_a_str_secret_is_refused(self):
        with self.assertRaises(TypeError):
            W.Wallet.from_mnemonic(MN["pq_kat"]["words"])
        self.assertEqual(
            code(lambda: self.w("pq_kat").unlock("{}", None, bytes(31))), "UAKeyData", "a PRF secret is 32 bytes"
        )
        self.assertEqual(
            code(lambda: self.key("pq_kat", 0x0101).sign_ua(bytes(31), bytes(32))), "UAKeyData", "never an over-read"
        )


class Keys(Case):
    def test_keys_json_ua_rows(self):
        falcon = W.features() & W.FEATURE["falcon"]
        n = 0
        for r in KEYS["ua"]:
            if r["kind"] in FALCON and not falcon:
                continue
            with self.subTest(r["name"], account=r["account"], index=r["index"]):
                kd = self.key(r["mnemonic"], r["kind"], r["account"], r["index"]).key_data()
                self.assertEqual(hx(kd), r["keyData"])
                if r["ua"] is not None:  # a MuSig2 participant key has no UA of its own
                    self.assertEqual(hx(ua.derive_ua(r["kind"], kd)), r["ua"], "the own port agrees")
                n += 1
        self.assertGreaterEqual(n, 184)

    def test_keys_json_native_rows(self):
        for r in KEYS["native"]:
            with self.subTest(r["network"], index=r["index"], coin=r["coinType"]):
                self.assertEqual(
                    hx(self.native(r["mnemonic"], r["network"], r["index"], r["coinType"]).key_data()),
                    "0x" + r["publicKey"].removeprefix("0x"),
                )

    def test_keys_json_refusals(self):
        for r in KEYS["refusals"]:
            with self.subTest(r["reason"]):
                w = self.w(r["mnemonic"])
                f = (
                    (lambda: w.ua_key(r["kind"], r["account"], r["index"]))
                    if r["what"] == "ua"
                    else (lambda: w.native_key(r["network"], r["index"], r["coinType"]))
                )
                self.assertEqual(code(f), "UA" + r["error"])


class Sign(Case):
    def test_sign_json_ua_rows(self):
        falcon = W.features() & W.FEATURE["falcon"]
        exact = 0
        for r in SIGN["ua"]:
            if r["kind"] in FALCON and not falcon:
                continue
            with self.subTest(r["name"], purpose=r["purpose"]):
                sig = self.key(r["mnemonic"], r["kind"], r["account"], r["index"]).sign_ua(
                    b(r["purposeTag"]), b(r["digest"])
                )
                if r["kind"] in DETERMINISTIC:
                    self.assertEqual(hx(sig), r["signature"])
                    exact += 1
                elif r["kind"] not in FALCON:
                    self.assertEqual(len(sig), len(b(r["signature"])))
        self.assertGreaterEqual(exact, 10)

    def test_sign_json_member_rows(self):
        for r in SIGN["member"]:
            with self.subTest(r["name"]):
                sig = self.key(r["mnemonic"], r["kind"], r["account"], r["index"]).sign_member(
                    b(r["structureUa"]), b(r["structureUaMsg"])
                )
                self.assertEqual(
                    hx(sig) if r["kind"] in DETERMINISTIC else len(sig),
                    r["signature"] if r["kind"] in DETERMINISTIC else len(b(r["signature"])),
                )

    def test_sign_json_policy_rows(self):
        k = self.native("pq_kat")
        signed = refused = 0
        for r in SIGN["policy"]:
            with self.subTest(r["id"]):
                if "refused" in r:
                    self.assertEqual(code(lambda: k.sign_typed(r["td"], r["expect"])), "UAPolicyRefused")
                    refused += 1
                else:
                    self.assertEqual(k.sign_typed(r["td"], r["expect"]), k.sign_digest_raw(b(r["digest"])))
                    signed += 1
        self.assertEqual((signed, refused), (10, 14))

    def test_sign_json_typed_any(self):
        k = self.native("pq_kat")
        for r in SIGN["typed"]["generic"]:
            with self.subTest(r["id"]):
                self.assertEqual(k.sign_typed_any(r["td"]), k.sign_digest_raw(b(r["digest"])))
        for r in SIGN["typed"]["refusals"]:
            with self.subTest(r["id"]):
                self.assertEqual(code(lambda: k.sign_typed_any(r["td"])), "UAArgument")

    def test_sign_json_tx_rows(self):
        for r in SIGN["tx"]["rows"]:
            with self.subTest(r["tx"]["type"]):
                s = r["signer"]
                self.assertEqual(
                    hx(self.native(s["mnemonic"], s["network"], s["index"]).sign_transaction(r["tx"])), r["raw"]
                )
        k = self.native("pq_kat")
        for r in SIGN["tx"]["refusals"]:
            with self.subTest(r["id"]):
                self.assertEqual(code(lambda: k.sign_transaction(r["tx"])), "UAArgument")

    def test_sign_json_webauthn(self):
        for r in SIGN["webauthn"]["accepted"]:
            ch = W.webauthn_challenge(b(r["purposeTag"]), b(r["digest"]))
            self.assertEqual(ch, b(r["expectedChallenge"]))
            self.assertEqual(ch, ua.ua_message(0x0100, b(r["purposeTag"]), b(r["digest"])), "the own port agrees")
        rows = [(r, None) for r in SIGN["webauthn"]["accepted"]] + [
            (r, r["error"]) for r in SIGN["webauthn"]["refusals"]
        ]
        for r, err in rows:
            with self.subTest(r.get("case", "accepted")):
                f = lambda: W.webauthn_assertion(
                    b(r["keyData"]),
                    b(r["expectedChallenge"]),
                    b(r["authData"]),
                    b(r["clientDataJSON"]),
                    b(r["r"]),
                    b(r["s"]),
                )
                if err:
                    self.assertEqual(code(f), "UA" + err)
                else:
                    self.assertEqual(f(), b(r["assertion"]))

    def test_sign_json_msig_rows_through_uasig(self):
        built = refused = 0
        for r in SIGN["msig"]:
            with self.subTest(r["case"]):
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
                req = {"purpose": r["purposeTag"], "digest": r["digest"], "msig": m}
                if "refused" in r:
                    self.assertEqual(code(lambda: W.uasig(req, keys)), r["refused"])
                    refused += 1
                else:
                    sig = json.loads(W.uasig(req, keys))
                    self.assertEqual((sig["keyData"], sig["signature"]), ("0x", "0x"))
                    self.assertEqual(hx(member_sigs(sig["members"])), r["memberSigs"])
                    built += 1
        self.assertEqual((built, refused), (3, 4))

    def test_uasig_single_key_is_sign_ua(self):
        r = next(x for x in SIGN["ua"] if x["kind"] == 0x0101)
        k = self.key(r["mnemonic"], r["kind"])
        got = json.loads(W.uasig({"purpose": r["purposeTag"], "digest": r["digest"], "key": 0}, [k]))
        self.assertEqual(got, {"keyData": r["keyData"], "signature": r["signature"], "members": []})

    def test_raw_digest_and_key_proof(self):
        self.assertEqual(code(lambda: self.key("pq_kat", 0x0108).sign_digest_raw(bytes(32))), "UARawDigestRefused")
        n = self.native("pq_kat")
        self.assertEqual(len(n.sign_digest_raw(bytes(32))), 65)
        self.assertEqual(len(n.sign_key_proof(b"challenge")), 65)
        self.assertEqual(code(lambda: self.key("pq_kat", 0x0101).sign_key_proof(b"challenge")), "UAArgument")


class Kem(Case):
    def test_kem_json_keys(self):
        for r in KEMV["keys"]:
            with self.subTest(kind=r["kind"], version=r["version"]):
                self.assertEqual(hx(self.kem(r).kem_pk()), r["kemPk"])

    def test_kem_json_refusals(self):
        for r in KEMV["refusals"]:
            if "mnemonic" not in r or not isinstance(r["version"], int):
                continue  # the msig row: no wallet handle of 0x0120; 2^64: not a uint64
            with self.subTest(kind=r["kind"]):
                k = self.key(r["mnemonic"], r["kind"], r["account"], r["index"])
                self.assertEqual(code(lambda: k.kem_key(r["version"])), "UA" + r["error"])

    def test_kem_json_encaps_refusals_and_round_trip(self):
        for r in KEMV["encapsRefusals"]:
            with self.subTest(r["id"]):
                self.assertEqual(code(lambda: W.kem_encaps(b(r["kemPk"]))), "UA" + r["error"])
        kk = self.kem(KEMV["keys"][0])
        ct, e, ss = W.kem_encaps(b(KEMV["keys"][0]["kemPk"]))
        self.assertEqual(kk.decaps(ct, e), ss)

    def test_kem_json_decaps(self):
        for r in KEMV["decaps"]:
            if len(b(r["x25519Eph"])) != 32:
                continue  # a 31-byte E: the binding refuses it before the library (test_a_str_secret_is_refused)
            with self.subTest(r["id"]):
                kk = self.kem(r["key"])
                f = lambda: kk.decaps(b(r["mlkemCt"]), b(r["x25519Eph"]))
                if r.get("error"):
                    self.assertEqual(code(f), "UA" + r["error"])
                else:
                    self.assertEqual(f(), b(r["ss"]))

    def test_kem_ephemeral(self):
        self.assertEqual(self.keep(W.KemKey.ephemeral()).kem_pk()[0], 1)


class Seal(Case):
    def opener(self, r):
        return self.kem(r["opener"]["kem"])

    def test_seal_json_seal_rows(self):
        for r in SEAL["seal"]:
            if "kind" not in r["recipient"]:
                continue  # an ephemeral recipient from a fixed seed: under `vectors` only
            with self.subTest(r["id"]):
                kk = self.kem(r["recipient"])
                pt = kk.open(r["purpose"], b(r["aad"]), b(r["mlkemCt"]), b(r["x25519Eph"]), b(r["ciphertext"]))
                self.assertEqual(pt, b(r["pt"]))
                mct, e, ct = W.seal(b(r["kemPk"]), r["purpose"], b(r["aad"]), b(r["pt"]))
                self.assertEqual((len(mct), len(ct)), (W.KEM_CT_LEN, len(b(r["pt"])) + 16))
                self.assertEqual(kk.open(r["purpose"], b(r["aad"]), mct, e, ct), b(r["pt"]))

    def test_seal_json_refusals(self):
        base = next(r for r in SEAL["seal"] if r["id"] == SEAL["refusals"]["base"])
        n = W.KEM_CT_LEN
        for r in SEAL["refusals"]["rows"]:
            wire = b(r.get("wire", base["wire"]))
            if wire[:2] != b"\x01\x01":
                continue  # version or scheme 2: the named fields carry neither
            with self.subTest(r["id"]):
                kk = self.kem(r.get("key", SEAL["refusals"]["key"]))
                aad = b(r["aad"]) if "aad" in r else b(base["aad"])
                f = lambda: kk.open(
                    r.get("purpose", base["purpose"]),
                    aad,
                    wire[2 : 2 + n],
                    wire[2 + n : 2 + n + 32],
                    wire[2 + n + 32 :],
                )
                self.assertEqual(code(f), "UA" + r["error"])

    def test_seal_json_argument_refusals(self):
        pk = b(SEAL["seal"][0]["kemPk"])
        for r in SEAL["argumentRefusals"]:
            with self.subTest(r["id"]):
                self.assertEqual(code(lambda: W.seal(pk, r["purpose"], b"", bytes(r["ptLength"]))), "UA" + r["error"])

    def test_seal_json_containers(self):
        n = 0
        for r in SEAL["containers"]:
            if "session" in r["opener"]:
                continue  # a link container opens only through its session
            with self.subTest(r["id"]):
                self.assertEqual(
                    self.opener(r).open_container(r["container"], r["expect"], r.get("members"), r.get("accepted")),
                    b(r["pt"]),
                )
                n += 1
        self.assertEqual(n, 3)

    def test_seal_json_acceptance(self):
        n = 0
        for r in SEAL["acceptance"]:
            if "link" in r:
                continue  # its session's short code: a fixed session exists under `vectors` only
            with self.subTest(r["id"]):
                kk = self.opener(r)
                if r.get("restore"):

                    def f():
                        w = W.Wallet.restore_backup(
                            kk, r["container"], r["expect"], r.get("members"), r.get("accepted"), r.get("msigCurrent")
                        )
                        w.close()
                else:
                    f = lambda: kk.open_container(
                        r["container"], r["expect"], r.get("members"), r.get("accepted"), r.get("msigCurrent")
                    )
                self.assertEqual(code(f), "UA" + r["error"] if r.get("error") else "")
                n += 1
        self.assertEqual(n, 32)  # T26 A2-1: 28 -> 32 (four msigCurrent rows)

    def test_open_container_msig_without_accepted_json_is_ContainerSender(self):
        r = next(x for x in SEAL["containers"] if x.get("accepted"))
        kk = self.opener(r)
        self.assertEqual(
            code(lambda: kk.open_container(r["container"], r["expect"], r.get("members"))), "UAContainerSender"
        )
        self.assertEqual(kk.open_container(r["container"], r["expect"], r.get("members"), r["accepted"]), b(r["pt"]))

    def current(self, c):
        """A wallet holding `c.ua` at backup generation `c.generation`, or None."""
        if c is None:
            return None
        mid = next(
            m for m in ("twelve_words", "pq_kat") if hx(ua.derive_ua(0x0102, self.key(m, 0x0102).key_data())) == c["ua"]
        )
        w = self.new_wallet(mid)
        k = self.key(None, 0x0102, w=w)
        rk = self.key("pq_kat", 0x0130).key_data()
        rec = W.Recipient(0x0130, rk, 0, b(KEMV["keys"][0]["kemPk"]))
        for _ in range(c["generation"]):
            w.backup_seal(k, [rec])
        self.assertEqual(json.loads(w.manifest_json())["backupGeneration"], c["generation"])
        return w

    def test_seal_json_replay_backup_rows(self):
        n = 0
        for r in SEAL["replay"]:
            if r["kind"] != "backup":
                continue  # link windows: a session starts now in a release build
            with self.subTest(r["id"]):
                fn = W.Wallet.restore_backup_rollback if r.get("allowRollback") else W.Wallet.restore_backup
                cur = self.current(r["current"])
                if r.get("error"):
                    self.assertEqual(
                        code(lambda: fn(self.opener(r), r["container"], r["expect"], current=cur)), "UA" + r["error"]
                    )
                else:
                    got = fn(self.opener(r), r["container"], r["expect"], current=cur)
                    self.assertEqual(got is not None, r["install"], "an equal generation installs nothing")
                    if got:
                        got.close()
                n += 1
        self.assertEqual(n, 6)

    def test_backup_seal_restores_a_wallet(self):
        w = self.new_wallet("twelve_words")
        sender = self.key(None, 0x0102, w=w)
        self.key(None, 0x0101, 0, 1, w=w)
        rk, pk = self.key("pq_kat", 0x0130).key_data(), b(KEMV["keys"][0]["kemPk"])
        cs = json.loads(w.backup_seal(sender, [W.Recipient(0x0130, rk, 0, pk), W.Recipient(0, b"", 0, pk, True)]))
        self.assertEqual(len(cs), 2)
        expect = {
            "purpose": "scaas/backup/v1",
            "sender": {"ua": hx(ua.derive_ua(0x0102, sender.key_data()))},
            "recipient": {"ua": hx(ua.derive_ua(0x0130, rk)), "version": 0},
        }
        out = self.keep(W.Wallet.restore_backup(self.kem(KEMV["keys"][0]), cs[0], expect))
        self.assertEqual(self.key(None, 0x0102, w=out).key_data(), sender.key_data())
        m = json.loads(out.manifest_json())
        self.assertEqual((m["backupGeneration"], len(m["entries"])), (1, 2))
        self.assertEqual(
            code(lambda: w.backup_seal(self.native("pq_kat"), [W.Recipient(0, b"", 0, pk, True)])), "UAArgument"
        )
        self.assertEqual(code(lambda: w.backup_seal(sender, [])), "UAArgument", "no recipient")

    def test_link_session_is_consumed(self):
        s = self.keep(W.LinkSession.new())
        pk = s.kem_pk()
        self.assertRegex(s.short_code(), r"^[0-9]{8}$")
        r = next(x for x in SEAL["containers"] if "session" in x["opener"])
        expect = dict(r["expect"], recipient={"kemPkHash": hx(ua.keccak256(pk))})
        self.assertEqual(code(lambda: W.Wallet.from_link(s, r["container"], expect)), "UAContainerReplay")
        self.assertEqual(code(lambda: W.Wallet.from_link(s, r["container"], expect)), "UAKeyRevoked")
        self.assertEqual(code(s.kem_pk), "UAKeyRevoked")

    def test_link_seal_round_trip(self):
        w = self.new_wallet("twelve_words")
        key = self.key(None, 0x0102, w=w)
        self.keep(w.import_native_key("evm", bytearray(range(1, 33))))
        sender_ua = hx(ua.derive_ua(0x0102, key.key_data()))
        for wrong in (False, True):
            s = self.keep(W.LinkSession.new())
            pk, sc = s.kem_pk(), s.short_code()
            if wrong:
                sc = "00000000" if sc != "00000000" else "00000001"
            c = w.link_seal(key, pk, sc)
            expect = {
                "purpose": "scaas/link/v1",
                "sender": {"ua": sender_ua},
                "recipient": {"kemPkHash": hx(ua.keccak256(pk))},
            }
            if wrong:
                self.assertEqual(code(lambda: W.Wallet.from_link(s, c, expect)), "UASealOpen")
                continue
            out = self.keep(W.Wallet.from_link(s, c, expect))
            self.assertEqual(self.key(None, 0x0102, w=out).key_data(), key.key_data())
            self.assertEqual(json.loads(out.manifest_json())["imports"], json.loads(w.manifest_json())["imports"])
        pk = self.keep(W.LinkSession.new()).kem_pk()
        self.assertEqual(
            code(lambda: w.link_seal(self.key("pq_kat", 0x0102), pk, "12345678")), "UAArgument", "another wallet's key"
        )
        self.assertEqual(code(lambda: w.link_seal(key, pk[:-1], "12345678")), "UAKemCheck")


class Vault(Case):
    @staticmethod
    def unlock_of(u):
        return (secret(u["pin"]) if "pin" in u else None), (bytearray(b(u["prfOutput"])) if "prfOutput" in u else None)

    def test_vault_json_vaults(self):
        by_entropy = {m["entropy"]: m["id"] for m in KEYS["mnemonics"] if not m["passphrase"]}
        for r in VAULT["vaults"]:
            with self.subTest(r["id"]):
                w = self.keep(W.Wallet.open_vault(r["vault"], *self.unlock_of(r["unlock"])))
                self.assertEqual(
                    self.key(None, 0x0102, w=w).key_data(), self.key(by_entropy[r["plaintext"]], 0x0102).key_data()
                )

    def test_vault_json_refusals(self):
        for r in VAULT["refusals"]:
            with self.subTest(r["id"]):
                self.assertEqual(
                    code(lambda: W.Wallet.open_vault(r["vault"], *self.unlock_of(r["unlock"])).close()),
                    "UA" + r["error"],
                )

    def test_exactly_one_unlock_secret(self):
        r = next(x for x in VAULT["vaults"] if "prfOutput" in x["unlock"])
        prf = bytearray(b(r["unlock"]["prfOutput"]))
        pin_row = VAULT["vaults"][0]
        self.assertEqual(code(lambda: W.Wallet.open_vault(r["vault"])), "UAArgument", "neither")
        self.keep(W.Wallet.open_vault(r["vault"], secret("not the passphrase"), prf))  # both: PRF first
        self.assertEqual(
            code(lambda: W.Wallet.open_vault(pin_row["vault"], None, prf)), "UAArgument", "no PRF envelope"
        )

    def test_seal_vault_rewrap_enable_prf(self):
        w = self.w("twelve_words")
        v = w.seal_vault(secret("correct horse 9"))
        self.assertEqual(code(lambda: w.seal_vault(secret("12345678"))), "UAArgument", "the new-passphrase policy")
        self.assertFalse(W.vault_needs_rewrap(v))
        # T21 L53: a NUL inside a secret or a string is refused before the library reads up to it
        self.assertEqual(
            code(lambda: w.seal_vault(secret("correct horse 9\0tail"))), "UAArgument", "NUL in a passphrase"
        )
        self.assertEqual(code(lambda: W.vault_needs_rewrap(v + "\0x")), "UAArgument", "NUL in a string")
        v2 = W.vault_rewrap_pin(v, secret("correct horse 9"), secret("battery staple 7"))
        v3 = W.vault_enable_prf(v2, secret("battery staple 7"), bytearray(range(32)), "cred-1", b"salt")
        want = self.key("twelve_words", 0x0102).key_data()
        for vault, pin, prf in (
            (v, "correct horse 9", None),
            (v2, "battery staple 7", None),
            (v3, None, bytearray(range(32))),
        ):
            w2 = self.keep(W.Wallet.open_vault(vault, pin and secret(pin), prf))
            self.assertEqual(self.key(None, 0x0102, w=w2).key_data(), want)
        self.assertEqual(code(lambda: W.Wallet.open_vault(v2, secret("correct horse 9"))), "UAVaultOpen")


class Custody(Case):
    def test_lock_revokes_and_unlock_does_not_revive(self):
        w = self.new_wallet("twelve_words")
        v = w.seal_vault(secret("correct horse 9"))
        k = self.key(None, 0x0101, w=w)
        tag = ua.purpose_tag("metatx")
        before = k.sign_ua(tag, bytes(32))
        w.lock()
        self.assertEqual(code(lambda: k.sign_ua(tag, bytes(32))), "UAKeyRevoked")
        self.assertEqual(code(lambda: w.ua_key(0x0101)), "UAWalletLocked")
        mp = w.memory_protection()
        self.assertEqual((mp.chunks, mp.locked, mp.no_dump), (0, 0, 0))
        w.unlock(v, secret("correct horse 9"))
        self.assertEqual(code(lambda: k.sign_ua(tag, bytes(32))), "UAKeyRevoked", "unlock does not revive")
        self.assertEqual(self.key(None, 0x0101, w=w).sign_ua(tag, bytes(32)), before)

    def test_imported_key_after_unlock(self):
        w = self.new_wallet("twelve_words")
        seed_v = w.seal_vault(secret("correct horse 9"))
        k = self.keep(w.import_native_key("evm", bytearray(range(1, 33))))
        before = k.sign_digest_raw(bytes(range(32)))
        label_v = w.seal_label_vault("native-import:evm:0", secret("correct horse 9"))
        w.lock()
        self.assertEqual(code(lambda: w.imported_key("evm", 0)), "UAWalletLocked")
        w.unlock(seed_v, secret("correct horse 9"))
        self.assertEqual(code(lambda: w.imported_key("evm", 0)), "UAArgument", "not held before its vault opens")
        self.assertEqual(code(lambda: w.open_label_vault(label_v, secret("wrong horse 9"))), "UAVaultOpen")
        w.open_label_vault(label_v, secret("correct horse 9"))
        self.assertEqual(self.keep(w.imported_key("evm", 0)).sign_digest_raw(bytes(range(32))), before)
        self.assertEqual(code(lambda: w.imported_key("cosmos", 0)), "UAArgument", "CLI-SGN-11")

    def test_imported_ua_key_rows(self):
        """T20c: keys.json / sign.json `imported`: the UA of an imported key, its scheme's derived kind only."""
        sign = {x["id"]: x for x in SIGN["imported"]["rows"]}
        for r in KEYS["imported"]["rows"]:
            w = self.new_wallet("twelve_words")
            self.keep(w.import_native_key(r["network"], bytearray.fromhex(r["secret"][2:])))
            k = self.keep(w.imported_ua_key(r["network"], 0, r["kind"]))
            self.assertEqual("0x" + k.key_data().hex(), r["keyData"], r["network"])
            self.assertEqual(json.loads(w.manifest_json())["importedUas"][0]["ua"], r["ua"], r["network"])
            for what in ("pop", "metatx"):
                x = sign.get("%s %s" % (r["network"], what))
                if x:
                    got = k.sign_ua(bytes.fromhex(x["purposeTag"][2:]), bytes.fromhex(x["digest"][2:]))
                    self.assertEqual("0x" + got.hex(), x["signature"], x["id"])
            self.assertEqual(code(lambda: k.kem_key(0)), "UAKemHolder", r["network"])
        for x in KEYS["imported"]["refusals"]:
            r = next(y for y in KEYS["imported"]["rows"] if y["network"] == x["network"])
            w = self.new_wallet("twelve_words")
            self.keep(w.import_native_key(r["network"], bytearray.fromhex(r["secret"][2:])))
            self.assertEqual(code(lambda: w.imported_ua_key(r["network"], 0, x["kind"])), "UAArgument", x["reason"])
            self.keep(w.imported_ua_key(r["network"], 0, r["kind"]))

    def test_unlock_with_another_wallets_vault_is_WalletMismatch(self):
        w = self.new_wallet("twelve_words")
        self.key(None, 0x0102, w=w)
        other = self.w("pq_kat").seal_vault(secret("correct horse 9"))
        w.lock()
        self.assertEqual(code(lambda: w.unlock(other, secret("correct horse 9"))), "UAWalletMismatch")

    def test_child_handle_after_wallet_free_is_KEY_REVOKED(self):
        w = W.Wallet.from_mnemonic(secret(MN["pq_kat"]["words"]))
        k = self.keep(w.ua_key(0x0130))
        kk = self.keep(k.kem_key(0))
        n = self.keep(w.native_key("evm"))
        w.close()
        self.assertEqual(code(lambda: k.sign_ua(ua.purpose_tag("metatx"), bytes(32))), "UAKeyRevoked")
        self.assertEqual(code(lambda: n.sign_digest_raw(bytes(32))), "UAKeyRevoked")
        self.assertEqual(code(lambda: kk.decaps(bytes(W.KEM_CT_LEN), bytes(range(1, 33)))), "UAKeyRevoked")
        self.assertEqual(len(k.key_data()), 1312, "public data stays readable")

    def test_memory_protection(self):
        w = self.new_wallet("pq_kat")
        self.key(None, 0x0102, w=w)
        mp = w.memory_protection()
        self.assertGreaterEqual(mp.chunks, 1)
        if W.features() & W.FEATURE["mlock"]:
            self.assertEqual(mp.no_dump, mp.chunks)

    def test_seed_backup_sequence(self):
        w, sb = W.Wallet.generate()
        self.keep(w)
        self.keep(sb)
        words = sb.reveal()
        ws = bytes(words).split()
        self.assertEqual(len(ws), 24)
        self.assertEqual(code(sb.reveal), "UAArgument", "shown once")
        pos = sb.challenge()
        self.assertTrue(1 <= pos[0] < pos[1] < pos[2] <= 24)
        self.assertIsNone(sb.take(), "not before the words are confirmed")
        self.assertFalse(sb.verify([bytearray(b"x"), bytearray(b"y"), bytearray(b"z")]))
        pos = sb.challenge()
        self.assertTrue(sb.verify([bytearray(ws[i - 1]) for i in pos]))
        self.assertEqual(len(sb.take()), 32)
        self.assertIsNone(sb.take(), "handed out once")
        w2 = self.keep(W.Wallet.from_mnemonic(words))
        self.assertEqual(self.key(None, 0x0102, w=w2).key_data(), self.key(None, 0x0102, w=w).key_data())

    def test_import_manifest_discover(self):
        w = self.new_wallet("pq_kat")
        self.assertEqual(len(self.keep(w.import_native_key("evm", bytearray(range(1, 33)))).key_data()), 33)
        self.assertEqual(code(lambda: w.import_native_key("evm", bytearray(31))), "UAArgument")
        self.assertEqual(json.loads(w.manifest_json())["imports"], [{"network": "evm", "n": 0}])
        got = json.loads(w.discover_candidates(0x0102, 0, 3))
        row = next(
            r
            for r in KEYS["ua"]
            if r["mnemonic"] == "pq_kat" and r["kind"] == 0x0102 and r["account"] == 0 and r["index"] == 0
        )
        self.assertEqual(([x["index"] for x in got], got[0]["ua"]), ([0, 1, 2], row["ua"]))


class Errors(Case):
    def test_error_strings_never_contain_an_input(self):
        secrets = [b"zebrasecretword", b"Pa55-word-Secret", b"SECRETvalue0xdead", b"deadbeefcafe1234"]
        w = self.w("pq_kat")
        evm, kk = self.native("pq_kat"), self.kem(KEMV["keys"][0])
        qk, zk = self.keep(w.pqz_key(0, 0)), self.keep(w.zether_key(60, 0, 7))
        words = " ".join(MN["pq_kat"]["words"].split()[:23] + ["zebrasecretword"])
        td = {
            "types": {"EIP712Domain": []},
            "primaryType": "SECRETvalue0xdead",
            "domain": {},
            "message": {"v": "SECRETvalue0xdead"},
        }
        calls = [
            lambda: W.Wallet.from_mnemonic(secret(words), secret("Pa55-word-Secret")),
            lambda: W.Wallet.open_vault(
                VAULT["vaults"][0]["vault"], secret("Pa55-word-Secret"), None, secret("zebrasecretword")
            ),
            lambda: evm.sign_typed(
                td, {"check": "Payment", "account": "0xdeadbeefcafe1234", "payee": "Pa55-word-Secret"}
            ),
            lambda: evm.sign_transaction({"type": 2, "chainId": "SECRETvalue0xdead"}),
            lambda: kk.open_container('{"v":"Pa55-word-Secret"}', {"purpose": "zebrasecretword"}),
            lambda: qk.call("zebrasecretword", {}),
            lambda: qk.call("dec", {"ct": "0xdeadbeefcafe1234", "window": "SECRETvalue0xdead"}),
            lambda: zk.call("proveTransfer", {"key": {"mnemonic": "zebrasecretword Pa55-word-Secret"}}),
            lambda: W.vault_rewrap_pin(
                VAULT["vaults"][0]["vault"], secret("Pa55-word-Secret"), secret("zebrasecretword")
            ),
        ]
        for i, call in enumerate(calls):
            with self.subTest(i):
                with self.assertRaises(W.WalletError) as cm:
                    call()
                text = str(cm.exception).encode()
                for sec in secrets:
                    for j in range(len(sec) - 5):
                        self.assertNotIn(sec[j : j + 6], text, (sec, text))


class Crypto(unittest.TestCase):
    def test_aead_hkdf_hmac(self):
        self.assertEqual(
            W.hmac_sha256(bytearray(b"\x0b" * 20), b"Hi There").hex(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        )  # RFC 4231 case 1
        self.assertEqual(
            bytes(W.hkdf_sha256(bytearray(b"\x0b" * 22), bytes(range(13)), bytes(range(0xF0, 0xFA)), 42)).hex(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        )  # RFC 5869 A.1
        key, nonce = bytearray(range(32)), bytes(12)
        for alg in (W.AEAD_AES256_GCM, W.AEAD_AES256_GCM_SIV):
            ct = W.aead_seal(alg, key, nonce, b"aad", bytearray(b"plaintext"))
            self.assertEqual(W.aead_open(alg, key, nonce, b"aad", ct), b"plaintext")
            self.assertEqual(
                code(lambda: W.aead_open(alg, key, nonce, b"aad", ct[:-1] + bytes([ct[-1] ^ 1]))), "UAAead"
            )
        self.assertEqual(code(lambda: W.aead_seal(3, key, nonce, b"", bytearray(b"x"))), "UAArgument")


class Zether(Case):
    def zw(self):
        w = self.keep(W.Wallet.from_mnemonic(secret(R33["mnemonic"])))
        return w

    def request(self, f):
        r = json.loads((ZV / f).read_text())["request"]
        r.pop("key")
        r.pop("includeWitness")
        return r

    def test_r33_keys(self):
        w = self.zw()
        for r in R33["bls12381"]["keys"]:
            _, _, coin, account, use = r["path"].split("/")
            y, u = self.keep(w.zether_key(int(coin), int(account), int(use))).public()
            self.assertEqual((hx(y), hx(u)), (r["Y"], r["UA"]), r["path"])
        self.assertEqual(code(lambda: w.zether_key(60, 0, 9)), "UAArgument")

    def test_pop_prove_and_key_field(self):
        k = self.keep(self.zw().zether_key(60, 0, 7))
        pop = json.loads(k.call("pop", {"curve": "bls12381"}))
        r = R33["bls12381"]["keys"][0]["pop"]
        self.assertEqual(
            {f: pop[f] for f in ("popDigest", "registrationDigest", "uaMsg")},
            {f: r[f] for f in ("popDigest", "registrationDigest", "uaMsg")},
        )
        t = self.request("transfer_bls12381.json")
        # ARCH-POS-0013 (T15c, T14b): no command of a release build decrypts a caller's ciphertext (the words commands: below)
        self.assertEqual(code(lambda: k.call("checkBalance", {"acc": t["acc"], "balance": t["balance"]})), "UAArgument")
        self.assertEqual(code(lambda: k.call("proveTransfer", t)), "UAArgument")
        self.assertEqual(code(lambda: k.call("pop", {"key": {"seed": "0x" + "11" * 64}})), "UAArgument")
        self.assertEqual(code(lambda: k.call("proveTransfer", dict(t, includeWitness=True))), "UAArgument")

    def test_words_commands_on_the_forge_rows(self):
        """T15g (ARCH-POS-0013): the words commands on the forge rows (smartcontracts/vectors/zether/state.json; the holders are
        r33_keys.json's): each in COMMANDS, the balances the contract's; another holder's words refused before the key (ua-rs
        tests/facade_zether_state.rs counts the key's uses); every `vectors`-only raw form refused by the release library."""
        release, raw = commands("zether")
        for c in ("balance", "pendingBalance"):
            self.assertIn(c, release)
        for c in ("decrypt", "decryptPending"):
            self.assertIn(c, raw)
        rows = json.loads((STATE / "zether" / "state.json").read_text())
        row = {r["name"].split(":")[0]: r for r in rows["accounts"]}
        loc = {f: rows[f] for f in ("family", "chainId", "chainUid", "token", "block", "psid")}

        def words(name):
            return dict(
                loc,
                ua=row[name]["ua"],
                account=row[name]["account"],
                accountData=row[name]["accountData"],
                tableBits=18,
                boundBits=20,
            )

        w = self.zw()
        alice, bob = self.keep(w.zether_key(60, 0, 7)), self.keep(w.zether_key(60, 1, 7))
        self.assertEqual(json.loads(alice.call("balance", words("alice")))["amount"], str(row["alice"]["balance"]))
        self.assertEqual(json.loads(bob.call("pendingBalance", words("bob")))["amount"], str(row["bob"]["pending"]))
        self.assertEqual(code(lambda: bob.call("balance", words("alice"))), "UAArgument", "another holder's words")
        for c in raw:
            self.assertEqual(code(lambda: alice.call(c, {})), "UAArgument", c)
        # ABS-0016: the auditor's read of an entry, its known answers and its refusals
        auds = {"auditor": self.keep(w.zether_key(60, 0, 8)), "dave": self.keep(w.zether_key(60, 1, 8))}
        self.assertTrue(rows["auditorRead"] and rows["auditorReadRefused"])
        for r in rows["auditorRead"]:
            self.assertEqual(json.loads(auds[r["key"]].call("auditorRead", r["request"])), r["answer"], r["name"])
        for r in rows["auditorReadRefused"]:
            got = code(lambda: auds[r["key"]].call("auditorRead", r["request"]))
            self.assertEqual(got, r["error"], r["name"])
        # SAU-0038: the auditor's read of a payment with a second auditor (the other readers have no door here)
        second = json.loads((STATE / "zether" / "state_second_auditor.json").read_text())
        reads, refused = ([r for r in second[k] if r["cmd"] == "auditorRead"] for k in ("reads", "refused"))
        self.assertEqual((len(reads), len(refused)), (2, 2))
        for r in reads:
            self.assertEqual(json.loads(auds[r["key"]].call("auditorRead", r["request"])), r["answer"], r["name"])
        for r in refused:
            self.assertEqual(code(lambda: auds[r["key"]].call("auditorRead", r["request"])), r["error"], r["name"])

    def test_cache_box_rows(self):
        for r in ZJ["cacheBox"]:
            k = self.keep(self.new_wallet(r["mnemonic"]).zether_key(r["coin"], r["account"], r["use"]))
            self.assertEqual(tuple(map(hx, k.public())), (r["Y"], r["UA"]))
            pt = k.open_balance_cache(r["box"])
            self.assertEqual(hx(pt), r["plaintext"], r["id"])
            self.assertEqual(k.open_balance_cache(k.seal_balance_cache(pt)), pt, r["id"] + ": round trip")
        for r in ZJ["cacheRefusals"]:
            k = self.keep(self.new_wallet(r["mnemonic"]).zether_key(r["coin"], r["account"], r["use"]))
            self.assertEqual(code(lambda: k.open_balance_cache(r["box"])), "UAAead", r["id"])

    def test_zether_handle_after_lock_is_KEY_REVOKED(self):
        w = self.zw()
        k = self.keep(w.zether_key(60, 0, 7))
        y = k.public()
        w.lock()
        self.assertEqual(code(lambda: k.call("pop", {})), "UAKeyRevoked")
        self.assertEqual(k.public(), y, "public data stays readable")
        self.assertEqual(code(lambda: w.zether_key(60, 0, 7)), "UAWalletLocked")


class Pqz(Case):
    REQ = {"proofSystemId": "0x" + PQZL_ID["n2304-kmax4096"], "kind": 0x0131, "ua": "0x" + "11" * 32}

    def test_set_and_check_set(self):
        f = W.features()
        self.assertTrue(f & W.FEATURE["pqz"] and f & W.FEATURE["pqz-set-n2304-kmax4096"])
        s = json.loads(W.pqz_set())
        self.assertEqual(
            (s["set"], s["pkLen"], s["pqzlId"]), ("n2304-kmax4096", 18432, "0x" + PQZL_ID["n2304-kmax4096"])
        )
        W.pqz_check_set(s)
        self.assertEqual(code(lambda: W.pqz_check_set(dict(s, set="n2048-kmax1024"))), "UAPqzSetMismatch")
        self.assertEqual(code(lambda: W.pqz_check_set(dict(s, extra=1))), "UAArgument")

    def test_leaf_is_the_ua_pq_rule(self):
        m = MN["pq_kat"]
        seed = hashlib.pbkdf2_hmac("sha512", m["words"].encode(), b"mnemonic" + m["passphrase"].encode(), 2048)
        prk = hmac.new(b"scaas.ua.pq.v1", seed, hashlib.sha256).digest()
        w = self.new_wallet("pq_kat")
        for a, i in ((0, 0), (1, 2)):
            want = hmac.new(
                prk, b"scaas.ua.pqz-mlwe.v1" + a.to_bytes(4, "big") + i.to_bytes(4, "big") + b"\x01", hashlib.sha256
            ).digest()
            leaf = w.export_pqz_leaf_raw(a, i)
            self.assertEqual(leaf, want, (a, i))
            W.wipe(leaf)
            self.assertEqual(len(self.keep(w.pqz_key(a, i)).public()), 18432)
        self.assertEqual(code(lambda: w.export_pqz_leaf_raw(1 << 31, 0)), "UAArgument")

    def test_pqz_key_versions_are_the_pq_kat_rows(self):
        """Group 3g C8 (T15o): ``pqz_key`` / ``export_pqz_leaf_raw`` at a key version give pq_kat.json's ``pqzSeeds``."""
        rows = json.loads((STATE / "ua" / "pq_kat.json").read_text())["pqzSeeds"]
        w = self.new_wallet("pq_kat")
        pks = []
        for r in rows:
            leaf = w.export_pqz_leaf_raw(r["account"], r["index"], r["version"])
            self.assertEqual("0x" + bytes(leaf).hex(), r["seed32"], r["version"])
            W.wipe(leaf)
            pks.append(self.keep(w.pqz_key(r["account"], r["index"], r["version"])).public())
        self.assertEqual(pks[0], self.keep(w.pqz_key()).public(), "version 0 is the default")
        self.assertEqual(len(set(pks)), 3, "one key per version")

    def open_leaf(self, vault, at, u):
        pin = u["pin"].encode() if "pin" in u else None
        prf = b(u["prfOutput"]) if "prfOutput" in u else None
        return self.keep(W.pqz_open_leaf(json.dumps(vault), at["account"], at["index"], at["version"], pin, prf))

    def test_pqz_leaf_json_rows(self):
        """P6h (3), CLI-SGN-0055: pqz_leaf.json's leaves open to the wallet's key at their path; every refusal is UAVaultOpen and
        its control opens; seal_pq_key's vault carries the path's label."""
        f = json.loads((VEC / "pqz_leaf.json").read_text())
        w = self.new_wallet("pq_kat")
        for r in f["leaves"]:
            with self.subTest(r["id"]):
                want = self.keep(w.pqz_key(r["account"], r["index"], r["version"])).public()
                self.assertEqual(self.open_leaf(r["vault"], r, r["unlock"]).public(), want)
        self.assertEqual(len(f["refusals"]), 17)
        for x in f["refusals"]:
            with self.subTest(x["id"]):
                self.assertEqual(code(lambda: self.open_leaf(x["vault"], x["open"], x["unlock"])), "UAVaultOpen")
                c = x["control"]
                self.assertEqual(code(lambda: self.open_leaf(c["vault"], c["open"], c["unlock"])), "", "control")
        v = json.loads(w.seal_pq_key(1, 2, 3, "river-otter-7 ünï".encode()))
        self.assertEqual(v["label"], "pqz:registry:1:2:3")
        at, u = {"account": 1, "index": 2, "version": 3}, {"pin": "river-otter-7 ünï"}
        self.assertEqual(self.open_leaf(v, at, u).public(), self.keep(w.pqz_key(1, 2, 3)).public())
        self.assertEqual(code(lambda: self.open_leaf(v, dict(at, version=2), u)), "UAVaultOpen")

    def test_register_set_mismatch_and_key_field(self):
        k = self.keep(self.new_wallet("pq_kat").pqz_key())
        out = json.loads(k.call("proveRegister", self.REQ))
        self.assertEqual(b(out["stmt"])[96:], k.public())
        self.assertEqual(
            code(lambda: k.call("proveRegister", dict(self.REQ, proofSystemId="0x" + PQZL_ID["n2048-kmax1024"]))),
            "UAPqzSetMismatch",
        )
        for f in ("key", "seed32"):
            self.assertEqual(
                code(lambda: k.call("proveRegister", dict(self.REQ, **{f: {"seed32": "0x" + "11" * 32}}))),
                "UAArgument",
                f,
            )

    def test_enc_dec_and_cache_box(self):
        w = self.new_wallet("pq_kat")
        k = self.keep(w.pqz_key())
        e = json.loads(k.call("enc", {"pks": [hx(k.public())], "values": [123456]}))
        # ARCH-POS-0013 (T15c): a release build has no raw decrypt; a well-formed `dec` is an unknown command
        self.assertEqual(code(lambda: k.call("dec", {"ct": e["u"] + e["vs"][0][2:]})), "UAArgument")
        box = k.seal_balance_cache(bytearray(b'{"v":1}'))
        self.assertEqual(k.open_balance_cache(box), b'{"v":1}')
        self.assertEqual(code(lambda: self.keep(w.pqz_key(0, 1)).open_balance_cache(box)), "UAAead")

    def test_words_commands_on_the_forge_rows(self):
        """T15g (ARCH-POS-0013): `balance` on a forge row (smartcontracts/vectors/pqz/n2304-kmax4096/state.json): in COMMANDS;
        the forge keys are mocked, so the words bind to no wallet key and are refused (UAArgument), with the other set's psid
        UAPqzSetMismatch, both before the key (ua-rs tests/facade_pqz_state.rs counts the key's uses); every `vectors`-only
        raw form refused by the release library."""
        release, raw = commands("pqz")
        self.assertIn("balance", release)
        self.assertIn("dec", raw)
        rows = json.loads((STATE / "pqz" / "n2304-kmax4096" / "state.json").read_text())
        a = rows["accounts"][0]
        words = dict(
            {f: rows[f] for f in ("chainUid", "token", "psid")},
            **{f: a[f] for f in ("ua", "block", "account", "pending", "accWords", "blobs", "keyRecord")},
            forOp7=False,
            # group 3g (T15o): the UA's sendCounter word, version 0, pqzVersions (latest 0, current 0, listed)
            sendCounterWord="0x" + a["sendCounter"].to_bytes(32, "big").hex(),
            keyVersion=0,
            keyVersions="0x" + (1 << 128).to_bytes(32, "big").hex(),
        )
        k = self.keep(self.new_wallet("pq_kat").pqz_key())
        self.assertEqual(code(lambda: k.call("balance", words)), "UAArgument")
        self.assertEqual(
            code(lambda: k.call("balance", dict(words, psid="0x" + PQZL_ID["n2048-kmax1024"]))), "UAPqzSetMismatch"
        )
        for c in raw:
            self.assertEqual(code(lambda: k.call(c, {})), "UAArgument", c)
        # T15i: words rows for wallet keys (smartcontracts/vectors/pqz/n2304-kmax4096/wallet_state.json, written by ua-rs
        # under `vectors`, gen_wallet_state.sh): each row's own handle decrypts its balance
        w = self.new_wallet("pq_kat")
        ws = json.loads((STATE / "pqz" / "n2304-kmax4096" / "wallet_state.json").read_text())
        for r in ws["rows"]:
            q = self.keep(w.pqz_key(r["account"], r["index"], r["version"]))
            self.assertEqual(json.loads(q.call("balance", r["request"]))["value"], r["value"], r["name"])
        # T20d9 (C-PP-8): the proof path's commands are in COMMANDS; each proven row end to end, the quorum's row by pqz_check
        for c in [
            "provenOpen",
            "provenAdd",
            "provenCancel",
            "balanceProven",
            "proveTransferProven",
            "proveTransferMultiProven",
            "proveBurnProven",
            "proveRefreshProven",
        ]:
            self.assertIn(c, release, c)
        for r in ws["proven"]:
            q = self.keep(w.pqz_key(r["account"], r["index"], r["version"]))
            o = json.loads(q.call("provenOpen", r["open"]))
            self.assertEqual(
                json.loads(q.call("provenAdd", dict(r["add"], session=o["session"])))["accepted"], o["need"], r["name"]
            )
            b = json.loads(q.call("balanceProven", {"session": o["session"]}))
            self.assertEqual((b["value"], [p["kind"] for p in b["parts"]]), (r["value"], r["kinds"]), r["name"])
        for r in ws["check"]:
            self.assertEqual(json.loads(W.pqz_check(r["request"])), r["answer"], r["name"])
            self.assertEqual(code(lambda: W.pqz_check(dict(r["request"], keyRecord="0x" + "00" * 32))), "UAArgument")

    def test_no_oracle(self):
        """T15i (ARCH-POS-0013; spec no-decryption-oracle §5): ua-rs tests/no_oracle.rs's harness through the C ABI. The 8·K
        crafted queries (`u` the unit polynomial at polynomial j, every `v` coefficient ⌈Δ/2⌉ + off, off 0 and -1, four windows;
        through a raw decrypt they recover s, ua-rs's positive control) in every bare shape (a ciphertext with and without a
        window, `T` with and without `p`, a statement, `u` / `v`) to every release command and to `dec`: each refused with one
        status. Control: the same handle and call path answer a well-formed `enc`."""
        st = json.loads((ROOT / "pqz-core" / "params" / "sets" / "n2304-kmax4096" / "set.json").read_text())
        q, delta, polys = st["q"], st["delta"], st["k"]
        release, raw = commands("pqz")
        self.assertIn("dec", raw)
        self.assertNotIn("dec", release)
        k = self.keep(self.new_wallet("pq_kat").pqz_key())
        self.assertEqual(
            len(json.loads(k.call("enc", {"pks": [hx(k.public())], "values": [1]}))["vs"]), 1, "the call path answers"
        )
        n = 0
        for j in range(polys):
            u = bytearray(8 * 64 * polys)
            u[8 * 64 * j + 7] = 1
            for w in range(4):
                for off in (0, -1):
                    v = (((delta + 1) // 2 + off) % q).to_bytes(8, "big") * 16
                    ct = hx(bytes(u) + v)
                    for shape in (
                        {"ct": ct},
                        {"ct": ct, "window": w},
                        {"T": ct},
                        {"T": ct, "p": 1},
                        {"stmt": ct},
                        {"u": hx(u), "v": hx(v)},
                    ):
                        req = json.dumps(shape)
                        for c in release + ["dec"]:
                            self.assertEqual(code(lambda: k.call(c, req)), "UAArgument", (c, j, w, off, list(shape)))
                    n += 1
        self.assertEqual(n, 8 * polys)

    def test_no_oracle_proof_path(self):
        """T20d10 (C-PP-9; no-oracle spec §4.14): ua-rs tests/no_oracle.rs's proof-path harness through the C ABI, over
        wallet_state.json's path (B) rows. The crafted ciphertexts of test_no_oracle (2·K: path (B) takes no window) laid out as
        fabricated words, all else the rows' true state: as B's credit (its leg in A's real op blob, with the debit's real P), as
        the quorum's credit (pqz_check, no handle), as A v0's own v_f under its real tag; each refused, and balanceProven refuses
        the session that lacks the credit. Then the proof-path spec's negatives, each refused alone: a forged T (the sender's
        window word), a key of another historical version, P of another debit, a non-canonical coefficient (c + q), a swapped leg
        (B's slot naming the sender's own v_f), more than K_MAX parts (the account's units), a forged ownTag. Control: the true
        rows give their value."""
        st = json.loads((ROOT / "pqz-core" / "params" / "sets" / "n2304-kmax4096" / "set.json").read_text())
        q, delta, polys, bits, kmax = st["q"], st["delta"], st["k"], st["pack_bits"], st["k_max"]
        pkp, vp = 64 * polys * bits // 8, 16 * bits // 8

        def pack(lanes):
            acc = 0
            for c in lanes:
                acc = acc << bits | c
            return acc.to_bytes(len(lanes) * bits // 8, "big")

        def unpack(b):
            acc, n = int.from_bytes(b, "big"), len(b) * 8 // bits
            return [acc >> bits * (n - 1 - i) & (1 << bits) - 1 for i in range(n)]

        def with_code(req, addr, c):
            r = json.loads(json.dumps(req))
            for b in r["blobs"]:
                if b["address"] == addr:
                    b["code"] = hx(bytes(c))
            return r

        def word(w, at, new):
            b = bytearray(bytes.fromhex(w[2:]))
            b[at : at + len(new)] = new
            return hx(bytes(b))

        ws = json.loads((STATE / "pqz" / "n2304-kmax4096" / "wallet_state.json").read_text())
        a0, a1, b = ws["proven"]
        quorum = ws["check"][0]["request"]
        w = self.new_wallet("pq_kat")
        ka0 = self.keep(w.pqz_key(a0["account"], a0["index"], a0["version"]))
        kb = self.keep(w.pqz_key(b["account"], b["index"], b["version"]))
        o = json.loads(kb.call("provenOpen", b["open"]))
        self.assertEqual(o["need"], [0])

        def add(req):
            return json.loads(kb.call("provenAdd", dict(req, session=o["session"])))

        refused = {"accepted": [], "refused": [0]}
        # B's slot: A's op 1 blob, B's leg at (uOff, vOff); A v0's accBlob at (accU, accV) of its account word
        e = bytes.fromhex(b["open"]["pending"][0]["word"][2:])
        ptr, uo, vo = hx(e[:20]), int.from_bytes(e[20:22], "big"), int.from_bytes(e[22:24], "big")
        code0 = bytes.fromhex(next(x for x in b["add"]["blobs"] if x["address"] == ptr)["code"][2:])
        s1 = bytes.fromhex(a0["open"]["account"][1][2:])
        acc, acc_v, acc_u = hx(s1[12:]), int.from_bytes(s1[8:10], "big"), int.from_bytes(s1[10:12], "big")
        own0 = bytes.fromhex(next(x for x in a0["open"]["blobs"] if x["address"] == acc)["code"][2:])
        self.assertTrue(isinstance(json.loads(ka0.call("provenOpen", a0["open"]))["session"], str), "the own control")
        n = 0
        for j in range(polys):
            u = [0] * (64 * polys)
            u[64 * j] = 1
            for off in (0, -1):
                v = [((delta + 1) // 2 + off) % q] * 16
                c = bytearray(code0)
                c[1 + uo : 1 + uo + pkp], c[1 + vo : 1 + vo + vp] = pack(u), pack(v)
                self.assertEqual(add(with_code(b["add"], ptr, c)), refused, ("credit", j, off))
                self.assertEqual(code(lambda: kb.call("balanceProven", {"session": o["session"]})), "UAArgument")
                self.assertEqual(code(lambda: W.pqz_check(with_code(quorum, ptr, c))), "UAArgument", ("quorum", j, off))
                c = bytearray(own0)
                c[1 + acc_u : 1 + acc_u + pkp], c[1 + acc_v : 1 + acc_v + vp] = pack(u), pack(v)
                self.assertEqual(
                    code(lambda: ka0.call("provenOpen", with_code(a0["open"], acc, c))), "UAArgument", ("own", j, off)
                )
                n += 3
        self.assertEqual(n, 6 * polys)
        # the negatives of B's credit, each alone in the same session
        cr = b["add"]["credits"][0]

        def credit(**f):
            x = json.loads(json.dumps(b["add"]))
            x["credits"][0].update(f)
            return x

        other_key = credit(keyRecords=[dict(cr["keyRecords"][0], word=a1["open"]["keyRecord"])])
        other_key["blobs"].append(a1["open"]["blobs"][0])
        lanes = unpack(code0[1 + vo : 1 + vo + vp])
        i = next(i for i, x in enumerate(lanes) if x + q < 1 << bits)
        lanes[i] += q
        nc = bytearray(code0)
        nc[1 + vo : 1 + vo + vp] = pack(lanes)
        e19 = bytes.fromhex(cr["senderPending"][0]["word"][2:])[19]
        forged_t = [dict(cr["senderPending"][0], word=word(cr["senderPending"][0]["word"], 19, bytes([e19 ^ 1])))]
        for what, req in (
            ("a forged T", credit(senderPending=forged_t)),
            ("a key of another historical version", other_key),
            ("P of another debit", credit(proof=a1["add"]["credits"][0]["proof"])),
            ("a non-canonical coefficient", with_code(b["add"], ptr, nc)),
        ):
            self.assertEqual(add(req), refused, what)
        self.assertEqual(add(b["add"]), {"accepted": [0], "refused": []}, "the session kept")
        self.assertEqual(json.loads(kb.call("balanceProven", {"session": o["session"]}))["value"], b["value"])
        # a swapped leg: B's slot names the sender's own v_f of the same blob (after salt, u, v_t, toUA)
        swapped = json.loads(json.dumps(b["open"]))
        swapped["pending"][0]["word"] = word(swapped["pending"][0]["word"], 22, (16 + pkp + vp + 32).to_bytes(2, "big"))
        s = json.loads(kb.call("provenOpen", swapped))
        self.assertEqual(
            json.loads(kb.call("provenAdd", dict(b["add"], session=s["session"])))["refused"], [0], "a swapped leg"
        )
        # more than K_MAX parts: the account's units at K_MAX (no window: the bound alone refuses it, not the window's length)
        wide = json.loads(json.dumps(b["open"]))
        wide["account"][1] = word(wide["account"][1], 4, kmax.to_bytes(4, "big"))
        wide["pending"] = []
        self.assertEqual(code(lambda: kb.call("provenOpen", wide)), "UAArgument", "more than K_MAX parts")
        # a forged ownTag: one bit of A v0's accBlob tag
        c = bytearray(own0)
        # `P(v_f) || ownTag || kv(8n) || fromUA || be8(sendCounter) || 1 || n`: the tag stands between the account's own v_f and the
        # origin (PFS-0003), so the byte below it is P(v_f)'s last, and the sender's UA follows the versions
        tag = len(c) - 1 - 41 - 32 - 8 * c[-1]
        self.assertEqual(tag, 1 + acc_v + vp, "the byte below is P(v_f)'s last")
        after = tag + 32 + 8 * c[-1]
        self.assertEqual(
            hx(bytes(c[after : after + 32])), a0["open"]["ua"], "the origin after the tag and the versions"
        )
        c[tag] ^= 1
        self.assertEqual(
            code(lambda: ka0.call("provenOpen", with_code(a0["open"], acc, c))), "UAArgument", "a forged ownTag"
        )
        self.assertTrue(isinstance(json.loads(ka0.call("provenOpen", a0["open"]))["session"], str), "the true tag")

    def test_pqz_handle_after_lock_is_KEY_REVOKED(self):
        w = self.new_wallet("pq_kat")
        k = self.keep(w.pqz_key())
        pk = k.public()
        w.lock()
        self.assertEqual(code(lambda: k.call("proveRegister", self.REQ)), "UAKeyRevoked")
        self.assertEqual(k.public(), pk)
        self.assertEqual(code(lambda: w.export_pqz_leaf_raw(0, 0)), "UAWalletLocked")


# --- ua-rs-native T11d: smartcontracts/vectors/native/native.json through this binding -------------------------------------
NATIVE = json.loads((STATE / "native" / "native.json").read_text())
NMN = {m["id"]: m for m in NATIVE["mnemonics"]}


def nmsg(r):
    return (
        bytes([int(r["messageRepeat"]["byte"], 16)]) * r["messageRepeat"]["length"]
        if "messageRepeat" in r
        else bytes.fromhex(r["message"])
    )


class Native(unittest.TestCase):
    wallets = {}

    def nw(self, mid):
        if mid not in self.wallets:
            self.wallets[mid] = W.Wallet.from_mnemonic(NMN[mid]["words"].encode(), NMN[mid]["passphrase"].encode())
        return self.wallets[mid]

    def nkey(self, r):
        w, net = self.nw(r["mnemonic"]), r["network"]
        if net == "polkadot":
            return w.polkadot_key(r.get("path", ""))
        if net.startswith("bitcoin") and r.get("change") is not None:
            return w.bitcoin_key(net, r.get("coinType"), r["change"], r["index"])
        return w.native_key(net, r["index"], r.get("coinType"))

    def test_networks_and_load_needs_bit_native_networks(self):
        self.assertEqual(list(W.NETWORKS), NATIVE["networks"])
        f = W.FEATURE
        with self.assertRaises(W.LibraryMismatch):
            W.check_build(W.ABI_VERSION, f["wallet"] | f["pq"])  # a library without the native-networks bit
        W.check_build(W.ABI_VERSION, f["wallet"] | f["pq"] | f["native-networks"])

    def test_addresses_witness_programs_ss58(self):
        n = 0
        for r in NATIVE["addresses"]:
            with self.subTest(
                m=r["mnemonic"], net=r["network"], coin=r["coinType"], change=r["change"], index=r["index"]
            ):
                k = self.nkey(r)
                self.assertEqual(k.key_data().hex(), r["publicKey"])
                self.assertEqual(k.address(), r["address"])
                if r["witnessProgram"]:
                    self.assertEqual(
                        k.witness_program(),
                        (r["witnessProgram"]["version"], bytes.fromhex(r["witnessProgram"]["program"])),
                    )
                for p, a in (r.get("ss58") or {}).items():
                    self.assertEqual(k.ss58_address(int(p)), a)
                n += 1
        self.assertEqual(n, 114)

    def test_polkadot_paths(self):
        for r in NATIVE["polkadotPaths"]:
            with self.subTest(m=r["mnemonic"], path=r["path"]):
                self.assertEqual(self.nw(r["mnemonic"]).polkadot_key(r["path"]).key_data().hex(), r["publicKey"])

    def test_deterministic_rows(self):
        n = 0
        for r in NATIVE["signatures"] + NATIVE["envelopes"]:
            if r["mode"] != "deterministic":
                continue
            with self.subTest(r["id"]):
                k, m = self.nkey(r), nmsg(r)
                sig = {
                    "sign_digest": lambda: k.sign_digest_raw(m),
                    "sign_message": lambda: k.sign_message_raw(m),
                    "sign_near_transaction": lambda: k.sign_near_transaction(m),
                    "sign_sui_transaction": lambda: k.sign_sui_transaction(m),
                    "sign_stellar_transaction": lambda: k.sign_stellar_transaction(
                        bytes.fromhex(r.get("networkId", "")), m
                    ),
                    "sign_hedera_transaction": lambda: k.sign_hedera_transaction(m),
                }[r["call"]]()
                self.assertEqual(sig.hex(), r["signature"])
                n += 1
        self.assertEqual(n, 45, "3 P2WPKH, 29 ed25519 messages (T13 C1: one starts 0x05), a NEAR digest, 12 envelopes")

    def test_refusal_rows(self):
        calls = {
            "sign_message": "sign_message_raw",
            "sign_near_transaction": "sign_near_transaction",
            "sign_sui_transaction": "sign_sui_transaction",
            "sign_hedera_transaction": "sign_hedera_transaction",
        }
        n = 0
        for r in NATIVE["refusals"]:
            for a, want in ((r["args"], "UAArgument"), (r["accepted"], "")):
                with self.subTest(r["id"], want=want):
                    if r["call"] in calls:
                        f = lambda: getattr(self.nkey(a), calls[r["call"]])(nmsg(a))
                    elif r["call"] == "sign_stellar_transaction":
                        f = lambda: self.nkey(a).sign_stellar_transaction(bytes.fromhex(a["networkId"]), nmsg(a))
                    elif r["call"] == "polkadot_key":
                        f = lambda: self.nw(a["mnemonic"]).polkadot_key(a["path"])
                    elif r["call"] == "bitcoin_key":
                        f = lambda: self.nw(a["mnemonic"]).bitcoin_key(a["network"], None, a["change"], 0)
                    elif r["call"] == "ss58":
                        f = lambda: self.nw(a["mnemonic"]).polkadot_key("").ss58_address(a["prefix"])
                    else:
                        continue
                    expect = want
                    if want and r["call"] == "sign_stellar_transaction" and len(a["networkId"]) != 64:
                        expect = "UAKeyData"  # the binding's own size check, before the library
                    self.assertEqual(code(f), expect)
                    n += 1
        self.assertGreaterEqual(n, 2 * 40)

    def test_integers_outside_their_c_type_are_refused_not_wrapped(self):
        # T13 C4: ctypes would wrap 65536 + 42 to 42, 2**32 + 1 to 1 and -1 to the coin-type default
        w = self.nw("pq_kat")
        dot = w.polkadot_key("")
        self.assertEqual(code(lambda: dot.ss58_address(42)), "")
        for p in (65536, 65536 + 42, -1, 2**64):
            self.assertEqual(code(lambda: dot.ss58_address(p)), "UAArgument", p)
        self.assertEqual(code(lambda: w.bitcoin_key("bitcoin_p2wpkh", None, 1, 0)), "")
        for change, index in ((2**32 + 1, 0), (0, 2**32), (-1, 0)):
            self.assertEqual(
                code(lambda: w.bitcoin_key("bitcoin_p2wpkh", None, change, index)), "UAArgument", (change, index)
            )
        self.assertEqual(code(lambda: w.native_key("solana", 0, -1)), "UAArgument", "coin type -1 is not the default")
        self.assertEqual(code(lambda: w.native_key("solana", 2**32)), "UAArgument")
        self.assertEqual(code(lambda: w.ua_key(0x0102)), "")
        for kind, account in ((65536 + 0x0102, 0), (0x0102, 2**32)):
            self.assertEqual(code(lambda: w.ua_key(kind, account)), "UAArgument", (kind, account))
        k = w.ua_key(0x0102)
        self.assertEqual(code(lambda: k.kem_key(2**64)), "UAArgument")

    def test_ua_key_has_no_raw_message_or_envelope_call(self):
        ua = self.nw("pq_kat").ua_key(0x0102)
        self.assertEqual(code(lambda: ua.sign_message_raw(b"\x01")), "UARawDigestRefused")
        self.assertEqual(code(lambda: ua.sign_near_transaction(b"\x01")), "UARawDigestRefused")
        self.assertEqual(code(lambda: self.nw("pq_kat").native_key("solana").sign_message_raw(b"\x01")), "")


if __name__ == "__main__":
    unittest.main()
