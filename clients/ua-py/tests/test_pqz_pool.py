# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L3 Task 23 (PQP-0115, PQP-0119): the PQZ pool's rows through scaas_ua.wallet (libscaas_ua_c, ctypes), by the reader
ua-c's own test uses (clients/ua-c/tests/pqz_pool_rows.py); the secret rows through ua-c's test-only library. From
clients/ua-py: python3 -m unittest tests.test_pqz_pool. UNAUDITED."""

import json
import sys

from scaas_ua import wallet as W

from tests import test_wallet as TW

sys.path.insert(0, str(TW.ROOT / "clients" / "ua-c" / "tests"))
import pqz_pool_rows as PR  # noqa: E402

b, MN = TW.b, TW.MN


def got(f):
    """`(outcome, answer or None)` of a binding call."""
    try:
        return "accept", f()
    except W.WalletError as e:
        return e.code[2:], None


def answer(f):
    return got(lambda: json.loads(f()))


class Door:
    """`X` of the shared reader: this binding's own calls."""

    def __init__(self, case):
        self.case, self.w = case, case.w("pq_kat")

    def commands(self):
        return json.loads(W.pqz_pool_commands())

    def free(self, cmd, body):
        return answer(lambda: W.pqz_pool_call(cmd, body))

    def spend(self, ua):
        return self.case.keep(self.w.pqz_pool_spend(b(ua)))

    def on(self, h, cmd, body):
        return answer(lambda: h.call(cmd, body))

    def view_import(self, key, body):
        e, o = got(lambda: self.w.pqz_pool_view_import(key, body))
        return (e, self.case.keep(o[0]), json.loads(o[1])) if o else (e, None, None)

    def export(self, h, body):
        e, k = got(lambda: h.view_key_export(body))
        return e, k if k is None else bytes(k)

    def sign_ua(self, purpose, digest):
        k = self.case.keep(self.w.ua_key(0x0108, 0, 0))
        return got(lambda: k.sign_ua(purpose, digest))[0]

    def keys(self, ua, chain, token, version):
        k = {
            "signers": self.w.ua_key(0x0131, 0, 0),
            "pqz_key": self.w.pqz_key(),
            "auditor_key": self.w.pqz_scoped_key(0, 0, ua, 0x0130, chain, token, version),
        }
        return {s: self.case.keep(x) for s, x in k.items()}

    def public(self, key):
        return key.public()

    def with_key(self, slot, key, cmd, body):
        h = W.PqzPoolHandles(**{slot: [key] if slot == "signers" else key})
        return answer(lambda: W.pqz_pool_call(cmd, body, h))


class PqzPool(PR.PqzPoolRows, TW.Case):
    MNEMONIC = tuple(MN["pq_kat"][k].encode() for k in ("words", "passphrase"))

    def setUp(self):
        super().setUp()
        self.X = Door(self)

    def test_scoped_key_refuses_an_msig(self):
        # MOK-0014: an `msig`'s key is held, never derived
        for kind, want in ((0x0130, "accept"), (0x0120, "Argument")):
            e, k = got(lambda kind=kind: self.X.w.pqz_scoped_key(0, 0, bytes(32), kind, bytes(32), None, 1))
            self.assertEqual(e, want)
            if k:
                self.keep(k)

    def test_handle_slots_are_typed(self):
        w = self.X.w
        s, k = self.X.spend(PR.rows("delivery.json")["payee"]), self.keep(w.pqz_key())
        q = {"token": self.token(), "depositNo": 7}
        self.assertEqual(answer(lambda: W.pqz_pool_call("poolLabel", q))[0], "accept")
        # a class no slot takes, on a body answered without it (the slots' own classes: `test_key_handles_in_their_slots`)
        for h in (
            W.PqzPoolHandles(signers=[None]),
            W.PqzPoolHandles(signers=[w]),
            W.PqzPoolHandles(ua_key=s),
            W.PqzPoolHandles(payment_kem_key=k),
        ):
            self.assertEqual(answer(lambda h=h: W.pqz_pool_call("poolLabel", q, h))[0], "Argument")
        # a command that takes no key handle refuses one of the right class too
        self.assertEqual(answer(lambda: W.pqz_pool_call("poolLabel", q, W.PqzPoolHandles(pqz_key=k)))[0], "Argument")
