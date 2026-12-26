# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""A PQZ holder for the node's e2e (`pqz_offchain_list_auditor_on_anvil`): real keys and ciphertexts by the reference
`pqz_kat.py`, real proofs by pqz-ffi's example `pqz_prove` (feature `prove`; its path in PQZ_PROVE). One JSON request on stdin,
one JSON answer on stdout; the set is PQZ_SET. The seeds are the test's own. UNAUDITED test tool."""

import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../smartcontracts/vectors/pqz"))
import pqz_kat as K  # noqa: E402


def b(x):
    return bytes.fromhex(x.removeprefix("0x"))


def prove(op, stmt, wit, rnd):
    q = f"prove {op} {stmt.hex()} {wit.hex()} {rnd.hex()}\n"
    a = subprocess.run([os.environ["PQZ_PROVE"]], input=q, capture_output=True, text=True, check=True).stdout.strip()
    if a.startswith("ERR"):
        raise SystemExit(f"pqz_prove op {op}: {a}")
    return a


def key(q):
    """The public key of `seed`."""
    return {"pk": K.keygen(b(q["seed"]))[0].hex()}


def register(q):
    """The `R_REG` proof of `seed`'s key over the registry's message."""
    pk, s, e, _ = K.keygen(b(q["seed"]))
    return {"proof": prove(3, K.build_register(b(q["message"]), pk), K.i8(s) + K.i16(e), b(q["rnd"]))}


def encrypt(q):
    """Op 1's ciphertext of `amount` to `pkTo` with a copy to `pkAuditor`, over the statement `stmt` the token built for the
    probe parts (its `T` and fee word), and the witness."""
    pk, s, e, _ = K.keygen(b(q["seed"]))
    st, v = b(q["stmt"]), q["amount"]
    at = K.HEADER_BYTES + 3 * K.PK_BYTES
    rest = K.dec(s, st[at : at + K.CT_BYTES])[2] - v - int.from_bytes(st[256:288], "big")
    if rest < 0:
        raise SystemExit("the balance does not cover the payment")
    r, e1, e2, _ = K.enc_sample(b(q["rnd"]), 3)
    msgs = [K.digits(v), K.digits(rest), K.digits(v)]
    u, (vt, vf, va) = K.encrypt([b(q["pkTo"]), pk, b(q["pkAuditor"])], msgs, r, e1, e2)
    wit = K.i8(s) + K.i16(e) + K.i8(r) + K.i16(e1) + b"".join(K.i16(x) for x in e2) + bytes(msgs[0]) + bytes(msgs[1])
    return {"u": u.hex(), "vTo": vt.hex(), "vFrom": vf.hex(), "vAuditor": va.hex(), "wit": wit.hex(), "rest": rest}


def debit(q):
    return {"proof": prove(1, b(q["stmt"]), b(q["wit"]), b(q["rnd"]))}


Q = json.load(sys.stdin)
json.dump({"key": key, "register": register, "encrypt": encrypt, "debit": debit}[Q["do"]](Q), sys.stdout)
