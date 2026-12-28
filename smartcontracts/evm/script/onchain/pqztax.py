# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The taxed PQZ payment (op 16, `mtxConfidentialPayWithTax`, PTX-0030) and the auditor list of the PQZ kinds (CTR-GOV-0037),
for `pq.py` (imported by its groups `pq` and `pqoff`; `M` below is that module). `taxed` creates one token of kind 12 (BUNDLE)
and one of kind 13 (COMPACT), sets the tax classes, `minAmt`, the fee floors and the tax accounts (each setter directly, on
kind 12 each through the GovernanceRouter too), then pays: relayed for fee 0 without an auditor, relayed with a fee, the
shared auditor's copies and a hidden fee leg, and to a list auditor; the refusals by eth_call, one change each from a
payment that itself answers by eth_call first. `lists` writes the auditor list on a token. A token without the sealed opening only: the
opening form is a class of the OFFCHAIN mode that e2e.py's tokens do not have. UNAUDITED."""

import os
import time

import e2e as E

K = E.K
OP = 16
P_TAX, P_CONSENT, P_PAYKEM = (
    E.kc(f"scaas.ua.purpose.{n}.v1") for n in ("pqz-tax-auth", "auditor-consent", "payment-kem")
)
# IPqzTaxedPayment.PqzPayWithTaxArgs, field by field in the ABI's order
FIELDS = [
    x.split()
    for x in (
        "uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,bytes16 salt,"
        "bytes32 ownTag,bytes vFrom,bytes uFrom,bytes sealedMemo,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,"
        "uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,"
        "uint64 feeFloor,bytes32 payId,bytes envelopePayee,uint64 kemVersionPayee,bytes envelopeTax,uint64 kemVersionTax,"
        "bytes sealedRef,bytes uPay,bytes vNet,bytes vTax,bytes vNetAuditor,bytes vTaxAuditor,bytes uFee,bytes vFee,"
        "bytes vFeeAuditor,PqzOpening openingPayee,PqzOpening openingTax,PqzOpening openingAuditor,"
        "PqzOpening openingFeePayee,PqzOpening openingFeeAuditor"
    ).split(",")
]
TAX_S = "(" + ",".join(t.replace("PqzOpening", "(bytes,bytes32,bytes)") for t, _ in FIELDS) + ")"
TAX_T = ("t", [E.OPENING_T if t == "PqzOpening" else "b" if t == "bytes" else "w" for t, _ in FIELDS])
NAMES = [n for _, n in FIELDS]
AUTH_TH = E.kc(
    "PqzTaxAuth(uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,"
    "bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,"
    "bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 payee,"
    "bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,"
    "uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 envHash,uint8 taxClass,bytes32 bodyHash,bytes32 proofHash,"
    "bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck)"
)
STMT = f"taxStatement({TAX_S},{E.AUD_S},bytes32)"
PAY = f"mtxConfidentialPayWithTax({TAX_S},{E.PAY_S},{E.SV_S})"
EVENT = [
    "ConfidentialPaymentTaxed(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint256,uint64,bytes32,uint8,address,address)"
]
# the signed overload, as e2e's own named entries (`Signed.send`, the struct from clientkeys)
E.NAMED["PqzPayWithTax"] = ("ConfidentialPayWithTax", f"{TAX_S},{E.PAY_S}", [TAX_T] + E.PAY_T, E.conf(NAMES))
ENVF = "uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient"
ENVELOPE_BYTES = 1_680
KEM_FAMILY = 2  # `pqz-pool`: the payment KEM key a taxed payment's envelope is sealed to
SET_LIST = dict(
    enrolAuditorUA=f"enrolAuditorUA(bytes32,{E.UASIG_S},bytes32)",
    enableAuditor="enableAuditor(bytes32,bytes32)",
    disableAuditor="disableAuditor(bytes32,bytes32)",
    setUaAuditor="setUaAuditor(bytes32,bytes32,bytes32)",
    setUaAuditorGroup="setUaAuditorGroup(bytes32,uint32,bytes32)",
    setGroupAuditor="setGroupAuditor(uint32,bytes32,bytes32)",
)


class Tax:
    """One token and its client: what each payment of this module needs."""

    def __init__(self, M, pq, sd, sr, tok, name):
        self.M, self.pq, self.sd, self.sr, self.tok, self.name = M, pq, sd, sr, tok, name
        self.C = E.Client(tok, name)
        self.uid = E.chain_word(tok)

    # -------------------------------------------------------------- reads and writes

    def view(self, sig, ts=(), *vs, n=1):
        return E.words(E.call(self.tok, E.cd(sig, list(ts), *vs)))[:n]

    def num(self, sig, ts=(), *vs, n=1):
        return [int.from_bytes(x, "big") for x in self.view(sig, ts, *vs, n=n)]

    def set(self, sig, *vs):
        """A direct setter of words, the chain word last."""
        self.sd.send(self.tok, E.cd(sig, ["w"] * (len(vs) + 1), *vs, self.uid), f"{self.name} {sig.split('(')[0]}")

    def refused(self, data, want, what, frm=None):
        self.M.neg(frm or self.sd.addr, self.tok, data, want, f"{self.name} {what}")

    def router(self, op, fields, vals, beside=None):
        """`op` through the GovernanceRouter at fee 0: the deployer (the holder) signs the named struct, key 2 sends it.
        `beside` (type, encoder, value, position): a parameter outside the struct (an auditor's consent)."""
        rt, who = self.rt, E.pad(self.sd.addr)
        env = [who, 0, self.M.nonce(rt, who), int(time.time()) + 3600, 0, 0, 0, 0]
        typ = f"UA{op}(bytes32 from,address target,{fields},bytes32 chainUid,{ENVF})"
        d = self.M.named(rt, typ, [self.tok, *vals, self.uid], env)
        ts, vs = [x.split()[0] for x in fields.split(",")], list(vals)
        enc = ["w"] * len(ts)
        if beside:
            t, e, v, at = beside
            ts.insert(at, t), enc.insert(at, e), vs.insert(at, v)
        self.sr.send(
            rt,
            E.cd(
                f"mtx{op}({E.UEVL_S},address,{','.join(ts)},bytes32,{E.UASIG_S})",
                [E.EVL_T, "w", *enc, "w", E.UASIG_T],
                env,
                self.tok,
                *vs,
                self.uid,
                [b"", E.ecdsa(self.sd.key, d), []],
            ),
            f"{self.name} mtx{op} through the router, fee 0",
        )

    # -------------------------------------------------------------- the payment

    def build(self, frm, payee, tax, net, amount, cls, fee_leg=None, aud=None, check=0, binding=E.ZERO32, env=None):
        """One payment of `net` with a tax of `amount`, `fee_leg` (UA, amount) or None, `aud` None or the auditor's UA id
        (named with its current key version and flag `check`), `env` None or (payId, envelope, version). Returns a dict:
        the arguments, the statement, the witness, the encryption and the opened balance."""
        legs = [(E.at_tok(u, self.tok), a) for u, a in [(payee, net), (tax, amount)] + ([fee_leg] if fee_leg else [])]
        frm, tok = E.at_tok(frm, self.tok), self.tok
        words = [E.ZERO32, 0, 0]
        if aud:
            v = E.words(E.call(E.REG[0], E.cd("pqzKeyOf(bytes32)", ["w"], aud)))[0]
            words = [aud, 0 if (aud, tok.lower()) in E.SCOPED else int.from_bytes(v, "big"), check]
        t = self.num("confTaxClass(uint8)", ["w"], cls, n=6)  # taxClass, mode, taxRateLo, taxFloor, taxRateHi, taxCap
        rate, floor = self.num("confFeeFloors()", n=2) if fee_leg else (0, 0)
        compact = self.num("disclosureMode()")[0] == 1
        a = dict.fromkeys(NAMES, 0)
        a |= {n: b"" for f, n in FIELDS if f == "bytes"} | {n: E.NO_OPENING for f, n in FIELDS if f == "PqzOpening"}
        a |= dict(
            p=self.C.state(frm)["pendingCount"],
            validUntilBlock=10**9,
            fromUA=frm.ua,
            keyVersion=E.kv_of(frm),
            salt=os.urandom(16) + bytes(16),
            ownTag=E.OWN_TAG,
            sealedMemo=os.urandom(2 + 40 * len(legs)) if compact else b"",
            payee=payee.ua,
            taxAccount=tax.ua,
            feePayee=fee_leg[0].ua if fee_leg else E.ZERO32,
            beneficiaryUA=E.ZERO32,
            taxClass=cls,
            taxRateLo=t[2],
            taxFloor=t[3],
            taxRateHi=t[4],
            taxCap=t[5],
            minAmt=self.num("confMinAmt()")[0],
            feeRateLo=rate,
            feeFloor=floor,
            payId=E.ZERO32,
        )
        if env:
            a["payId"], a["envelopePayee"], a["kemVersionPayee"] = env

        def fill(us, vs, vf, vas):
            o = dict(a, uPay=us[0], vNet=vs[0], vTax=vs[1], vFrom=vf)
            if fee_leg:
                o |= dict(uFee=us[1], vFee=vs[2])
            if aud:
                o |= dict(zip(("vNetAuditor", "vTaxAuditor", "vFeeAuditor"), vas))
            return o

        def stmt_of(o):
            return E.dec_bytes(E.call(tok, E.cd(STMT, [TAX_T] + E.AUD_T + ["w"], self.vals(o), *words, binding)))

        u1, v1 = E.probe(K.PK_BYTES), E.probe(K.V_BYTES)
        st0 = stmt_of(fill([u1] * 2, [v1] * 3, v1, [v1] * len(legs)))
        off = 1_024 + K.PK_BYTES * (1 + len(legs) + bool(aud))
        fee, opened = E.fee_word(st0), E.bal(frm.s, st0[off : off + K.CT_BYTES])
        rest = opened - sum(x for _, x in legs) - fee
        assert rest >= 0, f"{self.name}: {opened} shielded units do not pay {legs} and the fee {fee}"
        pk_a = E.tok_key(aud, tok) if aud else None
        e = K.enc_tax(0, frm.pk, K.digits(rest), [(u.ua, u.pk, K.digits(x)) for u, x in legs], pk_a, os.urandom(32))
        o = fill(e["us"], e["vs"], e["v_f"], e["v_as"])
        stmt = stmt_of(o)
        E.check(
            len(stmt) == K.tax_len(0, int(bool(fee_leg)), int(bool(aud)))
            and stmt[off:].startswith(st0[off : off + K.CT_BYTES]),
            f"{self.name} op 16 statement: {len(stmt):,} B, M {len(legs)}, auditor {'on' if aud else 'off'}",
        )
        wit = (
            K.i8(frm.s)
            + K.i16(frm.e)
            + b"".join(K.i8(r) + K.i16(x) for r, x in zip(e["rs"], e["e1s"]))
            + b"".join(K.i16(x) for x in e["e2"] + [e["e2_f"]] + e["e2_a"])
            + b"".join(bytes(K.digits(x)) for x in [x for _, x in legs] + [rest])
        )
        return dict(a=o, stmt=stmt, wit=wit, e=e, legs=legs, frm=frm, words=words, fee=fee, aud=aud, stmt_of=stmt_of)

    @staticmethod
    def vals(o):
        return [o[n] for n in NAMES]

    def auth(self, b, stmt, proof, purpose=P_TAX):
        """The buyer's `PqzTaxAuth` over `stmt` and `proof`, from the statement's own words (PqzTaxLib.authDigest)."""
        d = E.kc(
            b"\x19\x01",
            self.M.domain(self.tok),
            E.kc(
                AUTH_TH,
                E.W(OP),
                stmt[:1_024],
                E.W(b["a"]["taxClass"]),
                E.kc(stmt[1_024:]),
                E.kc(proof),
                *[E.W(x) for x in b["words"]],
            ),
        )
        return E.ua_sig(self.pq, b["frm"], purpose, d)

    def call(self, b, proof, auth, sv, words=None, **change):
        """The direct entry's calldata, `change` over the built arguments."""
        return E.cd(
            PAY,
            [TAX_T] + E.PAY_T + [E.SV_T],
            self.vals(dict(b["a"], **change)),
            *(words or b["words"]),
            proof,
            auth,
            self.C.hint(b["frm"]),
            sv,
        )

    def prove(self, b):
        """(proof, auth, verdict) of a built payment."""
        proof = self.pq.prove(OP, b["stmt"], b["wit"])
        return proof, self.auth(b, b["stmt"], proof), self.verdict(b["stmt"], proof)

    def verdict(self, stmt, proof):
        """The verdict of an op 16 proof: under the token's id for that relation, not its `proofSystemId()`."""
        return E.verdict(self.tok, stmt, proof, E.hb(E.call(self.tok, E.cd("proofSystemIdTax()", []))))

    def land(self, b, p, what, signed=None):
        """Sends the payment (directly, or by `signed`), then reads back the entry, both records, the blob's leading parts,
        the auditor's copies; the balances are the client's (`E.restore` at the end). Returns the entry."""
        a, e, C, tok = b["a"], b["e"], self.C, self.tok
        proof, auth, sv = p
        C.set_next(
            bal=[(b["frm"], -sum(x for _, x in b["legs"]) - b["fee"])] + b["legs"],
            acc={b["frm"].ua: e["us"][0] + e["v_f"]},
            total=-b["fee"],
        )
        what = f"{self.name} {what}"
        if signed:
            rc = signed.send("PqzPayWithTax", [self.vals(a), *b["words"], proof, auth, C.hint(b["frm"])], what, sv)
        else:
            rc = self.sd.send(tok, self.call(b, proof, auth, sv), what)
        C.commit()
        ref = E.sent_ref(rc, tok, EVENT)
        w = self.num("taxedEntry(bytes32)", ["w"], ref, n=19)
        blob, r = (
            "0x" + w[0].to_bytes(20, "big").hex(),
            dict(
                zip(
                    "part opening auditorOn feeLeg envelope0 envelope1 sealedRef taxClass epoch auditorUA other".split(),
                    w[1:],
                )
            ),
        )
        fl = bool(a["uFee"])
        E.check(
            (r["part"], r["opening"], r["auditorOn"], r["feeLeg"], r["envelope0"], r["taxClass"], r["other"] != 0)
            == (1, 0, int(bool(b["aud"])), int(fl), int(bool(a["envelopePayee"])), a["taxClass"], fl),
            f"{what}: taxedEntry names the main blob and its form",
        )
        pack, au = E.pack, e["v_as"]
        want = (
            a["salt"][:16]
            + pack(e["us"][0])
            + pack(e["vs"][0])
            + (pack(au[0]) if au else b"")
            + a["payee"]
            + pack(e["vs"][1])
            + (pack(au[1]) if au else b"")
            + a["taxAccount"]
            + a["payId"]
        )
        E.check(
            E.code_bytes(blob)[1:].startswith(want),
            f"{what}: the main blob holds the two legs as built ({len(want):,} B)",
        )
        if fl:
            other = "0x" + r["other"].to_bytes(20, "big").hex()
            f = self.num("taxedBlob(address)", ["w"], other, n=11)
            leg = pack(e["us"][1]) + pack(e["vs"][2]) + (pack(au[2]) if au else b"") + a["feePayee"]
            E.check(
                f[0] == 2 and f[10] == w[0] and E.code_bytes(other)[1:].startswith(leg),
                f"{what}: the fee blob holds the fee leg and names the main blob",
            )
        if b["aud"]:
            sk = E.at_tok(self.auditors[b["aud"]], tok).s
            got = [K.dec(sk, e["us"][i // 2] + v, i % 2)[2] for i, v in enumerate(au)]
            E.check(got == [x for _, x in b["legs"]], f"{what}: the auditor opens {got}")
            E.check(
                self.view("auditorUAOf(bytes32)", ["w"], ref)[0] == b["aud"], f"{what}: auditorUAOf names the auditor"
            )
        return ref


# ------------------------------------------------------------------ the auditor list (CTR-GOV-0037)


def consent(x, who):
    """`who`'s consent to be on the token's list, at the version of its PQZ key now (`AuditorListConsent`)."""
    v = int.from_bytes(E.words(E.call(E.REG[0], E.cd("pqzKeyOf(bytes32)", ["w"], who.ua)))[0], "big")
    th = E.kc("AuditorListConsent(address token,bytes32 auditor,uint64 keyVersion,bytes32 chainUid)")
    d = E.kc(b"\x19\x01", x.M.domain(x.tok), E.kc(th, E.W(x.tok), who.ua, E.W(v), x.uid))
    return E.ua_sig(x.pq, who, P_CONSENT, d)


def grant(x, bits):
    for b in bits:
        x.sd.send(
            x.tok,
            E.cd("grantRole(uint8,bytes32,bytes32)", ["w"] * 3, b, E.pad(x.sd.addr), x.uid),
            f"{x.name} grantRole({b})",
        )


def lists(x, listed, ua, member, routed=False):
    """The list written directly, the assignments read by `auditorOf` at each level, then (`routed`) every operation through
    the router; ends with `listed` enabled and no assignment. Refusals beside each accepted call."""
    a, Lo = listed.ua, E.sel
    not_listed = "0x" + Lo("AuditorNotListed(bytes32)").hex() + a.hex()
    x.refused(
        E.cd(SET_LIST["setUaAuditor"], ["w"] * 3, ua, a, x.uid), not_listed, "setUaAuditor: an auditor not listed"
    )
    sig = consent(x, listed)
    enrol = E.cd(SET_LIST["enrolAuditorUA"], ["w", E.UASIG_T, "w"], a, sig, x.uid)
    x.sd.send(x.tok, enrol, f"{x.name} enrolAuditorUA({listed.name})")
    x.refused(enrol, x.M.sel_hex("AuditorAlreadyListed(bytes32)"), "enrolAuditorUA: twice")

    def level(who, want):
        w = x.view("auditorOf(bytes32)", ["w"], who, n=2)
        E.check((int.from_bytes(w[0], "big"), w[1]) == want, f"{x.name} auditorOf {who.hex()[:8]}…: level {want[0]}")

    shared = E.hb(E.call(x.tok, E.cd("auditorUA()", [])))
    x.set(SET_LIST["setUaAuditor"], ua, a)
    x.set(SET_LIST["setGroupAuditor"], 7, a)
    x.set(SET_LIST["setUaAuditorGroup"], member, 7)
    level(ua, (2, a)), level(member, (1, a))
    x.set(SET_LIST["disableAuditor"], a)
    level(ua, (0, shared)), level(member, (0, shared))
    x.set(SET_LIST["enableAuditor"], a)
    x.set(SET_LIST["setUaAuditor"], ua, 0)
    x.set(SET_LIST["setUaAuditorGroup"], member, 0)
    level(ua, (0, shared))
    if routed:
        x.router("DisableAuditor", "bytes32 auditorUA", [a])
        x.router("EnableAuditor", "bytes32 auditorUA", [a])
        x.router("SetUaAuditor", "bytes32 ua,bytes32 auditorUA", [ua, a])
        level(ua, (2, a))
        x.router("SetUaAuditor", "bytes32 ua,bytes32 auditorUA", [ua, 0])
        x.router("SetGroupAuditor", "uint32 group,bytes32 auditorUA", [8, a])
        x.router("SetUaAuditorGroup", "bytes32 ua,uint32 group", [member, 8])
        level(member, (1, a))
        x.router("SetUaAuditorGroup", "bytes32 ua,uint32 group", [member, 0])
    E.check(x.num("listedAuditor(bytes32)", ["w"], a)[0] == 1, f"{x.name} listedAuditor: enabled")


def enrol_routed(x, who):
    x.router("EnrolAuditorUA", "bytes32 auditor", [who.ua], (E.UASIG_S, E.UASIG_T, consent(x, who), 1))
    E.check(x.num("listedAuditor(bytes32)", ["w"], who.ua)[0] == 1, f"{x.name} {who.name} enrolled through the router")


# ------------------------------------------------------------------ the tax configuration


def configure(x, tax, seller, other, routed):
    """The six setters directly (class 1 T1 8 %, class 2 T2 5 % to 10 %, class 3 T3 at least 5, class 4 retired; minAmt 10;
    a fee floor of 2), `seller`'s own account set and cleared; `routed`: each once more through the router."""
    x.refused(
        E.cd("setConfTaxClass(uint8,uint8,uint32,uint32,bool,uint64,bytes32)", ["w"] * 7, 1, 1, 80_000, 0, 0, 0, x.uid),
        x.M.sel_hex("ConfTaxTermsInvalid()"),
        "setConfTaxClass: no default tax account yet",
    )
    x.set("setConfTaxAccount(bytes32,bytes32)", tax.ua)
    for c in ((1, 1, 80_000, 0, 0, 0), (2, 2, 50_000, 100_000, 1, 0), (3, 3, 0, 0, 0, 5), (4, 1, 80_000, 0, 0, 0)):
        x.set("setConfTaxClass(uint8,uint8,uint32,uint32,bool,uint64,bytes32)", *c)
    x.set("retireConfTaxClass(uint8,bytes32)", 4)
    x.set("setConfMinAmt(uint64,bytes32)", 10)
    x.set("setConfFeeFloors(uint32,uint64,bytes32)", 0, 2)
    x.set("setTaxAccountOf(bytes32,bytes32,bytes32)", seller.ua, other.ua)
    acct = lambda: x.view("taxAccountOf(bytes32)", ["w"], seller.ua)[0]  # noqa: E731
    E.check(acct() == other.ua, f"{x.name} taxAccountOf: the seller's own")
    x.set("setTaxAccountOf(bytes32,bytes32,bytes32)", seller.ua, 0)
    E.check(
        acct() == tax.ua and x.num("liveTaxClassCount()")[0] == 3, f"{x.name} the default account, three live classes"
    )
    if not routed:
        return
    x.router("SetConfTaxAccount", "bytes32 account", [tax.ua])
    x.router(
        "SetConfTaxClass",
        "uint8 taxClass,uint8 taxMode,uint32 rateMinPpm,uint32 rateMaxPpm,bool capped,uint64 floor",
        [5, 1, 70_000, 0, 0, 0],
    )
    x.router("RetireConfTaxClass", "uint8 taxClass", [5])
    x.router("SetConfMinAmt", "uint64 minAmt", [10])
    x.router("SetConfFeeFloors", "uint32 feeRatePpm,uint64 feeFloor", [0, 2])
    x.router("SetTaxAccountOf", "bytes32 seller,bytes32 account", [seller.ua, 0])
    E.check(x.num("liveTaxClassCount()")[0] == 3, f"{x.name} class 5 added and retired through the router")


def refusals(x, b, p, unlisted):
    """One change each from the payment `b` with its proof, authorization and verdict `p`: first `b` itself, by eth_call, must
    land (`b` is not always sent)."""
    M, (proof, auth, sv), a = x.M, p, b["a"]
    M.lands(x.sd.addr, x.tok, x.call(b, proof, auth, sv), f"{x.name} op 16: the payment its refusals change")
    no = lambda want, what, **c: x.refused(x.call(b, proof, auth, sv, **c), want, f"op 16: {what}")  # noqa: E731
    # a wrong tax amount: the tax ciphertext holds tax + 1, the buyer signs that statement; the proof is of the right tax
    t = b["legs"][1][1]
    more = [K.DELTA * (n - m) for m, n in zip(K.digits(t), K.digits(t + 1))]
    v = [int.from_bytes(a["vTax"][8 * i : 8 * i + 8], "big") for i in range(16)]
    o = dict(a, vTax=b"".join(((c + m) % K.Q).to_bytes(8, "big") for c, m in zip(v, more)))
    st = b["stmt_of"](o)
    asv = x.verdict(b["stmt"], proof)
    want = (
        "0x" + E.named_error(("PqzVerdictMismatch(uint8)", 3)) if asv != E.NO_VERDICT else M.sel_hex("ProofRejected()")
    )
    x.refused(
        x.call(b, proof, x.auth(b, st, proof), asv, vTax=o["vTax"]), want, "op 16: a tax the proof does not cover"
    )
    no(M.sel_hex("TaxTermsMismatch()"), "a tax rate below the class's", taxRateLo=a["taxRateLo"] - 1)
    no(M.sel_hex("TaxTermsMismatch()"), "a minAmt that is not in force", minAmt=a["minAmt"] - 1)
    no(M.sel_hex("TaxAccountMismatch(bytes32,bytes32)"), "another tax account", taxAccount=unlisted.ua)
    no("0x" + E.named_error(("ConfTaxClassRetired(uint8)", 4)), "a retired class", taxClass=4)
    no("0x" + E.named_error(("ConfTaxClassUnknown(uint8)", 9)), "a class never added", taxClass=9)
    no(
        M.sel_hex("PayEnvelopeLength(uint8,uint256)"),
        "an envelope of a wrong length",
        envelopePayee=bytes(9),
        payId=E.kc("x"),
    )
    if a["envelopePayee"]:
        no(M.sel_hex("PayEnvelopeWithoutPayId()"), "an envelope without a payId", payId=E.ZERO32)
        no(M.sel_hex("PayEnvelopeNoKey(bytes32,uint64)"), "a payment KEM version never published", kemVersionPayee=7)
    if a["uFee"]:
        no(M.sel_hex("FeeFloorMismatch()"), "a fee floor that is not in force", feeFloor=a["feeFloor"] - 1)
    if b["aud"]:
        x.refused(
            x.call(b, proof, auth, sv, words=[unlisted.ua, 0, 0]),
            M.sel_hex("AuditorNotListed(bytes32)"),
            "op 16: an auditor that is not listed",
        )


def payment_kem(x, who):
    """`who`'s `pqz-pool` payment KEM key, version 0 (the envelope of a taxed payment names it)."""
    pk = E.admitted(b"\x01" + (E.kc("pqztax kem", who.ua) * 51)[:1600])
    d = E.hb(E._ck("paykem", ua=who.ua, family=KEM_FAMILY, version=0, kemPk=pk))
    x.sd.send(
        E.REG[0],
        E.cd(
            f"setPaymentKemKey(bytes32,uint8,uint64,{E.KEM_S},{E.UASIG_S})",
            ["w", "w", "w", E.KEM_T, E.UASIG_T],
            who.ua,
            KEM_FAMILY,
            0,
            E.kem_key(pk),
            E.ua_sig(x.pq, who, P_PAYKEM, d),
        ),
        f"setPaymentKemKey({who.name}, pqz-pool)",
    )


# ------------------------------------------------------------------ the group


def token(M, pq, sd, sr, kind, name, sym, aud, fac, rt, bits, salt, legs=(), mode=0, verifier=0):
    """A token of `kind` with the auditor `aud` OPTIONAL and `bits` held by the deployer; `verifier`: OFFCHAIN, fixed."""
    conf = [aud.ua, E.SCALE, E.MAXS, E.FEE, mode, 2, E.MIN_DECOY] + [0] * 8
    if verifier:
        conf[7], conf[8], conf[9], conf[13] = 1, verifier, 1, 1
    feat = (0 if kind % 2 else 2 | 4) | 1 | sum(1 << b for b in bits)
    reg = [0, 0, 0, E.kc("scaas.onchain.terms"), E.pad(sd.addr)] if kind > 8 else None
    # an issuer needs one of its bits set or enableable (`RoleWithoutFeature(FREEZE)`): kinds 4 and 5 have none here
    issuer = sd.addr if kind > 8 else 0
    t = M.create_cfg(sd, fac, kind, name, sym, list(legs), feat, salt, conf, reg, issuer=issuer)
    M.DEP[-1].addr[sym] = t
    x = Tax(M, pq, sd, sr, t, sym)
    x.rt, x.auditors = rt, {aud.ua: aud}
    return x


def fund(x, who, v, tusd=None, by=None):
    """`v` shielded units to `who` and a public balance for `by`, who signs the envelopes and pays their fee
    (`E.debit_signer`: a UA, or the deployer, the default)."""
    sd, tok, C = x.sd, x.tok, x.C
    payer = by.ua if isinstance(by, E.UA) else E.pad(sd.addr)
    if tusd:
        sd.send(tusd, E.cd("approve(address,uint256)", ["w", "w"], tok, 10**12), f"tUSD approve {x.name}")
        sd.send(tok, E.cd(E.API["wrapShield"], ["w"] * 3, tusd, v * E.SCALE, who.ua), f"{x.name} mtxWrapShield({v})")
        sd.send(
            tok,
            E.cd("wrapToUA(address,uint256,bytes32)", ["w"] * 3, tusd, 50 * E.SCALE, payer),
            f"{x.name} wrapToUA",
        )
    else:
        sd.send(
            tok, E.cd("mint(address,uint256,bytes32)", ["w"] * 3, sd.addr, (v + 50) * E.SCALE, x.uid), f"{x.name} mint"
        )
        sd.send(tok, E.cd(E.API["shield"], ["w", "w"], who.ua, v), f"{x.name} mtxShield({who.name}, {v})")
        if payer != E.pad(sd.addr):
            sd.send(
                tok, E.cd("transferToUA(bytes32,uint256)", ["w", "w"], payer, 50 * E.SCALE), f"{x.name} transferToUA"
            )
    C.set_next(bal=[(who, v)], total=v)
    C.commit()


def taxed(M, pq, sd, sr, U, aud, DEC, tusd, fac, D):
    """Group `pq`: kinds 12 and 13 on the PQZ precompile."""
    alice, bob, carol = U["alice"], U["bob"], U["carol"]
    tax, feep, spare = DEC[0], DEC[1], DEC[2]
    rt = "0x" + E.words(E.call(fac, E.cd("govRouter()", [])))[0][12:].hex()
    E.log("\n## 10. the taxed payment (op 16) and the auditor list of the PQZ kinds")
    bits = (23, 32, 33, 34)
    x = token(M, pq, sd, sr, 12, "PQZ taxed", "pqT12", aud, fac, rt, bits, b"tax-k12")
    y = token(M, pq, sd, sr, 13, "PQZ taxed wrapped", "pqT13", aud, fac, rt, bits, b"tax-k13", [[tusd, 1, 1]], 1)
    payment_kem(x, bob)
    for t, routed in ((x, True), (y, False)):
        grant(t, (32, 33, 34))
        configure(t, tax, bob, spare, routed)
        by = E.debit_signer(alice, sd)
        fund(t, alice, 400, None if t is x else tusd, by)
        # 1. relayed for fee 0: no auditor, no fee leg, class 1 (exactly 8 %)
        s = E.Signed(t.tok, by, pq, sr, 0)
        b = t.build(alice, bob, tax, 100, 8, 1, binding=s.binding)
        t.land(b, t.prove(b), "op 16 relayed, fee 0: 100 + tax 8, auditor off", s)
        # 2. relayed with a fee: the shared auditor's copies, a hidden fee leg, class 2 (5 % to 10 %), an envelope for bob
        d = t.build(alice, bob, tax, 50, 4, 2, (feep, 3), aud.ua, env=(E.kc("order 1"), os.urandom(ENVELOPE_BYTES), 0))
        refusals(t, d, t.prove(d), spare)
        s = E.Signed(t.tok, by, pq, sr, E.SCALE)
        b = t.build(
            alice, bob, tax, 50, 4, 2, (feep, 3), aud.ua, 0, s.binding, (E.kc("order 1"), os.urandom(ENVELOPE_BYTES), 0)
        )
        t.land(b, t.prove(b), "op 16 relayed, a fee: 50 + tax 4 + hidden fee 3, auditor on", s)
        # 3. direct: a list auditor assigned to the payee (flag 2), class 3 (at least 5)
        t.auditors[carol.ua] = carol
        lists(t, carol, bob.ua, spare.ua, routed)
        t.set(SET_LIST["setUaAuditor"], bob.ua, carol.ua)
        b = t.build(alice, bob, tax, 20, 5, 3, None, carol.ua, 2)
        t.land(b, t.prove(b), "op 16 direct: 20 + tax 5, the payee's list auditor")
        E.rollover(sd, t.C, bob, 3, f"{t.name} bob's three taxed credits")
        E.check_public(t.C, f"{t.name} after its taxed payments")
        E.restore(t.C, t.name)
    enrol_routed(x, DEC[3])
    # kinds 4 and 5: the list alone, one op 1 to a list auditor on kind 4
    n = token(M, pq, sd, sr, 4, "PQZ listed", "pqL4", aud, fac, rt, (32,), b"list-k4")
    w = token(M, pq, sd, sr, 5, "PQZ listed wrapped", "pqL5", aud, fac, rt, (32,), b"list-k5", [[tusd, 1, 1]], 1)
    for t in (n, w):
        grant(t, (32,))
        lists(t, carol, bob.ua, spare.ua)
    fund(n, alice, 100)
    named0 = E.named_aud
    E.named_aud = lambda tok, on: [carol.ua, E.kv_of(carol), 0] if on else [E.ZERO32, 0, 0]
    try:
        E.transfer(pq, sd, n.C, alice, bob, E.ZERO32, 12, True, "pqL4 op 1 alice→bob 12, a list auditor")
    finally:
        E.named_aud = named0
    E.restore(n.C, "pqL4")


def offchain(M, pq, sd, sr, U, aud, DEC, fac):
    """Group `pqoff`: a taxed payment on an OFFCHAIN token of kind 12, its verdict under the tax id."""
    alice, bob = U["alice"], U["bob"]
    tax = DEC[0]
    rt = "0x" + E.words(E.call(fac, E.cd("govRouter()", [])))[0][12:].hex()
    x = token(
        M,
        pq,
        sd,
        sr,
        12,
        "PQZ taxed offchain",
        "pqT12o",
        aud,
        fac,
        rt,
        (23, 33, 34),
        b"tax-off",
        verifier=E.pad(sd.addr),
    )
    grant(x, (33, 34))
    configure(x, tax, bob, alice, False)
    fund(x, alice, 300)
    by = E.debit_signer(alice, sd)
    d = x.build(alice, bob, tax, 100, 8, 1)
    p = x.prove(d)
    refusals(x, d, p, aud)
    x.refused(
        x.call(d, p[0], p[1], E.NO_VERDICT),
        "0x" + E.named_error(("PqzVerdictMismatch(uint8)", 0)),
        "op 16 without a verdict",
    )
    x.refused(
        x.call(d, p[0], p[1], E.verdict(x.tok, d["stmt"], p[0])),
        "0x" + E.named_error(("PqzVerdictMismatch(uint8)", 2)),
        "op 16 with a verdict under the token's other proof system id",
    )
    x.land(d, p, "op 16 direct, verdict signed: 100 + tax 8")
    s = E.Signed(x.tok, by, pq, sr, 0)
    b = x.build(alice, bob, tax, 50, 4, 2, None, aud.ua, 0, s.binding)
    x.land(b, x.prove(b), "op 16 relayed, fee 0, verdict signed: 50 + tax 4, auditor on", s)
    E.check_public(x.C, "pqT12o after its taxed payments")
    E.restore(x.C, "pqT12o")
