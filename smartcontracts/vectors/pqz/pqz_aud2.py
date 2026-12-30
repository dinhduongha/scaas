#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz_kat.py's checks of the payments with the second auditor (spec 2026-12-27-second-auditor; UNAUDITED): the files
proof_pqzl_aud2.json, negative_aud2.json and opening_aud2.json, rebuilt from the rows' seeds. `K` is the pqz_kat module (its set,
arithmetic and helpers), given by install(). As there: proof validity, the KEM and AES-256-GCM are the generator's."""

import hashlib
import hmac

K = None
PROOFS, NEGATIVE, OPENING = "proof_pqzl_aud2.json", "negative_aud2.json", "opening_aud2.json"
OP, OP_TAXED, DISCLOSE = 18, 19, "DISCLOSE-AUDITOR2"


def install(k):
    """bind pqz_kat; its limits and checkers with these files"""
    global K, IDS, TAGS
    K = k
    s = k._S
    IDS = {n: k.keccak256(s[n + "_label"].encode()) for n in ("pqzl_aud2", "pqzl_aud2_split")}
    TAGS = {
        OP: k.keccak256(b"SCAAS-PQZ-OP-TRANSFER-AUD2-V1"),
        OP_TAXED: k.keccak256(b"SCAAS-PQZ-OP-TRANSFER-TAX-AUD2-V1"),
        5: k.keccak256(b"SCAAS-PQZ-OP-DISCLOSE-AUDITOR2-V1"),
    }
    assert {n: v.hex() for n, v in IDS.items()} == {n: s[n + "_id"] for n in IDS}
    assert {str(o): t.hex() for o, t in TAGS.items()} == {o: t[1] for o, t in s["aud2_ops"].items()}
    k.MAX_PROOF |= dict.fromkeys(IDS.values(), 147456)  # owner 2026-12-29: 144 KiB, at every set
    assert s["max_proof_aud2"] == 147456 and s["s_aud2"] == S_AUD2[k.SET]
    names = [form_name(f) for f in FORMS]
    assert sorted(names) == sorted(s["aud2_forms"])
    for f, n in zip(FORMS, names):
        g, x = groups(f), s["aud2_forms"][n]
        place = [[i, j - r.start] for i, r in enumerate(g) for j in r]
        assert (x["place"], x["groups"], x["stmt"]) == (place, len(g) + f[1], stmt_len(f)), n
    k.CHECKERS.update({PROOFS: check_proofs, NEGATIVE: check_negative, OPENING: check_opening})


# a form: (op, S, F, A, legs)
FORMS = [(OP, 0, 0, a, m) for m in (1, 2, 4, 8) for a in (0, 1)] + [(OP, 1, 0, a, 1) for a in (0, 1)]
FORMS += [(OP_TAXED, s, f, a, 2 + f) for s in (0, 1) for f in (0, 1) for a in (0, 1)]
# legs per group with both auditors (SAU-0021): the sets' measured hints
S_AUD2 = {"n2048-kmax1024": 1, "n2304-kmax4096": 2, "n2560-kmax16384": 2, "n2816-kmax65536": 2}


def form_name(f):
    op, s, fee, a, m = f
    if op == OP:
        return f"aud2s{a}" if s else f"aud2m{m}{a}"
    return f"aud2t{s}{fee}{a}"


def groups(f):
    """the leg groups of a form as ranges (the sender's own group is not among them)"""
    op, s, _, a, m = f
    if op == OP:
        n = S_AUD2[K.SET] if a else K.S_AUD
        return [range(i, min(i + n, m)) for i in range(0, m, n)]
    # SAU-0024: the payment and the hidden fee; at n2048-kmax1024 without the opening and with both auditors the payee alone
    n = 1 if K.SET == "n2048-kmax1024" and a and not s else 2
    return [r for r in (range(n), range(n, m)) if len(r)]


def stmt_len(f):
    op, s, _, a, m = f
    c = 1 if op == OP_TAXED else m
    words = 12 if op == OP_TAXED else 1
    keys = 1 + m + a + 1 + 1 + len(groups(f)) + s  # pk_f, the legs, pk_a, pk_c, u of the total, the groups' u, u_f
    return K.HEADER_BYTES + 32 * words + keys * K.PK_BYTES + (1 + m + 1 + a * m + c) * K.V_BYTES


def encrypt(f, legs, pk_f, d_f, pk_a, pk_c, seed_enc, pool=False):
    """SAU-0021 to SAU-0024. legs: [(UA, pk, digits)]. Each leg group: the legs, v_f where it is the first and there is no
    opening, the state's copy of every leg, C's copy of every leg (op 19: of the payee's), a copy at the leg's window."""
    op, s, _, _, _ = f
    o = {k: [] for k in ("us", "vs", "v_as", "v_cs", "rs", "e1s", "e2", "e2_a", "e2_c", "seeds")}
    for g, js in enumerate(groups(f)):
        grp = [legs[j] for j in js]
        n, own = len(grp), g == 0 and not s and not pool
        aud = grp if pk_a is not None else []
        c = grp if op == OP else grp[:1] if g == 0 else []
        if op == OP and s:
            seed = K.shake256(b"SCAAS-PQZ-ENC-LEG-V1" + seed_enc + bytes(4) + grp[0][0] + K.kec(grp[0][1]), 32)
        elif s or pool:
            seed = K.tax_group_seed(seed_enc, g + 1, [x[:2] for x in grp])
        else:
            seed = K.enc_group_seed(seed_enc, g)
        parts = [(x[1], x[2], 0) for x in grp] + [(pk_f, d_f, 0)] * own
        parts += [(pk_a, x[2], i) for i, x in enumerate(aud)] + [(pk_c, x[2], i) for i, x in enumerate(c)]
        r, e1, e2, _ = K.enc_sample(seed, len(parts))
        u, vs = K.encrypt([x[0] for x in parts], [x[1] for x in parts], r, e1, e2, [x[2] for x in parts])
        o["us"].append(u), o["rs"].append(r), o["e1s"].append(e1), o["seeds"].append(seed)
        a0, c0 = n + own, n + own + len(aud)
        o["vs"] += vs[:n]
        o["e2"] += e2[:n]
        if own:
            o["v_f"], o["e2_f"] = vs[n], e2[n]
        o["v_as"] += vs[a0:c0]
        o["e2_a"] += e2[a0:c0]
        o["v_cs"] += vs[c0:]
        o["e2_c"] += e2[c0:]
    if s and not pool:
        r, e1, e2, _ = K.enc_sample(seed_enc, 1)
        u, vs = K.encrypt([pk_f], [d_f], r, e1, e2)
        o["u_f"], o["v_f"], o["e2_f"] = u, vs[0], e2[0]
        o["rs"].append(r), o["e1s"].append(e1)
    return o


def parse(op, stmt):
    """pqz-stmt's parse_aud2, in its order; the returned dict's `form` is one of FORMS"""
    if stmt[:32] != TAGS[op]:
        raise ValueError("opTag does not belong to op")
    ids = {v: i for i, v in enumerate(IDS.values())}
    if stmt[32:64] not in ids:
        raise ValueError("unknown proofSystemId")
    s, taxed = ids[stmt[32:64]], op == OP_TAXED
    if len(stmt) < K.HEADER_BYTES + (384 if taxed else 32):
        raise ValueError("length")
    h = {k: stmt[32 * i : 32 * i + 32] for i, k in enumerate(K.HEADER)}
    a = int.from_bytes(h["auditorOn"], "big")
    if a > 1:
        raise ValueError("auditorOn does not match the length")
    b = {k: stmt[K.HEADER_BYTES + 32 * i :][:32] for i, k in enumerate(K.TAX_BLOCK if taxed else ["payId"])}
    fee = int(taxed and any(b["feePayee"]))
    m = 2 + fee if taxed else 1 if s else int.from_bytes(h["recipient"], "big")
    f = (op, s, fee, a, m)
    if f not in FORMS:
        raise ValueError("M not a built leg count")
    if len(stmt) != stmt_len(f):
        raise ValueError("length")
    if taxed:
        for k, top in K.TAX_NUM.items():
            if int.from_bytes(b[k], "big") > top:
                raise K.NonCanonical(f"TaxWord({k})")
        for k in ("feeRateLo", "feeFloor"):
            if not fee and any(b[k]):
                raise K.NonCanonical(k + " must be 0")
    K._scalar(h["fee"], "fee")
    K._scalar(h["amount"], "amount")
    if h["salt"][:16] != bytes(16):
        raise K.NonCanonical("salt word not 16 zero bytes || salt")
    for k, on in (("toUA", taxed), ("amount", True), ("recipient", taxed or s)):
        if on and any(h[k]):
            raise K.NonCanonical(k + " must be 0")
    K.dec_coeffs(stmt[K.HEADER_BYTES + 32 * len(b) :])
    return dict(h, op="AUD2", form=f, block=b)


def parse_disclosure(stmt):
    """C's disclosure (SAU-0050): op 5's rules with the kind byte 3 and a window below S_AUD"""
    if stmt[32:64] != IDS["pqzl_aud2"]:
        raise ValueError("unknown proofSystemId")
    if len(stmt) != 288 + 2 * K.PK_BYTES + K.V_BYTES:
        raise ValueError("length")
    w = {k: stmt[32 * i : 32 * i + 32] for i, k in enumerate(K.DISC)}
    K._scalar(w["amount"], "amount")
    k = int.from_bytes(w["kind"], "big")
    if k >> 16 or k >> 8 >= K.S_AUD or k & 255 != 3:
        raise ValueError("kind")
    K.dec_coeffs(stmt[288:])
    return dict(w, op=DISCLOSE)


def parse_any(op, stmt):
    """the forms of this file, or None for a statement of the forms before them"""
    if op in (OP, OP_TAXED):
        return parse(op, stmt)
    if op == 5 and stmt[:32] == TAGS[5]:
        return parse_disclosure(stmt)
    return None


def hexd(x):
    return bytes.fromhex(x)


def check_row(bad, at, r, st, wit):
    """the fields every honest row has, from the rebuilt statement and witness"""
    K.cmp(bad, f"{at} stmt", (r["stmt"], r["stmt_keccak"]), (st.hex(), K.kec(st).hex()))
    K.cmp(bad, f"{at} wit", (r["wit"], r["wit_keccak"]), (wit.hex(), K.keccak256(wit).hex()))
    p = hexd(r["proof"])
    got = (r["proof_bytes"], r["proof_keccak"], r["proof_fnv"])
    K.cmp(bad, f"{at} proof", got, (len(p), K.kec(p).hex(), K.fnv(p)))
    if p[-1] == 0:
        bad.append(f"{at}: PQZL proof ends in a zero byte")
    K.cmp(bad, f"{at} expect", (r["expect"], r["precompile"]), (True, st[32:64] == IDS["pqzl_aud2"]))
    try:
        return K.decode_input(K.precompile_input(r["op"], st, p))[1]
    except K.Rejected as x:
        bad.append(f"{at}: the honest input is rejected: {x}")


def check_proofs(j, d):
    bad = []
    K.cmp(bad, "ids", j["proof_system_ids"], {k: v.hex() for k, v in IDS.items()})
    want = {"max_proof": 147456, "s_aud": K.S_AUD, "s_aud2": S_AUD2[K.SET]}
    K.cmp(bad, "params", j["params"], want)
    K.cmp(bad, "cases", [r["case"] for r in j["rows"]], [form_name(f) for f in FORMS])
    kept = {}
    for f, r in zip(FORMS, j["rows"]):
        op, s, fee, a, m = f
        at, taxed = r["case"], op == OP_TAXED
        got = (r["op"], r["id"], r["split"], r["feeLeg"], r["auditorOn"], len(r["leg_keys"]), r["groups"])
        K.cmp(bad, f"{at} form", got, (op, list(IDS)[s], s, fee, a, m, len(groups(f)) + s))
        hw = dict(zip(K.HEADER, map(hexd, r["header"])))
        extra = [hexd(x) for x in r["block"]] if taxed else [hexd(r["payId"])]
        pk_f, pks = K.key(r["pk_f"])[0], [K.key(x)[0] for x in r["leg_keys"]]
        pk_a = K.key(r["pk_a"])[0] if a else None
        K.cmp(bad, f"{at} pk_a", "pk_a" in r, bool(a))
        pk_c, am = K.key(r["pk_c"])[0], r["amounts"]
        rest = r["balance"] - int.from_bytes(hw["fee"], "big") - sum(am)
        uas = [hexd(x) for x in r["uas"]] if "uas" in r else [hw["toUA"]]
        if taxed:
            bw = dict(zip(K.TAX_BLOCK, extra))
            K.cmp(bad, f"{at} uas", uas, extra[:m])
            K.cmp(bad, f"{at} rule", K.tax_rule_ok(bw, am[0], am[1], am[2] if fee else 0), True)
        elif not s:
            K.cmp(bad, f"{at} recipientsHash", hw["toUA"], K.keccak256(b"".join(uas)))
            K.cmp(bad, f"{at} M", hw["recipient"], K.word(m))
        if "memo" in r:
            memo = K.memo_seal(hexd(r["memo_key_seed"]), hw, a, list(zip(am, uas)))
            K.cmp(bad, f"{at} memo", (r["memo"], hw["memoHash"]), (memo.hex(), K.keccak256(memo)))
        K.cmp(bad, f"{at} memo there", "memo" in r, taxed or not s)
        e = encrypt(
            f,
            [(x, y, K.digits(z)) for x, y, z in zip(uas, pks, am)],
            pk_f,
            K.digits(rest),
            pk_a,
            pk_c,
            hexd(r["seed_enc"]),
        )
        sigma = {"seed_enc": r["sigma_seed_enc"], "recipients": [r["pk_f"]], "values": [r["balance"]]}
        u_t, v_t, _ = K.enc_of(sigma)
        u_f = [e["u_f"]] if s else []
        st = b"".join([*hw.values(), *extra, pk_f, *pks, pk_a or b"", pk_c, u_t, v_t[0], *e["us"]])
        st += b"".join((u_f if taxed else []) + e["vs"] + [e["v_f"]] + e["v_as"] + e["v_cs"] + ([] if taxed else u_f))
        wit = K.key_wit(r["pk_f"]) + b"".join(K.i8(x) + K.i16(y) for x, y in zip(e["rs"], e["e1s"]))
        wit += b"".join(K.i16(x) for x in e["e2"] + [e["e2_f"]] + e["e2_a"] + e["e2_c"])
        wit += b"".join(bytes(K.digits(x)) for x in am + [rest])
        x = check_row(bad, at, r, st, wit)
        K.cmp(bad, f"{at} decoded form", x and x["form"], f)
        kept[at] = (f, e, am)
    wins, last = [], next(js for js in groups((OP, 0, 0, 1, 4)) if 3 in js)
    for r in j["disclosures"]:
        f, e, am = kept[r["of"]]
        at, leg = r["case"], r["leg"]
        g, w = next((i, leg - js.start) for i, js in enumerate(groups(f)) if leg in js)
        wins.append((r["of"], leg, w, at))
        words = [hexd(x) for x in r["words"]]
        K.cmp(bad, f"{at} window", (r["window"], words[8]), (w, K.word(3 + 256 * w)))
        K.cmp(bad, f"{at} amount", words[7], K.word(am[leg]))
        K.cmp(bad, f"{at} op", (r["op"], r["id"]), (5, "pqzl_aud2"))
        st = b"".join(words) + K.key(r["pk_c"])[0] + e["us"][g] + e["v_cs"][leg]
        x = check_row(bad, at, r, st, K.key_wit(r["pk_c"]))
        K.cmp(bad, f"{at} decoded", x and x["op"], DISCLOSE)
    # both ends of a group, the last leg with both auditors, the payee's leg of a taxed payment
    want = [
        ("aud2m80", 0, 0),
        ("aud2m80", K.S_AUD - 1, K.S_AUD - 1),
        ("aud2m41", 3, 3 - last.start),
        ("aud2t011", 0, 0),
    ]
    name = lambda of, w: f"DISCLOSE-AUD2-{'' if of == 'aud2m80' else of + '-'}w{w}"
    K.cmp(bad, "disclosed copies", wins, [(of, leg, w, name(of, w)) for of, leg, w in want])
    return bad


def check_negative(j, d):
    bad, got = [], {}
    f = K.load(d, PROOFS)
    base = {r["case"]: (r["op"], hexd(r["stmt"]), hexd(r["proof"])) for r in f["rows"] + f["disclosures"]}
    honest = {K.precompile_input(*x) for x in base.values()}
    for r in j["rows"]:
        if r["name"] in got:
            bad.append("duplicate row " + r["name"])
        b = K.apply_edits(r, {}, {c: x[2] for c, x in base.items()}, base[r["case"]])
        size = (len(b), hashlib.sha3_256(b).hexdigest())
        K.cmp(bad, r["name"] + " input", (r["input_bytes"], r["input_sha3"]), size)
        if b in honest:
            bad.append(r["name"] + ": the edits give an honest input")
        try:
            K.decode_input(b)
            why = "verify"
        except K.Rejected as x:
            why = x.args[0]
        K.cmp(bad, r["name"] + " reason", r["reason"], why)
        K.cmp(bad, r["name"] + " answers", (r["expect"], r["offchain"]), ("0", "0"))
        got[r["name"]] = r["reason"]
    every = {
        "unknown proofSystemId (zero word)": "ProofSystemId",
        "PQZL proofSystemId": "ProofSystemId",
        "PQZL split proofSystemId": "ProofSystemId",
        "PQZL tax proofSystemId": "ProofSystemId",
        "PQZL tax split proofSystemId": "ProofSystemId",
        "statement length - 1": "Length",
        "statement length + 1": "Length",
        "header cut": "Length",
        "last coefficient = q": "Coefficient",
        "empty proof": "ProofLength",
        "MAX_PROOF + 1": "ProofLength",
        "proof middle byte bit 3 flipped": "verify",
        "the last object's low bit flipped": "verify",
    }
    paid = {
        "under the twin's op": "OpTag",
        "under the other aud2 op": "OpTag",
        "auditorOn 2": "AuditorOn",
        "auditorOn flipped": "Length",
        "fee 2^64": "Fee",
        "amount 1": "MustBeZero(amount)",
        "salt high half": "Salt",
        "payId changed": "verify",
        "row 7: fee + 1": "verify",
        "pk_c low bit flipped": "verify",
        "another form's proof": "verify",
    }
    for r in f["rows"] + f["disclosures"]:
        w, c = dict(every), r["case"]
        if "of" in r:
            w |= {
                "kind 3 of another window": "verify",
                "amount + 1": "verify",
                "the other aud2 proofSystemId": "ProofSystemId",
            }
            w |= {"kind window S_AUD": "Kind", "kind 2": "Kind"}
        else:
            op, s, fee, a, m = form = next(x for x in FORMS if form_name(x) == c)
            w |= paid
            # S is the id's, never the length's: where both ids have a form of this length the other id's is decoded and refused
            swap = (op, 1 - s, fee, a, m)
            same = swap in FORMS and stmt_len(swap) == stmt_len(form)
            w["the other aud2 proofSystemId"] = "verify" if same else "Length"
            if op == OP and s:
                w["the other aud2 proofSystemId"] = "Legs"  # the word M is then read, and is 0
            if op == OP_TAXED:
                w |= {"toUA 1": "MustBeZero(toUA)", "feePayee flipped": "Length"}
                w |= {"taxRateLo over its range": "TaxWord(taxRateLo)", "row L: taxFloor + 1": "verify"}
                if fee:
                    w["row F: feeFloor + 1"] = "verify"
            if op == OP_TAXED or s:
                w["recipient 1"] = "MustBeZero(recipient)"
            else:
                w |= {"M 0": "Legs", "M 3": "Legs", "M 16": "Legs", "another built M": "Length"}
            n = 1 if op == OP_TAXED else m
            for i in range(n):
                w |= {f"v_c{i} low bit flipped": "verify", f"v_c{i} is the leg's v": "verify"}
            if n > 1:
                w["v_c0 and v_c1 swapped"] = "verify"
            if a:
                w |= {"pk_a and pk_c swapped": "verify", "v_a0 and v_c0 swapped": "verify"}
        for n, why in w.items():
            K.cmp(bad, f"row {c}: {n}", got.pop(f"{c}: {n}", None), why)
    K.cmp(bad, "rows nobody asked for", sorted(got), [])
    twins = [form_name(f) for f in FORMS if f[1] == 0 and stmt_len(f) == stmt_len((f[0], 1, *f[2:]))]
    K.cmp(bad, "two ids of one length", twins, ["aud2t001"] if K.SET == "n2048-kmax1024" else [])
    return bad


UAS = [bytes([x]) * 32 for x in (0x11, 0x22, 0x33, 0xA0, 0xC0)]
CHAIN, TOKEN = b"\xc1" * 32, b"\x70" * 20


def check_seal(bad, at, x, label, seed, named, ua, u, vs):
    cn = K.shake256(label + b"-COINS-V1" + seed + named + hexd(x["kemPk_keccak"]), 64)
    K.cmp(bad, f"{at} coins", x["coins"], cn.hex())
    K.cmp(bad, f"{at} kek_info", x["kek_info"], (label + b"-KEK-V1" + named).hex())
    h = K.kec(K.pack_stored(u) + b"".join(K.pack_stored(v) for v in vs))
    K.cmp(bad, f"{at} aad", x["aad"], (CHAIN + TOKEN + ua + x["keyVersion"].to_bytes(8, "big") + h).hex())
    K.cmp(bad, f"{at} length", len(x["opening"]), 2 * 1648)


def read_outcomes(good, of, a):
    """who reads an entry, from SAU-0023 and SAU-0024 alone. good: whether each opening opens (t, on a taxed payment x, a, c); of: the
    amounts its ciphertexts encrypt. A recipient reads its leg when its own opening opens and, with the state's auditor, that
    auditor's does and holds the same amount. C: its own part, then every such check, and the payee's amount is its own."""
    legs = [k for k in "tx" if k in of]
    hexa = lambda x: bytes(K.digits(x)).hex()
    held = [good[k] and (not a or (good["a"] and of["a"][i] == of[k][0])) for i, k in enumerate(legs)]
    skip = lambda i: f"accepted:{hexa(of[legs[i]][0])}" if held[i] else "skip"
    reads = good["c"] and all(held) and of["c"] == of["t"]
    o = {"second": "read:" + ",".join(hexa(of[k][0]) for k in legs) if reads else "unreadable", "payee": skip(0)}
    if held[0]:
        o["payee_second_reads"] = good["c"] and of["c"] == of["t"]
    if len(legs) > 1:
        o["tax_account"] = skip(1)
    if a:
        one = [f"read:{hexa(of['a'][i])}" if h else "recipient-unreadable" for i, h in enumerate(held)]
        o["auditor"] = one if good["a"] else ["unreadable"]
        o["auditor_second_reads"] = good["a"] and good["c"] and of["c"] == of["a"][:1]
    return o


def check_reads(bad, rows, entries):
    """`reads`: of each entry the honest control, each opening with one bit flipped, each ciphertext of another amount, in order.
    entries: (of, a, names: {opening: (role, leg)}, amounts, rebuild(amounts) -> (u, {opening: its vs}), openings, aad heads)"""
    want = []
    for of, a, names, amounts, rebuild, sealed, heads in entries:
        u, vs = rebuild(amounts)
        enc = {"t": amounts[:1], "x": amounts[1:2], "a": amounts[: 1 + ("x" in names)], "c": amounts[:1]}
        enc = {k: enc[k] for k in names}
        good = dict.fromkeys(names, True)
        want.append((of, "control", None, None, {}, read_outcomes(good, enc, a)))
        for k in names:
            want.append((of, f"O_{k}: one bit", k, None, {}, read_outcomes(good | {k: False}, enc, a)))
        # the leg whose amount a changed ciphertext encrypts
        edits = [("t", "t", 0), ("x", "x", 1), ("a", "a", 0), ("c", "c", 0)]
        if "x" in names:
            edits[2:3] = [("a0", "a", 0), ("a1", "a", 1)]
        for n, k, leg in edits:
            if k not in names:
                continue
            am = [x + (i == leg) for i, x in enumerate(amounts)]
            u2, vs2 = rebuild(am)
            K.cmp(bad, f"reads {of} v_{n} u", u2, u)
            now = enc | {k: am[: len(enc[k])] if k == "a" else [am[leg]]}
            h = K.kec(K.pack_stored(u) + b"".join(K.pack_stored(v) for v in vs2[k]))
            new = {"amounts": am, "vs": [v.hex() for v in vs2[k]], "aad": (heads[k] + h).hex()}
            want.append((of, f"v_{n}: another amount, its opening honest", k, vs2[k], new, read_outcomes(good, now, a)))
            K.cmp(bad, f"reads {of} v_{n} changed", vs2[k] != vs[k], True)
        for w in want:
            if w[0] == of and w[2]:
                role, leg = names[w[2]]
                w[4].update({"role": role} | ({} if leg is None else {"leg": leg}), honest=sealed[w[2]])
    K.cmp(bad, "reads rows", len(rows), len(want))
    for r, (of, case, k, vs, new, out) in zip(rows, want):
        at, honest = f"reads {of} {case}", new.pop("honest", None)
        got = {x: y for x, y in r.items() if x != "opening"}
        for x in sorted(got.keys() | {"of", "case"} | new.keys() | out.keys()):
            K.cmp(bad, f"{at} {x}", got.get(x), ({"of": of, "case": case} | new | out).get(x))
        K.cmp(bad, f"{at} opening given", "opening" in r, k is not None)
        if k is None or "opening" not in r:
            continue
        # the KEM and AES-256-GCM are the generator's: a flipped bit, or the honest opening but for the tag over the other aad
        x, y = hexd(r["opening"]), hexd(honest)
        K.cmp(bad, f"{at} opening length", len(x), len(y))
        if vs is None:
            diff = int.from_bytes(x, "big") ^ int.from_bytes(y, "big")
            K.cmp(bad, f"{at} opening", diff.bit_count(), 1)
        else:
            K.cmp(bad, f"{at} opening", (x[:-16], x[-16:] != y[-16:]), (y[:-16], True))


def check_opening(j, d):
    bad, entries = [], []

    def entry(of, a, names, amounts, rebuild, openings, uas):
        """for check_reads"""
        head = lambda x, ua: CHAIN + TOKEN + hexd(ua) + x["keyVersion"].to_bytes(8, "big")
        sealed = {k: x["opening"] for k, x in zip(names, openings)}
        heads = {k: head(x, ua) for k, x, ua in zip(names, openings, uas)}
        entries.append((of, a, names, amounts, rebuild, sealed, heads))

    for a, r in enumerate(j["legs"]):
        at, dg = f"leg A{a}", K.digits(r["amount"])
        K.cmp(bad, f"{at} auditorOn", r["auditorOn"], a)
        pk_t, pk_a = K.key(r["pk_t"])[0], K.key(r["pk_a"])[0] if a else None
        pk_f, pk_c = K.key(r["pk_f"])[0], K.key(r["pk_c"])[0]
        build = lambda dg, r=r, pks=(pk_t, pk_f, pk_a, pk_c), a=a: encrypt(
            (OP, 1, 0, a, 1),
            [(hexd(r["toUA"]), pks[0], dg)],
            pks[1],
            K.digits(r["new_balance"]),
            pks[2],
            pks[3],
            hexd(r["seed_enc"]),
        )
        e = build(dg)
        vs = e["vs"] + e["v_as"] + e["v_cs"]
        K.cmp(bad, f"{at} seed_leg", r["seed_leg"], e["seeds"][0].hex())
        K.cmp(bad, f"{at} leg", (r["u_keccak"], r["vs"]), (K.kec(e["us"][0]).hex(), [v.hex() for v in vs]))
        K.cmp(bad, f"{at} own", (r["u_f_keccak"], r["v_f"]), (K.kec(e["u_f"]).hex(), e["v_f"].hex()))
        uas = [r["toUA"]] + [r["auditorUA"]] * a + [r["secondAuditorUA"]] if a else [r["toUA"], r["secondAuditorUA"]]
        roles = [0, 1, 2] if a else [0, 2]
        K.cmp(bad, f"{at} readers", [x["role"] for x in r["openings"]], roles)
        for x, ua, v in zip(r["openings"], uas, vs):
            named = bytes([x["role"]])
            check_seal(
                bad,
                f"{at} role {x['role']}",
                x,
                b"SCAAS-PQZ-OPEN-AUD2",
                e["seeds"][0],
                named,
                hexd(ua),
                e["us"][0],
                [v],
            )

        def rebuild(am, build=build, keys="tac" if a else "tc"):
            e = build(K.digits(am[0]))
            return e["us"][0], {k: [v] for k, v in zip(keys, e["vs"] + e["v_as"] + e["v_cs"])}

        names = {"t": (0, None)} | ({"a": (1, None)} if a else {}) | {"c": (2, None)}
        entry(f"leg A{a}", a, names, [r["amount"]], rebuild, r["openings"], uas)
    K.cmp(bad, "legs", len(j["legs"]), 2)

    cases = []
    for r in j["taxed"]:
        at, pool = r["case"], "seed_pay" in r
        m, a, uas = len(r["leg_keys"]), int("auditorUA" in r), [hexd(x) for x in r["uas"]]
        cases.append((pool, m == 3, bool(a)))
        pks = [K.key(x)[0] for x in r["leg_keys"]]
        f = (OP_TAXED, 1, m - 2, a, m)
        build = lambda amounts, r=r, f=f, uas=uas, pks=pks, a=a, pool=pool: encrypt(
            f,
            [(x, y, K.digits(z)) for x, y, z in zip(uas, pks, amounts)],
            None if pool else K.key(r["pk_f"])[0],
            None if pool else K.digits(r["new_balance"]),
            K.key(r["pk_a"])[0] if a else None,
            K.key(r["pk_c"])[0],
            hexd(r["seed_pay" if pool else "seed_enc"]),
            pool,
        )
        e = build(r["amounts"])
        us = e["us"] + ([] if pool else [e["u_f"]])
        K.cmp(bad, f"{at} seed_grp", r["seed_grp"], [x.hex() for x in e["seeds"]])
        K.cmp(bad, f"{at} u", r["u_keccak"], [K.kec(x).hex() for x in us])
        got = (r["v"], r["v_a"], r["v_c"])
        K.cmp(bad, f"{at} v", got, tuple([x.hex() for x in e[k]] for k in ("vs", "v_as", "v_cs")))
        want = [(0, 0), (0, 1)] + [(1, 1)] * a + [(2, 1)] + [(0, 2)] * (m == 3) + [(1, 2)] * (a and m == 3)
        K.cmp(bad, f"{at} readers", [(x["role"], x["leg"]) for x in r["openings"]], want)
        for x in r["openings"]:
            role, leg = x["role"], x["leg"]
            g = leg - 1 if role else leg // 2
            ua = hexd(r["auditorUA"]) if role == 1 else hexd(r["secondAuditorUA"]) if role else uas[leg]
            vs = [e["vs"][leg]] if not role else e["v_cs"] if role == 2 else e["v_as"][2 * g : 2 * g + 2]
            named = bytes([role, leg])
            check_seal(
                bad, f"{at} {role} {leg}", x, b"SCAAS-PQZ-OPEN-TAX-AUD2", e["seeds"][g], named, ua, e["us"][g], vs
            )
        if not pool:

            def rebuild(am, build=build, a=a):
                e = build(am)
                return e["us"][0], {
                    "t": e["vs"][:1],
                    "x": e["vs"][1:2],
                    **({"a": e["v_as"][:2]} if a else {}),
                    "c": e["v_cs"],
                }

            names = {"t": (0, 0), "x": (0, 1)} | ({"a": (1, 1)} if a else {}) | {"c": (2, 1)}
            ua4 = r["uas"][:2] + ([r["auditorUA"]] if a else []) + [r["secondAuditorUA"]]
            entry(at, a, names, r["amounts"], rebuild, r["openings"], ua4)
        meta = hexd(r["payNo"]) + bytes(64) + K.word(128) + bytes(32)  # payNo, save, schema, an empty body
        pid = K.keccak256(b"scaas.pay.meta.v3" + hexd(r["payId_salt"]) + K.keccak256(meta))
        K.cmp(bad, f"{at} payId", r["payId"], pid.hex())
        K.cmp(bad, f"{at} sealed_ref length", len(r["sealed_ref"]), 160)
    want = [
        (p, *x) for p in [False, True][: 1 + K.pool_mods()[0].has_pool(K.SET)] for x in ((True, True), (False, False))
    ]
    K.cmp(bad, "taxed rows", cases, want)
    check_reads(bad, j["reads"], entries)

    # the payout's parent seeds (SAU-0026, SAU-0028)
    seen = []
    for i, r in enumerate(j["payout_seeds"]):
        aud, c = r.get("auditor"), r["secondAuditor"]
        seen.append((r["opening"], len(r["legs"]) - 2, int(aud is not None)))
        key = lambda p: K.kec(K.key(p["key"])[0]) + p["keyVersion"].to_bytes(8, "big")
        ka = key(aud) if aud else K.keccak256(b"") + bytes(8)
        spent = b"".join(hexd(r[k]) for k in ("chainUid", "token", "nullifier", "salt"))
        to, tail = r["legs"][0], hexd(c["ua"]) + key(c)
        kems = [to, *([aud] if aud else []), c] if r["opening"] else []
        out = spent + hexd(to["ua"]) + key(to) + ka + (hexd(aud["ua"]) if aud else bytes(32)) + tail
        out += b"".join(hexd(p["kemPk_keccak"]) for p in kems)
        pay = spent + b"".join(hexd(p["ua"]) + key(p) for p in r["legs"]) + ka + tail
        pay += hexd(c["kemPk_keccak"]) if r["opening"] else b""
        prk = hmac.new(bytes(32), hexd(r["fvkSeed"]), hashlib.sha256).digest()
        for k, info in (
            ("seed_out", b"SCAAS-PQZ-POOL-OUT-AUD2-V1" + out),
            ("seed_pay", b"SCAAS-PQZ-POOL-TAX-OUT-AUD2-V1" + pay),
        ):
            K.cmp(bad, f"payout seeds {i} {k}", r[k], K.hkdf_expand(prk, info, 32).hex())
    want = [(o, f, a) for o in (0, 1) for f in (0, 1) for a in (0, 1)] if K.pool_mods()[0].has_pool(K.SET) else []
    K.cmp(bad, "payout seed rows", seen, want)
    return bad


def check_pool_stmts(j, d):
    """stmts-aud2.json, ops 20 to 22 (SAU-0026, SAU-0028): each tag of the set under both matrices once; the layout, tag, id,
    opening-only mark, fixed words, canonical coefficients and pi; every field but the tag, the id, ctx, pk_c and v_c that of
    the twin payout in stmts.json where the set has one with the same groups. Limit: v_c under pk_c is the proofs' and
    pqz-pool-vectors --check's, as every witness-derived word of the pool's rows"""
    gs, gph = K.pool_mods()
    bad = []
    lay = dict(gs.pool_aud2_layouts(K.SET) + gs.pool_tax_aud2_layouts(K.SET))
    ids = {20: gs.pool_aud2_ids(K.SET), 21: gs.pool_aud2_ids(K.SET), 22: gs.pool_tax_aud2_ids(K.SET)}
    op_of = {nm: op for nm, op, _ in gs.POOL_AUD2_OPS}
    only = gs.OPENING_ONLY.get(K.SET, ())
    twins = {(r["relation"], r["flags"], r["matrix"]): r for r in K.load(d, "stmts.json")["rows"]}
    twin_lay = dict(gs.pool_layouts(K.N) + gs.pool_tax_layouts(K.SET))
    key = lambda r: (f"SCAAS-PQZ-OP-POOL-{r['relation']}-{r['flags']}-V1", r["matrix"])  # noqa: E731
    got = [key(r) for r in j["rows"]]
    want = [(pre, m) for pre in lay for m in gs.POOL_MATRICES]
    if sorted(got) != sorted(want):
        return [f"rows {sorted(set(want) ^ set(got))} missing, unknown or twice"]
    for r in j["rows"]:
        rel, fl, m = r["relation"], r["flags"], r["matrix"]
        tag, (pre, _), st, op = f"{rel} {fl} {m}", key(r), hexd(r["stmt"][2:]), op_of.get(rel, 22)
        fs = lay[pre]
        K.cmp(bad, f"{tag} length", (len(st), r["stmtLen"]), (fs[-1][2] + fs[-1][1],) * 2)
        fv = {nm: st[off : off + w] for nm, w, off in fs}
        K.cmp(bad, f"{tag} op", r["op"], op)
        K.cmp(bad, f"{tag} opTag", (fv["opTag"].hex(), r["opTag"][2:]), (K.keccak256(pre.encode()).hex(),) * 2)
        K.cmp(bad, f"{tag} id", (fv["proofSystemId"].hex(), r["psid"][2:]), (ids[op][m][1].hex(),) * 2)
        K.cmp(bad, f"{tag} openingOnly", r["openingOnly"], f"{rel}-{fl}" in only)
        for k, v in K.POOL_FIX.items():
            K.cmp(bad, f"{tag} {k}", fv[k].hex(), v.hex())
        for nm, w, _ in fs:
            if (nm in K.POOL_FIELD_WORDS or nm.startswith(K.POOL_KEYS)) and any(x >= K.Q for x in K.be64s(fv[nm])):
                bad.append(f"{tag} {nm}: a word >= q")
        pi = gph.expand(b"SCAAS-POOL-DOM-V0" + K.POOL_FIX["chainUid"] + K.POOL_FIX["token"][12:], 6, K.pool_hash(m))
        K.cmp(bad, f"{tag} pi", K.be64s(fv["pi"]), pi)
        t = twins.get((rel.removesuffix("-AUD2"), fl, m))
        if t is None:
            continue
        own, tst = [n for n in fv if n.startswith(("pk_c", "v_c"))], hexd(t["stmt"][2:])
        tv = {nm: tst[off : off + w] for nm, w, off in twin_lay[pre.replace("-AUD2", "")]}
        K.cmp(bad, f"{tag} C's fields", len(own), 2)
        if sum(n.startswith("u") for n in tv) != sum(n.startswith("u") for n in fv):
            continue  # another split of the legs
        # by position: op 22 names its groups u_1, u_2 (SAU-0028), op 17 u_pay, u_fee
        tname = {"u_1": "u_pay", "u_2": "u_fee"} if op == 22 else {}
        rest = [n for n in fv if n not in own]
        K.cmp(bad, f"{tag} field names", [tname.get(n, n) for n in rest], list(tv))
        for nm, tn in zip(rest, tv):
            if nm not in ("opTag", "proofSystemId", "ctx"):
                K.cmp(bad, f"{tag} {nm} = the twin's {tn}", fv[nm] == tv[tn], True)
    return bad
