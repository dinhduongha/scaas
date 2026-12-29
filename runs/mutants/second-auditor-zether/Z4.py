# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z4: the Solidity verifiers of the four forms with a second auditor: `Z_TX2` and `Z_TX_TAX2` (one library), the pool's
hidden withdraw and its taxed withdraw (SAU-0010 to SAU-0014, SAU-0033). No row for `c != 0` and `e != 0`: only a hash that is
0 mod `r` would show them. None for `M = 0` in `_legs`: that value is the refusal itself."""

_EVM = "smartcontracts/evm/src/zether"
_T1 = "test/zether/ZetherSecondAuditorVerifier.t.sol"
_T2 = "test/zether/ZetherSecondAuditorTaxVerifier.t.sol"
_T3 = "test/zether/pool/PoolSecondAuditorCredit.t.sol"
_T4 = "test/zether/pool/PoolSecondAuditorTax.t.sol"


def _tx(old, new):
    return [(f"{_EVM}/ZetherSecondAuditorVerifier.sol", old, new)]


def _shared(old, new):
    return [(f"{_EVM}/ZetherFold.sol", old, new)]


def _hidden(old, new):
    return [(f"{_EVM}/pool/ZetherPoolSecondAuditorVerifier.sol", old, new)]


def _taxed(old, new):
    return [(f"{_EVM}/pool/ZetherPoolSecondAuditorTaxVerifier.sol", old, new)]


_neg1 = forge(_T1, "test_aud2_negatives")
_kat1 = forge(_T1, "test_aud2_negativesFold")
_enc1 = forge(_T1, "test_aud2_encodings")
_dom1 = forge(_T1, "test_aud2_domain")
_fold1 = forge(_T1, "test_aud2_foldWeights")
_shape2 = forge(_T2, "test_aud2Tax_negatives_shape")
_words2 = forge(_T2, "test_aud2Tax_negatives_words")
_every2 = forge(_T2, "test_aud2Tax_everyRowVerifies")
_kat2 = forge(_T2, "test_aud2Tax_negativesFold")
_enc2 = forge(_T2, "test_aud2Tax_encodings")
_second2 = forge(_T2, "test_aud2Tax_negatives_second")
_list2 = forge(_T2, "test_aud2Tax_rangeListIsTheBuiltRule")
_neg3 = forge(_T3, "test_aud2_negatives")
_seq3 = forge(_T3, "test_aud2_transcript")
_every3 = forge(_T3, "test_aud2_everyRowVerifies")
_ids3 = forge(_T3, "test_aud2_identitiesAndAliases")
_neg4 = forge(_T4, "test_aud2PoolTax_negatives")
_kat4 = forge(_T4, "test_aud2PoolTax_negativesFold")
_seq4 = forge(_T4, "test_aud2PoolTax_transcriptAndWeights")
_every4 = forge(_T4, "test_aud2PoolTax_everyPaymentVerifies")
_built4 = forge(_T4, "test_aud2PoolTax_builtRefusals")
_list4 = forge(_T4, "test_aud2PoolTax_rangeListIsTheBuiltVerifiers")

_E6 = "if (k.aud) F.eq(x, [F.SLOT_G, k.s + Y_A, y + 2, a + 2], [zv, zt, nc, r1], 4);"
_E6P = "if (k.aud || second) F.eq(x, [F.SLOT_G, y + 3, a + 3, 0], [zt, nc, r1, 0], 3);"
_E6S = "if (second) F.eq(x, [F.SLOT_G, k.s + Y_C, y + 4, a + 4], [zv, zt, nc, r1], 4);"
_E6P_SHARED = """if (k.aud || second) {
            F.term(x, F.SLOT_G, zt);
            F.term(x, y + 3, nc);
            F.term(x, a + 3, r1);
        }"""
_E5 = """        F.term(x, s + C_DEB, x.c);
        F.term(x, a + 4, r1);
        uint256 zb = addmod(z[2], mulmod(x.c, k.fee, F.R), F.R);
        F.eq(x, [F.SLOT_G, s + D_ACC, s + D_OUT, s + C_ACC], [zb, z[0], F.R - z[0], nc], 4);
"""
_L5 = """        F.term(k.x, a + CCP_W, ne);
        F.eq(k.x, [a + B1, a + B1 + 1, a + B1 + 2, a + _i1(k.m) + 1], [zw, z[n - 2], z[n - 1], r1], 4);
"""
_L3 = "if (k.aud || j == 0) F.eq(k.x, [F.SLOT_G, i + 2, y + 3, 0], [zt, r1, ne, 0], 3);"
_L4 = "if (k.aud) F.eq(k.x, [F.SLOT_G, k.a + Y_A, i + 3, y + 2], [zv, zt, r1, ne], 4);"
_L7 = "if (j == 0) F.eq(k.x, [F.SLOT_G, c, c + 2, c + 1], [zv, zt, r1, ne], 4);"
_CWA = "(_o(w.yA) || _zero(abi.encode(g, s.zW, w.yA, s.zT, s.a4, R - 1, c.cWa, ne)))"
_DWA = "_zero(abi.encode(g, s.zT, s.a3, R - 1, c.dWa, ne))"
_CWA2 = "_zero(abi.encode(g, s.zW, w.yC, s.zT, s.a6, R - 1, c.cWa2, ne))"

TASKS["Z4"] = [
    # ---- Z_TX2
    ("tx-second-line-shares-a-weight", _tx(_E6P, _E6P_SHARED), _neg1, "E6'_0 and E6''_0 off by opposite points: ACCEPTED"),
    ("tx-second-line-dropped", _tx(_E6S, ""), _neg1, "E6''_0: C_aud2 of another amount: ACCEPTED"),
    ("tx-shared-line-dropped", _tx(_E6P, ""), _neg1, "E6'_0: D_aud of another t: ACCEPTED"),
    ("tx-shared-line-with-the-state-only", _tx(_E6P, _E6P.replace("k.aud || second", "k.aud")), _neg1, "E6'_0: D_aud of another t, no state's copy: ACCEPTED"),
    ("tx-state-line-dropped", _tx(_E6, ""), _neg1, "E6_0: C_aud of another amount: ACCEPTED"),
    ("tx-gap-for-the-skipped-line", _tx(_E6, _E6 + " else F.next(x);"), _fold1, "E6'_0: "),
    ("tx-key-zero", _tx("|| yc == F.O || yc == yf", "|| yc == yf"), _neg1, "Y_c = O: ACCEPTED"),
    ("tx-key-the-senders", _tx("|| yc == F.O || yc == yf", "|| yc == F.O"), _neg1, "Y_c is the sender's key: ACCEPTED"),
    ("tx-key-a-payees", _tx("|| y == yf || y == yc ||", "|| y == yf ||"), _neg1, "Y_c is payee 0's key: ACCEPTED"),
    ("tx-key-the-states-auditors", _tx(" || yc == h[Y_A]) return false;", ") return false;"), _neg1, "Y_c = Y_a: ACCEPTED"),
    ("tx-auditor-the-senders", _tx("        if (yf == ya) return false;\n", ""), _neg1, "Y_a is the sender's key: ACCEPTED"),
    ("tx-auditor-a-payees", _tx(" || y == ya) return false;", ") return false;"), _neg1, "Y_a is payee 0's key: ACCEPTED"),
    ("tx-fee-any", _tx("        if (_num(st, FEE_AT) >= L.W64) return 0;\n", ""), _dom1, "the fee plus r: ACCEPTED"),
    ("tx-copy-zero", _tx("        if (second && h[i + 4] == F.O) return false;\n", ""), _neg1, "C_aud2_0 = O: ACCEPTED"),
    ("tx-shared-point-zero", _tx("        if ((h[i + 3] != F.O) != (k.aud || second)) return false;\n", ""), _neg1, "D_aud_0 = O: ACCEPTED"),
    ("tx-copy-on-two-legs", _tx("            if (second && h[e + 4] == h[i + 4]) return false;\n", ""), _neg1, "one C_aud2 on two legs: ACCEPTED"),
    ("tx-one-t-on-two-legs", _tx("            if (h[e + 3] == h[i + 3] && h[i + 3] != F.O) return false;\n", ""), _neg1, "one t on two legs: ACCEPTED"),
    ("tx-state-copy-without-its-auditor", _tx("        if (!k.aud && h[i + 2] != F.O) return false;\n", ""), _neg1, "C_aud_0 without the state's auditor: ACCEPTED"),
    ("tx-free-commitment", _tx("            if (keccak256(proof[at:at + P]) != F.O) return false;\n", ""), _neg1, "A_aud_0 without the state's auditor: ACCEPTED"),
    ("tx-two-legs-to-one-key", _tx("                if (h[_y(k, o)] == y) return false;\n", ""), forge(_T1, "test_aud2_builtRefusals"), "two legs to one key"),
    ("tx-the-built-id", _tx(" || bytes32(st[32:]) != ID) return 0;", ") return 0;"), _dom1, "the built proof system id: ACCEPTED"),
    ("tx-any-op-tag", _tx("(op != OP_HASH && op != OP_BUNDLE) || bytes32(st[32:]) != ID", "bytes32(st[32:]) != ID"), _dom1, "the built op tag: ACCEPTED"),
    ("tx-a-commitment-not-absorbed", _tx('"sigma.commit", proof[:n]);', '"sigma.commit", proof[:n - P]);'), _fold1, "the state"),
    ("tx-weights-before-the-responses", _tx('F.open(k.x, st, "sigma.c", proof)', 'F.open(k.x, st, "sigma.c", proof[:n])'), _fold1, "rho"),
    ("tx-second-line-dropped-fold", _tx(_E6S, ""), _kat1, "the fold holds the line under its weight"),
    ("tx-state-line-shifted-fold", _tx(_E6, _E6 + " else F.next(x);"), _kat1, "the fold holds the line under its weight"),
    ("tx-e1-dropped", _tx("        F.eq(x, [F.SLOT_G, s, a + 1, 0], [z[0], nc, r1, 0], 3);\n", ""), _neg1, "E1: another account's debit: ACCEPTED"),
    ("tx-e2-dropped", _tx("        F.eq(x, [F.SLOT_G, s + D_OUT, a + 2, 0], [z[1], nc, r1, 0], 3);\n", ""), _neg1, "E2: a D_out no payee opens with: ACCEPTED"),
    ("tx-e3-dropped", _tx("        F.eq(x, [F.SLOT_G, y, y + 1, a + 1], [zv, k.z[1], nc, r1], 4);\n", ""), _neg1, "E3_0: C_out of another amount: ACCEPTED"),
    ("tx-e4-dropped", _tx("        F.eq(x, [F.SLOT_G, s, s + C_DEB, a + 3], [zv, z[1], nc, r1], 4);\n", ""), _neg1, "E4: debits less than it credits: ACCEPTED"),
    ("tx-e5-dropped", _tx(_E5, ""), _neg1, "E5: money from nothing: ACCEPTED"),
    ("tx-e7-dropped", _tx("        F.eq(x, [F.SLOT_G, F.SLOT_HB, a, a + (second ? 5 : 4)], [zv, k.z[5 + 3 * j], nc, r1], 4);\n", ""), _neg1, "E7_0: V_v not opened: ACCEPTED"),
    ("tx-e8-dropped", _tx("        F.eq(x, [F.SLOT_G, F.SLOT_HB, a, a + 5], [z[2], z[3], nc, r1], 4);\n", ""), _neg1, "E8: V_b not opened: ACCEPTED"),
    ("tx-alias-response", _shared("            if (z[i] >= R) return (z, false);\n", ""), _enc1, "arithmetic underflow or overflow"),  # E5's `R - z_x` on the first response
    ("tx-recipients-any", _tx("m == 0 || m > MAX_RECIPIENTS ||", "m == 0 ||"), forge(_T1, "test_aud2_mostRecipients"), "M = 17"),
    ("tx-proof-length-any", _tx("        if (pr.length != (6 + 6 * m) * P + (4 + 3 * m) * 32 + (m + 1) * (16 * P + 160)) return 0;\n", ""), _enc1, "a byte more"),
    # ---- Z_TX_TAX2
    ("tax-second-line-dropped-fold", _tx(_E6S, ""), _kat2, "the fold holds each line under its weight"),
    ("tax-proof-length-any", _tx("        if (proof.length != _sigmaBytes(k) + L.proofBytes(l)) return false;\n", ""), _enc2, "a byte more"),
    ("tax-second-line-shares-a-weight", _tx(_E6P, _E6P_SHARED), _second2, "E6Prime_0 and E6Second off by opposite points: ACCEPTED"),
    ("tax-copy-on-every-leg", _tx("return !k.tax || j == 0;", "return true;"), _every2, "array out-of-bounds access"),
    ("tax-free-shared-commitment", _tx("keccak256(proof[at + P:at + 2 * P]) != F.O || k.z[6 + 3 * j] != 0", "k.z[6 + 3 * j] != 0"), _shape2, "A_Daud_1: ACCEPTED"),
    ("tax-free-response", _tx("keccak256(proof[at + P:at + 2 * P]) != F.O || k.z[6 + 3 * j] != 0", "keccak256(proof[at + P:at + 2 * P]) != F.O"), _shape2, "z_t1: ACCEPTED"),
    ("tax-free-state-commitment", _tx("            if (keccak256(proof[at:at + P]) != F.O) return false;\n", ""), _shape2, "A_aud_0: ACCEPTED"),
    ("tax-words-any", _tx("L.inRange(w) && _num", "_num"), _words2, "TaxRateLo 1: ACCEPTED"),
    ("tax-fee-any", _tx("_num(s, FEE_AT) < L.W64 && class_", "class_"), _words2, "Fee: ACCEPTED"),
    ("tax-class-any", _tx(" && class_ <= MAX_CLASS)", ")"), _words2, "TaxClass 17: ACCEPTED"),
    ("tax-fee-not-in-the-balance", _tx("        k.fee = _num(statement, FEE_AT);\n", ""), _every2, "M = 2, C alone, a public fee"),
    ("tax-wide-in-a-byte", _tx("uint256(128) : 64", "128 : 64"), _every2, "arithmetic underflow or overflow"),
    ("tax-list-always-wide", [(f"{_EVM}/ZetherTaxRanges.sol", "        return (!_exact(w)", "        return true || (!_exact(w)")], _list2, "wide"),
    # ---- the pool's hidden withdraw
    ("hidden-shared-line-with-the-state-only", _hidden(_DWA, f"(_o(w.yA) || {_DWA})"), _neg3, "dWa of another randomness, C alone: 0x00000000"),
    ("hidden-second-line-dropped", _hidden(f"\n            && {_CWA2}", ""), _neg3, "cWa2 of another amount, both auditors: 0x00000000"),
    ("hidden-state-line-dropped", _hidden(f"\n            && {_CWA}", ""), _neg3, "cWa of another amount: 0x00000000"),
    ("hidden-shared-point-zero", _hidden(" || _o(c.dWa) || _o(c.cWa2))", " || _o(c.cWa2))"), _neg3, "dWa is O: 0x00000000"),
    ("hidden-copy-zero", _hidden(" || _o(c.dWa) || _o(c.cWa2))", " || _o(c.dWa))"), _neg3, "cWa2 is O: 0x00000000"),
    ("hidden-a3-zero", _hidden(" || _o(s.a3) ||", " ||"), _neg3, "a3 is O: 0x00000000"),
    ("hidden-a6-zero", _hidden(" || _o(s.a5) || _o(s.a6))", " || _o(s.a5))"), _neg3, "a6 is O: 0x00000000"),
    ("hidden-a4-presence", _hidden(" || _o(s.a4) != alone)", ")"), _neg3, "a4 is O with the state's copy: 0x00000000"),
    ("hidden-state-copy-presence", _hidden("if (_o(c.cWa) != alone || ", "if ("), _ids3, "[FAIL: 10]"),
    ("hidden-key-zero", _hidden("if (_o(w.yC) || h ==", "if (h =="), _neg3, "Y_c is O: 0x00000000"),
    ("hidden-key-the-payees", _hidden(" || h == keccak256(abi.encode(w.yRcpt))", ""), _neg3, "Y_c is the payee's key: 0x00000000"),
    ("hidden-key-the-states-auditors", _hidden(" || h == keccak256(abi.encode(w.yA))", ""), _neg3, "Y_c is the state's auditor's key: 0x00000000"),
    ("hidden-key-of-another-ua", _hidden("        if (ZetherTypes.UA.unwrap(ZetherTypes.toUA(yC)) != w.secondAuditorUA) return false;\n", ""), _neg3, "secondAuditorUA is not Y_c's, proved so: 0x00000000"),
    ("hidden-alias-response", _hidden(" && s.zT < R", ""), _ids3, "z + r"),
    ("hidden-key-not-absorbed", _hidden('        st = _pt(st, "Y_c", w.yC);\n', ""), _seq3, "the last absorb"),
    ("hidden-ua-not-absorbed", _hidden('        st = T.absorb(st, "secondAuditorUA", abi.encode(w.secondAuditorUA));\n', ""), _seq3, "the last absorb"),
    ("hidden-copy-not-absorbed", _hidden('        st = _pt(st, "cWa2", c.cWa2);\n', ""), _seq3, "the last absorb"),
    ("hidden-a6-not-absorbed", _hidden('        st = _pt(st, "a6", s.a6);\n', ""), _seq3, "the last absorb"),
    ("hidden-the-twins-init", _hidden("SCAAS-ZETHER-POOL-CREDIT-AUD2-V1", "SCAAS-ZETHER-POOL-CREDIT-V1"), _seq3, "the last absorb"),
    ("hidden-credit-hash-without-the-copy", _hidden("keccak256(abi.encode(credit))", "keccak256(abi.encode(credit.cW, credit.dW, credit.cWa, credit.dWa, credit.cCpW))"), _every3, "SAU-0033's digest"),
    ("hidden-line-of-dw-dropped", _hidden("_zero(abi.encode(g, s.zS, s.a1, R - 1, c.dW, ne))\n            && ", ""), _neg3, "dW of another randomness: 0x00000000"),
    ("hidden-line-of-cw-dropped", _hidden("\n            && _zero(abi.encode(g, s.zW, w.yRcpt, s.zS, s.a2, R - 1, c.cW, ne))", ""), _neg3, "cW of another amount: 0x00000000"),
    ("hidden-line-of-ccpw-dropped", _hidden("\n            && _zero(abi.encode(b.b1, s.zW, b.b2, s.zR0, b.b3, s.zR1, s.a5, R - 1, c.cCpW, ne))", ""), forge(_T3, "test_aud2_commitmentLine"), "zR0: 0x00000000"),
    # ---- the pool's taxed withdraw
    ("taxed-l7-dropped-fold", _taxed(_L7, "c;"), _kat4, "the fold holds each line under its weight"),
    ("taxed-l1-dropped", _taxed("        F.eq(k.x, [F.SLOT_G, a + _i1(k.m), a + D_W, 0], [z[0], r1, ne, 0], 3);\n", ""), _neg4, "L1: ACCEPTED"),
    ("taxed-l2-dropped", _taxed("        F.eq(k.x, [F.SLOT_G, y, i + 1, y + 1], [zv, k.z[0], r1, ne], 4);\n", ""), _neg4, "L2, leg 0: ACCEPTED"),
    ("taxed-l4-dropped", _taxed(_L4, ""), _neg4, "L4, leg 0: ACCEPTED"),
    ("taxed-l5-dropped", _taxed(_L5, ""), _neg4, "L5: the legs sum to w - 1: ACCEPTED"),
    ("taxed-l6-dropped", _taxed("        F.eq(k.x, [F.SLOT_G, F.SLOT_HB, i + 4, i], [zv, k.z[3 + 3 * j], r1, ne], 4);\n", ""), _neg4, "L6, leg 1: ACCEPTED"),
    ("taxed-alias-response", _taxed("            if (z[i] >= F.R) return false;\n", ""), _built4, "zS + r"),
    ("taxed-fee-part-without-a-leg", _taxed(" || (!w.feeLeg && !_noFeeLeg(s, credit, sigma))", ""), _built4, "a fee leg's response without one"),
    ("taxed-ranges-length-any", _taxed("        if (rangeProofs.length != Rg.proofBytes(k.l)) return false;\n", ""), _built4, "a byte more"),
    ("taxed-l3-with-the-state-only", _taxed(_L3, _L3.replace("k.aud || j == 0", "k.aud")), _neg4, "L3: dA of another randomness, C alone: ACCEPTED"),
    ("taxed-l7-dropped", _taxed(_L7, "c;"), _neg4, "L7: cA2 of another amount: ACCEPTED"),
    (
        "taxed-l7-shares-l4s-weight",
        _taxed(_L4, "if (k.aud) {\n            uint256 was = k.x.w;\n            F.eq(k.x, [F.SLOT_G, k.a + Y_A, i + 3, y + 2], [zv, zt, r1, ne], 4);\n            if (j == 0) k.x.w = was;\n        }"),
        _neg4,
        "L4 and L7 of leg 0 off by opposite points: ACCEPTED",
    ),
    (
        "taxed-l7-shares-l3s-weight-alone",
        _taxed(_L3, "if (k.aud || j == 0) {\n            uint256 was = k.x.w;\n            F.eq(k.x, [F.SLOT_G, i + 2, y + 3, 0], [zt, r1, ne, 0], 3);\n            if (!k.aud) k.x.w = was;\n        }"),
        _neg4,
        "L3 and L7 of leg 0 off by opposite points, C alone: ACCEPTED",
    ),
    ("taxed-gap-for-the-skipped-line", _taxed(_L4, _L4 + " else if (j == 0) F.next(k.x);"), _seq4, "L7: "),
    ("taxed-key-the-legs", _taxed("            if (c == k.h[_is(k.m, j)]) return false;\n", ""), _neg4, "Y_c is the payee's key: ACCEPTED"),
    ("taxed-key-the-states-auditors", _taxed(" || c == k.h[Y_A]) return false;", ") return false;"), _neg4, "Y_c is the auditor's key: ACCEPTED"),
    ("taxed-key-zero", _taxed("if (c == F.O || k.h[i + 1]", "if (k.h[i + 1]"), _built4, "Y_c is O"),
    ("taxed-key-of-another-ua", _taxed("return ZetherTypes.UA.unwrap(ZetherTypes.toUA(_at(k, i))) == k.ua;", "return true;"), _built4, "another UA than Y_c's"),
    ("taxed-copy-zero", _taxed(" || k.h[i + 1] == F.O", ""), _neg4, "cA2 is O: ACCEPTED"),
    ("taxed-a7-zero", _taxed(" || k.h[i + 2] == F.O", ""), _neg4, "a7 is O: ACCEPTED"),
    ("taxed-shared-point-zero", _taxed("            if ((h[v + 2] != F.O) != own || (h[i + 3] != F.O) != own) return false;\n", "            if ((h[v + 2] != F.O) != own) return false;\n"), _neg4, "dA of leg 0 is O: ACCEPTED"),
    ("taxed-a3-zero", _taxed("            if ((h[v + 2] != F.O) != own || (h[i + 3] != F.O) != own) return false;\n", "            if ((h[i + 3] != F.O) != own) return false;\n"), _neg4, "a3 of leg 0 is O: ACCEPTED"),
    ("taxed-state-copy-without-its-auditor", _taxed("(h[v + 3] != F.O) != k.aud || (h[i + 2] != F.O) != k.aud", "(h[v + 3] != F.O) != k.aud"), _neg4, "cA of leg 0 without the auditor: ACCEPTED"),
    ("taxed-free-a4", _taxed("(h[v + 3] != F.O) != k.aud || (h[i + 2] != F.O) != k.aud", "(h[i + 2] != F.O) != k.aud"), _neg4, "a4 of leg 0 without the auditor: ACCEPTED"),
    ("taxed-free-response", _taxed("            if (!own && k.z[2 + 3 * j] != 0) return false;\n", ""), _neg4, "zT of leg 1 without the auditor: ACCEPTED"),
    ("taxed-key-not-absorbed", _taxed('        st = _pt(st, "Y_c", k, _i2(k.m));\n', ""), _seq4, "[FAIL: verifies]"),
    ("taxed-ua-not-absorbed", _taxed('        st = T.absorb(st, "secondAuditorUA", abi.encode(k.ua));\n', ""), _seq4, "[FAIL: verifies]"),
    ("taxed-copy-not-absorbed", _taxed('            if (j == 0) st = _pt(st, "cA2_0", k, i2 + 1);\n', ""), _seq4, "[FAIL: verifies]"),
    ("taxed-a7-not-absorbed", _taxed('            if (j == 0) st = _pt(st, "a7", k, i2 + 2);\n', ""), _seq4, "[FAIL: verifies]"),
    ("taxed-wide-in-a-byte", _taxed("uint256(128) : 64", "128 : 64"), _list4, "not a fold"),
    ("taxed-wide-in-a-byte-vector", _taxed("uint256(128) : 64", "128 : 64"), _every4, "arithmetic underflow or overflow"),
    ("taxed-second-ua-not-in-the-digest", _taxed("keccak256(abi.encode(TH_PAY, p))", "keccak256(abi.encode(TH_PAY, p, bytes32(0)))"), _every4, "SAU-0033's digest"),
]
