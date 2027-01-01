#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""generate.py's G2 / Q1 logic (owner 2026-11-19) on a synthetic measurement: a variant without a derived run is listed
`unmeasured`, a row without any takes the largest on another kind (`from_kind`), a native-only entry has none and refuses a
derived measurement, a row with no donor is refused, `second_party` is the second derived party over the first less the
verify delta; I1 part 2 / K2: `per_item` keyed by `<kind>:<entry>` only (Zether's `mtxRollOver` has no count, PQZ's
has), the new items `env_items` and `orders` taken, an unknown one refused, an overshoot pinned by the harness stated as an
assumption; the registry line's verify rows (CTR-UA-0065). Run: python3 clients/scaas-sdk/gas/test_generate.py"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import generate

V = "verify_0x0108_delta"
# the transaction's own row (T26 B2-1), which generate.table writes first, from the input list's `transaction`
TX = {"gas": 21_000, "per_byte": 64, "source": "t"}


def table(
    m,
    kinds=("token", "zether"),
    entries=("mtxPay",),
    native=None,
    per_item=None,
    full=False,
    fresh_only=False,
    used_only=False,
):
    inputs = {
        "per_item": per_item or {},
        "measurements": "m.json",
        "name": "t",
        "family": "evm",
        "assumptions": [],
        "ua_signer": 0x0108,
        "ua_native": native or {"kinds": [], "entries": []},
        "per_byte": {},
        "save": [],
        "verify": [],
        "margin": {},
        "stand_in": {},
        "base": [
            {
                "kinds": list(kinds),
                "entries": list(entries),
                **({"fresh_only": True} if fresh_only else {}),
                **({"used_only": True} if used_only else {}),
            }
        ],
        "transaction": TX,
    }
    m = dict(m, verify_native_sig_bytes=96)
    m.setdefault(V, 1_000)
    t = generate.table(inputs, m)
    assert t["base"][0]["entry"] == "transaction", "the transaction's row first"
    return t if full else {(r["kind"], r["entry"], r["fresh"]): r for r in t["base"][1:]}


def bands():
    """A counted entry whose cost steps: a row a band of the count, under the entry's own name, in rising order."""

    def pins(upper):
        m = {"verify_native_sig_bytes": 96}
        for band, points in (("send_le2", {1: 100, 2: 110}), ("send_le8", upper)):
            m.update({**lanes("pqz", band, "normal", 5_000), f"pqz_{band}_per_item_normal": 10})
            for n, g in points.items():
                m.update({f"pqz_{band}_n{n}_{lane}_normal": g for lane in ("fresh", "used")})
        return m

    inputs = {
        "bands": {"send_le2": "send", "send_le8": "send"},
        "per_item": {"pqz:send_le2": "legs", "pqz:send_le8": "legs"},
        "measurements": "m.json",
        **{"name": "t", "family": "evm", "assumptions": [], "ua_signer": 0x0108, "transaction": TX},
        "ua_native": {"kinds": ["pqz"], "entries": []},
        **{"per_byte": {}, "save": [], "verify": [], "margin": {}, "stand_in": {}},
        "base": [{"kinds": ["pqz"], "entries": ["send_le2", "send_le8"]}],
    }
    rows = generate.table(inputs, pins({4: 900, 8: 1_000}))["base"]
    got = [(r["entry"], r["per_item"]["measured_max"]) for r in rows if r["kind"] == "pqz" and r["fresh"]]
    assert got == [("send", 2), ("send", 8)], got
    # the reader prices a count between two bands at twice the lower one's last: the upper one's first point, or no table
    for first in (3, 5):
        assert refused(lambda n=first: generate.table(inputs, pins({n: 900, 8: 1_000}))), first


def by_variant():
    """A state the SDK tells apart: a row of the entry's own with its variant, the plain row untouched."""
    m = {"verify_native_sig_bytes": 96}
    m.update({**lanes("zether", "send", "normal", 5_000), **lanes("zether", "send_audited", "normal", 7_000)})
    inputs = {
        **{"name": "t", "family": "evm", "assumptions": [], "ua_signer": 0x0108, "transaction": TX},
        "measurements": "m.json",
        "ua_native": {"kinds": ["zether"], "entries": []},
        **{"per_byte": {}, "save": [], "verify": [], "margin": {}, "stand_in": {}},
        "base": [{"kinds": ["zether"], "entries": ["send", "send_audited"]}],
    }
    named = {**inputs, "by_variant": {"send_audited": ["send", "audited"]}}
    rows = [r for r in generate.table(named, m)["base"] if r["kind"] == "zether" and r["fresh"]]
    assert [(r["entry"], r.get("variant"), r["gas"]) for r in rows] == [
        ("send", None, 5_000),
        ("send", "audited", 7_000),
    ]
    absent = {**named, "by_variant": {"other_audited": ["other", "audited"]}}
    assert refused(lambda: generate.table(absent, m), "by_variant: no row of ['other_audited']")


def lanes(kind, entry, variant, fresh):
    return {f"{kind}_{entry}_fresh_{variant}": fresh, f"{kind}_{entry}_used_{variant}": fresh - 100}


def refused(f, name=""):
    """Whether `f` ends in a refusal that says `name`."""
    try:
        f()
    except SystemExit as e:
        return name in str(e)
    return False


def main():
    bands()
    by_variant()
    m = {**lanes("token", "mtxPay", "normal", 10_000), **lanes("token", "mtxPay", "normal_reg", 12_000)}
    m.update(lanes("zether", "mtxPay", "normal", 10_000))
    m["token_mtxPay_ua_normal"] = 15_000  # 15,000 - 10,000 - 1,000 = 4,000
    t = table({**m, "zether_mtxPay_ua_normal": 12_000})  # zether: 1,000
    assert t[("token", "mtxPay", True)]["ua_extra"]["unmeasured"] == ["normal_reg"], "a variant without a derived run"
    assert "unmeasured" not in t[("zether", "mtxPay", True)]["ua_extra"], "every variant measured"
    # a kind with none measured: the largest on another kind
    t = table(
        {**m, "pqz_mtxPay_fresh_normal": 9_000, "pqz_mtxPay_used_normal": 8_000, "zether_mtxPay_ua_normal": 12_000},
        kinds=("token", "zether", "pqz"),
    )
    x = t[("pqz", "mtxPay", True)]["ua_extra"]
    assert (x["from_kind"], x["measured"], x["unmeasured"]) == ("token", 4_000, ["normal"]), x
    assert t[("pqz", "mtxPay", False)]["ua_extra"]["from_kind"] == "token", "the used lane too"
    # no donor anywhere: refused
    assert refused(lambda: table({k: v for k, v in m.items() if "_ua_" not in k})), "none measured, none to borrow"
    # a native-only entry: none, and a derived measurement of it refused
    nat = {"kinds": [], "entries": ["mtxPay"]}
    t = table({k: v for k, v in m.items() if "_ua_" not in k}, native=nat)
    assert all("ua_extra" not in r for r in t.values()), "native-only"
    assert refused(lambda: table(m, native=nat)), "a native-only entry measured with a derived signer"
    assert refused(lambda: table(m, native={"kinds": ["token"], "entries": []})), "a native-only kind likewise"
    # Q1: the second derived party
    q = {
        **lanes("token", "mtxPay", "normal", 10_000),
        "token_mtxPay_ua_normal": 15_000,
        "token_mtxPay_ua2_normal": 15_500,
    }
    s = table(q, kinds=("token",))[("token", "mtxPay", True)]["ua_extra"]["second_party"]
    assert s["measured"] == -500, s  # 15,500 - 15,000 - 1,000
    # I1 part 2: kind-qualified per-item keys; the new items; an overshoot stated
    r = {**lanes("zether", "mtxRollOver", "normal", 10_000), **lanes("pqz", "mtxRollOver", "normal", 20_000)}
    r.update({"zether_mtxRollOver_ua_normal": 11_000, "pqz_mtxRollOver_ua_normal": 21_000})
    r["pqz_mtxRollOver_per_item_normal"] = 5_574
    t = table(r, kinds=("zether", "pqz"), entries=("mtxRollOver",), per_item={"pqz:mtxRollOver": "entries"})
    assert t[("pqz", "mtxRollOver", True)]["item"] == "entries", "the PQZ rollover counted"
    assert t[("pqz", "mtxRollOver", True)]["per_item"]["gas"] == 5_574
    assert "per_item" not in t[("zether", "mtxRollOver", True)], "Zether's rollover not counted"
    assert (
        "per_item"
        not in table(r, kinds=("zether", "pqz"), entries=("mtxRollOver",), per_item={"mtxRollOver": "entries"})[
            ("pqz", "mtxRollOver", True)
        ]
    ), "an unqualified key counts nothing"
    for item in ("env_items", "orders"):
        t = table(r, kinds=("pqz",), entries=("mtxRollOver",), per_item={"pqz:mtxRollOver": item})
        assert t[("pqz", "mtxRollOver", False)]["item"] == item, item
    assert refused(lambda: table(r, kinds=("pqz",), entries=("mtxRollOver",), per_item={"pqz:mtxRollOver": "rows"}))
    r["pqz_mtxRollOver_overshoot_normal"] = 2_051
    a = table(r, kinds=("zether", "pqz"), entries=("mtxRollOver",), per_item={"pqz:mtxRollOver": "entries"}, full=True)
    assert [x for x in a["assumptions"] if x.startswith("pqz mtxRollOver:") and "2,051 gas" in x], a["assumptions"]
    assert not [x for x in a["assumptions"] if x.startswith("zether")], "no overshoot pinned for Zether's"
    # I2: a base row priced by a stand-in carries it, keyed by kind and entry
    sb = dict(r, **lanes("zether", "mtxRollOver", "normal", 10_000))
    inputs_si = {"pqz:mtxRollOver": "the PQZ precompile's stand-in"}
    t = generate.table(
        {
            "measurements": "m.json",
            "name": "t",
            "family": "evm",
            "assumptions": [],
            "ua_signer": 0x0108,
            "ua_native": {"kinds": [], "entries": []},
            "per_byte": {},
            "save": [],
            "verify": [],
            "margin": {},
            "stand_in": {},
            "base_stand_in": inputs_si,
            "base": [{"kinds": ["zether", "pqz"], "entries": ["mtxRollOver"]}],
            "transaction": TX,
        },
        dict(sb, verify_native_sig_bytes=96, **{V: 1_000}),
    )
    tx = t["base"][0]
    assert (tx["entry"], tx["kind"], tx["gas"], tx["per_byte"]["gas"]) == ("transaction", "evm", 21_000, 64), tx
    got = {(x["kind"], x.get("stand_in")) for x in t["base"][1:]}
    assert got == {("pqz", "the PQZ precompile's stand-in"), ("zether", None)}, got
    # CTR-UA-0065: the line's rows, the kind's delta plus the line's figure less the holder's; the write path d times the
    # dearest step; the kind's sig_bytes and margin, marked stand_in
    vl = {
        "forge": "f.t.sol",
        "stand_in": "si",
        "kinds": {"257": {"test": "t", "holder": 100, "precompile": [150, 170], "fallback": [300, 320]}},
        "write": {"test": "w", "signer": 257, "accept": [1_000, 1_030, 1_050]},
    }
    m = {"verify_0x0101_delta": 10, "verify_0x0101_sig_bytes": 128}
    rows = generate.line_rows({"verify_line": vl, "margin": {"257": 7}}, m, "m.json")
    got = [(r.get("path"), r["depth"], r.get("write", False), r["measured"]) for r in rows]
    want = [("precompile", 1, False, 60), ("precompile", 2, False, 80), ("fallback", 1, False, 210)]
    want += [("fallback", 2, False, 230), (None, 1, True, 40), (None, 2, True, 70), (None, 3, True, 100)]
    assert got == want, got
    assert all((r["sig_bytes"], r["margin"], r["stand_in"]) == (128, 7, "si") for r in rows), rows
    assert all(r["source"].startswith("m.json#verify_0x0101_delta + ") for r in rows), rows
    assert generate.line_rows({"margin": {}}, m, "m.json") == [], "no line in the input list"
    # EIP-8037: the regular part. Uncounted: the worst `_regular` of the variants, rounded up; a variant without it: none
    g = {**lanes("token", "mtxPay", "normal", 10_000), **lanes("token", "mtxPay", "normal_reg", 12_000)}
    g.update({k + "_regular": v - 4_500 for k, v in list(g.items())})
    g["token_mtxPay_ua_normal"] = 15_000
    t = table(g, kinds=("token",))
    assert t[("token", "mtxPay", True)]["regular"]["measured"] == 7_500, t[("token", "mtxPay", True)]
    assert t[("token", "mtxPay", True)]["regular"]["gas"] == 8_000
    del g["token_mtxPay_fresh_normal_reg_regular"]
    t = table(g, kinds=("token",))
    assert "regular" not in t[("token", "mtxPay", True)], "a variant without the split"
    assert t[("token", "mtxPay", False)]["regular"]["measured"] == 7_400, "the used lane has its own"
    # counted: the steepest neighbouring slope of any variant and lane, the largest own-lane point less slope × N
    c = {**lanes("account", "reg", "registry", 1_000), "account_reg_per_item_registry": 400}
    c["account_reg_ua_registry"] = 2_000
    pts = {2: 400, 16: 2_000, 32: 4_000, 64: 7_700}  # slopes 114.3, 125, 115.6
    for n, r in pts.items():
        c[f"account_reg_n{n}_fresh_registry_regular"] = r
        c[f"account_reg_n{n}_used_registry_regular"] = r - 50
    c["account_reg_n16_ua_registry_regular"] = 2_000
    c["account_reg_n32_ua_registry_regular"] = 4_100  # 131.25: the steepest
    t = table(c, kinds=("account",), entries=("reg",), per_item={"account:reg": "members"})
    r = t[("account", "reg", True)]
    assert r["per_item"]["regular"] == 132, r
    assert r["regular"]["measured"] == max(v - 132 * n for n, v in pts.items()), r  # 400 - 264 = 136
    assert t[("account", "reg", False)]["regular"]["measured"] == 86, "the used lane's points"
    # M18: the largest measured count beside the line; none without counted points
    assert r["per_item"].get("measured_max") == 64, r
    c2 = {k: v for k, v in c.items() if "_n" not in k}
    r = table(c2, kinds=("account",), entries=("reg",), per_item={"account:reg": "members"})[("account", "reg", True)]
    assert "regular" not in r and "regular" not in r["per_item"], "no points: none"
    assert "measured_max" not in r["per_item"], "no counted points: no bound"
    # CLI-SDK-0009's Change of 2026-12-27: a named row loses the holder's check it was measured with, in both figures and in its
    # sources; the row and the check, each rounded up apart, are never under the measurement; another row is as it was
    hc = {"key": V, "entries": ["pqz:debit"], "note": "less the check"}
    for total, check in ((10_000, 1_000), (10_400, 1_300), (10_999, 1_001)):
        rows = [
            {
                "kind": kind,
                "entry": "debit",
                "gas": generate.ceil1000(total),
                "measured": total,
                "source": "m.json#a,b",
                "stand_in": "si",
                "regular": {"gas": 9_000, "measured": total - 2_000, "source": "m.json#a_regular,b_regular"},
            }
            for kind in ("pqz", "zether")
        ]
        kept = json.dumps(rows[1])
        generate.without_check({"holder_check": hc}, {V: check}, rows)
        assert json.dumps(rows[1]) == kept, "a row that is not named"
        r = rows[0]
        assert (r["measured"], r["regular"]["measured"]) == (total - check, total - 2_000 - check), r
        for part, was in ((r, total), (r["regular"], total - 2_000)):
            assert was <= part["gas"] + generate.ceil1000(check) < was + 2_000, r
        assert (r["source"], r["stand_in"]) == (f"m.json#a-{V},b-{V}", "si; less the check"), r
        assert r["regular"]["source"] == f"m.json#a_regular-{V},b_regular-{V}", r
    small = [{"kind": "pqz", "entry": "debit", "measured": 1_000, "regular": {"measured": 1_000}}]
    assert refused(lambda: generate.without_check({"holder_check": hc}, {V: 1_000}, small)), (
        "a figure that holds no check"
    )
    assert refused(lambda: generate.without_check({"holder_check": hc}, {V: 1}, [])), "a named row that is not there"
    # a row measured with a check that is not taken off keeps its figures and says that the quote adds the check again; a row
    # of the holder-check list never says so, and no entry is in both lists
    kc = {"note": "keeps the check of {check}", "entries": {"gov_router:pause": "a wallet", "zether:deposit": "its UA"}}
    rows = [
        {"kind": k, "entry": e, "gas": 9_000, "measured": 8_500, "source": "m.json#a", "regular": {"measured": 7_000}}
        for k, e in (("gov_router", "pause"), ("zether", "deposit"), ("zether", "pause"))
    ]
    rows[1]["stand_in"] = "si"
    rows.append({**json.loads(kept), "kind": "pqz"})
    was = json.loads(json.dumps(rows))
    generate.without_check({"holder_check": hc, "kept_check": kc}, {V: 1_000}, rows)
    notes = ["keeps the check of a wallet", "si; keeps the check of its UA", None, "si; less the check"]
    assert [r.get("stand_in") for r in rows] == notes, rows
    for r, w in zip(rows[:3], was):
        assert {**r, "stand_in": None} == {**w, "stand_in": None}, "a kept row's figures and sources"
    both = {**kc, "entries": {"pqz:debit": "x"}}
    assert refused(lambda: generate.without_check({"holder_check": hc, "kept_check": both}, {V: 1}, was[3:])), (
        "an entry in both lists"
    )
    assert refused(lambda: generate.without_check({"kept_check": kc}, {}, was[:1])), "a kept row that is not there"
    # a PQZ taxed payment: a row a form and a row a part, each the worst of its variants; a public fee on the forms that hide
    # none, a derived signer less its check on every form; the forms on the holder-check list lose that check, a part does not
    forms = [f"S{i >> 2}F{i >> 1 & 1}A{i & 1}" for i in range(8)]
    hc = {"key": V, "entries": [f"pqz.{x[1]}{x[3]}{x[5]}:tax" for x in forms], "note": "less the check"}
    inputs = {"ua_signer": 0x0108, "taxed": {"tax": {"envelope": True, "stand_in": "si", "parts": ["log"]}}}
    m = {V: 1_000}
    # an `OFFCHAIN` token's: both carries without the opening, the hash's alone with it; each has rows of its own
    off = [f"{x}{t}" for t in ("offchain", "offchainhash") for x in forms if t == "offchainhash" or x[1] == "0"]
    for i, x in enumerate(forms + off):
        for what, more in (("fresh", 0), ("ua", 1_700), *((("fee", 40),) if x[3] == "0" else ())):
            for v, g in (("a", 9_000 + i), ("b", 8_000)):
                m[f"pqz_tax_{what}_{x}_{v}"] = g + more
                m[f"pqz_tax_{what}_{x}_{v}_regular"] = g + more - 5_000
                m[f"pqz_tax_{what}_{x}_{v}_state"] = 5_000
    for v, g in (("a", 300), ("b", 700)):
        m |= {f"pqz_tax_part_log_{v}": g, f"pqz_tax_part_log_{v}_regular": g, f"pqz_tax_part_log_{v}_state": 0}

    def taxed(m):
        rows = generate.taxed_rows(inputs, m, "m.json")
        generate.without_check({"holder_check": hc}, m, rows)
        return {(r["kind"], r.get("variant")): r for r in rows}

    rows = taxed(m)
    path = {"": None, "offchain": "path=offchain", "offchainhash": "path=offchain,carry=hash"}
    want = [(f"pqz.{x[1]}{x[3]}{x[5]}", path[x[6:]]) for x in forms + off]
    assert list(rows) == want + [("pqz.log", None)] and len(want) == 20, list(rows)
    forms += off
    for i, r in enumerate(list(rows.values())[:20]):
        assert (r["measured"], r["regular"]["measured"]) == (8_000 + i, 3_000 + i), r
        assert r["ua_extra"]["measured"] == 700 and ("fee_extra" in r) == (r["kind"][5] == "0"), r
        assert (
            r["stand_in"] == "si; less the check"
            and r["source"] == f"m.json#{','.join(f'pqz_tax_fresh_{forms[i]}_{v}-{V}' for v in 'ab')}"
        )
    log = rows["pqz.log", None]
    assert (log["measured"], log["gas"], "stand_in" in log) == (700, 1_000, False)
    # a form, a fee, a derived signer, a part not measured: each by its own refusal, not a later step's
    for gone, name in (
        ("fresh_S0F1A1_", "no measurement for pqz_tax_fresh_S0F1A1_"),
        ("fresh_S0F1A1offchain_", "no measurement for pqz_tax_fresh_S0F1A1offchain_"),
        ("fresh_S1F1A1offchainhash", "no measurement for pqz_tax_fresh_S1F1A1offchainhash_"),
        ("fee_S1F0A0", "pqz_tax_S1F0A0_: a public fee"),
        ("ua_S1F1A1", "pqz_tax_S1F1A1_: a public fee"),
        ("part_log", "no measurement for pqz_tax_part_log"),
    ):
        assert refused(lambda g=gone: taxed({k: v for k, v in m.items() if f"pqz_tax_{g}" not in k}), name), gone
    assert refused(lambda: taxed({**m, V: 9_500})), "a form that holds no check"
    state = taxed({k: 0 if "part_log" in k and k.endswith("_regular") else v for k, v in m.items()})["pqz.log", None]
    assert "regular" not in state and state["measured"] == 700, "a part of state gas alone has no split"
    # an entry without a lane's envelope: no fee and no derived signer asked for
    inputs["taxed"]["tax"]["envelope"] = False
    bare = taxed({k: v for k, v in m.items() if "_fee_" not in k and "_ua_" not in k})
    assert not any("fee_extra" in r or "ua_extra" in r for r in bare.values()) and len(bare) == 21, bare
    inputs["taxed"]["tax"]["envelope"] = True
    assert refused(lambda: taxed({**m, "pqz_tax_fee_S0F1A0_a": 9_042})), "a public fee on a form that hides one"
    # the PQZ pool's run names: what follows the columns is the row's own variant, and a mark no column takes is refused
    ins = {"pqz_pool": {"columns": {}, "measured_as": {}, "ragequit": {}, "stand_in": "si"}}

    def pool(entry, columns, *names):
        ins["pqz_pool"]["columns"] = {entry: columns}
        k = {f"pqz_pool_{entry}_k4_{x}": 5_000 for x in names}
        return [r["variant"] for r in generate.pqz_pool_rows(ins, k | {f"{x}_regular": 2_000 for x in k}, "m")]

    a = ["A", "path", "delivery"]
    off = "offchain_mds_all_A0C1L0U1"
    assert pool("mtxPoolWithdrawStepA", a, off, f"{off}_delivery", f"{off}_hash", f"{off}_delivery_hash") == [
        "A=0,path=offchain,delivery=empty",
        "A=0,path=offchain,delivery=populated",
        "A=0,path=offchain,carry=hash,delivery=empty",
        "A=0,path=offchain,carry=hash,delivery=populated",
    ]
    b = pool("mtxPoolWithdrawStepBSecondAuditor", ["C", "path"], off, f"{off}_opening", f"{off}_hash_opening")
    assert b == ["C=1,path=offchain", "C=1,path=offchain,opening=1", "C=1,path=offchain,carry=hash,opening=1"], b
    assert pool("mtxPoolDepositHidden", ["op1"], off, f"{off}_opening") == ["op1=pqzl", "op1=pqzl-split"]
    quit_ = pool("mtxPoolRagequit", ["payout", "path"], f"{off}_public", f"{off}_hidden_opening")
    assert quit_ == ["payout=public,path=offchain", "payout=hidden,path=offchain,opening=1"], quit_
    for e, c, x in (
        ("mtxPoolLink", ["A"], "opening"),
        ("mtxPoolLink", ["A"], "delivery"),
        ("mtxPoolRagequit", ["payout"], "public_opening"),
    ):
        assert refused(lambda e=e, c=c, x=x: pool(e, c, f"{off}_{x}"), "no column for"), (e, x)
    assert refused(lambda: pool("mtxPoolLink", ["A"], "precompile_mds_all_A0C1L0U1_hash"), "no column for")
    # a fresh-only group (the registry writes): its fresh rows alone, no used lane asked for; the control refuses it
    f = {"kem_register_fresh_full": 2_000, "kem_register_fresh_full_regular": 50}
    nat = {"kinds": [], "entries": ["register"]}
    assert not refused(lambda: table(f, kinds=("kem",), entries=("register",), native=nat, fresh_only=True)), (
        "no used lane"
    )
    t = table(f, kinds=("kem",), entries=("register",), native=nat, fresh_only=True)
    assert list(t) == [("kem", "register", True)] and t[("kem", "register", True)]["regular"]["gas"] == 1_000, t
    assert refused(
        lambda: table(f, kinds=("kem",), entries=("register",), native={"kinds": [], "entries": ["register"]})
    )
    # a used-only group (an app's calls, no lane): its not-fresh rows alone; the control (no option) refuses the missing fresh
    u = {"app_createSession_used_flat": 3_000, "app_createSession_used_flat_regular": 70}
    nat = {"kinds": ["app"], "entries": []}
    t = table(u, kinds=("app",), entries=("createSession",), native=nat, used_only=True)
    assert (
        list(t) == [("app", "createSession", False)] and t[("app", "createSession", False)]["regular"]["gas"] == 1_000
    ), t
    assert refused(lambda: table(u, kinds=("app",), entries=("createSession",), native=nat))
    # review R2-B-5: the committed measurement's points inside the createSession grid are under the row's regular line; one
    # raised above it refuses the table (the control: as measured, it builds)
    with open(os.path.join(generate.ROOT, "clients", "scaas-sdk", "gas", "inputs.json")) as f:
        inputs = json.load(f)
    real = generate.load_measurements(os.path.join(generate.ROOT, inputs["measurements"]))
    key = "app_3_createSession_m8w8_used_flat_regular"
    assert key in real and not refused(lambda: generate.table(inputs, real)), "control"
    assert refused(lambda: generate.table(inputs, dict(real, **{key: real[key] * 10}))), "a point inside the grid above"
    # owner 2026-12-01 (R4-C-2): the derived rekey row, all regular on the member keys, a wrap's state the smallest
    # per-wrap slope (addWraps'); every pinned point (its slack on the regular) at or under the row
    (r,) = generate.derived_rows(inputs)
    d = inputs["derived"]["app_3:rekey"]
    assert r["per_item_also"]["regular"] == 0 and r["per_item_also"]["gas"] == 2_680_560, r
    for k, reg, st, _ in d["line"] + d["points"]:
        assert r["regular"]["gas"] + r["per_item"]["regular"] * k >= reg + d["slack"]
        assert r["gas"] + (r["per_item"]["gas"] + r["per_item_also"]["gas"]) * k >= reg + d["slack"] + st
    # the fifth re-review's X-1: a typed point that differs from its forge pin (or names no pinned row) refuses the table
    import copy

    for i, bad in ((1, 384_775), (3, "rekey 2 members, plain, no such row")):
        moved = copy.deepcopy(inputs)
        moved["derived"]["app_3:rekey"]["line"][0][i] = bad
        assert refused(lambda m=moved: generate.derived_rows(m)), ("a point off its forge pin", i)
    # gas-bytes-kept: the row of storeMessage, its whole and regular gas a byte apart, at or above every pinned length and
    # within its slopes' rounding and bend, its range the largest length
    (r,) = generate.kept_rows(inputs, real, "pins")
    p, k = r["per_byte"], inputs["kept_bytes"]["app_3:storeMessage"]
    assert (r["kind"], r["entry"], r["fresh"]) == ("app_3", "storeMessage", False), r
    assert (p["input"], p["regular"], p["measured_max"]) == ("args.env", 2, 24_416), p
    for n, pin in k["points"].items():
        n = int(n)
        whole, reg = r["gas"] + p["gas"] * n, r["regular"]["gas"] + p["regular"] * n
        assert real[pin] <= whole <= real[pin] + 1_000 + 10 * n, (n, whole)
        assert real[pin + "_regular"] <= reg <= real[pin + "_regular"] + 1_000 + 2 * n, (n, reg)
    one = copy.deepcopy(inputs)
    one["kept_bytes"]["app_3:storeMessage"]["points"] = {"64": k["points"]["64"]}
    assert refused(lambda: generate.kept_rows(one, real, "pins"), "one length"), "a line through one length"
    # bytes kept in state cost state gas: a longer length with the state gas of a shorter one refuses the row
    pins = [k["points"][n] for n in sorted(k["points"], key=int)]
    flat = dict(real, **{pins[-1]: real[pins[-1] + "_regular"] + real[pins[-2]] - real[pins[-2] + "_regular"]})
    assert refused(lambda: generate.kept_rows(inputs, flat, "pins"), "not kept"), "a kept length without its state gas"
    # every row whose per-byte input is kept in state has both regular figures: each stripped in turn is refused
    whole = generate.table(inputs, real)["base"]
    kept = [b for b in whole if b.get("per_byte", {}).get("input") in generate.KEPT]
    assert [b["entry"] for b in kept] == ["storeMessage"], kept
    generate.paired(whole)
    row = dict(kept[0])
    del row["regular"]
    assert refused(lambda: generate.paired([row]), "regular"), "the row's regular figure stripped"
    row = dict(kept[0], per_byte={x: v for x, v in p.items() if x != "regular"})
    assert refused(lambda: generate.paired([row]), "regular"), "the part's regular figure stripped"
    # a PayMeta body is not kept: its state gas is one at every measured length; a pin that moves it refuses the table
    moved = "token_mtxPay_body1024_normal_state"
    assert refused(lambda: generate.table(inputs, dict(real, **{moved: real[moved] + 1})), "kept in state")
    # ARCH-POS-0041: the table split by measured contract and merged back is the same table, row for row; an unmapped row
    # refuses the split
    import tempfile

    t = {
        "format": "f",
        "v": 2,
        "base": [
            {"kind": "token", "entry": "mtxPay"},
            {"kind": "evm", "entry": "transaction"},
            {"kind": "account", "entry": "registerBlsMulti"},
            {"kind": "account", "entry": "mtxAddKey"},
        ],
        "verify": [{"signer": 0x0101}, {"signer": 0}],
    }
    files = generate.split_table(t)
    assert sorted(files) == ["SmartKeyAccount.json", "Token.json", "Transaction.json", "UARegistry.json", "table.json"]
    with tempfile.TemporaryDirectory() as d:
        for n, text in files.items():
            with open(os.path.join(d, n), "w") as f:
                f.write(text)
        u = generate.load_table(d)
    key = lambda r: json.dumps(r, sort_keys=True)
    assert sorted(map(key, u["base"])) == sorted(map(key, t["base"])) and u["verify"] == t["verify"], u
    assert {k: u[k] for k in ("format", "v")} == {"format": "f", "v": 2}
    assert refused(lambda: generate.split_table(dict(t, base=[{"kind": "nft", "entry": "mint"}])))
    # review G-4: the measurement's files merged by one loader (generate.py, gas8037_table.py): a key in two files refused
    with tempfile.TemporaryDirectory() as d:
        for n, k in (("A.json", "x"), ("B.json", "y")):
            with open(os.path.join(d, n), "w") as f:
                json.dump({k: 1}, f)
        assert generate.load_measurements(d) == {"x": 1, "y": 1}
        with open(os.path.join(d, "C.json"), "w") as f:
            json.dump({"x": 2}, f)
        assert refused(lambda: generate.load_measurements(d))
    # ARCH-POS-0018: a kind's check on the registry's cached key is a row of its own, its path named; not measured, refused
    soft = {
        "measurements": "m.json", "name": "t", "family": "evm", "assumptions": [], "per_item": {}, "per_byte": {}, "save": [],
        "verify": [], "verify_paths": {"cache": [0x0131]}, "margin": {}, "stand_in": {"305": "the precompile's"}, "base": [],
        "ua_signer": 0x0108, "ua_native": {"kinds": [], "entries": []}, "transaction": TX,
    }  # fmt: skip
    pins = {V: 1_000, "verify_native_sig_bytes": 96, "verify_0x0131_sig_bytes": 3_328}
    rows = [
        r for r in generate.table(soft, {**pins, "verify_0x0131_cache_delta": 5_001})["verify"] if r["signer"] == 0x0131
    ]
    want = {"signer": 0x0131, "gas": 6_000, "measured": 5_001, "sig_bytes": 3_328, "path": "cache"}
    assert rows == [{**want, "source": rows[0]["source"]}] and rows[0]["source"].endswith(
        "#verify_0x0131_cache_delta"
    ), rows
    assert refused(lambda: generate.table(soft, pins), "verify_0x0131_cache_delta"), "a cached check not measured"
    # review X-6: `--out <file>.json` takes the one v2 document, unsplit, so a module's own entries need no contract
    # (CLI-SDK-0009); any other path the reference directory
    mod = dict(t, base=[{"kind": "nft", "entry": "mint"}])
    assert not refused(lambda: generate.outputs(mod, "module.json")), "a module's document split by the contract map"
    one = generate.outputs(mod, os.path.join("m", "module.json"))
    assert list(one) == [os.path.join("m", "module.json")] and json.loads(one[os.path.join("m", "module.json")]) == mod
    assert sorted(generate.outputs(t, "ref")) == sorted(os.path.join("ref", n) for n in files)
    # review X-7: directory mode changes only a reference directory: one with `.json` files and no table.json is refused
    # before anything in it changes; in a reference directory only a `.json` file the table no longer has is stale
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "inputs.json"), "w") as f:
            f.write("{}")
        assert refused(lambda: generate.stale(d, generate.outputs(t, d)))
        assert os.path.exists(os.path.join(d, "inputs.json"))
        for n in ("table.json", "Old.json"):
            with open(os.path.join(d, n), "w") as f:
                f.write("{}")
        os.remove(os.path.join(d, "inputs.json"))
        assert generate.stale(d, generate.outputs(t, d)) == [os.path.join(d, "Old.json")]
    print("[test_generate] ok")


if __name__ == "__main__":
    main()
