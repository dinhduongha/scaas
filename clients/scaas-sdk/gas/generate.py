#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The SDK gas table's generator (scaas-sdk spec §13.3, owner 2026-11-19, part 3b).

Reads an input list (default clients/scaas-sdk/gas/inputs.json: the forge runs, the base rows' entries per domain kind,
the per-byte inputs, the verify signer kinds, the assumptions) and the forge measurement file it names, and writes the
whole table (default clients/scaas-sdk/gas/reference/: `table.json` the header, one file per measured contract,
ARCH-POS-0041). A module with its own input list and measurement runs the same
script with --inputs and --out.

  generate.py [--inputs F] [--out F]            regenerate the table from the measurement file (F a .json file: one
                                                document, a module's table; else the reference directory, split)
  generate.py --measure [--inputs F] [--out F]  first re-measure: each forge run alone, SDK_GAS_WRITE=true, via scripts/capped
  generate.py --check [--inputs F] [--out F]    the table equals what the measurement file gives (CI); exit 1 if not

A base row's figure is the worst of the kind's variants measured (`<kind>_<entry>_<fresh|used>_<variant>`), rounded up to
the next 1,000; its per-byte part the worst `<kind>_<entry>_per_byte_<variant>`; its `save` (owner 2026-11-19, ruling 1)
the worst `<kind>_<entry>_saved_<variant>` less `..._fresh_<variant>`, its `fee_extra` (ruling 3) the worst
`..._fee_<variant>` less `..._fresh_<variant>` (a wrap-in entry: less `..._held_<variant>`, the signer holding units, A6),
its `ua_extra` (A1) the worst `..._ua_<variant>` (the derived reference signer `ua_signer` of the input list) less
`..._fresh_<variant>` less that signer's verify delta, absent when not positive (a source item `a-b[-c]` is the first key less
the others), the variants measured without that signer listed `unmeasured` (G2: theirs is the largest measured on another
variant), none on an entry a derived signer cannot sign (`ua_native`), and a row no variant of which was measured so takes the
largest measured for the same entry and lane state on another kind (`from_kind`, every variant `unmeasured`; none anywhere is refused),
and (Q1) where a second derived party was measured (`..._ua2_<variant>`) its `second_party`, the worst of that less the one
derived party less the verify delta; a verify row `verify_<kind>_delta`, its `sig_bytes` (ruling 2, A4: every row) `verify_<kind>_sig_bytes`, its
`margin` (ruling 2 (b) of the sampled check: a kind whose worst case cannot be determined) and `stand_in` from the input
list (a base row's: `base_stand_in`, keyed `<kind>:<entry>`, owner 2026-11-19, I2). A base or verify row whose cost grows with a count (owner 2026-11-19, I1; optional `per_item` of the input list:
`<kind>:<entry>` (kind-qualified, I1 part 2: Zether's `mtxRollOver` has no count, PQZ's has) or a signer kind's number →
the item counted, one of ITEMS) gets `item` and `per_item` {gas, base_count 0, source}: its gas the worst whole-gas slope
`<kind>_<entry>_per_item_<variant>` (a verify row: `verify_<kind>_per_item`), and its figure keys then hold the gas at a
count of 0 (the line's intercept, fitted by the forge harness); where the harness pinned the line's excess at the largest
count (`<kind>_<entry>_overshoot_<variant>`: owner rulings P1, P2; proposal P4) an assumption states the worst. A base row's
`regular` (EIP-8037, controller call, owner auto-run 2026-11-19) and a counted row's `per_item.regular` come from the
measurement's `_regular` split (`regular`). A base group `fresh_only` (the registry writes: the registry's first write of
its kind, the lane the SDK quotes) gets its `fresh` rows only, a group `used_only` (an app's calls, no lane) its not-fresh rows only. Prints its run time.
"""

import argparse
import itertools
import json
import os
import re
import subprocess
import sys
import time

# The counts a row's `item` may name: the SDK's `GAS_ITEMS` (src/config.rs), which reads each from the operation.
ITEMS = ("legs", "accounts", "entries", "members", "env_items", "orders", "wraps", "paid_legs", "slots")
# The per-byte inputs whose bytes the entry keeps in state: the SDK's `GAS_KEPT_INPUTS` (src/config.rs).
KEPT = ("args.env",)

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))


def ceil1000(g):
    return -(-g // 1000) * 1000


def variants(m, prefix):
    """The keys `<prefix><variant>` of `m`, the split parts left out."""
    return sorted(k for k in m if k.startswith(prefix) and not k.endswith(("_regular", "_state")))


def extra(m, src, kind, entry, what, less=None):
    """The worst per-variant difference `<kind>_<entry>_<what>_<v>` less its base, `<kind>_<entry>_held_<v>` where measured
    (A6: a wrap-in entry's fee against a signer holding units) else `<kind>_<entry>_fresh_<v>`, less the key `less` if given
    (A1: the derived signer's verify row); None when nothing is measured, or (with `less`) when nothing is added."""
    pre = f"{kind}_{entry}_{what}_"
    pairs = []
    for k in variants(m, pre):
        v = k[len(pre) :]
        held = f"{kind}_{entry}_held_{v}"
        pairs.append((k, held if what == "fee" and held in m else f"{kind}_{entry}_fresh_{v}"))
    if not pairs:
        return None
    for a, b in pairs:
        if b not in m:
            raise SystemExit(f"no base row {b} for {a}")
    measured = max(m[a] - m[b] for a, b in pairs) - (m[less] if less else 0)
    tail = f"-{less}" if less else ""
    if measured <= 0:
        if less:
            return None  # A1: absent where the entry has no such cost
        raise SystemExit(f"{kind} {entry} {what}: no cost added ({measured})")
    return {
        "gas": ceil1000(measured),
        "measured": measured,
        "source": f"{src}#{','.join(f'{a}-{b}{tail}' for a, b in pairs)}",
    }


def ua_row(inputs, m, src, row, pending):
    """A1 and G2 (owner 2026-11-19): the row's `ua_extra`, the worst of the variants measured with the derived reference signer
    (`<kind>_<entry>_ua_<variant>`), the variants measured without it listed `unmeasured` (theirs is that largest measured on
    another variant); none on an entry a derived signer cannot sign (`ua_native`: its kind or entry); a row with no variant
    measured is left to `ua_fallback` (`pending`)."""
    kind, entry = row["kind"], row["entry"]
    pre = f"{kind}_{entry}_"
    fresh = {k[len(pre) + 6 :] for k in variants(m, pre + "fresh_")}
    ua = {k[len(pre) + 3 :] for k in variants(m, pre + "ua_")}
    if kind in inputs["ua_native"]["kinds"] or entry in inputs["ua_native"]["entries"]:
        if ua:
            raise SystemExit(f"{kind} {entry}: listed native-only (ua_native) but measured with a derived signer")
        return
    if not ua:
        pending.append((row, sorted(fresh)))
        return
    x = extra(m, src, kind, entry, "ua", f"verify_0x{inputs['ua_signer']:04x}_delta")
    if x is not None:
        if fresh - ua:
            x["unmeasured"] = sorted(fresh - ua)
        row["ua_extra"] = x
    two = variants(m, pre + "ua2_")
    if two:
        # Q1 (owner 2026-11-19): a second derived party debited (the payee beside the payer), over the first and its verify
        less = f"verify_0x{inputs['ua_signer']:04x}_delta"
        items = [(k, pre + "ua_" + k[len(pre) + 4 :]) for k in two]
        worst = max(m[a] - m[b] - m[less] for a, b in items)
        if x is None:
            raise SystemExit(f"{kind} {entry}: a second derived party measured without the first")
        x["second_party"] = {"measured": worst, "source": f"{src}#{','.join(f'{a}-{b}-{less}' for a, b in items)}"}


def ua_fallback(base, pending):
    """G2: a row whose variants none was measured with the derived signer takes the largest `ua_extra` measured for the same
    entry and lane state on another kind (`from_kind`, every variant `unmeasured`); none measured anywhere is refused."""
    for row, unmeasured in pending:
        donors = [
            r
            for r in base
            if r["entry"] == row["entry"]
            and r["fresh"] == row["fresh"]
            and r["kind"] != row["kind"]
            and "ua_extra" in r
            and "from_kind" not in r["ua_extra"]
        ]
        if not donors:
            raise SystemExit(f"{row['kind']} {row['entry']}: no ua_extra measured for the entry on any kind (G2)")
        d = max(donors, key=lambda r: r["ua_extra"]["measured"])
        x = {k: d["ua_extra"][k] for k in ("gas", "measured", "source")}
        x["from_kind"] = d["kind"]
        x["unmeasured"] = unmeasured
        row["ua_extra"] = x


def per_item(inputs, m, src, name, prefix):
    """The row's `item` and `per_item` (I1) when the input list counts `name`: the worst slope of the keys `prefix*`."""
    item = inputs.get("per_item", {}).get(name)
    if item is None:
        return {}
    if item not in ITEMS:
        raise SystemExit(f"{name}: item {item!r} is not one of {ITEMS}")
    keys = sorted(k for k in m if k.startswith(prefix))
    if not keys:
        raise SystemExit(f"no per-item measurement {prefix}")
    return {
        "item": item,
        "per_item": {"gas": max(m[k] for k in keys), "base_count": 0, "source": f"{src}#{','.join(keys)}"},
    }


def per_item_also(inputs, m, src, kind, entry, lane, row):
    """Wave-2 review B-2: a row's second count (`per_item_also` of the input list, `<kind>:<entry>` -> the item), measured as
    its own line at the first count's largest: its whole-gas slope the harness's `<kind>_<entry>_per_also_<variant>` (the
    row's intercept fitted by the harness over both lines), its regular slope the steepest between two neighbouring points
    `<kind>_<entry>_also<W>_<lane>_<variant>_regular` (or `..._m<M>w<W>_...` of one M), its `measured_max` the largest W. The row's regular line is then
    checked at or above every such point (the first count at its measured largest) and every point inside the grid,
    `<kind>_<entry>_m<M>w<W>_<lane>_<variant>_regular` (review R2-B-5). Sets `item_also` and `per_item_also`."""
    item = inputs.get("per_item_also", {}).get(f"{kind}:{entry}")
    if item is None:
        return
    if item not in ITEMS or "per_item" not in row:
        raise SystemExit(f"{kind}:{entry}: a second item {item!r} needs a first count and one of {ITEMS}")
    keys = sorted(k for k in m if k.startswith(f"{kind}_{entry}_per_also_"))
    pat = re.compile(rf"^{re.escape(kind)}_{re.escape(entry)}_also(\d+)_{lane}_(.+)_regular$")
    pts = {}
    for k in m:
        if hit := pat.match(k):
            pts.setdefault(hit[2], {})[int(hit[1])] = k
    if not keys or not pts:
        raise SystemExit(f"no second-count measurement for {kind} {entry}")
    # the points inside the grid at one first count and two second ones have a slope of their own (a first credit is the dearer one)
    inner = re.compile(rf"^{re.escape(kind)}_{re.escape(entry)}_m(\d+)w(\d+)_{lane}_(.+)_regular$")
    at = {}
    for k in m:
        if hit := inner.match(k):
            at.setdefault((hit[1], hit[3]), {})[int(hit[2])] = k
    lines = [*pts.values(), *at.values()]
    slope = max(-(-(m[p[b]] - m[p[a]]) // (b - a)) for p in lines for a, b in zip(sorted(p), sorted(p)[1:]))
    top = row["per_item"]["measured_max"]
    if "regular" in row:
        for p in pts.values():
            for w, k in p.items():
                line = row["regular"]["measured"] + row["per_item"]["regular"] * top + slope * w
                if line < m[k]:
                    raise SystemExit(f"{kind} {entry}: the regular line {line} is below {k} {m[k]}")
        # review R2-B-5: the points inside the grid, `<kind>_<entry>_m<M>w<W>_<lane>_<variant>_regular`, under it too
        for k in m:
            if hit := inner.match(k):
                line = row["regular"]["measured"] + row["per_item"]["regular"] * int(hit[1]) + slope * int(hit[2])
                if line < m[k]:
                    raise SystemExit(f"{kind} {entry}: the regular line {line} is below {k} {m[k]}")
    row["item_also"] = item
    row["per_item_also"] = {"gas": max(m[k] for k in keys), "base_count": 0, "source": f"{src}#{','.join(keys)}"}
    if "regular" in row:
        row["per_item_also"]["regular"] = max(slope, 0)
    row["per_item_also"]["measured_max"] = max(w for p in pts.values() for w in p)


def regular(m, src, kind, entry, lane, keys, counted):
    """EIP-8037 (controller call, owner auto-run 2026-11-19): the row's regular gas, the part EIP-7825's 2^24 caps (the
    transaction's gas limit covers regular + state and is held to the block gas limit). An uncounted row: the worst
    `<key>_regular` of its variant keys `keys`, rounded up; None when a variant lacks the split. A counted row: the line over
    the points `<kind>_<entry>_n<N>_<lane>_<variant>_regular` (a count-0 key's own `_regular` the point N = 0): its slope the
    steepest between two neighbouring points of any variant and lane (the derived runs `_ua_` included), its figure the largest
    point of the row's lane less slope × N (at least 1); (None, None) without two points of one variant. Returns the row's
    `regular` part and the slope (`per_item.regular`)."""
    if not counted:
        if any(f"{k}_regular" not in m for k in keys):
            return None, None
        x = max(m[f"{k}_regular"] for k in keys)
        return {"gas": ceil1000(x), "measured": x, "source": f"{src}#{','.join(f'{k}_regular' for k in keys)}"}, None
    pat = re.compile(rf"^{re.escape(kind)}_{re.escape(entry)}_n(\d+)_(fresh|used|ua)_(.+)_regular$")
    series = {}
    for k in m:
        hit = pat.match(k)
        if hit:
            series.setdefault((hit[2], hit[3]), {})[int(hit[1])] = k
    for k in keys:  # a count-0 measurement with its split
        if f"{k}_regular" in m:
            series.setdefault((lane, k.split(f"_{lane}_", 1)[1]), {})[0] = f"{k}_regular"
    slopes = [
        -(-(m[pts[b]] - m[pts[a]]) // (b - a)) for pts in series.values() for a, b in zip(sorted(pts), sorted(pts)[1:])
    ]
    own = [(n, k) for (ln, _), pts in series.items() if ln == lane for n, k in pts.items()]
    if not slopes or not own:
        return None, None
    s = max(max(slopes), 0)
    x = max(1, max(m[k] - s * n for n, k in own))
    used = sorted(k for pts in series.values() for k in pts.values())
    return {"gas": ceil1000(x), "measured": x, "source": f"{src}#{','.join(used)}"}, s


def measured(m, kind, entry, lane):
    """The counts `N` a counted row's own lane was measured at (`<kind>_<entry>_n<N>_<lane>_<variant>`)."""
    pat = re.compile(rf"^{re.escape(kind)}_{re.escape(entry)}_n(\d+)_{lane}_")
    return [int(hit[1]) for k in m if (hit := pat.match(k))]


def measured_max(m, kind, entry, lane):
    """M18 (merged-tree review, 2026-11-20): the largest of them; a quote above it is refused, the line never extrapolated
    past its points."""
    return max(measured(m, kind, entry, lane), default=None)


def bands(inputs, m, base):
    """A counted entry whose cost steps (`inputs`' `bands`, the measured name -> the entry): a row a band of the count, in
    rising order, the first whose `measured_max` reaches a count read. A count between two bands is priced at the upper one's
    first point, never on its line below it: the reader takes that point for twice the lower band's `measured_max`, so a band
    first measured elsewhere is refused."""
    tops = {}
    for row in base:
        name = inputs.get("bands", {}).get(row["entry"])
        if name is None:
            continue
        key, lane = (name, row["kind"], row["fresh"]), "fresh" if row["fresh"] else "used"
        first = min(measured(m, row["kind"], row["entry"], lane))
        if key in tops and first != 2 * tops[key]:
            raise SystemExit(f"{row['kind']} {row['entry']}: first measured at {first}, not at twice {tops[key]}")
        tops[key] = row["per_item"]["measured_max"]
        row["entry"] = name


def by_variant(inputs, base):
    """The rows measured in a state the SDK tells apart by variant (`inputs`' `by_variant`, the measured name -> the entry and its
    variant): a row of the entry's own beside the plain one."""
    left = set(inputs.get("by_variant", {}))
    for row in base:
        if (name := row["entry"]) in inputs.get("by_variant", {}):
            row["entry"], row["variant"] = inputs["by_variant"][name]
            left.discard(name)
    if left:
        raise SystemExit(f"by_variant: no row of {sorted(left)}")


def overshoots(m, base):
    """The counted rows whose line the harness let sit above the largest count (owner 2026-11-19, P1, P2; proposal P4):
    one assumption each, its worst excess over the variants and signers. The forms with a second auditor, a row a count of
    payees (`<entry>_legs<n>_<form>`), share one of their entry."""
    out, of = [], {}
    for kind, entry in sorted({(r["kind"], r["entry"]) for r in base if "per_item" in r}):
        keys = sorted(k for k in m if k.startswith(f"{kind}_{entry}_overshoot_"))
        of.setdefault((kind, re.sub(r"_legs\d+_.*", "", entry)), []).append((entry, keys))
    for (kind, entry), rows in of.items():
        keys = [k for _, ks in rows for k in ks]
        if keys:
            src = ", ".join(keys) if rows[0][0] == entry else f"{kind}_{entry}_legs*_overshoot_*"
            out.append(
                f"{kind} {entry}: the per-item line (worst slope) is above the measured figure at every measured count, "
                f"by up to {max(m[k] for k in keys):,} gas at the largest ({src}); the excess is refunded."
            )
    return out


INPUTS = "clients/scaas-sdk/gas/inputs.json"


def line_rows(inputs, m, src):
    """The registry line's verify rows (spec 2026-11-19-registry-verify-only-kinds §12, CTR-UA-0065), from the input list's
    `verify_line` (figures of its forge test's run log, typed into the input list): per signer kind and depth d (1..), a
    `precompile` and a `fallback` row, the kind's verify delta plus the line's figure at d less the holder's own check; per
    depth a `write` row (W1), the delta plus d times the dearest step between two depths of the write path's figures. Each
    row is marked `stand_in` (registry overhead on stand-in verifiers) and carries the kind's `sig_bytes` and `margin`."""
    vl = inputs.get("verify_line")
    if not vl:
        return []

    def row(signer, measured, source, **cols):
        r = {"signer": signer, "gas": ceil1000(measured), "measured": measured, "source": source}
        r["sig_bytes"] = m[f"verify_0x{signer:04x}_sig_bytes"]
        if str(signer) in inputs["margin"]:
            r["margin"] = inputs["margin"][str(signer)]
        r["stand_in"] = vl["stand_in"]
        r.update(cols)
        return r

    out = []
    for key, k in vl["kinds"].items():
        signer = int(key)
        delta = f"verify_0x{signer:04x}_delta"
        for path in ("precompile", "fallback"):
            for i, g in enumerate(k[path]):
                src_line = f"{INPUTS}#verify_line.kinds.{key}.{path}[{i}]-holder ({vl['forge']} {k['test']})"
                out.append(
                    row(signer, m[delta] + g - k["holder"], f"{src}#{delta} + {src_line}", path=path, depth=i + 1)
                )
    w = vl["write"]
    delta = f"verify_0x{w['signer']:04x}_delta"
    step = max(b - a for a, b in zip(w["accept"], w["accept"][1:]))
    for d in range(1, len(w["accept"]) + 1):
        src_line = f"{INPUTS}#verify_line.write.accept: depth x the dearest step ({vl['forge']} {w['test']})"
        out.append(row(w["signer"], m[delta] + d * step, f"{src}#{delta} + {src_line}", depth=d, write=True))
    return out


def derived_rows(inputs):
    """Owner 2026-12-01 (review R4-C-2, option (a)): a counted app row derived from forge rows already measured, typed into
    the input list's `derived` (`<kind>:<entry>` -> the forge file, its `line` (member keys, regular, state, row) of calls
    carrying every wrap, other `points` of the same call, the `wrap` rows (wraps, regular, state, row) of `addWraps`, the
    test's regular `slack`, `measured_max`, `stand_in`); no new measurement. Counted by `members` and `wraps`: a member's
    regular the steepest regular slope of the line (the slack on both ends), all of the call's regular (a call carrying
    fewer wraps costs no more regular than one carrying all), a wrap's state the smallest state slope of the `wrap` rows
    and a member's the rest of the line's steepest state slope (a wrap's state put low keeps the row at or above a call
    carrying fewer wraps than member keys); the intercepts the largest point less its slopes. Every point is checked at or
    under the row."""
    out = []
    for key, d in inputs.get("derived", {}).items():
        kind, entry = key.split(":")
        sl, line, wrap = d["slack"], sorted(d["line"]), sorted(d["wrap"])
        pts = line + d["points"]
        # the fifth re-review's X-1: each typed point equals the forge file's pin of the same row, so a moved pin refuses the table
        with open(os.path.join(ROOT, d["forge"])) as f:
            pins = {
                m[1]: (int(m[2].replace("_", "")), int(m[3].replace("_", "")))
                for m in re.finditer(r'_row\(\s*"([^"]+)",\s*([0-9_]+),\s*([0-9_]+)\s*\)', f.read())
            }
        for p in pts + wrap:
            if pins.get(p[3]) != (p[1], p[2]):
                raise SystemExit(f"{key}: {p[3]!r} is {pins.get(p[3])} in {d['forge']}, typed {(p[1], p[2])}")

        def steepest(ps, i, slack):
            return max(-(-(b[i] + slack - a[i] + slack) // (b[0] - a[0])) for a, b in zip(ps, ps[1:]))

        reg = steepest(line, 1, sl)
        w = min((b[2] - a[2]) // (b[0] - a[0]) for a, b in zip(wrap, wrap[1:]))
        member = reg + steepest(line, 2, 0) - w
        r0 = max(1, max(p[1] + sl - reg * p[0] for p in pts))
        g0 = max(1, max(p[1] + sl + p[2] - (member + w) * p[0] for p in pts))
        for p in pts:  # each call carries every wrap: wraps = member keys
            if ceil1000(r0) + reg * p[0] < p[1] + sl or ceil1000(g0) + (member + w) * p[0] < p[1] + sl + p[2]:
                raise SystemExit(f"{key}: the row is below {p[3]}")
        src = f"{INPUTS}#derived.{key} ({d['forge']})"
        top = d["measured_max"]
        out.append(
            {
                "entry": entry,
                "kind": kind,
                "fresh": False,
                "gas": ceil1000(g0),
                "measured": g0,
                "source": src,
                "item": "members",
                "per_item": {"gas": member, "base_count": 0, "source": src, "regular": reg, "measured_max": top},
                "regular": {"gas": ceil1000(r0), "measured": r0, "source": src},
                "item_also": "wraps",
                "per_item_also": {"gas": w, "base_count": 0, "source": src, "regular": 0, "measured_max": top},
                "stand_in": d["stand_in"],
            }
        )
    return out


def table(inputs, m):
    # the name the rows' sources cite: the table the measurement files make up (`measurements_source`, else the file)
    src = inputs.get("measurements_source", inputs["measurements"])
    # the transaction's own gas (T26 B2-1): its intrinsic cost and calldata price, data the SDK reads as a base row
    tx = inputs["transaction"]
    base = [
        {
            "entry": "transaction",
            "kind": "evm",
            "fresh": False,
            "gas": tx["gas"],
            "measured": tx["gas"],
            "source": tx["source"],
            "per_byte": {"input": "calldata", "gas": tx["per_byte"], "source": tx["source"]},
        }
    ]
    if "standard" in tx:  # the side EIP-7976's floor is compared with, and a new storage slot's state gas (EIP-8037)
        s = tx["standard"]
        part = {"input": "calldata", "gas": s["per_byte"], "source": s["source"]}
        slot = {"gas": s["slot"], "base_count": 0, "source": s["source"]}
        base.append({**base[0], "entry": "transaction.standard", "per_byte": part, "item": "slots", "per_item": slot})
    pending = []
    for group in inputs["base"]:
        for kind in group["kinds"]:
            for entry in group["entries"]:
                # a group `fresh_only` (the registry writes, controller call 2026-11-19): only the lane the SDK quotes; a group
                # `used_only` (an app's calls, controller call 2026-11-30: no lane, the SDK quotes them not fresh) the other
                lanes = (True,) if group.get("fresh_only") else (False,) if group.get("used_only") else (True, False)
                for fresh in lanes:
                    keys = variants(m, f"{kind}_{entry}_{'fresh' if fresh else 'used'}_")
                    if not keys:
                        raise SystemExit(f"no measurement for {kind} {entry} {'fresh' if fresh else 'used'}")
                    measured = max(m[k] for k in keys)
                    row = {
                        "entry": entry,
                        "kind": kind,
                        "fresh": fresh,
                        "gas": ceil1000(measured),
                        "measured": measured,
                        "source": f"{src}#{','.join(keys)}",
                    }
                    if entry in inputs["per_byte"]:
                        pkeys = variants(m, f"{kind}_{entry}_per_byte_")
                        if not pkeys:
                            raise SystemExit(f"no per-byte measurement for {kind} {entry}")
                        not_kept(m, kind, entry)
                        row["per_byte"] = {
                            "input": inputs["per_byte"][entry],
                            "gas": max(m[k] for k in pkeys),
                            "source": f"{src}#{','.join(pkeys)}",
                        }
                    if entry in inputs["save"]:
                        row["save"] = extra(m, src, kind, entry, "saved")
                        if row["save"] is None:
                            raise SystemExit(f"no saved-record measurement for {kind} {entry}")
                    fee = extra(m, src, kind, entry, "fee")
                    if fee is not None:
                        row["fee_extra"] = fee
                    ua_row(inputs, m, src, row, pending)
                    row.update(per_item(inputs, m, src, f"{kind}:{entry}", f"{kind}_{entry}_per_item_"))
                    lane = "fresh" if fresh else "used"
                    reg, slope = regular(m, src, kind, entry, lane, keys, "per_item" in row)
                    if reg is not None:  # EIP-8037: the part EIP-7825's cap holds
                        row["regular"] = reg
                        if slope is not None:
                            row["per_item"]["regular"] = slope
                    if "per_item" in row and (top := measured_max(m, kind, entry, lane)) is not None:
                        row["per_item"]["measured_max"] = top
                    per_item_also(inputs, m, src, kind, entry, lane, row)
                    if f"{kind}:{entry}" in inputs.get("base_stand_in", {}):  # I2: a stand-in priced the row
                        row["stand_in"] = inputs["base_stand_in"][f"{kind}:{entry}"]
                    base.append(row)
    ua_fallback(base, pending)
    base += pool_rows(inputs, m, src)
    base += pqz_pool_rows(inputs, m, src)
    base += taxed_rows(inputs, m, src)
    without_check(inputs, m, base)
    base += derived_rows(inputs)
    base += kept_rows(inputs, m, src)
    paired(base)
    verify = [
        {
            "signer": 0,
            "gas": 0,
            "measured": 0,
            "source": "the reference signer (0 by definition)",
            "sig_bytes": m["verify_native_sig_bytes"],
        }
    ]
    for signer in inputs["verify"]:
        k = f"verify_0x{signer:04x}_delta"
        if k not in m:
            raise SystemExit(f"no measurement {k}")
        row = {"signer": signer, "gas": ceil1000(m[k]), "measured": m[k], "source": f"{src}#{k}"}
        row["sig_bytes"] = m[f"verify_0x{signer:04x}_sig_bytes"]
        if str(signer) in inputs["margin"]:
            row["margin"] = inputs["margin"][str(signer)]
        row.update(per_item(inputs, m, src, str(signer), f"verify_0x{signer:04x}_per_item"))
        if str(signer) in inputs["stand_in"]:
            row["stand_in"] = inputs["stand_in"][str(signer)]
        verify.append(row)
    # ARCH-POS-0018: a kind's check where the chain has no precompile for it, by path: `cache` the registry's, on its cached key;
    # `uncached` the verifier's on the FIPS key, which the registry refuses (the reader's figure, never quoted)
    for path, signers in inputs.get("verify_paths", {}).items():
        for signer in signers:
            k = f"verify_0x{signer:04x}"
            d = f"{k}_{path}_delta"
            if d not in m:
                raise SystemExit(f"no measurement {d}")
            row = {"signer": signer, "gas": ceil1000(m[d]), "measured": m[d], "source": f"{src}#{d}"}
            verify.append({**row, "sig_bytes": m[f"{k}_sig_bytes"], "path": path})
    verify += line_rows(inputs, m, src)
    bands(inputs, m, base)
    assumptions = inputs["assumptions"] + overshoots(m, base)
    by_variant(inputs, base)
    return {
        "format": "scaas.gas-table",
        "v": 2,
        "name": inputs["name"],
        "family": inputs["family"],
        "assumptions": assumptions,
        "base": base,
        "verify": verify,
    }


def without_check(inputs, m, base):
    """CLI-SDK-0009's Change of 2026-12-27: every signature an entry has checked is a verify part of its own in the quote, so
    the rows of `inputs`' `holder_check.entries` (`<kind>:<entry>`), measured with the holder's signature checked, lose that
    check: each source item `a` becomes `a-<key>`, the first key less the verify delta of the kind it was measured with. A
    figure and the delta are rounded up apart, so a row and its kind's verify row together are never under the measurement.
    A row of `kept_check.entries` (`<kind>:<entry>`: whose check it was measured with) keeps its figures: the quote adds the
    signer's check beside the one it holds, and the row says so."""
    kept = inputs.get("kept_check", {"entries": {}})
    left = set(kept["entries"])
    if both := left & set(inputs.get("holder_check", {"entries": []})["entries"]):
        raise SystemExit(f"holder_check and kept_check: {sorted(both)}")
    for row in base:
        name = f"{row['kind']}:{row['entry']}"
        if name in kept["entries"]:
            left.discard(name)
            note = kept["note"].format(check=kept["entries"][name])
            row["stand_in"] = f"{row['stand_in']}; {note}" if "stand_in" in row else note
    if left:
        raise SystemExit(f"kept_check: no row of {sorted(left)}")
    spec = inputs.get("holder_check")
    if not spec:
        return
    key, left = spec["key"], set(spec["entries"])
    for row in base:
        name = f"{row['kind']}:{row['entry']}"
        if name not in spec["entries"]:
            continue
        left.discard(name)
        for part in (row, row["regular"]):
            if part["measured"] <= m[key]:
                raise SystemExit(f"{name}: {part['measured']} holds no check of {m[key]}")
            part["measured"] -= m[key]
            part["gas"] = ceil1000(part["measured"])
            src, keys = part["source"].split("#")
            part["source"] = f"{src}#{','.join(f'{k}-{key}' for k in keys.split(','))}"
        row["stand_in"] += "; " + spec["note"]
    if left:
        raise SystemExit(f"holder_check: no row of {sorted(left)}")


def kept_rows(inputs, m, src):
    """docs/clients/scaas-sdk.md#gas-bytes-kept: the row of an app call whose bytes argument is kept in state (`inputs`'
    `kept_bytes`: `<kind>:<entry>` -> the `input` and its measured `points`, a length -> its pin): its per-byte part the
    steepest slope between two neighbouring points, whole (`gas`) and regular (`regular`) apart, both rounded up, and
    `measured_max` the largest length; its figure and its regular one the largest point less slope x length, so the line is
    at or above every point. The state gas grows from each length to the next, else the bytes are not kept and the row is
    refused. A contract call has no lane: the row is not fresh."""
    out = []
    for key, k in inputs.get("kept_bytes", {}).items():
        kind, entry = key.split(":")
        pts = sorted((int(n), pin) for n, pin in k["points"].items())
        if len(pts) < 2:
            raise SystemExit(f"{key}: one length is no line")
        state = [m[pin] - m[pin + "_regular"] for _, pin in pts]
        if any(b <= a for a, b in zip(state, state[1:])):
            raise SystemExit(f"{key}: its state gas does not grow with its bytes, so they are not kept")

        def line(part):
            v = [(n, m[pin + part]) for n, pin in pts]
            slope = max(0, *(-(-(h - g) // (b - a)) for (a, g), (b, h) in zip(v, v[1:])))
            return slope, max(1, *(g - slope * n for n, g in v))

        (whole, at), (reg, reg_at) = line(""), line("_regular")
        source = f"{INPUTS}#kept_bytes.{key} ({src}#{','.join(pin for _, pin in pts)})"
        out.append(
            {
                "entry": entry,
                "kind": kind,
                "fresh": False,
                "gas": ceil1000(at),
                "measured": at,
                "source": source,
                "per_byte": {
                    "input": k["input"],
                    "gas": whole,
                    "source": source,
                    "regular": reg,
                    "measured_max": pts[-1][0],
                },
                "regular": {"gas": ceil1000(reg_at), "measured": reg_at, "source": source},
            }
        )
    return out


def paired(base):
    """The SDK's parse refuses the same (`GasItemUnpaired`): a per-byte part's regular figure without the row's, and of an
    input kept in state (KEPT) either without the other."""
    for row in base:
        p = row.get("per_byte")
        if p is None:
            continue
        split, own = "regular" in p, "regular" in row
        if split and not own or p["input"] in KEPT and split != own:
            raise SystemExit(f"{row['kind']} {row['entry']}: the per-byte part and the row must both name `regular`")


def not_kept(m, kind, entry):
    """A per-byte part of one figure stands for bytes that are not kept: two measured lengths of the input
    (`<kind>_<entry>_body<N>_<variant>`) have one state gas."""
    pat = re.compile(rf"^{re.escape(kind)}_{re.escape(entry)}_body\d+_(.+)_state$")
    state = {}
    for k in m:
        if hit := pat.match(k):
            state.setdefault(hit[1], set()).add(m[k])
    if any(len(v) > 1 for v in state.values()):
        raise SystemExit(f"{kind} {entry}: its bytes are kept in state, its per-byte part needs the two parts")


def pool_rows(inputs, m, src):
    """ZAP-0078 "The row's key": the Zether pool's entries, one row a variant (ZAP-0080's columns by their values, `inputs`'
    `pool_variants`), the worst of the measured runs named for it; a pool's nonce is no lane, so each row is `fresh`."""
    out = []
    for entry, rows in inputs.get("pool_variants", {}).items():
        named = [x for names in rows.values() for x in names]
        have = {k.split("_fresh_", 1)[1] for k in variants(m, f"zether_{entry}_fresh_") if not k.endswith("_calldata")}
        if sorted(named) != sorted(have):
            raise SystemExit(f"{entry}: the measured runs {sorted(have)} are not the variants' {sorted(named)}")
        for variant, names in rows.items():
            keys = [f"zether_{entry}_fresh_{x}" for x in names]
            g, r = max(m[k] for k in keys), max(m[f"{k}_regular"] for k in keys)
            row = {"entry": entry, "kind": "zether", "fresh": True, "gas": ceil1000(g), "measured": g}
            row["source"] = f"{src}#{','.join(keys)}"
            row["regular"] = {
                "gas": ceil1000(r),
                "measured": r,
                "source": f"{src}#{','.join(f'{k}_regular' for k in keys)}",
            }
            if variant:
                row["variant"] = variant
            out.append(row)
    return out


def pqz_pool_rows(inputs, m, src):
    """PQP-0118 "The row's key": the PQZ pool's entries, one row a variant: PQP-0120's columns by their values (`inputs`'
    `pqz_pool.columns`, in the table's order), the worst of the runs measured for it; a pool entry has no lane, so each row is
    `fresh`. `ragequit` names what a script's run does not: the payout of each ragequit. A run's name ends with what it has
    beside the columns: `_delivery` (a populated one), `_hash` (an `OFFCHAIN` token that keeps the proof's hash alone), `_opening`."""
    spec = inputs.get("pqz_pool")
    if not spec:
        return []
    out = []
    for entry, columns in spec["columns"].items():
        pre = f"pqz_pool_{spec['measured_as'].get(entry, entry)}_"
        run = re.compile(
            rf"^{pre}(k\d+)_(precompile|offchain)_(mds|p2)_(all|chain|named)_A(\d)C(\d)L(\d)U(\d)"
            r"(?:_(public|hidden))?(_delivery)?(_hash)?(_opening)?$"
        )
        rows = {}
        for k in m:
            hit = run.match(k)
            if not hit:
                continue
            _, path, matrix, assoc, a, c, link, u, payout, delivery, carry, opening = hit.groups()
            payout = payout or (spec["ragequit"].get(k[len(pre) :]) if entry == "mtxPoolRagequit" else None)
            value = {
                **dict(zip("ACLU", (a, c, link, u))),
                "op1": "pqzl-split" if opening else "pqzl",
                "delivery": "populated" if delivery else "empty",
                "hashMatrix": matrix,
                "path": path + (",carry=hash" if carry else ""),
                # `poolAssocStep()`: 1 (Cauchy) or 2 (Poseidon2) under `CHAIN_DERIVED`, else 0
                "step": "0" if assoc != "chain" else "1" if matrix == "mds" else "2",
                "payout": payout,
            }
            if None in (value[x] for x in columns):
                raise SystemExit(f"{k}: a column of {columns} is not named")
            if (delivery and "delivery" not in columns) or (carry and path != "offchain"):
                raise SystemExit(f"{k}: a delivery or a kept hash the entry's row has no column for")
            # an opening token's payment is a row of its own: the value proof's column, or the payout's own mark
            pays = entry.startswith("mtxPoolWithdrawStepB") or payout == "hidden"
            if opening and not pays and "op1" not in columns:
                raise SystemExit(f"{k}: an opening the entry's row has no column for")
            name = ",".join(f"{x}={value[x]}" for x in columns) + (",opening=1" if opening and pays else "")
            rows.setdefault(name, []).append(k)
        if not rows:
            raise SystemExit(f"no measurement for the pool entry {entry}")
        for variant, keys in rows.items():
            g, r = max(m[k] for k in keys), max(m[f"{k}_regular"] for k in keys)
            regular = {
                "gas": ceil1000(r),
                "measured": r,
                "source": f"{src}#{','.join(f'{k}_regular' for k in keys)}",
            }
            row = {"entry": entry, "kind": "pqz", "variant": variant, "fresh": True, "gas": ceil1000(g), "measured": g}
            out.append({**row, "source": f"{src}#{','.join(keys)}", "regular": regular, "stand_in": spec["stand_in"]})
    return out


# what a taxed form's measured name ends with on an `OFFCHAIN` token, and its row's variant
OFF_TAGS = (("", None), ("offchain", "path=offchain"), ("offchainhash", "path=offchain,carry=hash"))


def taxed_rows(inputs, m, src):
    """A PQZ taxed payment (`inputs`' `taxed`, an entry of the kind `pqz`): one row a form, its kind `pqz.<S><F><A>` (the
    opening, the hidden fee, the auditor's copy; `pqz_<entry>_fresh_S<S>F<F>A<A>_<variant>`), and one a part a payment may have
    besides, its kind `pqz.<part>` (`pqz_<entry>_part_<part>_<variant>`), each the worst of its variants. A form's
    `fee_extra` and `ua_extra` are measured where the entry has a lane's envelope (`envelope`), a public fee only on a form that
    hides none. One nonce state: every row is `fresh`. An `OFFCHAIN` token's rows are beside them under `OFF_TAGS`' variants: a
    form without the opening in both carries, one with it (always `OFFCHAIN`) in the hash's alone, its plain row the proof's."""
    out = []

    def row(entry, kind, keys):
        def worst(keys):
            x = max(m[k] for k in keys)
            return {"gas": ceil1000(x), "measured": x, "source": f"{src}#{','.join(keys)}"}

        split = worst([f"{k}_regular" for k in keys])
        x = {"entry": entry, "kind": f"pqz.{kind}", "fresh": True, **worst(keys)}
        # the format has no split of 0: a part that adds state gas alone counts whole on the regular side too
        return {**x, "regular": split} if split["measured"] else x

    less = f"verify_0x{inputs['ua_signer']:04x}_delta"
    for entry, spec in inputs.get("taxed", {}).items():
        pre = f"pqz_{entry}_"
        for (off, path), s, f, a in itertools.product(OFF_TAGS, *["01"] * 3):
            if off == "offchain" and s == "1":
                continue
            tag = f"S{s}F{f}A{a}{off}_"
            keys = variants(m, f"{pre}fresh_{tag}")
            if not keys:
                raise SystemExit(f"no measurement for {pre}fresh_{tag}")
            x = {**row(entry, s + f + a, keys), **({"variant": path} if path else {})}
            if spec["envelope"]:
                mine = {k: v for k, v in m.items() if f"_{tag}" in k or k == less}
                fee, ua = extra(mine, src, "pqz", entry, "fee"), extra(mine, src, "pqz", entry, "ua", less)
                if (fee is None) != (f == "1") or not variants(mine, f"{pre}ua_"):
                    raise SystemExit(
                        f"{pre}{tag}: a public fee is on a form that hides none, a derived signer on every form"
                    )
                x.update({k: v for k, v in (("fee_extra", fee), ("ua_extra", ua)) if v is not None})
            out.append({**x, "stand_in": spec["stand_in"]})
        for part in spec["parts"]:
            keys = variants(m, f"{pre}part_{part}_")
            if not keys:
                raise SystemExit(f"no measurement for {pre}part_{part}")
            out.append(row(entry, part, keys))
    return out


def load_measurements(path):
    """The measurement table: one JSON file, or a directory of them merged (the SDK gas pins, one file per measured
    contract, owner 2026-12-06; a key in two files is refused)."""
    if not os.path.isdir(path):
        with open(path) as f:
            return json.load(f)
    m = {}
    for name in sorted(n for n in os.listdir(path) if n.endswith(".json")):
        with open(os.path.join(path, name)) as f:
            for k, v in json.load(f).items():
                if k in m:
                    raise SystemExit(f"[gas] {k} in two files of {path}")
                m[k] = v
    return m


MAP = os.path.join(ROOT, "smartcontracts", "evm", "test", "vectors", "sdk_gas_map.json")


def contract_of(key, rules):
    """The contract of `key` by the forge pins' rule table (the longest prefix; an unmapped key is refused)."""
    best = max((p for p, _ in rules if key.startswith(p)), key=len, default=None)
    if best is None:
        raise SystemExit(f"[gas] no contract for {key} in sdk_gas_map.json")
    return dict(rules)[best]


def split_table(t, map_path=MAP):
    """The table as its files (ARCH-POS-0041): `table.json` the header, `<Contract>.json` its base rows (key
    `<kind>_<entry>`) and verify rows (key `verify_0x<signer>`), each in the table's order."""
    with open(map_path) as f:
        m = json.load(f)
    rules = list(zip(m["prefixes"], m["contracts"]))
    files = {"table.json": {k: v for k, v in t.items() if k not in ("base", "verify")}}
    for part, key in (
        ("base", lambda r: f"{r['kind'].split('.')[0]}_{r['entry']}"),
        ("verify", lambda r: f"verify_0x{r['signer']:04x}"),
    ):
        for r in t[part]:
            files.setdefault(contract_of(key(r), rules) + ".json", {}).setdefault(part, []).append(r)
    return {n: json.dumps(c, indent=2) + "\n" for n, c in files.items()}


def load_table(path):
    """The reference table, its files merged: the header, then each contract file's rows in file-name order."""
    with open(os.path.join(path, "table.json")) as f:
        t = dict(json.load(f), base=[], verify=[])
    for n in sorted(os.listdir(path)):
        if n.endswith(".json") and n != "table.json":
            with open(os.path.join(path, n)) as f:
                c = json.load(f)
            t["base"] += c.get("base", [])
            t["verify"] += c.get("verify", [])
    return t


def outputs(t, out):
    """`--out`'s files, path to text: a `.json` path takes the one v2 document, unsplit (a module's own table,
    CLI-SDK-0009; review X-6), any other path the reference directory split by measured contract (ARCH-POS-0041)."""
    if out.endswith(".json"):
        return {out: json.dumps(t, indent=2) + "\n"}
    return {os.path.join(out, n): text for n, text in split_table(t).items()}


def stale(out, files):
    """In directory mode, the `.json` files of `out` the table no longer has. A directory holding `.json` files but no
    `table.json` is not a reference directory: refused before anything in it changes (review X-7)."""
    if out.endswith(".json") or not os.path.isdir(out):
        return []
    have = {os.path.join(out, n) for n in os.listdir(out) if n.endswith(".json")}
    if have and os.path.join(out, "table.json") not in have:
        raise SystemExit(f"[gas] {out}: .json files and no table.json, not a reference directory; refused")
    return sorted(have - set(files))


def measure(inputs):
    forge = os.path.join(ROOT, inputs["forge_dir"])
    env = dict(os.environ, SDK_GAS_WRITE="true")
    runs = inputs["runs"]
    for i, (path, contract, test) in enumerate(runs, 1):
        print(f"[gas] {i}/{len(runs)} {contract}.{test}", flush=True)
        cmd = [os.path.join(ROOT, "scripts", "capped"), "forge", "test", "--match-path", path]
        cmd += ["--match-contract", f"^{contract}$", "--match-test", f"^{test}\\("]
        r = subprocess.run(cmd, cwd=forge, env=env, capture_output=True, text=True, check=False)
        if r.returncode != 0 or not re.search(r"\b1 passed\b", r.stdout):
            sys.stdout.write(r.stdout[-4000:] + r.stderr[-2000:])
            raise SystemExit(f"[gas] FAIL {contract}.{test}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--inputs", default=os.path.join(ROOT, "clients", "scaas-sdk", "gas", "inputs.json"))
    p.add_argument("--out", default=os.path.join(ROOT, "clients", "scaas-sdk", "gas", "reference"))
    p.add_argument("--measure", action="store_true")
    p.add_argument("--check", action="store_true")
    a = p.parse_args()
    t0 = time.monotonic()
    with open(a.inputs) as f:
        inputs = json.load(f)
    if a.measure:
        measure(inputs)
    m = load_measurements(os.path.join(ROOT, inputs["measurements"]))
    t = table(inputs, m)
    files = outputs(t, a.out)
    size = len(json.dumps(t, separators=(",", ":"), ensure_ascii=False).encode())
    took = f"{len(t['base'])} base, {len(t['verify'])} verify rows, {size:,} bytes as one table; {time.monotonic() - t0:.1f} s"
    gone = stale(a.out, files)
    if a.check:
        bad = list(gone)
        for p, text in files.items():
            if not os.path.isfile(p):
                bad.append(p)
                continue
            with open(p) as f:
                if f.read() != text:
                    bad.append(p)
        if bad:
            names = ", ".join(
                os.path.relpath(p, os.path.dirname(a.out) if a.out.endswith(".json") else a.out) for p in bad
            )
            raise SystemExit(f"[gas] {a.out}: {names} differ from the measurement; run generate.py ({took})")
        print(f"[gas] check ok: {len(files)} files ({took})")
        return
    for p in gone:
        os.remove(p)
    for p, text in files.items():
        os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
    print(f"[gas] wrote {a.out}: {len(files)} files ({took})")


if __name__ == "__main__":
    main()
