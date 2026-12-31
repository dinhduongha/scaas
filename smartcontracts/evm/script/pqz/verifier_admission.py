# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Which OFFCHAIN verifiers a move of PQZ_VERIFIER_REST_GAS turns away (CTR-PQZ-0028 R5's disclosure), by the arithmetic of
PqzCore.verifierStrict over the caps script/DeployBase.sol deploys: the single keys and every n-of-n quorum of up to eight
members, with ML-DSA checked in Solidity and with ML-DSA on its precompile. The bound before the re-review R2-1 (line 1 with
16 A, no slot term) at the old REST against today's (21 A and MSIG_SLOT_GAS a slot, an n-of-n quorum n slots) at the set's
REST; then the PQZ holders the debit bound (CTR-UA-0016) turns away when PQZ_DEBIT_RETENTION_GAS enters its line 1: the
single KEM-holder kinds and the n-of-n quorums with a PQ member over every member kind a holder may hold (R3-2), kinds of one
cap and size as one group. The figures are read from the sources, the new REST,
REST_FLOOR and the debit terms from the set's PqzSet.sol; nothing is written by hand. "classical" is a native id, p256 or
webauthn-p256 (400,000 gas each). UNAUDITED tooling.
  python3 -I script/pqz/verifier_admission.py <set> <old REST>                 from smartcontracts/evm; prints the list
  python3 -I script/pqz/verifier_admission.py <set> <old REST> --check <file>  rc 1 unless <file> is that list
  python3 -I script/pqz/verifier_admission.py --moved <set>=<old REST>,<old REST_FLOOR> ... [--check <file>]
                                                                               both lines moved: today's bound at the old pair
                                                                               against the set's, 2-of-3 shapes and n-of-n quorums
  python3 -I script/pqz/verifier_admission.py --self-test                      R3-2's two-member regression"""

import collections
import itertools
import os
import re
import sys

EVM = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(EVM, "script/onchain"))
import ragequitfit  # noqa: E402

CAP = 1 << 24
MEMBERS = 8


def src(path):
    with open(os.path.join(EVM, path)) as f:
        return f.read()


def const(text, name):
    return int(re.search(rf"constant {name} = ([\d_]+);", text).group(1).replace("_", ""))


CORE = src("src/pqz/PqzCore.sol")
NATIVE, MEMBER, ACCEPTED, SLOT, SIGEXEC = (
    const(CORE, n)
    for n in ("NATIVE_VERIFY_GAS", "MSIG_MEMBER_GAS", "MSIG_ACCEPTED_GAS", "MSIG_SLOT_GAS", "SIG_EXEC_GAS")
)
HOLDERS = ("mldsa44", "mldsa65", "mldsa87", "fndsa512", "fndsa1024")  # UARegistryRegLib._kemHolder
PQ = HOLDERS + ("slhdsa128s",)
CONFIGS = (("ML-DSA checked in Solidity", False), ("ML-DSA on its precompile", True))
MARGIN = const(src("src/common/SigCheck.sol"), "GAS_MARGIN")


def kinds(precompile):
    """{name: (verify cap, A)} of the verifier kinds (PqzCore._verifierKind), the three 400,000 ones as one."""
    d, dep = ragequitfit.deployed_kinds(), src("script/DeployBase.sol")
    body = CORE.split("function _verifierKind")[1].split("}")[0]
    names = [n.lower().replace("_", "-") for n in re.findall(r"k == UAKinds\.(\w+)", body)]
    out = {"classical": (NATIVE, 1_024)}
    for n in names:
        cap, sig, _ = d[n]
        if precompile and n.startswith("mldsa"):
            cap = const(dep, f"CAP_{n.upper()}_PRECOMPILE")
        if (cap, sig) != out["classical"]:
            out[n] = (cap, sig)
    return {n: (c, 192 + (s + 31) // 32 * 32) for n, (c, s) in out.items()}


def holder_kinds(precompile):
    """{name: (verify cap, A)} of the member kinds a PQZ-holder `msig` may hold (every registered single-record member kind
    the deploy enables, ragequitfit.deployed_kinds, and a native id), grouped by equal (cap, A): a group is named by its
    `secp256k1`, `classical` or first member, `holder_groups` lists the rest (R3-2)."""
    d, dep = ragequitfit.deployed_kinds(), src("script/DeployBase.sol")
    by = collections.defaultdict(list)
    by[(NATIVE, 192 + 1_024)].append("native")
    for n, (cap, sig, _) in d.items():
        if precompile and n.startswith("mldsa"):
            cap = const(dep, f"CAP_{n.upper()}_PRECOMPILE")
        by[(cap, 192 + (sig + 31) // 32 * 32)].append(n)
    out, groups = {}, {}
    for v, ns in by.items():
        ns = sorted(ns)
        name = "secp256k1" if "secp256k1" in ns else "classical" if "native" in ns else ns[0]
        out[name], groups[name] = v, ns
    return out, groups


def worst(ks, quorum, single):
    """(W, A) of a single key or an n-of-n quorum, as PqzCore._verifierWorst and the registry's msig bound count them."""
    caps, a = [ks[k][0] for k in quorum], sum(ks[k][1] for k in quorum)
    w = caps[0] if single else sum(caps) + len(caps) * MEMBER + ACCEPTED + max(0, max(caps) - NATIVE) // 63
    return w, a


def lines(ks, quorum, single=False, today=True):
    """(line 1 less REST, 64 * A) of PqzCore.verifierStrict for a quorum of kinds: today's, or before the re-review R2-1."""
    w, a = worst(ks, quorum, single)
    if today and not single:
        w += len(quorum) * SLOT
    return w + w // 63 + MARGIN + (16 + (SIGEXEC if today else 0)) * a, 64 * a


def fits(ks, members, k, rest, floor):
    """PqzCore.verifierStrict of a k-of-n `msig` of equal weights: `_verifierWorst` takes the k dearest caps and, apart from
    them, the k longest signatures."""
    caps = sorted((ks[m][0] for m in members), reverse=True)
    w = sum(caps[:k]) + k * MEMBER + ACCEPTED + len(members) * SLOT + max(0, caps[0] - NATIVE) // 63
    a = sum(sorted((ks[m][1] for m in members), reverse=True)[:k])
    return w + w // 63 + MARGIN + rest + (16 + SIGEXEC) * a <= CAP and floor + 64 * a <= CAP


def named(q):
    c = collections.Counter(q)
    return " + ".join(f"{c[k]} {k}" for k in sorted(c))


def moved(name, rest, floor):
    """The lines of one set: its verifiers at the old (REST, REST_FLOOR) and at PqzSet.sol's."""
    s = src(f"../../pqz-core/params/sets/{name}/PqzSet.sol")
    now = const(s, "PQZ_VERIFIER_REST_GAS"), const(s, "PQZ_VERIFIER_REST_FLOOR_GAS")
    was = rest, floor
    out = ["", f"==== {name}: REST {rest:,} -> {now[0]:,}, REST_FLOOR {floor:,} -> {now[1]:,}"]
    word = ("refused", "accepted")
    for label, pre in CONFIGS:
        ks = kinds(pre)
        out.append(f"== {label}")
        for k in sorted(ks):
            one, two = lines(ks, (k,), True)
            ok = [one + p[0] <= CAP and two + p[1] <= CAP for p in (was, now)]
            big = [max([n for n in range(1, 17) if fits(ks, (k,) * n, n, *p)], default=0) for p in (was, now)]
            out.append(f"single {k}: {word[ok[0]]} -> {word[ok[1]]}; largest n-of-n of it to 16: {big[0]} -> {big[1]}")
        q = ("classical", "classical", "fndsa1024")
        for k in (3, 2):
            ok = [fits(ks, q, k, *p) for p in (was, now)]
            out.append(f"2 classical + 1 fndsa1024, {k}-of-3: {word[ok[0]]} -> {word[ok[1]]}")
        three = [q for q in itertools.combinations_with_replacement(sorted(ks), 3) if fits(ks, q, 2, *was)]
        gone = [q for q in three if not fits(ks, q, 2, *now)]
        out.append(f"2-of-3 shapes accepted: {len(three)} -> {len(three) - len(gone)}; turned away: {len(gone)}")
        out += [f"  2-of-3 | {named(q)}" for q in gone]
        every = [
            q
            for n in range(1, MEMBERS + 1)
            for q in itertools.combinations_with_replacement(sorted(ks), n)
            if fits(ks, q, n, *was)
        ]
        gone = [q for q in every if not fits(ks, q, len(q), *now)]
        out.append(f"n-of-n quorums accepted: {len(every):,} -> {len(every) - len(gone):,}; turned away: {len(gone)}")
        out += [f"  {len(q)}-of-{len(q)} | {named(q)}" for q in gone]
    return out


def moved_report(args):
    out = [
        "CTR-PQZ-0028 R5: the verifiers a move of REST and REST_FLOOR turns away (accepted -> PqzVerifierGas)",
        f"script/pqz/verifier_admission.py --moved {' '.join(args)}",
        f"cap {CAP:,}, the deployed caps; line 1 = W + W/63 + {MARGIN:,} + REST + {16 + SIGEXEC} A, line 2 = REST_FLOOR + 64 A; an msig's",
        f"W takes {SLOT:,} a slot; n-of-n quorums to {MEMBERS} members. Computed from the sources, not measured. UNAUDITED.",
    ]
    for x in args:
        name, pair = x.split("=")
        rest, floor = map(int, pair.split(","))
        out += moved(name, rest, floor)
    return "\n".join(out) + "\n"


def holder_quorums(ks, debit, keep):
    """(registrable before, [(n, line 1 after, quorum)] turned away) of the n-of-n holder quorums with a PQ member."""
    before, gone = 0, []
    for n in range(1, MEMBERS + 1):
        for q in itertools.combinations_with_replacement(sorted(ks), n):
            if not set(q) & set(PQ):
                continue
            w, a = worst(ks, q, False)
            one = w + w // 63 + MARGIN + debit + 16 * a
            if one > CAP or debit + 64 * a > CAP:
                continue
            before += 1
            if one + keep > CAP:
                gone.append((n, one + keep, q))
    return before, gone


def holder_bands(ks, debit, keep, gone):
    """{(PQ members, m, top): (lo, hi, count)} of the turned-away holder quorums, `top` the largest cap of the m other members
    where it exceeds every PQ member's (else 0): with those fixed, line 1 grows with the other members' summed caps C alone,
    and a quorum is turned away iff lo < C <= hi. Checked against the enumeration both ways (every turned-away quorum inside
    its band, every kept registrable one outside)."""

    def key(q):
        pq = tuple(k for k in q if k in PQ)
        top = max([ks[k][0] for k in q if k not in PQ], default=0)
        return pq, len(q) - len(pq), top if top > max([ks[k][0] for k in pq], default=0) else 0

    def line(k, c, extra):
        pq, m, top = k
        caps = [ks[x][0] for x in pq]
        w = sum(caps) + c + (len(pq) + m) * MEMBER + ACCEPTED + max(0, max(caps + [top]) - NATIVE) // 63
        a = sum(ks[x][1] for x in pq) + m * 1_216
        return w + w // 63 + MARGIN + debit + extra + 16 * a

    def edge(k, extra):  # the largest C whose line 1 fits
        lo, hi = -1, CAP
        while hi - lo > 1:
            mid = (lo + hi) // 2
            lo, hi = (mid, hi) if line(k, mid, extra) <= CAP else (lo, mid)
        return lo

    assert all(ks[k][1] == 1_216 for k in ks if k not in PQ)
    bands, seen = {}, collections.Counter()
    for _, _, q in gone:
        k = key(q)
        bands.setdefault(k, (edge(k, keep), edge(k, 0)))
        seen[k] += 1
    gone_set = {q for _, _, q in gone}
    for n in range(1, MEMBERS + 1):
        for q in itertools.combinations_with_replacement(sorted(ks), n):
            k = key(q)
            if k[0] and k in bands:
                c = sum(ks[x][0] for x in q if x not in PQ)
                assert (bands[k][0] < c <= bands[k][1]) == (q in gone_set), q
    return {k: (lo, hi, seen[k]) for k, (lo, hi) in bands.items()}


def self_test():
    """R3-2's regression: a 2-of-2 cached mldsa87 + ed25519 holder (w 9,287,626, A 6,048) is turned away at n2304-kmax4096,
    its line 1 15,907,816 -> 16,843,816; a member kind outside the verifier kinds is in the holder enumeration."""
    s = src("../../pqz-core/params/sets/n2304-kmax4096/PqzSet.sol")
    debit, keep = const(s, "PQZ_DEBIT_MIN_GAS"), const(s, "PQZ_DEBIT_RETENTION_GAS")
    ks, groups = holder_kinds(False)
    assert "ed25519" in ks and "ed25519" not in kinds(False), "ed25519 is a holder member, not a verifier kind"
    q = ("ed25519", "mldsa87")
    w, a = worst(ks, q, False)
    assert (w, a) == (9_287_626, 6_048), (w, a)
    one = w + w // 63 + MARGIN + debit + 16 * a
    assert (one, one + keep) == (15_907_816, 16_843_816), (one, one + keep)
    _, gone = holder_quorums(ks, debit, keep)
    assert (2, 16_843_816, q) in gone, "the 2-of-2 is listed"
    lo, hi, _ = holder_bands(ks, debit, keep, gone)[(("mldsa87",), 1, 0)]
    assert lo < ks["ed25519"][0] <= hi, "and inside its band"

    def at(c, extra):  # line 1 of mldsa87 + one other member of summed cap c, from worst()'s own terms
        w, a = worst(ks, ("mldsa87",), False)
        w, a = w + c + MEMBER, a + 1_216
        return w + w // 63 + MARGIN + debit + extra + 16 * a

    assert at(lo, keep) <= CAP < at(lo + 1, keep) and at(hi, 0) <= CAP < at(hi + 1, 0), "the band's edges are exact"
    assert all(len(v) == len(set(v)) for v in groups.values()) and "bip340" in groups["secp256k1"]
    # an n-of-n quorum in `fits` is `lines`'; a 2-of-3 counts the dearest caps and the longest signatures of different pairs
    ks = kinds(True)
    q = ("classical", "fndsa1024", "mldsa87")
    one, two = lines(ks, q)
    for rest, floor in ((CAP - one, CAP - two), (CAP - one + 1, 0), (0, CAP - two + 1)):
        assert fits(ks, q, 3, rest, floor) == (one + rest <= CAP and two + floor <= CAP), (rest, floor)
    a = ks["mldsa87"][1] + ks["fndsa1024"][1]
    assert fits(ks, q, 2, 0, CAP - 64 * a) and not fits(ks, q, 2, 0, CAP - 64 * a + 1), "the two longest signatures"
    print("verifier_admission.py self-test: ok")


def report(name, old):
    s = src(f"../../pqz-core/params/sets/{name}/PqzSet.sol")
    new, floor = const(s, "PQZ_VERIFIER_REST_GAS"), const(s, "PQZ_VERIFIER_REST_FLOOR_GAS")
    out = [
        f"CTR-PQZ-0028 R5: the verifiers REST {old:,} -> {new:,} turns away at {name} (accepted -> PqzVerifierGas)",
        f"script/pqz/verifier_admission.py {name} {old}; cap {CAP:,}, REST_FLOOR {floor:,}; single keys and n-of-n quorums to",
        f"{MEMBERS} members at the deployed caps; line 1 before = W + W/63 + {MARGIN:,} + {old:,} + 16 A; after = (W + n * {SLOT:,})",
        f"+ (W + n * {SLOT:,})/63 + {MARGIN:,} + {new:,} + {16 + SIGEXEC} A, n the quorum's slots (0 for a single key). UNAUDITED.",
    ]
    for label, pre in CONFIGS:
        ks = kinds(pre)
        out += ["", f"== {label}"]
        for k in sorted(ks):
            one, two = lines(ks, (k,), True)
            was, _ = lines(ks, (k,), True, False)
            ok = was + old <= CAP and two + floor <= CAP, one + new <= CAP and two + floor <= CAP
            out.append(
                f"single {k}: line 1 headroom {CAP - one - new:,}, {['refused', 'accepted'][ok[0]]} -> {['refused', 'accepted'][ok[1]]}"
            )
        before, gone = collections.Counter(), []
        for n in range(1, MEMBERS + 1):
            for q in itertools.combinations_with_replacement(sorted(ks), n):
                one, two = lines(ks, q)
                was, _ = lines(ks, q, today=False)
                if was + old > CAP or two + floor > CAP:
                    continue
                before[n] += 1
                if one + new > CAP:
                    gone.append((n, one + new, q))
        was = sum(before.values())
        out.append(f"quorums accepted: {was:,} -> {was - len(gone):,}; turned away: {len(gone)}")
        for n, one, q in sorted(gone):
            c = collections.Counter(q)
            out.append(f"  {one:,} | " + " + ".join(f"{c[k]} {k}" for k in sorted(c)))
    debit, keep = const(s, "PQZ_DEBIT_MIN_GAS"), const(s, "PQZ_DEBIT_RETENTION_GAS")
    out += [
        "",
        f"CTR-UA-0016: the PQZ holders the debit bound turns away at {name} when PQZ_DEBIT_RETENTION_GAS {keep:,} enters its line 1",
        f"(registrable -> UAPqzHolder): w + w/63 + {MARGIN:,} + {debit:,} [+ {keep:,}] + 16 A <= cap, {debit:,} + 64 A <= cap; the",
        f"single KEM-holder kinds and n-of-n quorums to {MEMBERS} members with a PQ member, at the deployed caps.",
    ]
    for label, pre in CONFIGS:
        ks, groups = holder_kinds(pre)
        out += ["", f"== {label}"]
        for k in sorted(groups):
            if len(groups[k]) > 1:
                out.append(f"group {k}: " + ", ".join(groups[k]))
        for k in sorted(set(HOLDERS) & set(ks)):
            w, a = worst(ks, (k,), True)
            one = w + w // 63 + MARGIN + debit + 16 * a
            out.append(f"single {k}: line 1 headroom {CAP - one - keep:,} after")
        before, gone = holder_quorums(ks, debit, keep)
        out.append(
            f"holder quorums registrable (a group as one kind): {before:,} -> {before - len(gone):,}; turned away: {len(gone)}"
        )
        out.append(
            "  by PQ members + m other members (A 1,216 each; the largest cap named where an other member's is above every PQ"
        )
        out.append(
            "  member's): turned away where the others' caps sum to the first figure or more and at most the second"
        )
        out.append("  (registrable before); then how many such quorums, a group above counted as one kind")
        for (pq, m, top), (lo, hi, n) in sorted(holder_bands(ks, debit, keep, gone).items()):
            c = collections.Counter(pq)
            big = f", the largest cap {top:,}" if top else ""
            out.append(
                f"  " + " + ".join(f"{c[k]} {k}" for k in sorted(c)) + f" + {m} other{big}: {lo + 1:,} to {hi:,}, {n}"
            )
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    a = sys.argv[1:]
    if a == ["--self-test"]:
        sys.exit(self_test())
    held = a.pop() if len(a) > 2 and a[-2] == "--check" else None
    if held:
        a.pop()
    if len(a) > 1 and a[0] == "--moved":
        text = moved_report(a[1:])
    elif len(a) == 2:
        text = report(a[0], int(a[1].replace("_", "").replace(",", "")))
    else:
        sys.exit(__doc__)
    if held is None:
        print(text, end="")
    else:
        with open(held) as f:
            if f.read() != text:
                sys.exit(f"verifier_admission.py: {held} is not the generator's output")
        print("verifier_admission.py: ok")
