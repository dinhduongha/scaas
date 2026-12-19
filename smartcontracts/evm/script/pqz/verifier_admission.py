# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Which OFFCHAIN verifiers a move of PQZ_VERIFIER_REST_GAS turns away (CTR-PQZ-0028 R5's disclosure), by the arithmetic of
PqzCore.verifierStrict over the caps script/DeployBase.sol deploys: the single keys and every n-of-n quorum of up to eight
members, with ML-DSA checked in Solidity and with ML-DSA on its precompile. The figures are read from the sources, the new
REST and REST_FLOOR from the set's PqzSet.sol; nothing is written by hand. "classical" is a native id, p256 or
webauthn-p256 (400,000 gas each). UNAUDITED tooling.
  python3 -I script/pqz/verifier_admission.py <set> <old REST>                 from smartcontracts/evm; prints the list
  python3 -I script/pqz/verifier_admission.py <set> <old REST> --check <file>  rc 1 unless <file> is that list"""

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
NATIVE, MEMBER, ACCEPTED = (const(CORE, n) for n in ("NATIVE_VERIFY_GAS", "MSIG_MEMBER_GAS", "MSIG_ACCEPTED_GAS"))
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


def lines(ks, quorum, single=False):
    """(line 1 less REST, 64 * A) of PqzCore.verifierStrict for a quorum of kinds."""
    caps, a = [ks[k][0] for k in quorum], sum(ks[k][1] for k in quorum)
    w = caps[0] if single else sum(caps) + len(caps) * MEMBER + ACCEPTED + max(0, max(caps) - NATIVE) // 63
    return w + w // 63 + MARGIN + 16 * a, 64 * a


def report(name, old):
    s = src(f"../../pqz-core/params/sets/{name}/PqzSet.sol")
    new, floor = const(s, "PQZ_VERIFIER_REST_GAS"), const(s, "PQZ_VERIFIER_REST_FLOOR_GAS")
    out = [
        f"CTR-PQZ-0028 R5: the verifiers REST {old:,} -> {new:,} turns away at {name} (accepted -> PqzVerifierGas)",
        f"script/pqz/verifier_admission.py {name} {old}; cap {CAP:,}, REST_FLOOR {floor:,}; single keys and n-of-n quorums to",
        f"{MEMBERS} members at the deployed caps; line 1 = W + W/63 + {MARGIN:,} + REST + 16 A with the new REST. UNAUDITED.",
    ]
    for label, pre in (("ML-DSA checked in Solidity", False), ("ML-DSA on its precompile", True)):
        ks = kinds(pre)
        out += ["", f"== {label}"]
        for k in sorted(ks):
            one, two = lines(ks, (k,), True)
            ok = one + old <= CAP and two + floor <= CAP, one + new <= CAP and two + floor <= CAP
            out.append(
                f"single {k}: line 1 headroom {CAP - one - new:,}, {['refused', 'accepted'][ok[0]]} -> {['refused', 'accepted'][ok[1]]}"
            )
        before, gone = collections.Counter(), []
        for n in range(1, MEMBERS + 1):
            for q in itertools.combinations_with_replacement(sorted(ks), n):
                one, two = lines(ks, q)
                if one + old > CAP or two + floor > CAP:
                    continue
                before[n] += 1
                if one + new > CAP:
                    gone.append((n, one + new, q))
        was = sum(before.values())
        out.append(f"quorums accepted: {was:,} -> {was - len(gone):,}; turned away: {len(gone)}")
        for n, one, q in sorted(gone):
            c = collections.Counter(q)
            out.append(f"  {one:,} | " + " + ".join(f"{c[k]} {k}" for k in sorted(c)))
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) not in (2, 4) or (len(a) == 4 and a[2] != "--check"):
        sys.exit(__doc__)
    text = report(a[0], int(a[1].replace("_", "").replace(",", "")))
    if len(a) == 2:
        print(text, end="")
    else:
        with open(a[3]) as f:
            if f.read() != text:
                sys.exit(f"verifier_admission.py: {a[3]} is not the generator's output")
        print("verifier_admission.py: ok")
