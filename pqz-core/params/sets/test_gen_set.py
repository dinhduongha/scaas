# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Negative controls of the set generator and its driver (core-l0 audit: PQP-2, PQP-4, PQP-5, PQP-6, PQP-7, PQP-9,
PQP-10, F-PQP-1, F-PQP-2, F-PQP-3, F-I-4): each control edits one input in a temporary copy of the files gen_set.py,
ks_check.py and make.sh read, and must see the named failure; the untouched copy passes. Nothing is built: make.sh's
docker, capped and tools are stubs. Seconds; stdlib only; run by gate-controls.sh.

    python3 -I pqz-core/params/sets/test_gen_set.py [text]    one line per control (only those whose name holds `text`);
                                                              exit 1 if any control is BAD
"""

import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CORE = os.path.normpath(os.path.join(HERE, "..", ".."))
REPO = os.path.normpath(os.path.join(CORE, ".."))
sys.path.insert(0, HERE)
import gen_set as g  # noqa: E402

S, S2, S3 = "n2304-kmax4096", "n2560-kmax16384", "n2816-kmax65536"
HANG = 60  # seconds: a generator that has not exited by then is a hang (PQP-7, F-PQP-2's composite q)


def tree(t):
    """a copy of what gen_set.py reads and writes, under t (same relative layout)"""
    paths = set(g.files(g.sets())) | {g.SOL_EVM}
    paths |= {
        os.path.join(g.vec_dir(s), f)
        for s in g.sets()
        for f in os.listdir(g.vec_dir(s))
        if f in ("selftest.json", "statement_register.json", "proof_pqzl.json", "proof_pqzh.json")
    }
    for p in paths:
        if os.path.exists(p):
            q = os.path.join(t, os.path.relpath(p, REPO))
            os.makedirs(os.path.dirname(q), exist_ok=True)
            shutil.copy(p, q)
    for d in ("pqz-core/params", "pqz-core/pqzl/params"):
        shutil.copytree(
            os.path.join(REPO, d),
            os.path.join(t, d),
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns(".codegen", ".solcheck", "__pycache__"),
        )
    os.makedirs(os.path.join(t, "scripts"))
    stub(os.path.join(t, "scripts", "capped"), 'exec "$@"\n')
    os.makedirs(os.path.join(t, "vendor"))
    for v in ("leaky-LWE-Estimator-0a9caf8", "lattice-estimator-53da598", "lazer-3330e48"):
        os.symlink(os.path.join(REPO, "vendor", v), os.path.join(t, "vendor", v))


def stub(p, body):
    with open(p, "w") as f:
        f.write("#!/bin/sh\n" + body)
    os.chmod(p, 0o755)


def run(t, *a, env=None):
    """(rc, output) of a command in the copy; rc None when it did not exit within HANG seconds"""
    try:
        r = subprocess.run(list(a), cwd=t, capture_output=True, text=True, timeout=HANG, env=env)
        return r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return None, f"no exit within {HANG} s"


def gen(t, *a):
    return run(t, sys.executable, "-I", "-B", "pqz-core/params/sets/gen_set.py", *a)


def edit(t, rel, old, new, count=1):
    p = os.path.join(t, rel)
    s = open(p, encoding="utf-8").read()
    assert s.count(old) >= 1, f"{rel}: {old!r} not found"
    with open(p, "w", encoding="utf-8") as f:
        f.write(s.replace(old, new, count))


def toml(s):
    return f"pqz-core/params/sets/{s}/set.toml"


BAD = []


def ctl(name, got, want_rc, want=None):
    """want_rc 0 or 1 (1 = any non-zero exit; None never passes); want: a regex the output must contain"""
    rc, out = got
    ok = rc is not None and (rc == 0) == (want_rc == 0) and (want is None or re.search(want, out))
    print(f"{'ok ' if ok else 'BAD'}  {name} (exit {rc})")
    if not ok:
        BAD.append(name)
        print("     " + "\n     ".join(out.strip().splitlines()[-4:]))


ONLY = sys.argv[1] if len(sys.argv) > 1 else ""


def case(name, prep, cmd, want_rc, want=None):
    if ONLY not in name:
        return
    with tempfile.TemporaryDirectory() as t:
        tree(t)
        prep(t)
        ctl(name, cmd(t), want_rc, want)


def nothing(t):
    pass


def make_env(t, hdr):
    """PATH with a docker stub that prints the committed header of the spec's relation from `hdr` (codegen)"""
    b = os.path.join(t, "bin")
    os.makedirs(b, exist_ok=True)
    stub(
        os.path.join(b, "docker"),
        "for a; do case $a in *_params.sage:/lz/params.sage:ro) r=${a%%_params.sage:*}; r=${r##*/} ;; esac; done\n"
        f'cat "{hdr}/pqz_$r""_params.h"\n',
    )
    return {**os.environ, "PATH": b + os.pathsep + os.environ["PATH"]}


def codegen(hdr_edit=None, mv_fails=False):
    """make.sh <S> codegen with the docker stub; the stub's headers are the committed ones, `hdr_edit` changes one;
    `mv_fails`: an mv stub that fails (the move of the new headers, the step's only mv)"""

    def cmd(t):
        hdr = os.path.join(t, "hdr")
        shutil.copytree(os.path.join(t, "pqz-core/params/sets", S), hdr)
        if hdr_edit:
            hdr_edit(hdr)
        env = make_env(t, hdr)
        if mv_fails:
            stub(os.path.join(t, "bin", "mv"), "exit 1\n")
        return run(t, "sh", "pqz-core/params/sets/make.sh", S, "codegen", env=env)

    return cmd


def break_bz3(hdr):
    """the tx header's Bz3sqr limbs scaled up so that lemma 3.2.5 (q >= 41 nex d Barp) fails"""
    p = os.path.join(hdr, "pqz_tx_params.h")
    h = open(p).read()
    m = re.search(r"(_Bz3sqr_limbs\[\] = \{)([^}]*)\}", h)
    limbs = [x.strip() for x in m[2].split(",")]
    limbs[0] = str(int(limbs[0].rstrip("UL")) * 1_000_000) + "UL"  # the low limb (the high one is 0)
    open(p, "w").write(h[: m.start(2)] + ", ".join(limbs) + h[m.end(2) :])


def tools_env(t, dirty):
    """PQZ_TOOLS: lk, le links to the vendor checkouts, lz a copy of the LaZer checkout at its pin (with a local change
    when `dirty`)"""
    d = os.path.join(t, "tools")
    os.makedirs(d)
    for n, v in (("lk", "leaky-LWE-Estimator-0a9caf8"), ("le", "lattice-estimator-53da598")):
        os.symlink(os.path.join(REPO, "vendor", v), os.path.join(d, n))
    shutil.copytree(os.path.join(REPO, "vendor", "lazer-3330e48"), os.path.join(d, "lz"), symlinks=True)
    if dirty:
        with open(os.path.join(d, "lz", "README.md"), "a") as f:
            f.write("a local change\n")
    hdr = os.path.join(t, "hdr")
    shutil.copytree(os.path.join(t, "pqz-core/params/sets", S), hdr)
    return {**make_env(t, hdr), "PQZ_TOOLS": d}


def composite(n):
    """a factor of n by trial division up to 10^5, else None (the control's modulus has a small one)"""
    return next((d for d in range(2, 100_000) if n % d == 0), None)


def main():
    q = g.load(S)["q"]
    comp = q - 16  # 9 mod 16, 46 bits, passes the budget; composite (no quadratic non-residue below 10^6)
    assert comp % 16 == 9 and composite(comp), "the composite modulus of the control"
    p = g.load(S)["pqzh_preset"]
    case("untouched copy: gen_set.py --all --check", nothing, lambda t: gen(t, "--all", "--check"), 0)
    case(
        "untouched copy: ks_check.py --all",
        nothing,
        lambda t: run(t, sys.executable, "-I", "pqz-core/params/sets/ks_check.py", "--all"),
        0,
    )
    # PQP-2: a set's vectors absent (not core_only): the write succeeds with zero pins, --check fails
    case(
        "PQP-2: no selftest.json: write, then --check fails",
        lambda t: os.remove(os.path.join(t, os.path.relpath(g.vec_dir(S2), REPO), "selftest.json")),
        lambda t: gen(t, S2)[0] == 0 and gen(t, S2, "--check") or (1, "the write failed"),
        1,
        "no vectors",
    )
    # PQP-4: an unknown flag is refused, and writes nothing
    case("PQP-4: gen_set.py --chekc refused", nothing, lambda t: gen(t, "--chekc"), 1, "unknown")
    # PQP-6 / F-I-3: the hint study's record of a set is its own section, matched by q
    case(
        "PQP-6: the set's 'largest s' line removed: s_aud not accepted from the next set's record",
        lambda t: edit(
            t, "pqz-core/pqzl/params/anon/hints-s.txt", "auditor on 4, auditor off 4 (no dual", "(line removed)", 1
        ),
        lambda t: gen(t, S2, "--check"),
        1,
        "s_aud",
    )
    case(
        "PQP-6: the hint record's q is not the set's",
        lambda t: edit(t, "pqz-core/pqzl/params/anon/hints-s.txt", f"q = {q} ", f"q = {q + 1} "),
        lambda t: gen(t, S, "--check"),
        1,
        "s_aud",
    )
    # PQP-7: n >= 4 k before the t search (k = n never ends today)
    case(
        "PQP-7: [pqzh_preset] k = n: an assertion, no endless t search",
        lambda t: (
            edit(t, toml(S), f"\nk = {p['k']}", f"\nk = {p['n']}"),
            edit(t, toml(S), f"n{p['n']}k{p['k']}t", f"n{p['n']}k{p['n']}t"),
        ),
        lambda t: gen(t, S, "--check"),
        1,
        r"n >= 4 k",
    )
    # F-PQP-2: q prime (deterministic Miller-Rabin) before the zeta search; e-s0.txt bound to the set
    case(
        "F-PQP-2: a composite q = 9 mod 16: named, at once",
        lambda t: edit(t, toml(S), f"q = {q}", f"q = {comp}"),
        lambda t: gen(t, S, "--check"),
        1,
        "not prime",
    )
    case(
        "F-PQP-2: e-s0.txt of another q",
        lambda t: edit(t, f"pqz-core/params/sets/{S}/e-s0.txt", f"q = {q} (pqz_set.h", f"q = {q + 2} (pqz_set.h"),
        lambda t: gen(t, S, "--check"),
        1,
        "e-s0.txt",
    )
    case(
        "F-PQP-2: e-s0.txt without its GATE ... MET line",
        lambda t: edit(t, f"pqz-core/params/sets/{S}/e-s0.txt", f"GATE ({S}:", "GATE (another:"),
        lambda t: gen(t, S, "--check"),
        1,
        "e-s0.txt",
    )

    # F-PQP-3: max_input / max_proof are in the label's digest: a change under the same label writes nothing
    def max_input(t):
        edit(t, toml(S), "max_input = 524288", "max_input = 524289")
        return gen(t, S)

    case(
        "F-PQP-3: max_input changed under the same label: the write refused",
        nothing,
        lambda t: max_input(t),
        1,
        "bump the version",
    )
    case(
        "F-PQP-3: max_proof changed under the same label: the write refused",
        lambda t: edit(t, toml(S), f"max_proof = {p['max_proof']}", f"max_proof = {p['max_proof'] + 4096}"),
        lambda t: gen(t, S),
        1,
        "bump the version",
    )
    # F-I-4: an unknown set.toml key is refused
    case(
        "F-I-4: an unknown set.toml key",
        lambda t: edit(t, toml(S), "\nk_max = ", "\nk_maxx = 1\nk_max = "),
        lambda t: gen(t, S, "--check"),
        1,
        "unknown",
    )
    # PQP-10: ks_check counts per set: a set without headers fails even beside a set with them
    case(
        "PQP-10: ks_check, one of two sets without headers",
        lambda t: [os.remove(x) for x in glob.glob(os.path.join(t, "pqz-core/params/sets", S2, "pqz_*_params.h"))],
        lambda t: run(t, sys.executable, "-I", "pqz-core/params/sets/ks_check.py", S, S2),
        1,
        S2,
    )
    # F-PQP-1: make.sh codegen runs ks_check on the new headers (and keeps the committed ones when it fails)
    case("F-PQP-1: make.sh codegen, the committed headers (control)", nothing, codegen(), 0)
    case(
        "F-PQP-1: make.sh codegen, a header whose knowledge-soundness margin fails",
        nothing,
        codegen(break_bz3),
        1,
        "ks_check",
    )
    # PQP-9: a failing move of the new headers fails the step
    case("PQP-9: make.sh codegen, the move of the new headers fails", nothing, codegen(mv_fails=True), 1, "moving")
    # PQP-5: a PQZ_TOOLS checkout must be at the pinned commit; the record names it
    case(
        "PQP-5: PQZ_TOOLS at the pinned commits (control): the step names the override",
        nothing,
        lambda t: run(t, "sh", "pqz-core/params/sets/make.sh", S, "codegen", env=tools_env(t, False)),
        0,
        "PQZ_TOOLS lz: 3330e48",
    )
    case(
        "PQP-5: PQZ_TOOLS lz at its pin with a local change: refused",
        nothing,
        lambda t: run(t, "sh", "pqz-core/params/sets/make.sh", S, "codegen", env=tools_env(t, True)),
        1,
        "PQZ_TOOLS lz",
    )
    print(f"test_gen_set: {'FAIL ' + str(len(BAD)) if BAD else 'ok'}")
    return 1 if BAD else 0


if __name__ == "__main__":
    sys.exit(main())
