# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Negative controls of the set generator and its driver (core-l0 audit: PQP-0002, PQP-0004, PQP-0005, PQP-0006, PQP-0007, PQP-0009,
PQP-0010, F-PQP-1, F-PQP-2, F-PQP-3, F-I-4): each control edits one input in a temporary copy of the files gen_set.py,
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
import gen_pool_hash  # noqa: E402
import gen_set as g  # noqa: E402

S, S2, S3 = "n2304-kmax4096", "n2560-kmax16384", "n2816-kmax65536"
HANG = 60  # seconds: a generator that has not exited by then is a hang (PQP-0007, F-PQP-2's composite q)


def tree(t):
    """a copy of what gen_set.py reads and writes, under t (same relative layout)"""
    paths = set(g.files(g.sets())) | {g.SOL_EVM}
    paths |= {
        os.path.join(g.vec_dir(s), f)
        for s in g.sets()
        for f in os.listdir(g.vec_dir(s))
        if f in ("selftest.json", "statement_register.json", "proof_pqzl.json", "proof_pqzh.json")
    }
    # PQP-0051 (L0 review X-2): the code the pool digest row reads its depth, layout tag and transcript label from
    lig = os.path.join(CORE, "pqzh", "ligero", "src")
    paths |= {
        os.path.join(lig, "pool", "hash.rs"),
        os.path.join(lig, "pool", "rel.rs"),
        os.path.join(lig, "transcript.rs"),
    }
    # PQP-0051: POOL_SELFTEST's input, each pool set's selftest.json (T21; CI run 47623108083 found it missing here)
    paths |= {g.pool_selftest_file(s) for s in g.sets()}
    # what gen_pool_hash.py --check compares (gen_set.py runs it): the generator's own list of its outputs
    paths |= {os.path.join(REPO, r) for s in gen_pool_hash.SETS for r in gen_pool_hash.outputs(s)}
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


def codegen(hdr_edit=None, mv_fails=False, git_status_fails=False, mv_fails_late=False, installed=False):
    """make.sh <S> codegen with the docker stub; the stub's headers are the committed ones, `hdr_edit` changes them;
    `mv_fails`: an mv stub that fails (the move of the new headers); `mv_fails_late`: an mv stub that moves its first
    source, then fails (cx A-6), and the set must then hold the committed headers and codegen.txt byte for byte;
    `installed`: every header and codegen.txt must then be the new run's; `git_status_fails`: a git stub whose `status`
    fails (cx A-5)"""

    def cmd(t):
        hdr = os.path.join(t, "hdr")
        sd = os.path.join(t, "pqz-core/params/sets", S)
        shutil.copytree(sd, hdr)
        if hdr_edit:
            hdr_edit(hdr)
        env = make_env(t, hdr)
        if mv_fails:
            stub(os.path.join(t, "bin", "mv"), "exit 1\n")
        if mv_fails_late:
            stub(os.path.join(t, "bin", "mv"), 'for last; do :; done\n/bin/mv "$1" "$last"\nexit 1\n')
        if git_status_fails:
            git = shutil.which("git")
            stub(os.path.join(t, "bin", "git"), f'for a; do [ "$a" = status ] && exit 128; done\nexec {git} "$@"\n')
        before = {
            f: open(os.path.join(sd, f), "rb").read()
            for f in os.listdir(sd)
            if f.startswith("pqz_") or f == "codegen.txt"
        }
        rc, out = run(t, "sh", "pqz-core/params/sets/make.sh", S, "codegen", env=env)
        after = {f: open(os.path.join(sd, f), "rb").read() for f in before}
        if mv_fails_late:
            moved = [f for f in before if after[f] != before[f]]
            out += f"\nchanged after the failure: {moved}" if moved else ""
            rc = rc if not moved else 0  # a mixed set is never a pass of the control
        if installed:
            old = [f for f in before if f.endswith("_params.h") and after[f] == before[f]]
            out += f"\nnot installed: {old}" if old else ""
            rc = rc if not old else 1
        return rc, out

    return cmd


def new_run(hdr):
    """every header of the stub's run gets a trailing comment line: another run's bytes, still valid headers"""
    for p in glob.glob(os.path.join(hdr, "pqz_*_params.h")):
        with open(p, "a") as f:
            f.write("// another codegen run\n")


def vendor_dirty(t):
    """vendor/lazer-3330e48 a copy at its pin with a local change (PQZ_TOOLS unset)"""
    v = os.path.join(t, "vendor", "lazer-3330e48")
    os.remove(v)
    shutil.copytree(os.path.join(REPO, "vendor", "lazer-3330e48"), v, symlinks=True)
    with open(os.path.join(v, "README.md"), "a") as f:
        f.write("a local change\n")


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


POOL_RS = f"pqz-core/params/sets/{S}/rust/pool_hash_mds.rs"


def pool_edit(t):
    """one digit of the design set's mds round constants changed (the generated output no longer the generator's)"""
    rc = gen_pool_hash.parse_rust(open(os.path.join(REPO, POOL_RS), encoding="utf-8").read())["RC_FULL"][0][0]
    edit(t, POOL_RS, f"[{rc}, ", f"[{rc ^ 1}, ")


def pool_row_absent(t):
    """the copy's id-digests.json without the design set's mds pool row, and the hash output edited"""
    p = os.path.join(t, os.path.relpath(g.DIGESTS, REPO))
    d = json.load(open(p, encoding="utf-8"))
    del d[g.pool_ids(S)["mds"][0]]
    with open(p, "w", encoding="utf-8") as f:
        f.write(json.dumps(d, indent=1, sort_keys=True) + "\n")
    pool_edit(t)


def drop_merkle_kat(t):
    """the Merkle hash plan, Task 5: S2's pool selftest.json of the shape before merkle_kat (no merkleKat, no op 13
    answers)"""
    p = os.path.join(t, os.path.relpath(g.pool_selftest_file(S2), REPO))
    with open(p, encoding="utf-8") as f:
        d = json.load(f)
    del d["merkleKat"], d["merkleAnswers"]
    with open(p, "w", encoding="utf-8") as f:
        json.dump(d, f)


def write_refused_unchanged(t):
    """gen_set.py --all on the copy; a changed id-digests.json turns a refusal into a pass of nothing"""
    p = os.path.join(t, os.path.relpath(g.DIGESTS, REPO))
    before = open(p, "rb").read()
    rc, out = gen(t, "--all")
    if open(p, "rb").read() != before:
        return 0, out + "\nid-digests.json written"
    return rc, out


def no_hash_check_on_plain_write(t):
    """the untouched copy's write runs no hash check; then, the hash output edited, the same write refuses"""
    rc, out = gen(t, "--all")
    if rc != 0 or "gen_pool_hash.py --check" in out:
        return 1, out + "\nthe plain write ran the hash check, or failed"
    pool_edit(t)
    rc, out = gen(t, "--all")
    return (0, out) if rc == 1 and "gen_pool_hash.py --check failed" in out else (1, out + "\nthe edited write passed")


def composite(n):
    """a factor of n by trial division up to 10^5, else None (the control's modulus has a small one)"""
    return next((d for d in range(2, 100_000) if n % d == 0), None)


def miss(t, rel, start):
    """the line of `rel` that begins with `start` says MISS in place of OK"""
    p = os.path.join(t, rel)
    with open(p, encoding="utf-8") as f:
        ls = f.read().splitlines(keepends=True)
    assert sum(x.startswith(start) for x in ls) == 1, f"{rel}: one line {start!r}"
    with open(p, "w", encoding="utf-8") as f:
        f.writelines(x.replace(": OK", ": MISS") if x.startswith(start) else x for x in ls)


def inline(t, body):
    """`body` run on the copy's own gen_set.py, imported as g"""
    d = os.path.join(t, "pqz-core", "params", "sets")
    return run(
        t, sys.executable, "-I", "-B", "-c", f"import sys; sys.path.insert(0, {d!r})\nimport gen_set as g\n{body}"
    )


def tax_ids_everywhere(t):
    """each set's two tax ids in the generator's pqz_set.h, rust/set.rs, set.json, PqzSet.sol and stmt's sets.rs, as keccak256
    of the two labels of the spec; the plugin's PqzSetIds.cs holds the first and never the second; the four PQZL ids distinct
    (that the committed files are the generator's is --check's)"""
    return inline(
        t,
        """
import json, os
w = g.wiring()
cs = w[os.path.join(g.CORE, "nethermind", "Nethermind.Pqz", "PqzSetIds.cs")]
rs = w[os.path.join(g.CORE, "stmt", "src", "sets.rs")]
for s in g.sets():
    n, q = g.load(s)["n"], g.load(s)["q"]
    pre = f"scaas/pqz/lnp22/mlwe-d64k{n // 64}-q{(q - 1).bit_length()}l4/"
    rd = lambda f: {"set.json": g.json_text, "PqzSet.sol": g.sol_text, "rust/set.rs": g.rs_text, "pqz_set.h": g.c_text}[f](s)
    ids = [g.keccak256((pre + x).encode()) for x in ("tax-v1", "tax-split-v1")]
    j = json.loads(rd("set.json"))
    assert [j["pqzl_tax_id"], j["pqzl_tax_split_id"]] == [x.hex() for x in ids], s
    assert len({j["pqzl_id"], j["pqzl_split_id"], j["pqzl_tax_id"], j["pqzl_tax_split_id"]}) == 4, s
    for name, x in zip(("PQZL_TAX_ID", "PQZL_TAX_SPLIT_ID"), ids):
        assert f"bytes32 internal constant {name} = 0x{x.hex()};" in rd("PqzSet.sol"), (s, name)
        assert f"{name}: [u8; 32] = [{', '.join(f'0x{b:02x}' for b in x)}]" in rd("rust/set.rs"), (s, name)
        assert g.c_bytes(x) in rd("pqz_set.h"), (s, name)
        assert x.hex() in rs, (s, name)
    assert ids[0].hex() in cs and ids[1].hex() not in cs, (s, "PqzSetIds.cs")
print("tax ids ok")
""",
    )


def tax_rows_only(t):
    return inline(
        t,
        f"""
import os
a = g.digests({S!r})
with open(os.path.join(g.HERE, {S!r}, "pqz_tax000_params.h"), "a") as f:
    f.write("// another run\\n")
b = g.digests({S!r})
moved = sorted(k.rsplit("/", 1)[1] for k in a if a[k] != b[k])
assert a.keys() == b.keys() and moved == ["tax-split-v1", "tax-v1"], moved
print("tax rows only")
""",
    )


POOL_PRESET = "fq46-n45752k952t120"  # S's
# PPX-0011's table; the built tag NOTE-OUT-A0C0L0U1 is the control of the computation
POOL_TAX_HASHES = {
    "NOTE-OUT-A0C0L0U1": "b336cb67",
    "NOTE-OUT-TAX-A0C0L0U0": "09ff7605cca5baae0987943bd478380bf9e376baafc8316c93c41566cee50bb9",
    "NOTE-OUT-TAX-A0C0L0U1": "bb4db1b707f9ca007c5962e35d90de6cac5989a453e000a699971be6fe84efbb",
    "NOTE-OUT-TAX-FEE-A0C0L0U0": "3976a1d168afd9c417152777999161aea93c3a9b08ed69169e3419ea261b9ad0",
    "NOTE-OUT-TAX-FEE-A0C0L0U1": "bc61ec11e18bb40d5cb867cac36c0eca9e7ea1ff15752c9185fefc8fbb2ebbe6",
    "NOTE-OUT-TAX-FEE2-A0C0L0U0": "06eb8a08e7854cd812ae568d9df36852a25e9f440d20eb0ba6dc10fc3916202c",
    "NOTE-OUT-TAX-FEE2-A0C0L0U1": "a0c0e125b545f74f5715a1ad2b5ff7799f7f636ffb842272618b62e8f3621631",
}


def pool_tax_hint_budget(t):
    """PPX-0012's table: the tag with a shared group of three audited legs is n2048-kmax1024's missing one; the hints of every
    tag beside the bound, 32 S_AUD with the auditor and 64 without"""
    return inline(
        t,
        """
for s in g.sets():
    aud = {"n2048-kmax1024": 2}.get(s, 3)
    if not g.has_pool(s):
        continue
    assert g.load(s)["s_aud"] >= aud, s
    got = {(x[0], x[4]) for x in g.pool_tax_tags(s)}
    want = {(n, u) for n in ("NOTE-OUT-TAX", "NOTE-OUT-TAX-FEE", "NOTE-OUT-TAX-FEE2") for u in (0, 1)}
    assert got == want - ({("NOTE-OUT-TAX-FEE", 1)} if aud == 2 else set()), (s, got)
    hints = [g.pool_tax_hints(s, F, G, U)[0] for _, _, F, G, U in g.pool_tax_tags(s)]
    assert hints == [32, 64, 48] + [96] * (aud > 2) + [32, 64], (s, hints)
print("hints ok")
""",
    )


def pool_tax_tags(t):
    return inline(
        t,
        f"""
want = {POOL_TAX_HASHES!r}
built = [p for p, _ in g.pool_layouts(2304)]
got = {{p[len("SCAAS-PQZ-OP-POOL-") : -3]: g.keccak256(p.encode()).hex() for p in built if p.endswith("-NOTE-OUT-A0C0L0U1-V1")}}
got |= {{p[len("SCAAS-PQZ-OP-POOL-") : -3]: g.keccak256(p.encode()).hex() for p, _ in g.pool_tax_layouts({S!r})}}
got["NOTE-OUT-A0C0L0U1"] = got["NOTE-OUT-A0C0L0U1"][:8]
assert got == want, got
assert len(built) == 31 and not any("TAX" in p for p in built)
rs = g.rs_text({S!r})
for h in list(want.values())[1:]:
    assert ", ".join(f"0x{{b:02x}}" for b in bytes.fromhex(h)) in rs, h
g.pool_tax_selfcheck()
print("pool tax tags ok")
""",
    )


def pool_tax_ids_everywhere(t):
    """each set's two tax pool ids, as keccak256 of the spec's labels, in PqzSet.sol, rust/set.rs, stmt's sets.rs and the
    plugin's PqzSetIds.cs; zero or absent without a pool; apart from every other id of the set"""
    return inline(
        t,
        """
import os
w = g.wiring()
cs = w[os.path.join(g.CORE, "nethermind", "Nethermind.Pqz", "PqzSetIds.cs")]
rs = w[os.path.join(g.CORE, "stmt", "src", "sets.rs")]
for s in g.sets():
    j, sol, r = g.load(s), g.sol_text(s), g.rs_text(s)
    for m in ("mds", "p2"):
        x = bytes(32)
        if g.has_pool(s):
            p = j["pqzh_preset"]
            fq = f"fq{(j['q'] - 1).bit_length()}-n{p['n']}k{p['k']}t{p['t']}"
            x = g.keccak256(f"scaas/pqz/pqzh-pool-tax/ligero-{fq}-{m}-keccak256-zk-proven/v1".encode())
            assert f'PoolTaxId{m.capitalize()} = "{x.hex()}"' in cs and f'"{s}", "pool_tax_{m}", hex32("{x.hex()}")' in rs, s
            assert x not in {h for i in (g.ids(s), g.pool_ids(s)) for _, h in i.values()}, s
        assert f"bytes32 internal constant PQZH_POOL_TAX_ID_{m.upper()} = 0x{x.hex()};" in sol, (s, m)
        assert f"PQZH_POOL_TAX_ID_{m.upper()}: [u8; 32] = [{', '.join(f'0x{b:02x}' for b in x)}]" in r, (s, m)
print("pool tax ids ok")
""",
    )


def pool_tax_rows_only(t):
    return inline(
        t,
        f"""
a = g.digests({S!r})
g.TAX_BLOCK = g.TAX_BLOCK[1::-1] + g.TAX_BLOCK[2:]
b = g.digests({S!r})
moved = sorted(k.split("/")[2] + k.split("-")[-4] for k in a if a[k] != b[k])
assert a.keys() == b.keys() and moved == [
    "pqzh-pool-tax-aud2mds", "pqzh-pool-tax-aud2p2", "pqzh-pool-taxmds", "pqzh-pool-taxp2"], moved  # op 22 has op 17's tax block
print("rows only")
""",
    )


def tax_records(t):
    """spec 6.1 "Parameter records": for each form of R_TX_TAX and each with the second auditor at each set the codegen header with its codegen.txt line, the
    e-s1.txt result (MSIS, hiding MLWE uSVP and dual_hybrid beta >= 450) and the e-s0.txt rows (exactness of the norm
    proofs, the challenge round), the rows of the integer reading and the set's gate line, every one met"""
    bad = []
    for s in g.sets():
        d = os.path.join(t, "pqz-core/params/sets", s)

        def rd(f, d=d):
            p = os.path.join(d, f)
            return open(p, encoding="utf-8").read() if os.path.exists(p) else ""

        e1, e0, cg = rd("e-s1.txt"), rd("e-s0.txt"), rd("codegen.txt")
        for r in g.TAX_RELS + g.AUD2_RELS:
            m = re.search(
                rf"^=> \S*?{r}_params\.sage: .*MSIS beta (\d+), MLWE uSVP beta (\d+), dual_hybrid (\d+) / (\d+),",
                e1,
                re.M,
            )
            for what, ok in (
                ("header", bool(rd(f"pqz_{r}_params.h"))),
                ("codegen.txt", re.search(rf"^== {r}: ", cg, re.M)),
                ("e-s1.txt", m and min(map(int, m.groups())) >= 450),
                ("e-s0.txt exactness", re.search(rf"^{r} +\d.* OK$", e0, re.M)),
                ("e-s0.txt R4", re.search(rf"^R4 {r} .*: OK$", e0, re.M)),
            ):
                if not ok:
                    bad.append(f"{s} {r}: {what}")
        for row in ("R1 ", "R2 ", "R3 ", "R_TX_TAX row 7", "R_TX_TAX rows L, U, F", "R_TX_TAX row M", "GATE"):
            if not re.search(rf"^{row}.*(: | bits )(OK|MET)( |$)", e0, re.M):
                bad.append(f"{s}: e-s0.txt {row}")
    return (1, "records missing or missed: " + "; ".join(bad)) if bad else (0, "every record met")


def tax_op_and_codes(t):
    """the op tag is the spec's (PTX-0021); eight codes, distinct from each other and from the built relations', the same
    in the C header and the Rust module; the statement lengths of the spec's table at the default set"""
    return inline(
        t,
        f"""
import re
tag = "76cbd0339975c91d83daf2dc941d5f1a8ece1636f1c98c04c9c71e323745141c"
c, r, sol = g.c_text({S!r}), g.rs_text({S!r}), g.sol_text({S!r})
assert g.c_bytes(bytes.fromhex(tag)) in c and f"TAX_OP_TAG = 0x{{tag}};" in sol, "the op tag"
cc = {{m[0]: int(m[1], 16) for m in re.findall(r"#define PQZ_REL_TAX(\\d+) (0x\\w+)", c)}}
rows = re.findall(r"\\((true|false), (true|false), (true|false), (0x\\w+), ([\\d_]+)\\)", r)
rc = {{"".join("1" if x == "true" else "0" for x in m[:3]): int(m[3], 16) for m in rows}}
built = {{1, 2, 3, 4, 5, 0x41, 0x81, 0xC1}} | {{0x70 | a << 3 | m for a in (0, 1) for m in range(5)}}
assert cc == rc and len(set(cc.values())) == 8 == len(cc) and not set(cc.values()) & built, (cc, rc)
ln = {{"".join("1" if x == "true" else "0" for x in m[:3]): int(m[4]) for m in rows}}
want = dict(zip(("000", "010", "001", "011", "100", "110", "101", "111"), (93696, 130688, 112384, 149504, 112128, 149120, 130816, 167936)))
assert ln == want == {{m[0]: int(m[1]) for m in re.findall(r"#define PQZ_TAX(\\d+)_STMT (\\d+)", c)}}, ln
print("tax op ok")
""",
    )


def aud2_ids_everywhere(t):
    """SAU-0025: each set's two PQZL ids with the second auditor, as keccak256 of the spec's labels, in every generated file; the
    plugin's PqzSetIds.cs holds the first with its proof limit and never the split one; the four pool ids where there is a pool"""
    return inline(
        t,
        """
import json, os
w = g.wiring()
cs = w[os.path.join(g.CORE, "nethermind", "Nethermind.Pqz", "PqzSetIds.cs")]
rs = w[os.path.join(g.CORE, "stmt", "src", "sets.rs")]
rust = lambda x: ", ".join(f"0x{b:02x}" for b in x)
for s in g.sets():
    n, q = g.load(s)["n"], g.load(s)["q"]
    pre = f"scaas/pqz/lnp22/mlwe-d64k{n // 64}-q{(q - 1).bit_length()}l4/"
    ids = [g.keccak256((pre + x).encode()) for x in ("aud2-v1", "aud2-split-v1")]
    sol, r, c, j = g.sol_text(s), g.rs_text(s), g.c_text(s), json.loads(g.json_text(s))
    for name, x in zip(("PQZL_AUD2_ID", "PQZL_AUD2_SPLIT_ID"), ids):
        assert f"bytes32 internal constant {name} = 0x{x.hex()};" in sol, (s, name)
        assert f"{name}: [u8; 32] = [{rust(x)}]" in r and g.c_bytes(x) in c and x.hex() in rs, (s, name)
    assert ids[0].hex() in cs and ids[1].hex() not in cs, (s, "PqzSetIds.cs")
    assert j["max_proof_aud2"] == 147456 and "MAX_PROOF_AUD2: usize = 147_456;" in r and "PQZ_MAX_PROOF_AUD2 147456 " in c, s
    for kind, name in (("aud2", "AUD2"), ("tax-aud2", "TAX_AUD2")):
        for m in ("mds", "p2"):
            x = bytes(32)
            if g.has_pool(s):
                p = g.load(s)["pqzh_preset"]
                fq = f"fq{(q - 1).bit_length()}-n{p['n']}k{p['k']}t{p['t']}"
                x = g.keccak256(f"scaas/pqz/pqzh-pool-{kind}/ligero-{fq}-{m}-keccak256-zk-proven/v1".encode())
                assert x.hex() in cs and x.hex() in rs, (s, kind, m)
            assert f"bytes32 internal constant PQZH_POOL_{name}_ID_{m.upper()} = 0x{x.hex()};" in sol, (s, kind, m)
            assert f"PQZH_POOL_{name}_ID_{m.upper()}: [u8; 32] = [{rust(x)}]" in r, (s, kind, m)
print("aud2 ids ok")
""",
    )


def aud2_rows_only(t):
    """a header of a form with the second auditor is in the digest rows of its two ids and in no other"""
    return inline(
        t,
        f"""
import os
a = g.digests({S!r})
with open(os.path.join(g.HERE, {S!r}, "pqz_aud2m10_params.h"), "a") as f:
    f.write("// another run\\n")
b = g.digests({S!r})
moved = sorted(k.rsplit("/", 1)[1] for k in a if a[k] != b[k])
assert a.keys() == b.keys() and moved == ["aud2-split-v1", "aud2-v1"], moved
print("aud2 rows only")
""",
    )


def aud2_only_list(t):
    """SAU-0021: the opening-only list is exactly the forms and tags over their set's count: an entry left out, one added and one at
    another set are each refused"""
    return inline(
        t,
        """
only = {k: tuple(v) for k, v in g.OPENING_ONLY.items()}
g.aud2_selfcheck()
S = "n2048-kmax1024"
assert only == {S: only[S]} and len(only[S]) == 4, only
bad = [{S: only[S][:i] + only[S][i + 1 :]} for i in range(4)]
bad += [{S: only[S] + (x,)} for x in ("aud2t001", "NOTE-OUT-TAX-AUD2-A0C0L0U0")] + [only | {"n2304-kmax4096": ("aud2t111",)}]
for b in bad:
    g.OPENING_ONLY.clear()
    g.OPENING_ONLY.update(b)
    try:
        g.aud2_selfcheck()
    except AssertionError as e:
        assert "aud2" in str(e), e
        continue
    raise SystemExit(f"taken: {b}")
print("the list is exact")
""",
    )


def main():
    q = g.load(S)["q"]
    comp = q - 16  # 9 mod 16, 46 bits, passes the budget; composite (no quadratic non-residue below 10^6)
    assert comp % 16 == 9 and composite(comp), "the composite modulus of the control"
    p = g.load(S)["pqzh_preset"]
    # controller call 35: one --check per set (each within the 60 s bound of call 28), every set, the pool hash included
    for s in g.sets():
        case(f"untouched copy: gen_set.py {s} --check", nothing, lambda t, s=s: gen(t, s, "--check"), 0)
    case(
        "untouched copy: ks_check.py --all",
        nothing,
        lambda t: run(t, sys.executable, "-I", "pqz-core/params/sets/ks_check.py", "--all"),
        0,
    )
    # PQP-0002: a set's vectors absent (not core_only): the write succeeds with zero pins, --check fails
    case(
        "PQP-2: no selftest.json: write, then --check fails",
        lambda t: os.remove(os.path.join(t, os.path.relpath(g.vec_dir(S2), REPO), "selftest.json")),
        lambda t: gen(t, S2)[0] == 0 and gen(t, S2, "--check") or (1, "the write failed"),
        1,
        "no vectors",
    )
    # PQP-0051: a pool set's selftest.json absent: the write pins zero with a warning, --check fails
    case(
        "PQP-51: no pool selftest.json: write, then --check fails",
        lambda t: os.remove(os.path.join(t, os.path.relpath(g.pool_selftest_file(S2), REPO))),
        lambda t: gen(t, S2)[0] == 0 and gen(t, S2, "--check") or (1, "the write failed"),
        1,
        "no pool self-test digest",
    )
    # PQP-0051 / PQP-0054 (the Merkle hash plan, Task 5): a pool set's selftest.json without merkle_kat: --check fails
    case(
        "PQP-54: a pool selftest.json without merkleKat: --check fails",
        drop_merkle_kat,
        lambda t: gen(t, S2, "--check"),
        1,
        "op 13 answers",
    )
    # PQP-0004: an unknown flag is refused, and writes nothing
    case("PQP-4: gen_set.py --chekc refused", nothing, lambda t: gen(t, "--chekc"), 1, "unknown")
    # PQP-0006 / F-I-3: the hint study's record of a set is its own section, matched by q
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
    # PQP-0007: n >= 4 k before the t search (k = n never ends today)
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
    # pqz pool R2 (PQP-0051's clarification, controller call 25): the pool rows carry the accept limits too
    case(
        "F-PQP-3 (pool): max_proof changed under the same pool label: the write refused",
        lambda t: edit(t, toml(S), f"max_proof = {p['max_proof']}", f"max_proof = {p['max_proof'] + 4096}"),
        lambda t: gen(t, S),
        1,
        r"label scaas/pqz/pqzh-pool/[^ ]+ \(n2304-kmax4096\): bump the version",
    )
    # F-I-4: an unknown set.toml key is refused
    case(
        "F-I-4: an unknown set.toml key",
        lambda t: edit(t, toml(S), "\nk_max = ", "\nk_maxx = 1\nk_max = "),
        lambda t: gen(t, S, "--check"),
        1,
        "unknown",
    )
    # CTR-PQZ-0012 #debit-retention-per-set: the retention term belongs to its run and to the debit_min_gas of that run
    case(
        "debit retention: debit_min_gas moved, the run not repeated",
        lambda t: edit(t, toml(S), "\ndebit_min_gas = 6371000", "\ndebit_min_gas = 6372000"),
        lambda t: gen(t, S, "--check"),
        1,
        "debit_retention_gas is stale: measured at debit_min_gas 6371000, now 6372000",
    )
    case(
        "debit retention: the term under its run",
        lambda t: edit(t, toml(S), "\ndebit_retention_gas = 936000", "\ndebit_retention_gas = 935000"),
        lambda t: gen(t, S, "--check"),
        1,
        "debit_retention_gas 935000 is not 936000",
    )
    # PQP-0010: ks_check counts per set: a set without headers fails even beside a set with them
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
    # PQP-0009: a failing move of the new headers fails the step
    case("PQP-9: make.sh codegen, the move of the new headers fails", nothing, codegen(mv_fails=True), 1, "moving")
    # PQP-0005: a PQZ_TOOLS checkout must be at the pinned commit; the record names it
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
    # Fable A-4 / cx A-5: the vendor/ checkouts too are checked at their pins and clean (PQZ_TOOLS unset), and a failing
    # git read refuses the step
    case(
        "A-4: vendor/ tools at their pins (control): the step names the checkout",
        nothing,
        codegen(),
        0,
        "vendor lz: 3330e48",
    )
    case("A-4: vendor/ lz with a local change: refused", vendor_dirty, codegen(), 1, "vendor lz.*refused")
    case("A-5: git status fails on the tool tree: refused", nothing, codegen(git_status_fails=True), 1, "lz.*refused")
    # cx A-6: a move that fails after the first header was replaced leaves the committed headers and record, all of them
    case(
        "A-6: the move fails after one replacement: the committed set is restored",
        nothing,
        codegen(new_run, mv_fails_late=True),
        1,
        "restored",
    )
    case("A-6: (control) a new run is installed whole", nothing, codegen(new_run, installed=True), 0)
    # pqz pool R0 (controller call 28): gen_set.py runs gen_pool_hash.py --check under --check and on a write of pool
    # rows (one adding or changing a pool label's row), and on no other write
    case(
        "pool: a hash output edited: gen_set.py --all --check refuses",
        pool_edit,
        lambda t: gen(t, "--all", "--check"),
        1,
        "gen_pool_hash.py --check failed",
    )
    case(
        "pool: a hash output edited and a pool row absent from id-digests.json: the write refuses",
        pool_row_absent,
        write_refused_unchanged,
        1,
        "gen_pool_hash.py --check failed",
    )
    case("pool: a write that touches no pool row runs no hash check", nothing, no_hash_check_on_plain_write, 0)
    # controller call 29: a single-set run checks that set's hash outputs only (S's output edited, S2 checked)
    case(
        "pool: a single-set --check covers no set it was not asked for",
        pool_edit,
        lambda t: gen(t, S2, "--check"),
        0,
        rf"gen_pool_hash.py --check: {S2}: every output",
    )
    # L0 review V-8 (PQP-0003): pool_merged_withdraw a TOML boolean only; the quoted "false" (truthy as a string) is refused
    case(
        'pool V-8: pool_merged_withdraw = "false" (a string): gen_set.py refuses',
        lambda t: edit(
            t,
            f"pqz-core/params/sets/{S2}/set.toml",
            "pool_merged_withdraw = false ",
            'pool_merged_withdraw = "false"',
            1,
        ),
        lambda t: gen(t, S2, "--check"),
        1,
        "TOML boolean",
    )
    # L0 review X-2: the pool transcript label changed in the Rust code moves the digest row: --check refuses the stale
    # row (the untouched copy above is its control)
    case(
        "pool X-2: the transcript label edited in transcript.rs: gen_set.py --check refuses",
        lambda t: edit(
            t,
            "pqz-core/pqzh/ligero/src/transcript.rs",
            'Seed::Pool => b"SCAAS-PQZH-POOL-LIGERO-V1"',
            'Seed::Pool => b"SCAAS-PQZH-POOL-LIGERO-V9"',
            1,
        ),
        lambda t: gen(t, S, "--check"),
        1,
        "bump the version",
    )
    # the taxed payment (PTX-0020, PTX-0021)
    lab = "scaas/pqz/lnp22/mlwe-d64k36-q46l4"
    case(
        "tax: the two labels of a set (control): both ids in every generated file that names them",
        nothing,
        tax_ids_everywhere,
        0,
        "tax ids ok",
    )
    for old, new, what in (
        ("/tax-v1", "/tax-split-v1", "the split label under pqzl_tax_id"),
        ("/tax-v1", "/tax-v", "a label without its version"),
        ("d64k36-q46l4/tax-v1", "d64k32-q42l4/tax-v1", "another set's parameters in the label"),
        ("/tax-v1", "/split-v1", "a retired label"),
    ):
        case(
            f"tax: the two labels of a set: {what}: refused",
            lambda t, old=old, new=new: edit(
                t, toml(S), f'pqzl_tax_id = "{lab}/tax-v1"', f'pqzl_tax_id = "{lab}/tax-v1"'.replace(old, new)
            ),
            lambda t: gen(t, S, "--check"),
            1,
            "pqzl_tax_id",
        )
    case(
        "tax: an existing id's digest row moved: refused",
        lambda t: edit(t, os.path.relpath(g.DIGESTS, REPO), f'"{lab}/v7": "', f'"{lab}/v7": "0'),
        lambda t: gen(t, S),
        1,
        rf"label {lab}/v7 .*bump the version",
    )
    case(
        "tax: a tax header edited moves the two tax rows and no existing id's row",
        nothing,
        tax_rows_only,
        0,
        "tax rows only",
    )
    case("tax_records_present: every form at every set (control)", nothing, tax_records, 0, "every record met")
    case(
        "tax_records_present: a form's e-s1.txt result line missing: refused",
        lambda t: edit(
            t, f"pqz-core/params/sets/{S}/e-s1.txt", "=> /set/tax101_params.sage", "-- /set/tax101_params.sage"
        ),
        tax_records,
        1,
        f"{S} tax101: e-s1.txt$",
    )
    case(
        "tax_records_present: a form's challenge round missed in e-s0.txt: refused",
        lambda t: miss(t, f"pqz-core/params/sets/{S}/e-s0.txt", "R4 tax011 "),
        tax_records,
        1,
        f"{S} tax011: e-s0.txt R4$",
    )
    case(
        "tax: the bound rows' bits and the forms' binary witness (spec 4.4)",
        nothing,
        lambda t: inline(t, 'g.tax_selfcheck()\nprint("tax bits ok")'),
        0,
        "tax bits ok",
    )
    for r in ("R1", "R2", "R3"):
        case(
            f"tax_records_present: the round {r} missing in e-s0.txt: refused",
            lambda t, r=r: edit(t, f"pqz-core/params/sets/{S}/e-s0.txt", f"\n{r} ", f"\n({r}) "),
            tax_records,
            1,
            rf"{S}: e-s0.txt {r} $",
        )
    case("tax: the op tag and the eight codes", nothing, tax_op_and_codes, 0, "tax op ok")
    # the pool's taxed payout (PPX-0011, PPX-0012, PPX-0014)
    row = f"pqzh-pool/ligero-{POOL_PRESET}-mds-keccak256-zk-proven/v1"
    case("pool_tax_hint_budget: a group over the set's bound has no tag", nothing, pool_tax_hint_budget, 0, "hints ok")
    case("pool tax: the six tags and their hashes", nothing, pool_tax_tags, 0, "pool tax tags ok")
    case(
        "pool tax: the ids in every generated file that names them",
        nothing,
        pool_tax_ids_everywhere,
        0,
        "pool tax ids ok",
    )
    case(
        "pool tax: a pool row of id-digests.json moved: refused",
        lambda t: edit(t, os.path.relpath(g.DIGESTS, REPO), f'{row}": "', f'{row}": "0'),
        lambda t: gen(t, S),
        1,
        rf"label scaas/pqz/{row} .*bump the version",
    )
    case(
        "pool tax: a layout edited moves the tax pool rows and no pool row", nothing, pool_tax_rows_only, 0, "rows only"
    )
    # the second auditor (SAU-0021, SAU-0025, SAU-0028)
    case("aud2: the ids and the proof limit in every generated file", nothing, aud2_ids_everywhere, 0, "aud2 ids ok")
    for old, new, what in (
        ("/aud2-v1", "/aud2-split-v1", "the split label under pqzl_aud2_id"),
        ("/aud2-v1", "/tax-v1", "a built id's label"),
        ("d64k36-q46l4", "d64k32-q42l4", "another set's parameters in the label"),
    ):
        case(
            f"aud2: the two labels of a set: {what}: refused",
            lambda t, old=old, new=new: edit(
                t, toml(S), f'pqzl_aud2_id = "{lab}/aud2-v1"', f'pqzl_aud2_id = "{lab}/aud2-v1"'.replace(old, new)
            ),
            lambda t: gen(t, S, "--check"),
            1,
            "pqzl_aud2_id",
        )
    case(
        "aud2: a header edited moves the rows of its two ids and no other", nothing, aud2_rows_only, 0, "aud2 rows only"
    )
    case("aud2: the opening-only list, an entry left out, added or at another set", nothing, aud2_only_list, 0, "exact")
    case(
        "aud2: three legs a group with both auditors, over the hint count: refused",
        lambda t: edit(t, toml(S), "s_aud2 = 2", "s_aud2 = 3"),
        lambda t: gen(t, S, "--check"),
        1,
        "over 32 s_aud hints",
    )
    case(
        "aud2: a split shape's tag where the whole shape fits: refused",
        lambda t: edit(
            t, "pqz-core/params/sets/gen_set.py", "fits(g, U) and not (whole and fits(whole, U))", "fits(g, U)"
        ),
        lambda t: inline(t, "g.aud2_selfcheck()"),
        1,
        "op 22's tags",
    )
    case(
        "aud2: a proof limit whose largest input is over MAX_INPUT: refused",
        lambda t: edit(t, toml(S3), "pqzl_aud2_max_proof = 147456", "pqzl_aud2_max_proof = 159836"),
        lambda t: gen(t, S3, "--check"),
        1,
        "is over max_input",
    )
    case(
        "aud2: a form whose proof is over its id's limit: refused",
        lambda t: edit(t, toml(g.N2048), "pqzl_aud2_max_proof = 147456", "pqzl_aud2_max_proof = 131072"),
        lambda t: inline(t, f"print(g.bind({g.N2048!r}))"),
        0,
        r'^\["[^"]* pqz_aud2m81_params.h proof 140460: [^"]* over its id.s limit 131072 B"\]$',
    )
    case(
        "aud2: a built form whose proof is over the built limit: refused, and the bench form of 16 legs never",
        nothing,
        lambda t: inline(t, f"g.MAX_PROOF_PQZL = 95_000\nprint(g.bind('n2816-kmax65536'))"),
        0,
        r'^\["[^"]* pqz_tax110_params.h proof 98512: [^"]*", "[^"]* pqz_tax111_params.h proof 99648: [^"]*"\]$',
    )
    case(
        "aud2: one leg a group with both auditors where a group holds three legs: the contract's constant follows the forms",
        lambda t: edit(t, toml("n2304-kmax4096"), "s_aud2 = 2", "s_aud2 = 1"),
        lambda t: inline(
            t,
            "s = 'n2304-kmax4096'\ntwo = [f for f in g.aud2_forms(s) if f['op'] == 19 and f['place'][1] == (1, 0)]\n"
            "print(len(two), g.re.search(r'TAX_AUD2_TWO_GROUPS = (\\w+);', g.sol_text(s))[1])",
        ),
        0,
        "^0 false$",
    )
    case(
        "aud2: a form's e-s1.txt result line missing: refused",
        lambda t: edit(
            t, f"pqz-core/params/sets/{S}/e-s1.txt", "=> /set/aud2t101_params.sage", "-- /set/aud2t101_params.sage"
        ),
        tax_records,
        1,
        f"{S} aud2t101: e-s1.txt$",
    )
    case(
        "aud2: a form's challenge round missed in e-s0.txt: refused",
        lambda t: miss(t, f"pqz-core/params/sets/{S}/e-s0.txt", "R4 aud2m81 "),
        tax_records,
        1,
        f"{S} aud2m81: e-s0.txt R4$",
    )
    print(f"test_gen_set: {'FAIL ' + str(len(BAD)) if BAD else 'ok'}")
    return 1 if BAD else 0


if __name__ == "__main__":
    sys.exit(main())
