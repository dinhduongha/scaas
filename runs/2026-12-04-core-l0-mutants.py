# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""core-l0 round, gate 11 (FIXPLAN §5): every mutant of the round's tasks (FIXPLAN §1, T1a-T6) re-applied against HEAD,
each run against its own killing test, through scripts/mutant_guard.py (ARCH-POS-23: a deadline per mutant, the restore on
every exit, a dirty target refused). The mutants are the task runners' own: T4's and T5's committed runners and the wallet
module's mutants.py are imported; the task-time runners that stayed in the controller's scratch (T1a, T1b, T1c, T1d, T2a/c,
T2d, T3b, T6) are copied here verbatim, re-anchored where the code moved since (each such row says so in `NOTE`).

    python3 -I runs/2026-12-04-core-l0-mutants.py check                 every mutant loads (its text once in HEAD's file)
    python3 -I runs/2026-12-04-core-l0-mutants.py run [ID|PREFIX ...]   run those (all when none), e.g. `run T1b T5a-3`
    python3 -I runs/2026-12-04-core-l0-mutants.py stale                 rows whose mutated file's directory changed since

Per run: each distinct test command once on the unmutated tree (green and ran a test, else rc 2), then one mutant at a time,
restored byte for byte after. Outcomes: `killed` (its test red by a failing assertion), `survived` (green), `not loaded`
(does not compile), `other failure` (red without a failing test line), `killed (timeout N s)`. Rows of earlier runs are kept with
their commit, so the table can be filled in parts; `stale` lists rows whose mutated file or test directory changed since. Table: runs/2026-12-04-core-l0-mutants.txt
(`id | finding | file | test | result | commit`, last line `N mutants, K killed[, ...]`); full output in the git-ignored .log beside it.
Before each mutant it refuses (rc 2) while another build (cargo, rustc, forge, solc, dotnet) runs in this worktree: the
mutated file must not reach someone else's build."""

import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "clients/scaas-sdk/runs"))
import mutant_guard as G  # noqa: E402
import mutants_lib as L  # noqa: E402  (killed_by, intended, ran_nothing, failure_line, COMPILE_ERRORS)

OUT = ROOT / "runs/2026-12-04-core-l0-mutants.txt"
LOG = ROOT / "runs/2026-12-04-core-l0-mutants.log"
os.environ.setdefault("CARGO_INCREMENTAL", "0")
os.environ.setdefault("CARGO_BUILD_JOBS", "2")
if "WASM_BINDGEN" not in os.environ:  # zether-prover's wasm-smoke.sh needs 0.2.130 (the pinned tools of the main checkout)
    common = subprocess.run(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], cwd=ROOT,
                            capture_output=True, text=True).stdout.strip()
    wb = Path(common).parent / "scratchpad/tools/wasm-bindgen/bin/wasm-bindgen"
    if wb.exists():
        os.environ["WASM_BINDGEN"] = str(wb)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MUT = []  # dict(id, finding, edits=[(file, old, new)], cmd, test, mark=None, note=None)


def add(id_, finding, edits, cmd, test, mark=None, note=None):
    MUT.append(dict(id=id_, finding=finding, edits=edits, cmd=cmd, test=test, mark=mark, note=note))


# --- T1a (PQP-1): scripts/retired_ids_check.py; test_retired_ids_check.py's planted-repo controls + "a hit exits 1"
RIC = "scripts/retired_ids_check.py"
T1A_RUN = (
    "import sys; sys.path.insert(0, sys.argv[1]); import retired_ids_check as r, test_retired_ids_check as t; "
    "m = r.main; r.main = lambda a: 0; t.main(); "
    "import tempfile, os, subprocess; d = tempfile.mkdtemp(); subprocess.run(['git','-C',d,'init','-q']); "
    "ids = r.retired(); h = next(iter(ids.values())); open(os.path.join(d,'x.bin'),'wb').write(h); "
    "subprocess.run(['git','-C',d,'add','x.bin']); assert m(['--root', d]) == 1, 'a hit exits 1'; print('controls ok')"
)
T1A_CMD = f'python3 -I -c "{T1A_RUN}" scripts'
for i, (name, old, new) in enumerate([
    ("hex compared without lowering", "pat in (lo if form == \"hex\" else b)", "pat in b"),
    ("raw bytes not scanned", 'for form, p in (("hex", h.hex().encode()), ("raw", h))',
     'for form, p in (("hex", h.hex().encode()),)'),
    ("the allow-list ignored", "return any(fnmatch.fnmatch(path, g) for g, _ in allow)", "return False"),
    ("untracked files scanned", '["git", "-C", root, "ls-files", "-z"]',
     '["git", "-C", root, "ls-files", "-z", "--others", "--cached"]'),
    ("a hit not a failure", "return 1 if hits else 0", "return 0"),
], 1):
    add(f"T1a-A{i}", "PQP-1 retired-id scan: " + name, [(RIC, old, new)], T1A_CMD, "test_retired_ids_check.py",
        mark=r"AssertionError")

# --- T1b (PQP-2, -4, -5, -6, -7, -9, -10, F-PQP-1/2/3, F-I-4): test_gen_set.py, the named control must print BAD
S = "pqz-core/params/sets/"
T1B = [
    ("M1", "F-PQP-2 no Miller-Rabin", S + "gen_set.py", '    assert is_prime(q), f"{name}: q = {q} is not prime"\n', "",
     "composite"),
    ("M2", "PQP-6 hint record not bound to q", S + "gen_set.py", "return rec if re.search(", "return rec if True or re.search(",
     "untouched copy: gen_set"),
    ("M3", "PQP-7 n >= 4k after the t search", S + "gen_set.py",
     '    assert n >= 4 * k, f"{name}: [pqzh_preset] n {n}, k {k}: needs n >= 4 k (proven regime)"\n', "", "PQP-7"),
    ("M4", "PQP-2 no STALE on absent vectors", S + "gen_set.py",
     '        if not load(name).get("core_only") and name not in STALE:', "        if False:", "PQP-2"),
    ("M5", "PQP-4 unknown flags accepted", S + "gen_set.py", 'if set(flags) - {"--check", "--all"}:', "if False:", "PQP-4"),
    ("M6", "F-PQP-2 e-s0 set line unchecked", S + "gen_set.py",
     '    if not m or (int(m[1]), int(m[2].replace(",", "")), int(m[3])) != (t["n"], t["k_max"], t["q"]):', "    if False:",
     "e-s0.txt of another q"),
    ("M7", "F-PQP-2 e-s0 GATE line unchecked", S + "gen_set.py",
     '    if not re.search(rf"^GATE \\({re.escape(name)}: .*\\): MET$", e0, re.M):', "    if False:", "GATE"),
    ("M8", "F-PQP-3 max_input out of the PQZL digest", S + "gen_set.py",
     '"kmlwe_min": t.get("kmlwe_min"), "max_input": mi}', '"kmlwe_min": t.get("kmlwe_min")}', "untouched copy: gen_set"),
    ("M9", "F-PQP-3 max_proof out of the PQZH digest", S + "gen_set.py", ', "max_input": mi, "max_proof": mp}',
     ', "max_input": mi}', "untouched copy: gen_set"),
    ("M10", "F-I-4 unknown set.toml keys accepted", S + "gen_set.py",
     '    assert not bad, f"set {name}: unknown set.toml keys {bad}"\n', "", "F-I-4"),
    ("M11", "PQP-10 ks_check: no per-set count", S + "ks_check.py", '            bad.append(f"{s}: no pqz_<rel>_params.h")',
     "            pass", "PQP-10"),
    ("M12", "F-PQP-1 codegen without ks_check", S + "make.sh",
     'if ! python3 -I "$HERE/ks_check.py" "$O" >"$O/ks_check.txt" 2>&1; then', "if false; then", "F-PQP-1"),
    ("M13", "PQP-9 failing mv ignored", S + "make.sh",
     '            echo "codegen: moving the new headers into $D failed" >&2\n            rc=1',
     '            echo "codegen: moving the new headers into $D failed" >&2', "PQP-9"),
    ("M14", "PQP-5 dirty PQZ_TOOLS accepted", S + "make.sh",
     ' || [ -n "$(git -C "$(tool "$1")" status --porcelain 2>/dev/null)" ]', "", "PQP-5"),
]
for mid, finding, f, old, new, only in T1B:
    add(f"T1b-{mid}", finding, [(f, old, new)], f"python3 -I {S}test_gen_set.py '{only}'", f"test_gen_set.py '{only}'",
        mark=r"^BAD")

# --- T1c (PQP-3, F-PQP-4): verify_offchain; P1's own test is the wasm replay (PQP-3's red), P2 / P3 the split rows
OFF = "pqz-core/ffi/offchain/src/lib.rs"
ARM = "            Some(id) if *id == PQZL_ID || *id == PQZL_SPLIT_ID => {"
SPLIT = "cd pqz-core/ffi/offchain && ../../../scripts/capped cargo test --release --offline --test offchain -- split_rows_refused_offchain"
REPLAY = ("cd pqz-core/ffi/wasm && CARGO_TARGET_DIR=target ../../../scripts/capped cargo build --release --offline "
          "--target wasm32-unknown-unknown && cd .. && node vectors/replay_wasm.mjs "
          "wasm/target/wasm32-unknown-unknown/release/pqz_ffi_wasm.wasm ../../smartcontracts/vectors/pqz/n2304-kmax4096")
add("T1c-P1", "PQP-3 PQZL_ID dropped from verify_offchain's PQZL arm",
    [(OFF, ARM, "            Some(id) if *id == PQZL_SPLIT_ID => {")], REPLAY, "replay_wasm.mjs n2304-kmax4096",
    mark=r'"fails":[1-9]')
add("T1c-P2", "F-PQP-4 the split id accepted without its verifier",
    [(OFF, ARM, "            Some(id) if *id == PQZL_SPLIT_ID => Ok(true),\n" + ARM)], SPLIT, "offchain split_rows_refused_offchain")
add("T1c-P3", "F-PQP-4 a decode refusal under the split id's bytes accepted",
    [(OFF, "        let Ok(inp) = decode(input) else {\n            return Ok(false);",
      "        let Ok(inp) = decode(input) else {\n            return Ok(input.get(37..69) == Some(&PQZL_SPLIT_ID[..]));")],
    SPLIT, "offchain split_rows_refused_offchain")

# --- T1d (F-CPZ-2): the self-test builds every relation's tables
T1D_FFI = ("cd pqz-core/ffi && ../../scripts/capped cargo test --release --offline --features prove,test-hooks "
           "--test selftest_setup")
T1D_MEM = ("cd pqz-core/pqzl/rust && CARGO_TARGET_DIR=target/n2304-kmax4096 ../../../scripts/capped cargo test --release "
           "--offline --features c-oracle,test-hooks,bench --test memory sv_setup_all_kept")
for i, (name, f, old, new, cmd, test) in enumerate([
    ("the loop skips the last relation", "pqz-core/pqzl/rust/src/lib.rs",
     "(0..rel::NREL).try_for_each(|ri| self.sv_ready(ri))", "(0..rel::NREL - 1).try_for_each(|ri| self.sv_ready(ri))",
     T1D_FFI, "pqz-ffi selftest_setup"),
    ("a refusal mapped to Ok in pqz-ffi", "pqz-core/ffi/src/pqzl/rust.rs",
     "with_ctx(|c| c.sv_setup_all())?.map_err(|_| NodeFault)", "with_ctx(|c| c.sv_setup_all()).map(|_| ())", T1D_FFI,
     "pqz-ffi selftest_setup"),
    ("the self-test ignores the result", "pqz-core/ffi/src/selftest.rs", "crate::pqzl::sv_setup_all().ok()?;",
     "let _ = crate::pqzl::sv_setup_all();", T1D_FFI, "pqz-ffi selftest_setup"),
    ("the tables not kept", "pqz-core/pqzl/rust/src/sv.rs",
     "        if self.svrel[ri].is_none() {\n            self.svrel[ri] = Some(setup(ar, &RELS[ri], keys)?);",
     "        if true {\n            self.svrel[ri] = Some(setup(ar, &RELS[ri], keys)?);", T1D_MEM, "pqzl memory sv_setup_all_kept"),
], 1):
    add(f"T1d-D{i}", "F-CPZ-2 " + name, [(f, old, new)], cmd, test)

# --- T1f (F-CPZ-1, CPZ-2): the wallet module's mutants.py, the round's four (R9, R10, J10, J11), run by that script itself
#     (its control, the module rebuilt for each lib.rs mutant and after it, clientkeys' pqz-wallet-wasm test at two sets)
WALLET = load("wallet_mutants", "pqz-core/ffi/wallet-wasm/mutants.py")
T1F = {"R9": "F-CPZ-1", "R10": "F-CPZ-1", "J10": "F-CPZ-1", "J11": "CPZ-2"}
for name, path, old, new in WALLET.MUTANTS:
    key = name.split()[0]
    if key in T1F:
        add(f"T1f-{key}", f"{T1F[key]} {name.split(' ', 1)[1]}", [(os.path.relpath(path, ROOT), old, new)], "wallet",
            "clientkeys pqz-wallet-wasm.test.js (n2304, n2048)")

# --- T2a / T2c (CPZ-5, PQP-1) and T2d (wrap remainder, owner 2026-12-04): forge


def forge(d, path, test=None):
    return (f"cd smartcontracts/evm && FOUNDRY_TEST=test/{d} FOUNDRY_SCRIPT=test/{d} FOUNDRY_OUT=out/t-{d} "
            f"FOUNDRY_CACHE_PATH=cache/t-{d} ../../scripts/capped forge test --match-path '{path}'"
            + (f" --match-test {test}" if test else ""))


REG = "smartcontracts/evm/src/ua/UARegistry.sol"
FIX = "return ok && bytes32(id) == PqzSet.PQZL_ID && !c.verifyOnly && c.keyForm == 0;"
VEC = "smartcontracts/evm/test/vectors/pqz-disclosures/n2304-kmax4096.json"
ID7 = "9c2af7b34ebe5caa56fdfc4b1e520a53aa2d23bcea20e94119c8ab15b0f1e0e2"
ID6 = "41852bdcad5a49d19e7a054f1a658373a97126e7db09bd8f51aaab8d19a504fc"  # retired n2304-kmax4096 PQZL /v6
UAPQZ = forge("ua", "test/ua/UARegistryPqzId.t.sol")
add("T2a-1", "CPZ-5 registry: drop the id comparison", [(REG, FIX, "return !c.verifyOnly && c.keyForm == 0;")], UAPQZ,
    "forge test/ua/UARegistryPqzId.t.sol", mark=r"^\[FAIL")
add("T2a-2", "CPZ-5 registry: compare with the PQZH id", [(REG, FIX, FIX.replace("PQZL_ID", "PQZH_ID"))], UAPQZ,
    "forge test/ua/UARegistryPqzId.t.sol", mark=r"^\[FAIL")
add("T2c-1", "PQP-1 forge disclosure copy under the retired /v6 id", [(VEC, ID7, ID6)],
    forge("pqz", "test/pqz/PqzMulti.t.sol", "test_multi_disclosureKindWord_vectors"),
    "forge PqzMulti test_multi_disclosureKindWord_vectors", mark=r"^\[FAIL.*test_multi_disclosureKindWord_vectors",
    note="the anchor occurs more than once (every row of the copy); all replaced, as T2's runner did")
WL = "smartcontracts/evm/src/metatx/WrappedLib.sol"
V2 = forge("v2", "{test/v2/WrapRemainder.t.sol,test/v2/MtxWrap.t.sol}")
add("T2d-1", "T2d wrap pulls `amount` again", [(WL, "received = _pull(L, _used(L, amount), from, value);",
                                                "received = _pull(L, amount, from, value);")], V2,
    "forge test/v2 WrapRemainder + MtxWrap", mark=r"^\[FAIL")
add("T2d-2", "T2d signature wrap fills `o.amount` again", [(WL, "ITradeToken.TradeFill(received, minted, fee, submitter)",
                                                           "ITradeToken.TradeFill(o.amount, minted, fee, submitter)")], V2,
    "forge test/v2 WrapRemainder + MtxWrap", mark=r"^\[FAIL")

# --- T3b (NODE-JOB-22: no verdict source waits to the deadline): scaas-node lib tests
PQZ, GW, SUB = "scaas-node/src/pqz.rs", "scaas-node/src/gateway.rs", "scaas-node/src/submit.rs"
T3B_CMD = ("cd scaas-node && ../scripts/capped cargo test --lib -- offchain_job_without_pqz_verdict_fetches_or_waits "
           "a_waiting_offchain_job_is_dead_only_past_its_deadline pqz_fee_mismatch_is_422")
for i, (name, f, old, new) in enumerate([
    ("no source is dead at once (Policy)", PQZ, 'return Err(Refusal::Transport(format!("{code}: {why}; {NO_SOURCE}")));',
     'return Err(Refusal::Policy(format!("{code}: {why}; {NO_SOURCE}")));'),
    ("an expired own verdict waits as MISSING", PQZ, 'Some(x) if x.epoch == c.pqzVerifierEpoch => "PQZ_VERDICT_EXPIRED",',
     'Some(x) if x.epoch == c.pqzVerifierEpoch => "PQZ_VERDICT_MISSING",'),
    ("the door answers no source 503", GW,
     "crate::guard::Refusal::Transport(r) if r.ends_with(crate::pqz::NO_SOURCE) => bad(r),\n", ""),
    ("no deadline check before the fill", SUB,
     "        if w.envelope_until <= now() {\n            return match self.consumed(&w).await {",
     "        if false {\n            return match self.consumed(&w).await {"),
], 1):
    add(f"T3b-B{i}", "NODE-JOB-22 " + name, [(f, old, new)], T3B_CMD, "scaas-node lib: the three T3b tests",
        mark=r"^test \S+ \.\.\. FAILED")

# --- T4 (CPZ-3, CPZ-4, CPZ-6): the verifier service's committed runner
T4 = load("t4_mutants", "scaas-pqz-verifier/runs/2026-12-04-core-l0-t4-mutants.py")
for i, (name, old, new, test, tname) in enumerate(T4.MUTANTS, 1):
    add(f"T4-{i}", name, [("scaas-pqz-verifier/src/lib.rs", old, new)],
        f"cd scaas-pqz-verifier && ../scripts/capped cargo test --offline --locked --test {test} -- --exact {tname}",
        f"{test} {tname}")

# --- T5a-T5d (X-PQZ-1 + ZP-CZT-1, XPQZ2-2, CZT-6/7/8/9, ZP-CZT-3/6/7, CPZ-2, CPZ-5): the SDK's committed runner
T5 = load("t5_mutants", "clients/scaas-sdk/runs/2026-12-03-core-l0-t5-mutants.py")
T5F = {"t5a": "X-PQZ-1 + ZP-CZT-1", "t5b": "", "t5c": "", "t5d": ""}
for task, muts in T5.TASKS.items():
    for i, m in enumerate(muts, 1):
        name, edits, cmd = m[:3]
        fid = name if not T5F[task] else (name if name.startswith("XPQZ2") else f"{T5F[task]} {name}")
        w = cmd.split()
        test = " ".join(w[w.index("--test") + 1:]) if "--test" in w else (" ".join(w[w.index("--lib") + 1:]) if "--lib" in w else w[-1])
        add(f"{task.upper()[:2]}{task[2:]}-{i}", fid, edits, cmd, test)

# --- T6 (CPZ-1): the plugin's start-up probe, run-tests.sh filtered, against the re-pinned n2304-kmax4096 library
#     (T6 ran against bin/pins-head, the HEAD library before the re-pin; 053b3d712 made it bin/pins/<set>)
SELF = "pqz-core/nethermind/Nethermind.Pqz/SelfTest.cs"
T6_CMD = ("f=pqz-core/nethermind/runs/$(date +%F)-test-filtered.txt; PQZ_FFI_DIR=$PWD/pqz-core/nethermind/bin/pins/n2304-kmax4096 "
          "PQZ_TEST_FILTER='Name~Startup_binds|Name~Probe_uses' scripts/capped pqz-core/nethermind/run-tests.sh; "
          "cat \"$f\"; grep -q '^rc=0$' \"$f\"; r=$?; rm -f \"$f\"; exit $r")
for i, (name, old, new) in enumerate([
    ("drop the probe", "        Probe(call);\n        return (sha, st);", "        return (sha, st);"),
    ("probe with the statement's own id", "        Convert.FromHexString(id).CopyTo(b, 5 + 32);\n", ""),
    ("the flipped proof not checked", "if (valid != Accept || flipped != Reject)", "if (valid != Accept)"),
], 1):
    add(f"T6-M{i}", "CPZ-1 " + name, [(SELF, old, new)], T6_CMD, "plugin Startup_binds / Probe_uses (n2304, bin/pins)",
        mark=r"^\s*Failed \S", note="PQZ_FFI_DIR re-anchored from bin/pins-head to bin/pins (the re-pinned HEAD library)")

COMPILE = tuple(L.COMPILE_ERRORS) + ("error CS",)
NOTES = {"T2c-1"}


def loads(m):
    bad = []
    for f, old, _ in m["edits"]:
        n = (ROOT / f).read_text().count(old)
        if n != 1 and not (m["id"] in NOTES and n > 1):
            bad.append(f"{m['id']}: {f}: the text occurs {n} times")
    return bad


def foreign_builds(files=()):
    """Build processes (not ours: we run one command at a time and it has exited) with a working directory in this tree
    that could read a mutated file: one in the same top directory, or any Rust build for a .rs file (path dependencies
    cross directories), or any .NET build for a .cs file."""
    me, hits = os.getpid(), []
    tops = {Path(f).parts[0] for f in files}
    exts = {Path(f).suffix for f in files}
    for d in Path("/proc").iterdir():
        if not d.name.isdigit() or int(d.name) == me:
            continue
        try:
            comm = (d / "comm").read_text().strip()
            if comm not in ("cargo", "rustc", "forge", "solc", "dotnet", "build-script-b"):
                continue
            cwd = os.readlink(d / "cwd")
        except OSError:
            continue
        if not (cwd == str(ROOT) or cwd.startswith(f"{ROOT}/")):
            continue
        rel = os.path.relpath(cwd, ROOT)
        if (not files or rel == "." or Path(rel).parts[0] in tops or (".rs" in exts and comm in ("cargo", "rustc", "build-script-b"))
                or (".cs" in exts and comm == "dotnet")):
            hits.append(f"{d.name} {comm} in {os.path.relpath(cwd, ROOT)}")
    return hits


def shell(cmd, deadline):
    return G.run(["bash", "-c", cmd], deadline, cwd=ROOT, capture_output=True, text=True)


def judge(m, p, text):
    if p.timeout:
        return G.outcome(p, "killed")
    if p.returncode == 0:
        return "survived"
    if any(e in text for e in COMPILE):
        return "not loaded"
    if m["mark"]:
        return "killed" if re.search(m["mark"], text, re.M) else "other failure"
    return "killed" if L.killed_by(text, L.intended(m["cmd"])) else "other failure"


def why(m, text):
    hit = m["mark"] and re.search(f"(?m)^.*(?:{m['mark']}).*$", text)
    return L._shown(hit[0]) if hit else L.failure_line(text)


def wallet(sel, lg):
    """The wallet module's own runner, the selected mutants only; its lines give each mutant's outcome."""
    keys = [m["id"].split("-", 1)[1] for m in sel]
    code = ("import sys; sys.path.insert(0, 'pqz-core/ffi/wallet-wasm'); import mutants as w; k = set(sys.argv[1:]); "
            "w.MUTANTS = [m for m in w.MUTANTS if m[0].split()[0] in k]; sys.exit(w.main())")
    argv = ["scripts/capped", "python3", "-I", "-c", code, *keys] + (["--timeout", str(G.TIMEOUT)] if G.TIMEOUT else [])
    print(f"[mutants] wallet group {' '.join(keys)}: running (its control first)", flush=True)
    p = G.run(argv, None, cwd=ROOT, capture_output=True, text=True)
    text = p.stdout + p.stderr
    lg.write(f"\n## wallet {' '.join(keys)}\nrc={p.returncode} in {p.seconds:.0f} s\n{text[-8000:]}\n")
    if "control (no change): rc=0 ok" not in text:
        print(f"[mutants] FAIL wallet control red:\n{text[-1500:]}")
        raise SystemExit(2)
    res = {}
    for m in sel:
        k = m["id"].split("-", 1)[1]
        ln = next((x for x in text.splitlines() if x.startswith(k + " ")), "")
        r = re.search(r"build rc=(\S+), test rc=(\S+): (.*)$", ln)
        res[m["id"]] = ("killed" if r and r[3].startswith("killed") else
                        "not loaded" if r and r[1] != "0" else "survived" if r else "other failure (no line)")
    if "control after: rc=0" not in text:
        print("[mutants] FAIL wallet control after the mutants is red")
        raise SystemExit(2)
    return res


def table_rows():
    if not OUT.exists():
        return None, {}
    lines = OUT.read_text().splitlines()
    at = re.search(r"at (\S+)", lines[0])[1] if lines else None
    rows = {ln.split(" | ")[0]: ln for ln in lines[1:] if ln.count(" | ") == 5 and not ln.startswith(("id |", "#"))}
    return at, rows


def picks(x, m):
    return m["id"] == x or ("-" not in x and m["id"].split("-")[0].startswith(x))


def run(pick):
    sel = [m for m in MUT if not pick or any(picks(x, m) for x in pick)]
    if not sel:
        print(f"[mutants] no mutant matches {pick}")
        return 2
    bad = [b for m in sel for b in loads(m)]
    if bad:
        print("[mutants] refused, mutants that do not load:\n" + "\n".join(bad))
        return 2
    G.refuse_dirty([ROOT / f for m in sel for f, _, _ in m["edits"]], ROOT)
    head = subprocess.run(["git", "rev-parse", "--short=9", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    _, rows = table_rows()
    res = {}
    with LOG.open("a") as lg:
        lg.write(f"\n# run at {head}: {' '.join(m['id'] for m in sel)}\n")
        ws = [m for m in sel if m["cmd"] == "wallet"]
        base = {}
        for k, m in enumerate([m for m in sel if m["cmd"] != "wallet"], 1):
            busy = foreign_builds([f for f, _, _ in m["edits"]])
            if busy:
                print(f"[mutants] refused before {m['id']}: another build runs in this worktree: {busy}")
                break
            if m["cmd"] not in base:
                print(f"[mutants] baseline for {m['id']}: running", flush=True)
                p = shell(m["cmd"], G.TIMEOUT)
                text = p.stdout + p.stderr
                lg.write(f"\n## baseline\n$ {m['cmd']}\nrc={p.returncode} in {p.seconds:.0f} s\n{text[-6000:]}\n")
                if p.returncode != 0 or L.ran_nothing(text):
                    print(f"[mutants] FAIL baseline red or empty (rc={p.returncode}): {m['cmd']}\n  {L.failure_line(text)}")
                    return 2
                base[m["cmd"]] = p.seconds
            files = {ROOT / f: (ROOT / f).read_bytes() for f, _, _ in m["edits"]}
            try:
                for f, old, new in m["edits"]:
                    (ROOT / f).write_text((ROOT / f).read_text().replace(old, new))
                dl = G.deadline(base[m["cmd"]])
                print(f"[mutants] {m['id']} ({k}/{len(sel)}): running (deadline {dl} s)", flush=True)
                p = shell(m["cmd"], dl)
            finally:
                G.restore(files)
            text = p.stdout + p.stderr
            res[m["id"]] = judge(m, p, text)
            lg.write(f"\n## {m['id']} {m['finding']}\n$ {m['cmd']}\nrc={p.returncode} in {p.seconds:.0f} s -> {res[m['id']]}\n"
                     f"{text[-6000:]}\n")
            print(f"[mutants] {'ok' if res[m['id']].startswith('killed') else 'FAIL'} {m['id']}: {res[m['id']]}"
                  f" ({why(m, text)})", flush=True)
            lg.flush()
            record(head, rows, {m["id"]: res[m["id"]]})
        if ws and not foreign_builds([f for m in ws for f, _, _ in m["edits"]] + ["pqz-core/x.rs"]):
            res.update(wallet(ws, lg))
            for m in ws:
                print(f"[mutants] {'ok' if res[m['id']].startswith('killed') else 'FAIL'} {m['id']}: {res[m['id']]}")
    record(head, rows, res)
    return 0 if all(r.startswith("killed") for r in res.values()) and len(res) == len(sel) else 1


def record(head, rows, res):
    """The rows of `res` into the table, written at once (a run cut short keeps what it ran)."""
    for m in MUT:
        if m["id"] in res:
            files = " + ".join(dict.fromkeys(f for f, _, _ in m["edits"]))
            note = f" (NOTE: {m['note']})" if m["note"] else ""
            rows[m["id"]] = f"{m['id']} | {m['finding']}{note} | {files} | {m['test']} | {res[m['id']]} | {head}"
    write(head, rows)


def write(head, rows):
    order = [m["id"] for m in MUT if m["id"] in rows]
    res = {i: rows[i].split(" | ")[4] for i in order}
    n, k = len(MUT), sum(res[i].startswith("killed") for i in order)
    tail = f"{n} mutants, {k} killed"
    other = {}
    for i in order:
        o = G.counted(res[i].split(" (")[0])
        if o != "killed":
            other[o] = other.get(o, 0) + 1
    tail += "".join(f", {v} {o}" for o, v in other.items()) + (f", {n - len(order)} not run" if len(order) < n else "")
    OUT.write_text(f"# core-l0 gate 11, the round's mutants at {head} (runs/2026-12-04-core-l0-mutants.py)\n"
                   "id | finding | file | test | result | commit\n" + "\n".join(rows[i] for i in order) + f"\n{tail}\n")
    print(tail)


if __name__ == "__main__":
    G.takes(("check", "stale", "run"), [x for x in sys.argv[2:] if any(picks(x, m) for m in MUT)])
    mode = sys.argv[1] if len(sys.argv) > 1 else "check"
    if mode == "check":
        bad = [b for m in MUT for b in loads(m)]
        print("\n".join(bad) or f"{len(MUT)} mutants load")
        sys.exit(1 if bad else 0)
    if mode == "stale":
        _, rows = table_rows()
        for m in MUT:
            row = rows.get(m["id"])
            sha = row.split(" | ")[5] if row else None
            paths = sorted({str(Path(f).parent) for f, _, _ in m["edits"]})
            if not sha:
                print(f"{m['id']}: no row")
            elif subprocess.run(["git", "diff", "--quiet", sha, "HEAD", "--", *paths], cwd=ROOT).returncode:
                print(f"{m['id']}: {paths} changed since {sha}")
        sys.exit(0)
    if mode == "run":
        sys.exit(run(sys.argv[2:]))
    print(__doc__)
    sys.exit(2)
