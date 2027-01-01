# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""rest-release.sh's own rules (CTR-PQZ-0028, finding R2-3) on a small copy of the tree with a stand-in forge: the test
reads the directory the build wrote, whatever FOUNDRY_OUT the caller has and whatever an older build left there; the lane
is locked during both steps; a set passes only where its one release test ran and passed. That the real test refuses a
pin below its figure: runs/mutants/pqz-pool-l2/release3.py. UNAUDITED tooling.
Run: python3 -I smartcontracts/evm/script/pqz/test_rest_release.py"""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
EVM = HERE.parents[1]
SET = "n2304-kmax4096"
FACES = ("WrappedPqzToken", "NormalPqzRegulatedToken", "WrappedPqzRegulatedToken")
PINS, ROW = f"test/vectors/pqz-pool-gas/{SET}.json", "pqz_pool_release_rest_standard"

# what forge would do, and what each step saw: the lane's lock, the artifact the test reads
FORGE = r"""#!/bin/sh
say() { echo "$*" >>"$STUB_SEEN"; }
[ "$1" = config ] && exit 0
if flock -n "$LANES_DIR/$STUB_SET.lock" true; then say "$1 unlocked"; else say "$1 locked"; fi
if [ "$1" = build ]; then
    [ "$STUB" != no-build ] || exit 0
    [ "$STUB" != build-fails ] || exit 1
    for n in WrappedPqzToken NormalPqzRegulatedToken WrappedPqzRegulatedToken; do
        mkdir -p "$FOUNDRY_OUT/$n.sol"
        echo '{"metadata":{"settings":{"viaIR":true}},"built":"now"}' >"$FOUNDRY_OUT/$n.sol/$n.json"
    done
    exit 0
fi
grep -q '"built":"now"' "$POOL_REST_RELEASE/WrappedPqzToken.sol/WrappedPqzToken.json" && say reads the build || say reads a stale artifact
p='[PASS] test_offchainRest_releaseFaces() (gas: 1)'
[ "$POOL_GAS_WRITE" != true ] || echo '{"other": 1, "pqz_pool_release_rest_standard": 9}' >"test/vectors/pqz-pool-gas/$STUB_SET.json"
case $STUB in
    skip) echo '[SKIP] test_offchainRest_releaseFaces() (gas: 0)'; set -- 0 0 1 1 ;;
    none) echo 'No tests match the provided pattern'; exit 0 ;;
    two) echo "$p"; echo "$p"; set -- 2 0 0 2 ;;
    fail) echo '[FAIL: pqz_pool_release_rest_standard: 2 != 1] test_offchainRest_releaseFaces() (gas: 1)'; set -- 0 1 0 1 ;;
    *) echo "$p"; set -- 1 0 0 1 ;;
esac
echo "Ran 1 test suite in 1s (1s CPU time): $1 tests passed, $2 failed, $3 skipped ($4 total tests)"
[ "$2" = 0 ]
"""


def tree(t):
    """The files lanes.sh and rest-release.sh read, the rest left out."""
    evm = t / "smartcontracts/evm"
    (evm / "script/pqz").mkdir(parents=True)
    for f in ("script/release.sh", "script/pqz/lanes.sh", "script/pqz/rest-release.sh", "foundry.toml"):
        shutil.copy(EVM / f, evm / f)
    sets = t / "pqz-core/params/sets" / SET
    for d in (evm / "src/pqz/pool", t / "smartcontracts/vectors", sets):
        d.mkdir(parents=True)
    for f in ("PqzSet.sol", "PqzPoolPermMds.sol", "PqzPoolPermP2.sol"):
        (sets / f).write_text(f'string internal constant NAME = "{SET}";\n')
    shutil.copy(sets / "PqzSet.sol", evm / "src/pqz")
    for f in (
        "pqz-core/nethermind/chain/eth.py",
        "pqz-core/nethermind/chain/engine-pqz.json",
        "pqz-core/nethermind/chain/scaas-testnet/genesis.json",
        "pqz-core/nethermind/runs/x-pool-x-engine-pqz.json",
        "clients/scaas-sdk/gas/reference/GovernanceRouter.json",
    ):
        (t / f).parent.mkdir(parents=True, exist_ok=True)
        (t / f).write_text("{}")
    (evm / PINS).parent.mkdir(parents=True)
    (evm / PINS).write_text(json.dumps({"other": 1, ROW: 8}))
    (t / "bin").mkdir()
    (t / "bin/forge").write_text(FORGE)
    (t / "bin/forge").chmod(0o755)
    return evm


def run(stub, stale=False, pins=None, **env):
    """(exit code, what the steps saw) of one run; `pins`: a list that takes the pin file's rows after it; `stale`: an older build's faces in the lane's out/release."""
    with tempfile.TemporaryDirectory() as d:
        t = Path(d)
        evm, lanes, seen = tree(t), t / "lanes", t / "seen"
        seen.write_text("")
        if stale:
            old = lanes / SET / "smartcontracts/evm/out/release"
            for n in FACES:
                (old / f"{n}.sol").mkdir(parents=True)
                (old / f"{n}.sol" / f"{n}.json").write_text('{"metadata":{"settings":{"viaIR":true}}}')
            # its stamp, so release.sh keeps the directory as forge's own cache would
            stamp = 'sed -n "/^\\[profile\\.release\\]/,/^\\[/{/^\\[profile\\.release\\]/p;/^\\[/!p}" foundry.toml | sha256sum | cut -c1-64'
            digest = subprocess.run(["sh", "-c", stamp], cwd=evm, capture_output=True, text=True, check=True).stdout
            cache = lanes / SET / "smartcontracts/evm/cache/release"
            cache.mkdir(parents=True)
            (cache / "release.stamp").write_text("release " + digest)
        e = {k: v for k, v in os.environ.items() if not k.startswith(("FOUNDRY_", "POOL_", "LANES_"))}
        e |= {"PATH": f"{t / 'bin'}:{e['PATH']}", "CAPPED_SCOPE": "1", "LANES_CHECKED": "1", "LANES_DIR": str(lanes)}
        e |= {"STUB": stub, "STUB_SEEN": str(seen), "STUB_SET": SET} | env
        r = subprocess.run(["sh", "script/pqz/rest-release.sh", SET], cwd=evm, env=e, capture_output=True, text=True)
        if pins is not None:
            pins.append(json.loads((evm / PINS).read_text()))
        return r.returncode, seen.read_text().splitlines()


GOOD = ["build locked", "test locked", "reads the build"]
bad = []


def check(name, got, want):
    if got != want:
        bad.append(f"{name}: {got} != {want}")


check("one passed test", run("pass"), (0, GOOD))
check("a caller's FOUNDRY_OUT, over a stale artifact", run("pass", True, FOUNDRY_OUT="out/other"), (0, GOOD))
check("a caller's cache", run("pass", True, FOUNDRY_CACHE_PATH="cache/other"), (0, GOOD))
check("a skipped test", run("skip")[0], 1)
check("no test", run("none")[0], 1)
check("two tests", run("two")[0], 1)
check("a pin below the figure", run("fail")[0], 1)
check("a failed build", run("build-fails", True), (1, ["build locked"]))
check("a build that wrote nothing", run("no-build"), (1, ["build locked"]))
written = []
check("a write run", run("pass", pins=written, POOL_GAS_WRITE="true"), (0, GOOD))
check("a write run whose build failed", run("build-fails", pins=written, POOL_GAS_WRITE="true")[0], 1)
check("a check run whose build failed", run("build-fails", pins=written)[0], 1)
check("the figure: measured, none, untouched", written, [{"other": 1, ROW: 9}, {"other": 1}, {"other": 1, ROW: 8}])
if bad:
    raise SystemExit("test_rest_release.py FAIL\n  " + "\n  ".join(bad))
print("ok")
