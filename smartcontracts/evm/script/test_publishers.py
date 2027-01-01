#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2 Task 27 (PWR-0016, B-1, B-6, B-8, B-13): the inventory of every publisher of a token release, the refusal
names of the two guard helpers, and the env-shape check in Python. No chain.
  python3 -I script/test_publishers.py      (from smartcontracts/evm)

`test_publishers_inventory`: every file of the tree (tracked, or new and not ignored) outside `legacy/`, `docs/` and
`smartcontracts/evm/src/` that names the factory's token release deploy or its approval, in any spelling the tree uses, is
on INVENTORY with its treatment or in one of the three classes; a file under the guard or the env-shape check calls the
shared helper on the env it publishes before its send, in the same function (an import or a mention alone does not pass).
UNAUDITED."""

import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "../../.."))
sys.path.insert(0, os.path.join(HERE, "pqz"))
import publish_guard as PG  # noqa: E402

# the deploy, and the approval without regard to case and to `_` or `-` between its words
NAME = re.compile(r"deployTokenImplementation|approve[_-]?token[_-]?release", re.I)

GUARD, SHAPE, NONE, SIGNER = "the guard", "the env-shape check", "none", "signing tool outside the guard"
EVM = "smartcontracts/evm/"
INVENTORY = {
    EVM + "script/DeployBase.sol": GUARD,
    # the env guard only: the hook check of a kind 3 / 5 release (PWR-0016, `WRAP_HOOKLESS`) is `DeployBase`'s alone; e2e.py
    # publishes on a local chain from this tree's own artifacts, which carry the hooks (review D-5)
    EVM + "script/pqz/e2e.py": GUARD,
    # public wraps B6's kind 5 leg: runs e2e.py's release loop (its `PG.check` rows) on the local PQZ copy and wraps
    # e2e.py's sender so the kind 5 deploy's approval is created only after that guard passed; it sends no deploy of its own
    EVM + "script/pqz/public_wraps_e2e.py": GUARD,
    EVM + "script/onchain/pq.py": SHAPE,
    "docker/e2e.py": SHAPE,
    EVM + "script/onchain/PqzKeys.s.sol": SHAPE,
    EVM + "script/onchain/WrapLimits.s.sol": SHAPE,
    # the guard's own helper and its tests (no chain)
    EVM + "script/pqz/PublishGuard.sol": NONE,
    EVM + "script/pqz/test_e2e_linked.py": NONE,
    EVM + "script/release_tail.py": NONE,  # reads a landed release's call for the source check, sends nothing
    EVM + "script/test_publishers.py": NONE,
    # the size gate's prose record (public wraps A2's note names the deploy), read by no tool that sends
    EVM + "size-baseline/_comment.json": NONE,
    # on an anvil the test starts, one dependency zero, a literal of the test: never a shared chain
    "scaas-node/tests/e2e.rs": NONE,
    "scaas-pqz-verifier/tests/anvil.rs": NONE,
    EVM + "script/onchain/Misc.s.sol": NONE,  # kind 0 only
    EVM + "script/DeploySend.s.sol": NONE,  # sends DeployBase's plan: DeployBase's guard
    EVM + "script/deploy_batch.py": NONE,
    "clients/scaas-sdk/src/admin.rs": SIGNER,
    "clients/scaas-sdk/src/op/prepared.rs": SIGNER,
    "clients/scaas-sdk/src/surface.rs": SIGNER,
    "clients/scaas-sdk/src/binding_list.rs": SIGNER,
    "clients/scaas-cli/src/calls.rs": SIGNER,
    # the admin form over the SDK's prepared operation: reviewed, then signed by the user's own key, as the CLI's command
    "clients/scaas-tui/src/vm/admin.rs": SIGNER,
    # the typed struct, its digest, the calldata, vectors and gas rows: none sends to a node
    "scaas-node/src/guard.rs": NONE,
    "scaas-node/src/typed.rs": NONE,
    "clients/ua-rs/src/admin.rs": NONE,
    "clients/ua-rs/src/wallet/eip712.rs": NONE,
    "clients/ua-rs/src/wallet/entries/router.rs": NONE,
    "clients/ua-rs/tests/admin.rs": NONE,
    "clients/ua-rs/tests/entries.rs": NONE,
    "clients/clientkeys/src/evm.js": NONE,
    "clients/clientkeys/scripts/typed-ops-vectors.mjs": NONE,
    "clients/clientkeys/test/typed-ops.test.js": NONE,
    "clients/zether-prover/tests/typed_ops.rs": NONE,
    "smartcontracts/vectors/typed/typed_ops.json": NONE,
    "clients/scaas-sdk/gas/inputs.json": NONE,
    "clients/scaas-sdk/gas/gas-8037-table.json": NONE,
    "clients/scaas-sdk/gas/reference/GovernanceRouter.json": NONE,
}

# a guarded file: (the helper's call, the send it must precede in the same function)
CALLS = {
    EVM + "script/DeployBase.sol": (r"PublishGuard\.check\(", r"_pqzRelease\(f,"),
    EVM + "script/pqz/e2e.py": (r"\bPG\.check\(", r"publishTokenEnv\(uint8"),
    EVM + "script/onchain/pq.py": (r"\bharness_env\(", r"publishTokenEnv\(uint8"),
    "docker/e2e.py": (r"\bharness_env\(", r"publishTokenEnv\(uint8"),
    EVM + "script/onchain/PqzKeys.s.sol": (r"PublishGuard\.harnessEnv\(", r"\.publishTokenEnv\b"),
    EVM + "script/onchain/WrapLimits.s.sol": (r"PublishGuard\.harnessEnv\(", r"\.publishTokenEnv\b"),
}


def in_class(path):
    """The three classes: a forge test; a record that is not code (`runs/**`, `*.md`); a generated binding of the SDK."""
    return (
        path.startswith(EVM + "test/")
        or path.startswith("runs/")
        or "/runs/" in path
        or path.endswith(".md")
        or path.startswith("clients/scaas-sdk/bindings/")
        or path == "clients/scaas-sdk/ffi/src/frb_generated.rs"
    )


def out_of_scope(path):
    return "/legacy/" in "/" + path or path.startswith("docs/") or path.startswith(EVM + "src/")


def tree(root=ROOT):
    """{path: text} of the tree: tracked files and new ones not ignored (a new script counts before its commit), those that
    name the call or are in CALLS; `inventory` passes over every other one."""
    out = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root,
        capture_output=True,
        check=True,
    ).stdout
    files = {}
    for p in out.decode().split("\0"):
        if not p or out_of_scope(p):
            continue
        try:
            with open(os.path.join(root, p), encoding="utf-8", errors="replace") as f:
                text = f.read()
        except (FileNotFoundError, IsADirectoryError):
            continue  # deleted in the work tree, or a link to a directory
        if p in CALLS or NAME.search(text):
            files[p] = text
    return files


def _code(text):
    """`text` without its comments (`//` and `#` to the end of a line), so a mention is not a call."""
    return "\n".join(re.sub(r"(//|#).*", "", ln) for ln in text.splitlines())


def _fn_start(code, at):
    """The start of the function holding offset `at` (Solidity `function`, Python `def`)."""
    starts = [m.start() for m in re.finditer(r"^\s*(def |function )", code[:at], re.M)]
    return starts[-1] if starts else 0


def calls_before_send(text, helper, send):
    """Each send of the file is preceded, in its function, by a call of the helper."""
    code = _code(text)
    sends = [m.start() for m in re.finditer(send, code)]
    if not sends:
        return False
    return all(re.search(helper, code[_fn_start(code, s) : s]) for s in sends)


def inventory(files):
    """The findings: a file naming the call off the list and in no class; a guarded file without its helper's call."""
    bad = []
    for p, text in sorted(files.items()):
        if not NAME.search(text) or in_class(p):
            continue
        if p not in INVENTORY:
            bad.append(f"OFF_THE_LIST: {p}")
    for p, (helper, send) in CALLS.items():
        if p not in files or not calls_before_send(files[p], helper, send):
            bad.append(f"NO_HELPER_CALL: {p}")
    return bad


def test_publishers_inventory():
    files = tree()
    assert inventory(files) == [], inventory(files)  # the control: the tree as it is
    for p in CALLS:
        assert p in files, p
    # a new script naming the deploy, off the list
    f = dict(files, **{EVM + "script/new_publisher.py": "send(fac, cd('deployTokenImplementation(uint8)', 4))"})
    assert inventory(f) == [f"OFF_THE_LIST: {EVM}script/new_publisher.py"], inventory(f)
    # a new Rust file under a client's src/ naming the approval, off the list
    f = dict(files, **{"clients/scaas-sdk/src/release.rs": "pub fn approve_token_release() {}"})
    assert inventory(f) == ["OFF_THE_LIST: clients/scaas-sdk/src/release.rs"], inventory(f)
    # a new file under the SDK's bindings naming it: in the class
    f = dict(files, **{"clients/scaas-sdk/bindings/go/release.go": "func UAApproveTokenRelease() {}"})
    assert inventory(f) == [], inventory(f)
    # a listed on-chain publisher with its call of the check removed, the import kept
    p = EVM + "script/onchain/PqzKeys.s.sol"
    cut = re.sub(r"PublishGuard\.harnessEnv\(env\.deps\);", "", files[p])
    assert "import {PublishGuard}" in cut and cut != files[p]
    assert inventory(dict(files, **{p: cut})) == [f"NO_HELPER_CALL: {p}"]
    # the call only in a comment: a mention, not a call
    p = EVM + "script/onchain/pq.py"
    cut = files[p].replace("E.PG.harness_env(deps)", "pass  # E.PG.harness_env(deps)")
    assert inventory(dict(files, **{p: cut})) == [f"NO_HELPER_CALL: {p}"]


def test_publishOrder_namesAgree():
    """The refusal names of the Solidity and the Python helper are one set of strings."""
    sol = open(os.path.join(HERE, "pqz/PublishGuard.sol")).read()
    names = set(re.findall(r'string internal constant \w+ = "(PUBLISH_\w+)";', sol))
    assert names == PG.NAMES, names ^ PG.NAMES
    assert len(names) == 7


def test_harnessEnv_shape():
    """The shared check in Python: one zero dependency passes; a verifier named, a second dependency, an empty list: each
    refused PUBLISH_HARNESS_ENV."""
    PG.harness_env([0])
    PG.harness_env(["0x" + "00" * 20])
    for deps in (["0x" + "9f" * 20], [0, 0], []):
        try:
            PG.harness_env(deps)
        except PG.Refused as e:
            assert str(e).startswith(PG.HARNESS_ENV + ":"), e
            continue
        raise AssertionError(f"accepted {deps}")


for t in (test_publishers_inventory, test_publishOrder_namesAgree, test_harnessEnv_shape):
    try:
        t()
    except BaseException as e:  # noqa: BLE001  the test's name in the failing output (the mutants' `expect`)
        sys.exit(f"FAIL {t.__name__}: {type(e).__name__}: {e}")
print("test_publishers: ok")
