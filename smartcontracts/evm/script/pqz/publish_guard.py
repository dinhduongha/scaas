# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The publish order of the kind 4 / 5 pool release (PWR-0016; pqz-pool L2 Task 27, controller call 15): the off-chain
guard of the repository's Python publishers (`script/pqz/e2e.py`; `script/pqz/PublishGuard.sol` is the Solidity one, the
names one set) and the env-shape check of the on-chain run's publishers (`script/onchain/pq.py` takes it from here).
Stdlib only. A refusal is its name; the caller sends nothing. UNAUDITED."""

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "../../../.."))
sys.path.insert(0, os.path.join(ROOT, "pqz-core/nethermind/chain"))
from eth import keccak256  # noqa: E402

ENV_VERIFIER_NO_PRECOMPILE = "PUBLISH_ENV_VERIFIER_NO_PRECOMPILE"
PRECOMPILE_UNREAD = "PUBLISH_PRECOMPILE_UNREAD"
SCHEDULE_NOT_IN_FORCE = "PUBLISH_POOL_SCHEDULE_NOT_IN_FORCE"
SINK_POINTER = "PUBLISH_SINK_POINTER"
KIND5_NO_PROVEN_KEY = "PUBLISH_KIND5_NO_PROVEN_KEY"
HARNESS_ENV = "PUBLISH_HARNESS_ENV"
# public wraps plan B6: a kind 3 / 5 release without the hook on a factory with the entry (DeployBase `_requireWrapHooks`)
WRAP_HOOKLESS = "PUBLISH_WRAP_HOOKLESS"
NAMES = {
    ENV_VERIFIER_NO_PRECOMPILE,
    PRECOMPILE_UNREAD,
    SCHEDULE_NOT_IN_FORCE,
    SINK_POINTER,
    KIND5_NO_PROVEN_KEY,
    HARNESS_ENV,
    WRAP_HOOKLESS,
}

PQZ = "0x000000000000000000000000000000005caa0f01"  # PqzSafety.PQZ
PQZ_MLWE = 0x0142
MAX_GENERATION = 16  # CTR-UA-0070
ZERO = "0x" + "00" * 20
# DeployBase.POOL_SINK_SALT: one pointer per chain and set through the deterministic CREATE2 deployer
POOL_SINK_SALT = keccak256(b"scaas.pqz.pool.sink.v1")


class Refused(Exception):
    """A refusal by name (`str(e)` starts with it)."""


def debit_min_gas(name):
    """`PqzSet.PQZ_DEBIT_MIN_GAS` of the set."""
    src = open(os.path.join(ROOT, "pqz-core/params/sets", name, "PqzSet.sol")).read()
    return int(re.search(r"constant PQZ_DEBIT_MIN_GAS = ([\d_]+);", src).group(1))


def debit_retention_gas(name):
    """`PqzSet.PQZ_DEBIT_RETENTION_GAS` of the set: the debit bound's line 1 only (owner 2026-12-19, CTR-UA-0016)."""
    src = open(os.path.join(ROOT, "pqz-core/params/sets", name, "PqzSet.sol")).read()
    return int(re.search(r"constant PQZ_DEBIT_RETENTION_GAS = ([\d_]+);", src).group(1))


def set_consts(name):
    """The set's `PqzSet.sol` constants the guard reads (the flag `HAS_POOL`, never the name): HAS_POOL, SELFTEST,
    POOL_SELFTEST, Q, N."""
    src = open(os.path.join(ROOT, "pqz-core/params/sets", name, "PqzSet.sol")).read()

    def const(n):
        m = re.search(rf"constant {n} = ([^;]+);", src)
        if not m:
            raise SystemExit(f"PqzSet.sol of {name}: no constant {n}")
        return m.group(1).strip()

    return {
        "NAME": name,
        "HAS_POOL": const("HAS_POOL") == "true",
        "SELFTEST": bytes.fromhex(const("SELFTEST")[2:]),
        "POOL_SELFTEST": bytes.fromhex(const("POOL_SELFTEST")[2:]),
        "Q": int(const("Q").replace("_", "")),
        "N": int(const("N").replace("_", "")),
    }


def sink_key(chain_uid, c):
    """PQP-0005's sink key (`PqzPoolStore.sinkKey(sinkSeed(chainUid))`): N coefficients of 8 bytes big-endian, the 8-byte
    words of keccak256(seed ‖ be64(ctr)) from the top, masked to the bit length of q − 1, kept below q."""
    tag = b"SCAAS-PQZ-POOL-SINK-V1"
    seed = keccak256(
        (96).to_bytes(32, "big")
        + chain_uid
        + keccak256(c["NAME"].encode())
        + len(tag).to_bytes(32, "big")
        + tag.ljust(32, b"\0")
    )
    q, mask, out, ctr = c["Q"], (1 << (c["Q"] - 1).bit_length()) - 1, [], 0
    while len(out) < c["N"]:
        h = keccak256(seed + ctr.to_bytes(8, "big"))
        for i in range(4):
            v = int.from_bytes(h[8 * i : 8 * i + 8], "big") & mask
            if v < q and len(out) < c["N"]:
                out.append(v.to_bytes(8, "big"))
        ctr += 1
    return b"".join(out)


def sink_code(chain_uid, c):
    """The pointer's code: SSTORE2's `0x00 ‖ data`."""
    return b"\x00" + sink_key(chain_uid, c)


def sink_init(code):
    """SSTORE2's init code for `code` (PUSH2 len, DUP1, PUSH1 0x0c, PUSH1 0, CODECOPY, PUSH1 0, RETURN, then the code)."""
    return b"\x61" + len(code).to_bytes(2, "big") + bytes.fromhex("80600c6000396000f3") + code


def pool_release(kind, deps, c):
    """A pool release: kind 4 or 5 at a set with a pool whose env is not the harnesses' one dependency zero."""
    return c["HAS_POOL"] and kind in (4, 5) and not (len(deps) == 1 and _zero(deps[0]))


def _zero(a):
    return int(a, 16) == 0 if isinstance(a, str) else int(a) == 0


def read(call, to, data):
    """(ok, bytes) of one call: a failed call or a read that does not complete is `ok` False, apart from its data."""
    try:
        r = call(to, data)
    except (RuntimeError, OSError):
        return False, b""
    return True, bytes.fromhex(r[2:]) if isinstance(r, str) else bytes(r)


def key_on_line(call, reg):
    """One UA in a 0x0142 list of the line from `reg`: `predecessor()` walked, at most 16 generations, a generation without
    `kindEnabled(0x0142)` skipped (B-3)."""
    sel = lambda s: keccak256(s.encode())[:4]  # noqa: E731
    k = PQZ_MLWE.to_bytes(32, "big")
    for _ in range(MAX_GENERATION):
        if _zero(reg):
            return False
        on = int.from_bytes(read(call, reg, sel("kindEnabled(uint16)") + k)[1] or b"\0", "big")
        if on and int.from_bytes(read(call, reg, sel("uaCount(uint16)") + k)[1] or b"\0", "big"):
            return True
        ok, r = read(call, reg, sel("predecessor()"))
        if not ok or len(r) != 32:
            return False  # a line that cannot be read holds no key the guard can see
        reg = "0x" + r[-20:].hex()
    return False


def check(kind, deps, registry, chain_uid, c, call, code_of):
    """The guard's verdict on kind `kind` under the env of `deps` and `registry` on chain `chain_uid`: "" to publish, else
    the refusal's name (`PublishGuard.check`'s rows, in its order). `call(to, data)` an eth_call at the head block,
    `code_of(address)` the code bytes."""
    if not pool_release(kind, deps, c):
        return ""
    if len(deps) != 2:
        return SINK_POINTER
    verifier = not _zero(deps[0])
    if verifier:
        ok, r = read(call, PQZ, bytes.fromhex("0600000000"))
        if not ok:
            return PRECOMPILE_UNREAD
        if r != c["SELFTEST"]:
            return ENV_VERIFIER_NO_PRECOMPILE
        ok, r = read(call, PQZ, bytes.fromhex("0f00000000"))
        if not ok:
            return PRECOMPILE_UNREAD
        if r != c["POOL_SELFTEST"]:
            return SCHEDULE_NOT_IN_FORCE
    if code_of(deps[1]) != sink_code(chain_uid, c):
        return SINK_POINTER
    if kind == 5 and verifier and not key_on_line(call, registry):
        return KIND5_NO_PROVEN_KEY
    return ""


def harness_env(deps):
    """The env-shape check of the on-chain run's publishers: exactly one dependency and it is zero, else
    PUBLISH_HARNESS_ENV, before any send."""
    if not (len(deps) == 1 and _zero(deps[0])):
        raise Refused(
            f"{HARNESS_ENV}: the harness env is not one zero dependency ({deps}): a pool or a verifier moves to the guard"
        )
