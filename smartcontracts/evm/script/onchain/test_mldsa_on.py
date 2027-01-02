#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""No chain: mldsa_on.py's set selection (each refusal by name beside its control, one field changed) and its envelope
canonicalisation (`MetaTxLib.canon`: a non-zero unbound relayer / fee recipient is signed as zero), and mldsa_on_pqz.py's
roll wait (bounded, `ROLL_WAIT`; `evm_mine` on anvil), D3's unproven wallet records (no `storePqzScopedPop` where the
registry checks R_REG, a gap row instead), forge's filler bytes, the scripts' KEM keys (`e2e.admitted`) and the continuation's broadcast flags (G-1); each test run against a mutant of what it guards, which
it must catch.  python3 -I script/onchain/test_mldsa_on.py"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa_on as M  # noqa: E402
import mldsaalt as A  # noqa: E402
import gas_rows as G  # noqa: E402
import mldsa_on_pqz as Q  # noqa: E402

Q.M = M
Q._bind()

HDR = {
    "key": "local-31337-testnet",
    "name": "local",
    "chainId": 31337,
    "chainUid": "0x" + "11" * 32,
    "network": "testnet",
}
FAILS = []


def t_cont_argv():
    """True iff `continuation` broadcasts `continuePqz()` with `--slow --skip-simulation` (Deploy.s.sol's rule: forge's
    replay has no PQZ precompile) and passes the key by the environment, never on the command line (G-1), and a fee that a
    risen base fee does not strand: fee.sh's tip of 1 gwei and 2 x the base fee + the tip, here at base fee 0 and 3."""
    return t_cont_argv_at(0, 10**9) and t_cont_argv_at(3, 10**9 + 6)


def t_cont_argv_at(base, maxfee):
    seen, run0, dep0, rpc0, call0 = [], Q.subprocess.run, dict(Q.M.DEP), Q.E.RPC, Q.E.rpc
    fees = {k: os.environ.pop(k) for k in ("ONCHAIN_TIP", "ONCHAIN_MAXFEE") if k in os.environ}
    Q.E.rpc = lambda method, params=(): {"baseFeePerGas": hex(base)}
    Q.subprocess.run = lambda argv, **k: seen.append((argv, k["env"])) or type("R", (), {"returncode": 0, "stdout": "",
                                                                                         "stderr": ""})()  # fmt: skip
    Q.M.DEP.update(token_factory="0x" + "fa" * 20)
    Q.E.RPC = "http://127.0.0.1:1"
    try:
        Q.continuation(type("S", (), {"key": 7, "addr": "0x" + "5e" * 20})())
    finally:
        Q.subprocess.run, Q.E.RPC, Q.E.rpc = run0, rpc0, call0
        os.environ.update(fees)
        Q.M.DEP.clear()
        Q.M.DEP.update(dep0)
    if len(seen) != 1:
        return False
    argv, env = seen[0]
    i = argv.index("--broadcast")
    return ("continuePqz()" in argv and {"--slow", "--skip-simulation"} <= set(argv[i:]) and env["PRIVATE_KEY"] == hex(7)
            and hex(7) not in argv and "7" not in argv
            and (env["ETH_PRIORITY_GAS_PRICE"], env["ETH_GAS_PRICE"]) == (str(10**9), str(maxfee)))  # fmt: skip


def admissible(k):
    """CTR-UA-0079's public key check, against the `admission` rows of vectors/pqchat/tree.json below."""
    if len(k) != 1601 or k[0] != 1:
        return False
    c = [v for a, b, d in zip(*[iter(k[1:1537])] * 3) for v in (a | (b & 15) << 8, b >> 4 | d << 4)]
    p, x = 2**255 - 19, int.from_bytes(k[1569:], "little")
    order8 = (
        325606250916557431795983626356110631294008115727848805560023387167927233504,
        39382357235489614581723060781553021112529911719440698176882885853963445705823,
    )
    return max(c) < 3329 and x < p and x not in (0, 1, p - 1, *order8)


def t_admissible():
    """True iff `admissible` answers every row of the vectors (7 accepted, 17 refused)."""
    path = os.path.join(Q.E.ROOT, "smartcontracts/vectors/pqchat/tree.json")
    with open(path, encoding="utf-8") as f:
        a = json.load(f)["admission"]
    ok, no = ([admissible(Q.E.hb(r["kemPk"])) for r in a[k]] for k in ("accepted", "refused"))
    return (len(ok), len(no)) == (7, 17) and all(ok) and not any(no)


def t_admitted(admitted):
    """True iff `admitted` makes an admissible key of 300 hash patterns in the scripts' three forms, none of them admissible
    as it is, and `kem_of`'s key is one."""
    kc, raw = Q.E.kc, []
    for i in range(100):
        s = kc(b"admitted", bytes([i]))
        raw.append(b"\x01" + (s * 50)[:1600])
        raw.append(b"\x01" + b"".join(kc(s, bytes([j])) for j in range(49)) + kc(s, b"x25519"))
        raw.append(b"\x01" + Q.blob(int.from_bytes(s, "big"), 1568) + kc(s))
    h = type("H", (), {"ua": kc(b"ua")})
    keys = [admitted(k) for k in raw]
    return (
        not any(map(admissible, raw))
        and all(map(admissible, keys))
        and admissible(Q.kem_pk(Q.kem_of(h, Q.E.ZERO32, 1)))
    )


def refused(f, name):
    try:
        f()
    except M.Stop as e:
        return str(e).startswith(name)
    return False


def t_sets(se):
    """True iff `se` (set_entries) passes every row."""
    flat_off = dict(HDR, ua_registry="0xa", mldsa_precompile="off", fndsa_precompile="off")
    two = dict(
        HDR,
        ua_registry="0xa",
        mldsa_precompile="off",
        fndsa_precompile="off",
        sets={
            "mldsa-off": {"ua_registry": "0xa", "mldsa_precompile": "off", "fndsa_precompile": "off"},
            "mldsa-on": {"ua_registry": "0xb", "mldsa_precompile": "on", "fndsa_precompile": "on"},
        },
    )
    rows = [
        se(flat_off, "mldsa-off")["ua_registry"] == "0xa",  # control of the two below
        refused(lambda: se(flat_off, "mldsa-on"), "DEPLOY_SET_MISMATCH"),  # a flat book of the other mode
        refused(lambda: se(flat_off, "mldsa-of"), "DEPLOY_SET_UNKNOWN"),  # one letter changed
        se(two, "mldsa-on")["ua_registry"] == "0xb",  # the set's own entries, not the top
        se(two, "mldsa-off")["ua_registry"] == "0xa",
        refused(lambda: se(dict(two, sets={"mldsa-off": two["sets"]["mldsa-off"]}), "mldsa-on"), "DEPLOY_SET_MISSING"),
        refused(
            lambda: se(dict(two, sets=dict(two["sets"], **{"mldsa-on": {"mldsa_precompile": "off"}})), "mldsa-on"),
            "DEPLOY_SET_MISMATCH",
        ),  # a set entry whose mode is not its label's
        refused(
            lambda: se(dict(flat_off, fndsa_precompile="on"), "mldsa-off"), "DEPLOY_SET_MISMATCH"
        ),  # FP-11: Falcon's flag
        # pq-kind-path KP-20: a field missing, None, `profile` or another value: PQ_FLAG_FIELD, never read as `on`
        refused(lambda: se(dict(flat_off, fndsa_precompile=None), "mldsa-off"), "PQ_FLAG_FIELD"),
        refused(
            lambda: se({k: v for k, v in flat_off.items() if k != "fndsa_precompile"}, "mldsa-off"), "PQ_FLAG_FIELD"
        ),
        refused(
            lambda: se({k: v for k, v in flat_off.items() if k != "mldsa_precompile"}, "mldsa-off"), "PQ_FLAG_FIELD"
        ),
        refused(lambda: se(dict(flat_off, mldsa_precompile="profile"), "mldsa-off"), "PQ_FLAG_FIELD"),
        refused(lambda: se(dict(flat_off, fndsa_precompile="profile"), "mldsa-off"), "PQ_FLAG_FIELD"),
    ]
    return all(rows)


def t_canon(ce):
    z = b"\0" * 20
    r, f = "0x" + "aa" * 20, "0x" + "bb" * 20
    env = [z, 0, 1, 9, 0, r, 5, f]
    rows = [
        ce(env)[5] == 0 and ce(env)[7] == 0,  # open mode: a non-zero unbound relayer and recipient signed as 0
        ce(env[:4] + [1] + env[5:])[5] == r and ce(env[:4] + [1] + env[5:])[7] == 0,  # relayer bound
        ce(env[:4] + [2] + env[5:])[7] == f and ce(env[:4] + [2] + env[5:])[5] == 0,  # recipient bound
        ce(env[:4] + [0x22] + env[5:])[7] == f,  # FIXED fee + recipient bound (Tokens' FIXED_FEE)
        ce(env)[6] == 5 and env[5] == r,  # the fee kept; the caller's list untouched
    ]
    return all(rows)


def check(ok, what):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        FAILS.append(what)


def mutant_ignores_mode(book, label):
    if label not in M.SETS:
        raise M.Stop("DEPLOY_SET_UNKNOWN")
    return dict(book["sets"][label]) if "sets" in book and label in book["sets"] else dict(book)


def mutant_top_level(book, label):
    if label not in M.SETS:
        raise M.Stop("DEPLOY_SET_UNKNOWN")
    if book.get("mldsa_precompile") != M.SETS[label] and "sets" not in book:
        raise M.Stop("DEPLOY_SET_MISMATCH")
    return dict(book)


def mutant_keeps_relayer(env):
    e = list(env)
    if not e[4] & 0x2:
        e[7] = 0
    return e


def mutant_mask_swapped(env):
    e = list(env)
    if not e[4] & 0x2:
        e[5] = 0
    if not e[4] & 0x1:
        e[7] = 0
    return e


class Chain:
    """A fake RPC for `wait_roll`: the head moves `step` blocks per poll (0: stuck); anvil mines on `evm_mine`."""

    def __init__(self, chain, head, step):
        self.chain, self.head, self.step, self.mined, self.t = chain, head, step, 0, 0.0

    def rpc(self, method, params=()):
        if method == "eth_chainId":
            return hex(self.chain)
        if method == "evm_mine":
            self.mined += 1
            self.head += 1
            return "0x0"
        h = self.head
        self.head += self.step
        return hex(h)

    def sleep(self, s):
        self.t += s
        if self.t > 10_000:
            raise RuntimeError("HUNG")  # a wait without its bound

    def clock(self):
        return self.t


def t_wait(w):
    """True iff `w` (wait_roll) passes every row."""

    def run(chain, step, head=100):
        c = Chain(chain, head, step)
        try:
            return w(100, rpc=c.rpc, sleep=c.sleep, clock=c.clock), c
        except M.Stop as e:
            return str(e).split(":")[0], c
        except RuntimeError as e:
            return str(e), c

    moving, c1 = run(1337, 1)
    stuck, c2 = run(1337, 0)
    anvil, c3 = run(31337, 0)
    rows = [
        moving == 100 + Q.E.ROLL_AGE + 1 and c1.mined == 0,  # control: a live chain reaches b0 + 6, nothing mined
        stuck == "ROLL_WAIT" and 300 < c2.t <= 302,  # a stuck head: the named stop at the bound, not a hang
        anvil == 106 and c3.mined == 6,  # anvil: the six blocks mined, then reached
        run(1337, 0, head=106)[0] == 106,  # already there: no wait
    ]
    return all(rows)


def mutant_unbounded(b0, n=None, limit=300, rpc=None, sleep=None, clock=None):
    want = b0 + Q.E.ROLL_AGE + 1
    if int(rpc("eth_chainId"), 16) == 31337:
        for _ in range(want - int(rpc("eth_blockNumber"), 16)):
            rpc("evm_mine")
    while (h := int(rpc("eth_blockNumber"), 16)) < want:
        sleep(1)
    return h


def mutant_no_mine(b0, n=None, limit=300, rpc=None, sleep=None, clock=None):
    t0, want = clock(), b0 + Q.E.ROLL_AGE + 1
    while (h := int(rpc("eth_blockNumber"), 16)) < want:
        if clock() - t0 > limit:
            raise M.Stop("ROLL_WAIT")
        sleep(1)
    return h


class Sd:
    addr, key = "0x" + "01" * 20, 1

    def __init__(self):
        self.sent = []

    def send(self, to, data, what, gas=None):
        self.sent.append(what)


def t_real(real):
    """True iff `real` (a wallet record, D3) sends setPqzScopedKey alone and appends one gap row where the registry checks
    R_REG, and (control) both transactions and no gap row where it does not. Tool, signer and views stubbed."""
    E = Q.E
    kp = b"\x01" + bytes(1568) + bytes(32)
    saved = (Q.tool, Q.rec_digest, Q.vub, E.ml_sig, E.REG[0], E.CTX[:])
    Q.tool = lambda q: {
        "pqzKey": "0x" + bytes(64).hex(),
        "openKem": "0x" + kp.hex(),
        "regProof": "0x07" if q["prove"] else None,
    }
    Q.rec_digest = lambda *a: (bytes(32), bytes(32))
    Q.vub = lambda: 1
    E.ml_sig = lambda pq, h, p, d: [b"", b"s", []]
    E.REG[0], E.CTX[:] = "0x" + "0c" * 20, [1337, bytes(32)]
    out = []
    try:
        for gaps, prove in ((True, False), (False, False), (True, True)):
            sd, n0 = Sd(), len(M.REC)
            real(None, sd, E.UA(name="dave", ua=bytes(31) + b"\x07", pk=b""), bytes(64), E.ZERO, gaps, prove=prove)
            out.append((sd.sent, M.REC[n0:]))
            del M.REC[n0:]
    finally:
        Q.tool, Q.rec_digest, Q.vub, E.ml_sig, E.REG[0], E.CTX[:] = saved
    (s1, g1), (s2, g2), (s3, g3) = out
    rows = [
        len(s1) == 1 and s1[0].startswith("setPqzScopedKey"),
        len(g1) == 1
        and g1[0]["status"] == 3
        and g1[0]["tx"] == ""
        and g1[0]["sel"] == E.sel(Q.sigs().store_scoped).hex()
        and g1[0]["what"].startswith("gap: 0x" + "00" * 31 + "07 scope ")
        and g1[0]["what"].endswith("record unproven (D3)"),
        len(s2) == 2 and s2[1].startswith("storePqzScopedPop") and g2 == [],
        len(s3) == 2 and s3[1].startswith("storePqzScopedPop") and s3[1].endswith("(R_REG)") and g3 == [],
    ]
    return all(rows)


def t_blob(b):
    x, y = b(0x7C01, 18_432), b(0x7C02, 18_432)
    lanes = [int.from_bytes(x[i : i + 8], "big") for i in range(0, len(x), 8)]
    return (
        len(x) == 18_432
        and len(b(1, 48)) == 48
        and all(v < 1 << 40 for v in lanes)
        and any(v >> 32 for v in lanes)
        and x != y
    )


def mldsaalt_flips_both_flags(alt):
    """FP-11: the opposite-mode run flips both flags, so it covers the five kinds; under the set mldsa-off both off."""
    rows = (
        ({"mldsa_precompile": "on", "fndsa_precompile": "on"}, "", ("off", "off")),
        ({"mldsa_precompile": "off", "fndsa_precompile": "off"}, "", ("on", "on")),
        ({"mldsa_precompile": "on", "fndsa_precompile": "off"}, "", ("off", "on")),
        ({"mldsa_precompile": "off", "fndsa_precompile": "off"}, "mldsa-off", ("off", "off")),
    )
    for dep, ds, (ml, fn) in rows:
        if alt(dep, ds) != {"MLDSA_PRECOMPILE": ml, "FNDSA_PRECOMPILE": fn}:
            return False
    return True


def mldsaalt_refuses_fields(alt):
    """pq-kind-path KP-20: the main deploy's fields each `on` or `off`; `profile` (a deploy on its profile's pqPaths) is
    PQ_FLAG_WITH_PATHS (KP-7: the group does not run there), a missing field or another value PQ_FLAG_FIELD, under either
    deploy set; never read as `on`."""
    rows = (
        ({}, "PQ_FLAG_FIELD"),
        ({"mldsa_precompile": "on"}, "PQ_FLAG_FIELD"),
        ({"fndsa_precompile": "on"}, "PQ_FLAG_FIELD"),
        ({"mldsa_precompile": "on", "fndsa_precompile": "maybe"}, "PQ_FLAG_FIELD"),
        ({"mldsa_precompile": "profile", "fndsa_precompile": "profile"}, "PQ_FLAG_WITH_PATHS"),
        ({"mldsa_precompile": "on", "fndsa_precompile": "profile"}, "PQ_FLAG_WITH_PATHS"),
    )
    for dep, name in rows:
        for ds in ("", "mldsa-off"):
            try:
                alt(dep, ds)
            except SystemExit as e:
                if not str(e.code).startswith(name):
                    return False
                continue
            return False
    return True


def crossed_registry_no_gas_row(row):
    """FP-11: two registries on one chain, each with its own fndsa512 wrapper; a book entry that crosses them (registry
    B's address beside registry A's wrapper) gives no row, named GAS_ROW_CROSSED; the control (A with A's wrapper) gives
    the keyed row; a local run gives none (GAS_ROW_LOCAL)."""
    ra, rb, wa, wb = ("0x" + c * 40 for c in "abcd")
    held = {ra: wa, rb: wb}

    def node(method, params):
        if method == "eth_getBlockByNumber":
            return {"result": {"number": "0x10", "hash": "0x" + "11" * 32, "timestamp": "0x1"}}
        if method == "eth_call" and params[0]["data"][:10] == "0x" + G.VERIFIER_OF:
            return {"result": "0x" + "00" * 12 + held[params[0]["to"]][2:]}
        return {"error": {"message": "no answer", "transport": True}}

    def refused(name, *a):
        try:
            row(*a)
        except G.RowError as e:
            return str(e).startswith(name)
        return False

    good = row([node], "scaas-testnet", ra, 0x0132, wa, 1_000_000, 4_000)
    return (
        good["line"] == {"registry": ra, "path": "precompile", "depth": 0, "write": False}
        and good["signer"] == 0x0132
        and refused("GAS_ROW_CROSSED", [node], "scaas-testnet", rb, 0x0132, wa, 1_000_000, 4_000)
        and refused("GAS_ROW_LOCAL", [node], "local-copy-testnet", ra, 0x0132, wa, 1_000_000, 4_000)
    )


def t_kind5_order(prove=True):
    """pqz-pool L2 Task 27 (PWR-0016, B-4, B-7), `test_pqzkeys_kind5_after_registration`: the group `pqzkeys` on a fresh
    deployment's factory (kind 5 unpublished) asks kinds 4, 12, 13 before its holders' registration; the holders' ML-DSA
    registration leaves the 0x0142 lists empty; one holder's registry PQZ key stored and proven, then the continuation,
    publishes kind 5, asked and found before the group's first kind 5 creation. Returns the run's log, or the refusal's
    name when it stops (`prove` False: the key stored unproven, so kind 5 is still absent: PQZ_KINDS_MISSING)."""
    log, pub, listed = [], {4, 12, 13}, [0]
    sel = {Q.E.keccak256(s.encode())[:4] for s in ("tokenKindEnabled(uint8)", "implementationOf(uint8,uint64)")}

    def call(to, data):
        assert data[:4] in sel, data[:4].hex()
        return "0x" + (1 if int.from_bytes(data[4:36], "big") in pub else 0).to_bytes(32, "big").hex()

    def ask(ks=Q.PQZ_KINDS):
        log.append(("ask", tuple(ks)))
        return kinds_ok(ks)

    def key(pq, sd):
        log.append("registry PQZ key")
        listed[0] = 1 if prove else 0  # an unproven key is in no list (CTR-UA-0016)

    def cont(sd):
        log.append("continuation")
        if listed[0]:
            pub.add(5)

    def conf(pq, sd, sr):
        log.append("first kind 5 creation" if 5 in pub else "kind 5 creation on a factory without it")

    def holders(pq, sd, tag):
        log.append("holders' ML-DSA registration")
        return {"bob": None, "carol": None}

    class D:
        def __init__(self, sd):
            pass

        def deploy(self, *a, **k):
            return "0x" + "11" * 20

    sd = type("Sd", (), {"addr": "0x" + "22" * 20, "key": 1, "send": lambda *a: None})()
    noop = lambda *a, **k: None  # noqa: E731
    patch = dict(
        kinds_ok=ask,
        init=noop,
        holders=holders,
        msig=noop,
        registry_pqz_key=key,
        continuation=cont,
        confidential=conf,
        registry_keys=noop,
        burner=noop,
        registry_negatives=noop,
        save=noop,
        head=noop,
        wait_roll=noop,
        roll=noop,
    )
    kinds_ok, was = Q.kinds_ok, {k: getattr(Q, k) for k in patch}
    was_e = (Q.E.call, Q.E.Deployer, M.DEP, M.say)
    try:
        for k, v in patch.items():
            setattr(Q, k, v)
        Q.E.call, Q.E.Deployer, M.DEP, M.say = call, D, {"token_factory": "0x" + "fa" * 20}, noop
        Q.g_pqzkeys(None, sd, None, None)
    except M.Stop as e:
        return str(e).split(":")[0]
    finally:
        for k, v in was.items():
            setattr(Q, k, v)
        Q.E.call, Q.E.Deployer, M.DEP, M.say = was_e
    return log


def kind5_order_ok(log):
    """The order `t_kind5_order` requires of the group's log."""
    if not isinstance(log, list) or log[0] != ("ask", (4, 12, 13)) or ("ask", (5,)) not in log:
        return False
    i = log.index
    return (
        i(("ask", (4, 12, 13)))
        < i("holders' ML-DSA registration")
        < i("registry PQZ key")
        < i("continuation")
        < i(("ask", (5,)))
        < i("first kind 5 creation")
    )


if __name__ == "__main__":
    check(crossed_registry_no_gas_row(G.keyed_row), "crossed_registry_no_gas_row")
    check(mldsaalt_flips_both_flags(A.alt_flags), "mldsaalt_flips_both_flags")
    check(mldsaalt_refuses_fields(A.alt_flags), "mldsaalt_refuses_fields (pq-kind-path KP-20)")
    check(t_sets(M.set_entries), "set_entries: every row")
    check(not t_sets(mutant_ignores_mode), "mutant: set_entries without the mode check is caught")
    check(not t_sets(mutant_top_level), "mutant: set_entries reading the book's top level is caught")
    check(t_canon(M.canon_env), "canon_env: every row")
    check(not t_canon(mutant_keeps_relayer), "mutant: canon_env keeping an unbound relayer is caught")
    check(not t_canon(mutant_mask_swapped), "mutant: canon_env with the two bits swapped is caught")
    check(t_wait(Q.wait_roll), "wait_roll: every row")
    check(not t_wait(mutant_unbounded), "mutant: wait_roll without its bound is caught")
    check(not t_wait(mutant_no_mine), "mutant: wait_roll without evm_mine on anvil is caught")
    check(t_real(Q.real), "real (D3): a gap row, no storePqzScopedPop where R_REG is checked; control without it")
    d3, Q.d3_skip = Q.d3_skip, lambda r: not r
    check(not t_real(Q.real), "mutant: D3 inverted (storePqzScopedPop sent on an R_REG registry) is caught")
    Q.d3_skip = d3
    check(t_blob(Q.blob), "blob: forge's filler, every 64-bit lane < 2^40")
    check(
        not t_blob(lambda seed, n: b"".join(Q.E.kc(Q.W(seed), Q.W(i)) for i in range(0, n, 32))[:n]),
        "mutant: blob without the lane mask is caught",
    )
    check(t_admissible(), "the public key check (CTR-UA-0079) answers tree.json's admission rows")
    check(t_admitted(Q.E.admitted), "admitted: a KEM key of any hash bytes passes the public key check")
    for at in (2, 3, 1600):  # a coefficient's high bits, the other's, pk_X's top byte left as they came
        check(
            not t_admitted(
                lambda k, at=at: b"".join((Q.E.admitted(k)[:at], k[at : at + 1], Q.E.admitted(k)[at + 1 :]))
            ),
            f"mutant: admitted without its mask at byte {at} is caught",
        )
    check(kind5_order_ok(t_kind5_order()), "test_pqzkeys_kind5_after_registration: kind 5 after the registry key")
    check(t_kind5_order(False) == "PQZ_KINDS_MISSING", "a key stored unproven: kind 5 still absent, PQZ_KINDS_MISSING")
    check(
        t_cont_argv(),
        "continuation (G-1): continuePqz() broadcast with --slow --skip-simulation, the key and the fee by env",
    )
    print(f"test_mldsa_on: {len(FAILS)} failure(s)")
    sys.exit(1 if FAILS else 0)
