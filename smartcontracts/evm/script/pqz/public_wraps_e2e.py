#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Public wraps plan B6, kind 5 (PQZ), on the local Nethermind copy (scripts/e2e-public-wraps-pqz.sh starts it with the
pool schedule a few minutes in the future, PW_POOL_AT): script/pqz/e2e.py deploys (sections 1-3) and
script/pqz/pool_e2e.py stages the pool proofs, both imported unchanged; this driver adds
  - B6's publish cases of the kind 5 release through PQZ L2 Task 27's guard (script/pqz/publish_guard.py, the deploy's own
    check in e2e.py's release loop; B6 edits no guard): under the env that names the PqzKeyVerifier, refused without the
    schedule (op 15 not answering POOL_SELFTEST at the head block), refused on a wrong sink pointer, refused while no
    0x0142 list of the env's registry line holds a UA, accepted once the first PQZ key is registered and proven, the
    registration mined before the approval (approveTokenRelease, then the admin's deploy); the env that names none
    (PWR-0019's first release) accepted on the sink pointer alone, no op 15 asked;
  - test 13's reserve rule on the copy: createPublicWraps of a 0-decimal "USD" / "USDC" ERC-20 (one place), measured =
    its top frame's regular gas + its state gas (the forge test's figure: no intrinsic gas), x 1.25 <= the release's
    publicWrapGas(); a figure above it is a STOP line, the pin is not moved;
  - the value path (review E-2) on the d = 2 public wrap of a 6-decimal ERC-20 created by createPublicWraps: wrap, shield
    to alice, the stage's hidden pool deposit (step 1 by pqz_prove), a stranger's rescue(U) moving 0 (mutant PW-B6-1:
    the leg's reserve not raised on wrap), the pool withdraw (the PUBLIC leg to the stage's recipient, bob's UA), alice's
    rest unshielded to the deployer (pqz_prove op 2), unwrap of it paying k * 10^4 in full; the wrap's underlying equal to
    its reserve and to its supply x 10^4 at the end.
  python3 -I script/pqz/public_wraps_e2e.py --rpc http://<copy signer>:8545 --log <git-ignored log>
Env: as pool_e2e.py (EVM_OUT the release build, POOL_VECTORS, PQZ_PROVE, PQ_TEST_PROFILE_JSON, DEPLOY_NAME), PW_POOL_AT
the pool schedule's first timestamp (0: already in force, the schedule row skipped, as in the mutant runs). Progress
lines per step; addresses and transaction hashes only. Test keys 0x…01-0x…03 and test seeds only. UNAUDITED."""

import argparse
import json
import os
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pool_e2e as P  # noqa: E402  (imports e2e.py; its Deployer / Sender hooks stay in force)

sys.path.insert(0, os.path.join(P.EVM, "script/onchain"))
from ragequitfit import data_gas, top_of  # noqa: E402

E, K = P.E, P.K
PG = E.PG
PQZ_KIND = 1  # IOpenFactory.PublicWrapKind.PQZ
K_UNITS = P.FUND  # the stage's TRIVIAL depositor holds FUND (pool_e2e.trivial_balance)
RATE = 10**4  # 10^(D - d), D = 6, d = 2
ONE_CREATION = 15_000_000  # over one kind 5 reserve (12,292,000 at n2304-kmax4096), under two
STRANGER = int.from_bytes(E.keccak256(b"scaas.e2e.public-wraps.stranger"), "big")
POOL_AT = [0]
APPROVAL = {}  # the kind 5 release's approval, created after the guard passed on its env
VARIANT = "pw-k5-d2"


def word(to, sig, ts=(), *a):
    return E.words(E.call(to, E.cd(sig, list(ts), *a)))


def num(to, sig, ts=(), *a):
    return int.from_bytes(word(to, sig, ts, *a)[0], "big")


def addr(w):
    return "0x" + w[12:].hex()


def head():
    return E.rpc("eth_getBlockByNumber", ["latest", False])


def op15():
    return bytes.fromhex(E.call(PG.PQZ, bytes.fromhex("0f00000000"))[2:])


def guard(deps, reg, uid, call=E.call):
    return PG.check(5, deps, reg, uid, E.SETC, call, E.code_bytes)


# ------------------------------------------------------------------ B6's publish cases (in e2e.py's release loop)


def schedule_rows(sd, reg, uid, deps):
    """Before the pool schedule: the verifier env refused by name; the zero-verifier env accepted with no PQZ call."""
    h = head()
    n, ts = int(h["number"], 16), int(h["timestamp"], 16)
    if not POOL_AT[0]:
        E.log("      PW_POOL_AT 0: the pool schedule was in force from genesis, the schedule rows are not this run's")
        return
    w = op15()
    E.check(
        ts < POOL_AT[0] and w != E.SETC["POOL_SELFTEST"],
        f"block {n} (timestamp {ts} < the pool schedule's {POOL_AT[0]}): op 15 answers 0x{w.hex()[:16]}…, not POOL_SELFTEST",
    )
    got = guard(deps, reg, uid)
    E.check(got == PG.SCHEDULE_NOT_IN_FORCE, f"kind 5, env [PqzKeyVerifier, sink]: refused {got or '(accepted)'}")
    asked = []

    def rec(to, data):
        if to.lower() == PG.PQZ.lower():
            asked.append(data[:1].hex())
        return E.call(to, data)

    got = guard([PG.ZERO, deps[1]], reg, uid, rec)
    E.check(
        got == "" and not asked,
        f"kind 5, env [0, sink] (PWR-0019's first release): accepted on the sink pointer alone, PQZ ops asked {asked}",
    )


def wait_schedule():
    if not POOL_AT[0]:
        return
    t0 = time.time()
    while int(head()["timestamp"], 16) < POOL_AT[0]:
        if time.time() - t0 > 1800:
            raise RuntimeError(f"the head did not reach the pool schedule's timestamp {POOL_AT[0]}")
        E.log(f"      waiting for the pool schedule ({POOL_AT[0] - int(head()['timestamp'], 16)} s left)")
        time.sleep(30)
    E.wait_block(int(head()["number"], 16) + 1)  # a block mined at or after it
    h = head()
    E.check(
        op15() == E.SETC["POOL_SELFTEST"],
        f"block {int(h['number'], 16)} (timestamp {int(h['timestamp'], 16)}): op 15 answers POOL_SELFTEST, the schedule in force",
    )


def after_schedule_rows(sd, reg, uid, deps):
    """A wrong sink pointer (another chain's sink key, SSTORE2 by CREATE) refused under both envs; the line with no key."""
    other = E.keccak256(b"scaas.e2e.public-wraps.other-chain")
    wrong = sd.send(None, PG.sink_init(PG.sink_code(other, E.SETC)), "a sink pointer of another chain uid (CREATE)")[
        "contractAddress"
    ]
    for d in ([deps[0], wrong], [PG.ZERO, wrong]):
        got = guard(d, reg, uid)
        E.check(
            got == PG.SINK_POINTER,
            f"kind 5, env [{'PqzKeyVerifier' if d[0] != PG.ZERO else '0'}, wrong sink {wrong}]: refused {got or '(accepted)'}",
        )
    cnt = num(reg, "uaCount(uint16)", ["w"], PG.PQZ_MLWE)
    got = guard(deps, reg, uid)
    E.check(
        cnt == 0 and got == PG.KIND5_NO_PROVEN_KEY,
        f"kind 5, env [PqzKeyVerifier, sink], uaCount(0x0142) {cnt} on the line: refused {got or '(accepted)'}",
    )


_publish0 = E.publish_releases


def publish(sd, D, fac, reg, uid, deps_of, first_key=None):
    """e2e.py's release loop, after B6's cases: its own guard rows refuse or pass each kind, `first_key` registers before
    kind 5's release, and the approval of kind 5 is created after that (`_send`)."""
    E.log("\n## B6: the kind 5 release through PQZ L2 Task 27's guard")
    deps = deps_of(5)
    APPROVAL.update(fac=fac, uid=uid)
    schedule_rows(sd, reg, uid, deps)
    wait_schedule()
    after_schedule_rows(sd, reg, uid, deps)

    def first():
        first_key()
        blk = int(head()["number"], 16)
        cnt = num(reg, "uaCount(uint16)", ["w"], PG.PQZ_MLWE)
        got = guard(deps, reg, uid)
        APPROVAL["registered"] = blk
        E.check(
            cnt >= 1 and got == "",
            f"kind 5 after the first PQZ key's registration (block {blk}, uaCount(0x0142) {cnt}): accepted",
        )

    _publish0(sd, D, fac, reg, uid, deps_of, first)


E.publish_releases = publish
_send1 = E.Sender.send


def _bytes_at(b, off):
    n = int.from_bytes(b[off : off + 32], "big")
    return b[off + 32 : off + 32 + n]


def _send(self, to, data, what, gas=None):
    """The kind 5 deploy goes behind an approval created only after the guard passed (PublishGuard.approve's order); the
    admin's deploy then consumes it."""
    if what.startswith("deployTokenImplementation(kind 5,") and "rc" not in APPROVAL:
        b = data[4:]
        code, args = _bytes_at(b, int.from_bytes(b[96:128], "big")), _bytes_at(b, int.from_bytes(b[128:160], "big"))
        fac, uid = APPROVAL["fac"], APPROVAL["uid"]
        until = int(head()["timestamp"], 16) + 3600
        gen = num(fac, "adminGeneration()")
        rc = _send1(
            self,
            fac,
            E.cd(
                "approveTokenRelease(uint8,uint64,uint16,bytes32,bytes32,bytes32,address,uint32,uint64)",
                ["w"] * 9,
                5,
                int.from_bytes(b[32:64], "big"),
                int.from_bytes(b[64:96], "big"),
                E.keccak256(code),
                E.keccak256(args),
                uid,
                fac,
                gen,
                until,
            ),
            "approveTokenRelease(kind 5) after the guard passed",
        )
        APPROVAL["rc"] = rc
        blk = int(rc["blockNumber"], 16)
        E.check(
            APPROVAL.get("registered", 1 << 64) < blk,
            f"the registration (block {APPROVAL.get('registered')}) mined before the approval (block {blk})",
        )
    return _send1(self, to, data, what, gas)


E.Sender.send = _send

# ------------------------------------------------------------------ test 13 and the value path (e2e.py's section 7)


def mock(sd, name, sym, dec):
    j = json.load(open(os.path.join(P.EVM, E.OUT_DIR, "Mocks.sol", "MockERC20.json")))
    code = bytes.fromhex(j["bytecode"]["object"][2:]) + E.encs(["b", "b", "w"], [name.encode(), sym.encode(), dec])
    return sd.send(None, code, f"deploy {sym} (MockERC20, {dec} decimals)")["contractAddress"]


def alone(sd, to, data, what, gas=None):
    """`data` alone in a block of its own; (receipt, block)."""
    E.wait_block(int(E.rpc("eth_blockNumber"), 16) + 1)
    rc = sd.send(to, data, what, gas)
    b = E.rpc("eth_getBlockByNumber", [rc["blockNumber"], False])
    E.check(b["transactions"] == [rc["transactionHash"]], f"{what}: alone in its block")
    return rc, b


def create_wraps(sd, fac, u, what):
    return alone(sd, fac, E.cd("createPublicWraps(address,uint8)", ["w", "w"], u, PQZ_KIND), what, ONE_CREATION)


def six(fac, u):
    return [addr(w) for w in word(fac, "publicWraps(address)", ["w"], u)]


def test13(sd, fac, reg):
    E.log("\n## test 13 (kind 5): the reference creation over the release keys")
    ref = mock(sd, "USD", "USDC", 0)
    data = E.cd("createPublicWraps(address,uint8)", ["w", "w"], ref, PQZ_KIND)
    rc, b = create_wraps(sd, fac, ref, "createPublicWraps(USDC, PQZ): test 13's reference")
    s = six(fac, ref)
    E.check(int(s[3], 16) != 0 and int(s[4], 16) == 0 and int(s[5], 16) == 0, f"one place (d = 0): {s[3]}")
    # The node's trace counts a frame's state gas in its gasUsed (ragequitfit's `split` reads the top frame as the
    # standard term alone, so it cannot split this receipt): the receipt is the intrinsic gas plus the top frame's whole
    # gas when no refund nets it, and the block's gas is max(regular, state) of the transaction alone in it (EIP-8037).
    tr = E.rpc("trace_transaction", [rc["transactionHash"]])
    top, total, blk = top_of(tr, data), int(rc["gasUsed"], 16), int(b["gasUsed"], 16)
    intrinsic = 15_000 + data_gas(data)
    E.check(total == intrinsic + top, f"no refund: receipt {total:,} = intrinsic {intrinsic:,} + top frame {top:,}")
    state = total - blk
    E.check(0 <= state <= blk, f"block {blk:,} = the larger part; the other (state) {state:,}")
    pin = num(s[3], "publicWrapGas()")
    measured = top  # the frame's regular + state, as test 13's lastFrameGas in forge (no intrinsic gas)
    ok = measured * 5 <= pin * 4
    E.check(
        ok,
        f"test 13: measured {measured:,} (frame regular {blk - intrinsic:,} + state {state:,}) x 1.25 = "
        f"{measured * 5 / 4:,.1f} <= publicWrapGas() {pin:,}" + ("" if ok else " STOP: above the pin, not moved"),
    )
    E.log(f"      the transaction's whole gas {total:,} (x 1.25 = {total * 5 / 4:,.1f})")


def stranger_rescue(sd, pw, und):
    """PW-B6-1: anyone may call `rescue` on a public wrap; with the pool holding value it moves nothing."""
    s = E.Sender(STRANGER)
    if int(E.rpc("eth_getBalance", [s.addr, "latest"]), 16) < 10**17:
        h = head()
        # a new account: EIP-8037 charges its state gas beside the 21,000, so the limit is the estimate's
        tx = {"from": sd.addr, "to": s.addr, "value": hex(10**18)}
        gas = int(E.rpc("eth_estimateGas", [tx]), 16) * 2
        raw = E.legacy_tx(sd.key, sd.nonce, 2 * int(h["baseFeePerGas"], 16) + 10**9, gas, s.addr, 10**18, b"", E.CTX[0])
        sd.nonce += 1
        hx = E.rpc("eth_sendRawTransaction", ["0x" + raw.hex()])
        t0 = time.time()
        while not (r := E.rpc("eth_getTransactionReceipt", [hx])):
            if time.time() - t0 > 300:
                raise RuntimeError(f"no receipt for {hx}")
            time.sleep(1)
        if r["status"] != "0x1":
            raise RuntimeError(f"the stranger's funding {hx} failed")
        E.log(f"      the stranger {s.addr} (a fresh EOA) funded 1 ETH: {hx}")
    to = addr(word(pw, "rescueTo()")[0])
    bal = lambda a: num(und, "balanceOf(address)", ["w"], a)  # noqa: E731
    before = (bal(pw), bal(to))
    s.send(pw, E.cd("rescue(address)", ["w"], und), "a stranger's rescue(U)")
    after = (bal(pw), bal(to))
    if not E.check(after == before, f"a stranger's rescue(U) moved 0 (wrap holds {before[0]:,}, rescueTo {to})"):
        E.check(False, f"PW-B6-1: the stranger's rescue moved value ({before} -> {after})")
        raise SystemExit("PW-B6-1: the stranger's rescue moved value")


class Rows(P.Rows):
    """The stage's rows of the public wrap, the stranger's rescue between the deposit and the withdraw."""

    und = None

    def e_mtxPoolWithdraw(self, r):
        stranger_rescue(self.sd, self.t, self.und)
        bob = r["args"]["recipient"]
        before = num(self.t, "balanceOfUA(bytes32)", ["w"], bob)
        super().e_mtxPoolWithdraw(r)
        got = num(self.t, "balanceOfUA(bytes32)", ["w"], bob) - before
        want = int(r["args"]["amount"]) + int(r["args"].get("fee", 0))
        E.check(got == want, f"pool withdraw: the recipient's UA ledger +{got:,} (amount + fee {want:,})")


def decrypt(C, u):
    """`u`'s whole balance on `C.tok` from the views (acc + pending), its own key."""
    st = C.state(u)
    T = E.dec_bytes(E.call(C.tok, E.cd("pqzAcc(bytes32,uint64)", ["w", "w"], u.ua, 0)))
    for i in range(st["rolled"], st["pendingCount"]):
        T = K.ct_add(
            T, E.dec_bytes(E.call(C.tok, E.cd("pqzPendingCt(bytes32,uint64,uint64)", ["w", "w", "w"], u.ua, 0, i)))
        )
    return E.bal(u.s, T)


def value_path(pq, sd, reg, fac, U):
    E.log("\n## the value path on the d = 2 public wrap (review E-2, PW-B6-1)")
    me = sd.addr
    und = mock(sd, "E2E USD", "eUSD", 6)
    sd.send(und, E.cd("mint(address,uint256)", ["w", "w"], me, K_UNITS * RATE), "eUSD mint")
    create_wraps(sd, fac, und, "createPublicWraps(eUSD, PQZ): d = 0")
    create_wraps(sd, fac, und, "createPublicWraps(eUSD, PQZ): d = 2")
    s = six(fac, und)
    pw = s[4]
    E.check(int(s[3], 16) != 0 and int(pw, 16) != 0 and int(s[5], 16) == 0, f"d = 0 {s[3]}, d = 2 {pw}, no d = 6 yet")
    E.check(P.TOK.view(pw, "poolOn"), "the d = 2 public wrap: poolOn() true")
    lg = word(pw, "legOf(address)", ["w"], und)
    E.check([int.from_bytes(x, "big") for x in lg[:3]] == [1, RATE, 0], "legOf: rate 1 : 10^4, reserve 0")
    sd.send(und, E.cd("approve(address,uint256)", ["w", "w"], pw, K_UNITS * RATE), "eUSD approve")
    sd.send(pw, E.cd("wrap(address,uint256)", ["w", "w"], und, K_UNITS * RATE), f"wrap {K_UNITS * RATE:,}")
    reserve = int.from_bytes(word(pw, "legOf(address)", ["w"], und)[2], "big")
    E.check(
        num(pw, "balanceOf(address)", ["w"], me) == K_UNITS and reserve == K_UNITS * RATE,
        f"wrap: {K_UNITS:,} minted, reserve {reserve:,}",
    )
    alice = U["alice"]
    sd.send(pw, E.cd(E.API["shield"], ["w", "w"], alice.ua, K_UNITS), f"mtxShield({K_UNITS:#x}) to alice")
    P._script(VARIANT, spends=["WITHDRAW"], public=False)
    uas = [(U[n], f"public_wraps_e2e: e2e's {n}") for n in ("alice", "bob", "aud", "carol")]
    fx = P.fixture(reg, [(VARIANT, 5, pw, alice.ua)], uas)
    d, ent = P.stage(fx)
    P.load_errors()
    tk = ent["tokens"][0]
    E.check(tk["spends"] == P.SCRIPT[VARIANT]["named"], f"the stage's spends {tk['spends']}")
    E.log(f"stage: {len(tk['rows'])} rows in {d}")
    Rows.und = und
    by_ua = {"0x" + U[n].ua.hex(): U[n] for n in ("alice", "bob", "aud", "carol")}
    if not Rows(pq, sd, reg, U, d, dict(fx["tokens"][0], **tk), by_ua).run():
        raise SystemExit("the stage's rows did not all pass")
    C = E.Client(pw, VARIANT)
    rest = decrypt(C, alice)
    E.check(rest == P.BAL[pw.lower()], f"alice's balance after the deposit, decrypted: {rest:,} (step 1's rest)")
    pub = num(pw, "balanceOf(address)", ["w"], me)
    E.burn(pq, sd, C, alice, rest, me, f"mtxUnshield {rest:,} to the deployer (pqz_prove op 2)")
    E.check(
        num(pw, "balanceOf(address)", ["w"], me) == pub + rest and decrypt(C, alice) == 0,
        f"unshield: the deployer +{rest:,}, alice 0",
    )
    k = num(pw, "balanceOf(address)", ["w"], me)
    before = num(und, "balanceOf(address)", ["w"], me)
    sd.send(pw, E.cd("unwrap(address,uint256,address,uint256)", ["w"] * 4, und, k, me, k * RATE), f"unwrap {k:,}")
    paid = num(und, "balanceOf(address)", ["w"], me) - before
    E.check(paid == k * RATE, f"unwrap {k:,} paid {paid:,} = k * 10^4 in full")
    held = num(und, "balanceOf(address)", ["w"], pw)
    reserve = int.from_bytes(word(pw, "legOf(address)", ["w"], und)[2], "big")
    supply = num(pw, "totalSupply()")
    E.check(
        held == reserve == supply * RATE,
        f"after: the wrap holds {held:,} = reserve {reserve:,} = supply {supply:,} x 10^4 (the pool's notes, the recipient's ledger)",
    )


def flow(pq, sd, reg, create, U, aud, DEC, sk, tusd):
    P.TOK = P.Abi(("NormalPqzToken",), ("IPqzPool", "IPqzPool"))
    fac = P.FAC[0] or next(v for k, v in P.DEP[-1].addr.items() if k.startswith("OpenFactory"))
    for n in ("alice", "bob", "aud", "carol"):
        U[n].mlpk = pq.ml_pk(65, U[n].seed)
    if os.environ.get("PW_SKIP_TEST13") != "1":
        test13(sd, fac, reg)
    value_path(pq, sd, reg, fac, U)


def reuse(spec):
    """A rerun on an earlier run's deploy on this chain (`--reuse <registry>,<factory>`): e2e's PQZ holders rebuilt from
    their test seeds (as script/onchain/pqzpool.py's `on_deploy`), then test 13 and the value path."""
    reg, P.FAC[0] = spec.split(",")
    E.set_ctx(int(E.rpc("eth_chainId"), 16), E.rpc("eth_getBlockByNumber", ["0x0", False])["hash"])
    P.require_release(P.FAC[0])
    E.REG[0] = reg
    sk = lambda tag: E.kc("p6g-e2e-7622/", tag)  # noqa: E731
    pq, U = E.PQ(), {}
    for n in ("alice", "bob", "aud", "carol"):
        pk, s_, e_, _ = K.keygen(sk("pqz-" + n))
        mlpk = pq.ml_pk(65, sk("ml-" + n))
        ua = word(reg, "uaOf(uint16,bytes)", ["w", "b"], E.MLDSA65, mlpk)[0]
        U[n] = E.UA(name=n, kind=E.MLDSA65, seed=sk("ml-" + n), pk=pk, s=s_, e=e_, ua=ua)
    sd = E.Sender(1)
    E.VERIFIER[0] = sd
    flow(pq, sd, reg, None, U, None, None, sk, None)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--reuse", help="<registry>,<factory> of an earlier run on this chain: no deploy, no publish rows")
    a = ap.parse_args()
    E.RPC = a.rpc
    E.PROOF_PATH_ONLY = True
    E.proof_path = flow
    POOL_AT[0] = int(os.environ.get("PW_POOL_AT") or 0)
    try:
        if a.reuse:
            reuse(a.reuse)
        else:
            E.run(1, 2, 3)
    except SystemExit as e:
        if e.code:
            E.check(False, f"stopped: {e.code}")
    except Exception as e:  # noqa: BLE001
        E.check(False, f"aborted: {type(e).__name__}: {e}\n{traceback.format_exc()}")
    finally:
        os.makedirs(os.path.dirname(os.path.abspath(a.log)), exist_ok=True)
        with open(a.log, "w") as f:
            f.write("\n".join(E.LOG) + f"\n\nresult: {len(E.FAILS)} failure(s)\n")
        E.log(f"result: {len(E.FAILS)} failure(s)")
    sys.exit(1 if E.FAILS else 0)


if __name__ == "__main__":
    main()
