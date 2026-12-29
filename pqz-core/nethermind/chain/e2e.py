#!/usr/bin/env python3
"""P6f Tasks 7-8 (pq-zero-knowledge.md §10 steps 1-2, 5): probes and end-to-end transactions against a PQZ chain, through
one JSON-RPC endpoint (the follower behind nginx on the copy; 127.0.0.1:8545 on the SCaaS testnet in Task 10). Python stdlib
(run with python3 -I) with eth.py (keccak, legacy EIP-155 signing); forge artifacts from
smartcontracts/evm/out. Requests are paced (the proxy allows 10 r/s, burst 20) and retried on 429.
Since plan 5h Task 8d part 1 this targets the next image (32-bit addresses, PQZ_SET's self-test hash / MAX_INPUT /
corpus, default n2304-kmax4096), the SCaaS testnet's image 2.2.0-pqz5 since 2026-10-26; for an older image run the script of its commit (RUNBOOK.md).

  e2e.py before  --engine E                 the three addresses empty (code, balance, nonce; eth_call answers nothing)
  e2e.py probe   --engine E [--genesis-hash H]   step 2: chain id, genesis hash, OP_SELFTEST, every vector 1 / 0,
                                            gas = formula for every row (valid = invalid), misses, ML-DSA both levels
  e2e.py stock   --engine E                 the stock image after T: the probe must FAIL (G2 demonstration)
  e2e.py e2e     --engine E --key K [--no-ua]  transactions: probe contract, check() per row, direct > 128 KiB
                                            inputs, MldsaVerifier at both levels (not with --no-ua: the live SCaaS testnet)
  e2e.py burst   [--clients 4 --calls 50]   step 5: eth_call spam at PQZ (the largest honest input a transaction can
                                            carry); counts 200 / 429; block interval
  e2e.py fill    --engine E --key K [--n 8] the largest honest inputs a transaction can carry (PQZH transfers before
                                            Amsterdam), sent straight to PQZ, to fill a block
  e2e.py head                               number, hash, gasLimit, timestamp of the head
  e2e.py codesize --key K [--sizes … --gas N --record R]  code size rows (cmd_codesize)
  e2e.py selftest                           no chain: codesize's wait condition (gas_fits)
  e2e.py codedump --record R                blocks 1..head as RLP to <R>.rlp
  e2e.py codeverify --record R              on a node that imported <R>.rlp: head hash, code sizes, the jump's call
  e2e.py pqkinds --deploy J --key K         the five PQ verify kinds of a deploy: resolution by name, path, register and
                                            requireAuthorized; verify.json's ua / typed rows on each Falcon wrapper

Common: --rpc URL (default http://127.0.0.1:18545); --schedule N: the engine file's schedule in force (default the
last; path A before T: 0). A row the schedule lacks (op 7 before its schedule) is expected as a miss: …00 at the
smallest row. op 7 rows are keyed by (op, id, stmtLen, M, auditorOn) (P6-ANON S8, plan D19); the probe also replays
the op 7 rows of negative.json. Exit 0 iff every check passed."""

import argparse
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from eth import address, keccak256, legacy_tx  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "../../.."))
PQZ = "0x000000000000000000000000000000005caa0f01"
ML44 = "0x000000000000000000000000000000005caa0012"
ML65 = "0x000000000000000000000000000000005caa0013"
PROBE_AT = "0x00000000000000000000000000000000000f6f01"  # eth_call state override: the probe without a deployment
# the node library's parameter set (PQZ_SET, default n2304-kmax4096 = pqz-ffi's default; plan 5h Task 8d): its
# OP_SELFTEST hash and input limit (pqz_max_input () = set.json max_input)
PQZ_SET = os.environ.get("PQZ_SET", "n2304-kmax4096")
SELFTEST = json.load(
    open(
        os.path.join(
            ROOT, "smartcontracts/vectors/pqz", "" if PQZ_SET == "n2048-kmax1024" else PQZ_SET, "selftest.json"
        )
    )
)["hash"]
MAX_INPUT = json.load(open(os.path.join(ROOT, "pqz-core/params/sets", PQZ_SET, "set.json")))["max_input"]
CHAIN_ID = 22779
PK44, SIG44, PK65, SIG65 = 1312, 2420, 1952, 3309
FAILS = []
RPC = "http://127.0.0.1:18545"
OUT = "out"  # smartcontracts/evm's forge out directory (artifact(); the live fork gate's probe)
_last = [0.0]
_lock = threading.Lock()


def log(s):
    print(s, flush=True)


def check(ok, what):
    log(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        FAILS.append(what)
    return ok


def rpc(method, params=(), pace=0.11, url=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode()
    for attempt in range(200):
        with _lock:
            wait = _last[0] + pace - time.time()
            if wait > 0:
                time.sleep(wait)
            _last[0] = time.time()
        try:
            req = urllib.request.Request(url or RPC, body, {"content-type": "application/json"})
            r = json.load(urllib.request.urlopen(req, timeout=180))
        except urllib.error.HTTPError as e:
            if e.code == 429:
                time.sleep(0.5)
                continue
            raise
        if "error" in r:
            raise RuntimeError(f"{method}: {r['error']}")
        return r["result"]
    raise RuntimeError(f"{method}: still 429")


def keccak(hexdata):
    return keccak256(bytes.fromhex(hexdata.removeprefix("0x"))).hex()


def selector(sig):
    return keccak256(sig.encode()).hex()[:8]


def artifact(path, name):
    j = json.load(open(os.path.join(ROOT, "smartcontracts/evm/out", path, name + ".json")))
    return j["bytecode"]["object"].removeprefix("0x"), j["deployedBytecode"]["object"].removeprefix("0x")


def w(n):
    return format(n, "064x")


def abi_bytes(b):
    return w(len(b)) + b.hex() + "00" * (-len(b) % 32)


def enc_addr_bytes(addr, data):
    """abi.encode(address, bytes)"""
    return w(int(addr, 16)) + w(64) + abi_bytes(data)


CORPUS = os.path.join(ROOT, "pqz-core/nethermind/bin/corpus.jsonl")  # --corpus


def corpus():
    with open(CORPUS) as f:
        return [json.loads(l) for l in f]


SCHEDULE = -1  # --schedule


def small_word(b):
    return b[31] if not any(b[:31]) else -1


class Schedule:
    def __init__(self, path):
        s = json.load(open(path))["schedules"][SCHEDULE]
        self.rows = {
            (r["op"], r["id"].lower().removeprefix("0x"), r["stmtLen"], r.get("legs", 0), r.get("auditorOn", 0)): r[
                "gas"
            ]
            for r in s["pqz"]
        }
        self.min = min(self.rows.values())
        self.selftest = s["selftestGas"]
        self.m44, self.m65 = s["mldsa44Gas"], s["mldsa65Gas"]

    def row(self, b):
        if len(b) < 69:
            return None
        legs = aud = 0
        if b[0] == 7:  # header words 320 / 448, read without validation (as the plugin)
            if len(b) < 5 + 480:
                return None
            legs, aud = small_word(b[5 + 320 : 5 + 352]), small_word(b[5 + 448 : 5 + 480])
        return self.rows.get((b[0], b[37:69].hex(), int.from_bytes(b[1:5], "big"), legs, aud))

    def gas(self, b):
        if b and b[0] == 6:
            return self.selftest
        g = self.row(b)
        return (self.min if g is None else g) + 3 * ((len(b) + 31) // 32)


def ml_gas(b, pk, sig, price):
    return price + 6 * ((max(0, len(b) - pk - sig) + 31) // 32)


def ml_rows():
    """(level, input, valid): EIP-8355 cases, the ACVP external cases (valid only with the empty context), the UA
    pq_signatures ML-DSA rows (pk ‖ sig ‖ pq_msg)."""
    ext = json.load(open(os.path.join(ROOT, "smartcontracts/vectors/ua/pq_external.json")))
    rows = []
    v = lambda x: x if isinstance(x, bool) else x == "True"
    for c in ext["eip8355"]["cases"]:
        b = bytes.fromhex(c["input"][2:])
        lv = [44, 65] if "pk" not in c else [44 if len(c["pk"]) // 2 - 1 == PK44 else 65]
        rows += [(l, b, v(c["valid"]), "eip8355 " + c["name"][:40]) for l in lv]
    for c in ext["acvp_mldsa"]["cases"]:
        if c["iface"] != "external":
            continue
        pk, mp = bytes.fromhex(c["pk"][2:]), bytes.fromhex(c["mprime"][2:])
        rows.append(
            (
                44 if len(pk) == PK44 else 65,
                pk + bytes.fromhex(c["sig"][2:]) + mp[2 + mp[1] :],
                mp[1] == 0 and v(c["valid"]),
                f"acvp {c['set']} tc {c['tc']}",
            )
        )
    for lvl, b, ok, name in ua_rows():
        rows.append((lvl, b, ok, name))
    return rows


def ua_rows():
    d = json.load(open(os.path.join(ROOT, "smartcontracts/vectors/ua/pq_signatures.json")))
    out = []
    for k in d["kinds"] + d["extraKeys"]:
        if k["name"] not in ("mldsa44", "mldsa65"):
            continue
        pk = bytes.fromhex(k["keyData"][2:])
        tag = keccak("0x" + f"scaas.ua.{k['name']}.v1".encode().hex())
        lvl = 44 if k["name"] == "mldsa44" else 65
        for p in ("pop", "popOther"):
            if p in k:
                s = k[p]
                pq = bytes.fromhex(keccak("0x" + tag + s["message"][2:]))
                out.append((lvl, pk + bytes.fromhex(s["sig"][2:]) + pq, True, f"ua {k['name']} {p}"))
    return out


CAP = 2**24
AMS = False  # Amsterdam (Nethermind 2.2.0, 2026-10-21): set in main() from the head (EIP-7928 blockAccessListHash)


def intrinsic(data):
    """(standard, floor) intrinsic gas of a call transaction with calldata `data`. Amsterdam: EIP-2780 base 12,000 +
    3,000 for a cold non-self recipient (EIP-8038), EIP-7976 floor 64 gas per byte; under EIP-8037 a floor (or an
    intrinsic execution) over 2^24 makes the transaction invalid at any gas limit. Before: 21,000, EIP-7623 floor."""
    if AMS:
        return 15_000 + 4 * tokens(data), 15_000 + 64 * len(data)
    return 21_000 + 4 * tokens(data), 21_000 + 10 * tokens(data)


def probe_cd(target, data):
    return selector("call(address,bytes)") + enc_addr_bytes(target, data)


def over_cap(cd_hex):
    """Amsterdam: the calldata floor alone exceeds 2^24, so no transaction (nor eth_call) can carry it."""
    return AMS and intrinsic(bytes.fromhex(cd_hex))[1] > CAP


def first_honest(rows):
    """The first honest input whose probe calldata fits 2^24 (Amsterdam: a PQZH op 1 input of 280+ KB does not, and an
    eth_call carrying it fails before the precompile, so it cannot serve as the base of the miss probes)."""
    return bytes.fromhex(
        next(
            r["input"] for r in rows if r["kind"] == "honest" and not over_cap(probe_cd(PQZ, bytes.fromhex(r["input"])))
        )
    )


def refused(f):
    """f() is refused with the EIP-8037 intrinsic-gas cap error."""
    try:
        f()
    except RuntimeError as e:
        return "exceeded cap" in str(e) or "exceeds cap" in str(e).lower()
    return False


def call_probe(target, data, gas=None):
    """probe.call(target, data) through eth_call with the probe's code at PROBE_AT (state override)."""
    _, deployed = artifact("PqzPrecompileProbe.sol", "PqzPrecompileProbe")
    cd = "0x" + probe_cd(target, data)
    gas = gas or (CAP if AMS else 16_000_000)
    r = rpc(
        "eth_call", [{"to": PROBE_AT, "data": cd, "gas": hex(gas)}, "latest", {PROBE_AT: {"code": "0x" + deployed}}]
    )
    r = r[2:]
    return int(r[0:64], 16), int(r[64:128], 16), int(r[128:192], 16)


def overhead():
    """The probe's constant: gasUsed on the identity precompile (32 bytes: 15 + 3) minus 100 (warm) minus 18."""
    word, used, rlen = call_probe("0x0000000000000000000000000000000000000004", (5).to_bytes(32, "big"))
    assert word == 5 and rlen == 32, (word, rlen)
    return used - 100 - 18


def cmd_head(a):
    b = rpc("eth_getBlockByNumber", ["latest", False])
    log(
        f"head {int(b['number'], 16)} {b['hash']} gasLimit {int(b['gasLimit'], 16)} gasUsed {int(b['gasUsed'], 16)} ts {int(b['timestamp'], 16)}"
    )


def cmd_before(a):
    for addr in (PQZ, ML44, ML65):
        check(rpc("eth_getCode", [addr, "latest"]) == "0x", f"before T: eth_getCode {addr} empty")
        check(int(rpc("eth_getBalance", [addr, "latest"]), 16) == 0, f"before T: balance {addr} 0")
        check(int(rpc("eth_getTransactionCount", [addr, "latest"]), 16) == 0, f"before T: nonce {addr} 0")
        r = rpc("eth_call", [{"to": addr, "data": "0x0600000000"}, "latest"])
        check(r == "0x", f"before T: eth_call {addr} answers nothing ({r[:20]})")
        word, used, rlen = call_probe(addr, bytes.fromhex("0600000000"))
        check(rlen == 0 and word == 0, f"before T: probe.call({addr}) rlen 0 (word {word}, gas {used})")


def cmd_probe(a, expect_fail=False):
    sch = Schedule(a.engine)
    check(int(rpc("eth_chainId"), 16) == CHAIN_ID, f"eth_chainId = {CHAIN_ID:#x}")
    g = rpc("eth_getBlockByNumber", ["0x0", False])["hash"]
    if a.genesis_hash:
        check(g == a.genesis_hash, f"genesis hash {g} = {a.genesis_hash}")
    else:
        log(f"genesis hash {g}")
    st = rpc("eth_call", [{"to": PQZ, "data": "0x0600000000"}, "latest"])
    ok = check(st == "0x" + SELFTEST, f"OP_SELFTEST eth_call = {SELFTEST[:8]}…{SELFTEST[-4:]} (got {st[:12]}…)")
    if expect_fail:
        return
    oh = overhead()
    log(f"probe overhead (identity precompile) = {oh} gas")
    rows = [
        r
        for r in corpus()
        if r["kind"] in ("honest", "flip", "fee0", "selftest")
        or (r["kind"] == "negative" and r["op"] == 7 and r["expect"] == "0")
    ]
    by = {}
    for r in rows:
        b = bytes.fromhex(r["input"])
        if over_cap(probe_cd(PQZ, b)):
            floor = intrinsic(bytes.fromhex(probe_cd(PQZ, b)))[1]
            check(
                refused(lambda: call_probe(PQZ, b)),
                f"PQZ {r['kind']:8} {r['name'][:46]:46} {r['id']}: {len(b):,} B refused (Amsterdam: EIP-7976 floor {floor:,} > 2^24, EIP-8037)",
            )
            continue
        word, used, rlen = call_probe(PQZ, b)
        want = int(r["expect"], 16) if r["kind"] == "selftest" else 0 if sch.row(b) is None else int(r["expect"])
        gas = used - 100 - oh
        check(
            rlen == 32 and word == want and gas == sch.gas(b),
            f"PQZ {r['kind']:8} {r['name'][:46]:46} {r['id']}: word {word if word < 2 else hex(word)[:10]} (want {want if want < 2 else 'hash'}), gas {gas} = formula {sch.gas(b)}",
        )
        # pair a valid input with its flip by the statement (op 7: one form, several shapes)
        by.setdefault((r["id"], r["form"], b[: 5 + max(r["stmt_len"], 0)]), {})[r["kind"]] = gas
    for k, v in sorted(by.items()):
        if "honest" in v and "flip" in v:
            check(
                v["honest"] == v["flip"],
                f"gas valid = invalid {k[:2]} ({len(k[2]) - 5:,} B statement): {v['honest']} / {v['flip']}",
            )

    # eth_estimateGas reaches the precompile too (review nethermind-2.2 §1: Facade / JsonRpc were outside the clone):
    # a direct call to PQZ with the row whose precompile gas stands out most above the calldata floor; an empty account
    # would estimate max(standard intrinsic, floor) only
    def margin(r):
        b = bytes.fromhex(r["input"])
        std, floor = intrinsic(b)
        return std + sch.gas(b) - floor

    est_row = max(
        (
            r
            for r in rows
            if r["kind"] == "honest" and sch.row(bytes.fromhex(r["input"])) is not None and not over_cap(r["input"])
        ),
        key=margin,
    )
    b = bytes.fromhex(est_row["input"])
    std, floor = intrinsic(b)
    want = max(std + sch.gas(b), floor)
    est = int(rpc("eth_estimateGas", [{"to": PQZ, "data": "0x" + b.hex()}, "latest"]), 16)
    check(
        want <= est < want + sch.gas(b) // 2 and est > max(std, floor),
        f"eth_estimateGas direct to PQZ, {est_row['name'][:40]} ({len(b):,} B): {est:,} >= max(standard + row {std + sch.gas(b):,}, "
        f"floor {floor:,}) = {want:,} (+{(est - want) * 100 / want:.1f} %; an empty account would be {max(std, floor):,})",
    )
    h = first_honest(rows)
    for name, b in (
        ("unknown id", h[:40] + bytes([h[40] ^ 1]) + h[41:]),
        ("short (68 B)", h[:68]),
        ("empty", b""),
        ("unknown op 9", bytes([9]) + h[1:]),
    ):
        word, used, rlen = call_probe(PQZ, b)
        check(
            rlen == 32 and word == 0 and used - 100 - oh == sch.gas(b) and sch.row(b) is None,
            f"PQZ miss {name}: …00, gas {used - 100 - oh} = smallest row + length term {sch.gas(b)}",
        )
    over = h + bytes(MAX_INPUT + 1 - len(h))
    if AMS:
        check(
            refused(lambda: call_probe(PQZ, over)),
            "PQZ input of MAX_INPUT + 1: refused before the precompile (Amsterdam floor > 2^24)",
        )
    else:
        word, used, rlen = call_probe(PQZ, over)
        check(
            word == 2**256 - 1 and rlen == 0,
            f"PQZ input of MAX_INPUT + 1: failed call (word {hex(word)[:6]}, rlen {rlen})",
        )
    for lvl, b, valid, name in ml_rows():
        addr, pk, sig, price = (ML44, PK44, SIG44, sch.m44) if lvl == 44 else (ML65, PK65, SIG65, sch.m65)
        word, used, rlen = call_probe(addr, b)
        gas = used - 100 - oh
        check(
            rlen == 32 and word == int(valid) and gas == ml_gas(b, pk, sig, price),
            f"MLDSA{lvl} {name[:44]:44}: word {word} (want {int(valid)}), gas {gas} = {ml_gas(b, pk, sig, price)}",
        )
        if valid:
            f = bytearray(b)
            f[pk + 5] ^= 1
            word, used, rlen = call_probe(addr, bytes(f))
            check(
                word == 0 and rlen == 32 and used - 100 - oh == ml_gas(b, pk, sig, price),
                f"MLDSA{lvl} {name[:30]} sig bit flipped: 0, same gas",
            )


def cmd_stock(a):
    """G2: a stock node ignores engine.Pqz; after T every probe answers nothing."""
    st = rpc("eth_call", [{"to": PQZ, "data": "0x0600000000"}, "latest"])
    log(f"stock image after T: OP_SELFTEST eth_call = {st!r}")
    h = first_honest(corpus())
    for addr, b in ((PQZ, bytes.fromhex("0600000000")), (PQZ, h), (ML44, bytes(3800))):
        word, used, rlen = call_probe(addr, b)
        log(f"stock image after T: probe.call({addr}) word {word} rlen {rlen} gas {used}")
        check(rlen == 0, f"stock image: {addr} is an empty account (the probe fails, as it must)")
    check(st != "0x" + SELFTEST, "stock image: OP_SELFTEST does NOT return the hash (probe failure recorded)")


GATED = []  # the RPCs the live fork gate passed on in this run


def fork_gate(addr):
    """KP-23 (spec 2026-12-21-pq-kind-path, plan Task 5): once per RPC, before the first transaction: the probe built into
    smartcontracts/evm/out (this module's artifacts), then the live fork gate (smartcontracts/evm/script/fork_live_gate.py)
    on RPC's chain, from `addr`. A refusal ends the run by name, nothing sent."""
    if RPC in GATED:
        return
    sys.path.insert(0, os.path.join(ROOT, "smartcontracts/evm/script"))
    import fork_live_gate as FG  # noqa: PLC0415  (the gate's one implementation)

    try:
        log(FG.entry([FG.F.http_node(RPC)], addr, OUT))
    except FG.Refused as e:
        raise SystemExit(f"[fork-gate] FAIL {e}") from None
    GATED.append(RPC)


class Sender:
    """Legacy EIP-155 transactions signed here (eth.py): calldata of 300+ KB cannot pass through cast's argv."""

    def __init__(self, key):
        self.key = int(key.removeprefix("0x"), 16)
        self.addr = address(self.key)
        fork_gate(self.addr)
        self.nonce = int(rpc("eth_getTransactionCount", [self.addr, "pending"]), 16)

    def send(self, to, data_hex, gas):
        # gas price max(2·baseFee + 1, 1 gwei) (full blocks raise the base fee by ≥ 1 wei each): once a block passes the EIP-1559 target the base fee is ≥ 1 wei for good (the
        # decrease rounds to 0), and a priority fee of 0 is rejected by the min-gas-price filter (the SCaaS testnet's config key
        # Mining.MinGasPrice is not a Nethermind key; Blocks.MinGasPrice defaults to 1 wei)
        fee = int(rpc("eth_getBlockByNumber", ["latest", False])["baseFeePerGas"], 16)
        raw = legacy_tx(
            self.key,
            self.nonce,
            max(2 * fee + 1, 10**9),
            gas,
            to,
            0,
            bytes.fromhex(data_hex.removeprefix("0x")),
            CHAIN_ID,
        )
        h = rpc("eth_sendRawTransaction", ["0x" + raw.hex()])
        self.nonce += 1
        return h


def receipt(h, timeout=180):
    t = time.time()
    while time.time() - t < timeout:
        r = rpc("eth_getTransactionReceipt", [h], pace=0.3)
        if r:
            return r
        time.sleep(1)
    raise RuntimeError(f"no receipt for {h}")


def tokens(b):
    z = b.count(0)
    return z + 4 * (len(b) - z)


def cmd_e2e(a):
    sch = Schedule(a.engine)
    s = Sender(a.key)
    log(f"sender {s.addr} nonce {s.nonce}")
    code, _ = artifact("PqzPrecompileProbe.sol", "PqzPrecompileProbe")
    r = receipt(
        s.send(None, "0x" + code, 8_000_000 if AMS else 2_000_000)
    )  # Amsterdam: EIP-8037 code deposit 1,530 / byte
    probe = r["contractAddress"]
    check(
        r["status"] == "0x1",
        f"probe deployed at {probe} (block {int(r['blockNumber'], 16)}, gas {int(r['gasUsed'], 16)})",
    )
    topic = "0x" + keccak256(b"Probed(address,bytes32,uint256,uint256,uint256)").hex()
    sel = selector("check(address,bytes)")
    rows = [r for r in corpus() if r["kind"] in ("honest", "flip", "fee0")]
    pending = []
    for row in rows:
        b = bytes.fromhex(row["input"])
        cd = sel + enc_addr_bytes(PQZ, b)
        if over_cap(cd):
            check(
                refused(lambda: s.send(probe, "0x" + cd, CAP)),
                f"tx check() {row['kind']:6} {row['name'][:40]:40} {row['id']}: {len(b):,} B refused by the pool (Amsterdam: floor {intrinsic(bytes.fromhex(cd))[1]:,} > 2^24)",
            )
            continue
        std, floor = intrinsic(bytes.fromhex(cd))
        gl = min(CAP if AMS else 16_000_000, max(floor, std + 40 * len(b)) + sch.gas(b) + 500_000)
        pending.append((row, b, s.send(probe, "0x" + cd, gl)))
    blocks = set()
    for row, b, h in pending:
        rc = receipt(h)
        lg = [l for l in rc["logs"] if l["topics"][0] == topic]
        ok = rc["status"] == "0x1" and len(lg) == 1
        word = int(lg[0]["data"][2 + 64 : 2 + 128], 16) if ok else None
        used = int(lg[0]["data"][2 + 128 : 2 + 192], 16) if ok else None
        blocks.add(int(rc["blockNumber"], 16))
        check(
            ok and word == (0 if sch.row(b) is None else int(row["expect"])),
            f"tx check() {row['kind']:6} {row['name'][:40]:40} {row['id']}: event word {word} (want {row['expect']}), call gas {used}, tx gas {int(rc['gasUsed'], 16)}, block {int(rc['blockNumber'], 16)}",
        )
    log(f"check() transactions in blocks {sorted(blocks)}")
    # direct transactions to PQZ with the largest inputs (> 128 KiB: TxPool.MaxTxSize)
    # (Amsterdam: the largest that still fit the EIP-7976 floor under 2^24, ≤ 261,909 B)
    big = sorted(
        (r for r in corpus() if r["kind"] in ("honest", "fee0") and r["id"] == "pqzh" and not over_cap(r["input"])),
        key=lambda r: -len(r["input"]),
    )[:2]
    for row in big:
        b = bytes.fromhex(row["input"])
        std, floor = intrinsic(b)
        std += sch.gas(b)
        rc = receipt(s.send(PQZ, "0x" + b.hex(), min(CAP, max(std, floor) + 10_000)))
        got = int(rc["gasUsed"], 16)
        check(
            rc["status"] == "0x1" and got == max(std, floor),
            f"direct tx to PQZ, {row['name']} ({len(b):,} B > 131,072): gasUsed {got:,} = max(standard {std:,}, {'EIP-7976' if AMS else 'EIP-7623'} floor {floor:,}), block {int(rc['blockNumber'], 16)}",
        )
    if a.no_ua:
        log("MldsaVerifier skipped (--no-ua: on the SCaaS testnet it is deployed with the registry in P6g, plan R5)")
        return
    # MldsaVerifier(kind, MLDSAxx, valid, flipped, probe gas) on the copy (R5): the probe must pick the precompile; the
    # probe gas is the one of DeployBase's precompile-path cap (200,000 for 44 and 65; fndsa-precompile FP-6, the cap in
    # the address), from smartcontracts/evm/script/pq_probe_gas.py
    sys.path.insert(0, os.path.join(ROOT, "smartcontracts/evm/script"))
    from pq_probe_gas import probe_gas

    vcode, _ = artifact("MlDsa.sol", "MldsaVerifier")
    ua = ua_rows()
    d = json.load(open(os.path.join(ROOT, "smartcontracts/vectors/ua/pq_signatures.json")))
    for kind, addr, lvl, pk, sig in ((0x0130, ML44, 44, PK44, SIG44), (0x0131, ML65, 65, PK65, SIG65)):
        valid = next(b for (l, b, ok, n) in ua if l == lvl and ok)
        bad = bytearray(valid)
        bad[pk + 7] ^= 1
        args = (
            w(kind)
            + w(int(addr, 16))
            + w(160)
            + w(160 + 32 + len(valid) + (-len(valid) % 32))
            + w(probe_gas(kind, 200_000))
            + abi_bytes(valid)
            + abi_bytes(bytes(bad))
        )
        # the deploy's gas is measured, never a fixed figure: under EIP-8037 the code's storage gas alone exceeds a
        # 16,000,000 limit (gate 8 of core L0, 2026-12-04: gasUsed == limit, no code); + 10 % against a state move
        est = int(rpc("eth_estimateGas", [{"from": s.addr, "data": "0x" + vcode + args}, "latest"]), 16)
        limit = int(rpc("eth_getBlockByNumber", ["latest", False])["gasLimit"], 16)
        gas = deploy_gas(est, limit)
        if gas is None:
            check(False, f"MldsaVerifier({kind:#06x}): estimate {est:,} above the block gas limit {limit:,}: not sent")
            continue
        rc = receipt(s.send(None, "0x" + vcode + args, gas))
        v = rc["contractAddress"]
        got = rpc("eth_call", [{"to": v, "data": "0x" + selector("PRECOMPILE()")}, "latest"])
        check(
            rc["status"] == "0x1" and int(got, 16) == int(addr, 16),
            f"MldsaVerifier({kind:#06x}) at {v}: PRECOMPILE() = {addr} (deploy gas {int(rc['gasUsed'], 16):,})",
        )
        k = next(k for k in d["kinds"] if k["name"] == f"mldsa{lvl}")
        for sg in k["sigs"]:
            for flip in (False, True):
                sb = bytearray(bytes.fromhex(sg["sig"][2:]))
                if flip:
                    sb[11] ^= 1
                kd = bytes.fromhex(k["keyData"][2:])
                cd = (
                    "0x"
                    + selector("verify(bytes,bytes32,bytes)")
                    + w(96)
                    + sg["message"][2:]
                    + w(96 + 32 + len(kd) + (-len(kd) % 32))
                    + abi_bytes(kd)
                    + abi_bytes(bytes(sb))
                )
                res = rpc("eth_call", [{"to": v, "data": cd, "gas": hex(10_000_000)}, "latest"])
                gas = int(rpc("eth_estimateGas", [{"to": v, "data": cd}, "latest"]), 16)
                check(
                    int(res, 16) == (0 if flip else 1),
                    f"MldsaVerifier mldsa{lvl}.verify({sg['purpose']}{', sig flipped' if flip else ''}) = {not flip} (estimateGas {gas:,})",
                )


PQ5 = (  # name, kind, pq_signatures.json row, ML-DSA cache parts (PqUA.mldsaParts; Falcon: none)
    ("mldsa44", 0x0130, 0, 1),
    ("mldsa65", 0x0131, 1, 2),
    ("mldsa87", 0x0134, 4, 3),
    ("fndsa512", 0x0132, 2, 0),
    ("fndsa1024", 0x0135, 5, 0),
)


def left_out(dep, name):
    """pq-kind-path KP-3: the deploy's fit rule left the kind out (`<kind>_path` `not installed`); pqkinds skips it, as
    smartcontracts/evm/script/onchain/verifiers.py does (review D-7)."""
    return dep.get(f"{name}_path") == "not installed"


def cmd_pqkinds(a):
    """Pool L2 plan U5 (fndsa-precompile FP-11): the five PQ verify kinds on a deploy (`--deploy`, its JSON): each by its
    named field `<kind>_verifier`, `KIND()` and `PRECOMPILE()` against `<kind>_path`, the registry's `verifierOf`; then a
    `register` (the ML-DSA cache path: every part by `cacheExpandedKey` first) and a `requireAuthorized` as real
    transactions, with pq_signatures.json's keys (one fresh registry per deploy). On the precompile path every `ua` and
    `typed` row of fndsa/verify.json by eth_call on each Falcon wrapper, the answer the row's word (their count logged)."""
    global CHAIN_ID
    import importlib.util

    spec = importlib.util.spec_from_file_location("evm_e2e", os.path.join(ROOT, "smartcontracts/evm/script/pqz/e2e.py"))
    EV = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(EV)
    CHAIN_ID = int(rpc("eth_chainId"), 16)
    dep = json.load(open(a.deploy))
    reg = dep["ua_registry"]
    s = Sender(a.key)
    pj = json.load(open(os.path.join(ROOT, "smartcontracts/vectors/ua/pq_signatures.json")))
    vj = json.load(open(os.path.join(ROOT, "smartcontracts/vectors/fndsa/verify.json")))
    view = lambda to, data: rpc("eth_call", [{"to": to, "data": data, "gas": hex(CAP)}, "latest"])
    word = lambda r: int(r, 16) if r not in ("0x", None) else None

    def tx(data, what):
        # Amsterdam (EIP-8037): the estimate is regular + state gas and may pass 2^24 (the chain caps the regular part);
        # the limit is bounded by the block gas limit read here (as smartcontracts/evm/script/pqz/e2e.py's Sender)
        est = int(rpc("eth_estimateGas", [{"from": s.addr, "to": reg, "data": data}, "latest"]), 16)
        limit = int(rpc("eth_getBlockByNumber", ["latest", False])["gasLimit"], 16)
        rc = receipt(s.send(reg, data, min(limit, est * 3 // 2 + 300_000)))
        return check(rc["status"] == "0x1", f"{what}: gasUsed {int(rc['gasUsed'], 16):,}")

    rows = 0
    for name, kind, row, parts in PQ5:
        if left_out(dep, name):
            log(f"skip  {name}: not installed (cap {dep.get(f'{name}_cap')}, budget {dep.get(f'{name}_budget')})")
            continue
        v = dep.get(f"{name}_verifier")
        if not v:
            check(False, f"{name}: the deploy JSON names no {name}_verifier")
            continue
        path = str(dep.get(f"{name}_path", ""))
        want = int(path.split()[1], 16) if path.startswith("precompile ") else 0
        pc = word(view(v, "0x" + selector("PRECOMPILE()")))
        check(
            word(view(v, "0x" + selector("KIND()"))) == kind and pc == want,
            f"{name} {v}: KIND() {kind:#06x}, PRECOMPILE() {pc:#x} = the deploy's path ({path})",
        )
        got = word(view(reg, "0x" + selector("verifierOf(uint16)") + w(kind)))
        check(got == int(v, 16), f"{name}: registry.verifierOf = {name}_verifier")
        k = pj["kinds"][row]
        pk = bytes.fromhex(k["keyData"][2:])
        if path == "cache":
            for part in range(parts):
                tx(
                    "0x" + EV.cd("cacheExpandedKey(uint16,bytes,uint256)", ["w", "b", "w"], kind, pk, part).hex(),
                    f"{name}: cacheExpandedKey part {part}",
                )
        ua = EV.words(view(reg, "0x" + EV.cd("uaOf(uint16,bytes)", ["w", "b"], kind, pk).hex()))[0]
        none = [b"", bytes(32), [0, b"", bytes(32)], bytes(32), []]  # UAAttrs: no PQZ key, no KEM key
        pop = bytes.fromhex(k["pop"]["sig"][2:])
        tx("0x" + EV.cd(EV.REGISTER, EV.REGISTER_T, kind, pk, none, pop, b"").hex(), f"{name} on {path}: register")
        sg = k["sigs"][0]
        auth = [b"", bytes.fromhex(sg["sig"][2:]), []]
        data = (
            "0x"
            + EV.cd(
                EV.REQ_AUTH,
                EV.REQ_AUTH_T,
                ua,
                bytes.fromhex(sg["purposeTag"][2:]),
                bytes.fromhex(sg["digest"][2:]),
                auth,
            ).hex()
        )
        try:
            view(reg, data)
            ok = True
        except RuntimeError:
            ok = False
        check(ok, f"{name} on {path}: requireAuthorized ({sg['purpose']})")
        if name.startswith("fndsa") and want:
            for r in [r for r in vj["ua"] + vj["typed"] if r["kind"] == name]:
                kd, sig = bytes.fromhex(r["keyData"][2:]), bytes.fromhex(r["sig"][2:])
                cd = EV.cd("verify(bytes,bytes32,bytes)", ["b", "w", "b"], kd, bytes.fromhex(r["msg"][2:]), sig)
                rows += 1
                check(
                    word(view(v, "0x" + cd.hex())) == int(r["expect"]),
                    f"{name} wrapper verify({r['id']}) = {r['expect']}",
                )
    log(f"pqkinds: verify.json ua/typed rows on the Falcon wrappers: {rows}")


def cmd_burst(a):
    """Step 5: `clients` threads × `calls` eth_call to PQZ through the proxy, no pacing: the largest honest input whose
    calldata floor fits 2^24 (Amsterdam refuses a PQZH transfer's 280+ KB at any gas, review nethermind-2.2 M2)."""
    b = max(
        (bytes.fromhex(r["input"]) for r in corpus() if r["kind"] == "honest" and not over_cap(r["input"])), key=len
    )
    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [{"to": PQZ, "data": "0x" + b.hex(), "gas": hex(CAP)}, "latest"],
        }
    ).encode()
    codes = {}
    lk = threading.Lock()
    h0 = rpc("eth_getBlockByNumber", ["latest", False])

    def client():
        for _ in range(a.calls):
            try:
                r = urllib.request.urlopen(
                    urllib.request.Request(RPC, body, {"content-type": "application/json"}), timeout=120
                )
                ok = json.load(r).get("result") == "0x" + "00" * 31 + "01"
                c = "200 …01" if ok else "200 other"
            except urllib.error.HTTPError as e:
                c = str(e.code)
            with lk:
                codes[c] = codes.get(c, 0) + 1

    t0 = time.time()
    ts = [threading.Thread(target=client) for _ in range(a.clients)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    dt = time.time() - t0
    time.sleep(12)
    h1 = rpc("eth_getBlockByNumber", ["latest", False])
    n0, n1 = int(h0["number"], 16), int(h1["number"], 16)
    stamps = [int(rpc("eth_getBlockByNumber", [hex(n), False])["timestamp"], 16) for n in range(n0, n1 + 1)]
    gaps = [y - x for x, y in zip(stamps, stamps[1:])]
    log(f"burst: {a.clients} clients × {a.calls} eth_call ({len(b):,} B input) in {dt:.1f} s: {codes}")
    log(f"blocks {n0}..{n1} during and after the burst: intervals {gaps}")
    check(codes.get("429", 0) > 0, "burst: requests beyond the limit get 429")
    check(codes.get("200 other", 0) == 0, "burst: every answered call = …01")
    check(all(4 <= g <= 6 for g in gaps), "burst: signer block interval 5 s ± 1 s")


def jump_code(n):
    """n bytes of runtime: PUSH3 to a JUMPDEST past 0xFFFF, which returns 42; zero (STOP) bytes around it."""
    dest = 0x10010
    head = bytes([0x62]) + dest.to_bytes(3, "big") + bytes([0x56])
    tail = bytes.fromhex("5b602a60005260206000f3")
    return head + bytes(dest - len(head)) + tail + bytes(n - dest - len(tail))


def gas_fits(limit, gas):
    """A transaction is included only if its tx.gas is at most the block gas limit (EIP-8037: regular + state); the exact
    limit fits (a 200 M block takes tx.gas 200,000,000)."""
    return limit >= gas


def deploy_gas(est, limit):
    """tx.gas of a deploy from its estimate: + 10 % against a state move, capped at the block gas limit (cx B-5: the margin
    never turns a fitting estimate into a transaction no block includes); None when the estimate itself is above it."""
    return None if est > limit else min(est + est // 10, limit)


def cmd_selftest(_a):
    """No chain: the rows of codesize's wait condition and of the deploy's tx.gas."""
    for limit, gas, want in (
        (200_000_000, 199_900_000, True),
        (200_000_000, 200_000_000, True),
        (199_999_999, 200_000_000, False),
        (110_000_000, 110_000_000, True),
    ):
        check(gas_fits(limit, gas) == want, f"gas_fits(gasLimit {limit:,}, tx.gas {gas:,}) = {want}")
    for est, limit, want in (
        (10_000_000, 20_000_000, 11_000_000),
        (19_000_000, 20_000_000, 20_000_000),
        (19_999_999, 20_000_000, 20_000_000),
        (20_000_000, 20_000_000, 20_000_000),
        (20_000_001, 20_000_000, None),
    ):
        check(deploy_gas(est, limit) == want, f"deploy_gas(estimate {est:,}, gasLimit {limit:,}) = {want}")


def cmd_codesize(a):
    """64 KiB code (EIP-7954 under Amsterdam; maxCodeSize 0x10000 before): a create transaction whose initcode returns
    65,536 zero bytes deploys, 65,537 fails (status 0). Under EIP-8037 the code deposit is state gas (1,530 per byte,
    ≈ 100.3 M for 64 KiB) and the block reserves tx.gas in its state dimension, so tx.gas must fit the block gas limit
    (gas_fits: equal counts): this command waits for the ramp (TargetBlockGasLimit, 1/1024 per block).

    --sizes n:kind,… (default 65536:ok,65537:fail), --gas tx.gas of every row. Kinds: ok deploys n zero bytes; fail
    status 0; jump deploys n real bytes and eth_call answers 42 (jump_code); out is not included; any reports n zero
    bytes; init is n bytes of init code returning one byte, reported. out and init may be refused by the pool. --record
    appends each deployed row, for codedump and codeverify."""
    s = Sender(a.key)
    gas = a.gas
    rows = [(int(n), k) for n, k in (r.split(":") for r in a.sizes.split(","))]
    while all(k not in ("out", "any") for _, k in rows):
        b = rpc("eth_getBlockByNumber", ["latest", False])
        if gas_fits(int(b["gasLimit"], 16), gas):
            break
        log(f"waiting: block {int(b['number'], 16)} gasLimit {int(b['gasLimit'], 16):,} < {gas:,}")
        time.sleep(300)
    for n, kind in rows:
        may_miss = kind in ("out", "init")
        what = f"{kind} {n:,} B, tx.gas {gas:,}"
        if kind == "init":
            init = bytes.fromhex("60016000f3") + bytes(n - 5)
        elif kind == "jump":  # PUSH3 n, DUP1, PUSH1 13, PUSH1 0, CODECOPY, PUSH1 0, RETURN, then the code
            init = bytes([0x62]) + n.to_bytes(3, "big") + bytes.fromhex("80600d6000396000f3") + jump_code(n)
        else:
            init = bytes([0x62]) + n.to_bytes(3, "big") + bytes([0x60, 0x00, 0xF3])  # RETURN(0, n): n zero bytes
        try:
            rc = receipt(s.send(None, "0x" + init.hex(), gas), 40 if may_miss else 180)
        except RuntimeError as e:
            check(may_miss, f"{what}: not included: {e}")
            continue
        addr = rc.get("contractAddress")
        size = (len(rpc("eth_getCode", [addr, "latest"])) - 2) // 2 if addr else 0
        st = int(rc["status"], 16)
        answer = int(rpc("eth_call", [{"to": addr}, "latest"]) or "0x0", 16) if kind == "jump" and st else None
        why = ""
        if not st:  # the receipt says only status 0; the same create by eth_call names the error
            try:
                why = f", eth_call {rpc('eth_call', [{'data': '0x' + init.hex(), 'gas': hex(gas)}, 'latest'])[:20]}"
            except RuntimeError as e:
                why = f", eth_call refuses: {e}"
        good = {
            "ok": st == 1 and size == n,
            "jump": st == 1 and size == n and answer == 42,
            "fail": st == 0 and size == 0,
            "out": False,
        }.get(kind, True)
        check(
            good,
            f"{what}: status {rc['status']}, eth_getCode {size:,} B, gasUsed {int(rc['gasUsed'], 16):,}, "
            f"block {int(rc['blockNumber'], 16)}" + (f", eth_call {answer}" if answer is not None else "") + why,
        )
        if a.record and st:
            with open(a.record, "a") as f:
                f.write(json.dumps({"addr": addr, "size": size, "jump": kind == "jump"}) + "\n")


def cmd_codedump(a):
    """Blocks 1..head as RLP to <record>.rlp, for a second node to import on its own; the head goes into the record."""
    head = int(rpc("eth_blockNumber"), 16)
    with open(a.record + ".rlp", "wb") as f:
        for i in range(1, head + 1):
            f.write(bytes.fromhex(rpc("debug_getRawBlock", [hex(i)]).removeprefix("0x")))
    with open(a.record, "a") as f:
        f.write(json.dumps({"head": head, "hash": rpc("eth_getBlockByNumber", [hex(head), False])["hash"]}) + "\n")
    log(f"dumped blocks 1..{head}")


def cmd_codeverify(a):
    """On the importing node: the record's head with its hash, then every deployed row's code size and the jump's call."""
    rows = [json.loads(line) for line in open(a.record)]
    head, t = rows[-1], time.time()
    while int(rpc("eth_blockNumber"), 16) < head["head"] and time.time() - t < 180:
        time.sleep(2)
    got = rpc("eth_getBlockByNumber", [hex(head["head"]), False])
    check(bool(got) and got["hash"] == head["hash"], f"block {head['head']} imported, hash {got and got['hash']}")
    for r in rows[:-1] if got else ():
        size = (len(rpc("eth_getCode", [r["addr"], "latest"])) - 2) // 2
        ans = int(rpc("eth_call", [{"to": r["addr"]}, "latest"]) or "0x0", 16) if r["jump"] else None
        check(
            size == r["size"] and ans in (None, 42),
            f"import: {r['addr']} eth_getCode {size:,} B" + (f", eth_call {ans}" if r["jump"] else ""),
        )


def cmd_fill(a):
    sch = Schedule(a.engine)
    s = Sender(a.key)
    # review nethermind-2.2 M2: under Amsterdam the PQZH op 1 inputs are over the calldata floor's 2^24, and tx.gas
    # follows intrinsic() (EIP-2780 base, EIP-7976 floor), not 21,000 and the EIP-7623 floor
    rows = sorted(
        (
            r
            for r in corpus()
            if r["kind"] in ("honest", "fee0")
            and not over_cap(r["input"])
            and (AMS or (r["id"] == "pqzh" and r["op"] == 1))
        ),
        key=lambda r: -len(r["input"]),
    )
    hs = []
    for i in range(a.n):
        b = bytes.fromhex(rows[i % len(rows)]["input"])
        std, floor = intrinsic(b)
        hs.append((s.send(PQZ, "0x" + b.hex(), max(std + sch.gas(b), floor) + 10_000), len(b)))
    blocks = {}
    for h, n in hs:
        rc = receipt(h)
        check(rc["status"] == "0x1", f"fill tx {h[:12]} {n:,} B ok in block {int(rc['blockNumber'], 16)}")
        blocks.setdefault(int(rc["blockNumber"], 16), []).append(n)
    for bn, ns in sorted(blocks.items()):
        blk = rpc("eth_getBlockByNumber", [hex(bn), False])
        log(
            f"block {bn}: {len(ns)} PQZ transfers, calldata {sum(ns):,} B, gasUsed {int(blk['gasUsed'], 16):,} / gasLimit {int(blk['gasLimit'], 16):,}, size {int(blk['size'], 16):,} B"
        )


def main():
    global RPC, SCHEDULE, CORPUS
    p = argparse.ArgumentParser()
    p.add_argument("cmd")
    p.add_argument("--rpc", default=RPC)
    p.add_argument("--engine")
    p.add_argument("--genesis-hash")
    p.add_argument("--key")
    p.add_argument("--clients", type=int, default=4)
    p.add_argument("--calls", type=int, default=50)
    p.add_argument("--n", type=int, default=8)
    p.add_argument("--no-ua", action="store_true")
    p.add_argument("--deploy", help="pqkinds: the deploy JSON")
    p.add_argument("--sizes", default="65536:ok,65537:fail", help="codesize rows, n:kind,… (cmd_codesize)")
    p.add_argument("--gas", type=int, default=110_000_000, help="codesize: tx.gas of every row")
    p.add_argument("--record", help="codesize, codedump, codeverify: the rows file")
    p.add_argument("--schedule", type=int, default=-1)
    p.add_argument("--corpus", default=CORPUS, help="corpus.jsonl (default bin/corpus.jsonl)")
    a = p.parse_args()
    RPC, SCHEDULE, CORPUS = a.rpc, a.schedule, a.corpus
    if a.cmd == "selftest":  # no RPC
        cmd_selftest(a)
        log(f"selftest: {'FAILED ' + str(len(FAILS)) if FAILS else 'all checks passed'}")
        sys.exit(1 if FAILS else 0)
    global AMS
    AMS = "blockAccessListHash" in rpc("eth_getBlockByNumber", ["latest", False])
    log(f"head rules: {'Amsterdam (EIP-7928 header field present)' if AMS else 'before Amsterdam'}")
    {
        "head": cmd_head,
        "before": cmd_before,
        "probe": cmd_probe,
        "stock": cmd_stock,
        "e2e": cmd_e2e,
        "burst": cmd_burst,
        "fill": cmd_fill,
        "codesize": cmd_codesize,
        "codedump": cmd_codedump,
        "codeverify": cmd_codeverify,
        "pqkinds": cmd_pqkinds,
    }[a.cmd](a)
    log(f"{a.cmd}: {'FAILED ' + str(len(FAILS)) if FAILS else 'all checks passed'}")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
