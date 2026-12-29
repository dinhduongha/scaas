#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""T66b Step 5b, group `verifiers`: every UA verifier of the Step 5 deploy asked by eth_call on the node with the
cross-language vectors (smartcontracts/vectors/ua/signatures.json `derived`, pq_signatures.json `kinds`): `verifyPop`
over the PoP and `verify` over the first signature must answer true, and the same with the message flipped must answer
false (a negative). The verifier addresses come from the target's base book (basebook.py, its own deploy); the ML-DSA ones
(round 3zh, owner 2026-11-15, MD-8) from the deploy JSON's `mldsa44/65/87_verifier` (DEPLOY_JSON; a pre-3zh book: the base
book's first two MldsaVerifiers), asked through the path the registry uses on that deploy: on a precompile (`PRECOMPILE()` != 0)
`verifyPop` / `verify` on the FIPS 204 key; without one `verifyCached` on the parts the verifier derives (`expandedKeyPart`,
one eth_call each) placed as code `0x00 ‖ part` by the eth_call's state override, never the uncached FIPS-key verify (over
EIP-7825's 2^24 for 65 / 87, Nethermind's eth_call cap). The five PQ verify kinds (fndsa-precompile FP-11) are resolved by
their named deploy field (`<kind>_verifier`), never by position in the book; each one's `KIND()` and `PRECOMPILE()` must equal
the deploy JSON (`<kind>_path`: `precompile <address>`, else 0), a difference refused by name; it is asked on the path the
deploy chose, and a kind on Solidity or the cache prints its precompile side as a named skip (anvil; a chain spec with one
Falcon key: the other kind's positive is a software positive). Reads take the node list (ARCH-POS-0015): each call fails over
to the next node. Records: runs/…-step5b/records-<net>-verifiers.jsonl, book deployments/onchain-<net>-verifiers.json.
  python3 -I script/onchain/verifiers.py <net> <rpc>[,<rpc>…]
  python3 -I script/onchain/verifiers.py --self-check      (no chain: the resolution and path checks over fixtures)
MuSig2 / FROST have no row in these vectors (their keys are aggregates): not asked here. `bls12381-multi` (0x0121): the
deploy's BlsMultiBls12381Verifier over every row of vectors/ua/groups.json `blsMulti` (`verify`, `verifyMinimal`,
`verifyPop` as each row's column; a false column is a negative).
zether-pool L2 Task 36: the pool verifier set of the deploy (`zether_pool_verifier_set`, the base book's ZetherPoolVerifier)
asked `verify` over each release proof row (smartcontracts/vectors/zether-pool/proofs-release.json, circuits 0-18, the
columns in ZAP-0064's order as test/zether/pool/PoolRelease.t.sol reads them): each must return, and with its proof's last
byte flipped must revert (a negative). UNAUDITED."""

import json
import os
import re
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
EVM = os.path.abspath(os.path.join(HERE, "../.."))
VEC = os.path.join(EVM, "../vectors/ua")
OUTD = os.path.join(EVM, os.environ.get("MATRIX_OUT") or time.strftime("runs/%Y-%m-%d-matrix"))  # matrix.sh's run dir
VERIFY, VERIFY_POP = "024ad318", "53e5293f"
PRECOMPILE, PART, CACHED, KIND = (
    "0709d0b1",
    "b733b5e4",
    "8e598e38",
    "c872da3c",
)  # PRECOMPILE(), expandedKeyPart(bytes,uint256), verifyCached(...), KIND()
PQ5 = {"mldsa44": 0x0130, "mldsa65": 0x0131, "mldsa87": 0x0134, "fndsa512": 0x0132, "fndsa1024": 0x0135}
ML = {"mldsa44": 1, "mldsa65": 2, "mldsa87": 3}  # PqUA.mldsaParts
CAP = 1 << 24  # the eth_call gas: EIP-7825's cap, Nethermind's own
POOL_VERIFY = "77a3e971"  # verify(uint8,uint256[],(bytes32,bytes32,bytes32,bytes32)[],bytes)
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001  # BLS12-381's scalar field
BY_NAME = {
    "webauthn-p256": "WebAuthnP256Verifier",
    "p256": "P256Verifier",
    "bip340": "Bip340Verifier",
    "schnorr-bn254": "SchnorrBn254Verifier",
    "schnorr-bls12381": "SchnorrBls12381Verifier",
    "bls12381-minsig": "BlsMinSigBls12381Verifier",
    "bls-bn254-minsig": "BlsMinSigBn254Verifier",
    "ed25519": "Ed25519Verifier",
    "secp256k1": "Secp256k1Verifier",
    "zether-bls12381": "ZetherSchnorrBls12381Verifier",
    "mldsa44": ("MldsaVerifier", 0),
    "mldsa65": ("MldsaVerifier", 1),
    "mldsa87": ("MldsaVerifier", 2),
    "fndsa512": ("FndsaVerifier", 0),
    "fndsa1024": ("FndsaVerifier", 1),
    "slhdsa128s": ("SlhdsaVerifier", 0),
}


def rpc(urls, m, p):
    """One read through the node list (ARCH-POS-0015, failover): the first node that answers; a JSON-RPC error is the
    answer (RuntimeError), a node that does not answer moves the read to the next."""
    last = None
    for url in urls.split(",") if isinstance(urls, str) else urls:
        q = urllib.request.Request(
            url,
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode(),
            {"content-type": "application/json"},
        )
        try:
            r = json.load(urllib.request.urlopen(q, timeout=300))
        except (OSError, ValueError) as e:  # never the URL: it may hold a key
            last = type(e).__name__
            continue
        if "error" in r:
            raise RuntimeError(r["error"])
        return r["result"]
    raise RuntimeError(f"no node answered {m} ({last})")


def word(r):
    return int(r, 16) if r not in ("0x", None) else None


def pq_path(call, name, addr, dep):
    """FP-11: kind `name`'s verifier at `addr` against the deploy JSON: (PRECOMPILE() address or None, refusal or None).
    `KIND()` must be the kind, `PRECOMPILE()` the deploy's `<kind>_path` (`precompile <address>`, else 0)."""
    k = word(call(addr, KIND))
    pc = word(call(addr, PRECOMPILE))
    path = str(dep.get(f"{name}_path", ""))
    if not (path in ("cache", "solidity") or re.fullmatch(r"precompile 0x[0-9a-fA-F]{40}", path)):
        return None, f"PQ_PATH_MALFORMED {name}: the deploy JSON's {name}_path is {path or 'none'}"
    want = int(path.split()[1], 16) if path.startswith("precompile ") else 0
    if k != PQ5[name]:
        return None, f"PQ_VERIFIER_MISMATCH {name}: KIND() {k} at {addr}, want {PQ5[name]:#06x}"
    if pc != want:
        return None, f"PQ_VERIFIER_MISMATCH {name}: PRECOMPILE() {pc} at {addr}, the deploy's path is {path or 'none'}"
    return (f"0x{pc:040x}" if pc else None), None


def enc(sel, kd, msg, sig):
    """`f(bytes keyData, bytes32 message, bytes sig)`."""

    def b(x):
        return len(x).to_bytes(32, "big") + x + b"\0" * (-len(x) % 32)

    t1 = b(kd)
    return "0x" + sel + ((96).to_bytes(32, "big") + msg + (96 + len(t1)).to_bytes(32, "big") + t1 + b(sig)).hex()


def b(x):
    return len(x).to_bytes(32, "big") + x + b"\0" * (-len(x) % 32)


def cached_case(q, addr, name, kd, msg, sig, flip):
    """The registry's path without a precompile: each part by `expandedKeyPart` (eth_call), then `verifyCached` with the parts as
    code at fixed addresses (state override). Returns the verdict (True / False) or a string on a failed call."""
    over, chunks = {}, b""
    for p in range(ML[name]):
        r = q(
            "eth_call",
            [
                {
                    "to": addr,
                    "data": "0x" + PART + ((64).to_bytes(32, "big") + p.to_bytes(32, "big") + b(kd)).hex(),
                    "gas": hex(CAP),
                },
                "latest",
            ],
        )
        raw = bytes.fromhex(r[2:])
        part = raw[64 : 64 + int.from_bytes(raw[32:64], "big")]
        at = "0x" + f"{0x5CAAC0DE0 + p:040x}"
        over[at] = {"code": "0x00" + part.hex()}
        chunks += bytes.fromhex(at[2:])
    m = bytes(x ^ 0xFF for x in msg) if flip else msg
    r = q("eth_call", [{"to": addr, "data": enc(CACHED, chunks, m, sig), "gas": hex(CAP)}, "latest", over])
    return int(r, 16) == 1 if r not in ("0x", None) else None


def pool_call(c, pub, cols, proof):
    """`verify(uint8 circuitId, uint256[] publicInputs, G1[] cCp, bytes proof)`, ABI-encoded."""
    w = lambda n: n.to_bytes(32, "big")
    a = w(len(pub)) + b"".join(w(x) for x in pub)
    g = w(len(cols)) + b"".join(cols)
    pr = b(proof)
    return "0x" + POOL_VERIFY + (w(c) + w(128) + w(128 + len(a)) + w(128 + len(a) + len(g)) + a + g + pr).hex()


def pool_rows(path):
    """The release rows as `PoolRelease.t.sol`'s `_row`: (circuit, public inputs, columns, proof)."""
    x = lambda h: bytes.fromhex(h[2:])
    out = []
    for r in json.load(open(path))["rows"]:
        c = r["circuitId"]
        if c == 18:
            pub, cols = [int(r["leaf"], 0), int(r["label"], 0), int(r["D"], 0) % R], [x(r["cCp"])]
        else:
            pub = [int(v, 16) for v in r["public"]]
            cols = [x(r["credit"]["cCpW"])] if 8 <= c < 16 else []
            cols += [x(r["link"]["cCp"])] if c < 16 and c % 2 == 1 else []
        assert all(len(g) == 128 for g in cols), c
        out.append((c, pub, cols, x(r["proof"])))
    return out


def pool_case(urls, net, addr):
    """The pool verifier set over every release row, and each row with its proof's last byte flipped."""
    rec, bad = [], 0
    for c, pub, cols, proof in pool_rows(os.path.join(VEC, "../zether-pool/proofs-release.json")):
        for flip in (False, True):
            pr = proof[:-1] + bytes([proof[-1] ^ 1]) if flip else proof
            try:
                rpc(urls, "eth_call", [{"to": addr, "data": pool_call(c, pub, cols, pr), "gas": hex(CAP)}, "latest"])
                got = "returned"
            except RuntimeError as e:
                got = f"reverted {str(e)[:60]}"
            ok = got.startswith("reverted") if flip else got == "returned"
            bad += not ok
            rec.append(
                {
                    "net": net,
                    "to": addr.lower(),
                    "label": "ZetherPoolVerifier",
                    "sel": POOL_VERIFY,
                    "tx": "",
                    "gas": 0,
                    "status": (2 if ok else 0) if flip else (1 if ok else 0),
                    "what": f"{'negative: ' if flip else 'view '}ZetherPoolVerifier.verify circuit {c}"
                    + (", proof flipped" if flip else ""),
                    "script": "verifiers",
                    "got": got,
                }
            )
            print(
                f"{'ok ' if ok else 'BAD'} zether-pool ZetherPoolVerifier.verify circuit {c}{' flipped' if flip else ''}: {got}"
            )
    return rec, bad


def bls_multi_case(urls, net, addr):
    """`bls12381-multi` (0x0121, spec 2026-11-19-bls12381-multi): `BlsMultiBls12381Verifier` over every row of
    vectors/ua/groups.json `blsMulti` (BlsMultiVerifier.t.sol's): `verify` and `verifyMinimal` over each signature row
    as its `verify` and `minimal` columns, `verifyPop` over each PoP row as its `valid` column; a row whose column is
    false is a negative (answered false = refused as expected)."""
    j = json.load(open(os.path.join(VEC, "groups.json")))["blsMulti"]
    x = lambda h: bytes.fromhex(h[2:])  # noqa: E731
    cases = [
        (VERIFY, "verify", r["stored"], r["uaMsg"], r["signature"], r["verify"], r["name"]) for r in j["signatures"]
    ]
    cases += [("31be3dcb", "verifyMinimal", r["stored"], r["uaMsg"], r["signature"], r["minimal"], r["name"])
              for r in j["signatures"]]  # fmt: skip
    cases += [
        (VERIFY_POP, "verifyPop", r["keyData"], r["popMessage"], r["pop"], r["valid"], r["name"]) for r in j["pop"]
    ]
    rec, bad = [], 0
    for sel, fn, kd, msg, sig, want, name in cases:
        try:
            got = word(
                rpc(
                    urls, "eth_call", [{"to": addr, "data": enc(sel, x(kd), x(msg), x(sig)), "gas": hex(CAP)}, "latest"]
                )
            )
        except RuntimeError as e:
            got = f"reverted {str(e)[:60]}"
        ok = got == int(want)
        bad += not ok
        rec.append(
            {
                "net": net,
                "to": addr.lower(),
                "label": "BlsMultiBls12381Verifier",
                "sel": sel,
                "tx": "",
                "gas": 0,
                "status": (1 if want else 2) if ok else 0,
                "what": f"{'view ' if want else 'negative: '}BlsMultiBls12381Verifier.{fn} {name}",
                "script": "verifiers",
                "got": str(got),
            }
        )
        print(f"{'ok ' if ok else 'BAD'} bls12381-multi {fn} {name}: {got} (want {int(want)})")
    return rec, bad


def run(net, q, dep, at, vec, say=print):
    """The cases over `q(method, params)`; returns (records, book, not as expected)."""

    def call(addr, sel):
        return q("eth_call", [{"to": addr, "data": "0x" + sel}, "latest"])

    rec, book, bad = [], {}, 0
    for name, x in vec:
        v = BY_NAME.get(name)
        if v is None:
            say(f"skip {name}: no verifier of this deploy")
            continue
        label, i = v if isinstance(v, tuple) else (v, 0)
        if name in PQ5:  # FP-11: by its named deploy field, never by position
            if dep.get(f"{name}_path") == "not installed":  # pq-kind-path KP-3: the fit rule left the kind out
                say(f"skip {name}: not installed (cap {dep.get(f'{name}_cap')}, budget {dep.get(f'{name}_budget')})")
                continue
            if f"{name}_verifier" not in dep:
                say(f"skip {name}: the deploy JSON names no {name}_verifier")
                continue
            addr = dep[f"{name}_verifier"]
        elif len(at.get(label, [])) <= i:
            say(f"skip {name}: {label} #{i} not in the deploy")
            continue
        else:
            addr = at[label][i]
        book[addr] = label
        kd = bytes.fromhex(x["keyData"][2:])
        pops = x["pop"] if isinstance(x["pop"], dict) else x["pop"][0]
        cases = [(VERIFY_POP, bytes.fromhex(pops["message"][2:]), bytes.fromhex(pops["sig"][2:]), "verifyPop(PoP)")]
        s0 = x.get("sigs", [None])[0]
        if s0 and "message" in s0:
            cases.append((VERIFY, bytes.fromhex(s0["message"][2:]), bytes.fromhex(s0["sig"][2:]), "verify(signature)"))
        cache = False
        if name in PQ5:
            pc, refused = pq_path(call, name, addr, dep)
            if refused:
                bad += 1
                say(f"BAD {refused}")
                rec.append(
                    {
                        "net": net,
                        "to": addr.lower(),
                        "label": label,
                        "sel": KIND,
                        "tx": "",
                        "gas": 0,
                        "status": 0,
                        "what": f"view {label}.KIND()/PRECOMPILE() {name} against the deploy JSON",
                        "script": "verifiers",
                        "got": refused,
                    }
                )
                continue
            cache = name in ML and not pc
            if not pc:
                say(
                    f"skip {name} precompile side: the deploy chose {'the cache' if cache else 'Solidity'} (a software positive)"
                )
            if cache:  # the registry's path here: verifyCached on the derived parts (MD-8)
                cases = [(CACHED, c[1], c[2], f"verifyCached({c[3].split('(')[1]}") for c in cases]
        for sel, msg, sig, what in cases:
            for flip in (False, True):
                m = bytes(b ^ 0xFF for b in msg) if flip else msg
                try:
                    if cache:
                        got = cached_case(q, addr, name, kd, msg, sig, flip)
                    else:
                        r = q("eth_call", [{"to": addr, "data": enc(sel, kd, m, sig), "gas": hex(CAP)}, "latest"])
                        got = int(r, 16) == 1 if r not in ("0x", None) else None
                except RuntimeError as e:
                    got = f"reverted {str(e)[:60]}"
                want = not flip
                ok = got is want or (
                    flip and isinstance(got, str)
                )  # a flipped message may revert as well as answer false
                bad += not ok
                rec.append(
                    {
                        "net": net,
                        "to": addr.lower(),
                        "label": label,
                        "sel": sel,
                        "tx": "",
                        "gas": 0,
                        "status": (2 if ok else 0) if flip else (1 if ok else 0),
                        "what": f"{'negative: ' if flip else 'view '}{label}.{what} {name}{', message flipped' if flip else ''}",
                        "script": "verifiers",
                        "got": str(got),
                    }
                )
                say(f"{'ok ' if ok else 'BAD'} {name} {label}.{what}{' flipped' if flip else ''}: {got}")
    return rec, book, bad


def self_check():
    """No chain (FP-11): the two Falcon verifiers swapped in the base book are resolved by name; a `PRECOMPILE()` that is
    not the deploy JSON's path is refused by name; on anvil (both on Solidity) and on a chain spec with one Falcon key
    the precompile side of each Solidity kind is a named skip and its positive counts. Returns the failures."""
    vec = [
        (x["name"], x)
        for x in json.load(open(os.path.join(VEC, "pq_signatures.json")))["kinds"]
        if x["name"] in ("fndsa512", "fndsa1024")
    ]
    keys = {bytes.fromhex(x["keyData"][2:]): n for n, x in vec}
    good = {
        n: {
            bytes.fromhex(p["message"][2:])
            for p in [x["pop"] if isinstance(x["pop"], dict) else x["pop"][0]] + x["sigs"][:1]
        }
        for n, x in vec
    }
    A, B, P = "0x" + "aa" * 20, "0x" + "bb" * 20, "0x000000000000000000000000000000005caa0015"

    def chain(kinds, pcs):
        def q(m, params):
            to, d = params[0]["to"], bytes.fromhex(params[0]["data"][2:])
            if d[:4].hex() == KIND:
                return "0x" + f"{PQ5[kinds[to]]:064x}"
            if d[:4].hex() == PRECOMPILE:
                return "0x" + f"{int(pcs.get(to, '0x0'), 16):064x}"
            kd = d[
                132 : 132 + int.from_bytes(d[100:132], "big")
            ]  # enc(): sel, 96, msg, offset, keyData's length and bytes
            msg = d[36:68]
            ok = keys.get(kd) == kinds[to] and msg in good[kinds[to]]
            return "0x" + f"{int(ok):064x}"

        return q

    fails = 0
    kinds = {A: "fndsa512", B: "fndsa1024"}
    swapped = {"FndsaVerifier": [B, A]}
    rows = (
        ("swapped positions, by name", {"fndsa512_path": "solidity", "fndsa1024_path": "solidity"}, {}, 0, 2),
        ("PRECOMPILE() mismatch", {"fndsa512_path": f"precompile {P}", "fndsa1024_path": "solidity"}, {}, 1, 1),
        ("anvil: both Solidity", {"fndsa512_path": "solidity", "fndsa1024_path": "solidity"}, {}, 0, 2),
        ("one Falcon key", {"fndsa512_path": f"precompile {P}", "fndsa1024_path": "solidity"}, {A: P}, 0, 1),
        # pq-kind-path KP-3: a kind not installed is a kind with no verifier (a named skip, not BAD); a malformed path is BAD
        ("not installed", {"fndsa512_path": "not installed", "fndsa1024_path": "solidity"}, {}, 0, 1),
        ("malformed path", {"fndsa512_path": "precompile", "fndsa1024_path": "solidity"}, {}, 1, 1),
    )
    for what, paths, pcs, want_bad, want_skips in rows:
        dep = dict(paths, fndsa512_verifier=A, fndsa1024_verifier=B)
        lines = []
        _, _, bad = run("self", chain(kinds, pcs), dep, swapped, vec, lines.append)
        skips = sum(ln.startswith("skip fndsa") and "precompile side" in ln for ln in lines)
        named = want_bad == 0 or any(
            "PQ_VERIFIER_MISMATCH fndsa512" in ln or "PQ_PATH_MALFORMED fndsa512" in ln for ln in lines
        )
        ok = (bool(bad) == bool(want_bad)) and skips == want_skips and named
        fails += not ok
        print(f"{'ok ' if ok else 'BAD'} self-check {what}: {bad} not as expected, {skips} named skips")
    print(f"verifiers --self-check: {fails} failure(s)")
    return 1 if fails else 0


def main():
    if sys.argv[1:] == ["--self-check"]:
        sys.exit(self_check())
    net, urls = sys.argv[1], sys.argv[2]
    at = {}  # the target's base book (basebook.py), in deploy order: the first MldsaVerifier is 44, the second 65
    for a, name in json.load(open(os.path.join(EVM, f"deployments/onchain-{net}-base.json"))).items():
        at.setdefault(name, []).append(a)
    dj = os.environ.get("DEPLOY_JSON")
    dep = json.load(open(dj if os.path.isabs(dj) else os.path.join(EVM, dj))) if dj else {}
    vec = [(x["name"], x) for x in json.load(open(os.path.join(VEC, "signatures.json")))["derived"]]
    vec += [(x["name"], x) for x in json.load(open(os.path.join(VEC, "pq_signatures.json")))["kinds"]]
    rec, book, bad = run(net, lambda m, p: rpc(urls, m, p), dep, at, vec)
    for addr in at.get("ZetherPoolVerifier", [])[:1]:  # zether-pool L2 Task 36; a deploy without the pool: not asked
        book[addr] = "ZetherPoolVerifier"
        pr, pb = pool_case(urls, net, addr)
        rec += pr
        bad += pb
    if "ZetherPoolVerifier" not in at:
        print("skip zether-pool: no ZetherPoolVerifier in the deploy")
    for addr in at.get("BlsMultiBls12381Verifier", [])[:1]:
        book[addr] = "BlsMultiBls12381Verifier"
        br, bb = bls_multi_case(urls, net, addr)
        rec += br
        bad += bb
    if "BlsMultiBls12381Verifier" not in at:
        print("skip bls12381-multi: no BlsMultiBls12381Verifier in the deploy")
    with open(os.path.join(OUTD, f"records-{net}-verifiers.jsonl"), "w") as f:
        f.writelines(json.dumps(r) + "\n" for r in rec)
    with open(os.path.join(EVM, f"deployments/onchain-{net}-verifiers.json"), "w") as f:
        json.dump(book, f, indent=1)
    print(f"verifiers: {len(rec)} calls, {bad} not as expected")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
