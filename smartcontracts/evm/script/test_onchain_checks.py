#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The on-chain run's own checks go red (offline; from smartcontracts/evm: python3 script/test_onchain_checks.py). Each case
has its positive control: the negatives and reads of `coverage.py neg` against a stub node, the gate of `coverage.py note`,
the control before the op 16 refusals (pqztax.py), sched.py's order, and zether.sh / zetherpool.sh / run.sh with stub tools (no
broadcast record, no list of negatives, a part that did not run, a recompile on a remote target)."""

import http.server
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading

EVM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(EVM)
COV = [sys.executable, "-I", "script/onchain/coverage.py"]
NET, CHAIN = "checks-selftest", "990099"
BAD = []


def want(ok, what):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        BAD.append(what)


def run(args, **kw):
    r = subprocess.run(args, capture_output=True, text=True, **kw)
    return r.returncode, r.stdout + r.stderr


def closures_in_groups():
    """Each library and verifier of a release's closure, and ZetherDisclosure, is in `onchain/groups.json`, so the explorer's list names
    it. A token's body modules are found from their token's release (`vcheck.py`) and are not listed."""
    with open("script/onchain/groups.json") as f:
        labels = {c["label"] for g in json.load(f)["groups"].values() for c in g}
    names = {"ZetherDisclosure"}
    for f in ("script/PqzClosure.sol", "script/DeployBase.sol"):
        with open(f) as src:
            s = src.read()
        names |= set(re.findall(r"address\((\w*(?:Lib|Verifier)\w*)\)", s)) | set(re.findall(r"new (\w+)[{(]", s))
    names -= {"ReleaseProbe", "X"}  # the gate's probe, never sent; a comment's placeholder
    want(
        len(names) > 40 and not names - labels,
        f"groups.json lists the closures' contracts; missing {sorted(names - labels)}",
    )


class Node(http.server.BaseHTTPRequestHandler):
    """eth_call: calldata 0x01… answers two words, 0x02… reverts with the error 0xaabbccdd."""

    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers["content-length"])))
        d = q["params"][0]["data"]
        a = {"result": "0x" + "00" * 31 + "07" + "00" * 31 + "99"} if d.startswith("0x01") else None
        a = a or {"error": {"code": 3, "message": "execution reverted", "data": "0xaabbccdd"}}
        b = json.dumps({"jsonrpc": "2.0", "id": 1} | a).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


def neg_and_reads(tmp, rpc):
    book, lst = (f"deployments/onchain-{NET}-g{x}" for x in (".json", "-neg.txt"))
    z = "0x" + "00" * 20
    refused, seven = f"{z} {z} 0x02 0xaabbccdd a refusal", "0x" + "00" * 31 + "07"
    try:
        json.dump({z: "X"}, open(book, "w"))
        for lines, rc, what in (
            ([refused, f"{z} {z} 0x01 ={seven}{'00' * 31}99 a view"], 0, "a refusal and a view as listed"),
            ([refused, f"{z} {z} 0x01 ={seven}{'.' * 64} a view"], 0, "a word that holds a time"),
            ([refused, f"{z} {z} 0x01 ={seven}{'00' * 31}98 a view"], 1, "a view the chain answers otherwise"),
            ([refused, f"{z} {z} 0x01 ={seven} a view"], 1, "a view the chain answers longer"),
            ([refused, f"{z} {z} 0x02 ={seven} a view"], 1, "a view the chain refuses"),
            ([f"{z} {z} 0x01 0xaabbccdd a refusal"], 1, "a negative that ran"),
            ([], 1, "an empty list"),
            (None, 1, "no list"),
        ):
            if lines is None:
                os.remove(lst)
            else:
                open(lst, "w").write("".join(x + "\n" for x in lines))
            got, out = run([*COV, "--out", tmp, "neg", NET, "g", rpc])
            want(got == rc and ("BAD" in out) == (rc == 1 and lines != []), f"neg: {what}: exit {got}")
    finally:
        for p in (book, lst):
            if os.path.exists(p):
                os.remove(p)


def note(tmp):
    book = f"deployments/onchain-{NET}-g.json"
    e = [{"sig": f"{n}()", "sel": s, "mut": "nonpayable"} for n, s in (("a", "00000001"), ("b", "00000002"))]
    pq = {"sig": "mtxPqzPoolExclude(x)", "sel": "00000003", "mut": "nonpayable"}
    x = {"X": {"entries": e}, "NormalPqzToken": {"entries": [dict(e[0])]}, "GovernanceRouter": {"entries": [pq]}}
    cov = {"groups": {"g": x}}
    json.dump(cov, open(os.path.join(tmp, "coverage.json"), "w"))
    rec, reasons = os.path.join(tmp, f"records-{NET}-g.jsonl"), os.path.join(tmp, "reasons.json")
    row = {"net": NET, "to": "0x01", "label": "X", "sel": "00000001", "tx": "0x1", "gas": 1, "status": 1, "what": "a"}
    args = [*COV, "--out", tmp, "note", "--net", NET, "--reasons", reasons]
    try:
        json.dump({"0x01": "X"}, open(book, "w"))
        json.dump({}, open(reasons, "w"))
        open(rec, "w").close()
        want(run(args)[0] == 1, "note: no record of the net fails")
        open(rec, "w").write(json.dumps(row) + "\n")
        rc, out = run(args)
        want(rc == 1 and "(3 without a reason)" in out, "note: three entries not called, no reason: fails")
        json.dump({"X": {"b(*": "why"}}, open(reasons, "w"))
        want(run(args)[0] == 1, "note: a PQZ entry not called without --no-pqz fails")
        rc, out = run([*args, "--no-pqz", "no node"])
        want(rc == 0 and "(0 without a reason)" in out, "note: every entry called or with its reason passes")
        json.dump({}, open(reasons, "w"))
        rows = [row | {"label": "", "frames": [["0x02", "00000002", "CALL", 1]], "script": "g"}]
        open(rec, "w").write(json.dumps(rows[0]) + "\n")
        for b in ({"0x01": "X", "0x02": "X"}, {"0x03": "X"}):  # the next local call's book: other addresses
            json.dump(b, open(book, "w"))
            out = run([*args, "--no-pqz", "no node"])[1]
        want("(0 without a reason)" in out, "note: a call keeps its names when the next one's book has others")
    finally:
        os.remove(book)


def op16_control():
    sys.path[:0] = [os.path.join(EVM, "script/onchain"), os.path.join(EVM, "script/pqz")]
    import pq
    import pqztax

    class Stop(Exception):
        pass

    def rpc(ok):
        def f(m, p=()):
            if not ok:
                raise RuntimeError("execution reverted")
            return "0x"

        return f

    n = len(pq.E.FAILS)
    pq._rpc0 = rpc(True)
    want(pq.lands("0x0", "0x1", b"\1\2\3\4", "x") and len(pq.E.FAILS) == n, "op 16 control: a call that answers passes")
    pq._rpc0 = rpc(False)
    want(
        not pq.lands("0x0", "0x1", b"\1\2\3\4", "x") and len(pq.E.FAILS) == n + 1, "op 16 control: a refused call fails"
    )
    del pq.E.FAILS[n:]

    seen = []

    class M:
        @staticmethod
        def lands(frm, to, data, what):
            seen.append(data)
            raise Stop

    class X:
        sd, tok, name = type("S", (), {"addr": "0x0"}), "0x1", "t"

        def refused(self, *a, **k):
            seen.append("a refusal first")

        def call(self, b, *a, **change):
            return ("changed" if change else "unchanged", *a)

    X.M = M
    try:
        pqztax.refusals(X(), {"a": {}, "legs": [], "aud": None}, ("proof", "auth", "sv"), None)
    except Stop:
        pass
    want(seen == [("unchanged", "proof", "auth", "sv")], "op 16 refusals: the unchanged payment is asked first")


def runners(tmp):
    """zether.sh (part `more`), zetherpool.sh and run.sh with stub `forge`, `cast`, `anvil` and prover."""
    b = os.path.join(tmp, "bin")
    os.mkdir(b)
    stubs = {
        "cast": f'case "$1" in chain-id) echo {CHAIN} ;; wallet) echo 0x01 ;; *) echo 0x02 ;; esac',
        "anvil": "exit 0",
        "forge": """n=$(basename "$2" .s.sol); s=run
for a; do case $a in 'more()' | 'pool()' | 'taxed()') s=${a%??} ;; esac; done
[ -n "${STUB_COMPILES:-}" ] || echo 'No files changed, compilation skipped'
[ -z "${STUB_NOT_RUN:-}" ] || echo '  NOT RUN (a setting): a part'
[ -n "${STUB_NO_RECORD:-}" ] || { mkdir -p broadcast/$n.s.sol/CHAIN
  echo '{"transactions": [], "receipts": []}' >broadcast/$n.s.sol/CHAIN/$s-latest.json; }""".replace("CHAIN", CHAIN),
        # the gates on the node and the books are not this test's; coverage.py and the twin's generator are the real ones
        "python3": f'case "$2" in *coverage.py) [ "$3" != neg ] || [ -z "${{STUB_NEG_OK:-}}" ] || exit 0 ;; '
        f'*zether_reg.py) [ "$3" = gen ] || exit 0 ;; *) exit 0 ;; esac; exec {sys.executable} "$@"',
        "prover": 'echo "release <entry>"',
    }
    for n, s in stubs.items():
        open(os.path.join(b, n), "w").write(f"#!/bin/sh\n{s}\n")
        os.chmod(os.path.join(b, n), stat.S_IRWXU)
    base = dict(
        os.environ, PATH=b + os.pathsep + os.environ["PATH"], RPC="http://127.0.0.1:9", NET=NET, PRIVATE_KEY="0x1"
    )
    base |= dict(MATRIX_OUT=tmp, ZETHER_PARTS="more", ZETHER_CLI=f"{b}/prover", ZETHER_POOL_VECTORS=f"{b}/prover")
    base |= dict(ONCHAIN_REMOTE="1", ONCHAIN_TIP="1", ONCHAIN_MAXFEE="1")
    base |= dict(ONCHAIN_RPC="http://127.0.0.1:9", ONCHAIN_TRACE="0")
    more, pool = ["sh", "script/onchain/zether.sh"], ["sh", "script/onchain/zetherpool.sh"]
    one = ["sh", "script/onchain/run.sh", NET, "Dex"]
    try:
        for cmd, env, rc, text in (
            (more, {"STUB_NEG_OK": "1"}, 0, ""),
            (more, {"STUB_NEG_OK": "1", "STUB_NO_RECORD": "1"}, 1, "FAIL no broadcast record broadcast/ZetherMore"),
            (more, {}, 1, "BAD no list of negatives"),
            (more, {"STUB_NEG_OK": "1", "STUB_NOT_RUN": "1"}, 1, "FAIL NOT RUN (a setting): a part"),
            (more, {"STUB_NEG_OK": "1", "STUB_COMPILES": "1"}, 1, "FAIL forge did not skip compilation"),
            (pool, {"STUB_NEG_OK": "1"}, 0, ""),
            (pool, {"STUB_NEG_OK": "1", "STUB_NO_RECORD": "1"}, 1, "FAIL no broadcast record broadcast/ZetherPool"),
            (pool, {}, 1, "BAD no list of negatives"),
            (pool, {"STUB_NEG_OK": "1", "STUB_COMPILES": "1"}, 1, "FAIL forge did not skip compilation"),
            (one, {"STUB_NEG_OK": "1"}, 0, "] ok 0 records"),
            (one, {"STUB_NEG_OK": "1", "STUB_NO_RECORD": "1"}, 1, "FAIL no broadcast record broadcast/Dex"),
            (one, {}, 1, "FAIL BAD no list of negatives"),
        ):
            got, out = run(cmd, env=base | env)
            want((got != 0) == bool(rc) and text in out, f"{os.path.basename(cmd[1])} {env}: exit {got}")
            if (got != 0) != bool(rc) or text not in out:
                print(out[-800:])
    finally:
        for n in ("ZetherMore", "ZetherRegMore", "ZetherPool", "ZetherTax", "Dex"):
            shutil.rmtree(f"broadcast/{n}.s.sol/{CHAIN}", ignore_errors=True)


def main():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Node)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    os.makedirs("deployments", exist_ok=True)
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b, tempfile.TemporaryDirectory() as c:
        neg_and_reads(a, f"http://127.0.0.1:{srv.server_port}")
        note(b)
        op16_control()
        runners(c)
    srv.shutdown()
    closures_in_groups()
    rc, out = run([sys.executable, "-I", "script/onchain/sched.py", "self-test"])
    want(rc == 0, out.strip())
    print(f"test_onchain_checks: {f'{len(BAD)} FAIL' if BAD else 'ok'}")
    return 1 if BAD else 0


if __name__ == "__main__":
    sys.exit(main())
