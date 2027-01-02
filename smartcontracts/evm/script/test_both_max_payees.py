#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""SAU-0022, the deploy's payee cap (SECOND_AUDITOR_BOTH_MAX_PAYEES: 1, 2, 4 or 8, default 4): every script that publishes a
PQZ release refuses another value by name before its first send. Each entry runs as a process of its own against an HTTP
node that records every request: a refused run makes none, so it sends nothing; the same run with the value 4 reaches the
node (the control) and, answered nothing useful, sends nothing either. No chain, no key.
  python3 -I script/test_both_max_payees.py      (from smartcontracts/evm)
UNAUDITED tooling."""

import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
EVM = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import deploybook  # noqa: E402

NAME = "SECOND_AUDITOR_BOTH_MAX_PAYEES"
BAD = ("0", "3", "5", "16", "-4", "4.0", "04", " 4", "", "four")
CALLS = []


class Node(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        CALLS.extend(x["method"] for x in (q if isinstance(q, list) else [q]))
        err = {"code": -32601, "message": "the stub answers nothing"}
        one = lambda x: {"jsonrpc": "2.0", "id": x["id"], "error": err}  # noqa: E731
        b = json.dumps([one(x) for x in q] if isinstance(q, list) else one(q)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


def test_rule():
    for v in ("1", "2", "4", "8"):
        assert deploybook.both_max_payees({NAME: v}) == int(v)
    assert deploybook.both_max_payees({}) == 4
    for v in BAD:
        try:
            deploybook.both_max_payees({NAME: v})
        except SystemExit as x:
            assert str(x).startswith(NAME), x
        else:
            raise AssertionError(f"accepted {v!r}")


def entries(url, tmp):
    """Every entry that publishes: its command line, and the environment it asks for before the chain."""
    on = os.path.join("script", "onchain")
    # e2e.py's `run` with its local look at the release build left out (this test has none)
    e2e = (
        "import sys; sys.path.insert(0, 'script/pqz'); import e2e as E; "
        f"E.pin_release = lambda *a: None; E.RPC = {url!r}; E.run(1, 2, 3)"
    )
    return {
        "deploy.sh": (["bash", "../scripts/deploy.sh", "evm", url], {"DEPLOY_PQZ": "true"}),
        "e2e.py": ([sys.executable, "-I", "-c", e2e], {}),
        "run.sh": (["sh", f"{on}/run.sh", "local", "Tokens"], {"ONCHAIN_RPC": url}),
        "pqzkeys.sh": (["sh", f"{on}/pqzkeys.sh"], {"NET": "local", "RPC": url}),
        "wraplimits.sh": (["sh", f"{on}/wraplimits.sh"], {"NET": "local", "RPC": url}),
        "mldsaalt.sh": (["sh", f"{on}/mldsaalt.sh"], {"NET": "local", "RPC": url, "DEPLOY_JSON": f"{tmp}/none.json"}),
    }


def test_refused_before_the_first_send():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Node)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}"
    with tempfile.TemporaryDirectory() as tmp:
        base = {k: v for k, v in os.environ.items() if k not in (NAME, "TX_GAS_CAP", "UA_GEN_BOOK")}
        # the genesis test key 1: the scripts want a key before they read the chain; nothing is ever signed here
        k1 = "0x" + f"{1:064x}"
        base.update(PRIVATE_KEY=k1, ONCHAIN_K1=k1, MATRIX_OUT=f"{tmp}/runs", DEPLOY_LOG=f"{tmp}/deploy.log")
        for what, (cmd, env) in entries(url, tmp).items():
            for v in ("3", "16", ""):
                CALLS.clear()
                r = subprocess.run(cmd, cwd=EVM, env={**base, **env, NAME: v}, capture_output=True, text=True)
                assert r.returncode != 0 and NAME in r.stdout + r.stderr, (what, v, r.stdout[-400:], r.stderr[-400:])
                assert CALLS == [], (what, v, CALLS)
            CALLS.clear()
            r = subprocess.run(cmd, cwd=EVM, env={**base, **env, NAME: "4"}, capture_output=True, text=True)
            out = r.stdout + r.stderr
            assert NAME not in out, (what, "the control", out[-400:])
            # mldsaalt.sh reads its book before the chain: past the cap's check it stops there
            assert CALLS or what == "mldsaalt.sh", (what, "the control reached no node", r.returncode, out[-600:])
            assert not [m for m in CALLS if m.startswith("eth_send")], (what, CALLS)
            print(f"ok {what}: 3 values refused with no request, the control {len(CALLS)} requests, 0 sends")
    srv.shutdown()


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
