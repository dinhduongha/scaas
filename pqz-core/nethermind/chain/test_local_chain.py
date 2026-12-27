#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""local-chain.sh's refusals, with a stand-in `docker` (no daemon, no container): every foreign container, network, port or
data directory stops the command by name, with no docker call that changes anything; each case beside its control, which
reaches that call. The two chains' names, subnets and ports are no other tool's and none of the committed SCaaS testnet
stack's. Run: python3 -I test_local_chain.py"""

import json
import os
import re
import socket
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SH = os.path.join(HERE, "local-chain.sh")
PRE, NO = "scaas-testnet-pre", "scaas-testnet-noprecompile"
# a daemon of `containers` {name: {project, mounts, running}} and `networks` {name: subnet}; every call logged
DOCKER = r"""#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
w = json.load(open(os.environ["FAKE_DOCKER"]))
open(os.environ["FAKE_DOCKER"] + ".log", "a").write(" ".join(a) + "\n")
cs = w["containers"]
if a[0] == "ps":
    f = [x.split("=", 1) for x in a if x.startswith(("label=", "volume=", "name="))]
    for n, c in cs.items():
        ok = c["running"] or any(x.startswith("-a") for x in a)
        for k, v in f:
            ok &= {"label": v.split("=")[-1] == c["project"], "volume": v in c["mounts"], "name": v in n}[k]
        if ok:
            print(n)
elif a[:2] == ["container", "inspect"]:
    if a[-1] not in cs:
        sys.exit(1)
    c = cs[a[-1]]
    print("/" + a[-1], c["project"], *c["mounts"])
elif a[:2] == ["network", "ls"]:
    print("\n".join(w["networks"]))
elif a[:2] == ["network", "inspect"]:
    print(a[-1], w["networks"][a[-1]])
elif a[:2] == ["image", "inspect"]:
    print(w["ffi"])
"""


def main():
    chains = {}
    with tempfile.TemporaryDirectory() as d:
        bin_, data, world = (os.path.join(d, x) for x in ("bin", "chains", "world.json"))
        os.mkdir(bin_)
        with open(os.path.join(bin_, "docker"), "w") as f:
            f.write(DOCKER)
        os.chmod(os.path.join(bin_, "docker"), 0o755)
        with open(os.path.join(bin_, "sleep"), "w") as f:  # `up` past the refusals waits for a block: not here
            f.write("#!/bin/sh\nexit 9\n")
        os.chmod(os.path.join(bin_, "sleep"), 0o755)
        ffi = re.search(
            r'Set = "n2304-kmax4096",.*?ExpectedLibrarySha256 = "([0-9a-f]{64})"',
            open(os.path.join(HERE, "../Nethermind.Pqz/SelfTest.cs")).read(),
        )[1]

        def run(*args, containers=None, networks=None, base=data, ffi=ffi):
            json.dump(
                {"containers": containers or {}, "networks": networks or {"bridge": "172.17.0.0/16"}, "ffi": ffi},
                open(world, "w"),
            )
            open(world + ".log", "w").close()
            env = dict(os.environ, PATH=bin_ + ":" + os.environ["PATH"], FAKE_DOCKER=world, SCAAS_CHAINS_DIR=base)
            r = subprocess.run(["sh", SH, *args], env=env, capture_output=True, text=True)
            log = [x for x in open(world + ".log") if x.split()[0] in ("compose", "run")]
            return r.returncode, r.stdout + r.stderr, log

        def refused(why, *args, **kw):
            rc, out, log = run(*args, **kw)
            assert rc != 0 and why in out and not log, (why, args, rc, out[-400:], log)
            print(f"  refused: {why} ({' '.join(args)})")

        def reaches(what, *args, **kw):
            _, out, log = run(*args, **kw)
            assert any(what in x for x in log), (what, args, out[-400:], log)

        for n in (PRE, NO):
            chains[n] = [run(n, x)[1].strip() for x in ("url", "port")]
            assert run(n, "dir")[1].strip() == os.path.join(data, n)
            os.makedirs(os.path.join(data, n, "bak-old", "data-signer"))
            subprocess.run(
                [sys.executable, "-I", os.path.join(HERE, "copy-genesis.py"), "--chain", n,
                 os.path.join(data, n, "genesis.chain.json")], check=True)  # fmt: skip
        mine = lambda n, **k: {  # noqa: E731
            f"{n}-signer": dict({"project": n, "mounts": [f"{data}/{n}/data-signer"], "running": False}, **k)
        }

        refused("CHAIN_UNKNOWN", "scaas-testnet", "up")
        refused("CHAIN_UNKNOWN", "mba-chain-nethermind", "stop")
        for c in ("wipe", "down", "patch"):
            refused("CHAIN_COMMAND", PRE, c)
        refused("CHAIN_DIR_IN_REPO", PRE, "init", base=os.path.join(HERE, "no-such-dir"))
        refused("CHAIN_DIR_RELATIVE", PRE, "init", base="chains")
        refused("CHAIN_EXISTS", PRE, "init")
        refused("CHAIN_MISSING", PRE, "up", base=os.path.join(d, "empty"))
        for c in ("up", "stop"):
            what = "compose" if c == "stop" else " up "
            reaches(what, PRE, c, containers=mine(PRE))
            refused("CHAIN_CONTAINER_FOREIGN", PRE, c, containers=mine(PRE, project="other"))
            refused("CHAIN_CONTAINER_FOREIGN", PRE, c, containers=mine(PRE, mounts=["/srv/other/data"]))
            refused("CHAIN_CONTAINER_FOREIGN", PRE, c, containers={"sealer": mine(PRE)[f"{PRE}-signer"]})
            other = {"thief": {"project": "", "mounts": [f"{data}/{PRE}/data-follower"], "running": True}}
            refused("CHAIN_CONTAINER_FOREIGN", PRE, c, containers=other)
        # the other chain beside this one, and this chain's own network, are no obstacle
        reaches(" up ", NO, "up", containers=mine(PRE, running=True),
                networks={f"{PRE}_net": "10.76.26.0/24", f"{NO}_net": "10.76.27.0/24"})  # fmt: skip
        refused("CHAIN_SUBNET_TAKEN", PRE, "up", networks={"other": "10.76.26.0/24"})
        refused("CHAIN_SUBNET_TAKEN", PRE, "up", networks={"wide": "10.76.0.0/16"})
        refused("CHAIN_SUBNET_TAKEN", PRE, "up", networks={f"{PRE}_net": "10.76.30.0/24"})
        with socket.socket() as s:
            s.bind(("127.0.0.1", int(chains[PRE][1])))
            s.listen()
            refused("CHAIN_PORT_TAKEN", PRE, "up")
        refused("COPY_IMAGE_STALE", PRE, "up", ffi="00" * 32)
        g = os.path.join(data, PRE, "genesis.chain.json")
        was = open(g).read()
        open(g, "w").write(was.replace('"gasLimit": "0xbebc200"', '"gasLimit": "0xbebc201"'))
        refused("CHAIN_GENESIS_CHANGED", PRE, "up")
        open(g, "w").write(was)
        for c, l in (("backup", "new"), ("restore", "old")):
            reaches("run", PRE, c, l, containers=mine(PRE))
            refused("CHAIN_RUNNING", PRE, c, l, containers=mine(PRE, running=True))
            refused("CHAIN_LABEL", PRE, c, "../x")
            refused("CHAIN_LABEL", PRE, c)
        refused("CHAIN_BACKUP_EXISTS", PRE, "backup", "old")
        refused("CHAIN_BACKUP_MISSING", PRE, "restore", "new")

    # the names, subnets and ports: distinct, and none in the committed SCaaS testnet stack or another tool's defaults
    assert len({v for c in chains.values() for v in c}) == 4, chains
    live = open(os.path.join(HERE, "scaas-testnet/docker-compose.yml")).read()
    tools = [
        os.path.join(HERE, "copy.sh"),
        os.path.join(HERE, "../../../smartcontracts/evm/script/onchain/ragequitfit.sh"),
    ]
    for n, (url, port) in chains.items():
        sub = re.search(r"\d+\.\d+\.\d+", url)[0]
        for text in (live, *(open(t).read() for t in tools)):
            assert n not in text or text is not live, n
            assert sub not in text and port not in text, (n, sub, port)
    print("test_local_chain: ok")


if __name__ == "__main__":
    main()
