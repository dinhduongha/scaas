#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""local-chain.sh's refusals, with a stand-in `docker` (no daemon, no container): every foreign container, network, port or
data directory stops the command by name, with no docker call that changes anything; each case beside its control, which
reaches that call. Backup and restore run their own shell line on the test's directory, once with a full disk. matrix.sh is
run up to its first RPC call (a stand-in `cast`). The two chains' names, subnets and ports are no other tool's and none of
the committed SCaaS testnet stack's. Run: python3 -I test_local_chain.py"""

import fcntl
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SH = os.path.join(HERE, "local-chain.sh")
EVM = os.path.join(HERE, "../../../smartcontracts/evm")
PRE, NO = "scaas-testnet-pre", "scaas-testnet-noprecompile"
# a daemon of `containers` {name: {project, mounts, running}} and `networks` {name: subnet}; every call logged. Each container
# has the anonymous volume its image declares (Nethermind: keystore, logs, nethermind_db); `run` runs the line with /c the
# mounted directory, which must be the test's own
DOCKER = r"""#!/usr/bin/env python3
import json, os, subprocess, sys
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
    anon = [] if 'if eq .Type "bind"' in a[a.index("-f") + 1] else ["/var/lib/docker/volumes/0a1b/_data"]
    print("/" + a[-1], c["project"], *c["mounts"], *anon)
elif a[0] == "run":
    c = a[a.index("-v") + 1].removesuffix(":/c")
    assert os.path.realpath(c).startswith(os.path.dirname(os.path.realpath(os.environ["FAKE_DOCKER"])) + "/"), c
    sys.exit(subprocess.run(["sh", "-c", a[-1].replace("/c/", c + "/")]).returncode)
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
        for name, text in {
            "docker": DOCKER,
            "sleep": "#!/bin/sh\nexit 9\n",  # `up` past the refusals waits for a block: not here
            # FAKE_FULL: a disk that fills up after the first directory
            "cp": f'#!/bin/sh\n[ -z "$FAKE_FULL" ] || {{ for t; do :; done; mkdir -p "$t/data-signer"; exit 1; }}\n'
            f'exec {shutil.which("cp")} "$@"\n',
            "curl": "#!/bin/sh\nexit 7\n",  # never a real chain that is up
            "anvil": "#!/bin/sh\nexit 9\n",
            "cast": '#!/bin/sh\necho "cast: VERIFY=$VERIFY ($VERIFY_REASON)" >&2\nexit 1\n',
        }.items():
            with open(os.path.join(bin_, name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(bin_, name), 0o755)
        ffi = re.search(
            r'Set = "n2304-kmax4096",.*?ExpectedLibrarySha256 = "([0-9a-f]{64})"',
            open(os.path.join(HERE, "../Nethermind.Pqz/SelfTest.cs")).read(),
        )[1]

        def run(*args, containers=None, networks=None, base=data, ffi=ffi, full="", sh=SH, cwd=None):
            json.dump(
                {"containers": containers or {}, "networks": networks or {"bridge": "172.17.0.0/16"}, "ffi": ffi},
                open(world, "w"),
            )
            open(world + ".log", "w").close()
            env = dict(os.environ, PATH=bin_ + ":" + os.environ["PATH"], FAKE_DOCKER=world, SCAAS_CHAINS_DIR=base)
            env.update(FAKE_FULL=full, MATRIX_OUT=os.path.join(d, "out"))
            for k in ("VERIFY", "VERIFY_REASON"):
                env.pop(k, None)
            r = subprocess.run(["sh", sh, *args], env=env, capture_output=True, text=True, cwd=cwd)
            log = [x for x in open(world + ".log") if x.split()[0] in ("compose", "run")]
            return r.returncode, r.stdout + r.stderr, log

        def refused(why, *args, **kw):
            rc, out, log = run(*args, **kw)
            assert rc != 0 and why in out and not log, (why, args, rc, out[-400:], log)
            print(f"  refused: {why} ({' '.join(args)})")

        def reaches(what, *args, **kw):
            _, out, log = run(*args, **kw)
            assert any(what in x for x in log), (what, args, out[-400:], log)

        head = lambda n, x: os.path.join(data, n, x, "head")  # noqa: E731
        put = lambda n, x, v: open(head(n, x), "w").write(v)  # noqa: E731
        get = lambda n, x: open(head(n, x)).read()  # noqa: E731
        for n in (PRE, NO):
            chains[n] = [run(n, x)[1].strip() for x in ("url", "port")]
            assert run(n, "dir")[1].strip() == os.path.join(data, n)
            for x in ("data-signer", "data-follower", "bak-old/data-signer", "bak-old/data-follower"):
                os.makedirs(os.path.join(data, n, x))
                put(n, x, x)
            open(os.path.join(data, n, "config.signer.json"), "w").close()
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
        refused("CHAIN_DIR_SPACE", PRE, "init", base=os.path.join(d, "a b"))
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
            # the directory as typed is not as Docker reports it
            for typed in (data + "/", d + "//chains"):
                reaches(what, PRE, c, containers=mine(PRE), base=typed)
                refused("CHAIN_CONTAINER_FOREIGN", PRE, c, containers=other, base=typed)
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
            refused("CHAIN_RUNNING", PRE, c, l, containers=mine(PRE, running=True))
            refused("CHAIN_LABEL", PRE, c, "../x")
            refused("CHAIN_LABEL", PRE, c)
        refused("CHAIN_BACKUP_EXISTS", PRE, "backup", "old")
        refused("CHAIN_BACKUP_MISSING", PRE, "restore", "new")

        # a full disk leaves no backup under the label and the data as it was; the retry passes
        assert run(PRE, "backup", "new", full="1")[0] != 0
        refused("CHAIN_BACKUP_MISSING", PRE, "restore", "new")
        assert run(PRE, "backup", "new", containers=mine(PRE))[0] == 0
        assert get(PRE, "bak-new/data-signer") == "data-signer"
        assert run(PRE, "restore", "old", full="1")[0] != 0
        assert [get(PRE, x) for x in ("data-signer", "data-follower")] == ["data-signer", "data-follower"]
        assert "last restored none" in run(PRE, "status")[1]
        assert run(PRE, "restore", "old", containers=mine(PRE))[0] == 0
        assert all(get(PRE, x) == f"bak-old/{x}" for x in ("data-signer", "data-follower"))
        assert "last restored old" in run(PRE, "status")[1]
        assert sorted(x for x in os.listdir(os.path.join(data, PRE)) if os.path.isdir(os.path.join(data, PRE, x))) == [
            "bak-new", "bak-old", "data-follower", "data-signer"]  # fmt: skip
        # a restore cut between its renames: `up` starts no empty chain, the next restore passes
        shutil.rmtree(os.path.join(data, PRE, "data-follower"))
        refused("CHAIN_DATA_MISSING", PRE, "up")
        assert run(PRE, "restore", "new")[0] == 0 and get(PRE, "data-follower") == "data-follower"

        # one owner at a time: a run (matrix.sh) or a command that holds the chain stops every other change, not the other chain
        matrix = dict(sh="script/onchain/matrix.sh", cwd=EVM)
        with open(os.path.join(data, PRE + ".lock"), "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            for c in (["init"], ["up"], ["stop"], ["backup", "third"], ["restore", "old"]):
                refused("CHAIN_BUSY", PRE, *c)
            refused("CHAIN_BUSY", "--one", PRE, **matrix)
            assert run(PRE, "status")[0] == 0
            reaches("compose", NO, "stop", containers=mine(NO))
        reaches("compose", PRE, "stop", containers=mine(PRE))
        # matrix.sh past the lock: it names the state, and its steps' environment has VERIFY=none
        for n in (PRE, NO):
            out = run("--one", n, **matrix)[1]
            assert "last restored " + ("new" if n == PRE else "none") in out and "the RPC does not answer" in out, out
            log = open(os.path.join(d, "out", f"matrix-{n}.log")).read()
            assert "VERIFY=none (a local chain" in log, log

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
