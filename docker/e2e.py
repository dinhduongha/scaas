#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The bundle beside a stock Nethermind copy (plan 2026-12-16-node-verifier-docker, Part C; ARCH-POS-0045). docker/e2e.sh
calls one stage at a time; every stage reads and extends `<E2E_DIR>/state.json` (E2E_DIR: e2e.sh's `mktemp -d` under the
git-ignored scratchpad/ or E2E_TMPDIR, removed on exit). Secrets (seeds, passwords, keys, the lane mnemonic) live in
E2E_DIR only, written by this file (no seed, key or password of the run on a command line; the genesis test keys
0x...01-03 are public); this file and the committed records hold addresses, UAs and transaction hashes.
  genesis     the copy's chainspec: genesis.faithful.json + the reset params + Amsterdam + the funded test keys + the CREATE2
              deployer (copygen.py's), chain id 1337, Clique 2 s, no engine.Pqz (the stock image, controller call 5)
  wait-chain  the signer and the proxy answer, block >= 2 (deadline 180 s)
  deploy      deploy.sh evm on the signer (set mldsa-off: no precompile), through scripts/capped
  chain       the kind-4 release on deps = [0], the verifier's and a second mldsa65 UA, two holders, the OFFCHAIN token, the
              holders' class-3 keys with real R_REG proofs, a shield (under scripts/capped: the prover)
  files       the services' configuration, keystores (scrypt at the verifier's accepted maximum) and password files, the
              seed file (owner uid, mode 0400), the node's lane keystore and fee file
  standin     the stand-in pull endpoint (a process of its own, on the copy network's host address)
  bundle      the three modes, the checks of P4 ... P7, P17, P19, P20, the seed-file override, a fee file, and the
              negatives of P7, P10 (loopback binds, unset path variables, both key sources)
  verdict     Task 7: the direct and the relayed debit, two verdicts at once and the memory peaks, Negatives 1-3, the
              gas rows (under scripts/capped: the prover)
Test keys 0x...01-03 (genesis test keys) and throwaway seeds only. UNAUDITED."""

import hashlib
import http.server
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import types
import unicodedata
import urllib.error
import urllib.request
import uuid

D = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(D)
# the contracts: the work tree's, at its committed set; at another set, E2E_EVM names a lane's smartcontracts/evm with that
# set installed (smartcontracts/evm/script/pqz/at-set.sh <set> --version makes one) and smartcontracts/scripts beside it
EVM = os.environ.get("E2E_EVM") or os.path.join(ROOT, "smartcontracts/evm")
CS = os.path.join(ROOT, "pqz-core/nethermind/chain")
T = os.environ.get("E2E_DIR", "")
NET = "pqzcopy_net"  # the copy's network (docker-compose.copy.yml, project pqzcopy)
HOST_ON_NET, SIGNER_IP, PROXY_IP = "10.76.22.1", "10.76.22.10", "10.76.22.12"
SIGNER = f"http://{SIGNER_IP}:8545"  # the harness's own reads and sends: the signer, from the host on the copy network
PROXY = f"http://{PROXY_IP}:8545"  # the verifier's one RPC: the copy's nginx (10 r/s per address, burst 20, 8 at once)
# the node's one RPC: the signer. Through the proxy the node's simulation of one PQZ debit is refused 429 and the node
# drops a gateway op on that transient refusal ("transient, requeue", job None: nothing re-sent); the follower behind it
# passes no transaction on to the signer (one sent to it is never mined: its pending count grows, the signer's does not)
FOLLOWER = "http://10.76.22.11:8545"
CHAIN_ID = 1337  # a local dev chain of DeployBase._isTestChain (mldsa_on_copy.sh's choice; 22779 needs its chain_uid)
SET = os.environ.get("PQZ_SET", "n2304-kmax4096")
PROJECT = "scaasbundle-e2e"  # the bundle's compose project in this run (never an operator's `scaas-bundle`)
DEPLOY_NAME = "local-dockerbundle-testnet"  # the book: smartcontracts/evm/deployments/<name>.json (git-ignored)
EVM_OUT = "out/onchain-deploy"  # deploy.sh's FOUNDRY_OUT, read by e2e.py's artifacts
NODE_UID, VERIFIER_UID = 10001, 10002
# the throwaway helper container (chown, chmod, the cleanup): the node image's runtime base, by its digest (review B-12)
with open(os.path.join(D, "scaas-node/Dockerfile")) as _f:
    HELPER = re.search(r"^ARG BASE=(\S+)$", _f.read(), re.MULTILINE).group(1)
SEED_OVERRIDE = os.path.join(D, "docker-compose.seed.yml")
FEE_OVERRIDE = os.path.join(D, "docker-compose.fee.yml")
# the verifier's accepted scrypt maximum (scaas-pqz-verifier/src/key.rs SCRYPT_*_MAX): the keystores of this run use it, so
# every start's peak memory holds the largest key derivation an operator's keystore may ask for (review B-3)
SCRYPT_MAX = {"n": 1 << 18, "r": 8, "p": 4}
K = [None, 1, 2, 3]  # genesis test keys 0x...01-03 (copygen.py funds them)
FAILS = []
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def say(s):
    print(f"[e2e] {s}", flush=True)


def check(ok, what):
    say(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        FAILS.append(what)
    return ok


def done(stage, E=None):
    FAILS.extend(E.FAILS if E is not None else [])
    if FAILS:
        say(f"{stage}: FAIL ({len(FAILS)}): {FAILS[0]}")
        sys.exit(1)
    say(f"{stage}: ok")


def read(p):
    with open(p) as f:
        return f.read()


def write(p, text):
    with open(p, "w") as f:
        f.write(text)


def state():
    p = os.path.join(T, "state.json")
    return json.load(open(p)) if os.path.exists(p) else {}


def save(**kw):
    s = state()
    s.update(kw)
    with open(os.path.join(T, "state.json"), "w") as f:
        json.dump(s, f, indent=1)


def secret(name, data=None):
    """A secret of this run in E2E_DIR/secrets (0600), written once; never printed."""
    d = os.path.join(T, "secrets")
    os.makedirs(d, mode=0o700, exist_ok=True)
    p = os.path.join(d, name)
    if data is not None:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
    return open(p, "rb").read()


def sh(*a, env=None, inp=None, check_rc=True, quiet=False):
    p = subprocess.run(a, check=False, capture_output=True, text=True, env=env, input=inp)
    if check_rc and p.returncode:
        raise RuntimeError(f"{' '.join(a[:4])}…: rc {p.returncode}: {(p.stderr or p.stdout)[-600:]}")
    return p


def rpc(url, method, params=()):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode()
    req = urllib.request.Request(url, body, {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        j = json.loads(r.read())
    if "error" in j:
        raise RuntimeError(f"{method}: {j['error']}")
    return j["result"]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def heartbeat(what):
    """A line every 30 s while `what` runs (runs are never silent); returns the stop event."""
    stop, t0 = threading.Event(), time.time()

    def beat():
        while not stop.wait(30):
            say(f"… {what}: {int(time.time() - t0)} s")

    threading.Thread(target=beat, daemon=True).start()
    return stop


# ------------------------------------------------------------------ genesis, wait, deploy


def g_genesis():
    import importlib.util

    copy = os.environ["COPY"]
    spec = importlib.util.spec_from_file_location("patch_chainspec", os.path.join(CS, "patch-chainspec.py"))
    pc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pc)
    spec = importlib.util.spec_from_file_location("copygen", os.path.join(EVM, "script/onchain/copygen.py"))
    cg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cg)
    g = json.loads(read(os.path.join(copy, "genesis.faithful.json")))
    check("Pqz" not in g.get("engine", {}), "genesis.faithful.json has no engine.Pqz (the stock chainspec)")
    g["params"].update(pc.RESET)  # patch-chainspec.py --testnet-reset's params, without its engine.Pqz
    g["params"].pop(pc.RESET_REMOVE, None)
    g["genesis"]["gasLimit"] = pc.RESET_GAS_LIMIT
    for n in pc.AMSTERDAM:  # copygen.py: Amsterdam from timestamp 1, EIP-7954 off
        if n != 7954:
            g["params"][f"eip{n}TransitionTimestamp"] = 1
    for a in cg.KEYS:
        g["accounts"][a] = {"balance": hex(10**30)}
    g["accounts"][cg.CREATE2] = {"balance": "0x0", "code": cg.CREATE2_CODE}
    g["engine"]["Clique"]["params"]["period"] = 2
    g["params"]["chainId"] = g["params"]["networkID"] = hex(CHAIN_ID)
    write(os.path.join(copy, "genesis.e2e.json"), json.dumps(g, indent=1))
    say(
        f"genesis.e2e.json: chain {CHAIN_ID}, gasLimit {int(pc.RESET_GAS_LIMIT, 0) if isinstance(pc.RESET_GAS_LIMIT, str) else pc.RESET_GAS_LIMIT:,}, "
        "Amsterdam from 1 (7954 off), keys 1-3, CREATE2 deployer, Clique 2 s, no engine.Pqz"
    )
    done("genesis")


def g_wait_chain():
    t0 = time.time()
    while True:
        try:
            n = int(rpc(SIGNER, "eth_blockNumber"), 16)
            m = int(rpc("http://127.0.0.1:18545", "eth_blockNumber"), 16)
            if n >= 2 and m >= 1:
                break
        except (OSError, RuntimeError, urllib.error.URLError):
            pass
        run = sh("docker", "inspect", "-f", "{{.State.Running}}", "pqzcopy-signer", check_rc=False).stdout.strip()
        if run != "true":
            why = [x for x in logs("pqzcopy-signer").splitlines() if "Not enough" in x or "rror" in x]
            check(False, f"the copy's signer stopped: {ANSI.sub('', why[-1] if why else '')[:200]}")
            done("wait-chain")
        if time.time() - t0 > 180:
            check(False, "the copy made no block in 180 s")
            done("wait-chain")
        time.sleep(2)
    cid = int(rpc(SIGNER, "eth_chainId"), 16)
    check(cid == CHAIN_ID, f"the signer answers chain {cid}, block {n}; the follower through the proxy at block {m}")
    g0 = rpc(SIGNER, "eth_getBlockByNumber", ["0x0", False])
    save(chain_id=cid, block0=g0["hash"], gas_limit=int(g0["gasLimit"], 16))
    say(f"client {rpc(SIGNER, 'web3_clientVersion')} (the stock image by digest: no PQ precompile, no engine.Pqz)")
    done("wait-chain")


def g_deploy():
    """deploy.sh evm (the deploy scripts as they are), set mldsa-off, through scripts/capped (forge)."""
    k1 = f"0x{K[1]:064x}"
    env = dict(
        os.environ,
        PRIVATE_KEY=k1,
        DEPLOY_NAME=DEPLOY_NAME,
        FOUNDRY_OUT=EVM_OUT,
        FOUNDRY_CACHE_PATH="cache/onchain-deploy",
        RELEASE_GAS_GATE="public",
        CHAIN_CODE_LIMIT="131072",
        NOTICE_PERIOD="0",
        MLDSA_PRECOMPILE="off",
        FNDSA_PRECOMPILE="off",
        # owner X1: the book's owner-set cap, EIP-7825's 2^24 (as matrix.sh, scripts/e2e-zether.sh and the node's e2e): this
        # copy's eth_call takes any gas up to the block limit, so the probe finds no cap (GEN_TX_CAP_UNKNOWN without it)
        TX_GAS_CAP=os.environ.get("TX_GAS_CAP", str(1 << 24)),
        VERIFY="none",
        VERIFY_REASON="a throwaway local copy of the docker bundle's e2e: no explorer",
        DEPLOY_SALT=sh("cast", "keccak", "scaas.deploy.docker-bundle.e2e").stdout.strip(),
    )
    log = os.path.join(T, "deploy.log")
    say("deploy.sh evm on the signer (MLDSA_PRECOMPILE=off, FNDSA_PRECOMPILE=off), log in the run's directory")
    stop = heartbeat("deploy")
    t0 = time.time()
    with open(log, "w") as f:
        rc = subprocess.run(
            [os.path.join(ROOT, "scripts/capped"), "../scripts/deploy.sh", "evm", SIGNER],
            check=False,
            cwd=EVM,
            env=env,
            stdout=f,
            stderr=subprocess.STDOUT,
        ).returncode
    stop.set()
    if rc:
        tail = [x for x in read(log).splitlines() if re.search(r"Error|FAIL|refus", x)]
        check(False, f"deploy rc {rc}: {(tail[-1] if tail else '')[:200]}")
    else:
        book = json.loads(read(os.path.join(EVM, "deployments", DEPLOY_NAME + ".json")))
        save(book=os.path.join(EVM, "deployments", DEPLOY_NAME + ".json"))
        check(
            True,
            f"deploy in {int(time.time() - t0)} s: registry {book.get('ua_registry')}, factory {book.get('token_factory')}",
        )
    done("deploy")


# ------------------------------------------------------------------ the on-chain scripts as a module


def scripts():
    """mldsa_on.py (with pq.py and e2e.py under it) and mldsa_on_pqz.py, bound to this copy and the book."""
    os.environ.setdefault("EVM_OUT", EVM_OUT)
    os.environ.setdefault("MATRIX_OUT", os.path.join(T, "matrix"))
    os.environ.setdefault("PQZ_PROVE", os.path.join(ROOT, "pqz-core/ffi/target/release/examples/pqz_prove"))
    sys.path.insert(0, os.path.join(EVM, "script/onchain"))
    import mldsa_on as M
    import mldsa_on_pqz as MP

    E = M.E
    M.ARGS = types.SimpleNamespace(set="mldsa-off")
    M.NET = M.P.NET = "docker-bundle"
    M.GROUP = M.P.GROUP = "e2e"
    E.RPC = SIGNER
    E.set_ctx(int(E.rpc("eth_chainId"), 16), E.rpc("eth_getBlockByNumber", ["0x0", False])["hash"])
    M.DEP = M.load_book("mldsa-off", state()["book"])
    E.REG[0] = M.DEP["ua_registry"]
    MP.M = M
    MP._bind()
    return M, MP, E


def g_chain():
    M, MP, E = scripts()
    sd = E.Sender(K[1])
    pq = E.PQ()
    fac, reg, uid = M.DEP["token_factory"], E.REG[0], E.CTX[1]
    stop = heartbeat("chain")
    try:
        # the kind-4 release on deps = [0] (e2e.py section 1's loop for one kind; the deploy has no PqzKeyVerifier here)
        D = E.Deployer(sd)
        code, libs = D.linked("NormalPqzToken")
        ms = []
        for src, mn in E.kind_modules(4):
            _, ml = D.linked(mn, src)
            libs += [x for x in ml if x not in libs]
            ms.append(D.deploy2(mn, E.encs(["w", "b"], [fac, E.core_args(4)]), f"module {mn}", src=src))
        libs += ms
        hashes = [E.keccak256(bytes.fromhex(E.rpc("eth_getCode", [a, "latest"])[2:])) for a in libs]
        env = [reg, 0, 0, [0], [], libs, hashes]
        E.PG.harness_env(env[3])  # PWR-0016: one dependency, zero, before the send
        sd.send(
            fac,
            E.cd(f"publishTokenEnv(uint8,uint16,bytes32,{E.ENV_S})", ["w", "w", "w", E.ENV], 4, 1, uid, env),
            "publishTokenEnv(kind 4, 1) deps [0]",
        )
        r = sd.send(
            fac,
            E.cd(
                "deployTokenImplementation(uint8,uint64,uint16,bytes,bytes,bytes32)",
                ["w", "w", "w", "b", "b", "w"],
                4,
                1,
                1,
                code,
                E.impl_args(4, ms),
                uid,
            ),
            "deployTokenImplementation(kind 4, 1) NormalPqzToken",
        )
        lg = next(x for x in r["logs"] if x["address"].lower() == fac.lower() and len(x["topics"]) == 4)
        release = "0x" + lg["topics"][3][-40:]
        sd.send(fac, E.cd("setTokenKindEnabled(uint8,bool,bytes32)", ["w"] * 3, 4, 1, uid), "setTokenKindEnabled(4)")
        check(True, f"release kind 4 at {release} (deps [0])")
        # the derivation of the seed file's key (VS-0014 (b)), checked first against keys.json's row (positive control)
        kv = json.loads(read(os.path.join(ROOT, "smartcontracts/vectors/ua/keys.json")))
        words0 = next(m["words"] for m in kv["mnemonics"] if m["id"] == "pq_kat")
        ua0 = next(r["ua"] for r in kv["ua"] if r["mnemonic"] == "pq_kat" and r["kind"] == E.MLDSA65 and r["account"] == 0 and r["index"] == 0)  # fmt: skip
        check(
            ml_ua_id(E, pq, pq_seed(words0)) == bytes.fromhex(ua0[2:]), "the seed derivation = keys.json's mldsa65 row"
        )
        # the verifier's key and a second one (never named by a token): ML-DSA-65 seeds xi in v3 keystores (the service
        # reads the keystore's 32 bytes as xi), each a valid secp256k1 scalar too
        n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        uas = {}
        # the seed file's key: a fresh 24-word BIP-39 seed, its mldsa65 key at account 0, index 0 (registered and cached)
        words = new_mnemonic()
        secret("seed.words", words)
        uas["seed"] = M.ml_ua(pq, sd, "seed (mldsa65, a BIP-39 seed file)", E.MLDSA65, pq_seed(words))
        check(True, f"seed UA {uas['seed'].ua.hex()} (mldsa65 from the seed file's words, cached and registered)")
        for name in ("verifier", "second"):
            while True:
                xi = secrets.token_bytes(32)
                if 0 < int.from_bytes(xi, "big") < n:
                    break
            secret(f"{name}.xi", xi)
            uas[name] = M.ml_ua(pq, sd, f"{name} (mldsa65)", E.MLDSA65, xi)
            check(True, f"{name} UA {uas[name].ua.hex()} (mldsa65, cached and registered)")
        # two holders, the token, their class-3 keys (real R_REG proofs: the service checks them, spec §6)
        hs = {
            n_: M.ml_ua(pq, sd, n_, E.MLDSA65, E.kc(MP.PRE, M.P.RUN, b"docker-bundle", n_)) for n_ in ("alice", "bob")
        }
        MP.S.update(vA=uas["verifier"].ua, label={})
        tok = MP.create(
            sd,
            4,
            "Bundle PQZ",
            "bPQ",
            1 << MP.PAYABLE | 1 << MP.PQZ_PROOF,
            "docker-bundle",
            MP.conf(1, 0),
            supply=10**15,
        )
        c = E.words(E.call(tok, E.cd("pqzVerifyConfig()", [])), 4)
        check(
            int.from_bytes(c[0], "big") == 1 and c[1] == uas["verifier"].ua,
            f"token {tok}: OFFCHAIN, verifier the mldsa65 UA",
        )
        for h in hs.values():
            MP.scoped(pq, sd, h, tok, 0, False)
        amount = 10_000
        sd.send(tok, M.cdx("mtxShield(bytes32,uint256)", hs["alice"].ua, amount), f"mtxShield(alice, {amount})")
        # the node's lane pays gas only (funded later, in `files`, once its address is known)
        save(
            release=release,
            token=tok,
            registry=reg,
            factory=fac,
            chain_uid="0x" + uid.hex(),
            registry_generation=1,
            uas={k: v.ua.hex() for k, v in {**uas, **hs}.items()},
            shielded=amount,
            run_salt=M.P.RUN.decode(),
        )
    finally:
        stop.set()
    done("chain", E)


# ------------------------------------------------------------------ run-time files


def new_mnemonic():
    """24 fresh BIP-39 words (cast, on its stdout: never a command line)."""
    w = json.loads(sh("cast", "wallet", "new-mnemonic", "--words", "24", "--json").stdout)
    return w.get("data", w)["mnemonic"]  # cast 1.9's envelope {schema_version, success, data: {mnemonic, …}}


def pq_seed(words, tag="scaas.ua.mldsa65.v1", account=0, index=0):
    """xi of a PQ kind from BIP-39 words with an empty passphrase (clientkeys pq.js `pqSeed`, the UA PQ rule ua-rs
    derives): HKDF-SHA256(ikm = the BIP-39 seed, salt "scaas.ua.pq.v1", info = tag || u32 account || u32 index), 32 bytes."""
    import hmac

    seed = hashlib.pbkdf2_hmac("sha512", unicodedata.normalize("NFKD", words).encode(), b"mnemonic", 2048)
    prk = hmac.new(b"scaas.ua.pq.v1", seed, hashlib.sha256).digest()
    info = tag.encode() + account.to_bytes(4, "big") + index.to_bytes(4, "big")
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def ml_ua_id(E, pq, xi):
    """The mldsa65 UA of seed xi: keccak256(keccak256("scaas.ua.mldsa65.v1") || pk) (CTR-UA-0012)."""
    return E.keccak256(E.keccak256(b"scaas.ua.mldsa65.v1") + pq.ml_pk(65, xi))


def as_uid(uid, *paths, mode="0400"):
    """chown + chmod through a throwaway container of the daemon (the files then belong to the service's uid, P20)."""
    rel = [os.path.relpath(p, T) for p in paths]
    sh(
        "docker", "run", "--rm", "--memory", "64m", "--network", "none", "-v", f"{T}:/t", HELPER, "sh", "-c",
        " && ".join(f"chown {uid}:{uid} /t/{r} && chmod {mode} /t/{r}" for r in rel),
    )  # fmt: skip


def verifier_toml(st, port=8547, chain_id=None, release_set=None, host="0.0.0.0", key="keystore"):
    """The verifier's configuration; `key`: "keystore" (with its password file's variable) or "seed" (no keystore: the
    seed file the override's variable names, by the default mnemonic_env), or "both" (a keystore beside the override)."""
    rel = st["release"]
    src = {
        "keystore": [
            'keystore = "/run/secrets/verifier_keystore"',
            'keystore_password_env = "SCAAS_PQZ_VERIFIER_PASSWORD"',
        ],
        "seed": [],
    }
    src["both"] = src["keystore"] + src["seed"]
    return "\n".join(
        [
            f'bind = "{host}:{port}"',
            f'rpc_urls = ["{PROXY}"]',
            'rpc_policy = "failover"',
            f"chain_id = {chain_id or st['chain_id']}",
            f'chain_uid = "{st["chain_uid"]}"',
            f'registry = "{st["registry"]}"',
            f"registry_generation = {st['registry_generation']}",
            'key_kind = "mldsa65"',
            *src[key],
            "valid_minutes = 5",
            "concurrency = 2",
            "queue = 16",
            "rate_per_minute = 600",
            'entries = ["mtxConfidentialTransferSingle"]',
            "valid_max_secs = 1200",
            "sig_max = 7856",
            'record_store = "/var/lib/scaas-pqz-verifier/records.sqlite"',
            "key_claims_max = 1000",
            "list_max = 100",
            "[releases]",
            f'"{rel}" = "{release_set or SET}"',
            "",
        ]
    )


def node_toml(st, standin_port, gateway_host="0.0.0.0", fee_file=False):
    return "\n".join(
        [
            *(['fee_file = "node.fee.toml"'] if fee_file else []),
            "[store]",
            'url = "sqlite:///var/lib/scaas/node.db"',
            "[external_pull]",
            f'url = "http://{HOST_ON_NET}:{standin_port}"',
            'database = "e2e"',
            'relay_api_key_env = "SCAAS_RELAY_API_KEY"',
            'indexer_api_key_env = "SCAAS_INDEXER_API_KEY"',
            "[modules]",
            "submit = true",
            "indexer = false",
            "gateway = true",
            f'gateway_bind = "{gateway_host}:8547"',
            'gateway_auth = "bearer"',
            'gateway_secret_env = "SCAAS_GATEWAY_SECRET"',
            'admin_bind = "127.0.0.1:9108"',
            "[keys]",
            'mnemonic = { keystore = "/run/secrets/node_lane_keystore", passphrase_env = "SCAAS_KEYSTORE_PASSPHRASE" }',
            "[pqz_verifier]",
            'endpoints = ["http://scaas-pqz-verifier:8547"]',
            "[[chains]]",
            'family = "evm"',
            f"evm_chain_number = {st['chain_id']}",
            f'rpc_urls = ["{SIGNER}"]',
            "lanes = [0]",
            'finality = { mode = "depth", depth = 1, quorum = 1 }',
            f'chain_uid = "{st["chain_uid"]}"',
            f'ua_registries = ["{st["registry"]}"]',
            f"max_gas_per_tx = {min(st['gas_limit'], 64_000_000)}",
            "",
        ]
    )


def keystore(name, xi, pw):
    """A v3 keystore of the 32 bytes `xi` (scrypt at SCRYPT_MAX, aes-128-ctr, the keccak256 MAC), written here: no seed
    or password on a command line (review F-4 / E-6); its password file beside it."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    sys.path.insert(0, CS)
    from eth import keccak256

    salt, iv = secrets.token_bytes(32), secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, dklen=32, maxmem=1 << 30, **SCRYPT_MAX)
    enc = Cipher(algorithms.AES(dk[:16]), modes.CTR(iv)).encryptor()
    ct = enc.update(xi) + enc.finalize()
    doc = {
        "crypto": {
            "cipher": "aes-128-ctr",
            "cipherparams": {"iv": iv.hex()},
            "ciphertext": ct.hex(),
            "kdf": "scrypt",
            "kdfparams": {"dklen": 32, **SCRYPT_MAX, "salt": salt.hex()},
            "mac": keccak256(dk[16:32] + ct).hex(),
        },
        "id": str(uuid.uuid4()),
        "version": 3,
    }
    ks, pf = os.path.join(T, "files", f"{name}.json"), os.path.join(T, "files", f"{name}.password")
    for path, data in ((ks, json.dumps(doc)), (pf, pw)):  # the password exactly: no trailing newline
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(data)
    return ks, pf


def g_files():
    st = state()
    f = os.path.join(T, "files")
    if os.path.exists(f):  # a rerun: the earlier files belong to the services' uids
        sh(
            "docker",
            "run",
            "--rm",
            "--memory",
            "64m",
            "--network",
            "none",
            "-v",
            f"{T}:/t",
            HELPER,
            "rm",
            "-rf",
            "/t/files",
        )
    os.makedirs(f)
    ports = {k: free_port() for k in ("gateway", "verifier", "second", "standin")}
    # the verifier's two secret files, and the second key's (Negative 2)
    for name in ("verifier", "second"):
        pw = secrets.token_hex(24)
        secret(f"{name}.password", pw)
        ks, pf = keystore(name, secret(f"{name}.xi"), pw)
        as_uid(VERIFIER_UID, ks, pf)
    # the seed file (VS-0014 (b), docker/docker-compose.seed.yml): the 24 words, the verifier's uid, mode 0400
    seed = os.path.join(f, "seed.words")
    fd = os.open(seed, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(secret("seed.words"))
    as_uid(VERIFIER_UID, seed)
    for name, toml in (
        ("pqz-verifier.toml", verifier_toml(st)),
        ("pqz-verifier-chain.toml", verifier_toml(st, chain_id=st["chain_id"] + 1)),  # P7: another chain_id pinned
        ("pqz-verifier-otherset.toml", verifier_toml(st, release_set=other_set())),  # P10: a release of another set
        ("pqz-verifier-loopback.toml", verifier_toml(st, host="127.0.0.1")),  # B-2: the crate example's loopback bind
        ("pqz-verifier-seed.toml", verifier_toml(st, key="seed")),  # D-2: the seed file's source
        ("pqz-verifier-both.toml", verifier_toml(st, key="both")),  # D-2: both sources named
    ):
        write(os.path.join(f, name), toml)
    write(os.path.join(f, "node.toml"), node_toml(st, ports["standin"]))
    write(os.path.join(f, "node-loopback.toml"), node_toml(st, ports["standin"], gateway_host="127.0.0.1"))  # B-2
    write(os.path.join(f, "node-fee.toml"), node_toml(st, ports["standin"], fee_file=True))  # D-3
    # the fee file: this chain's relay_fee table, no token row (a token row needs node.toml's relay_fee.router); and one
    # naming a chain node.toml does not hold, which the node refuses only if it reads the file
    write(os.path.join(f, "node.fee.toml"), f'["evm:{st["chain_id"]}".relay_fee]\n')
    write(os.path.join(f, "node-unknown.fee.toml"), '["evm:1".relay_fee]\n')
    # the node's lane: a 24-word mnemonic in an encrypted keystore written by the node's own `keystore new`
    words = json.loads(sh("cast", "wallet", "new-mnemonic", "--words", "24", "--json").stdout)
    words = words.get("data", words)["mnemonic"]  # cast 1.9's envelope {schema_version, success, data: {mnemonic, …}}
    pp = secrets.token_hex(24)
    secret("lane.passphrase", pp)
    nd = os.path.join(f, "node")
    os.makedirs(nd, exist_ok=True)
    as_uid(NODE_UID, nd, mode="0700")
    env = dict(os.environ, SCAAS_KEYSTORE_PASSPHRASE=pp)
    sh(
        "docker", "run", "--rm", "-i", "--memory", "256m", "--network", "none", "-e", "SCAAS_KEYSTORE_PASSPHRASE",
        "-v", f"{nd}:/out", "scaas/scaas-node:local", "keystore", "new", "--kind", "mnemonic", "--out", "/out",
        "--name", "lane.json", env=env, inp=words,
    )  # fmt: skip
    lane_ks = os.path.join(f, "lane.json")
    sh(
        "docker", "run", "--rm", "--memory", "64m", "--network", "none", "-v", f"{T}:/t", HELPER, "sh", "-c",
        f"mv /t/files/node/lane.json /t/files/lane.json && chown {NODE_UID}:{NODE_UID} /t/files/lane.json "
        "&& chmod 0400 /t/files/lane.json && rmdir /t/files/node",
    )  # fmt: skip
    # the lane's address by the node's own `addresses` (the configuration and the keystore as the bundle mounts them)
    p = sh(
        "docker", "run", "--rm", "--memory", "256m", "--network", "none", "-e", "SCAAS_KEYSTORE_PASSPHRASE",
        "-e", "SCAAS_GATEWAY_SECRET=x", "-e", "SCAAS_RELAY_API_KEY=x", "-v", f"{f}/node.toml:/etc/scaas-node/node.toml:ro",
        "-v", f"{lane_ks}:/run/secrets/node_lane_keystore:ro", "scaas/scaas-node:local", "addresses", "--config",
        "/etc/scaas-node/node.toml", env=env,
    )  # fmt: skip
    lane = re.findall(r"0x[0-9a-fA-F]{40}", p.stdout)
    check(len(lane) >= 1, f"the node's lane 0 at {lane[0] if lane else '?'}")
    sh(
        "cast", "send", "--rpc-url", SIGNER, "--private-key", f"0x{K[1]:064x}", "--legacy", lane[0], "--value", "100ether",
        quiet=True,
    )  # fmt: skip
    check(
        int(rpc(SIGNER, "eth_getBalance", [lane[0], "latest"]), 16) > 0,
        "the lane holds gas (100 ETH of the test chain)",
    )
    secret("gateway.secret", secrets.token_hex(24))
    secret("relay.key", secrets.token_hex(24))
    save(ports=ports, lane=lane[0])
    done("files")


def other_set():
    sets = ["n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384", "n2816-kmax65536"]
    return sets[(sets.index(SET) + 1) % len(sets)]


# ------------------------------------------------------------------ the stand-in pull endpoint (controller call 3)


def g_standin():
    """The legacy pull path's stand-in, as the node e2e's: node_config (the run's token), an empty relay_poll, claim and
    report; a request without the run's API key is refused 401 (F4). On the copy network's host address, never loopback."""
    st, key = state(), secret("relay.key").decode()
    port = st["ports"]["standin"]
    logf = open(os.path.join(T, "standin.log"), "a", buffering=1)  # noqa: SIM115 (the server's lifetime)

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("content-length") or 0)
            body = json.loads(self.rfile.read(min(n, 1 << 20)) or b"{}")
            m = re.match(r"^/json/2/([\w.]+)/(\w+)$", self.path)
            if self.headers.get("authorization") != f"Bearer {key}":
                logf.write(f"refused {self.path} (API key)\n")
                return self.answer(401, {"error": "API key refused"})
            if not m:
                return self.answer(404, {"error": "unknown route"})
            model, method = m.groups()
            logf.write(f"{model}/{method}\n")
            if (model, method) == ("blockchain.chain", "node_config"):
                out = {
                    "evm_chain_number": body.get("evm_chain_number"),
                    "finality_mode": "depth",
                    "finality_depth": 0,
                    "finality_quorum": 1,
                    "indexed_block": 0,
                    "tokens": [{"address": st["token"], "decimals": 6}],
                    "journal_max_nonce": None,
                    "inflight": [],
                    "receiving_addresses": [],
                }
            elif method == "relay_poll":
                out = []
            elif method == "relay_claim":
                out = body.get("job_ids", [])
            elif method in ("relay_report", "balance_report"):
                out = {"ok": True, "stale": False, "mismatch": 0}
            else:
                out = {"error": "unexpected"}
            self.answer(200, out)

        def answer(self, code, obj):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

    srv = http.server.ThreadingHTTPServer((HOST_ON_NET, port), H)
    say(f"stand-in pull endpoint on {HOST_ON_NET}:{port} (the copy network's host address)")
    srv.serve_forever()


# ------------------------------------------------------------------ the bundle


def bundle_env(**over):
    """The compose environment: paths and ports in the variables docker/env.example names, the node's three secret
    variables from E2E_DIR (passed by name), nothing else."""
    st, f = state(), os.path.join(T, "files")
    e = {k: v for k, v in os.environ.items() if not k.startswith(("SCAAS_", "COMPOSE_", "PQZ_SET"))}
    e.update(
        PQZ_SET=SET,
        SCAAS_NODE_GATEWAY_PORT=str(st["ports"]["gateway"]),
        SCAAS_PQZ_VERIFIER_PORT=str(st["ports"]["verifier"]),
        SCAAS_NODE_CONFIG_PATH=os.path.join(f, "node.toml"),
        SCAAS_NODE_LANE_KEYSTORE_PATH=os.path.join(f, "lane.json"),
        SCAAS_PQZ_VERIFIER_CONFIG_PATH=os.path.join(f, "pqz-verifier.toml"),
        SCAAS_PQZ_VERIFIER_KEYSTORE_PATH=os.path.join(f, "verifier.json"),
        SCAAS_PQZ_VERIFIER_PASSWORD_PATH=os.path.join(f, "verifier.password"),
        SCAAS_GATEWAY_SECRET=secret("gateway.secret").decode(),
        SCAAS_KEYSTORE_PASSPHRASE=secret("lane.passphrase").decode(),
        SCAAS_RELAY_API_KEY=secret("relay.key").decode(),
    )
    for k, v in over.items():
        if v is None:
            e.pop(k, None)
        else:
            e[k] = v
    return e


def override():
    """Controller call 6: the two services also on the copy's network, by a run-time override (the shipped file has no
    line for it)."""
    p = os.path.join(T, "override.yml")
    if not os.path.exists(p):
        write(
            p,
            f"networks:\n  copy:\n    external: true\n    name: {NET}\nservices:\n"
            "  scaas-node:\n    networks: [bundle, copy]\n  scaas-pqz-verifier:\n    networks: [bundle, copy]\n",
        )
    return p


def compose(*a, project=PROJECT, env=None, profiles=("node", "verifier"), extra=()):
    # --env-file /dev/null: an operator's docker/.env is never read here (review B-10)
    args = ["docker", "compose", "-p", project, "--env-file", "/dev/null", "-f", os.path.join(D, "docker-compose.yml")]
    args += ["-f", override()]
    for x in extra:
        args += ["-f", x]
    for p in profiles:
        args += ["--profile", p]
    return subprocess.run(args + list(a), check=False, capture_output=True, text=True, env=env or bundle_env())


def up(profiles, project=PROJECT, env=None, extra=(), timeout=240):
    p = compose(
        "up", "-d", "--wait", "--wait-timeout", str(timeout), project=project, env=env, profiles=profiles, extra=extra
    )
    return p.returncode == 0, p.stderr[-800:]


def down(project=PROJECT, env=None, volumes=False, extra=()):
    """Stop the project's containers; `volumes` also removes its named volume (the node's store)."""
    compose("down", *(["-v"] if volumes else []), "--timeout", "20", project=project, env=env, extra=extra)


def cid(service, project=PROJECT):
    p = sh("docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}",
           "--filter", f"label=com.docker.compose.service={service}", check_rc=False)  # fmt: skip
    return p.stdout.split()[0] if p.stdout.split() else None


def inspect(c):
    return json.loads(sh("docker", "inspect", c).stdout)[0]


def logs(c):
    p = sh("docker", "logs", c, check_rc=False)
    return p.stdout + p.stderr


def store_init(project=PROJECT, env=None, extra=()):
    p = compose("run", "--rm", "--no-deps", "scaas-node", "store", "init", "--config", "/etc/scaas-node/node.toml",
                project=project, env=env, profiles=("node",), extra=extra)  # fmt: skip
    return p.returncode == 0, (p.stdout + p.stderr)[-400:]


def started(c, ua):
    """The verifier's start line names `ua` (hex, no 0x)."""
    m = re.search(r"verifier=(0x[0-9a-f]{64})", ANSI.sub("", logs(c))) if c else None
    return bool(m) and m.group(1)[2:] == ua


def g_bundle():
    st = state()
    down(volumes=True)  # a rerun starts from no store
    ok, out = store_init()
    check(
        ok,
        f"store init (a one-off container of the node, project {PROJECT}): {out.strip().splitlines()[-1][:120] if out.strip() else ''}",
    )
    # stage 4: the three modes (P16)
    for prof, has, hasnt in (
        (("verifier",), "scaas-pqz-verifier", "scaas-node"),
        (("node",), "scaas-node", "scaas-pqz-verifier"),
        (("node", "verifier"), None, None),
    ):
        ok, err = up(prof)
        names = sorted(s for s in ("scaas-node", "scaas-pqz-verifier") if cid(s))
        if has:
            check(
                ok and names == [has],
                f"--profile {prof[0]}: {has} healthy, no {hasnt} container ({names}) {'' if ok else err}",
            )
        else:
            check(ok and len(names) == 2, f"both profiles: both healthy on one network ({names}) {'' if ok else err}")
        if has:
            down()
    nc, vc = cid("scaas-node"), cid("scaas-pqz-verifier")
    ni, vi = inspect(nc), inspect(vc)
    # P4: nothing of the verifier's in the node's container, and the reverse
    vsec = [m["Source"] for m in vi["Mounts"]]
    nsec = [m["Source"] for m in ni["Mounts"]]
    check(not set(vsec) & set(nsec), f"P4: no mount shared ({len(nsec)} node, {len(vsec)} verifier)")
    check(
        not any("verifier" in m["Destination"] or "pqz-verifier" in m["Source"] for m in ni["Mounts"]),
        "P4: the node has no mount of the verifier's",
    )
    check(
        not any(e.startswith("SCAAS_PQZ_VERIFIER") for e in ni["Config"]["Env"]),
        "P4: the node has no variable of the verifier's",
    )
    check(
        not any(
            e.split("=")[0] in ("SCAAS_GATEWAY_SECRET", "SCAAS_KEYSTORE_PASSPHRASE", "SCAAS_RELAY_API_KEY")
            for e in vi["Config"]["Env"]
        )
        and not any("node" in m["Destination"] and "/run/secrets" in m["Destination"] for m in vi["Mounts"]),
        "P4: the verifier has none of the node's (lane keystore, passphrase, gateway secret, pull API key)",
    )
    # the positive control first (review B-11 b): the same probe finds the node's own secret
    p = sh("docker", "exec", nc, "bash", "-c", "test -e /run/secrets/node_lane_keystore", check_rc=False)
    check(p.returncode == 0, "P4 control: the probe finds the node's own lane keystore")
    for path in ("/run/secrets/verifier_keystore", "/run/secrets/verifier_password"):
        p = sh("docker", "exec", nc, "bash", "-c", f"test -e {path}", check_rc=False)
        check(p.returncode != 0, f"P4: the node container cannot read {path}")
    # P19: the password's bytes nowhere in the verifier container's inspect; positive control: the same search finds a
    # marker variable set on a container (the node's gateway secret, in the node's inspect)
    raw_v, raw_n = json.dumps(vi), json.dumps(ni)
    check(secret("gateway.secret").decode() in raw_n, "P19 control: the search finds a variable's value in an inspect")
    check(
        secret("verifier.password").decode() not in raw_v, "P19: the password appears nowhere in the verifier's inspect"
    )
    check(
        [e for e in vi["Config"]["Env"] if e.startswith("SCAAS_")]
        == ["SCAAS_PQZ_VERIFIER_PASSWORD_FILE=/run/secrets/verifier_password"],
        "P19, P21: the verifier's one variable is the password file's path",
    )
    # P5: uids, read-only root, capabilities, no-new-privileges
    for c, i, uid in ((nc, ni, NODE_UID), (vc, vi, VERIFIER_UID)):
        name = i["Name"].lstrip("/")
        u = sh("docker", "exec", c, "id", "-u", check_rc=False).stdout.strip()
        w = sh("docker", "exec", c, "bash", "-c", "echo x > /probe", check_rc=False)
        hc = i["HostConfig"]
        check(u == str(uid) and i["Config"]["User"] == f"{uid}:{uid}", f"P5: {name} runs as uid {u}")
        check(hc["ReadonlyRootfs"] and w.returncode != 0, f"P5: {name}'s root file system is read-only")
        check(
            hc["CapDrop"] == ["ALL"] and "no-new-privileges:true" in hc["SecurityOpt"],
            f"P5: {name} drops every capability, no-new-privileges",
        )
        # P6: limits, restart, logs as inspected
        check(
            hc["Memory"] > 0
            and hc["NanoCpus"] > 0
            and hc["RestartPolicy"] == {"Name": "on-failure", "MaximumRetryCount": 3}
            and hc["LogConfig"]["Type"] == "json-file"
            and hc["LogConfig"]["Config"].get("max-size"),
            f"P6: {name}: memory {hc['Memory'] >> 20} MiB, {hc['NanoCpus'] / 1e9:g} CPUs, on-failure:3, json-file bounded",
        )
    # P17: the node reaches the verifier by name; the published ports on loopback only
    p = sh("docker", "exec", nc, "bash", "-c", "exec 3<>/dev/tcp/scaas-pqz-verifier/8547", check_rc=False)
    check(p.returncode == 0, "P17: the node reaches the verifier by its service name")
    for c, i in ((nc, ni), (vc, vi)):
        b = [x for v in (i["NetworkSettings"]["Ports"] or {}).values() if v for x in v]
        check(
            b and all(x["HostIp"] == "127.0.0.1" for x in b),
            f"P17: {i['Name'].lstrip('/')} published on 127.0.0.1 only ({[x['HostPort'] for x in b]})",
        )
    for port in (st["ports"]["gateway"], st["ports"]["verifier"]):
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.close()
    check(True, "P17: both published ports answer on the host's loopback")
    check(started(vc, st["uas"]["verifier"]), f"the verifier's start line names its UA {st['uas']['verifier'][:16]}…")
    down()
    f = os.path.join(T, "files")
    # D-2: the seed file's source through docker/docker-compose.seed.yml, alone (one change: the key source)
    se = bundle_env(SCAAS_PQZ_VERIFIER_CONFIG_PATH=os.path.join(f, "pqz-verifier-seed.toml"),
                    SCAAS_PQZ_VERIFIER_SEED_PATH=os.path.join(f, "seed.words"))  # fmt: skip
    ok, err = up(("verifier",), project=PROJECT + "-seed", env=se, extra=(SEED_OVERRIDE,))
    c = cid("scaas-pqz-verifier", PROJECT + "-seed")
    check(ok and started(c, st["uas"]["seed"]), f"D-2: the verifier from a seed file: healthy, its UA {st['uas']['seed'][:16]}… {'' if ok else err}")  # fmt: skip
    if c:
        env_v = [e for e in inspect(c)["Config"]["Env"] if e.startswith("SCAAS_")]
        check(env_v == ["SCAAS_PQZ_VERIFIER_MNEMONIC_FILE=/run/secrets/verifier_seed"], f"D-2, P21: its one variable is the seed file's path {env_v}")  # fmt: skip
        check(
            secret("seed.words").decode() not in json.dumps(inspect(c)), "D-2: the seed appears nowhere in its inspect"
        )
    down(PROJECT + "-seed", se)
    # D-3: a node.toml naming fee_file, the fee file mounted beside it by docker-compose.fee.yml from SCAAS_NODE_FEE_PATH
    fe = bundle_env(
        SCAAS_NODE_CONFIG_PATH=os.path.join(f, "node-fee.toml"), SCAAS_NODE_FEE_PATH=os.path.join(f, "node.fee.toml")
    )
    ok, out = store_init(PROJECT + "-fee", fe, extra=(FEE_OVERRIDE,))
    ok = ok and up(("node",), project=PROJECT + "-fee", env=fe, extra=(FEE_OVERRIDE,))[0]
    c = cid("scaas-node", PROJECT + "-fee")
    lg = ANSI.sub("", logs(c)) if c else ""
    check(ok and "FEE_FILE" not in lg, f"D-3: a node whose node.toml names fee_file: healthy with the fee file beside it {'' if ok else lg[-200:]}")  # fmt: skip
    down(PROJECT + "-fee", fe, volumes=True, extra=(FEE_OVERRIDE,))
    # stage 6: P7's and P10's negatives, one change each against the healthy control
    negs = [
        ("P7: a verifier pinning another chain_id", ("verifier",), bundle_env(SCAAS_PQZ_VERIFIER_CONFIG_PATH=os.path.join(f, "pqz-verifier-chain.toml")), "scaas-pqz-verifier", f"is not chain {st['chain_id'] + 1}"),
        ("P10: a [releases] row of another set", ("verifier",), bundle_env(SCAAS_PQZ_VERIFIER_CONFIG_PATH=os.path.join(f, "pqz-verifier-otherset.toml")), "scaas-pqz-verifier", f"this build verifies {SET} only"),
        ("P7: a node whose store was not created", ("node",), bundle_env(), "scaas-node", "node.db not found"),
        ("P7: a node whose pull API key variable is unset", ("node",), bundle_env(SCAAS_RELAY_API_KEY=None), "scaas-node", "env SCAAS_RELAY_API_KEY not set"),
        ("P7: a node whose pull API key variable is set but empty", ("node",), bundle_env(SCAAS_RELAY_API_KEY=""), "scaas-node", "401 Unauthorized"),
        # review B-2: the crates' example binds (loopback): the service starts, and is never healthy
        ("P7: a verifier whose configuration binds loopback", ("verifier",), bundle_env(SCAAS_PQZ_VERIFIER_CONFIG_PATH=os.path.join(f, "pqz-verifier-loopback.toml")), "scaas-pqz-verifier", "bind=127.0.0.1:8547"),
        ("P7: a node whose gateway binds loopback", ("node",), bundle_env(SCAAS_NODE_CONFIG_PATH=os.path.join(f, "node-loopback.toml")), "scaas-node", "bind=127.0.0.1:8547"),
        # review B-13: an unset path variable mounts /dev/null, refused by the service's own error
        ("P7: a node with SCAAS_NODE_CONFIG_PATH unset", ("node",), bundle_env(SCAAS_NODE_CONFIG_PATH=None), "scaas-node", "missing field `store`"),
        ("P7: a verifier with SCAAS_PQZ_VERIFIER_KEYSTORE_PATH unset", ("verifier",), bundle_env(SCAAS_PQZ_VERIFIER_KEYSTORE_PATH=None), "scaas-pqz-verifier", "not a regular file"),
        # review D-3: the mounted fee file is the one the node reads (one naming another chain is refused)
        ("D-3: a node whose fee file names another chain", ("node",), bundle_env(SCAAS_NODE_CONFIG_PATH=os.path.join(f, "node-fee.toml"), SCAAS_NODE_FEE_PATH=os.path.join(f, "node-unknown.fee.toml")), "scaas-node", "FEE_FILE_UNKNOWN_CHAIN"),
        # review R1 D-10: a node.toml naming fee_file without the fee override (one change against the D-3 control):
        # nothing beside node.toml, the node's own refusal, never an empty fee table
        ("D-10: a node whose node.toml names a fee file, the fee override left out", ("node",), bundle_env(SCAAS_NODE_CONFIG_PATH=os.path.join(f, "node-fee.toml"), SCAAS_NODE_FEE_PATH=os.path.join(f, "node.fee.toml")), "scaas-node", "FEE_FILE_MISSING"),
    ]  # fmt: skip
    pw0444 = os.path.join(f, "verifier.password.0444")
    sh(
        "docker", "run", "--rm", "--memory", "64m", "--network", "none", "-v", f"{T}:/t", HELPER, "sh", "-c",
        f"cp /t/files/verifier.password /t/files/verifier.password.0444 && chown {VERIFIER_UID}:{VERIFIER_UID} "
        "/t/files/verifier.password.0444 && chmod 0444 /t/files/verifier.password.0444",
    )  # fmt: skip
    negs.append(
        (
            "P20: the password file at mode 0444",
            ("verifier",),
            bundle_env(SCAAS_PQZ_VERIFIER_PASSWORD_PATH=pw0444),
            "scaas-pqz-verifier",
            "group or other permission bits set",
        )
    )
    # D-2: the seed override with a keystore still named in the configuration: both sources, refused
    both = bundle_env(SCAAS_PQZ_VERIFIER_CONFIG_PATH=os.path.join(f, "pqz-verifier-both.toml"),
                      SCAAS_PQZ_VERIFIER_SEED_PATH=os.path.join(f, "seed.words"))  # fmt: skip
    negs.append(
        ("D-2: the seed override and a keystore both named", ("verifier",), both, "scaas-pqz-verifier", "both named")
    )
    for what, prof, env, svc, want in negs:
        project = PROJECT + "-neg"
        extra = {"D-2": (SEED_OVERRIDE,), "D-3": (FEE_OVERRIDE,)}.get(what[:3], ())
        # a store first, but where the configuration itself is the refused part (it stops store init too)
        if svc == "scaas-node" and not any(x in what for x in ("store", "CONFIG_PATH unset", "fee file")):
            ok, out = store_init(project, env, extra)
            if not ok:
                check(False, f"{what}: store init: {out[-160:]}")
                continue
        t0, n0 = time.time(), len(read(os.path.join(T, "standin.log")))
        ok, _ = up(prof, project=project, env=env, timeout=90, extra=extra)
        c = cid(svc, project)
        lg = ANSI.sub("", logs(c)) if c else ""
        check(
            not ok and (want is None or want in lg),
            f"{what}: never healthy ({int(time.time() - t0)} s){'; ' + want if want else ''}",
        )
        if svc == "scaas-node" and "empty" in what:
            check("refused" in read(os.path.join(T, "standin.log"))[n0:], f"{what}: the stand-in refused the empty key")
        down(project, env, volumes=True, extra=extra)
    ok, out = store_init()  # the control again: healthy with the run's files
    ok, err = up(("node", "verifier"))
    check(ok, "the control after the negatives: both healthy again " + ("" if ok else err))
    down()
    done("bundle")


# ------------------------------------------------------------------ Task 7: the verdicts


TRANSFER_F = ["p", "validUntilBlock", "shieldIn", "fromUA", "keyVersion", "toUA", "beneficiaryUA", "salt", "ownTag", "u",
              "vTo", "vFrom", "vAuditor", "uFrom", "sealedMemo", "openingTo", "openingAuditor"]  # fmt: skip


def hx(b):
    return "0x" + b.hex()


def named_args(pl, node=False):
    """PqzTransferArgs by its field names: for the service (spec §11.2: `p` and `keyVersion` JSON numbers, the uint256
    words decimal strings), or for the node's gateway (`node`: every integer a decimal string, job-api.md); bytes in hex."""
    out = {}
    for k, v in zip(TRANSFER_F, pl):
        if k == "salt":
            out[k] = hx(v[:16])
        elif k.startswith("opening"):
            out[k] = {"mlkemCt": hx(v[0]), "x25519Eph": hx(bytes(32) if v[1] == 0 else v[1]), "sealedSeed": hx(v[2])}
        elif isinstance(v, int):
            out[k] = v if k in ("p", "keyVersion") and not node else str(v)
        else:
            out[k] = hx(v)
    return out


def named_aud(a, node=False):
    """The auditor a payment names (ABS-0001, `E.named_aud`'s three words) by its field names, as `named_args` writes integers."""
    return {"auditorUA": hx(a[0]), "auditorKeyVersion": str(a[1]) if node else a[1], "auditorCheck": a[2]}


def peak(c):
    """A container's memory peak since its start, in bytes (cgroup v2 `memory.peak`, read inside it)."""
    p = sh("docker", "exec", c, "cat", "/sys/fs/cgroup/memory.peak", check_rc=False) if c else None
    return int(p.stdout) if p and p.returncode == 0 and p.stdout.strip().isdigit() else None


def g_summary():
    """The run's record lines (addresses, UAs, transaction hashes, image ids; never a key or a secret)."""
    st = state()
    img = {i: sh("docker", "image", "inspect", "-f", "{{.Id}}", i).stdout.strip()
           for i in ("scaas/scaas-node:local", f"scaas/scaas-pqz-verifier:{SET}")}  # fmt: skip
    say(f"record: set {SET}; images {img}")
    say(
        f"record: chain {st['chain_id']}, block 0 {st['block0']}, chain_uid {st['chain_uid']}, gas limit {st['gas_limit']:,}"
    )
    say(f"record: registry {st['registry']} (generation {st['registry_generation']}), factory {st['factory']}, "
        f"release kind 4 {st['release']}, token {st['token']}")  # fmt: skip
    say(f"record: UAs {st['uas']}; the node's lane {st['lane']}")
    say(f"record: RPC: the verifier {PROXY} (the copy's nginx: 10 r/s per address, burst 20, 8 at once), the node "
        f"{SIGNER}, the harness {SIGNER}")  # fmt: skip
    for r in st.get("gas", []):
        say(f"record: gas {r['shape']}: tx {r['tx']} block {r['block']}: receipt {r['receipt']:,}, estimate {r['estimate']:,}, "
            f"block {r['block_gas']:,} with {r['fillers']} fillers of {r['filler']:,}: regular {r['regular']:,}, state {r['state']:,}")  # fmt: skip
    n = st.get("node_relayed") or {}
    if n:
        say(
            f"record: relayed by the node: tx {n['tx']} block {n['block']}: receipt {n['receipt']:,}, its block {n['block_gas']:,} ({n['txs_in_block']} tx)"
        )
    # two starts, two workloads (review R1 D-8): each peak is since its own start, the keystore's scrypt in both
    say(f"record: memory peaks: first start, two verdicts at once asked of the verifier directly {st.get('peaks_two')}; "
        f"second start, the node's relayed debit then the Q10 verdicts one at a time {st.get('peaks')}")  # fmt: skip
    done("summary")


def holds_signature(text):
    """A run of 256 hex digits or more (an ML-DSA-65 signature is 6,618), with or without 0x: Negative 2's search of the
    second verifier's answer and log (test_bundle.py's HarnessStatic holds its fixtures)."""
    return re.search(r"[0-9a-fA-F]{256,}", text) is not None


def post(url, body, headers=None, timeout=120):
    req = urllib.request.Request(
        url, json.dumps(body).encode(), {"content-type": "application/json", **(headers or {})}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw[:300].decode(errors="replace")}


def num(x):
    return int(x, 0) if isinstance(x, str) else int(x)


def sv_of(ans):
    v, s = ans["pqzVerdict"], ans["pqzVerdictSig"]
    b = lambda x: bytes.fromhex(x[2:])
    return [
        [v["token"], num(v["chainId"]), b(v["proofSystemId"]), b(v["statementHash"]), b(v["proofHash"]), num(v["pqzVerifierEpoch"]), num(v["validUntil"])],
        [b(s["keyData"]), b(s["signature"]), []],
    ]  # fmt: skip


FILLER = bytes([1]) * 20_000  # a self-send's calldata: regular gas only (no account, slot or code is created)


def filler_gas(E, filler):
    return int(E.rpc("eth_estimateGas", [{"from": filler.addr, "to": filler.addr, "data": "0x" + FILLER.hex()}]), 16)


def raw_tx(E, sender, to, data, gas):
    """A legacy transaction signed (E.Sender.send signs, sends and waits: the pairing below sends several in one block)."""
    fee = int(E.rpc("eth_getBlockByNumber", ["latest", False])["baseFeePerGas"], 16)
    raw = E.legacy_tx(sender.key, sender.nonce, 2 * fee + 10**9, gas, to, 0, data, E.CTX[0])
    sender.nonce += 1
    return "0x" + raw.hex()


def raw_send(E, sender, to, data, gas):
    return E.rpc("eth_sendRawTransaction", [raw_tx(E, sender, to, data, gas)])


def next_block():
    """Wait for a new head (2 s Clique blocks): what is sent right after it lands in the next block together."""
    n0, t0 = int(rpc(SIGNER, "eth_blockNumber"), 16), time.time()
    while int(rpc(SIGNER, "eth_blockNumber"), 16) == n0 and time.time() - t0 < 30:
        time.sleep(0.05)


def receipt(h, deadline=120):
    t0 = time.time()
    while not (r := rpc(SIGNER, "eth_getTransactionReceipt", [h])):
        if time.time() - t0 > deadline:
            raise RuntimeError(f"no receipt for {h}")
        time.sleep(1)
    return r


def block_of(rc):
    b = rpc(SIGNER, "eth_getBlockByNumber", [rc["blockNumber"], False])
    return int(b["gasUsed"], 16), [t.lower() for t in b["transactions"]]


def split(used, fill, blk):
    """Q10's split of one debit (receipt `used` = regular + state, EIP-8037) sent in one block with fillers of `fill` regular
    gas in all and no state gas: the block's gasUsed `blk` is max(regular sum, state sum). With `fill` >= `used`, the
    regular sum is the larger whatever the split (state <= used <= fill <= regular + fill), so regular = blk - fill."""
    assert fill >= used, (fill, used)
    return blk - fill, used - blk + fill


def paired(E, sender, filler, to, data, shape):
    """The debit `data` sent in one block with self-sends of `filler` whose regular gas adds up to more than the debit's
    whole estimate; its row, or None when they landed apart (the debit still landed: the caller commits it)."""
    est = int(E.rpc("eth_estimateGas", [{"from": sender.addr, "to": to, "data": "0x" + data.hex()}]), 16)
    gl = int(E.rpc("eth_getBlockByNumber", ["latest", False])["gasLimit"], 16)
    fg = filler_gas(E, filler)
    raws = [raw_tx(E, filler, filler.addr, FILLER, fg) for _ in range(est * 11 // 10 // fg + 1)]
    raws.append(raw_tx(E, sender, to, data, min(gl, est * 3 // 2 + 300_000)))
    next_block()
    *hfs, hd = [E.rpc("eth_sendRawTransaction", [r]) for r in raws]
    rfs, rd = [receipt(h) for h in hfs], receipt(hd)
    blk, txs = block_of(rd)
    fill = sum(int(r["gasUsed"], 16) for r in rfs)
    row = {"shape": shape, "tx": hd, "block": int(rd["blockNumber"], 16), "status": int(rd["status"], 16),
           "receipt": int(rd["gasUsed"], 16), "estimate": est, "fillers": len(hfs), "filler": fill,
           "block_gas": blk, "txs_in_block": len(txs)}  # fmt: skip
    if {r["blockNumber"] for r in rfs} != {rd["blockNumber"]} or len(txs) != len(hfs) + 1 or fill < row["receipt"]:
        say(f"… {shape}: the fillers and the debit landed apart (debit block {row['block']}, {len(txs)} txs): again")
        return rd, None
    row["regular"], row["state"] = split(row["receipt"], fill, blk)
    return rd, row


def filler_control(E, filler):
    """The filler alone in its block: receipt = the block's gasUsed (its state gas is 0: max(r, 0) = r + 0)."""
    rf = receipt(raw_send(E, filler, filler.addr, FILLER, filler_gas(E, filler)))
    blk, txs = block_of(rf)
    used = int(rf["gasUsed"], 16)
    check(
        len(txs) == 1 and blk == used, f"Q10 control: the filler alone, receipt {used:,} = its block's gasUsed {blk:,}"
    )
    return used


def g_verdict():
    st = state()
    M, MP, E = scripts()
    sr, s3 = E.Sender(K[2]), E.Sender(K[3])
    pq = E.PQ()
    tok = st["token"]
    vurl = f"http://127.0.0.1:{st['ports']['verifier']}"
    gw = f"http://127.0.0.1:{st['ports']['gateway']}"
    auth = {"authorization": "Bearer " + secret("gateway.secret").decode()}
    # the holders and their class-3 keys (the same derivation as `chain` and mldsa_on_pqz.scoped)
    M.P.RUN = st["run_salt"].encode()
    hs = {}
    for n_ in ("alice", "bob"):
        seed = E.kc(MP.PRE, M.P.RUN, b"docker-bundle", n_)
        pk = pq.ml_pk(65, seed)
        ua = bytes.fromhex(st["uas"][n_])
        k3, s_, e_, _ = E.K.keygen(E.kc(MP.PRE, M.P.RUN, b"scoped", ua, E.hb(tok), E.W(0)))
        E.SCOPED[(ua, tok.lower())] = (k3, s_, e_)
        hs[n_] = E.UA(name=n_, kind=E.MLDSA65, seed=seed, pk=k3, s=s_, e=e_, ua=ua)
        got = E.words(E.call(E.REG[0], E.cd("uaOf(uint16,bytes)", ["w", "b"], E.MLDSA65, pk)))[0]
        check(got == ua, f"{n_}'s UA from its seed: {ua.hex()[:16]}…")
    vua, sua = bytes.fromhex(st["uas"]["verifier"]), bytes.fromhex(st["uas"]["second"])
    second = E.UA(name="second", kind=E.MLDSA65, seed=secret("second.xi"), ua=sua)
    own = E.UA(name="verifier", kind=E.MLDSA65, seed=secret("verifier.xi"), ua=vua)
    # what e2e.py's transfer builds: its last statement view and its debit calldata, kept here
    seen = {}
    cd0 = E.cd

    def cd(sig, ts, *vs):
        if sig == E.API["singleStmt"]:
            seen["pl"], seen["named"], seen["binding"] = vs[0], vs[1:4], vs[4]
        if sig == E.API["transferSingle"]:
            seen["parts"] = vs
        return cd0(sig, ts, *vs)

    E.cd = cd
    mode = {"ask": True}

    def ask(t, stmt, proof):
        seen["stmt"], seen["proof"] = stmt, proof
        if not mode["ask"]:
            return E.NO_VERDICT
        epoch = int.from_bytes(E.words(E.call(t, E.cd("pqzVerifyConfig()", [])), 4)[3], "big")
        req = {"token": t, "chainId": E.CTX[0], "op": {"entry": "mtxConfidentialTransferSingle", "args": named_args(seen["pl"]),
               **named_aud(seen["named"]), "binding": hx(seen["binding"])}, "statement": hx(stmt), "proof": hx(proof), "pqzVerifierEpoch": epoch}  # fmt: skip
        seen["req"] = req
        code, ans = post(vurl + "/v1/pqz-verdict", req)
        seen["answer"] = (code, ans)
        if code != 200:
            raise RuntimeError(f"verifier answered {code}: {str(ans)[:300]}")
        return sv_of(ans)

    E.verdict = ask
    ok, err = up(("node", "verifier"))
    check(ok, "the bundle up: both healthy " + ("" if ok else err))
    C = E.Client(tok, "bPQ")
    C.bal[hs["alice"].ua] = st["shielded"]
    rows, fill, node_row, peaks, peaks_two = [], None, None, {}, {}
    stop = heartbeat("verdict")
    try:
        # ---- the direct positive, Negative 1 against it first (same calldata, one change: the signature)
        _, data, _, _ = E.transfer(
            pq, sr, C, hs["alice"], hs["bob"], E.ZERO32, 100, False, "alice→bob 100 (direct)", send=False
        )
        pl, *named, proof, pauth, hint, sv = seen["parts"]
        check(
            sv[1][1] and len(sv[1][1]) == 3309 and not sv[1][0],
            "the bundle's verifier signed: an mldsa65 UASig (3,309 B, empty keyData)",
        )
        # P6 / review B-3: two verdicts asked at once (concurrency = 2), the memory peak read right after: since the
        # bundle's start, so with the start's scrypt (the keystore at SCRYPT_MAX) and two proofs verified together
        from concurrent.futures import ThreadPoolExecutor

        # the copy's proxy (10 r/s, burst 20) has just served the first verdict's reads: its bucket refills first
        time.sleep(3)
        with ThreadPoolExecutor(2) as ex:
            two = list(ex.map(lambda _: post(vurl + "/v1/pqz-verdict", seen["req"]), range(2)))
        why = [c if c == 200 else (c, str(a.get("error"))[:120]) for c, a in two]
        check(all(c == 200 for c, _ in two), f"P6: two verdicts asked at once, both signed ({why})")
        peaks_two = {svc: peak(cid(svc)) for svc in ("scaas-node", "scaas-pqz-verifier")}
        say(f"memory peaks after two verdicts at once (since the start; keystore scrypt n 2^18 r 8 p 4): {peaks_two}")
        vd = E.verdict_hashes(sv[0], E.CTX[1])[2]
        enc = lambda s: E.cd(
            E.API["transferSingle"], [E.TRANSFER_T] + E.PAY_T + [E.SV_T], pl, *named, proof, pauth, hint, s
        )
        rej = "0x" + E.sel("PqzVerdictRejected()").hex()

        def try_call(d):
            try:
                E.rpc("eth_call", [{"from": sr.addr, "to": tok, "data": hx(d), "gas": hex(st["gas_limit"])}, "latest"])
                return "ran"
            except RuntimeError as e:
                return str(e)

        own_sv = [sv[0], E.ml_sig(pq, own, E.P_VERDICT, vd)]
        neg_sv = [sv[0], E.ml_sig(pq, second, E.P_VERDICT, vd)]
        check(try_call(enc(sv)) == "ran", "control: the service's verdict, by eth_call: the token accepts")
        check(try_call(enc(own_sv)) == "ran", "control: the same form signed here by the verifier's own key: accepted")
        got = try_call(enc(neg_sv))
        check(
            rej[2:] in got.lower(),
            f"Negative 1: the second mldsa65 key's verdict (same fields, same form): PqzVerdictRejected() ({got[:80]})",
        )
        # ---- Negative 2: a second container of the same image holding the second key: registered, so it starts; it signs
        # nothing for the token. Asked before the debit lands: the same request, one change (the key), would be signed
        env2 = bundle_env(
            SCAAS_PQZ_VERIFIER_KEYSTORE_PATH=os.path.join(T, "files", "second.json"),
            SCAAS_PQZ_VERIFIER_PASSWORD_PATH=os.path.join(T, "files", "second.password"),
            SCAAS_PQZ_VERIFIER_PORT=str(st["ports"]["second"]),
        )
        ok, err = up(("verifier",), project=PROJECT + "-second", env=env2)
        check(
            ok,
            "Negative 2: the second key's container starts healthy (its UA is registered and cached) "
            + ("" if ok else err),
        )
        code, ans = post(f"http://127.0.0.1:{st['ports']['second']}/v1/pqz-verdict", seen["req"])
        c2 = cid("scaas-pqz-verifier", PROJECT + "-second")
        lg = logs(c2) if c2 else ""
        check(code != 200 and ans.get("error") == "NOT_THIS_VERIFIER" and not holds_signature(json.dumps(ans) + lg),
              f"Negative 2: {code} {ans.get('error')}; no signature in the answer or the log")  # fmt: skip
        down(PROJECT + "-second", env2)
        fill = filler_control(E, s3)
        shape = "direct: mldsa65 holder, mldsa65 verifier"
        for i in range(3):  # Q10: the debit and a filler in one block (a debit that lands apart is still a positive)
            if i:
                _, data, _, _ = E.transfer(
                    pq, sr, C, hs["alice"], hs["bob"], E.ZERO32, 10, False, "alice→bob 10 (direct, again)", send=False
                )
            rc, row = paired(E, sr, s3, tok, data, shape)
            C.commit()
            check(rc["status"] == "0x1", f"direct positive: {rc['transactionHash']}, the verifier UA {vua.hex()[:16]}…")
            if row:
                rows.append(row)
                break
        # ---- the relayed positive through the node's gateway: a classical envelope signer (test key 3), the holder and
        # the verifier mldsa65; the node asks the bundle's verifier
        mode["ask"] = False
        sg = E.Signed(tok, s3, pq, sr, 0)
        E.transfer(
            pq, sr, C, hs["alice"], hs["bob"], E.ZERO32, 50, False, "alice→bob 50 (relayed)", send=False, signed=sg
        )
        pl, *named, proof, pauth, hint, _ = seen["parts"]
        d = E.typed_digest("UAPqzTransferSingle", (tok, E.CTX[0], E.CTX[1]), sg.e, [pl, *named, proof, pauth, hint])
        ua_json = lambda s: {"keyData": hx(s[0]), "signature": hx(s[1]), "members": []}
        e = sg.e
        op = {"entry": "mtxConfidentialTransferSingle", "contract": "pqz", "token": tok,
              "envelope": {"from": hx(e[0]), "batch": str(e[1]), "nonce": str(e[2]), "validUntil": str(e[3]), "mode": e[4],
                           "relayer": E.ZERO, "fee": str(e[6]), "feeRecipient": E.ZERO},
              "args": {"args": named_args(pl, node=True), **named_aud(named, node=True), "proof": hx(proof), "pqzAuth": ua_json(pauth), "accHint": hx(hint),
                       "pqz_fee": str(E.fee_word(seen["stmt"]))},
              "auth": ua_json([b"", E.ecdsa(s3.key, d), []])}  # fmt: skip
        seen["op"] = op
        # Negative 3 first (the node holds nothing): the verifier profile down, the node up: the built refusal, no send
        down()
        ok, err = up(("node",))
        check(ok and cid("scaas-pqz-verifier") is None, "Negative 3: the node alone, no verifier container")
        n0 = int(rpc(SIGNER, "eth_getTransactionCount", [st["lane"], "pending"]), 16)
        code, ans = post(gw + "/v1/op", {"chain": E.CTX[0], "op": op}, auth)
        time.sleep(4)  # two blocks: a send would show in the lane's nonce, pending included (review B-11 c)
        n1 = int(rpc(SIGNER, "eth_getTransactionCount", [st["lane"], "pending"]), 16)
        check(ok and code >= 400 and "PQZ_VERDICT_MISSING" in json.dumps(ans) and n1 == n0,
              f"Negative 3: verifier down: {code} {str(ans)[:120]}; lane nonce {n0} → {n1}")  # fmt: skip
        down()  # a fresh node: it skips an endpoint for 20 s after one that did not answer (Negative 3's)
        ok, err = up(("node", "verifier"))
        check(ok, "both up for the relayed positive " + ("" if ok else err))
        b0 = int(rpc(SIGNER, "eth_blockNumber"), 16)
        code, ans = post(gw + "/v1/op", {"chain": E.CTX[0], "op": op}, auth)
        check(code in (200, 202), f"the gateway takes the relayed debit: {code} {str(ans)[:160]}")
        rc, t0 = None, time.time()
        while code in (200, 202) and rc is None and time.time() - t0 < 180:
            time.sleep(2)
            for bn in range(b0, int(rpc(SIGNER, "eth_blockNumber"), 16) + 1):
                for tx in rpc(SIGNER, "eth_getBlockByNumber", [hex(bn), True])["transactions"]:
                    if tx["from"].lower() == st["lane"].lower() and (tx.get("to") or "").lower() == tok.lower():
                        rc = rpc(SIGNER, "eth_getTransactionReceipt", [tx["hash"]])
        check(
            rc is not None and rc["status"] == "0x1",
            f"relayed positive: the node's lane sent {rc and rc['transactionHash']}, the token accepted",
        )
        if rc:
            C.commit()
            blk, txs = block_of(rc)
            node_row = {"shape": "relayed by the node's lane (the e2e positive)", "tx": rc["transactionHash"],
                        "block": int(rc["blockNumber"], 16), "receipt": int(rc["gasUsed"], 16), "block_gas": blk,
                        "txs_in_block": len(txs)}  # fmt: skip
        # Q10's relayed row: the same shape (test key 3's classical envelope, the holder, the verifier) relayed by test
        # key 2 with a filler in its block; the node's own debit above landed alone, so its block gives no split
        mode["ask"] = True
        shape = "relayed: classical envelope signer, mldsa65 holder, mldsa65 verifier"
        for _ in range(3):
            sg2 = E.Signed(tok, s3, pq, sr, 0)
            E.transfer(
                pq,
                sr,
                C,
                hs["alice"],
                hs["bob"],
                E.ZERO32,
                10,
                False,
                "alice→bob 10 (relayed, Q10)",
                send=False,
                signed=sg2,
            )
            pl, *named, proof, pauth, hint, sv2 = seen["parts"]
            p4 = [pl, *named, proof, pauth, hint]
            d2 = E.typed_digest("UAPqzTransferSingle", (tok, E.CTX[0], E.CTX[1]), sg2.e, p4)
            data2 = E.named_cd("UAPqzTransferSingle", sg2.e, p4, [b"", E.ecdsa(s3.key, d2), []], sv2)
            rc2, row = paired(E, sr, s3, tok, data2, shape)
            C.commit()
            check(rc2["status"] == "0x1", f"relayed (test key 2, Q10): {rc2['transactionHash']}")
            if row:
                rows.append(row)
                break
        check(len(rows) == 2, f"Q10: both gas rows measured, each debit paired with its fillers ({len(rows)} of 2)")
        peaks = {svc: peak(cid(svc)) for svc in ("scaas-node", "scaas-pqz-verifier")}
        say(f"memory peaks of the second start (the node's relayed debit, the Q10 verdicts one at a time): {peaks}")
        vlog = logs(cid("scaas-pqz-verifier"))
        check(tok.lower() in vlog.lower(), "the verifier's log names the token it signed for (the node asked it, F7)")
    finally:
        stop.set()
        E.cd = cd0
    save(gas=rows, filler=fill, node_relayed=node_row, peaks=peaks, peaks_two=peaks_two)
    for r in rows:
        say(f"gas {r['shape']}: receipt {r['receipt']:,} (estimate {r['estimate']:,}), block {r['block_gas']:,} with "
            f"{r['fillers']} fillers of {r['filler']:,} in all: regular {r['regular']:,}, state {r['state']:,}")  # fmt: skip
    if node_row:
        say(
            f"gas {node_row['shape']}: receipt {node_row['receipt']:,}, block {node_row['block_gas']:,} ({node_row['txs_in_block']} tx)"
        )
    done("verdict", E)


STAGES = dict(
    genesis=g_genesis,
    **{"wait-chain": g_wait_chain},
    deploy=g_deploy,
    chain=g_chain,
    files=g_files,
    standin=g_standin,
    bundle=g_bundle,
    verdict=g_verdict,
    summary=g_summary,
)

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in STAGES or not T:
        sys.exit(f"usage: E2E_DIR=<dir> {sys.argv[0]} {' | '.join(STAGES)}")
    STAGES[sys.argv[1]]()
