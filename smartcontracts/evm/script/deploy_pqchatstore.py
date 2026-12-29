#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""CTR-CHAT-0022's deploy path (spec 2026-11-21-avax-polkadot-arweave §5.3, C23; plan T6): `PqChatStore`, the `amsterdam`
build, through the deterministic deployer 0x4e59b448…956c with salt 0, so one address on every chain. The release data
(release-data/PqChatStore.json) pins the init-code hash, the runtime code hash, the CREATE2 address and the precompiles
(none). Each refusal is named CHATSTORE_*:
  CHATSTORE_RELEASE      the release data lacks a field, or its address is not the deployer's CREATE2 of the pinned init-code
                         hash with salt 0;
  CHATSTORE_INIT_HASH    the local build's init code is not the pinned one (another compiler setting gives another address
                         while the runtime hash still passes);
  CHATSTORE_RUNTIME_HASH the local build's runtime is not the pinned one;
  CHATSTORE_NO_DEPLOYER  the deployer's code is absent or not the deployer's (on Polkadot Hub it may be absent);
  CHATSTORE_CODE_HASH    the code at the pinned address is not the pinned runtime: before the send (someone deployed other
                         code there), after it, or at the probe; the pinned code already there is done, with no send;
  CHATSTORE_FORKCHECK    before any send (spec 2026-12-21-pq-kind-path KP-23, KP-24): a chain whose declared fork is not
                         amsterdam (forkcheck.set_gate's rule, FORKCHECK_SET_FORK; FORKCHECK_PROFILE without a chain
                         profile), then the live fork gate (fork_live_gate.py: FORK_NO_EIP2537, FORK_NO_EIP8037, the probe
                         built into <forge out> first) on the resolved pair (chain id, block 0), and at each send a
                         node reporting another pair (FORK_GATE_CHAIN, review R3-E-11); NET-EVM-0018's five checks no
                         longer gate a send (ARCH-POS-0033);
  CHATSTORE_SEND         no strict majority on the chain id, nonce or fees; the signed bytes are not the transaction asked;
                         no node took them, the nodes answered other hashes, the receipt failed or never came;
  CHATSTORE_FEE          the majority's priority fee is above the max fee (FEE_FACTOR x the majority's gas price);
  CHATSTORE_PROBE        the SSTORE2 write and read of the probe gave other bytes;
The book is written from reads at the `finalized` block once the transaction's block is final (review P3-8): the send is
decided at latest, the code hash and the probe's read taken at the final block; not final within the wait: CHATSTORE_SEND,
no entry, and a rerun sends nothing.
  CHATSTORE_BOOK         the chain's key (deploybook.py: chain-uids.json by the chain_uid derived from block 0 and the
                         chain id, NET-ALL-0022, else DEPLOY_NAME).
The chain's key names both its chain profile (src/chains/<key>/chain-profile.json) and its book (deployments/<key>.json, the deploybook
header, the entry under `PqChatStore`). Reads take the strict majority of the node list; a write sends the same signed bytes
to every node on the gated pair, each identified right before its own send, one whose identity read fails left out
(ARCH-POS-0015). Signing is cast's (`cast mktx`, its wallet options after `--`, e.g. `--account <name>`), the
chain id, nonce and fees given explicitly from the majority's reads, the signed bytes decoded and compared before any send.
  python3 -I script/deploy_pqchatstore.py deploy <rpc>[,<rpc>…] --out <forge out> [-- <cast wallet options>]
  python3 -I script/deploy_pqchatstore.py probe <rpc>[,<rpc>…] --out <forge out> [-- <cast wallet options>]
      the probes before a chain profile lists the store: the deployer's code, eth_getCode equal to the pinned bytes, an SSTORE2
      write and read (one storeMessage under PROBE_HINT, read back by storedAt); recorded as the book entry's `probe`
  scripts/capped python3 -I script/deploy_pqchatstore.py local --out <forge out>
      a fresh `anvil --hardfork amsterdam` as the chain `local-testnet` (no chain-profile file: amsterdam): deploy (sent),
      deploy again (done, no send), probe; books in a temp dir; the live fork gate once
  python3 -I script/deploy_pqchatstore.py local --out <forge out> --rpc <url>
      the same three steps on a running local anvil at amsterdam (a client's chain test, e.g. pqchat-core's), the key
      `local-pqchatstore-testnet` with no chain-profile file (forkcheck: amsterdam, nothing to check), its first account signing;
      the pinned code already there (a rerun on the same chain) is done with no send; an empty <url> is refused (the usage),
      a node that answers no account CHATSTORE_SEND
  python3 -I script/deploy_pqchatstore.py cases     prints the cases NET-EVM-0018 (4) runs at the chain's fork on the
      amsterdam artifact's bytes (generated here at each deploy, never a file edited by hand)
<forge out>: `forge build src/pqchat/PqChatStore.sol test/forkcheck --extra-output evm.legacyAssembly --out <dir>`.
UNAUDITED tooling."""

import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import deploybook  # noqa: E402
import fork_live_gate as G  # noqa: E402
import forkcheck as f  # noqa: E402

EVM = f.EVM
DEPLOYER = "0x4e59b44847b379578588920ca78fbf26c0b4956c"  # the deterministic CREATE2 deployer (NET-EVM-0005)
DEPLOYER_CODE = (  # its runtime: salt (32 B) ‖ init code in, the new address out
    "0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f580151560"
    "39578182fd5b8082525050506014600cf3"
)
SALT = "00" * 32
# type(IPqChat).interfaceId (its selectors XORed, forge's artifact; CTR-CHAT-0023 2026-11-23: a46bb0a4 -> 250cdb4a; CTR-CHAT-0025,
# `groupMode` in `PqChatSession`: -> 869305e0; the tree entries and views of CTR-CHAT-0026 / -0027, 67 selectors, checked
# 2026-11-25 against out/IPqChat.sol's methodIdentifiers on the re-review's G note: -> 7b7acc12; the TreeKEM path-less delta,
# `createSession` and `commit` with the new records: -> 8412b2f1; CTR-CHAT-0030's `entryRows` and `ENTRY_ROWS_MAX`:
# -> e9e2068a; ARCH-POS-0033, the session's `uint16 treeLeaves` in `createSession`: -> b069b703; `addPathList` in pages: -> 14633dda).
# Equal to the forge pin of PqChatTreeViews.t.sol (test_deploy_pqchatstore.py `the_ipqchat_id_is_the_forge_pin`, the path-less review's A-2)
IPQCHAT_ID = "14633dda"
NAME = "PqChatStore"
ARTIFACT = "PqChatStore.sol/PqChatStore.json"
RELEASE = "release-data/PqChatStore.json"
STORED_TOPIC = "0x50642adf71fc579730c87dc9ee28508e0192a61b3b170f9dad70ce3c2e54cbbe"  # PqChatStored(bytes8,uint256)
PROBE_HINT = bytes.fromhex("e8acd975480bd0a4")  # bytes8(keccak256("scaas.pqchatstore.probe"))
PROBE_ENV = b"scaas.pqchatstore.probe"
CAST = shutil.which("cast") or os.path.expanduser("~/.foundry/bin/cast")


class StoreError(Exception):
    """A named refusal: the message starts with its name."""


def keccak(hexdata):
    r = subprocess.run([CAST, "keccak"], input=hexdata, capture_output=True, text=True)
    if r.returncode:
        raise StoreError(f"CHATSTORE_RELEASE: cast keccak failed (rc {r.returncode})")
    return r.stdout.strip().lower()


def create2_address(init_hash):
    return "0x" + keccak("0xff" + DEPLOYER[2:] + SALT + init_hash[2:])[-40:]


# ---- ABI (the store's arguments and answers)


def word(n):
    return n.to_bytes(32, "big")


def _pad(b):
    return b + b"\0" * (-len(b) % 32)


def payload(v, hint, env):
    """abi.encode(uint8 v, bytes8 hint, bytes env): what storeMessage keeps, and its calldata after the selector."""
    return word(v) + hint.ljust(32, b"\0") + word(0x60) + word(len(env)) + _pad(env)


def abi_bytes(b):
    """A `bytes` return value."""
    return word(0x20) + word(len(b)) + _pad(b)


def abi_bytes_array(items):
    """A `bytes[]` return value."""
    heads, tails, at = b"", b"", 32 * len(items)
    for b in items:
        heads += word(at + len(tails))
        tails += word(len(b)) + _pad(b)
    return word(0x20) + word(len(items)) + heads + tails


# ---- the release data and the local build


def release_data(r):
    """The release data, its address the deployer's CREATE2 of its init-code hash at salt 0."""
    for k in ("initCodeHash", "runtimeCodeHash", "address"):
        if not isinstance(r.get(k), str) or not re.fullmatch(r"0x[0-9a-fA-F]+", r[k]):
            raise StoreError(f"CHATSTORE_RELEASE: no {k}")
    if not isinstance(r.get("precompiles"), list):
        raise StoreError("CHATSTORE_RELEASE: no precompiles list")
    if create2_address(r["initCodeHash"].lower()) != r["address"].lower():
        raise StoreError(
            f"CHATSTORE_RELEASE: {r['address']} is not the deployer's CREATE2 of the init-code hash, salt 0"
        )
    return r


def local_build(a, rel):
    if keccak(a["bytecode"]["object"]) != rel["initCodeHash"].lower():
        raise StoreError(f"CHATSTORE_INIT_HASH: the local build's init code is not {rel['initCodeHash'][:18]}…")
    if keccak(a["deployedBytecode"]["object"]) != rel["runtimeCodeHash"].lower():
        raise StoreError(f"CHATSTORE_RUNTIME_HASH: the local build's runtime is not {rel['runtimeCodeHash'][:18]}…")


# ---- the chain


def _read(nodes, method, params, pick):
    """The strict majority on `pick`'s value (forkcheck.agree)."""
    try:
        a = f.agree(nodes, method, params, pick)
    except f.ForkError as e:
        raise StoreError(f"CHATSTORE_SEND: {e}") from None
    if "error" in a:
        raise StoreError(f"CHATSTORE_SEND: {method} answered an error")
    return a["result"]


def chain_key(nodes, env):
    """The chain's key, book header (deploybook.py) and pair (chain id, block 0 hash): the pair the live gate passes on
    and every send is bound to (review R3-E-11)."""
    cid = _read(nodes, "eth_chainId", [], f.qty)
    block0 = _read(nodes, "eth_getBlockByNumber", ["0x0", False], lambda r: f.data(r["hash"]))
    try:
        key, name, net = deploybook.resolve(cid, block0, env)
        uid = deploybook.chain_uid(block0, cid)  # the header names the derived word (NET-ALL-0022), not block 0
    except (deploybook.BookError, ValueError) as e:
        raise StoreError(f"CHATSTORE_BOOK: {e}") from None
    return key, deploybook.header(key, name, cid, uid, net), (cid, block0)


def deployer_present(nodes):
    if _read(nodes, "eth_getCode", [DEPLOYER, "latest"], f.data) != DEPLOYER_CODE:
        raise StoreError(f"CHATSTORE_NO_DEPLOYER: no deterministic deployer code at {DEPLOYER} (NET-EVM-05)")


def code_hash(nodes, rel, tag="latest"):
    """The keccak of the code at the pinned address at block `tag`, None when there is none."""
    code = _read(nodes, "eth_getCode", [rel["address"], tag], f.data)
    return None if code == "0x" else keccak(code)


FINAL = "finalized"  # the block tag the book is written from (review P3-8); `local` (one anvil, no reorg) reads latest


def wait_final(nodes, n, tag, wait):
    """Waits (bounded: `wait` reads, 0.5 s apart) until block `tag` of a strict majority is at or past block `n`."""
    for i in range(wait):
        if tag == "latest" or _read(nodes, "eth_getBlockByNumber", [tag, False], lambda r: f.qty(r["number"])) >= n:
            return
        if i + 1 < wait:
            time.sleep(0.5)
    raise StoreError(f"CHATSTORE_SEND: block {n} is not final ({tag}) yet: no book entry; run again once it is")


FEE_FACTOR = 2  # the max fee per gas: this times the gas price a strict majority reports at least (review P2-1)
SIGNED = ("chainId", "nonce", "gas", "maxFeePerGas", "maxPriorityFeePerGas")


def _cast(args, url, what):
    r = subprocess.run([CAST] + args, capture_output=True, text=True, env=dict(os.environ, ETH_RPC_URL=url))
    if r.returncode:
        raise StoreError(
            f"CHATSTORE_SEND: cast {what} failed (rc {r.returncode}): {r.stderr.replace(url, '<rpc>')[:200]}"
        )
    return r.stdout.strip()


def decoded(raw):
    """`cast decode-tx` of signed bytes (offline)."""
    try:
        return json.loads(_cast(["decode-tx", raw], "", "decode-tx"))
    except json.JSONDecodeError:
        raise StoreError("CHATSTORE_SEND: cast decode-tx gave no JSON") from None


def cast_signer(url, wallet):
    """Signs with cast (`cast mktx`, the wallet options `wallet`) the transaction asked: its chain id, nonce, gas and fees
    explicit, so cast consults no node for them (review P2-1); the signed bytes are decoded and compared with it, signer
    included. The node URL goes through ETH_RPC_URL, never argv (`--ethsign` signs on that node). `sign.address()` is the
    signer (`--from`, else `cast wallet address` of the wallet options, once)."""
    who = {}

    def address():
        if "a" not in who:
            who["a"] = (wallet[wallet.index("--from") + 1] if "--from" in wallet
                        else _cast(["wallet", "address"] + wallet, url, "wallet address")).lower()  # fmt: skip
        return who["a"]

    def sign(tx):
        args = ["mktx", tx["to"], tx["data"], "--gas-limit", str(tx["gas"]), "--chain", str(tx["chainId"])]
        args += ["--nonce", str(tx["nonce"]), "--gas-price", str(tx["maxFeePerGas"])]
        args += ["--priority-gas-price", str(tx["maxPriorityFeePerGas"])]
        raw = _cast(args + wallet, url, "mktx")
        got = decoded(raw)
        try:
            bad = [k for k in SIGNED if f.qty(got.get(k)) != tx[k]]
            want = (("to", tx["to"]), ("input", tx["data"]), ("signer", address()))
            bad += [k for k, v in want if f.data(got.get(k)) != v.lower()]
            bad += [] if got.get("type") == "0x2" else ["type"]
        except f.BAD_ANSWER:
            bad = ["a field"]
        if bad:
            raise StoreError(f"CHATSTORE_SEND: the signed transaction is not the one asked ({', '.join(bad)})")
        return raw

    sign.address = address
    return sign


def _number(nodes, method, params):
    try:
        return f.majority_number(nodes, method, params)
    except f.ForkError as e:
        raise StoreError(f"CHATSTORE_SEND: {e}") from None


def receipt_fields(r):
    """A receipt's consensus fields, as voted on (review P2-2); None: no receipt yet."""
    if r is None:
        return None
    logs = [{"address": f.data(x["address"]), "topics": [f.data(t) for t in x["topics"]], "data": f.data(x["data"])}
            for x in r.get("logs") or []]  # fmt: skip
    ca = r.get("contractAddress")
    return {
        "status": f.qty(r["status"]),
        "blockHash": f.data(r["blockHash"]),
        "blockNumber": f.qty(r["blockNumber"]),
        "gasUsed": f.qty(r["gasUsed"]),
        "contractAddress": f.data(ca) if ca else None,
        "logs": logs,
    }


def send(nodes, sign, to, data, gas, pair, wait=600, say=print):
    """Signs once (at `gas`, default the estimate a strict majority reaches) the transaction whose chain id and nonce a strict
    majority gives (the chain id of the gated `pair`), its max fee FEE_FACTOR times the gas price a strict
    majority reports at least, its tip the priority fee a strict majority reports at least, refused above that max fee
    (CHATSTORE_FEE); sends the same bytes to each node on the gated pair, identified right before its own send
    (fork_live_gate.recipients; review R3-E-11: a node unidentified at the gate is no recipient), the reads' strict
    majority still over the whole list; returns (hash, receipt)."""
    if pair is None:
        raise StoreError("CHATSTORE_FORKCHECK: FORK_GATE_CHAIN: the send has no gated pair; nothing sent")
    cid = _read(nodes, "eth_chainId", [], f.qty)
    if cid != pair[0]:
        raise StoreError(f"CHATSTORE_SEND: the nodes now answer chain id {cid}, the chain resolved is {pair[0]}")
    nonce = _read(nodes, "eth_getTransactionCount", [sign.address(), "latest"], f.qty)
    cap = FEE_FACTOR * _number(nodes, "eth_gasPrice", [])
    tip = _number(nodes, "eth_maxPriorityFeePerGas", [])
    if tip > cap:
        raise StoreError(
            f"CHATSTORE_FEE: the priority fee {tip} is above the max fee {cap} ({FEE_FACTOR} x the majority's gas price)"
        )
    gas = gas or _number(nodes, "eth_estimateGas", [{"to": to, "data": data}])
    tx = {"to": to, "data": data, "gas": gas, "chainId": cid, "nonce": nonce, "maxFeePerGas": cap}
    raw = sign(dict(tx, maxPriorityFeePerGas=tip))
    try:
        answers = [n("eth_sendRawTransaction", [raw]) for n in G.recipients(nodes, *pair, say=say)]
    except G.Refused as e:
        raise StoreError(f"CHATSTORE_FORKCHECK: {e}") from None
    if not answers:
        raise StoreError(f"CHATSTORE_SEND: no node of {len(nodes)} reports the gated chain right before the send")
    hashes = set()
    for a in answers:
        try:
            hashes |= {f.data(a["result"])} if "result" in a else set()
        except f.BAD_ANSWER:
            raise StoreError("CHATSTORE_SEND: a node answered eth_sendRawTransaction with no hash") from None
    if len(hashes) != 1:
        raise StoreError(f"CHATSTORE_SEND: {len(hashes)} distinct hashes from {len(nodes)} nodes")
    h = hashes.pop()
    for _ in range(wait):  # a bounded wait for the majority's receipt
        try:
            rec = f.agree(nodes, "eth_getTransactionReceipt", [h], receipt_fields).get("result")
        except f.ForkError:
            rec = None
        if rec:
            if rec["status"] != 1:
                raise StoreError(f"CHATSTORE_SEND: {h} failed (status 0)")
            return h, rec
        time.sleep(0.5)
    raise StoreError(f"CHATSTORE_SEND: no receipt for {h}")


def _book(books, key, header, update):
    """deployments/<key>.json under `books`: its header checked, the entry under NAME updated by `update`."""
    p = os.path.join(books, "deployments", f"{key}.json")
    try:
        b = deploybook.check(json.load(open(p)), p) if os.path.exists(p) else dict(header)
    except deploybook.BookError as e:
        raise StoreError(f"CHATSTORE_BOOK: {e}") from None
    b[NAME] = update(b.get(NAME) or {})
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        json.dump(b, fh, indent=2)
        fh.write("\n")
    return b[NAME]


def _load(out, release):
    rel = release_data(json.load(open(release)))
    a = f.load_artifact(os.path.join(out, ARTIFACT))
    return rel, a


def gates(nodes, sign, out, key, pair, chain_profiles=None, say=print, live=None):
    """Before a send (KP-23, KP-24): the declared fork, as `set-gate` reads it (forkcheck.set_gate: FORKCHECK_SET_FORK; a key
    without a chain profile FORKCHECK_PROFILE, but the reset chain and a local anvil), then the live fork gate (`live`:
    the probe's build into `out` and fork_live_gate.gate over the node list, strict majority, on this chain). Refusals:
    CHATSTORE_FORKCHECK, nothing sent."""
    try:
        f.set_gate(key, chain_profiles or EVM)
    except f.ForkError as e:
        raise StoreError(f"CHATSTORE_FORKCHECK: {e}") from None
    try:
        say((live or live_gate)(nodes, sign.address(), out, pair))
    except G.Refused as e:
        raise StoreError(f"CHATSTORE_FORKCHECK: {e}") from None


def live_gate(nodes, sender, out, pair):
    """The probe built into `out` (the default build's chain profile), then the gate, every node asked (reads here take the strict
    majority of the list), on the pair the key was resolved by (chain_key), the one the sends are bound to."""
    G.build_probe(out)
    return G.gate(nodes, sender, True, pair[0], pair[1], out)


def deploy(
    nodes,
    sign,
    out,
    release=os.path.join(EVM, RELEASE),
    books=EVM,
    chain_profiles=None,
    env=os.environ,
    say=print,
    live=None,
    final=FINAL,
    final_wait=1800,
):
    """The deploy path; returns the book entry (`tx` None when the pinned code was there). Whether to send is read at latest
    (code there: no send); the book is written only from the code at the `final` block once the deploy's block is final."""
    rel, a = _load(out, release)
    local_build(a, rel)
    key, header, pair = chain_key(nodes, env)
    deployer_present(nodes)
    addr, tx = rel["address"].lower(), None
    have = code_hash(nodes, rel)
    if have is None:
        data = "0x" + SALT + a["bytecode"]["object"][2:]
        gates(nodes, sign, out, key, pair, chain_profiles, say, live)
        gas = _number(nodes, "eth_estimateGas", [{"to": DEPLOYER, "data": data}])
        tx, rec = send(nodes, sign, DEPLOYER, data, gas, pair, say=say)
        say(f"{key}: sent {tx}, gas {rec['gasUsed']}")
        wait_final(nodes, rec["blockNumber"], final, final_wait)
    elif have == rel["runtimeCodeHash"].lower():
        say(f"{key}: code already at {addr}, no send")
    have = code_hash(nodes, rel, final)
    if have != rel["runtimeCodeHash"].lower():
        where = "no code" if have is None else f"{have[:18]}…"
        raise StoreError(
            f"CHATSTORE_CODE_HASH: the code at {addr} at block {final} is not the pinned runtime ({where})"
        )
    entry = {
        "address": addr,
        "deployer": DEPLOYER,
        "salt": "0x" + SALT,
        "initCodeHash": rel["initCodeHash"].lower(),
        "runtimeCodeHash": rel["runtimeCodeHash"].lower(),
        "tx": tx,
    }
    keep = lambda old: {**old, **entry, "tx": tx or old.get("tx")}  # noqa: E731  (a later run keeps the sending tx)
    _book(books, key, header, keep)
    return entry


def probe(
    nodes,
    sign,
    out,
    release=os.path.join(EVM, RELEASE),
    books=EVM,
    env=os.environ,
    say=print,
    final=FINAL,
    final_wait=1800,
    chain_profiles=None,
    live=None,
    **_,
):
    """The probes before a chain profile lists the store; returns the book entry's `probe`, written from reads at the `final`
    block once the store's block is final."""
    rel, a = _load(out, release)
    key, header, pair = chain_key(nodes, env)
    gates(nodes, sign, out, key, pair, chain_profiles, say, live)
    deployer_present(nodes)
    addr = rel["address"].lower()
    if code_hash(nodes, rel, final) != rel["runtimeCodeHash"].lower():
        raise StoreError(f"CHATSTORE_CODE_HASH: eth_getCode at {addr} at block {final} is not the pinned runtime")
    ids, want = a["methodIdentifiers"], payload(1, PROBE_HINT, PROBE_ENV)
    h, rec = send(nodes, sign, addr, "0x" + ids["storeMessage(uint8,bytes8,bytes)"] + want.hex(), None, pair, say=say)
    hint = "0x" + PROBE_HINT.hex() + "00" * 24
    logs = [x for x in rec["logs"] if x["address"] == addr and x["topics"] == [STORED_TOPIC, hint]]
    if len(logs) != 1:
        raise StoreError(f"CHATSTORE_PROBE: {len(logs)} PqChatStored events of the probe hint in {h}")
    try:
        index = f.qty(logs[0]["data"])
    except f.BAD_ANSWER:
        raise StoreError(f"CHATSTORE_PROBE: the probe event's data in {h} is no index") from None
    wait_final(nodes, rec["blockNumber"], final, final_wait)
    call = "0x" + ids["storedAt(bytes8,uint256)"] + PROBE_HINT.ljust(32, b"\0").hex() + word(index).hex()
    got = _read(nodes, "eth_call", [{"to": addr, "data": call}, final], f.data)
    if got != "0x" + abi_bytes(want).hex():
        raise StoreError(f"CHATSTORE_PROBE: storedAt(probe hint, {index}) is not the bytes written")
    p = {"tx": h, "block": rec["blockNumber"], "index": index}
    say(f"{key}: probes ok (deployer, code hash, SSTORE2 write {h} and read at index {index})")
    _book(books, key, header, lambda old: dict(old or {"address": addr}, probe=p))
    return p


# ---- the local run: a local anvil at amsterdam (no sender runs before Amsterdam, KP-23)

LOCAL_FORK = "amsterdam"


def local(out, say=print, url=None):
    """On a fresh amsterdam anvil, or (`url`) on a running local amsterdam anvil the caller started and stops; the live fork
    gate passed once, before the first send."""
    key = "local-pqchatstore-testnet" if url is not None else "local-testnet"
    once = {}

    def live(nodes, sender, out_, pair):
        if "line" in once:
            return "the live fork gate passed earlier in this run"
        once["line"] = live_gate(nodes, sender, out_, pair)
        return once["line"]

    with (
        tempfile.TemporaryDirectory() as t,
        _running(url) if url is not None else f.Anvil(LOCAL_FORK) as rpc,
    ):
        try:
            frm = rpc("eth_accounts", [])["result"][0]
        except f.BAD_ANSWER:
            raise StoreError("CHATSTORE_SEND: the node answered no account to sign with (eth_accounts)") from None
        sign = cast_signer(rpc.url, ["--ethsign", "--from", frm])
        o = {
            "out": out,
            "books": t,
            "chain_profiles": t,
            "env": {"DEPLOY_NAME": key},
            "say": say,
            "final": "latest",
            "live": live,
        }
        first = deploy([rpc], sign, **o)
        if not first["tx"]:
            # the caller's running chain may hold the store already (a rerun); the script's own fresh anvil may not
            if url is None:
                raise StoreError("CHATSTORE_SEND: a fresh chain had code at the pinned address")
            say("the pinned code already there: no send")
        if deploy([rpc], sign, **o)["tx"] is not None:
            raise StoreError("CHATSTORE_SEND: a second deploy sent")
        say("deploy again: done, no send")
        probe([rpc], sign, **o)
        say(json.dumps(json.load(open(os.path.join(t, f"deployments/{key}.json")))[NAME]))
    return 3


@contextlib.contextmanager
def _running(url):
    """A running node at `url`, as `f.Anvil` yields one (left running)."""
    rpc = f.http_node(url)
    rpc.url = url
    yield rpc


# ---- NET-EVM-0018 (4)'s cases for PqChatStore


def cases():
    """The T5 cases, at the chain's fork on the amsterdam artifact's bytes; each `contracts` entry is a fresh deploy (its
    creation code alone, the deployed code compared with the artifact's runtime)."""
    H, H2, Z = bytes.fromhex("0102030405060708"), bytes.fromhex("1112131415161718"), b"\0" * 8
    max_ = 2**256 - 1
    shape = keccak("0x" + b"PqChatShape()".hex())[:10]
    panic32 = "0x4e487b71" + word(0x32).hex()
    sigs = ["storeMessage(uint8,bytes8,bytes)", "storedCount(bytes8)", "storedAt(bytes8,uint256)"]
    sigs.append("storedRange(bytes8,uint256,uint256)")
    store_id = 0
    for s in sigs:
        store_id ^= int(keccak("0x" + s.encode().hex())[2:10], 16)
    ipqchat_id = IPQCHAT_ID

    def h32(b):
        return b.ljust(32, b"\0")

    def x(b):
        return "0x" + b.hex()

    def store(v, hint, env, index=None, ok=True, frm=None):
        c = {"name": f"storeMessage({v}, {hint.hex()}, {len(env)} B)", "sig": sigs[0], "args": x(payload(v, hint, env))}
        c["ok"] = ok
        if ok:
            c["return"] = x(word(index))
            c["logs"] = [{"topics": [STORED_TOPIC, x(h32(hint))], "data": x(word(index))}]
        else:
            c["revert"] = shape
        if frm is not None:
            c["from"] = frm
            c["name"] += f" from account {frm}"
        return c

    def count(hint, n):
        return {"name": f"storedCount({hint.hex()}) = {n}", "sig": sigs[1], "args": x(h32(hint)), "ok": True,
                "return": x(word(n))}  # fmt: skip

    def at(hint, i, want=None, frm=None):
        c = {"name": f"storedAt({hint.hex()}, {i})", "sig": sigs[2], "args": x(h32(hint) + word(i))}
        c.update({"ok": True, "return": x(abi_bytes(want))} if want is not None else {"ok": False, "revert": panic32})
        if frm is not None:
            c["from"] = frm
        return c

    def rng(hint, off, lim, items):
        return {"name": f"storedRange({hint.hex()}, {off}, {lim}) = {len(items)}", "sig": sigs[3],
                "args": x(h32(hint) + word(off) + word(lim)), "ok": True, "return": x(abi_bytes_array(items))}  # fmt: skip

    def iface(i, yes):
        return {"name": f"supportsInterface(0x{i}) = {yes}", "sig": "supportsInterface(bytes4)",
                "args": x(bytes.fromhex(i).ljust(32, b"\0")), "ok": True, "return": x(word(int(yes)))}  # fmt: skip

    e1, e0 = bytes.fromhex("abcdef"), b""
    one = [
        store(1, H, e1, 0),
        store(1, H, e0, 1),
        count(H, 2),
        at(H, 0, payload(1, H, e1)),
        at(H, 1, payload(1, H, e0)),
    ]
    lists = [store(1, H, b"\x01", 0), store(1, H2, b"\x02", 0), store(1, H, b"\x03", 1), count(H, 2), count(H2, 1)]
    lists += [count(Z, 0), at(H, 1, payload(1, H, b"\x03")), at(H2, 0, payload(1, H2, b"\x02"))]
    p18 = [payload(1, H, word(i)) for i in range(18)]
    eighteen = [store(1, H, word(i), i) for i in range(18)]
    eighteen += [rng(H, 0, 100, p18[0:16]), rng(H, 1, max_, p18[1:17]), rng(H, 16, 100, p18[16:18])]
    eighteen += [rng(H, 2, 3, p18[2:5])]
    eighteen += [{"name": "STORED_RANGE_MAX() = 16", "sig": "STORED_RANGE_MAX()", "ok": True, "return": x(word(16))}]
    p2 = [payload(1, H, b"\x0a"), payload(1, H, b"\x0b")]
    two = [
        store(1, H, b"\x0a", 0),
        store(1, H, b"\x0b", 1),
        rng(H, 1, 16, p2[1:]),
        rng(H, 2, 16, []),
        rng(H, 3, 16, []),
    ]
    two += [rng(H, max_, max_, []), rng(H2, 0, 16, []), rng(H, 0, 0, [])]
    shapes = [store(2, H, e1, ok=False), store(0, H, e1, ok=False), store(255, H, e1, ok=False), store(1, H, e1, 0)]
    big = [store(1, H, b"\x5a" * 24416, 0), store(1, H, b"\x5a" * 24417, ok=False), count(H, 1)]
    big += [store(1, H, b"\x5a" * 24416, 1)]  # T8's warm 24,416-B row
    # T8's Cancun rows beside the Amsterdam pins (test/pqchat/PqChatStoreGas.t.sol): 2,400 B and 5,100 B, new hint then warm
    gas = [
        store(1, H, bytes(2400), 0),
        store(1, H, bytes(2400), 1),
        store(1, H2, bytes(5100), 0),
        store(1, H2, bytes(5100), 1),
    ]
    ids = [iface("01ffc9a7", True), iface(f"{store_id:08x}", True), iface("ffffffff", False), iface(ipqchat_id, False)]

    def sender(frm):
        return [store(1, H, e1, 0, frm=frm), at(H, 0, payload(1, H, e1), frm=frm)]

    groups = [one, lists, [store(1, H, e1, 0), at(H, 1)], eighteen, two, shapes, big, ids, sender(0), sender(1), gas]
    return {
        "note": "PqChatStore's T5 cases (plan T6), "
        "run by forkcheck.py at the chain's fork on the amsterdam artifact's bytes: (1) append, event, count, storedAt; "
        "(2) per-hint lists; (3) an index past the end reverts Panic 0x32; (4) storedRange clamped to 16; (5) an offset "
        "past the end an empty page; (6) v != 1 refused; (7) env 24,416 B kept, 24,417 B refused; (8) ERC-165; (9) two "
        "senders, the same result; (10) T8's gas rows, 2,400 B and 5,100 B at a new hint, then warm; (11) each entry deploys from its creation code alone, its code the artifact's runtime.",
        "contracts": [{"artifact": ARTIFACT, "cases": g} for g in groups],
    }


def main(argv):
    try:
        if argv == ["cases"]:
            print(json.dumps(cases(), indent=1))
            return 0
        say = lambda s: print(f"[chatstore] {s}", flush=True)  # noqa: E731
        if argv[:1] == ["local"] and argv[1:2] == ["--out"] and len(argv) in (3, 5):
            if len(argv) == 5 and (argv[3] != "--rpc" or not argv[4]):
                sys.exit(__doc__)
            n = local(os.path.abspath(argv[2]), say, argv[4] if len(argv) == 5 else None)
            print(f"ok {n}/{n}")
            return 0
        if argv[:1] in (["deploy"], ["probe"]) and len(argv) >= 4 and argv[2] == "--out":
            urls = [u for u in argv[1].split(",") if u]
            wallet = argv[5:] if argv[4:5] == ["--"] else []
            if len(argv) > 4 and argv[4:5] != ["--"]:
                sys.exit(__doc__)
            nodes, sign = [f.http_node(u) for u in urls], cast_signer(urls[0], wallet)
            fn = deploy if argv[0] == "deploy" else probe
            print(json.dumps(fn(nodes, sign, os.path.abspath(argv[3]), say=say)))
            return 0
        sys.exit(__doc__)
    except StoreError as e:
        print(f"[chatstore] FAIL {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
