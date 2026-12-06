# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Part S review C-2 (plan 2026-12-05-pqz-anonymity-l2): one registration with a payment KEM entry through e2e.py's
encoder (REGISTER / attrs_v, UAAttrs with paymentKems) against a local anvil: deploy Secp256k1Verifier and a gen-1
UARegistry (libraries linked by e2e.Deployer from out/), send payment_request.json's `registration` row, check
paymentKemCount and kindOf. A local tool; UNAUDITED.

  anvil --port <p> --disable-code-size-limit --gas-limit 300000000 &
  C2_RPC=http://127.0.0.1:<p> C2_KEY=<an anvil dev key, from the environment, never committed> \
    python3 runs/2026-12-06-pool-shared-c2-anvil.py smartcontracts/evm
"""
import json, os, sys
EVM = os.path.abspath(sys.argv[1])
sys.path.insert(0, os.path.join(EVM, "script/pqz"))
os.chdir(EVM)
import e2e as E
E.RPC = os.environ["C2_RPC"]
g = E.rpc("eth_getBlockByNumber", ["0x0", False])
uid = E.set_ctx(int(E.rpc("eth_chainId"), 16), g["hash"])
sd = E.Sender(int(os.environ["C2_KEY"], 16))
D = E.Deployer(sd)
secv = D.deploy("Secp256k1Verifier", b"", label="Secp256k1Verifier")
reg = D.deploy(
    "UARegistry",
    E.encs(
        ["w", "w", "w", "w", "w", "w", "w", ("a", ("t", ["w", "w", "w", "w", "w"]))],
        [uid, 0, 0, E.BUDGET, E.TX_GAS_CAP, 0, 1, [(0x0108, secv, 50_000, 0, 0)]],
    ),
    label="UARegistry gen 1",
)
V = json.load(open(os.path.join(EVM, "../vectors/ua/payment_request.json")))
r = V["registration"]
data = E.register_cd(r)
E.check(data[:4].hex() == "b0f5a5a1", "register selector 0xb0f5a5a1 (UAAttrs with paymentKems)")
sd.send(reg, data, "register secp256k1 with family 1's entry (payment_request.json)")
ua = E.hb(V["signer"]["ua"])
n = E.words(E.call(reg, E.cd("paymentKemCount(bytes32,uint8)", ["w", "w"], ua, 1)))[0]
E.check(int.from_bytes(n, "big") == 1, "paymentKemCount(ua, 1) = 1")
E.check(int.from_bytes(E.words(E.call(reg, E.cd("kindOf(bytes32)", ["w"], ua)))[0], "big") == 0x0108, "kindOf = 0x0108")
print(f"c2 anvil: {len(E.FAILS)} failure(s)")
sys.exit(1 if E.FAILS else 0)
