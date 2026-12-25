#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""T66b Step 5b, group `zether` (zether.sh). UNAUDITED.
zether_reg.py gen               script/ZetherE2E.s.sol -> script/onchain/build/ZetherRegE2E.s.sol (git-ignored), and
                                script/onchain/ZetherMore.s.sol -> build/ZetherRegMore.s.sol (on ZetherRegE2E): the
                                regulated Zether kinds 10 and 11 in place of 2 and 3, each config naming the Step 5
                                ComplianceRegistry with KYC (round 3s, bit 28; denied flag 1, which no account has: RegulatedLib
                                takes a registry only with a mask, KYC a terms bit: a termsHash), its own deployments/<key>-zether-reg-e2e.json; every other
                                line as ZetherE2E (so the e2e stays one script; the twin is rebuilt from it every run)
zether_reg.py book <net> <Script>  deployments/onchain-<net>-<script>.json from the e2e's books (coverage.py; CHAIN and
                                GENESIS: the target chain, its books deployments/<key>*.json, NET-EVM-0013)"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EVM = os.path.abspath(os.path.join(HERE, "../.."))
sys.path.insert(0, os.path.join(EVM, "script"))
import deploybook  # noqa: E402

SUBS = [  # (old, new, count)
    ("contract ZetherE2E is ZetherPoolProofs", "contract ZetherRegE2E is ZetherPoolProofs", 1),
    ('"./ZetherPoolProofs.sol"', '"../../ZetherPoolProofs.sol"', 1),
    ('"../src/', '"../../../src/', None),
    ('"../test/', '"../../../test/', None),
    # the classical e2e's token and the pool token (zether-pool L2 Task 31): kind 10 in the twin
    ("IOpenFactory.TokenKind.NORMAL_ZETHER,", "IOpenFactory.TokenKind.NORMAL_ZETHER_REGULATED,", 2),
    ("IOpenFactory.TokenKind.WRAPPED_ZETHER,", "IOpenFactory.TokenKind.WRAPPED_ZETHER_REGULATED,", 1),
    (
        "(c.initialSupply, c.initialHolder, c.conf) = (1_000_000, me, _conf());",
        "(c.initialSupply, c.initialHolder, c.conf) = (1_000_000, me, _conf());\n"
        '        c.reg.complianceRegistry = dep.readAddress(".compliance_registry"); // T66b Step 5b: kind 10, KYC\n'
        "        (c.features, c.reg.deniedFlags) = (c.features | 1 << GovernanceBits.KYC, 1); // no account is denied\n"
        '        c.reg.termsHash = keccak256("scaas.onchain.terms"); // KYC is a terms bit (RegulatedLib.TERMS_BITS)',
        2,
    ),
    ('"-zether-e2e.json"', '"-zether-reg-e2e.json"', 2),
    # ZTX-0025: the deploy's releases of kinds 10 and 11 carry no pool until its taxed verifier exists
    ("        _pool();\n", "", 1),
]

MORE_SUBS = [
    ('import {ZetherE2E} from "../ZetherE2E.s.sol";', 'import {ZetherRegE2E} from "./ZetherRegE2E.s.sol";', 1),
    ("contract ZetherMore is ZetherE2E", "contract ZetherRegMore is ZetherRegE2E", 1),
    ('"../../src/', '"../../../src/', None),
    ("IZetherStatementsUnwrap", "IZetherRegStatementsUnwrap", None),
    ('"-zether-more.json"', '"-zether-reg-more.json"', 1),
    # round 3zb: the BURNER token is kind 10 in the twin, with the e2e's KYC config; its negatives in its own file
    (
        'IOpenFactory.TokenKind.NORMAL_ZETHER, 1, abi.encode(c), keccak256(abi.encode(salt, "burner"))',
        'IOpenFactory.TokenKind.NORMAL_ZETHER_REGULATED, 1, abi.encode(c), keccak256(abi.encode(salt, "burner"))',
        1,
    ),
    (
        "c.conf = _conf(); // the burner's conf",
        "c.conf = _conf(); // the burner's conf\n"
        '        c.reg.complianceRegistry = dep.readAddress(".compliance_registry"); // kind 10, KYC\n'
        "        (c.features, c.reg.deniedFlags) = (c.features | 1 << GovernanceBits.KYC, 1); // no account is denied\n"
        '        c.reg.termsHash = keccak256("scaas.onchain.terms");',
        1,
    ),
    ('"-zethermore-neg.txt"', '"-zetherregmore-neg.txt"', 1),
    # set-auditor (plan A9): the AUDITOR token is kind 10 in the twin, with the e2e's KYC config
    (
        'IOpenFactory.TokenKind.NORMAL_ZETHER, 1, abi.encode(c), keccak256(abi.encode(salt, "auditor"))',
        'IOpenFactory.TokenKind.NORMAL_ZETHER_REGULATED, 1, abi.encode(c), keccak256(abi.encode(salt, "auditor"))',
        1,
    ),
    (
        "c.conf = _conf(); // the auditor token's conf",
        "c.conf = _conf(); // the auditor token's conf\n"
        '        c.reg.complianceRegistry = dep.readAddress(".compliance_registry"); // kind 10, KYC\n'
        "        (c.features, c.reg.deniedFlags) = (c.features | 1 << GovernanceBits.KYC, 1); // no account is denied\n"
        '        c.reg.termsHash = keccak256("scaas.onchain.terms");',
        1,
    ),
    # the wrapped AUDITOR token (setAuditorKey on the wrapped kind): kind 11 in the twin, with the e2e's KYC config
    (
        'IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, abi.encode(w), keccak256(abi.encode(salt, "auditor-wrapped"))',
        'IOpenFactory.TokenKind.WRAPPED_ZETHER_REGULATED, 1, abi.encode(w), keccak256(abi.encode(salt, "auditor-wrapped"))',
        1,
    ),
    (
        "w.conf = _conf(); // the wrapped auditor token's conf",
        "w.conf = _conf(); // the wrapped auditor token's conf\n"
        '        w.reg.complianceRegistry = dep.readAddress(".compliance_registry"); // kind 11, KYC\n'
        "        (w.features, w.reg.deniedFlags) = (w.features | 1 << GovernanceBits.KYC, 1); // no account is denied\n"
        '        w.reg.termsHash = keccak256("scaas.onchain.terms");',
        1,
    ),
]


def gen():
    s = open(os.path.join(EVM, "script/ZetherE2E.s.sol")).read()
    for old, new, n in SUBS:
        got = s.count(old)
        assert got and (n is None or got == n), f"ZetherE2E.s.sol changed: {old!r} found {got} times"
        s = s.replace(old, new)
    # the wrapped config: the line that ends its statement, then the compliance registry (kind 11); `forge fmt` puts the
    # tuple's values on their own line
    w = '("Zether wrapped E2E USD", "zweUSD"'
    i = s.index(w)
    j = s.index("\n", i)
    s = (
        s[: j + 1]
        + (
            '        w.reg.complianceRegistry = dep.readAddress(".compliance_registry"); // T66b Step 5b: kind 11, KYC\n'
            "        (w.features, w.reg.deniedFlags) = (w.features | 1 << GovernanceBits.KYC, 1);\n"
            '        w.reg.termsHash = keccak256("scaas.onchain.terms");\n'
        )
        + s[j + 1 :]
    )
    os.makedirs(os.path.join(HERE, "build"), exist_ok=True)
    open(os.path.join(HERE, "build/ZetherRegE2E.s.sol"), "w").write(
        "// GENERATED by script/onchain/zether_reg.py from script/ZetherE2E.s.sol (T66b Step 5b): do not edit.\n" + s
    )
    # ZetherMore's twin: the same entries on ZetherRegE2E's tokens (its `_normal` / `_wrapped` create kinds 10 and 11)
    m = open(os.path.join(HERE, "ZetherMore.s.sol")).read()
    for old, new, n in MORE_SUBS:
        got = m.count(old)
        assert got and (n is None or got == n), f"ZetherMore.s.sol changed: {old!r} found {got} times"
        m = m.replace(old, new)
    open(os.path.join(HERE, "build/ZetherRegMore.s.sol"), "w").write(
        "// GENERATED by script/onchain/zether_reg.py from script/onchain/ZetherMore.s.sol (T66b Step 5b): do not edit.\n"
        + m
    )
    print("script/onchain/build/ZetherRegE2E.s.sol script/onchain/build/ZetherRegMore.s.sol")


def book(net, script):
    reg = script in ("ZetherRegE2E", "ZetherRegMore")
    tag = {
        "ZetherE2E": "zether-e2e",
        "ZetherRegE2E": "zether-reg-e2e",
        "ZetherMore": "zether-more",
        "ZetherRegMore": "zether-reg-more",
    }[script]
    chain, g = os.environ["CHAIN"], os.environ["GENESIS"]  # the target chain (zether.sh): its own deploy and e2e books
    e = deploybook.load(deploybook.find(chain, g, f"-{tag}.json"))
    d = deploybook.load(deploybook.find(chain, g))
    b = {
        e["normal_zether_token"]: "NormalZetherRegulatedToken" if reg else "NormalZetherToken",
        e["wrapped_zether_token"]: "WrappedZetherRegulatedToken" if reg else "WrappedZetherToken",
        e["underlying_erc20"]: "MockERC20",
        d["zether_registry"]: "UARegistry",
        d["token_factory"]: "OpenFactory",
        d["zether_disclosure"]: "ZetherDisclosure",
    }
    if "burner_zether_token" in e:  # round 3zb: ZetherMore's BURNER token
        b[e["burner_zether_token"]] = "NormalZetherRegulatedToken" if reg else "NormalZetherToken"
    if "auditor_zether_token" in e:  # set-auditor (plan A9): ZetherMore's AUDITOR token
        b[e["auditor_zether_token"]] = "NormalZetherRegulatedToken" if reg else "NormalZetherToken"
    with open(os.path.join(EVM, f"deployments/onchain-{net}-{script.lower()}.json"), "w") as f:
        json.dump(b, f, indent=1)


if __name__ == "__main__":
    {"gen": lambda: gen(), "book": lambda: book(sys.argv[2], sys.argv[3])}[sys.argv[1]]()
