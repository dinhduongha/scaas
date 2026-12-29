# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""THROW-AWAY (from smartcontracts/evm, before gen_faces.py): the Zether pool's bodies move from `ZetherLayer` to `ZetherPoolLayer`,
which module O alone inherits, and `ZetherPoolLib.init` leaves `ZetherLib.init` for a hook of the core, `_initPool`, which reverts
but in module A: no source a face imports names a Zether pool library."""

import re

L, PL = "src/zether/ZetherLayer.sol", "src/zether/pool/ZetherPoolLayer.sol"
s = open(L).read()


def cut(a, b):
    global s
    i = s.index(a)
    j = s.index(b, i)
    t, s = s[i:j], s[:i] + s[j:]
    return t


def one(path, *subs):
    t = open(path).read()
    for a, b in subs:
        assert t.count(a) == 1, (path, a, t.count(a))
        t = t.replace(a, b)
    open(path, "w").write(t)


body = cut("    // ZAP-0066: the pool's views", "    /// ZAP-0020 (2), in order: `leg` 1 or 2")
body += cut("    /// @notice ZAP-0022, ZAP-0023 (§5.4): the ragequit", "    function _isPoolId(")
body += cut("    /// §5.2: the signed digest under the token's domain", "    function _maxDecryptableShieldedBody()")
body = body.rstrip() + "\n"
for lib in ("ZetherPoolLib", "ZetherPoolSpendLib", "ZetherPoolTaxLib"):
    a = f'import {{{lib}}} from "./pool/{lib}.sol";\n'
    assert s.count(a) == 1
    s = s.replace(a, "")
assert not re.search(r"ZetherPool(Spend|Tax)?Lib\.", re.sub(r"//.*", "", s)), "left"
for f in ("_withdrawPayees", "_relayerPayee"):
    n = len(re.findall(rf"function {f}\([^)]*\) private view", s))
    assert n == 1
    s = re.sub(rf"(function {f}\([^)]*\)) private view", r"\1 internal view", s)
s = (
    s.rstrip()[:-1]
    + """
    /// @notice The pool's part of the kind's init, right after `ZetherLib.init`: module A alone overrides it with the linked call to
    ///         `ZetherPoolLib.init` (`gen_faces.py`), so no source a face imports names a pool library. Here it reverts.
    function _initPool(bytes calldata) internal virtual {
        revert IZetherToken.BadInit();
    }
}
"""
)
open(L, "w").write(s)
# the hooks of the token the pool's bodies call, under names of their own: `ZetherPoolLayer` inherits no token base
HOOKS = [
    ("_holderOnChain", "uint8 bit, bytes32 chainUid_", "view", "bytes32"),
    ("_separator", "bytes32 chainUid_", "view", "bytes32"),
    ("_registry", "", "view", "address"),
    ("_regPoolPause", "", "view", ""),
    ("_regSender", "bytes32 a", "view", ""),
    ("_regReceiver", "bytes32 a", "view", ""),
    ("_regName", "bytes32 a", "view", ""),
    ("_regFeeTo", "bytes32 a, uint256 fee", "view", ""),
    ("_requireBeneficiary", "bytes32 a", "view", ""),
    ("_withdrawPayees", "uint8 leg, bytes32 recipient, bytes32 relayer, uint64 fee", "view", ""),
    ("_relayerPayee", "bytes32 relayer, uint64 fee", "view", ""),
    ("_poolMove", "bytes32 from, bytes32 to, uint256 value", "", ""),
    ("_fromPool", "ZetherTypes.UA to, uint256 fee", "", ""),
    ("_env", "", "view", "ZetherLib.Env memory"),
    ("_lib", "address lib, bytes4 sel, bytes memory tail", "", "bytes memory"),
]
decl, bridge = [], []
for n, p, m, r in HOOKS:
    b = "_zp" + n[1].upper() + n[2:]
    body, k = re.subn(rf"(?<![\w.]){n}\(", f"{b}(", body)
    assert k, n
    sig = f"function {b}({p}) internal {m} %s" + (f" returns ({r})" if r else "")
    decl.append("    " + sig % "virtual" + ";\n")
    args = ", ".join(x.rsplit(" ", 1)[1] for x in p.split(", ")) if p else ""
    bridge.append("    " + sig % "override" + f" {{ {'return ' if r else ''}{n}({args}); }}\n")
imports = "\n".join(
    f'import {{{n}}} from "{f}";'
    for n, f in [
        ("ChainEnvCode", "../../factory/ChainEnvCode.sol"),
        ("IFactoryToken", "../../factory/IFactoryToken.sol"),
        ("GovernanceUse", "../../governance/GovernanceBase.sol"),
        ("GovernanceBits", "../../governance/GovernanceBits.sol"),
        ("MetaTxLib", "../../common/MetaTxLib.sol"),
        ("IUARegistry", "../../ua/IUARegistry.sol"),
        ("IZetherToken", "../IZetherToken.sol"),
        ("ZetherLib", "../ZetherLib.sol"),
        ("ZetherTypes", "../ZetherTypes.sol"),
        ("IZetherPool", "./IZetherPool.sol"),
        ("ZetherPoolLib", "./ZetherPoolLib.sol"),
        ("ZetherPoolSpendLib", "./ZetherPoolSpendLib.sol"),
        ("ZetherPoolTaxLib", "./ZetherPoolTaxLib.sol"),
        ("ZetherPoolTypes", "./ZetherPoolTypes.sol"),
    ]
)
open(PL, "w").write(
    "// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0\npragma solidity ^0.8.24;\n\n"
    + imports
    + "\n\n/// @title The Zether pool's bodies, module O's alone. UNAUDITED.\nabstract contract ZetherPoolLayer {\n"
    + "".join(decl)
    + "\n"
    + body
    + "}\n"
)
# the pool's init leaves the library (its last statement) for the core's hook, at the same point of both creation paths; the public
# wrap's check reads the `poolOn` it writes, so it follows the hook
one(
    "src/zether/ZetherLib.sol",
    ('import {ZetherPoolLib} from "./pool/ZetherPoolLib.sol";\n', ""),
    ("        ZetherPoolLib.init(c, TokenStore.$().kind);\n", ""),
)
CHECK = "        if (pub && !ZetherPoolStore.$().poolOn) revert IZetherToken.PublicWrapNeedsPool();\n"
one(
    "src/zether/ZetherWrappedLib.sol",
    ('import {ZetherPoolStore} from "./pool/ZetherPoolStore.sol";\n', ""),
    (CHECK, ""),
)
one(
    "src/zether/WrappedZetherTokenCore.sol",
    (
        'import {ZetherLib} from "./ZetherLib.sol";\n',
        'import {ZetherLib} from "./ZetherLib.sol";\nimport {ZetherPoolStore} from "./pool/ZetherPoolStore.sol";\n',
    ),
    (
        "kind(), _validBits(), _roleBits());\n",
        "kind(), _validBits(), _roleBits());\n        _initPool(initArgs);\n"
        + CHECK.replace("pub", "TokenStore.$().creator == msg.sender"),
    ),
)
one(
    "src/zether/NormalZetherTokenCore.sol",
    (
        "ZetherLib.initNormalConf(initArgs, _transferVerifier());\n",
        "ZetherLib.initNormalConf(initArgs, _transferVerifier());\n        _initPool(initArgs);\n",
    ),
)
G = "script/modules/gen_faces.py"
one(
    G,
    (
        'KFILE = {\n    "NormalToken"',
        'ZTH = lambda k: "Zether" in k  # noqa: E731\n'
        'ZPOOL = lambda k: ("src/metatx/TokenStore.sol", "src/zether/pool/ZetherPoolLib.sol", "src/zether/pool/ZetherPoolLayer.sol") if ZTH(k) else ()  # noqa: E731\n'
        'ZPOOL_INIT = """\n    /// the pool\'s part of the init (`_initRaw`): the linked call, in this module only\n'
        "    function _initPool(bytes calldata initArgs) internal override {\n"
        "        ZetherPoolLib.init(abi.decode(initArgs, (IFactoryToken.TokenConfig)).conf, TokenStore.$().kind);\n    }\n"
        '"""\n'
        'ZPOOL_HOOKS = """\n' + "".join(bridge) + '"""\n'
        'KFILE = {\n    "NormalToken"',
    ),
    ("+ WRAPPED_IMPORT(k) + POOL_HASH(k))]", "+ WRAPPED_IMPORT(k) + POOL_HASH(k) + ZPOOL(k))]"),
    (
        "            pipe += POOL_HASH_HOOK\n",
        '            pipe += POOL_HASH_HOOK\n        if ZTH(k):\n            pipe += {"A": ZPOOL_INIT, "O": ZPOOL_HOOKS}.get(g, "")\n',
    ),
    (
        "contract {k}{g} is {k}Core {{\n",
        "contract {k}{g} is {k}Core{', ZetherPoolLayer' if g == 'O' and ZTH(k) else ''} {{\n",
    ),
)
print("pool bodies moved;", len(HOOKS), "hooks")
# `ZetherPoolTypes` took the group order from `PoseidonBls` alone (82 kB on via-IR): the constant itself (a test holds them equal)
one(
    "src/zether/pool/ZetherPoolTypes.sol",
    ('import {PoseidonBls} from "./PoseidonBls.sol";\n', ""),
    ("= PoseidonBls.R;", "= 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;"),
)
