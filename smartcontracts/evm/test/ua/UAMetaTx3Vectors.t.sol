// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MtxHash} from "../helpers/MtxHash.sol";
import {kindArgs} from "../../script/KindModules.sol";

import {IMetaTokenV2} from "../../src/metatx/IMetaTokenV2.sol";
import {PayMetaKit} from "../helpers/PayMetaKit.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {P256Verifier} from "../../src/ua/verifiers/P256Verifier.sol";
import {WebAuthnP256Verifier} from "../../src/ua/verifiers/WebAuthnP256Verifier.sol";
import {Bip340Verifier} from "../../src/ua/verifiers/Bip340Verifier.sol";
import {Secp256k1Verifier} from "../../src/ua/verifiers/Secp256k1Verifier.sol";
import {Ed25519Verifier} from "../../src/ua/verifiers/Ed25519Verifier.sol";
import {
    SchnorrBn254Verifier,
    SchnorrBls12381Verifier,
    BlsMinSigBls12381Verifier,
    BlsMinSigBn254Verifier,
    ZetherSchnorrBls12381Verifier
} from "../../src/ua/verifiers/PairingVerifiers.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {normalInit} from "../v2/helpers/V2Fixture.sol";
import {UARegistryBase} from "./UARegistryBase.sol";
import {plainEnv} from "../helpers/Catalogue.sol";
import {UACall} from "./UACall.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {nid} from "../helpers/Ids.sol";
import {EnvKit} from "../helpers/EnvKit.sol";

/// smartcontracts/vectors/ua/metatx3.json (accounts.md §1.16, the v3 KAT): a `NORMAL` clone at the vector's token
/// address on context A with the real UA-2a/UA-2b verifiers. Every row's struct (built from the file's typed data)
/// hashes to the file's digest here, every auth passes (native: ECDSA over the digest; derived: `requireAuthorized`
/// under `metatx`), and every `UAMetaTransfer` row really executes. Gas of `mtxExecuteTransfer` per signer is logged.
/// UA-5a (accounts.md CTR-UA-0026/0028, metatx.md CTR-MTX-0005/0006): the `burn` rows execute under `uaExecute`, the
/// `unwrapToUA` rows are checked as the `call` rows, every `payeeFee` row executes `mtxPayWithPayeeFee` (gas logged).
contract UAMetaTx3VectorsTest is UARegistryBase {
    string internal sj;
    string internal vj;
    NormalToken internal tok;

    function setUp() public override {
        super.setUp();
        sj = vm.readFile("../vectors/ua/signatures.json");
        vj = vm.readFile("../vectors/ua/metatx3.json");
        assertEq(vm.parseJsonAddress(vj, ".registry"), REG_A);
        assertEq(vm.parseJsonBytes32(vj, ".chainUid"), chainUidA);
        reg = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _realCfgs());
        for (uint256 i; vm.keyExistsJson(sj, string.concat(".derived[", vm.toString(i), "]")); ++i) {
            string memory d = string.concat(".derived[", vm.toString(i), "].");
            UACall.register(
                reg,
                uint16(vm.parseJsonUint(sj, string.concat(d, "kind"))),
                vm.parseJsonBytes(sj, string.concat(d, "keyData")),
                _none(),
                vm.parseJsonBytes(sj, string.concat(d, "pop.sig")),
                ""
            );
        }
        address token = vm.parseJsonAddress(vj, ".token");
        address impl = address(new NormalToken(address(this), kindArgs(0, address(this), "")));
        vm.etch(token, EnvKit.runtime(impl, EnvKit.env(chainUidA, REG_A, address(0), false)));
        tok = NormalToken(token);
        tok.initialize(nid(address(this)), 1, abi.encode(normalInit("Points", "PTS", 6, 0, address(0), address(this))));
        vm.warp(1_800_000_000);
    }

    function _realCfgs() internal returns (UARegistry.KindConfig[] memory c) {
        address[8] memory v = [
            address(new WebAuthnP256Verifier()),
            address(new P256Verifier()),
            address(new Ed25519Verifier()),
            address(new Bip340Verifier()),
            address(new SchnorrBn254Verifier()),
            address(new SchnorrBls12381Verifier()),
            address(new BlsMinSigBls12381Verifier()),
            address(new BlsMinSigBn254Verifier())
        ];
        c = new UARegistry.KindConfig[](10);
        for (uint256 i; i < 8; ++i) {
            c[i] = UARegistry.KindConfig(KINDS[i], v[i], _cap(KINDS[i]), false, 0);
        }
        c[8] = UARegistry.KindConfig(0x0108, address(new Secp256k1Verifier()), 50_000, false, 0);
        c[9] = UARegistry.KindConfig(0x0141, address(new ZetherSchnorrBls12381Verifier()), 70_000, false, 0);
    }

    function _f(string memory row, string memory field) internal pure returns (string memory) {
        return string.concat(row, "typedData.message.", field);
    }

    function _call(string memory r) internal view returns (MetaTxLib.UAMetaTransaction memory m) {
        m.from = vm.parseJsonBytes32(vj, _f(r, "from"));
        m.data = vm.parseJsonBytes(vj, _f(r, "data"));
        m.batch = vm.parseJsonUint(vj, _f(r, "batch"));
        m.nonce = vm.parseJsonUint(vj, _f(r, "nonce"));
        m.validUntil = vm.parseJsonUint(vj, _f(r, "validUntil"));
        m.mode = uint32(vm.parseJsonUint(vj, _f(r, "mode")));
        m.relayer = vm.parseJsonAddress(vj, _f(r, "relayer"));
        m.fee = vm.parseJsonUint(vj, _f(r, "fee"));
        m.feeRecipient = vm.parseJsonAddress(vj, _f(r, "feeRecipient"));
    }

    function _transfer(string memory r) internal view returns (MetaTxLib.UAMetaTransfer memory) {
        return _transferAt(string.concat(r, "typedData.message."));
    }

    /// A `UAMetaTransfer` from the message at path prefix `p`.
    function _transferAt(string memory p) internal view returns (MetaTxLib.UAMetaTransfer memory t) {
        t.from = vm.parseJsonBytes32(vj, string.concat(p, "from"));
        t.to = vm.parseJsonBytes32(vj, string.concat(p, "to"));
        t.value = vm.parseJsonUint(vj, string.concat(p, "value"));
        t.entryRef = vm.parseJsonBytes32(vj, string.concat(p, "entryRef"));
        t.batch = vm.parseJsonUint(vj, string.concat(p, "batch"));
        t.nonce = vm.parseJsonUint(vj, string.concat(p, "nonce"));
        t.validUntil = vm.parseJsonUint(vj, string.concat(p, "validUntil"));
        t.mode = uint32(vm.parseJsonUint(vj, string.concat(p, "mode")));
        t.relayer = vm.parseJsonAddress(vj, string.concat(p, "relayer"));
        t.fee = vm.parseJsonUint(vj, string.concat(p, "fee"));
        t.feeRecipient = vm.parseJsonAddress(vj, string.concat(p, "feeRecipient"));
    }

    function test_typeHashesAndDomain() public view {
        assertEq(vm.parseJsonBytes32(vj, ".typeHashes.UAMetaTransaction"), MetaTxLib.UAMETATX_TYPEHASH);
        assertEq(vm.parseJsonBytes32(vj, ".typeHashes.UAMetaTransfer"), MetaTxLib.UAMETATRANSFER_TYPEHASH);
        (,,,,, bytes32 salt,) = tok.eip712Domain();
        assertEq(salt, chainUidA);
        bytes32 ds = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
                ),
                keccak256("SCaaS MetaToken"),
                keccak256("1"),
                block.chainid,
                address(tok),
                chainUidA
            )
        );
        assertEq(vm.parseJsonBytes32(vj, ".domainSeparator"), ds);
    }

    /// `UAMetaTransaction` rows: digest and auth (the `unwrap` itself is not on the `NORMAL` kind's allowlist).
    function test_callRows() public view {
        uint256 n;
        for (uint256 i; vm.keyExistsJson(vj, string.concat(".call[", vm.toString(i), "]")); ++i) {
            string memory r = string.concat(".call[", vm.toString(i), "].");
            MetaTxLib.UAMetaTransaction memory m = _call(r);
            bytes32 digest = vm.parseJsonBytes32(vj, string.concat(r, "digest"));
            assertEq(MtxHash.hashStruct(m), vm.parseJsonBytes32(vj, string.concat(r, "structHash")));
            assertEq(tok.mtxDigest(m), digest);
            _authorized(m.from, digest, vm.parseJsonBytes(vj, string.concat(r, "auth")));
            ++n;
        }
        assertEq(n, 11);
    }

    /// `UAMetaTransfer` rows: a payment with a FIXED fee from each signer to a native payee, executed.
    function test_transferRows() public {
        uint256 n;
        for (uint256 i; vm.keyExistsJson(vj, string.concat(".transfer[", vm.toString(i), "]")); ++i) {
            string memory r = string.concat(".transfer[", vm.toString(i), "].");
            MetaTxLib.UAMetaTransfer memory t = _transfer(r);
            bytes32 digest = vm.parseJsonBytes32(vj, string.concat(r, "digest"));
            assertEq(MtxHash.hashStruct(t), vm.parseJsonBytes32(vj, string.concat(r, "structHash")));
            assertEq(tok.mtxTransferDigest(t), digest);
            bytes memory auth = vm.parseJsonBytes(vj, string.concat(r, "auth"));
            _fund(t.from, t.value + t.fee);
            vm.prank(t.relayer);
            uint256 g = gasleft();
            tok.mtxExecuteTransfer(t, UACall.auth(t.from, auth));
            g -= gasleft();
            emit log_named_uint(
                string.concat("mtxExecuteTransfer ", vm.parseJsonString(vj, string.concat(r, "name"))), g
            );
            assertEq(tok.balanceOfUA(t.from), 0);
            ++n;
        }
        assertEq(n, 11);
        assertEq(tok.balanceOf(address(0x5409)), 11 * 100_000_000);
        assertEq(tok.balanceOf(address(0xFEE)), 11 * 100_000);
        assertEq(tok.balanceOf(MetaTxLib.UA_POOL), 0);
    }

    /// `burn` rows: each signer burns 1,000,000 under `uaExecute` (fee PERCENT 0.5 % of it, `AMOUNT(0)`), executed.
    function test_vectors_burn() public {
        uint256 n;
        for (uint256 i; vm.keyExistsJson(vj, string.concat(".burn[", vm.toString(i), "]")); ++i) {
            string memory r = string.concat(".burn[", vm.toString(i), "].");
            MetaTxLib.UAMetaTransaction memory m = _call(r);
            assertEq(MtxHash.hashStruct(m), vm.parseJsonBytes32(vj, string.concat(r, "structHash")));
            assertEq(tok.mtxDigest(m), vm.parseJsonBytes32(vj, string.concat(r, "digest")));
            _fund(m.from, 1_005_000);
            uint256 supply = tok.totalSupply();
            bytes memory auth = vm.parseJsonBytes(vj, string.concat(r, "auth"));
            vm.prank(m.relayer);
            uint256 g = gasleft();
            tok.mtxExecute(m, UACall.auth(m.from, auth));
            g -= gasleft();
            emit log_named_uint(string.concat("uaExecute(burn) ", vm.parseJsonString(vj, string.concat(r, "name"))), g);
            assertEq(tok.balanceOfUA(m.from), 0);
            assertEq(tok.totalSupply(), supply - 1_000_000);
            ++n;
        }
        assertEq(n, 11);
        assertEq(tok.balanceOf(address(0xFEE)), 11 * 5_000);
        assertEq(tok.balanceOf(MetaTxLib.UA_POOL), 0);
    }

    /// `unwrapToUA` rows: digest and auth (the call is not on the `NORMAL` kind's allowlist; it runs in UAAllowlist5a).
    function test_vectors_unwrapToUA() public view {
        uint256 n;
        for (uint256 i; vm.keyExistsJson(vj, string.concat(".unwrapToUA[", vm.toString(i), "]")); ++i) {
            string memory r = string.concat(".unwrapToUA[", vm.toString(i), "].");
            MetaTxLib.UAMetaTransaction memory m = _call(r);
            bytes32 digest = vm.parseJsonBytes32(vj, string.concat(r, "digest"));
            assertEq(bytes4(m.data), bytes4(keccak256("unwrapToUA(address,uint256,bytes32,uint256)")));
            assertEq(MtxHash.hashStruct(m), vm.parseJsonBytes32(vj, string.concat(r, "structHash")));
            assertEq(tok.mtxDigest(m), digest);
            _authorized(m.from, digest, vm.parseJsonBytes(vj, string.concat(r, "auth")));
            ++n;
        }
        assertEq(n, 11);
    }

    /// `payeeFee` rows: the payment digest and the `UAPayeeFee` digest recomputed by the token, the row's two auth
    /// blobs verified by the registry (the payer under `metatx`, a derived payee under `payee-fee`), then executed.
    /// pay-meta-tax T41 (O11): each row carries its `PayMeta` (`meta`), the entry's last parameter, `entryRef` its commitment.
    function test_vectors_payeeFee() public {
        uint256 n;
        for (uint256 i; vm.keyExistsJson(vj, string.concat(".payeeFee[", vm.toString(i), "]")); ++i) {
            string memory r = string.concat(".payeeFee[", vm.toString(i), "].");
            MetaTxLib.UAMetaTransfer memory t = _transferAt(string.concat(r, "transfer.message."));
            bytes32 d = vm.parseJsonBytes32(vj, string.concat(r, "paymentDigest"));
            assertEq(tok.mtxTransferDigest(t), d);
            uint256 fee = vm.parseJsonUint(vj, string.concat(r, "payeeFee.message.fee"));
            address feeTo = vm.parseJsonAddress(vj, string.concat(r, "payeeFee.message.feeRecipient"));
            uint256 until = vm.parseJsonUint(vj, string.concat(r, "payeeFee.message.validUntil"));
            assertEq(
                tok.payeeFeeDigest(t, fee, feeTo, until), vm.parseJsonBytes32(vj, string.concat(r, "payeeFeeDigest"))
            );
            _fund(t.from, t.value);
            uint256 before = tok.balanceOfUA(t.to);
            IUARegistry.UASig memory payerAuth =
                UACall.auth(t.from, vm.parseJsonBytes(vj, string.concat(r, "payerAuth")));
            IUARegistry.UASig memory payeeAuth = UACall.auth(t.to, vm.parseJsonBytes(vj, string.concat(r, "payeeAuth")));
            _authorizedAs(t.from, UAKinds.PURPOSE_METATX, d, payerAuth);
            _authorizedAs(t.to, UAKinds.PURPOSE_PAYEE_FEE, tok.payeeFeeDigest(t, fee, feeTo, until), payeeAuth);
            MetaTxLib.PayMeta memory m = _metaAt(string.concat(r, "meta."));
            assertEq(PayMetaKit.id(m), t.entryRef, "the row's entryRef commits to its PayMeta");
            vm.prank(t.relayer);
            uint256 g = gasleft();
            tok.mtxPayWithPayeeFee(t, payerAuth, fee, feeTo, until, payeeAuth, m);
            g -= gasleft();
            emit log_named_uint(
                string.concat(
                    "mtxPayWithPayeeFee ",
                    vm.parseJsonString(vj, string.concat(r, "payer")),
                    " > ",
                    vm.parseJsonString(vj, string.concat(r, "payee"))
                ),
                g
            );
            assertEq(tok.balanceOfUA(t.to), before + t.value - fee);
            ++n;
        }
        assertEq(n, 11);
        assertEq(tok.balanceOf(address(0xFEE)), 11 * 300_000);
    }

    function _metaAt(string memory p) internal view returns (MetaTxLib.PayMeta memory m) {
        m.salt = vm.parseJsonBytes32(vj, string.concat(p, "salt"));
        m.payNo = vm.parseJsonBytes32(vj, string.concat(p, "payNo"));
        m.save = vm.parseJsonBool(vj, string.concat(p, "save"));
        m.schema = uint16(vm.parseJsonUint(vj, string.concat(p, "schema")));
        m.body = vm.parseJsonBytes(vj, string.concat(p, "body"));
    }

    /// `id`'s `UASig` over `digest` under `purpose`: a native id's own ECDSA, a derived one through the registry.
    function _authorizedAs(bytes32 id, bytes32 purpose, bytes32 digest, IUARegistry.UASig memory auth) internal view {
        if (UAKinds.inNativeSpace(id)) assertEq(ECDSA.recover(digest, auth.signature), address(uint160(uint256(id))));
        else reg.requireAuthorized(id, purpose, digest, auth);
    }

    function _authorized(bytes32 from, bytes32 digest, bytes memory auth) internal view {
        if (UAKinds.inNativeSpace(from)) {
            assertEq(ECDSA.recover(digest, auth), address(uint160(uint256(from))));
        } else {
            reg.requireAuthorized(from, UAKinds.PURPOSE_METATX, digest, UACall.auth(from, auth));
        }
    }

    function _fund(bytes32 id, uint256 amount) internal {
        if (UAKinds.inNativeSpace(id)) {
            tok.mint(address(uint160(uint256(id))), amount, EnvKit.codeUidOf(address(tok)));
        } else {
            tok.mint(address(this), amount, EnvKit.codeUidOf(address(tok)));
            tok.transferToUA(id, amount);
        }
    }
}
