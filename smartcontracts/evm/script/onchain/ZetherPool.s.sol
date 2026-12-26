// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ZetherE2E} from "../ZetherE2E.s.sol";
import {console} from "forge-std/Script.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IAdmin} from "../../src/governance/IAdmin.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";
import {WrappedZetherToken} from "../../src/zether/WrappedZetherToken.sol";
import {MockERC20} from "../../test/helpers/Mocks.sol";
import {IZetherPool} from "../../src/zether/pool/IZetherPool.sol";
import {IZetherPoolVerifier} from "../../src/zether/pool/IZetherPoolVerifier.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {ZetherKeys} from "../../test/zether/helpers/ZetherKeys.sol";
import {ZetherPoolTypes} from "../../src/zether/pool/ZetherPoolTypes.sol";
import {PoseidonBls} from "../../src/zether/pool/PoseidonBls.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {GovernanceRouter} from "../../src/governance/GovernanceRouter.sol";
import {GovernanceRouterTypes as T} from "../../src/governance/GovernanceRouterBase.sol";
import {IRegulatedToken} from "../../src/regulated/IRegulatedToken.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {OnchainForwarder} from "./OnchainForwarder.sol";
import {OnchainReads} from "./OnchainReads.sol";
import {OnchainWallet} from "./OnchainWallet.sol";

/// @notice zether-pool L2 Task 36, the on-chain run's group `zetherpool` (not `pool`: Zether ≠ PQZ), first slice: the pool
///         entries on each pool-capable kind the deploy books (2, 3, 10, 11), on a token `P` of each made on the deploy's
///         factory and release (`CUSTOM` with one denomination 1000, `LINEAGE`, `ALL`, the auditor link off; kind 10 with
///         the deploy's `ComplianceRegistry`, KYC, as the zether group's regulated twin), every proof under the release
///         keys (`ZetherPoolProofs`, `zether-pool-vectors release <entry>`): alice's hidden deposit (circuit 18), the
///         sender's public deposit, the hidden note's `PUBLIC` withdraw to the sender (circuit 0; the same fixture under
///         the test keys refused `BadProof` by a call first), the public note's ragequit (circuit 16), a second public
///         deposit and its note's `ZETHER` withdraw to bob through a paid relayer (the payer key sends it, fee 5); bob's
///         credit checked by decryption, every pool view read back from state and compared with what the group wrote.
///         The negatives (each beside an accepted call, by `eth_call` on the final state, `coverage.py neg`): a sibling
///         chain word, an expired withdraw, the token itself the relayer (`PoolPayee`), an unknown root, a nonzero ASP root
///         under `ALL`, a link on a link-off token, a replay (`NullifierSpent`, `PoolNonce`), a changed public input
///         (`BadProof`), a public deposit signed by another key, a deposit on a pool-off token (`PoolDisabled`). P's
///         hidden side (`_hiddenSide`): alice's second hidden deposit, a hidden withdraw to her (circuit 8) and the hidden
///         note's ragequit, her pending checked by decryption. Token `L` (`_linkKind`: the auditor link, release keys 1
///         and 9, the copy decrypted), token `A` (`_aspKind`: `NAMED_ASP`, the root posted by bob, release key 2), token
///         `D` on kinds 10 and 11 (`_excludeKind`: `CHAIN_DERIVED`, `CREATOR`, the relayed and the issuer's exclusions,
///         release keys 6 and 17, kind 10 frozen, kind 11 paused). Writes `deployments/onchain-<net>-zetherpool.json` (address -> label).
///         Needs --ffi, `PRIVATE_KEY` (the sender), `NET`. Test chains only. UNAUDITED contracts.
contract ZetherPoolGroup is ZetherE2E {
    using stdJson for string;

    uint64 internal constant ZV = 300; // the ZETHER leg's amount to bob
    uint64 internal constant RFEE = 5; // the paid relayer's fee
    uint256 internal constant RHO_P2 = 0x7e3; // the second public deposit's note
    uint256 internal constant RHO_H2 = 0x7e5; // alice's second hidden deposit, ragequit from the hidden source
    uint256 internal constant RHO_P3 = 0x7e6; // the third public deposit, withdrawn hidden to alice
    uint256 internal constant RHO_L0 = 0x7f0; // token L's notes: the linked withdraw, the linked hidden withdraw
    uint256 internal constant RHO_L1 = 0x7f1;
    uint256 internal constant RHO_A0 = 0x7f2; // token A's notes: the withdraw against the ASP root, a second label
    uint256 internal constant RHO_A1 = 0x7f3;
    uint256 internal constant AUD_USER = 2; // token L's auditor: user 2's key (test chains only)
    bytes32 internal constant SIBLING_WORD = keccak256("scaas.onchain.sibling-chain-word");

    string internal bookJson;
    string internal netName;

    function _negFile() internal view virtual returns (string memory) {
        return string.concat("deployments/onchain-", netName, "-zetherpool-neg.txt");
    }

    /// `OnchainBase._negData`'s line: from to data expected what.
    function _neg(address to, bytes memory data, bytes memory expected, string memory what) internal {
        vm.writeLine(
            _negFile(),
            string.concat(
                vm.toString(me), " ", vm.toString(to), " ", vm.toString(data), " ", vm.toString(expected), " ", what
            )
        );
    }

    /// A view the script changes no more, asked again on the chain after the broadcast (OnchainReads).
    function _onChain(address to, bytes memory data, string memory what) internal {
        OnchainReads.list(_negFile(), to, data, 0, what);
    }

    function _book(address a, string memory label) internal {
        bookJson = vm.serializeString("zetherpool-book", vm.toString(a), label);
    }

    function pool() external {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        me = vm.addr(pk);
        pk_ = pk;
        netName = vm.envOr("NET", string("local"));
        _load();
        salt = keccak256(abi.encode("scaas.onchain.zetherpool", block.number));
        if (vm.exists(_negFile())) vm.removeFile(_negFile());
        _poolProofsInit(cli);
        vm.startBroadcast(pk);
        _register();
        (bool ok,) = payable(vm.addr(PAYER_PK)).call{value: 0.2 ether}(""); // the paid relayer's gas
        require(ok, "fund the relayer");
        uint8[4] memory kinds = [2, 3, 10, 11];
        for (uint256 i; i < 4; ++i) {
            _kind(kinds[i]);
            _linkKind(kinds[i]);
            _aspKind(kinds[i]);
        }
        (fw, wallet) = (new OnchainForwarder(), new OnchainWallet());
        _book(address(fw), "OnchainForwarder");
        _book(address(wallet), "OnchainWallet");
        _excludeKind(10);
        _excludeKind(11);
        _poolOff();
        vm.stopBroadcast();
        _poolProofsDone();
        vm.writeJson(bookJson, string.concat("deployments/onchain-", netName, "-zetherpool.json"));
    }

    // ------------------------------------------------------------------ the tokens

    function _label(uint8 k) internal pure returns (string memory) {
        return k == 2
            ? "NormalZetherToken"
            : k == 3 ? "WrappedZetherToken" : k == 10 ? "NormalZetherRegulatedToken" : "WrappedZetherRegulatedToken";
    }

    /// Token `P` of kind `k`.
    function _token(uint8 k) internal returns (address) {
        IFactoryToken.TokenConfig memory c;
        c.conf = _poolConf();
        return _tokenWith(k, c, "P");
    }

    /// The group's token `tag` of kind `k` from `c` (its `conf`, and for token D its regulated bits, admin and issuer);
    /// alice holds `POOL_SHIELDED` shielded (rolled over), the sender public units.
    function _tokenWith(uint8 k, IFactoryToken.TokenConfig memory c, string memory tag) internal returns (address p) {
        (c.name, c.symbol, c.decimals) = (string.concat("Zether pool ", tag), string.concat("zp", tag), 6);
        c.features |= 1 << GovernanceBits.PAYABLE;
        bytes32 s = keccak256(abi.encode(salt, "zetherpool", tag, k));
        if (k == 2 || k == 10) {
            (c.initialSupply, c.initialHolder) = (1_000_000, me);
            if (k == 10) {
                c.reg.complianceRegistry = dep.readAddress(".compliance_registry"); // KYC, as the zether group's twin
                (c.features, c.reg.deniedFlags) = (c.features | 1 << GovernanceBits.KYC, 1); // no account is denied
                c.reg.termsHash = keccak256("scaas.onchain.terms");
            }
            p = fac.createToken(
                k == 2 ? IOpenFactory.TokenKind.NORMAL_ZETHER : IOpenFactory.TokenKind.NORMAL_ZETHER_REGULATED,
                1,
                abi.encode(c),
                s
            );
            NormalZetherToken(p).mtxShield(uas[0], POOL_SHIELDED);
        } else {
            MockERC20 m = new MockERC20("Zether pool USD", "zpUSD", 6);
            m.mint(me, 1_000_000);
            c.legs = new IFactoryToken.Leg[](1);
            c.legs[0] = IFactoryToken.Leg(address(m), 1, 1);
            p = fac.createToken(
                k == 3 ? IOpenFactory.TokenKind.WRAPPED_ZETHER : IOpenFactory.TokenKind.WRAPPED_ZETHER_REGULATED,
                1,
                abi.encode(c),
                s
            );
            IERC20(address(m)).approve(p, 100_000);
            WrappedZetherToken(payable(p)).mtxWrapShield(address(m), POOL_SHIELDED, uas[0]);
            WrappedZetherToken(payable(p)).wrap(10_000);
        }
        NormalZetherToken(p).mtxRollOver(uas[0], 1);
        require(IZetherPool(p).poolOn(), "the pool is off on the deployed release");
        _book(p, _label(k));
        console.log(string.concat("      zetherpool ", tag, " kind ", vm.toString(k), " at ", vm.toString(p)));
    }

    /// One kind: Task 31's four entries (ZetherE2E's `_poolHidden`, `_poolPublic`, `_poolWithdraw`, `_poolRagequit`, on
    /// this token), then a second public deposit and its note's relayed `ZETHER` withdraw to bob; the views; the negatives.
    function _kind(uint8 k) internal {
        pt = _token(k);
        pOf[k] = pt;
        _expect(pt, 0, POOL_SHIELDED, 0, string.concat("kind ", vm.toString(k), ": alice shielded 2000"));
        uint64 vub = uint64(block.number + 100_000);
        _poolHidden(vub);
        bytes memory pub1 = _publicCall(RHO_PUBLIC, vub);
        (bool ok,) = pt.call(pub1);
        require(ok, "public deposit 1");
        labelPublic = _labelOf(pt, MetaTxLib.pad(me), 2, 0);
        _poolWithdraw(vub);
        _poolRagequit(vub);
        (ok,) = pt.call(_publicCall(RHO_P2, vub));
        require(ok, "public deposit 2");
        bytes32 label2 = _labelOf(pt, MetaTxLib.pad(me), 2, 1);
        (ZetherPoolTypes.ZetherPoolWithdraw memory w, bytes memory proof) = _relayedZether(label2, vub);
        _views(k, label2, w.nullifier);
        _hiddenSide(vub);
        _negatives(pub1, w, proof);
        console.log(
            string.concat("ok    zetherpool kind ", vm.toString(k), ": entries, views read back, negatives listed")
        );
    }

    /// The sender's public deposit of note `rho` at its next pool nonce (calldata; signed now).
    function _publicCall(uint256 rho, uint64 vub) internal view returns (bytes memory) {
        bytes32 d = MetaTxLib.pad(me);
        uint64 nonce = IZetherPool(pt).poolNonce(d);
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        IUARegistry.UASig memory auth = _nativeSig(_publicDigest(pt, d, PV, _right(rho), nonce, vub));
        return
            abi.encodeCall(IZetherPool.mtxPoolDepositPublic, (d, PV, _right(rho), bytes16(0), nonce, none, vub, auth));
    }

    /// Note `label2` (leaf 3) withdrawn on the `ZETHER` leg to bob, 300, through the paid relayer (the payer key sends
    /// it, fee 5 in public units to the relayer); bob's pending credit checked by decryption.
    function _relayedZether(bytes32 label2, uint64 vub)
        internal
        returns (ZetherPoolTypes.ZetherPoolWithdraw memory f, bytes memory proof)
    {
        address relayer = vm.addr(PAYER_PK);
        WithdrawIn memory w;
        (w.t, w.index, w.label, w.v, w.rho) = (pt, 3, label2, PV, RHO_P2);
        (w.leg, w.recipient, w.amount) = (ZetherPoolTypes.LEG_ZETHER, uas[1], ZV);
        (w.relayer, w.fee, w.vub) = (MetaTxLib.pad(relayer), RFEE, vub);
        (f, proof,) = _proveWithdraw(w, "");
        uint256 r0 = IERC20(pt).balanceOf(relayer);
        vm.stopBroadcast();
        vm.broadcast(PAYER_PK);
        (bool ok,) = pt.call(_withdrawCall(f, proof));
        require(ok, "the relayed ZETHER withdraw");
        vm.startBroadcast(pk_);
        require(IERC20(pt).balanceOf(relayer) == r0 + RFEE, "the relayer's fee");
        ZetherPoolTypes.ZetherPoolNullifierRecord memory n = IZetherPool(pt).poolNullifier(f.nullifier);
        require(n.kind == 1 && n.amount == ZV && n.fee == RFEE && n.changeIndex == 4, "ZETHER withdraw: the record");
        _expect(pt, 1, 0, ZV, "ZETHER withdraw 300 to bob (release key 0, paid relayer): bob");
    }

    /// Every pool view read back and compared with what the group wrote: three deposits (hidden 0, public 1, 3), three
    /// spends (withdraw, ragequit, withdraw), five leaves, the config, no delivery, no link, no credit, no ASP root.
    function _views(uint8 k, bytes32 label2, bytes32 nfZ) internal view {
        IZetherPool p = IZetherPool(pt);
        bytes32 me32 = MetaTxLib.pad(me);
        require(p.poolOn() && p.poolId() != 0, "poolOn, poolId");
        IFactoryToken.ZetherPoolConfig memory c = p.poolConfig();
        require(c.mode == 1 && c.denominations.length == 1 && c.denominations[0] == PV, "poolConfig");
        require(p.poolSink().x0 != 0 || p.poolSink().x1 != 0, "poolSink");
        require(p.poolNonce(me32) == 2 && p.poolDepositCount() == 3 && p.poolNextIndex() == 5, "the counters");
        (bytes32[] memory labels, ZetherPoolTypes.ZetherPoolDepositRecord[] memory recs) = p.poolDeposits(0, 3);
        require(labels[0] == labelHidden && labels[1] == labelPublic && labels[2] == label2, "poolDeposits");
        require(recs[0].source == 1 && recs[1].source == 2 && recs[2].leafIndex == 3, "the deposit records");
        require(p.poolDeposit(label2).depositor == me32 && p.poolDeposit(label2).depositIndex == 2, "poolDeposit");
        require(p.poolLeaves(0, 5).length == 5, "poolLeaves");
        (bytes32[30] memory roots, uint64 rc) = p.poolRoots();
        require(rc == 6 && roots[0] != 0, "poolRoots: the empty tree and five inserts");
        (ZetherPoolTypes.ZetherPoolSpendRecord[] memory sp, uint64 sc) = p.poolSpends(0, 3);
        require(
            sc == 3 && sp[0].nullifier == nfWithdraw && sp[1].nullifier == nfRagequit && sp[2].nullifier == nfZ,
            "poolSpends"
        );
        require(p.poolNullifier(nfRagequit).kind == 2, "poolNullifier");
        require(p.poolDeliveryCount() == 0 && p.poolDeliveries(0, 0).length == 0, "no delivery");
        require(p.poolAuditorLink(nfWithdraw).cCp.x0 == 0, "no link record");
        require(p.poolCredit(nfWithdraw).cW.x0 == 0, "no credit record");
        (, uint64 aspSeq) = p.poolAspRoots();
        require(aspSeq == 0, "no ASP root under ALL");
        if (k >= 10) {
            (,, uint32 assocEpoch) = p.poolAssocRoots();
            require(assocEpoch == 0, "poolAssocRoots: no exclusion");
        }
    }

    /// The negatives of this token, each beside an accepted call it changes in one thing (`coverage.py neg`).
    function _negatives(bytes memory pub1, ZetherPoolTypes.ZetherPoolWithdraw memory w, bytes memory proof) internal {
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        ZetherPoolTypes.ZetherPoolAuditorLink memory off;
        bytes32 own = w.chainUid;
        ZetherPoolTypes.ZetherPoolWithdraw memory v = _copy(w);
        v.chainUid = SIBLING_WORD;
        _neg(
            pt,
            _withdrawCall(v, proof),
            abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, own, SIBLING_WORD),
            "negative withdraw: a sibling chain's word"
        );
        v = _copy(w);
        v.validUntilBlock = 1;
        _neg(
            pt,
            _withdrawCall(v, proof),
            abi.encodeWithSelector(IZetherPool.Expired.selector, uint256(1)),
            "negative withdraw: expired"
        );
        v = _copy(w);
        v.relayer = MetaTxLib.pad(pt);
        _neg(
            pt,
            _withdrawCall(v, proof),
            abi.encodeWithSelector(IZetherPool.PoolPayee.selector),
            "negative withdraw: the token itself the relayer (PoolPayee)"
        );
        v = _copy(w);
        v.root = keccak256("scaas.onchain.zetherpool.unknown-root") & bytes32(uint256(type(uint248).max));
        _neg(
            pt,
            _withdrawCall(v, proof),
            abi.encodeWithSelector(IZetherPool.UnknownRoot.selector),
            "negative withdraw: an unknown root"
        );
        v = _copy(w);
        v.aspRoot = bytes32(uint256(1));
        _neg(
            pt,
            _withdrawCall(v, proof),
            abi.encodeWithSelector(IZetherPool.AspRootForbidden.selector),
            "negative withdraw: an ASP root under ALL"
        );
        v = _copy(w);
        v.nullifier = bytes32(uint256(w.nullifier) ^ 1);
        _neg(
            pt,
            _withdrawCall(v, proof),
            abi.encodeWithSelector(IZetherPoolVerifier.BadProof.selector),
            "negative withdraw: one public input changed (BadProof)"
        );
        off.cA.x0 = bytes32(uint256(1));
        v = _copy(w); // an unspent nullifier: the link's shape is checked after NullifierSpent
        v.nullifier = bytes32(uint256(w.nullifier) ^ 1);
        _neg(
            pt,
            abi.encodeCall(IZetherPool.mtxPoolWithdraw, (v, none, off, proof)),
            abi.encodeWithSelector(IZetherPool.AuditorLinkForbidden.selector),
            "negative withdraw: a link on a link-off token"
        );
        _neg(
            pt,
            _withdrawCall(w, proof),
            abi.encodeWithSelector(IZetherPool.NullifierSpent.selector),
            "negative withdraw: a replay (NullifierSpent)"
        );
        _neg(
            pt,
            pub1,
            abi.encodeWithSelector(IZetherPool.PoolNonce.selector),
            "negative public deposit: a replay (PoolNonce)"
        );
        _neg(
            pt,
            _otherKeyDeposit(),
            abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector),
            "negative public deposit: signed by another key"
        );
    }

    // ------------------------------------------------------------------ P's hidden side (Task 36)

    /// Alice's hidden deposit of note `rho` from her rolled-over acc `balance` (circuit 18, her Zether key signs);
    /// returns its label and leaf.
    function _hiddenDeposit(uint256 rho, uint256 balance, uint64 vub) internal returns (bytes32 label, uint32 leaf) {
        leaf = uint32(IZetherPool(pt).poolNextIndex());
        HiddenCall memory k = _proveHidden(HiddenIn(pt, xs[0], uas[0], balance, PV, _right(rho), vub, false));
        IUARegistry.UASig memory auth;
        auth.signature = ZetherKeys.schnorr(
            xs[0],
            reg.uaMessage(UAKinds.ZETHER_BLS12381, ZetherPoolTypes.PURPOSE_ZETHER_POOL, _hiddenSigned(pt, k)),
            true
        );
        label = _sendHidden(k, vub, auth);
        require(label == k.label && IZetherPool(pt).poolDeposit(label).leafIndex == leaf, "hidden deposit 2: record");
    }

    /// Token P's hidden-amount side: alice's second hidden deposit (her acc to 0, before any credit reaches her pending:
    /// the transfer's statement reads her acc); a third public deposit withdrawn hidden to alice (circuit 8, under her
    /// registered key, no auditor on P), the credit record read back; the second hidden note ragequit by alice (circuit
    /// 16, the hidden source: a public-amount credit to her pending). Both credits checked by decryption: acc 0, pending
    /// 600 + 1000. The hidden withdraw's replay refused (`NullifierSpent`).
    function _hiddenSide(uint64 vub) internal {
        (bytes32 labelH2, uint32 leafH2) = _hiddenDeposit(RHO_H2, POOL_SHIELDED - PV, vub);
        _expect(pt, 0, 0, 0, "hidden deposit 2 (release key 18): alice");
        bytes32 d = MetaTxLib.pad(me);
        uint64 nonce = IZetherPool(pt).poolNonce(d);
        (bool ok,) = pt.call(_publicCall(RHO_P3, vub));
        require(ok, "public deposit 3");
        WithdrawIn memory w;
        (w.t, w.circuitId, w.index, w.label) =
        (pt, 8, uint32(IZetherPool(pt).poolNextIndex() - 1), _labelOf(pt, d, 2, nonce));
        (w.v, w.rho, w.recipient, w.amount, w.vub) = (PV, RHO_P3, uas[0], W_AMOUNT, vub);
        w.yRcpt = reg.keyOf(uas[0]);
        WithdrawCall memory c = _proveAny(w);
        (ok,) = pt.call(_withdrawData(c));
        require(ok, "the hidden withdraw");
        ZetherPoolTypes.ZetherPoolCreditRecord memory r = IZetherPool(pt).poolCredit(c.h.nullifier);
        require(
            keccak256(abi.encode(r.cW, r.dW)) == keccak256(abi.encode(c.credit.cW, c.credit.dW))
                && keccak256(abi.encode(r.yRcpt)) == keccak256(w.yRcpt),
            "hidden withdraw: the credit record"
        );
        ZetherPoolTypes.ZetherPoolNullifierRecord memory n = IZetherPool(pt).poolNullifier(c.h.nullifier);
        require(
            n.kind == ZetherPoolTypes.SPEND_WITHDRAW_HIDDEN && n.amount == 0 && n.withdrawMemo == c.h.wMemo, "kind 3"
        );
        _expect(pt, 0, 0, W_AMOUNT, "hidden withdraw 600 to alice (release key 8): alice");
        RagequitCall memory q = _proveRagequit(RagequitIn(pt, 16, leafH2, labelH2, PV, RHO_H2, vub));
        IUARegistry.UASig memory auth;
        auth.signature = ZetherKeys.schnorr(
            xs[0], reg.uaMessage(UAKinds.ZETHER_BLS12381, ZetherPoolTypes.PURPOSE_ZETHER_POOL, q.signed), true
        );
        IZetherPool(pt).mtxPoolRagequit(q.label, q.leafIndex, q.amount, q.nullifier, q.vub, q.proof, auth);
        require(IZetherPool(pt).poolNullifier(q.nullifier).kind == 2, "hidden-source ragequit: the record");
        _expect(pt, 0, 0, W_AMOUNT + PV, "ragequit 1000 from the hidden source (release key 16): alice");
        _neg(
            pt,
            _withdrawData(c),
            abi.encodeWithSelector(IZetherPool.NullifierSpent.selector),
            "negative hidden withdraw: a replay (NullifierSpent)"
        );
    }

    // ------------------------------------------------------------------ token L: the auditor link (Task 36)

    /// The sender's public deposits of notes `rho0`, `rho1` on `pt` (leaves `n`, `n + 1`); their labels.
    function _twoPublic(uint256 rho0, uint256 rho1, uint64 vub) internal returns (bytes32 l0, bytes32 l1) {
        bytes32 d = MetaTxLib.pad(me);
        uint64 n = IZetherPool(pt).poolNonce(d);
        (bool ok,) = pt.call(_publicCall(rho0, vub));
        require(ok, "public deposit");
        (ok,) = pt.call(_publicCall(rho1, vub));
        require(ok, "public deposit");
        (l0, l1) = (_labelOf(pt, d, 2, n), _labelOf(pt, d, 2, n + 1));
    }

    /// The link record of `nf` is the call's link (`cA`, `dA`, `cCp`), at the token's auditor epoch.
    function _linkRecord(bytes32 nf, ZetherPoolTypes.ZetherPoolAuditorLink memory l) internal view {
        ZetherPoolTypes.ZetherPoolAuditorLinkRecord memory r = IZetherPool(pt).poolAuditorLink(nf);
        (uint32 epoch,,,,) = IZetherToken(pt).auditorState();
        require(
            keccak256(abi.encode(r.cA, r.dA, r.cCp)) == keccak256(abi.encode(l.cA, l.dA, l.cCp)) && r.keyEpoch == epoch,
            "poolAuditorLink: the link record"
        );
    }

    /// Token L of kind `k`: `LINEAGE`, `ALL`, the auditor link on (the auditor user 2's key, `OPTIONAL`). Two public
    /// deposits; note 0 withdrawn with the link to the sender (`PUBLIC`, release key 1), its link record read back;
    /// note 1 withdrawn hidden with the link and the auditor copy to alice (release key 9): the link and credit records
    /// read back, alice's pending decrypted (600) and the copy under the auditor's key (600). The negative: the linked
    /// withdraw with its link removed (`AuditorLinkRequired`, an unspent nullifier: the link's shape is checked after the
    /// spend).
    function _linkKind(uint8 k) internal {
        IFactoryToken.TokenConfig memory c0;
        c0.conf = _poolConf();
        (c0.conf.auditorKey, c0.conf.auditorMode, c0.conf.zetherPool.auditorLink) = (ys[AUD_USER], 2, true);
        pt = _tokenWith(k, c0, "L");
        uint64 vub = uint64(block.number + 100_000);
        (bytes32 l0, bytes32 l1) = _twoPublic(RHO_L0, RHO_L1, vub);
        WithdrawIn memory w;
        (w.t, w.circuitId, w.index, w.label, w.v, w.rho) = (pt, 1, 0, l0, PV, RHO_L0);
        (w.leg, w.recipient, w.amount, w.vub) = (ZetherPoolTypes.LEG_PUBLIC, MetaTxLib.pad(me), W_AMOUNT, vub);
        WithdrawCall memory c = _proveAny(w);
        uint256 pub = IERC20(pt).balanceOf(me);
        (bool ok,) = pt.call(_withdrawData(c));
        require(ok, "L: the linked withdraw");
        require(IERC20(pt).balanceOf(me) == pub + W_AMOUNT, "L: the recipient's public balance");
        _linkRecord(c.w.nullifier, c.link);
        WithdrawCall memory x = abi.decode(abi.encode(c), (WithdrawCall));
        x.w.nullifier = bytes32(uint256(c.w.nullifier) ^ 1);
        delete x.link;
        _neg(
            pt,
            _withdrawData(x),
            abi.encodeWithSelector(IZetherPool.AuditorLinkRequired.selector),
            "negative withdraw: no link on a link-on token (AuditorLinkRequired)"
        );
        _linkHidden(l1, vub);
        console.log(string.concat("ok    zetherpool L kind ", vm.toString(k), ": both links read back, the copy 600"));
    }

    /// Token L's note 1 withdrawn hidden with the link and the auditor copy to alice (release key 9).
    function _linkHidden(bytes32 l1, uint64 vub) internal {
        WithdrawIn memory h;
        (h.t, h.circuitId, h.index, h.label, h.v, h.rho) = (pt, 9, 1, l1, PV, RHO_L1);
        (h.recipient, h.amount, h.vub) = (uas[0], W_AMOUNT, vub);
        (h.yRcpt, h.creditCopy) = (reg.keyOf(uas[0]), true);
        WithdrawCall memory hc = _proveAny(h);
        (bool ok,) = pt.call(_withdrawData(hc));
        require(ok, "L: the linked hidden withdraw");
        _linkRecord(hc.h.nullifier, hc.link);
        ZetherPoolTypes.ZetherPoolCreditRecord memory r = IZetherPool(pt).poolCredit(hc.h.nullifier);
        require(
            keccak256(abi.encode(r.cW, r.dW, r.cWa, r.dWa))
                == keccak256(abi.encode(hc.credit.cW, hc.credit.dW, hc.credit.cWa, hc.credit.dWa)),
            "L: the credit record"
        );
        _expect(pt, 0, POOL_SHIELDED, W_AMOUNT, "L: linked hidden withdraw 600 to alice (release key 9): alice");
        uint256 copy = _decrypt(AUD_USER, abi.encode(r.cWa), abi.encode(r.dWa));
        require(copy == W_AMOUNT, "L: the auditor's copy");
    }

    // ------------------------------------------------------------------ token A: NAMED_ASP (Task 36)

    /// Bob's (token A's `aspUA`) Zether Schnorr signature of the post of `root` at seq 1.
    function _aspSig(bytes32 root, uint64 vub) internal view returns (IUARegistry.UASig memory auth) {
        auth.signature = ZetherKeys.schnorr(
            xs[1],
            reg.uaMessage(
                UAKinds.ZETHER_BLS12381, ZetherPoolTypes.PURPOSE_ZETHER_POOL, th.aspRoot(_typed(pt), root, 1, vub)
            ),
            true
        );
    }

    /// Token A of kind `k`: `LINEAGE`, `NAMED_ASP`, `aspUA` bob's Zether UA. Two public deposits; note 0's
    /// withdraw proved against the ASP tree over both labels (release key 2), that root posted under bob's Schnorr
    /// signature (`mtxPoolSetAspRoot`, seq 1; the ring read back), then the withdraw sent. The negative: the same root again at
    /// seq 1 (`AspSeq`).
    function _aspKind(uint8 k) internal {
        IFactoryToken.TokenConfig memory c0;
        c0.conf = _poolConf();
        (c0.conf.zetherPool.associationMode, c0.conf.zetherPool.aspUA) = (2, uas[1]);
        pt = _tokenWith(k, c0, "A");
        uint64 vub = uint64(block.number + 100_000);
        (bytes32 l0, bytes32 l1) = _twoPublic(RHO_A0, RHO_A1, vub);
        WithdrawIn memory w;
        (w.t, w.circuitId, w.index, w.label, w.v, w.rho) = (pt, 2, 0, l0, PV, RHO_A0);
        (w.leg, w.recipient, w.amount, w.vub) = (ZetherPoolTypes.LEG_PUBLIC, MetaTxLib.pad(me), W_AMOUNT, vub);
        (w.aspLabels, w.aspIndex) = (string.concat("[", _qs(vm.toString(l0)), ", ", _qs(vm.toString(l1)), "]"), 0);
        WithdrawCall memory c = _proveAny(w);
        bytes32 root = c.w.aspRoot;
        IUARegistry.UASig memory auth = _aspSig(root, vub);
        IZetherPool(pt).mtxPoolSetAspRoot(root, 1, vub, auth);
        (bytes32[30] memory roots, uint64 seq) = IZetherPool(pt).poolAspRoots();
        require(seq == 1 && roots[0] == root, "poolAspRoots: the posted root");
        uint256 pub = IERC20(pt).balanceOf(me);
        (bool ok,) = pt.call(_withdrawData(c));
        require(ok, "A: the withdraw against the ASP root");
        require(IERC20(pt).balanceOf(me) == pub + W_AMOUNT, "A: the recipient's public balance");
        _neg(
            pt,
            abi.encodeCall(IZetherPool.mtxPoolSetAspRoot, (root, 1, vub, auth)),
            abi.encodeWithSelector(IZetherPool.AspSeq.selector),
            "negative mtxPoolSetAspRoot: seq not the next (AspSeq)"
        );
        console.log(string.concat("ok    zetherpool A kind ", vm.toString(k), ": ASP root posted, withdraw under it"));
    }

    // ------------------------------------------------------------------ token D: CHAIN_DERIVED, the exclusions (Task 36)

    OnchainForwarder internal fw; // every token D's issuer (any holder at role-holder level 0, CTR-GOV-0038)
    OnchainWallet internal wallet; // each token D's limited bit-5 holder (ERC-1271 under the sender's key), via the router
    mapping(uint8 => address) internal pOf; // token P of each kind
    uint256 internal constant RHO_D = 0x800; // token D's notes 0..3: RHO_D + i
    bytes32 internal constant REF_D = keccak256("scaas.onchain.zetherpool.exclude");
    uint256 internal laneD; // the wallet's router lane on this token D: 9 + its kind (each kind's negative keeps its nonce)
    address internal constant RCPT_D = address(0xD0D0); // token D's withdraw recipient (never frozen)

    /// The association tree's siblings of deposit `i` on `pt`, rebuilt from one `poolDeposits` page (an excluded label a
    /// 0 leaf; depth 32, empty subtrees `zero(h)`), as a reader does (ZAP-0012, ZAP-0066).
    function _assocSiblings(uint256 i) internal view returns (bytes32[32] memory sib) {
        (bytes32[] memory labels, ZetherPoolTypes.ZetherPoolDepositRecord[] memory recs) =
            IZetherPool(pt).poolDeposits(0, 100);
        uint256[] memory level = new uint256[](labels.length);
        for (uint256 j; j < labels.length; ++j) {
            level[j] = recs[j].excluded ? 0 : PoseidonBls._hash2(PoseidonBls.ASSOC, uint256(labels[j]), 0);
        }
        for (uint256 h; h < 32; ++h) {
            uint256 j = (i >> h) ^ 1;
            sib[h] = bytes32(j < level.length ? level[j] : PoseidonBls.zero(h));
            uint256[] memory up = new uint256[]((level.length + 1) / 2);
            for (uint256 m; m < up.length; ++m) {
                uint256 r = 2 * m + 1 < level.length ? level[2 * m + 1] : PoseidonBls.zero(h);
                up[m] = PoseidonBls._hash2(PoseidonBls.NODE, level[2 * m], r);
            }
            level = up;
        }
    }

    function _uidOf(address t_) internal view returns (bytes32 u) {
        (, u) = _separator(t_);
    }

    /// The router's EIP-712 digest of the wallet's exclusion of `label` on `pt` (fee mode `NONE`, fee 0).
    function _routerDigest(GovernanceRouter gr, MetaTxLib.UAEnvelope memory e, bytes32 label, bytes32[32] memory sib)
        internal
        view
        returns (bytes32)
    {
        return MessageHashUtils.toTypedDataHash(
            _routerSep(gr),
            keccak256(
                bytes.concat(
                    abi.encode(T.UA_ZETHER_POOL_EXCLUDE, e.from, pt),
                    abi.encode(label, REF_D, keccak256(abi.encodePacked(sib)), _uidOf(pt)),
                    abi.encode(e.batch, e.nonce, e.validUntil, e.mode, address(0), e.fee, address(0))
                )
            )
        );
    }

    /// The router's salted EIP-712 domain separator, from its `eip712Domain()`.
    function _routerSep(GovernanceRouter gr) internal view returns (bytes32) {
        (, string memory name, string memory version, uint256 chainId, address vc, bytes32 ds,) = gr.eip712Domain();
        return keccak256(
            abi.encode(UAKinds.DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), chainId, vc, ds)
        );
    }

    /// The router calldata of the wallet's exclusion of `label` on `pt` at its lane's next nonce, signed by its owner.
    function _routerExclude(bytes32 label) internal view returns (bytes memory) {
        GovernanceRouter gr = GovernanceRouter(dep.readAddress(".governance_router"));
        bytes32 from = MetaTxLib.pad(address(wallet));
        MetaTxLib.UAEnvelope memory e = MetaTxLib.UAEnvelope(
            from, laneD, gr.mtxNonce(from, laneD), block.timestamp + 7 days, 0, address(0), 0, address(0)
        );
        bytes32[32] memory sib = _assocSiblings(IZetherPool(pt).poolDeposit(label).depositIndex);
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(pk_, _routerDigest(gr, e, label, sib));
        IUARegistry.UASig memory a;
        a.signature = abi.encodePacked(r, s_, v);
        return abi.encodeCall(GovernanceRouter.mtxZetherPoolExclude, (e, pt, label, REF_D, sib, _uidOf(pt), a));
    }

    /// The issuer's (the forwarder's) direct `poolExclude` of `label` on `t_` under the chain word `word`.
    function _fwExclude(address t_, bytes32 label, bytes32 word) internal view returns (bytes memory) {
        bytes32[32] memory sib = _assocSiblings(IZetherPool(t_).poolDeposit(label).depositIndex);
        return abi.encodeCall(
            OnchainForwarder.forwardCall, (t_, abi.encodeCall(IZetherPool.poolExclude, (label, REF_D, sib, word)))
        );
    }

    /// Note `i` of `l`'s withdraw to `RCPT_D` (release key 6: `CREATOR`, the association tree over `l`, label 0 a 0
    /// leaf when `ex0`).
    function _dIn(bytes32[4] memory l, uint256 i, uint64 vub, bool ex0) internal view returns (WithdrawIn memory w) {
        (w.t, w.circuitId, w.index, w.label, w.v, w.rho) =
        (pt, 6, IZetherPool(pt).poolDeposit(l[i]).leafIndex, l[i], PV, RHO_D + i);
        (w.leg, w.recipient, w.amount, w.vub) = (ZetherPoolTypes.LEG_PUBLIC, MetaTxLib.pad(RCPT_D), W_AMOUNT, vub);
        w.aspLabels = string.concat(
            "[",
            ex0 ? "null" : _qs(vm.toString(l[0])),
            ", ",
            _qs(vm.toString(l[1])),
            ", ",
            _qs(vm.toString(l[2])),
            ", ",
            _qs(vm.toString(l[3])),
            "]"
        );
        w.aspIndex = uint32(i);
    }

    /// The depositor's ragequit of note `i` (release key 17, `CREATOR`), its public units back.
    function _dRagequit(bytes32 label, uint256 i, uint64 vub) internal {
        RagequitCall memory q =
            _proveRagequit(RagequitIn(pt, 17, IZetherPool(pt).poolDeposit(label).leafIndex, label, PV, RHO_D + i, vub));
        uint256 pub = IERC20(pt).balanceOf(me);
        IZetherPool(pt)
            .mtxPoolRagequit(q.label, q.leafIndex, q.amount, q.nullifier, q.vub, q.proof, _nativeSig(q.signed));
        require(IERC20(pt).balanceOf(me) == pub + PV, "D: the ragequit pays the depositor");
    }

    /// Token D of kind `k` (10, 11): `CREATOR`, `CHAIN_DERIVED`, `FREEZE` and `PAUSE` on, the sender the admin, the
    /// forwarder the issuer. Four public deposits; note 0's withdraw proved; the wallet granted bit 5 for one use
    /// (`grantDelay` 0: at once) and label 0 excluded through `GovernanceRouter.mtxZetherPoolExclude` (fee 0); note 1's
    /// withdraw against the new root accepted, note 0's ragequit accepted. Kind 10: the sender frozen (note 2's ragequit
    /// accepted). Kind 11: the token paused. Then the issuer's own exclusion of label 3 and its ragequit (open under
    /// both). The negatives: note 0's withdraw (`UnknownAspRoot`; `TokenPaused` on kind 11), the grant's second use
    /// (`GrantExhausted`), label 0 again (`LabelExcluded`), a sibling chain word (`ChainUidMismatch`), the sender direct
    /// (`MissingRole`), token P (`FeatureNotSet`), a deposit (`Frozen` on 10, `TokenPaused` on 11).
    function _excludeKind(uint8 k) internal {
        IFactoryToken.TokenConfig memory c;
        c.conf = _poolConf();
        (c.conf.zetherPool.ragequitMode, c.conf.zetherPool.associationMode) = (1, 1);
        c.features = 1 << GovernanceBits.FREEZE | 1 << GovernanceBits.PAUSE;
        (c.admin, c.roles.issuer) = (MetaTxLib.pad(me), MetaTxLib.pad(address(fw)));
        c.reg.termsHash = keccak256("scaas.onchain.terms");
        (pt, laneD) = (_tokenWith(k, c, "D"), 9 + k);
        uint64 vub = uint64(block.number + 100_000);
        bytes32[4] memory l;
        uint64 n = IZetherPool(pt).poolNonce(MetaTxLib.pad(me));
        for (uint256 i; i < 4; ++i) {
            (bool ok,) = pt.call(_publicCall(RHO_D + i, vub));
            require(ok, "D: public deposit");
            l[i] = _labelOf(pt, MetaTxLib.pad(me), 2, n + uint64(i));
        }
        WithdrawCall memory w0 = _proveAny(_dIn(l, 0, vub, false));
        _dExclude(k, l);
        bytes memory w0Data = _withdrawData(w0);
        if (k == 10) {
            _neg(
                pt,
                w0Data,
                abi.encodeWithSelector(IZetherPool.UnknownAspRoot.selector),
                "negative withdraw: an excluded label's note, proved before (UnknownAspRoot)"
            );
        }
        WithdrawCall memory w1 = _proveAny(_dIn(l, 1, vub, true));
        uint256 pub = IERC20(pt).balanceOf(RCPT_D);
        (bool sent,) = pt.call(_withdrawData(w1));
        require(sent && IERC20(pt).balanceOf(RCPT_D) == pub + W_AMOUNT, "D: note 1's withdraw against the new root");
        _dRagequit(l[0], 0, vub);
        _dStates(k, l, vub, w0Data);
        console.log(
            string.concat("ok    zetherpool D kind ", vm.toString(k), ": relayed + issuer exclusions, ragequits")
        );
    }

    /// The wallet's one-use grant, the relayed exclusion of label 0 (the record and the window's restart read back), the
    /// authority negatives.
    function _dExclude(uint8 k, bytes32[4] memory l) internal {
        IGovernance.GrantTerms memory g;
        (g.max, g.maxUses) = (type(uint128).max, 1);
        IGovernance(pt).setGrant(GovernanceBits.FREEZE, MetaTxLib.pad(address(wallet)), g, _uidOf(pt));
        (,, uint32 e0) = IZetherPool(pt).poolAssocRoots();
        address gr = dep.readAddress(".governance_router");
        (bool ok,) = gr.call(_routerExclude(l[0]));
        require(ok, "D: the relayed exclusion");
        (,, uint32 e1) = IZetherPool(pt).poolAssocRoots();
        require(IZetherPool(pt).poolDeposit(l[0]).excluded && e1 == e0 + 1, "D: label 0 excluded, the window restarted");
        _dNegatives(l, gr);
        _dFeatureNotSet(pOf[k], l[1]);
    }

    /// The exclusion's authority negatives on `pt` (by `eth_call` on the final state).
    function _dNegatives(bytes32[4] memory l, address gr) internal {
        _neg(
            gr,
            _routerExclude(l[1]),
            abi.encodeWithSelector(IGovernance.GrantExhausted.selector, uint8(5)),
            "negative relayed exclusion: the one-use grant spent (GrantExhausted)"
        );
        _neg(
            address(fw),
            _fwExclude(pt, l[0], _uidOf(pt)),
            abi.encodeWithSelector(IZetherPool.LabelExcluded.selector),
            "negative exclusion: a label excluded already (LabelExcluded)"
        );
        _neg(
            address(fw),
            _fwExclude(pt, l[1], SIBLING_WORD),
            abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, _uidOf(pt), SIBLING_WORD),
            "negative exclusion: a sibling chain word (ChainUidMismatch)"
        );
        _neg(
            pt,
            abi.encodeCall(IZetherPool.poolExclude, (l[1], REF_D, _assocSiblings(1), _uidOf(pt))),
            abi.encodeWithSelector(IGovernance.MissingRole.selector, GovernanceBits.FREEZE, MetaTxLib.pad(me)),
            "negative exclusion: the sender, no bit 5 (MissingRole)"
        );
    }

    /// The issuer's exclusion on token P `p` (bit 5 not set): `FeatureNotSet(5)`.
    function _dFeatureNotSet(address p, bytes32 label) internal {
        bytes32[32] memory none;
        bytes memory inner = abi.encodeCall(IZetherPool.poolExclude, (label, REF_D, none, _uidOf(p)));
        _neg(
            address(fw),
            abi.encodeCall(OnchainForwarder.forwardCall, (p, inner)),
            abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, GovernanceBits.FREEZE),
            "negative exclusion: token P, bit 5 not set (FeatureNotSet)"
        );
    }

    /// Kind 10: the sender frozen, note 2's ragequit accepted, a deposit refused `Frozen`. Kind 11: the token paused, a
    /// deposit and note 0's withdraw refused `TokenPaused`. Both: the issuer's own exclusion of label 3, then its ragequit.
    function _dStates(uint8 k, bytes32[4] memory l, uint64 vub, bytes memory w0Data) internal {
        bytes32 u = _uidOf(pt);
        if (k == 10) {
            fw.forwardCall(pt, abi.encodeCall(IRegulatedToken.freeze, (MetaTxLib.pad(me), REF_D, bytes32(0), u)));
            _dRagequit(l[2], 2, vub);
            _neg(
                pt,
                _publicCall(RHO_D + 4, vub),
                abi.encodeWithSelector(IRegulatedToken.Frozen.selector, MetaTxLib.pad(me)),
                "negative public deposit: the depositor frozen (Frozen)"
            );
        } else {
            uint64 until = uint64(block.timestamp + 1 days);
            fw.forwardCall(pt, abi.encodeCall(IRegulatedToken.pause, (REF_D, until, u)));
            bytes memory paused = abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until);
            _neg(pt, _publicCall(RHO_D + 4, vub), paused, "negative public deposit: the token paused (TokenPaused)");
            _neg(pt, w0Data, paused, "negative withdraw: the token paused (TokenPaused)");
        }
        uint256 e0 = _epoch();
        fw.forwardCall(pt, abi.encodeCall(IZetherPool.poolExclude, (l[3], REF_D, _assocSiblings(3), u)));
        require(
            IZetherPool(pt).poolDeposit(l[3]).excluded && _epoch() == e0 + 1, "D: the issuer's exclusion of label 3"
        );
        _dRagequit(l[3], 3, vub);
    }

    function _epoch() internal view returns (uint256 e) {
        (,, e) = IZetherPool(pt).poolAssocRoots();
    }

    /// A copy of `w` (a memory struct assignment shares the struct: each negative changes its own copy, one field each).
    function _copy(ZetherPoolTypes.ZetherPoolWithdraw memory w)
        internal
        pure
        returns (ZetherPoolTypes.ZetherPoolWithdraw memory)
    {
        return abi.decode(abi.encode(w), (ZetherPoolTypes.ZetherPoolWithdraw));
    }

    /// The sender's public deposit at its next nonce, signed by the payer's key.
    function _otherKeyDeposit() internal view returns (bytes memory) {
        bytes32 d = MetaTxLib.pad(me);
        uint64 nonce = IZetherPool(pt).poolNonce(d);
        uint64 vub = uint64(block.number + 100_000);
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        bytes32 digest = _publicDigest(pt, d, PV, _right(0x7e4), nonce, vub);
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(PAYER_PK, reg.uaAuthDigest(d, ZetherPoolTypes.PURPOSE_ZETHER_POOL, digest));
        IUARegistry.UASig memory auth;
        auth.signature = abi.encodePacked(r, s, v);
        return
            abi.encodeCall(IZetherPool.mtxPoolDepositPublic, (d, PV, _right(0x7e4), bytes16(0), nonce, none, vub, auth));
    }

    /// A kind-2 token with the pool off (`OFF`, mode 2): its public deposit `PoolDisabled`.
    function _poolOff() internal {
        IFactoryToken.TokenConfig memory c;
        (c.name, c.symbol, c.decimals, c.features) = ("Zether pool off", "zpOff", 6, 1 << GovernanceBits.PAYABLE);
        (c.initialSupply, c.initialHolder, c.conf) = (1_000_000, me, _conf());
        c.conf.zetherPool.mode = 2; // OFF
        address off = fac.createToken(
            IOpenFactory.TokenKind.NORMAL_ZETHER, 1, abi.encode(c), keccak256(abi.encode(salt, "zetherpool-off"))
        );
        require(!IZetherPool(off).poolOn(), "the pool-off token");
        _book(off, "NormalZetherToken");
        pt = off;
        _neg(
            off,
            _publicCall(RHO_PUBLIC, uint64(block.number + 100_000)),
            abi.encodeWithSelector(IZetherPool.PoolDisabled.selector),
            "negative public deposit: the pool off (PoolDisabled)"
        );
    }
}
