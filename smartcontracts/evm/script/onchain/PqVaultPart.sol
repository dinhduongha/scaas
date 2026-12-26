// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IRescuable} from "../../src/governance/IRescuable.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IPqChat} from "../../src/pqchat/IPqChat.sol";
import {PqChatTypes} from "../../src/pqchat/PqChatTypes.sol";
import {IPqVault} from "../../src/pqvault/IPqVault.sol";
import {PqVault as PqVaultFace} from "../../src/pqvault/PqVault.sol";
import {PqVaultTypes} from "../../src/pqvault/PqVaultTypes.sol";
import {OnchainBase} from "./OnchainBase.sol";

/// @dev `PqVaultTypes` over calldata, run in the script's own EVM (never broadcast): the typed digests of both domains.
contract PqVaultDigests {
    function create(IPqVault.PqVaultCreate calldata v, bytes32 ds) external pure returns (bytes32) {
        return PqVaultTypes.typed(ds, PqVaultTypes.hashCreate(v));
    }

    function epoch(IPqVault.PqVaultEpoch calldata e, bytes32 ds) external pure returns (bytes32) {
        return PqVaultTypes.typed(ds, PqVaultTypes.hashEpoch(e));
    }

    function leave(IPqVault.PqVaultLeave calldata l, bytes32 ds) external pure returns (bytes32) {
        return PqVaultTypes.typed(ds, PqVaultTypes.hashLeave(l));
    }

    function remove(IPqVault.PqVaultRemove calldata r, bytes32 ds) external pure returns (bytes32) {
        return PqVaultTypes.typed(ds, PqVaultTypes.hashRemove(r));
    }

    function item(IPqVault.PqVaultItem calldata it, bytes32 ds) external pure returns (bytes32) {
        return PqVaultTypes.typed(ds, PqVaultTypes.hashItem(it));
    }

    function edit(IPqVault.PqVaultEdit calldata d, bytes32 ds) external pure returns (bytes32) {
        return PqVaultTypes.typed(ds, PqVaultTypes.hashEdit(d));
    }

    function batch(IPqVault.PqVaultBatch calldata b, bytes32 ds) external pure returns (bytes32) {
        return PqVaultTypes.typed(ds, PqVaultTypes.hashBatch(b));
    }

    function wrap(IPqChat.Wrap calldata w) external pure returns (bytes32) {
        return PqChatTypes.hashWrap(w);
    }

    function dsB(address c) external view returns (bytes32) {
        return PqVaultTypes.dsB(c);
    }
}

/// @notice `PqVault` (CTR-PQV-0001) for group `pqchat`, whose three ML-DSA-65 UAs are the members here too: a portable vault
///         (mode 0) of two with an item, its edit and a batch of two; a chain-bound one (mode 1) of three, its wraps landed in
///         two parts, then a leave, a removal and the rekey that keeps the creator alone; `rescue`. Every record is sent by
///         test key 2 (anyone submits), the state read back after each step; refusals by eth_call after the broadcast. The
///         ciphertexts and wraps are stand-in bytes (the contract checks shapes and hashes only). UNAUDITED.
abstract contract PqVaultPart is OnchainBase {
    IUARegistry private vr;
    IPqVault private va;
    PqVaultDigests private vh;
    bytes32[3] private vm3; // the members, sorted
    bytes32 private vuid;

    /// @dev Member `i`'s ML-DSA-65 signature over the registry's message `uaMsg`.
    function _memberSign(uint256 i, bytes32 uaMsg) internal virtual returns (bytes memory);

    function _vaults(IUARegistry r, OpenFactory f, bytes32[3] memory members, address stray) internal {
        (vr, vm3, vuid, vh) = (r, members, f.chainUid(), new PqVaultDigests());
        _vaultRelease(f);
        uint64 n = uint64(uint256(runSalt)) >> 8;
        _portableVault(n);
        _boundVault(n + 1);
        vm.broadcast(k1);
        IERC20(stray).transfer(address(va), 10);
        vm.broadcast(k3);
        IRescuable(address(va)).rescue(stray);
        require(IERC20(stray).balanceOf(address(va)) == 0, "PqVault.rescue");
        _vr(abi.encodeCall(IPqVault.owner, ()), "owner");
        for (uint256 i; i < 3; ++i) {
            _vr(abi.encodeCall(IPqVault.vaultsOf, (vm3[i], 0, 16)), string.concat("vaultsOf member ", vm.toString(i)));
        }
    }

    /// @dev The deploy's release (`deploy.sh evm` with DEPLOY_PQVAULT=1), else the same steps as `DeployBase._deployPqVault` by
    ///      the factory's registrar (PRIVATE_KEY); then an instance of this run, owned by no UA.
    function _vaultRelease(OpenFactory f) private {
        IOpenFactory.ReleaseId memory id = IOpenFactory.ReleaseId(4, 0, 1);
        address impl = f.classReleaseOf(id).implementation;
        if (impl == address(0)) {
            IFactoryToken.Env memory e;
            e.registry = address(vr);
            e.params = new bytes32[](1);
            e.params[0] = bytes32(vm.envOr("CHAIN_CODE_LIMIT", uint256(131_072)));
            vm.startBroadcast(vm.envUint("PRIVATE_KEY"));
            f.publishClassEnv(4, 0, 1, vuid, e);
            impl = f.deployImplementation{gas: 59_000_000}(
                id,
                1,
                IPqVault.initialize.selector,
                type(IPqVault).interfaceId,
                type(PqVaultFace).creationCode,
                "",
                vuid
            );
            f.setClassKindEnabled(4, 0, true, vuid);
            vm.stopBroadcast();
        }
        vm.broadcast(k1);
        va = IPqVault(f.createInstance(id, _salt("pqvault"), abi.encodeCall(IPqVault.initialize, (bytes32(0)))));
        _book(impl, "PqVault");
        _book(address(va), "PqVault");
        require(va.owner() == 0, "PqVault: owner");
        _neg(
            a1,
            address(va),
            abi.encodeCall(IPqVault.initialize, (bytes32(0))),
            IPqVault.PqVaultNotFactory.selector,
            "PqVault.initialize by an account that is not the factory (PqVaultNotFactory)"
        );
    }

    /// @dev A view of the instance, asked again on the chain (`_onChain`).
    function _vr(bytes memory data, string memory what) private {
        _onChain(address(va), data, 0, string.concat("PqVault: ", what));
    }

    // ------------------------------------------------------------------ records

    function _by(uint256 i, bytes32 digest) private returns (IUARegistry.UASig memory s) {
        s.signature = _memberSign(i, vr.uaMessage(UAKinds.MLDSA65, PqVaultTypes.P_V, digest));
    }

    function _bytes(string memory what, uint256 n) private view returns (bytes memory b) {
        b = new bytes(n);
        bytes32 x = _salt(what);
        for (uint256 i; i < n; i += 32) {
            x = keccak256(abi.encode(x));
            for (uint256 j; j < 32 && i + j < n; ++j) {
                b[i + j] = x[j];
            }
        }
    }

    function _keys(uint256 n)
        private
        view
        returns (IPqChat.MemberKey[] memory m, IPqChat.Wrap[] memory w, bytes32[] memory hs)
    {
        (m, w, hs) = (new IPqChat.MemberKey[](n), new IPqChat.Wrap[](n), new bytes32[](n));
        for (uint256 i; i < n; ++i) {
            m[i] = IPqChat.MemberKey(vm3[i], 0, bytes32(0));
            string memory s = string.concat("vault-wrap-", vm.toString(n), "-", vm.toString(i));
            w[i] = IPqChat.Wrap(vm3[i], 0, _bytes(s, 1568), _salt(s), _bytes(s, 48));
            hs[i] = vh.wrap(w[i]);
        }
    }

    function _one(bytes32 a) private pure returns (bytes32[] memory l) {
        l = new bytes32[](1);
        l[0] = a;
    }

    function _slice(IPqChat.Wrap[] memory w, uint256 from, uint256 to) internal pure returns (IPqChat.Wrap[] memory r) {
        r = new IPqChat.Wrap[](to - from);
        for (uint256 i = from; i < to; ++i) {
            r[i - from] = w[i];
        }
    }

    function _create(uint64 nonce, uint8 mode, uint256 members)
        private
        view
        returns (IPqVault.PqVaultCreate memory v, IPqChat.Wrap[] memory w)
    {
        (v.creator, v.nonce, v.mode, v.homeChain, v.homeVaultContract) = (vm3[0], nonce, mode, vuid, address(va));
        v.admins = _one(vm3[0]);
        (v.members, w, v.wrapHashes) = _keys(members);
        (v.passKdf, v.passSalt, v.sealedInfo) = (1, _salt("vault-pass"), _bytes("vault-info", 1052));
    }

    // ------------------------------------------------------------------ the portable vault and its items

    function _portableVault(uint64 nonce) private {
        bytes32 ds = PqVaultTypes.DS_V;
        (IPqVault.PqVaultCreate memory v, IPqChat.Wrap[] memory w) = _create(nonce, 0, 2);
        IUARegistry.UASig memory s = _by(0, vh.create(v, ds));
        vm.broadcast(k2);
        bytes32 vid = va.createVault(v, w, s);
        require(va.epochComplete(vid) && va.latestEpoch(vid) == vid && va.epochCount(vid) == 1, "PqVault: created");
        bytes32[] memory mine = va.vaultsOf(vm3[1], 0, 16);
        require(va.vaultCount(vm3[1]) == 1 && mine[0] == vid, "PqVault: vaultsOf the second member");
        require(vh.wrap(va.wrapAt(vid, 1)) == v.wrapHashes[1], "PqVault: wrapAt");
        _neg(
            a2,
            address(va),
            abi.encodeCall(IPqVault.createVault, (v, w, s)),
            IPqVault.PqVaultNonceUsed.selector,
            "PqVault.createVault replayed (PqVaultNonceUsed)"
        );
        v.groupMode = 1;
        _neg(
            a2,
            address(va),
            abi.encodeCall(IPqVault.createVault, (v, w, s)),
            IPqVault.PqVaultModeUnsupported.selector,
            "PqVault.createVault groupMode 1 (PqVaultModeUnsupported)"
        );
        _items(vid, ds, nonce);
        _vr(abi.encodeCall(IPqVault.vaultOf, (vid)), "vaultOf the portable vault");
        _vr(abi.encodeCall(IPqVault.epochComplete, (vid)), "epochComplete of the portable vault");
        _vr(abi.encodeCall(IPqVault.wrapAt, (vid, 1)), "wrapAt 1 of the portable vault");
        _vr(abi.encodeCall(IPqVault.latestRange, (vid, 0, 16)), "latestRange of the portable vault");
    }

    function _items(bytes32 vid, bytes32 ds, uint64 nonce) private {
        IPqVault.PqVaultItem memory it = IPqVault.PqVaultItem(vid, vid, vm3[1], nonce, _bytes("item", 96));
        IUARegistry.UASig memory s = _by(1, vh.item(it, ds));
        vm.broadcast(k2);
        bytes32 iid = va.createItem(it, s);
        require(va.itemOf(iid).versionCount == 1 && va.itemCount(vid) == 1, "PqVault: createItem");
        IPqVault.PqVaultEdit memory d = IPqVault.PqVaultEdit(iid, vid, vm3[0], nonce, 2, _bytes("edit", 128));
        s = _by(0, vh.edit(d, ds));
        vm.broadcast(k2);
        va.editItem(d, s);
        require(keccak256(va.versionAt(iid, 1).ciphertext) == keccak256(it.ciphertext), "PqVault: version 1 kept");
        require(keccak256(va.versionAt(iid, 2).ciphertext) == keccak256(d.ciphertext), "PqVault: version 2");
        _vr(abi.encodeCall(IPqVault.versionAt, (iid, 1)), "versionAt 1");
        _vr(abi.encodeCall(IPqVault.versionAt, (iid, 2)), "versionAt 2");
        (d.nonce, d.version) = (nonce + 1, 2);
        _neg(
            a2,
            address(va),
            abi.encodeCall(IPqVault.editItem, (d, _by(0, vh.edit(d, ds)))),
            IPqVault.PqVaultVersion.selector,
            "PqVault.editItem a version that exists (PqVaultVersion)"
        );
        _batch(vid, ds, nonce);
        (it.author, it.nonce) = (vm3[2], nonce);
        _neg(
            a2,
            address(va),
            abi.encodeCall(IPqVault.createItem, (it, _by(2, vh.item(it, ds)))),
            IPqVault.PqVaultNotMember.selector,
            "PqVault.createItem by no member (PqVaultNotMember)"
        );
        (it.author, it.nonce) = (vm3[1], nonce + 9);
        _neg(
            a2,
            address(va),
            abi.encodeCall(IPqVault.createItem, (it, _by(0, vh.item(it, ds)))),
            IUARegistry.UAUnauthorized.selector,
            "PqVault.createItem signed by another member (UAUnauthorized)"
        );
    }

    function _batch(bytes32 vid, bytes32 ds, uint64 nonce) private {
        IPqVault.PqVaultBatch memory b;
        (b.vaultId, b.epochId, b.author, b.nonce) = (vid, vid, vm3[0], nonce + 2);
        b.items = new IPqVault.PqVaultItem[](2);
        for (uint64 i; i < 2; ++i) {
            b.items[i] = IPqVault.PqVaultItem(vid, vid, vm3[0], nonce + 3 + i, _bytes(i == 0 ? "b0" : "b1", 64));
        }
        IUARegistry.UASig memory s = _by(0, vh.batch(b, ds));
        vm.broadcast(k2);
        bytes32 bid = va.createItems(b, s);
        (,,,, bytes32[] memory ids,) = va.batchOf(bid);
        require(
            ids.length == 2 && va.itemCount(vid) == 3 && va.itemsOf(vid, 0, 16)[2] == ids[1], "PqVault: createItems"
        );
        IPqVault.LatestView[] memory l = va.latestRange(vid, 0, 16);
        require(l.length == 3 && l[0].versionCount == 2, "PqVault: latestRange");
        require(keccak256(l[2].ciphertext) == keccak256(b.items[1].ciphertext), "PqVault: the batch's second item");
        _vr(abi.encodeCall(IPqVault.batchOf, (bid)), "batchOf");
    }

    // ------------------------------------------------------------------ the chain-bound vault and its epochs

    function _boundVault(uint64 nonce) private {
        bytes32 ds = vh.dsB(address(va));
        (IPqVault.PqVaultCreate memory v, IPqChat.Wrap[] memory w) = _create(nonce, 1, 3);
        IUARegistry.UASig memory s = _by(0, vh.create(v, ds));
        vm.broadcast(k2);
        bytes32 vid = va.createVault(v, _slice(w, 0, 1), s);
        require(!va.epochComplete(vid), "PqVault: incomplete until its last wrap");
        vm.broadcast(k3);
        va.addVaultWraps(vid, 1, _slice(w, 1, 3));
        require(va.epochComplete(vid), "PqVault: addVaultWraps");
        _neg(
            a3,
            address(va),
            abi.encodeCall(IPqVault.addVaultWraps, (vid, 1, _slice(w, 2, 3))),
            IPqVault.PqVaultWrapHash.selector,
            "PqVault.addVaultWraps another member's wrap (PqVaultWrapHash)"
        );
        IPqVault.PqVaultLeave memory l = IPqVault.PqVaultLeave(vid, vid, vm3[2], nonce);
        s = _by(2, vh.leave(l, ds));
        vm.broadcast(k2);
        va.leaveVault(l, s);
        IPqVault.PqVaultRemove memory r = IPqVault.PqVaultRemove(vid, vid, 1, _one(vm3[1]), vm3[0], nonce);
        s = _by(0, vh.remove(r, ds));
        vm.broadcast(k2);
        va.removeVaultMembers(r, s);
        require(va.leftIn(vid, vm3[2]) && va.removedIn(vid, vm3[1]) && va.removalCount(vid) == 1, "PqVault: exits");
        _rekeys(vid, ds, nonce);
        _vr(abi.encodeCall(IPqVault.leftIn, (vid, vm3[2])), "leftIn");
        _vr(abi.encodeCall(IPqVault.removedIn, (vid, vm3[1])), "removedIn");
        _vr(abi.encodeCall(IPqVault.removalCount, (vid)), "removalCount");
        _vr(abi.encodeCall(IPqVault.epochsOf, (vid, 0, 16)), "epochsOf the bound vault");
        _vr(abi.encodeCall(IPqVault.epochOf, (va.latestEpoch(vid))), "epochOf the bound vault's head");
    }

    function _rekeys(bytes32 vid, bytes32 ds, uint64 nonce) private {
        IPqVault.PqVaultEpoch memory e;
        (e.vaultId, e.author, e.nonce, e.epoch, e.parentEpochId) = (vid, vm3[0], nonce + 1, 1, vid);
        e.admins = _one(vm3[0]);
        (e.passKdf, e.passSalt, e.sealedInfo) = (1, _salt("vault-pass-1"), _bytes("vault-info-1", 1052));
        IPqChat.Wrap[] memory w;
        (e.members, w, e.wrapHashes) = _keys(1);
        IUARegistry.UASig memory s = _by(0, vh.epoch(e, ds));
        vm.broadcast(k2);
        bytes32 eid = va.rekeyVault(e, w, s);
        require(va.latestEpoch(vid) == eid && va.childOf(vid) == eid && va.epochCount(vid) == 2, "PqVault: rekeyVault");
        require(va.epochsOf(vid, 0, 16)[1] == eid, "PqVault: epochsOf");
        e.nonce = nonce + 2;
        _neg(
            a2,
            address(va),
            abi.encodeCall(IPqVault.rekeyVault, (e, w, _by(0, vh.epoch(e, ds)))),
            IPqVault.PqVaultEpochTaken.selector,
            "PqVault.rekeyVault a second child of the head (PqVaultEpochTaken)"
        );
    }
}
