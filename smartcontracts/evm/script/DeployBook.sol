// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {Script} from "forge-std/Script.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {ChainUid} from "../src/common/ChainUid.sol";

/// @notice NET-EVM-0013 (owner 2026-11-10): a chain's deployment books are named by its key: `deployments/<key>.json` its
///         book (a Hedera chain's from `DeployHedera.s.sol`, its only deploy), `<key>-<what>.json` a companion (the
///         release list `-releases`, `-t66b-releases`, the e2e books `-zether-e2e`, `-pqz`, …). The key
///         comes from `chain-uids.json` by the chain's `chain_uid`, the word derived from block 0 and the chain id
///         (NET-ALL-0022); a chain not in the table needs `DEPLOY_NAME`
///         (`<name>-mainnet` | `<name>-testnet`), else `DEPLOY_NAME_REQUIRED`, never a chain-id fallback. Every book
///         starts with `key`, `name`, `chainId`, `chainUid`, `network`; a reader checks `network` against the key's suffix
///         (a key without one, e.g. `ethereum-hoodi`: its table row's network), else `BOOK_NETWORK_MISMATCH`. An old book
///         by chain id with none by the key: `BOOK_OLD_NAME` (rename it). `script/deploybook.py` is the same rule for the
///         Python and shell readers.
abstract contract DeployBook is Script {
    string private constant TABLE = "./chain-uids.json";

    /// @notice This chain's `chain_uid` (NET-ALL-0022, CTR-GEN-0005): `ChainUid.derive` of block 0's hash as the RPC reports
    ///         it and `block.chainid`; `CHAIN_UID` env (chain-uids.json's `chainUid`), when set, must equal it. BLOCKHASH
    ///         only sees the 256 blocks before the current one, and a script runs at the head, so roll to block 1: the
    ///         fork database then fetches block 0 from the RPC at any head.
    function _chainUid() internal returns (bytes32) {
        uint256 head = block.number;
        vm.roll(1);
        bytes32 block0 = blockhash(0);
        vm.roll(head);
        return _chainUidOf(block0, _rpcChainId(), vm.envOr("CHAIN_UID", bytes32(0)));
    }

    /// @dev The RPC's `eth_chainId` (a test harness overrides it). A forge script's `block.chainid` follows `--chain-id`,
    ///      `--chain`, `FOUNDRY_CHAIN_ID` or a profile's `chain_id`, and so can differ from the RPC's (plan
    ///      2026-12-02-chain-uid-derived T3, first step: 4242 under each override, the RPC 31337).
    function _rpcChainId() internal virtual returns (uint256 id) {
        bytes memory d = vm.rpc("eth_chainId", "[]");
        for (uint256 i; i < d.length; ++i) {
            id = id << 8 | uint8(d[i]);
        }
    }

    /// @dev `_chainUid`'s checks: a zero block 0 refused before anything is derived; the chain id derived with is the
    ///      RPC's; `given` (zero: unset) must be the derived word, never the raw block 0; the refusal names the word.
    function _chainUidOf(bytes32 block0, uint256 rpcChainId, bytes32 given) internal view returns (bytes32 u) {
        require(block0 != bytes32(0), "RPC gave no block 0 hash");
        require(rpcChainId == block.chainid, "block.chainid differs from the RPC's eth_chainId");
        u = ChainUid.derive(block0, block.chainid);
        if (given == bytes32(0) || given == u) return u;
        string memory w = vm.toString(u);
        require(
            given != block0,
            string.concat("CHAIN_UID is the raw block 0 hash; the chain's word is ", w, " (NET-ALL-22)")
        );
        revert(string.concat("CHAIN_UID differs from ", w, ", the word derived from the RPC's block 0 and chain id"));
    }

    /// @dev `DEPLOY_NAME` env, empty when unset (a test harness overrides it).
    function _deployName() internal view virtual returns (string memory) {
        return vm.envOr("DEPLOY_NAME", string(""));
    }

    /// @dev The table, `chain-uids.json` (a test harness overrides it with a fixture).
    function _bookTable() internal view virtual returns (string memory) {
        return TABLE;
    }

    /// @notice This chain's key, name and network: the `chain-uids.json` row whose `chainUid` is `uid` (the derived word
    ///         of `_chainUid`, NET-ALL-0022), else `DEPLOY_NAME`. NET-ALL-0025: a chain with no row whose block 0 is a private
    ///         row's `genesisHash` (a chain SCaaS runs, `private`) is `CHAIN_UID_PRIVATE` (a fork of ours is a new chain
    ///         with its own genesis): `uid` is `ChainUid.derive(genesisHash, block.chainid)` exactly then, so the word
    ///         stands for block 0 here. `script/deploybook.py` checks the whole table on every read.
    function _bookKey(bytes32 uid)
        internal
        view
        returns (string memory key, string memory name, string memory network)
    {
        string memory dn = _deployName();
        BookRow[] memory r = _bookRows();
        uint256 hit = type(uint256).max; // the row of uid
        string memory priv; // a private row's key with this block 0
        bool taken; // DEPLOY_NAME names another row
        for (uint256 i; i < r.length; ++i) {
            if (r[i].chainUid == uid) {
                hit = i; // one at most: bookRows refused a second row of one chainUid
                continue;
            }
            if (_bookEq(dn, r[i].key)) taken = true;
            if (r[i].priv && ChainUid.derive(r[i].genesisHash, block.chainid) == uid) priv = r[i].key;
        }
        if (hit != type(uint256).max) {
            key = r[hit].key;
            if (bytes(dn).length != 0 && !_bookEq(dn, key)) {
                revert(
                    string.concat(
                        "DEPLOY_NAME_MISMATCH: DEPLOY_NAME=", dn, ", but this chain is ", key, " in chain-uids.json"
                    )
                );
            }
            return (key, r[hit].name, r[hit].network);
        }
        require(!taken, string.concat("DEPLOY_NAME_TAKEN: ", dn, " names another chain in chain-uids.json"));
        require(
            bytes(priv).length == 0,
            string.concat(
                "CHAIN_UID_PRIVATE: chain ",
                vm.toString(block.chainid),
                " has the genesis of the private chain ",
                priv,
                "; a chain we run that forks is a new chain with its own genesis (NET-ALL-25)"
            )
        );
        require(
            bytes(dn).length != 0,
            string.concat(
                "DEPLOY_NAME_REQUIRED: chain ",
                vm.toString(block.chainid),
                " is not in chain-uids.json; set DEPLOY_NAME=<name>-testnet or <name>-mainnet (NET-EVM-13)"
            )
        );
        network = _bookSuffix(dn);
        require(
            bytes(network).length != 0 && _bookChars(dn),
            string.concat("DEPLOY_NAME_INVALID: ", dn, " is not <name>-mainnet or <name>-testnet ([a-z0-9-])")
        );
        return (dn, dn, network);
    }

    /// @dev A `chain-uids.json` row as the deploy scripts read it (`private` is `priv`: a Solidity keyword).
    struct BookRow {
        uint256 chainId;
        bytes32 chainUid;
        bytes32 genesisHash;
        string key;
        string name;
        string network;
        bool priv;
    }

    struct BookRowKey {
        string key;
    }

    /// @dev The table's rows (`bookRows`): in its own frame through `this` (a static call), except under `forge script`,
    ///      which refuses `address(this)` in a script contract (the e2e deploys and `deploy.sh`); there in the script's frame.
    function _bookRows() internal view returns (BookRow[] memory) {
        if (vm.isContext(VmSafe.ForgeContext.ScriptGroup)) return _bookRowsAt(_bookTable());
        return DeployBook(address(this)).bookRows(_bookTable());
    }

    /// @notice NET-ALL-0022, NET-ALL-0025, the table at `path` as read, whole (review P3-2; `deploybook.py table()` is the
    ///         twin): every row says `private` (`CHAIN_ROW_PRIVATE`), its `chainUid` is `ChainUid.derive` of its non-zero
    ///         `genesisHash` and `chainId` (`CHAIN_UID_DERIVATION`), no two rows share a `chainUid` (`CHAIN_PAIR_TAKEN`),
    ///         and a private chain's `genesisHash` is in no other row, whatever its chain id (`CHAIN_UID_PRIVATE`);
    ///         returns the rows. External and called
    ///         through `this` (a static call, never broadcast): each cheatcode call copies the whole table into memory, so
    ///         it runs in its own frame, whose memory ends with it, and reads the rows in one typed call, never per row and
    ///         field (in the caller's frame those copies grew with every gate of a deploy).
    function bookRows(string calldata path) external view returns (BookRow[] memory) {
        return _bookRowsAt(path);
    }

    /// @dev `bookRows`'s body, in the caller's frame.
    function _bookRowsAt(string memory path) private view returns (BookRow[] memory r) {
        string memory j = vm.readFile(path);
        BookRowKey[] memory ks =
            abi.decode(vm.parseJsonTypeArray(j, ".chains", "ChainUidsKey(string key)"), (BookRowKey[]));
        for (uint256 i; i < ks.length; ++i) {
            if (!vm.keyExistsJson(j, string.concat(".chains[", vm.toString(i), "].private"))) {
                revert(
                    string.concat("CHAIN_ROW_PRIVATE: ", ks[i].key, " in chain-uids.json has no private (true | false)")
                );
            }
        }
        r = abi.decode(
            vm.parseJsonTypeArray(
                j,
                ".chains",
                "ChainUidsRow(uint256 chainId,bytes32 chainUid,bytes32 genesisHash,string key,string name,string network,bool private)"
            ),
            (BookRow[])
        );
        for (uint256 i; i < r.length; ++i) {
            if (r[i].genesisHash == bytes32(0) || r[i].chainUid != ChainUid.derive(r[i].genesisHash, r[i].chainId)) {
                revert(
                    string.concat(
                        "CHAIN_UID_DERIVATION: ",
                        r[i].key,
                        "'s chainUid is not chain_uid(genesisHash, chainId) of a non-zero genesisHash (NET-ALL-22; write it with deploybook.py chain-uid)"
                    )
                );
            }
            for (uint256 k; k < i; ++k) {
                if (r[k].chainUid == r[i].chainUid) {
                    revert(
                        string.concat(
                            "CHAIN_PAIR_TAKEN: ", r[i].key, " repeats the chainUid of ", r[k].key, " (NET-ALL-25)"
                        )
                    );
                }
            }
        }
        for (uint256 i; i < r.length; ++i) {
            for (uint256 k; k < r.length && r[i].priv; ++k) {
                if (k != i && r[k].genesisHash == r[i].genesisHash) {
                    revert(
                        string.concat(
                            "CHAIN_UID_PRIVATE: the private chain ",
                            r[i].key,
                            "'s genesis is also ",
                            r[k].key,
                            "'s (NET-ALL-25)"
                        )
                    );
                }
            }
        }
    }

    /// @notice `./deployments/<key><suffix>` of this chain: `.json` its book, `-<what>.json` a companion.
    function _bookPath(bytes32 uid, string memory suffix) internal view returns (string memory) {
        (string memory k,,) = _bookKey(uid);
        return string.concat("./deployments/", k, suffix);
    }

    /// @notice Writes `body` (a JSON object) to `path` behind this chain's header: forge's pretty form (2-space indent,
    ///         the body's key order, which `vm.serialize*` sorts), then the header put first by hand, so the book reads
    ///         `key`, `name`, `chainId`, `chainUid`, `network`, then the rest as forge wrote it (the form of
    ///         `json.dumps(…, indent=2)`).
    function _writeBook(bytes32 uid, string memory path, string memory body) internal {
        (string memory k, string memory n, string memory net) = _bookKey(uid);
        vm.writeJson(body, path);
        bytes memory b = bytes(vm.readFile(path));
        require(b.length >= 2 && b[0] == "{", "a book's body is a JSON object");
        string memory h = string.concat(
            '{\n  "key": "',
            k,
            '",\n  "name": "',
            n,
            '",\n  "chainId": ',
            vm.toString(block.chainid),
            ',\n  "chainUid": "',
            vm.toString(uid),
            '",\n  "network": "',
            net,
            '"'
        );
        if (b[1] != "\n") {
            // an empty body: `{}`
            vm.writeFile(path, string.concat(h, "\n}"));
            return;
        }
        bytes memory rest = new bytes(b.length - 2);
        for (uint256 i; i < rest.length; ++i) {
            rest[i] = b[i + 2];
        }
        vm.writeFile(path, string.concat(h, ",\n", string(rest)));
    }

    /// @notice This chain's book `<key><suffix>`, read and checked; `BOOK_OLD_NAME` when only the old book by chain id
    ///         is there.
    function _readBook(bytes32 uid, string memory suffix) internal view returns (string memory) {
        string memory p = _bookPath(uid, suffix);
        string memory old = string.concat("./deployments/", vm.toString(block.chainid), suffix);
        require(
            vm.exists(p) || !vm.exists(old),
            string.concat(
                "BOOK_OLD_NAME: ",
                old,
                " is named by chain id; rename it to ",
                p,
                " and give it its header (NET-EVM-13)"
            )
        );
        return _checkBook(vm.readFile(p), p);
    }

    /// @notice The book the env var `name` names (a path), else this chain's `<key><suffix>`; read and checked.
    function _envBook(string memory name, bytes32 uid, string memory suffix) internal view returns (string memory) {
        string memory p = vm.envOr(name, string(""));
        return bytes(p).length != 0 ? _checkBook(vm.readFile(p), p) : _readBook(uid, suffix);
    }

    /// @notice A book as read: its header there, its `network` the key's.
    function _checkBook(string memory j, string memory where) internal view returns (string memory) {
        require(
            vm.keyExistsJson(j, ".key") && vm.keyExistsJson(j, ".name") && vm.keyExistsJson(j, ".chainId")
                && vm.keyExistsJson(j, ".chainUid") && vm.keyExistsJson(j, ".network"),
            string.concat(
                "BOOK_HEADER_MISSING: ",
                where,
                " has no key, name, chainId, chainUid, network (a book from before NET-EVM-13)"
            )
        );
        string memory k = vm.parseJsonString(j, ".key");
        string memory net = vm.parseJsonString(j, ".network");
        require(
            _bookEq(net, _networkOf(k)), string.concat("BOOK_NETWORK_MISMATCH: ", where, ": network ", net, ", key ", k)
        );
        return j;
    }

    /// @dev The network a key names: its suffix, else its `chain-uids.json` row's.
    function _networkOf(string memory key) internal view returns (string memory net) {
        net = _bookSuffix(key);
        if (bytes(net).length != 0) return net;
        BookRow[] memory r = _bookRows();
        for (uint256 i; i < r.length; ++i) {
            if (_bookEq(r[i].key, key)) return r[i].network;
        }
        revert(
            string.concat(
                "BOOK_KEY_INVALID: ", key, " ends in neither -mainnet nor -testnet and is not in chain-uids.json"
            )
        );
    }

    function _bookSuffix(string memory s) private pure returns (string memory) {
        bytes memory b = bytes(s);
        if (b.length <= 8) return "";
        bytes memory t = new bytes(8);
        for (uint256 i; i < 8; ++i) {
            t[i] = b[b.length - 8 + i];
        }
        if (_bookEq(string(t), "-mainnet")) return "mainnet";
        if (_bookEq(string(t), "-testnet")) return "testnet";
        return "";
    }

    function _bookChars(string memory s) private pure returns (bool) {
        bytes memory b = bytes(s);
        for (uint256 i; i < b.length; ++i) {
            bytes1 c = b[i];
            if (!((c >= "a" && c <= "z") || (c >= "0" && c <= "9") || c == "-")) return false;
        }
        return true;
    }

    function _bookEq(string memory a, string memory b) private pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}
