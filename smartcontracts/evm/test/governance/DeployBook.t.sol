// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {DeployBook} from "../../script/DeployBook.sol";
import {ChainUid} from "../../src/common/ChainUid.sol";

contract BookHarness is DeployBook {
    string internal name;

    function setName(string calldata n) external {
        name = n;
    }

    function _deployName() internal view override returns (string memory) {
        return name;
    }

    function key(bytes32 uid) external view returns (string memory, string memory, string memory) {
        return _bookKey(uid);
    }

    function write(bytes32 uid, string calldata path, string calldata body) external {
        _writeBook(uid, path, body);
    }

    function check(string calldata j) external view returns (string memory) {
        return _checkBook(j, "book");
    }

    string internal tablePath;

    function setTable(string calldata p) external {
        tablePath = p;
    }

    function _bookTable() internal view override returns (string memory) {
        return bytes(tablePath).length != 0 ? tablePath : super._bookTable();
    }

    function chainUidOf(bytes32 block0, uint256 rpcChainId, bytes32 given) external view returns (bytes32) {
        return _chainUidOf(block0, rpcChainId, given);
    }

    /// no RPC in a test: the RPC's chain id is the test's
    function _rpcChainId() internal view override returns (uint256) {
        return block.chainid;
    }

    function chainUidNow() external returns (bytes32) {
        return _chainUid();
    }
}

/// NET-EVM-0013: a book's key from `chain-uids.json` by the chain's `chain_uid` (NET-ALL-0022: derived from block 0 and the
/// chain id), else `DEPLOY_NAME`, else a named fail; the header first, then the rest in forge's pretty form; a reader
/// checks `network` against the key's suffix. `script/test_deploybook.py` is the Python twin.
contract DeployBookTest is Test {
    // block 0 hashes (chain-uids.json's genesisHash); a chain's word is ChainUid.derive(genesis, chain id)
    bytes32 constant SCAAS_G = 0x4fae525491c41b2c772f48d7fea006d095a53434d6a70cd22521361a9c601ab2;
    bytes32 constant SCAAS_UID = 0xe3faa0cd65abc095cd5b5908719593572b79c73ecfaf616b244157287a0d2e19; // the KAT, 22779
    bytes32 constant HOODI_G = 0xbbe312868b376a3001692a646dd2d7d1e4406380dfd86b98aa8a34d1557c971b;
    bytes32 constant AVAX_G = 0x31ced5b9beb7f8782b014660da0cb18cc409f121f408186886e1ca3e8eeca96b; // 43114 and 43113
    bytes32 constant ETH_G = 0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3; // 1 and 61
    // fixtures under forge's git-ignored cache, never beside the books in deployments/ (review P3-9)
    string constant FIXTURES = "./cache/test-fixtures";
    BookHarness h;

    function setUp() public {
        h = new BookHarness();
    }

    function _w(bytes32 g, uint256 id) internal pure returns (bytes32) {
        return ChainUid.derive(g, id);
    }

    /// A fixture row: its genesisHash and chainUid `uid` (`_w(g, id)` for a well-formed row), `priv` "true" / "false" / "".
    function _row(string memory k, uint256 id, bytes32 g, bytes32 uid, string memory priv)
        internal
        pure
        returns (string memory)
    {
        return string.concat(
            '{"key":"',
            k,
            '","name":"',
            k,
            '","chainId":',
            vm.toString(id),
            ',"network":"testnet","genesisHash":"',
            vm.toString(g),
            '","chainUid":"',
            vm.toString(uid),
            bytes(priv).length != 0 ? string.concat('","private":', priv, "}") : '"}'
        );
    }

    function _eq3(
        string memory k,
        string memory n,
        string memory net,
        string memory k2,
        string memory n2,
        string memory net2
    ) internal pure {
        assertEq(k, k2);
        assertEq(n, n2);
        assertEq(net, net2);
    }

    function test_knownChainResolves() public {
        vm.chainId(22779);
        (string memory k, string memory n, string memory net) = h.key(SCAAS_UID);
        _eq3(k, n, net, "scaas-testnet", "SCaaS testnet", "testnet");
        h.setName("scaas-testnet"); // DEPLOY_NAME may name the table's key
        (k, n, net) = h.key(SCAAS_UID);
        _eq3(k, n, net, "scaas-testnet", "SCaaS testnet", "testnet");
        h.setName("other-testnet");
        vm.expectRevert(
            bytes("DEPLOY_NAME_MISMATCH: DEPLOY_NAME=other-testnet, but this chain is scaas-testnet in chain-uids.json")
        );
        h.key(SCAAS_UID);
        vm.chainId(560048); // a second testnet keeps its own name: the table's network
        h.setName("");
        (k, n, net) = h.key(_w(HOODI_G, 560048));
        _eq3(k, n, net, "ethereum-hoodi", "Ethereum Hoodi", "testnet");
        vm.chainId(22779); // the raw block 0 is no chain's word (NET-ALL-0022): not in the table
        vm.expectRevert(
            bytes(
                "DEPLOY_NAME_REQUIRED: chain 22779 is not in chain-uids.json; set DEPLOY_NAME=<name>-testnet or <name>-mainnet (NET-EVM-13)"
            )
        );
        h.key(SCAAS_G);
    }

    function test_unknownChainNeedsDeployName() public {
        vm.chainId(31337);
        vm.expectRevert(
            bytes(
                "DEPLOY_NAME_REQUIRED: chain 31337 is not in chain-uids.json; set DEPLOY_NAME=<name>-testnet or <name>-mainnet (NET-EVM-13)"
            )
        );
        h.key(bytes32(uint256(1)));
        vm.chainId(22779); // a listed chain id with another genesis (a reset, a copy) is unknown too: no chain-id fallback
        vm.expectRevert(
            bytes(
                "DEPLOY_NAME_REQUIRED: chain 22779 is not in chain-uids.json; set DEPLOY_NAME=<name>-testnet or <name>-mainnet (NET-EVM-13)"
            )
        );
        h.key(bytes32(uint256(1)));
        h.setName("local-testnet");
        (string memory k, string memory n, string memory net) = h.key(bytes32(uint256(1)));
        _eq3(k, n, net, "local-testnet", "local-testnet", "testnet");
        h.setName("local");
        vm.expectRevert(bytes("DEPLOY_NAME_INVALID: local is not <name>-mainnet or <name>-testnet ([a-z0-9-])"));
        h.key(bytes32(uint256(1)));
        h.setName("Local-testnet");
        vm.expectRevert(bytes("DEPLOY_NAME_INVALID: Local-testnet is not <name>-mainnet or <name>-testnet ([a-z0-9-])"));
        h.key(bytes32(uint256(1)));
        h.setName("scaas-testnet"); // the table's key of another chain
        vm.expectRevert(bytes("DEPLOY_NAME_TAKEN: scaas-testnet names another chain in chain-uids.json"));
        h.key(bytes32(uint256(1)));
    }

    function test_headerFirstAndChecked() public {
        vm.chainId(22779);
        string memory p = string.concat(FIXTURES, "/deploybook-test.json");
        vm.createDir(FIXTURES, true);
        // the body's keys in its own order (forge's writeJson keeps it), after the header; 2-space indent, as
        // json.dumps(…, indent=2)
        h.write(
            SCAAS_UID,
            p,
            '{"z_last":"0x0000000000000000000000000000000000000002","token_factory":"0x0000000000000000000000000000000000000001","row":{"class":1}}'
        );
        string memory head = string.concat(
            '{\n  "key": "scaas-testnet",\n  "name": "SCaaS testnet",\n  "chainId": 22779,\n',
            '  "chainUid": "',
            vm.toString(SCAAS_UID),
            '",\n  "network": "testnet"'
        );
        string memory b = vm.readFile(p);
        assertEq(
            b,
            string.concat(
                head,
                ',\n  "z_last": "0x0000000000000000000000000000000000000002",\n',
                '  "token_factory": "0x0000000000000000000000000000000000000001",\n  "row": {\n    "class": 1\n  }\n}'
            )
        );
        h.check(b);
        assertEq(vm.parseJsonAddress(b, ".token_factory"), address(1));
        assertEq(vm.parseJsonUint(b, ".row.class"), 1);
        h.write(SCAAS_UID, p, "{}");
        assertEq(vm.readFile(p), string.concat(head, "\n}"));
        h.check(vm.readFile(p));
        vm.removeFile(p);
        // one change at a time: the network, then the key
        string memory u = '"chainUid":"0x01",';
        h.check(string.concat('{"key":"ethereum-hoodi","name":"x","chainId":1,', u, '"network":"testnet"}'));
        vm.expectRevert(bytes("BOOK_NETWORK_MISMATCH: book: network mainnet, key scaas-testnet"));
        h.check(string.concat('{"key":"scaas-testnet","name":"x","chainId":1,', u, '"network":"mainnet"}'));
        vm.expectRevert(bytes("BOOK_NETWORK_MISMATCH: book: network mainnet, key ethereum-hoodi"));
        h.check(string.concat('{"key":"ethereum-hoodi","name":"x","chainId":1,', u, '"network":"mainnet"}'));
        vm.expectRevert(
            bytes(
                "BOOK_HEADER_MISSING: book has no key, name, chainId, chainUid, network (a book from before NET-EVM-13)"
            )
        );
        h.check('{"chain_uid":"0x01","token_factory":"0x0000000000000000000000000000000000000001"}');
    }

    /// NET-ALL-0022: `_chainUid` is the derived word of block 0 and the chain id; `CHAIN_UID`, when set, must be that word (the
    /// raw block 0 refused); a zero block 0 is refused before anything is derived.
    function test_chainUidDerived() public {
        vm.chainId(22779);
        assertEq(h.chainUidOf(SCAAS_G, 22779, bytes32(0)), SCAAS_UID, "unset: the derived word (the KAT)");
        assertEq(h.chainUidOf(SCAAS_G, 22779, SCAAS_UID), SCAAS_UID, "CHAIN_UID the derived word");
        // review A-2: the refusal names the expected word, and says so when CHAIN_UID is the raw block 0 hash
        string memory w = "0xe3faa0cd65abc095cd5b5908719593572b79c73ecfaf616b244157287a0d2e19";
        vm.expectRevert(
            bytes(string.concat("CHAIN_UID is the raw block 0 hash; the chain's word is ", w, " (NET-ALL-22)"))
        );
        h.chainUidOf(SCAAS_G, 22779, SCAAS_G);
        vm.expectRevert(
            bytes(string.concat("CHAIN_UID differs from ", w, ", the word derived from the RPC's block 0 and chain id"))
        );
        h.chainUidOf(SCAAS_G, 22779, bytes32(uint256(1)));
        vm.expectRevert(bytes("RPC gave no block 0 hash"));
        h.chainUidOf(bytes32(0), 22779, bytes32(0));
        vm.expectRevert(bytes("RPC gave no block 0 hash"));
        h.chainUidOf(bytes32(0), 22779, _w(bytes32(0), 22779));
        // the script's block.chainid overridden (--chain-id, FOUNDRY_CHAIN_ID): not the RPC's, refused
        vm.expectRevert(bytes("block.chainid differs from the RPC's eth_chainId"));
        h.chainUidOf(SCAAS_G, 4242, bytes32(0));
        vm.chainId(7623); // the chain id is part of the word
        assertEq(h.chainUidOf(SCAAS_G, 7623, bytes32(0)), _w(SCAAS_G, 7623));
        vm.roll(10);
        vm.setBlockhash(0, SCAAS_G);
        assertEq(h.chainUidNow(), _w(SCAAS_G, 7623), "_chainUid: block 0 as BLOCKHASH(0) answers it");
        vm.setBlockhash(0, bytes32(0));
        vm.expectRevert(bytes("RPC gave no block 0 hash"));
        h.chainUidNow();
    }

    /// NET-ALL-0022: the two Avalanche rows (one genesis, chain ids 43114 and 43113) have two words, each its own row; the
    /// other chain's word is not this chain's.
    function test_avalancheRowsResolve() public {
        vm.chainId(43114);
        (string memory k, string memory n, string memory net) = h.key(_w(AVAX_G, 43114));
        _eq3(k, n, net, "avalanche-mainnet", "Avalanche C-Chain", "mainnet");
        vm.chainId(43113);
        (k, n, net) = h.key(_w(AVAX_G, 43113));
        _eq3(k, n, net, "avalanche-testnet", "Avalanche Fuji", "testnet");
        assertTrue(_w(AVAX_G, 43114) != _w(AVAX_G, 43113));
    }

    /// NET-ALL-0022: Ethereum (1) and ETC (61) share a genesis; in a table that lists both, each resolves to its own key.
    function test_sharedGenesisRowsResolve() public {
        string memory p = string.concat(FIXTURES, "/deploybook-shared-test.json");
        vm.createDir(FIXTURES, true);
        vm.writeFile(
            p,
            string.concat(
                '{"chains":[',
                _row("ethereum-mainnet", 1, ETH_G, _w(ETH_G, 1), "false"),
                ",",
                _row("etc-mainnet", 61, ETH_G, _w(ETH_G, 61), "false"),
                "]}"
            )
        );
        h.setTable(p);
        vm.chainId(1);
        (string memory k,,) = h.key(_w(ETH_G, 1));
        assertEq(k, "ethereum-mainnet");
        vm.chainId(61);
        (k,,) = h.key(_w(ETH_G, 61));
        assertEq(k, "etc-mainnet");
        vm.removeFile(p);
    }

    /// NET-ALL-0025: a second row of one chainUid (the same genesis under the same chain id) is refused by name; the same
    /// genesis under its own chain id (public chains sharing one) resolves.
    function test_pairTakenRefused() public {
        string memory p = string.concat(FIXTURES, "/deploybook-table-test.json");
        vm.createDir(FIXTURES, true);
        string memory a = _row("avalanche-mainnet", 43114, AVAX_G, _w(AVAX_G, 43114), "false");
        string memory b = _row("avalanche-testnet", 43113, AVAX_G, _w(AVAX_G, 43113), "false");
        string memory c = _row("copy-testnet", 43113, AVAX_G, _w(AVAX_G, 43113), "false");
        vm.writeFile(p, string.concat('{"chains":[', a, ",", c, ",", b, "]}"));
        h.setTable(p);
        bytes memory e = bytes("CHAIN_PAIR_TAKEN: avalanche-testnet repeats the chainUid of copy-testnet (NET-ALL-25)");
        vm.chainId(43113);
        vm.expectRevert(e);
        h.key(_w(AVAX_G, 43113));
        vm.chainId(43114); // the whole table is checked (P3-2): the other chain's read is refused too
        vm.expectRevert(e);
        h.key(_w(AVAX_G, 43114));
        vm.writeFile(p, string.concat('{"chains":[', a, ",", b, "]}"));
        (string memory k,,) = h.key(_w(AVAX_G, 43114)); // twin: each word held once
        assertEq(k, "avalanche-mainnet");
        vm.removeFile(p);
    }

    /// NET-ALL-0022, NET-ALL-0025 (review P3-2): the whole table is checked on every read, as `deploybook.py table()`: a private
    /// genesis in a second row (another chain id), a row without `private`, a chainUid held twice, a chainUid that is the
    /// raw genesis and a zero genesisHash are refused even when this chain's row is there.
    function test_tableCheckedWhole() public {
        string memory p = string.concat(FIXTURES, "/deploybook-whole-test.json");
        vm.createDir(FIXTURES, true);
        string memory hit = _row("scaas-testnet", 22779, SCAAS_G, SCAAS_UID, "true");
        h.setTable(p);
        vm.chainId(22779);
        string[6] memory rest = [
            string.concat(",", _row("copy-testnet", 7623, SCAAS_G, _w(SCAAS_G, 7623), "false")),
            string.concat(",", _row("x-testnet", 5, AVAX_G, _w(AVAX_G, 5), "")),
            string.concat(
                ",",
                _row("y-testnet", 5, AVAX_G, _w(AVAX_G, 5), "false"),
                ",",
                _row("z-testnet", 5, AVAX_G, _w(AVAX_G, 5), "false")
            ),
            string.concat(",", _row("r-testnet", 5, AVAX_G, AVAX_G, "false")),
            string.concat(",", _row("o-testnet", 5, bytes32(0), _w(bytes32(0), 5), "false")),
            string.concat(",", _row("w-testnet", 5, AVAX_G, _w(AVAX_G, 5), "false"))
        ];
        string memory d =
            "'s chainUid is not chain_uid(genesisHash, chainId) of a non-zero genesisHash (NET-ALL-22; write it with deploybook.py chain-uid)";
        string[5] memory why = [
            "CHAIN_UID_PRIVATE: the private chain scaas-testnet's genesis is also copy-testnet's (NET-ALL-25)",
            "CHAIN_ROW_PRIVATE: x-testnet in chain-uids.json has no private (true | false)",
            "CHAIN_PAIR_TAKEN: z-testnet repeats the chainUid of y-testnet (NET-ALL-25)",
            string.concat("CHAIN_UID_DERIVATION: r-testnet", d),
            string.concat("CHAIN_UID_DERIVATION: o-testnet", d)
        ];
        for (uint256 i; i < 5; ++i) {
            vm.writeFile(p, string.concat('{"chains":[', hit, rest[i], "]}"));
            vm.expectRevert(bytes(why[i]));
            h.key(SCAAS_UID);
        }
        vm.writeFile(p, string.concat('{"chains":[', hit, rest[5], "]}")); // twin: a clean table
        (string memory k,,) = h.key(SCAAS_UID);
        assertEq(k, "scaas-testnet");
        vm.removeFile(p);
    }

    /// NET-ALL-0025: a chain with no row whose block 0 is a private chain's genesis (another chain id) is refused,
    /// DEPLOY_NAME or not; its own genesis, a public chain's genesis under a new chain id and the private chain itself are not.
    function test_privateGenesisRefused() public {
        vm.chainId(7623);
        bytes memory e = bytes(
            "CHAIN_UID_PRIVATE: chain 7623 has the genesis of the private chain scaas-testnet; a chain we run that forks is a new chain with its own genesis (NET-ALL-25)"
        );
        vm.expectRevert(e);
        h.key(_w(SCAAS_G, 7623));
        h.setName("fork-testnet");
        vm.expectRevert(e);
        h.key(_w(SCAAS_G, 7623));
        (string memory k,,) = h.key(_w(bytes32(uint256(1)), 7623)); // twin: its own genesis
        assertEq(k, "fork-testnet");
        vm.chainId(43112); // twin: a public chain's genesis under a new chain id
        h.setName("avax-copy-testnet");
        (k,,) = h.key(_w(AVAX_G, 43112));
        assertEq(k, "avax-copy-testnet");
        vm.chainId(22779); // twin: the private chain itself
        h.setName("");
        (k,,) = h.key(SCAAS_UID);
        assertEq(k, "scaas-testnet");
    }
}
