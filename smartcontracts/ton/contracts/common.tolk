// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Shared messages and helpers: TEP-74 jetton messages, the signed MetaOp v1 (R30, §2 of
// docs/history/specs/2026-10-03-net-ton.md; current rules docs/networks/ton.md), the TON Connect signData envelope, passkey (R31).
// Ported 1:1 from legacy/tact/contracts/common.tact. Wire layouts are Tact's, pinned by vectors/ton-layouts.json.
// Null rule: a value that may be null is used only under a `!= null` guard (smart cast) or after an explicit
// `assert (x != null) throw E_NULL`; the non-null operator `x!` is never used (it checks nothing at run time).
tolk 1.5

import "@stdlib/gas-payments"

// ------------------------------------------------------------------ TEP-74 / TEP-89

struct (0x0f8a7ea5) JettonTransfer {
    queryId: uint64
    amount: coins
    destination: address
    responseDestination: address?
    customPayload: cell?
    forwardTonAmount: coins
    forwardPayload: RemainingBitsAndRefs
}

struct (0x178d4519) JettonTransferInternal {
    queryId: uint64
    amount: coins
    sender: address
    responseDestination: address?
    forwardTonAmount: coins
    forwardPayload: RemainingBitsAndRefs
}

struct (0x7362d09c) JettonNotification {
    queryId: uint64
    amount: coins
    sender: address
    forwardPayload: RemainingBitsAndRefs
}

struct (0xd53276db) JettonExcesses {
    queryId: uint64
}

struct (0x595f07bc) JettonBurn {
    queryId: uint64
    amount: coins
    responseDestination: address?
    customPayload: cell?
}

struct (0x7bdd97de) JettonBurnNotification {
    queryId: uint64
    amount: coins
    sender: address
    responseDestination: address?
}

struct (0x2c76b973) ProvideWalletAddress {
    queryId: uint64
    ownerAddress: address
    includeAddress: bool
}

struct (0xd1735400) TakeWalletAddress {
    queryId: uint64
    walletAddress: address
    ownerAddress: cell?
}

// ------------------------------------------------------------------ SCaaS messages

/// Relayer -> payer's jetton wallet (or Mandate owner ops). `op` = MetaOp v1 cell tree,
/// `auth` = signature envelope. `responseDestination` and `matchWith` are the relayer's own choices (its TON,
/// a DEX matching hint). `forwardTon` is the relayer's TON too, but it decides whether a contract recipient
/// (DEX, Mandate) learns of the tokens, so the payer signs a floor for it and the wallet refuses less
/// (review H2): `pay` -> `MetaOp.extra`, `trade` -> `TradeParams.forwardTon`.
/// Layout (Tact's split, kept): `op:32 ^op ^auth ^[params:Maybe^ stateInit:Maybe^ responseDestination forwardTon matchWith]`.
struct (0x5b0a1d01) SignedOp {
    op: cell
    auth: cell
    tail: Cell<SignedOpTail>
}

struct SignedOpTail {
    params: cell?
    stateInit: cell?
    responseDestination: address
    forwardTon: coins
    matchWith: uint256
}

struct (0x5b0a1d03) Mint {
    queryId: uint64
    to: address
    amount: coins
    responseDestination: address?
}

// Events (external-out). Only the indexer reads them; layout is part of the adapter contract.
struct (0x9b1c0d01) MetaTransactionExecuted {
    master: address
    from: address
    digest: uint256
}

struct (0x9b1c0d02) PaymentSettled {
    from: address
    to: address
    amount: coins
    payRef: uint256
}

struct (0x9b1c0d03) TradeSettled {
    a: uint256
    b: uint256
}

/// CTR-MTX-0026: emitted by the payer's wallet before its transfer, so it precedes the payee wallet's
/// `PaymentSettled` in logical time. `meta` is the snake chain exactly as the relayer sent it (never parsed).
struct (0x9b1c0d04) PaymentMeta {
    master: address
    payId: uint256
    meta: cell
}

/// CTR-MTX-0027 (TON): a served fee-less entry (wallet `set_key` / `revoke`, Mandate owner `revoke`) acknowledges its
/// successful handling to the sender of the call, just before its own outgoing message (the excess, or a revoke's
/// cancel transfer to the DEX, whose excess comes back later along the DEX path). A failed action phase sends no message
/// at all, so the ack proves compute and action ran; `digest` is the MetaOp the entry executed.
struct (0x5b0a1d35) RelayAck {
    digest: uint256
}

// ------------------------------------------------------------------ constants

const METAOP_DOMAIN = 0x73636161732e6d6574616f702e7631 // "scaas.metaop.v1" (120 bits)
const OP_PAY = 1
const OP_TRADE = 2
const OP_MANDATE_PAY = 3
const OP_REVOKE = 4
const OP_SET_KEY = 5

const SIGN_DATA_PREFIX = 0x75569022
// crc32 of METAOP_SCHEMA (smartcontracts/ton/tests/vectors.ts checks it against the TL-B string).
const METAOP_SCHEMA_CRC = 0x45ba8d70

const PAY_TAG = 0x626d7074 // "bmpt": forward payload `pay_tag pay_ref:uint256`
const TRADE_TAG = 0x626d7472 // "bmtr": forward payload `trade_tag ^MetaOp ^TradeParams match_with:uint256`
// "bmcl": forward payload `cancel_tag order:uint256` of a zero-amount transfer. It rides the same jetton path as
// the order's leg, so TON's per-pair message order delivers it after the leg (review L11: no cancel map).
const CANCEL_TAG = 0x626d636c

// Replay entries live at most two LANE_TTL windows: a MetaOp may not be valid further ahead (review M4).
const LANE_TTL = 2592000 // 30 days — keep equal to scaas-node `LANE_TTL_S` (src/adapters/ton.rs)

const AUTH_TONCONNECT = 0
const AUTH_PASSKEY = 1

// Standard wallet code hashes (from @ton/ton; tests/vectors.ts re-derives them).
const W5R1_CODE_HASH = 0x20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f
// W5R1 deployed as a library cell (exotic, type 2) referencing the code above.
const W5R1_LIB_HASH = 0x44b96c52eaa2e18b272629e6e496004d08e0c364c1835a7418b92fb7585a2ed1
const V4R2_CODE_HASH = 0xfeb5ff6820e2ff0d9483e7e0d62c817d846789fb4ae580c878866d959dabd5c0
const V3R2_CODE_HASH = 0x84dafa449f98a6987789ba232358072bc0f76dc4524002a5d0918b9a75d2d599

const P256_HALF_N = 0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8

// Error codes (stable: the relayer maps them to reasons).
const E_DOMAIN = 701
const E_NETWORK = 702
const E_CONTRACT = 703
const E_FROM = 704
const E_EXPIRED = 705
const E_NONCE = 706
const E_RELAYER = 707
const E_SIG = 708
const E_NO_KEY = 709
const E_STATE_INIT = 710
const E_BALANCE = 711
const E_OP = 712
const E_PARAMS = 713
const E_VALUE = 714
const E_AUTH = 715
const E_SENDER = 716
const E_TTL = 717
// A value that must exist is missing (Tact's `!!` threw 128; the same code is kept).
const E_NULL = 128
// No receiver for the message's opcode (Tact's 130; Tolk's default would be 63).
const E_NO_RECEIVER = 130

// Jetton wallet floors (jetton.tact), shared with the Mandate, the DEX and the router.
const MIN_STORAGE = 10000000 // 0.01 GRAM
const MIN_TRANSFER_TON = 20000000 // 0.02
const MIN_SIGNED_OP_TON = 50000000 // 0.05
// Storage kept per replay entry (~0.00015 GRAM per entry-year at basechain prices): an idle wallet that once ran
// many ops is never frozen for rent (review M4). ponytail: a fixed per-entry reserve, ~13 idle years.
const LANE_RESERVE = 2000000 // 0.002
// Floors under the signed ones: a DEX leg and a cancel must carry enough TON for the DEX to act or refund.
const MIN_LEG_TON = 100000000 // 0.1
const CANCEL_TON = 100000000 // 0.1
// The Mandate's floor per entry (mandate.tact), shared with the router's call pricing.
const MANDATE_GAS = 50000000 // 0.05

// ------------------------------------------------------------------ MetaOp

struct MetaOp {
    network: int
    op: int
    amount: int
    nonce: int
    validUntil: int
    contract: address
    from: address
    to: address
    relayer: address?
    payRef: int
    lane: int
    extra: int
    digest: int
}

struct TradeParams {
    tokenIn: address
    tokenOut: address
    minOut: int
    counterparty: address?
    maxFeePpm: int
    forwardTon: int // signed floor for SignedOp.forwardTon (review H2)
}

fun parseMetaOp(c: cell): MetaOp {
    var s = c.beginParse();
    assert (s.loadUint(120) == METAOP_DOMAIN) throw E_DOMAIN;
    val network = s.loadInt(32);
    val op = s.loadUint(8);
    val amount = s.loadUint(128);
    val nonce = s.loadUint(64);
    val validUntil = s.loadUint(64);
    val contractAddr = s.loadAddress();
    var p = s.loadRef().beginParse();
    var r = s.loadRef().beginParse();
    s.assertEnd();
    val from = p.loadAddress();
    val to = p.loadAddress();
    var relayer: address? = null;
    if (p.preloadUint(2) == 0) {
        p.skipBits(2);
    } else {
        relayer = p.loadAddress();
    }
    p.assertEnd();
    val payRef = r.loadUint(256);
    val lane = r.loadUint(256);
    val extra = r.loadUint(256);
    r.assertEnd();
    return {
        network, op, amount, nonce, validUntil,
        contract: contractAddr,
        from, to, relayer, payRef, lane, extra,
        digest: c.hash(),
    };
}

fun parseTradeParams(c: cell): TradeParams {
    var s = c.beginParse();
    val tokenIn = s.loadAddress();
    val tokenOut = s.loadAddress();
    val minOut = s.loadUint(128);
    var counterparty: address? = null;
    if (s.preloadUint(2) == 0) {
        s.skipBits(2);
    } else {
        counterparty = s.loadAddress();
    }
    val maxFeePpm = s.loadUint(32);
    val forwardTon = s.loadCoins();
    s.assertEnd();
    return { tokenIn, tokenOut, minOut, counterparty, maxFeePpm, forwardTon };
}

/// A config param that must exist (Tact `getConfigParam(n)!!`): its absence fails closed with E_NULL.
fun configParam(n: int): slice {
    val c = blockchain.configParam(n);
    assert (c != null) throw E_NULL; // NULL-C1 (19) / NULL-R1 (21)
    return c.beginParse();
}

/// Global id of the network (config param 19), the network half of the signing domain (R10-4).
fun globalId(): int {
    var s = configParam(19);
    return s.loadInt(32);
}

/// Common MetaOp checks: domain separation (network + contract), expiry, relayer binding.
fun checkMetaOpEnvelope(m: MetaOp, relayer: address) {
    assert (m.network == globalId()) throw E_NETWORK;
    assert (m.contract == contract.getAddress()) throw E_CONTRACT;
    assert (m.validUntil > blockchain.now()) throw E_EXPIRED;
    if (m.relayer != null) { // NULL-C2: an unbound op (relayer none) takes any relayer
        assert (m.relayer == relayer) throw E_RELAYER;
    }
}

// ------------------------------------------------------------------ signatures

/// TON Connect signData (cell): Ed25519 over the hash of
/// `0x75569022 crc32(schema):u32 timestamp:u64 owner:MsgAddress ^domain ^payload`.
fun signDataHash(owner: address, timestamp: int, domain: cell, payload: cell): int {
    return beginCell()
        .storeUint(SIGN_DATA_PREFIX, 32)
        .storeUint(METAOP_SCHEMA_CRC, 32)
        .storeUint(timestamp, 64)
        .storeAddress(owner)
        .storeRef(domain)
        .storeRef(payload)
        .endCell()
        .hash();
}

/// auth kind 0: `kind:uint8 signature:bits512 timestamp:uint64 ^domain`.
fun checkTonConnect(a: slice, owner: address, op: cell, pubkey: int) {
    var auth = a;
    val sig = auth.loadBits(512);
    val ts = auth.loadUint(64);
    val domain = auth.loadRef();
    auth.assertEnd();
    assert (isSignatureValid(signDataHash(owner, ts, domain, op), sig, pubkey)) throw E_SIG;
}

/// Owner pubkey from the owner's wallet StateInit: the StateInit must hash to the owner address
/// (review S18), and its code must be a standard wallet whose data layout we know.
fun pubkeyFromStateInit(owner: address, si: cell): int {
    val (wc, hash) = owner.getWorkchainAndHash();
    assert (wc == 0 && si.hash() == hash) throw E_STATE_INIT;
    var s = si.beginParse();
    assert (!s.loadBool()) throw E_STATE_INIT; // split_depth
    assert (!s.loadBool()) throw E_STATE_INIT; // special
    assert (s.loadBool()) throw E_STATE_INIT;
    val code = s.loadRef();
    assert (s.loadBool()) throw E_STATE_INIT;
    var data = s.loadRef().beginParse();
    val ch = code.hash();
    if (ch == W5R1_CODE_HASH || ch == W5R1_LIB_HASH) {
        data.skipBits(1 + 32 + 32); // is_signature_allowed seqno wallet_id
        return data.loadUint(256);
    }
    assert (ch == V4R2_CODE_HASH || ch == V3R2_CODE_HASH) throw E_STATE_INIT;
    data.skipBits(32 + 32); // seqno subwallet
    return data.loadUint(256);
}

// ------------------------------------------------------------------ passkey (WebAuthn, P-256)

@pure
fun p256CheckDataSignature(data: slice, signature: slice, publicKey: slice): bool
    asm "P256_CHKSIGNS"

@pure
fun sha256Of4(a: slice, b: slice, c: slice, d: slice): int
    asm "4 PUSHINT" "HASHEXT_SHA256"

fun b64urlChar(v: int): int {
    if (v < 26) {
        return 65 + v;
    }
    if (v < 52) {
        return 97 + v - 26;
    }
    if (v < 62) {
        return 48 + v - 52;
    }
    return v == 62 ? 45 : 95;
}

/// base64url (no padding) of a 32-byte value: 43 characters.
fun b64url32(x: int): slice {
    // 256 bits padded to 258 = 43 sextets; never shift left (int is 257-bit signed).
    var b = beginCell();
    var i = 42;
    while (i > 0) {
        b.storeUint(b64urlChar((x >> (i * 6 - 2)) & 63), 8);
        i -= 1;
    }
    b.storeUint(b64urlChar((x & 15) << 2), 8);
    return b.toSlice();
}

/// Passkey record: `pubkey:bits264 rp_id_hash:uint256 ^origin_prefix`.
/// auth kind 1: `kind:uint8 r:uint256 s:uint256 ^authenticatorData ^cdj_suffix` where the suffix cell may
/// carry one more ref (client data longer than one cell).
fun checkPasskey(a: slice, record: cell, digest: int) {
    var auth = a;
    val r = auth.loadUint(256);
    val sv = auth.loadUint(256);
    val authData = auth.loadRef().beginParse();
    val suffixCell = auth.loadRef();
    auth.assertEnd();
    assert (sv <= P256_HALF_N) throw E_SIG;
    var rec = record.beginParse();
    val pub = rec.loadBits(264);
    val rpIdHash = rec.loadUint(256);
    val origin = rec.loadRef().beginParse();
    assert (authData.remainingBitsCount() >= 296 && authData.remainingRefsCount() == 0) throw E_SIG;
    assert (authData.preloadUint(256) == rpIdHash) throw E_SIG;
    var fl = authData;
    fl.skipBits(256);
    val flags = fl.preloadUint(8);
    assert ((flags & 0x05) == 0x05) throw E_SIG; // UP and UV
    val s1 = suffixCell.beginParse();
    var s2 = createEmptySlice();
    if (s1.remainingRefsCount() == 1) {
        s2 = s1.preloadRef().beginParse();
        assert (s2.remainingRefsCount() == 0) throw E_SIG;
    }
    assert (s1.remainingBitsCount() >= origin.remainingBitsCount() &&
            s1.preloadBits(origin.remainingBitsCount()).bitsEqual(origin)) throw E_SIG;
    val prefix = "{\"type\":\"webauthn.get\",\"challenge\":\"".literalSlice();
    val s1data = beginCell().storeSlice(s1.preloadBits(s1.remainingBitsCount())).toSlice();
    val cdjHash = sha256Of4(prefix, b64url32(digest), s1data, s2);
    val signed = beginCell().storeSlice(authData).storeUint(cdjHash, 256).toSlice();
    val sig = beginCell().storeUint(r, 256).storeUint(sv, 256).toSlice();
    assert (p256CheckDataSignature(signed, sig, pub)) throw E_SIG;
}

// ------------------------------------------------------------------ CTR-MTX-0026 (payment metadata)

/// Tact's `keccak256(Slice)`, copied asm for asm: the data of each cell along its FIRST ref (a snake chain).
@pure
fun keccakSnake(data: slice): int
    asm "<{ <{ DUP SREFS }> PUSHCONT <{ LDREFRTOS }> PUSHCONT WHILE DEPTH HASHEXT_KECCAK256 }> PUSHCONT" "1 1 CALLXARGS"

/// `keccak256("scaas.pay.meta" ‖ salt ‖ keccak256(meta))`, `meta` = the bytes of the snake chain (each cell's
/// data along its first ref), byte for byte the EVM `metaPayId`.
fun metaPayId(salt: int, meta: cell): int {
    return keccakSnake(beginCell()
        .storeSlice("scaas.pay.meta".literalSlice())
        .storeUint(salt, 256)
        .storeUint(keccakSnake(meta.beginParse()), 256)
        .toSlice());
}

/// A pay-meta `meta` must be a plain snake: at most one ref per cell. `keccakSnake` follows only the first ref of
/// each cell, so a second ref would ride into `PaymentMeta` unsigned (T15 follow-up). Else `E_PARAMS`.
fun requireSnake(meta: cell) {
    var s = meta.beginParse();
    while (s.remainingRefsCount() == 1) {
        s = s.preloadRef().beginParse();
    }
    assert (s.remainingRefsCount() == 0) throw E_PARAMS;
}

/// `keccak256("scaas.pay.lane" ‖ p)`: the lane of a payment id (CTR-MTX-0023).
fun payLane(p: int): int {
    return keccakSnake(beginCell().storeSlice("scaas.pay.lane".literalSlice()).storeUint(p, 256).toSlice());
}

// ------------------------------------------------------------------ CTR-MTX-0027 ack

/// Gas the relay-fee executor spends on a `RelayAck`: about ×2 the 4.0 k measured in @ton/sandbox 0.45.0 under Tolk 1.5.0,
/// rounded up to 1,000 (round ton-tolk; Tact measured 4.5 k, the same constant).
const ACK_GAS = 9000

/// The ack carries the TON for its receiver's gas at the chain's current price; its forward fee is paid apart.
fun relayAck(to: address, digest: int) {
    createMessage({
        bounce: BounceMode.NoBounce,
        value: calculateGasFee(BASECHAIN, ACK_GAS),
        dest: to,
        body: RelayAck { digest },
    }).send(SEND_MODE_PAY_FEES_SEPARATELY);
}

// ------------------------------------------------------------------ events and simple replies

/// Tact `emit`: an external-out message to addr_none.
fun emitLog<T>(body: T) {
    createExternalLogMessage({ dest: createAddressNone(), body }).send(SEND_MODE_REGULAR);
}

/// `JettonExcesses { queryId }` carrying what the send mode says, never bounced.
fun sendExcesses(to: address, queryId: int, mode: int) {
    createMessage({ bounce: BounceMode.NoBounce, value: 0, dest: to, body: JettonExcesses { queryId } }).send(mode);
}

// ------------------------------------------------------------------ jetton helpers

fun payTag(payRef: int): slice {
    return beginCell().storeBool(true).storeRef(beginCell().storeUint(PAY_TAG, 32).storeUint(payRef, 256).endCell()).toSlice();
}

fun emptyForwardPayload(): slice {
    return beginCell().storeBool(false).toSlice();
}

/// Body of a TEP-74 forward payload (`Either Cell ^Cell`).
fun forwardBody(payload: slice): slice {
    var fp = payload;
    if (fp.remainingBitsCount() == 0) {
        return createEmptySlice();
    }
    if (fp.loadBool()) {
        return fp.loadRef().beginParse();
    }
    return fp;
}

/// Init data of `owner`'s jetton wallet for `master` (a new wallet: zero balance, no key, no lanes). The single
/// derivation every party uses (master, sibling wallets, DEX, Mandate, router, node, connector).
/// Layout, one cell (flattened in round ton-tolk; Tact put the last five fields in a ref cell):
/// `owner master balance:coins pubkey:uint256 passkey:Maybe^ lanes:HashmapE oldLanes:HashmapE rotatedAt:uint32 laneCount:uint32 oldCount:uint32`.
fun walletData(owner: address, master: address): cell {
    return beginCell()
        .storeAddress(owner)
        .storeAddress(master)
        .storeCoins(0)
        .storeUint(0, 256)
        .storeMaybeRef(null)
        .storeDict(null)
        .storeDict(null)
        .storeUint(0, 32 * 3)
        .endCell();
}

/// Address of `owner`'s wallet for `master` from the wallet code's hash and depth only (StateInit `00110 ^code ^data`).
fun walletAddressOf(owner: address, master: address, codeHash: int, codeDepth: int): address {
    val data = walletData(owner, master);
    val h = beginCell()
        .storeUint(0x020134, 24) // d1 = 2 refs, d2 = 1 (5 bits), 0b00110 + completion tag
        .storeUint(codeDepth, 16)
        .storeUint(data.depth(), 16)
        .storeUint(codeHash, 256)
        .storeUint(data.hash(), 256)
        .toSlice()
        .bitsHash();
    return address.fromWorkchainAndHash(BASECHAIN, h);
}

/// Wallet code by hash and depth (Mandate, DEX, router): what deriving wallet addresses needs (controller call D1).
struct WalletCodeRef {
    hash: uint256
    depth: uint16
}

fun WalletCodeRef.addressOf(self, owner: address, master: address): address {
    return walletAddressOf(owner, master, self.hash, self.depth);
}
