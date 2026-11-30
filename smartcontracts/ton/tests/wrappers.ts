// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Wrappers for the Tolk contracts with the API the Tact compiler used to generate (`fromInit`, `send(…, {$$type})`,
// `getGetX`, `storeX` / `loadX`), so the test bodies carry over unchanged. Message bytes come from the frozen schemas
// (`layouts.ts`, pinned by vectors/ton-layouts.json); every `loadX` is strict and re-encodes to the same bytes.
// Init data is laid out here exactly as each contract's storage struct reads it.
import {
  Address,
  beginCell,
  Builder,
  Cell,
  Contract,
  contractAddress,
  ContractProvider,
  Dictionary,
  Sender,
  Slice,
  TupleBuilder,
  TupleReader,
} from "@ton/core";
import { existsSync, readFileSync } from "fs";
import { dirname, join } from "path";
import { decode, encode, SCHEMAS } from "./layouts";

// ------------------------------------------------------------------ code

/// smartcontracts/ton/build/, found from here (tests/ under ts-jest, build/shim/tests/ for the compiled shim).
function buildDir(): string {
  for (let d = __dirname; d !== dirname(d); d = dirname(d))
    if (existsSync(join(d, "package.json"))) return join(d, "build");
  throw new Error("smartcontracts/ton/build not found");
}

const codeCache: Record<string, Cell> = {};
export function codeOf(name: string): Cell {
  if (!codeCache[name]) {
    const j = JSON.parse(readFileSync(join(buildDir(), `${name}.json`), "utf8"));
    codeCache[name] = Cell.fromBase64(j.codeBoc64);
  }
  return codeCache[name];
}

/// The code-set builder a deployer runs too (scripts/codes.js, review T-4), found next to build/ (also from the shim).
const codes: {
  dataSize(c: Cell): { cells: number; bits: number };
  storeWalletRef(b: Builder): Builder;
  routerCodes(): Cell;
} = require(join(dirname(buildDir()), "scripts", "codes.js"));
export const dataSize = codes.dataSize;
const storeWalletRef = codes.storeWalletRef;

// ------------------------------------------------------------------ messages

type Store = (src: any) => (b: Builder) => void;
type Load = (s: Slice) => any;

const storeOf =
  (name: string): Store =>
  (src: any) =>
  (b: Builder) => {
    b.storeSlice(encode(name, src).beginParse());
  };

const loadOf =
  (name: string): Load =>
  (s: Slice) => {
    const whole = beginCell().storeSlice(s).endCell();
    const v = decode(name, s);
    if (!encode(name, v).equals(whole)) throw new Error(`${name}: bytes are not the frozen layout`);
    return v;
  };

export const storeJettonTransfer = storeOf("JettonTransfer");
export const storeJettonTransferInternal = storeOf("JettonTransferInternal");
export const storeJettonNotification = storeOf("JettonNotification");
export const storeJettonExcesses = storeOf("JettonExcesses");
export const storeJettonBurn = storeOf("JettonBurn");
export const storeJettonBurnNotification = storeOf("JettonBurnNotification");
export const storeProvideWalletAddress = storeOf("ProvideWalletAddress");
export const storeTakeWalletAddress = storeOf("TakeWalletAddress");
export const storeSignedOp = storeOf("SignedOp");
export const storeMint = storeOf("Mint");
export const storeMandatePay = storeOf("MandatePay");
export const storeSetMarket = storeOf("SetMarket");
export const storeMatch = storeOf("Match");
export const storeRefund = storeOf("Refund");
export const storeWithdrawFees = storeOf("WithdrawFees");
export const storeRelayCall = storeOf("RelayCall");
export const storeRelayRefund = storeOf("RelayRefund");
export const storeRelayProbe = storeOf("RelayProbe");
export const storeRelayExec = storeOf("RelayExec");
export const storeRelayOutcome = storeOf("RelayOutcome");
export const storeRelayAck = storeOf("RelayAck");
export const storeMetaTransactionExecuted = storeOf("MetaTransactionExecuted");
export const storePaymentSettled = storeOf("PaymentSettled");
export const storeTradeSettled = storeOf("TradeSettled");
export const storePaymentMeta = storeOf("PaymentMeta");
export const storeRelayFeePaid = storeOf("RelayFeePaid");
export const storeRelayFeeRefunded = storeOf("RelayFeeRefunded");

export const loadMetaTransactionExecuted = loadOf("MetaTransactionExecuted");
export const loadPaymentSettled = loadOf("PaymentSettled");
export const loadTradeSettled = loadOf("TradeSettled");
export const loadPaymentMeta = loadOf("PaymentMeta");
export const loadRelayFeePaid = loadOf("RelayFeePaid");
export const loadRelayFeeRefunded = loadOf("RelayFeeRefunded");
export const loadRelayOutcome = loadOf("RelayOutcome");

// ------------------------------------------------------------------ contracts

abstract class Base implements Contract {
  constructor(
    readonly address: Address,
    readonly init?: { code: Cell; data: Cell },
  ) {}

  async send(provider: ContractProvider, via: Sender, args: { value: bigint; bounce?: boolean | null }, message: any) {
    let body: Cell;
    if (message === null) body = new Cell();
    else if (message instanceof Cell) body = message;
    else {
      if (!SCHEMAS[message.$$type]) throw new Error(`unknown message ${message.$$type}`);
      body = encode(message.$$type, message);
    }
    await provider.internal(via, { ...args, body });
  }

  async deploy(provider: ContractProvider, via: Sender, value: bigint) {
    await provider.internal(via, { value, body: new Cell() });
  }
}

const build = <T>(C: new (a: Address, i: { code: Cell; data: Cell }) => T, code: Cell, data: Cell): T => {
  const init = { code, data };
  return new C(contractAddress(0, init), init);
};

const args = (...items: (bigint | Address | Cell | null)[]) => {
  const t = new TupleBuilder();
  for (const x of items) {
    if (typeof x === "bigint") t.writeNumber(x);
    else if (x instanceof Address) t.writeAddress(x);
    else if (x instanceof Cell) t.writeCell(x);
    else t.writeCell(null);
  }
  return t.build();
};

export class ScaasJettonMaster extends Base {
  static async fromInit(admin: Address, totalSupply: bigint, content: Cell) {
    const data = beginCell()
      .storeAddress(admin)
      .storeCoins(totalSupply)
      .storeRef(content)
      .storeRef(codeOf("jetton-wallet"))
      .endCell();
    return build(ScaasJettonMaster, codeOf("jetton-master"), data);
  }
  static fromAddress(a: Address) {
    return new ScaasJettonMaster(a);
  }
  async getGetJettonData(p: ContractProvider) {
    const r = (await p.get("get_jetton_data", [])).stack;
    return {
      $$type: "JettonData" as const,
      totalSupply: r.readBigNumber(),
      mintable: r.readBoolean(),
      adminAddress: r.readAddress(),
      jettonContent: r.readCell(),
      jettonWalletCode: r.readCell(),
    };
  }
  async getGetWalletAddress(p: ContractProvider, owner: Address) {
    return (await p.get("get_wallet_address", args(owner))).stack.readAddress();
  }
}

/// The wallet's init data, one cell: `owner master balance pubkey passkey lanes oldLanes rotatedAt laneCount oldCount`.
export function walletData(
  owner: Address,
  master: Address,
  balance = 0n,
  pubkey = 0n,
  passkey: Cell | null = null,
  lanes: Dictionary<bigint, bigint> = Dictionary.empty(),
  oldLanes: Dictionary<bigint, bigint> = Dictionary.empty(),
  rotatedAt = 0n,
  laneCount = 0n,
  oldCount = 0n,
): Cell {
  return beginCell()
    .storeAddress(owner)
    .storeAddress(master)
    .storeCoins(balance)
    .storeUint(pubkey, 256)
    .storeMaybeRef(passkey)
    .storeDict(lanes, Dictionary.Keys.BigUint(256), Dictionary.Values.BigUint(64))
    .storeDict(oldLanes, Dictionary.Keys.BigUint(256), Dictionary.Values.BigUint(64))
    .storeUint(rotatedAt, 32)
    .storeUint(laneCount, 32)
    .storeUint(oldCount, 32)
    .endCell();
}

export class ScaasJettonWallet extends Base {
  static async fromInit(
    owner: Address,
    master: Address,
    balance: bigint,
    pubkey: bigint,
    passkey: Cell | null,
    lanes: Dictionary<bigint, bigint>,
    oldLanes: Dictionary<bigint, bigint>,
    rotatedAt: bigint,
    laneCount: bigint,
    oldCount: bigint,
  ) {
    const data = walletData(owner, master, balance, pubkey, passkey, lanes, oldLanes, rotatedAt, laneCount, oldCount);
    return build(ScaasJettonWallet, codeOf("jetton-wallet"), data);
  }
  static fromAddress(a: Address) {
    return new ScaasJettonWallet(a);
  }
  async getGetWalletData(p: ContractProvider) {
    const r = (await p.get("get_wallet_data", [])).stack;
    return {
      $$type: "JettonWalletData" as const,
      balance: r.readBigNumber(),
      owner: r.readAddress(),
      master: r.readAddress(),
      code: r.readCell(),
    };
  }
  async getGetLaneNonce(p: ContractProvider, lane: bigint) {
    return (await p.get("get_lane_nonce", args(lane))).stack.readBigNumber();
  }
  async getGetOwnerPubkey(p: ContractProvider) {
    return (await p.get("get_owner_pubkey", [])).stack.readBigNumber();
  }
  async getGetPasskey(p: ContractProvider) {
    return (await p.get("get_passkey", [])).stack.readCellOpt();
  }
  async getGetMetaPayId(p: ContractProvider, salt: bigint, meta: Cell) {
    return (await p.get("get_meta_pay_id", args(salt, meta))).stack.readBigNumber();
  }
  async getGetPayLane(p: ContractProvider, x: bigint) {
    return (await p.get("get_pay_lane", args(x))).stack.readBigNumber();
  }
}

export type MandateTerms = {
  $$type: "MandateTerms";
  perPayment: bigint;
  perPeriod: bigint;
  periodSeconds: bigint;
  expiresAt: bigint;
};
export type MandateState = {
  $$type: "MandateState";
  revoked: boolean;
  periodStart: bigint;
  spent: bigint;
  balance: bigint;
  terms: MandateTerms;
  ownerPubkey: bigint;
  delegatePubkey: bigint;
};

const inflightValue = {
  serialize: (v: any, b: Builder) => {
    b.storeUint(v.payRef, 256).storeCoins(v.debited).storeCoins(v.spent).storeUint(v.periodStart, 64);
  },
  parse: (s: Slice) => ({
    payRef: s.loadUintBig(256),
    debited: s.loadCoins(),
    spent: s.loadCoins(),
    periodStart: s.loadUintBig(64),
  }),
};

export class Mandate extends Base {
  /// Storage: `owner master walletCodeHash walletCodeDepth payouts ^core ^keys ^maps`.
  static async fromInit(
    owner: Address,
    master: Address,
    st: MandateState,
    payees: Dictionary<Address, boolean>,
    usedRefs: Dictionary<bigint, boolean>,
    lanes: Dictionary<bigint, bigint>,
    payouts: bigint,
    inflight: Dictionary<bigint, any>,
  ) {
    const b = beginCell().storeAddress(owner).storeAddress(master);
    storeWalletRef(b);
    const data = b
      .storeUint(payouts, 64)
      .storeRef(
        beginCell()
          .storeBit(st.revoked)
          .storeUint(st.periodStart, 64)
          .storeCoins(st.spent)
          .storeCoins(st.balance)
          .storeCoins(st.terms.perPayment)
          .storeCoins(st.terms.perPeriod)
          .storeUint(st.terms.periodSeconds, 32)
          .storeUint(st.terms.expiresAt, 64)
          .endCell(),
      )
      .storeRef(beginCell().storeUint(st.ownerPubkey, 256).storeUint(st.delegatePubkey, 256).endCell())
      .storeRef(
        beginCell()
          .storeDict(payees, Dictionary.Keys.Address(), Dictionary.Values.Bool())
          .storeDict(usedRefs, Dictionary.Keys.BigUint(256), Dictionary.Values.Bool())
          .storeDict(lanes, Dictionary.Keys.BigUint(256), Dictionary.Values.BigUint(64))
          .storeDict(inflight, Dictionary.Keys.BigUint(64), inflightValue)
          .endCell(),
      )
      .endCell();
    return build(Mandate, codeOf("mandate"), data);
  }
  static fromAddress(a: Address) {
    return new Mandate(a);
  }
  async getGetState(p: ContractProvider): Promise<MandateState> {
    const r = (await p.get("get_state", [])).stack;
    return {
      $$type: "MandateState",
      revoked: r.readBoolean(),
      periodStart: r.readBigNumber(),
      spent: r.readBigNumber(),
      balance: r.readBigNumber(),
      terms: {
        $$type: "MandateTerms",
        perPayment: r.readBigNumber(),
        perPeriod: r.readBigNumber(),
        periodSeconds: r.readBigNumber(),
        expiresAt: r.readBigNumber(),
      },
      ownerPubkey: r.readBigNumber(),
      delegatePubkey: r.readBigNumber(),
    };
  }
  async getGetWallet(p: ContractProvider) {
    return (await p.get("get_wallet", [])).stack.readAddress();
  }
  async getGetCodeSet(p: ContractProvider) {
    const r = (await p.get("get_code_set", [])).stack;
    return { hash: r.readBigNumber(), depth: r.readBigNumber() };
  }
  async getGetLaneNonce(p: ContractProvider, lane: bigint) {
    return (await p.get("get_lane_nonce", args(lane))).stack.readBigNumber();
  }
}

export class ScaasDex extends Base {
  /// Storage: `admin seq walletCodeHash walletCodeDepth markets wallets orders fees`.
  static async fromInit(
    admin: Address,
    seq: bigint,
    markets: Dictionary<any, any>,
    wallets: Dictionary<any, any>,
    orders: Dictionary<any, any>,
    fees: Dictionary<any, any>,
  ) {
    const b = beginCell().storeAddress(admin).storeUint(seq, 64);
    storeWalletRef(b);
    const data = b.storeDict(markets).storeDict(wallets).storeDict(orders).storeDict(fees).endCell();
    return build(ScaasDex, codeOf("dex"), data);
  }
  static fromAddress(a: Address) {
    return new ScaasDex(a);
  }
  async getGetOrder(p: ContractProvider, h: bigint) {
    const r = (await p.get("get_order", args(h))).stack.readTupleOpt();
    if (!r) return null;
    return {
      $$type: "Order" as const,
      owner: r.readAddress(),
      tokenIn: r.readAddress(),
      amountIn: r.readBigNumber(),
      validUntil: r.readBigNumber(),
      seq: r.readBigNumber(),
      params: r.readCell(),
    };
  }
  async getGetFees(p: ContractProvider, master: Address) {
    return (await p.get("get_fees", args(master))).stack.readBigNumber();
  }
  async getGetCodeSet(p: ContractProvider) {
    const r = (await p.get("get_code_set", [])).stack;
    return { hash: r.readBigNumber(), depth: r.readBigNumber() };
  }
}

/// The executor's init data for (router, payer, salt); a started one (`target` set) carries its run in `^live`.
export function executorData(
  router: Address,
  from: Address,
  salt: bigint,
  ref = 0n,
  target: Address | null = null,
  probe = 0n,
  digest = 0n,
  acked = false,
  done = false,
  relayer: Address | null = null,
): Cell {
  const b = beginCell().storeAddress(router).storeAddress(from).storeUint(salt, 256);
  if (!target) return b.storeBit(false).endCell();
  const live = beginCell()
    .storeUint(ref, 256)
    .storeUint(digest, 256)
    .storeUint(probe, 64)
    .storeBit(acked)
    .storeBit(done)
    .storeRef(beginCell().storeAddress(target).storeAddress(relayer).endCell())
    .endCell();
  return b.storeMaybeRef(live).endCell();
}

export class RelayExecutor extends Base {
  static async fromInit(
    router: Address,
    from: Address,
    salt: bigint,
    ref: bigint,
    target: Address | null,
    probe: bigint,
    digest: bigint,
    acked: boolean,
    done: boolean,
    relayer: Address | null,
  ) {
    const data = executorData(router, from, salt, ref, target, probe, digest, acked, done, relayer);
    return build(RelayExecutor, codeOf("relay-executor"), data);
  }
  static fromAddress(a: Address) {
    return new RelayExecutor(a);
  }
}

/// The router's code set: `walletCodeHash walletCodeDepth walletCells walletBits mandateHash ^executorCode`.
export const routerCodes = codes.routerCodes;

/// The router's data: `escrows busy settling settled ^codes` (a new router: all empty).
export function routerData(o: { escrows?: Dictionary<bigint, Cell>; busy?: Dictionary<Address, bigint> } = {}): Cell {
  return beginCell()
    .storeDict(o.escrows ?? null)
    .storeDict(o.busy ?? null)
    .storeDict(null)
    .storeUint(0, 64)
    .storeRef(routerCodes())
    .endCell();
}

/// An escrow as the router stores it: `from ref target stage deadline amount ^call ^[salt master relayer callMin]`.
export function escrowCell(e: {
  from: Address;
  ref: bigint;
  target: Address;
  call: Cell;
  salt: bigint;
  master: Address;
  relayer: Address;
  amount: bigint;
  deadline: bigint;
  stage: bigint;
  callMin: bigint;
}): Cell {
  return beginCell()
    .storeAddress(e.from)
    .storeUint(e.ref, 256)
    .storeAddress(e.target)
    .storeUint(e.stage, 8)
    .storeUint(e.deadline, 32)
    .storeCoins(e.amount)
    .storeRef(e.call)
    .storeRef(
      beginCell().storeUint(e.salt, 256).storeAddress(e.master).storeAddress(e.relayer).storeCoins(e.callMin).endCell(),
    )
    .endCell();
}

export class ScaasRelayFee extends Base {
  static async fromInit() {
    return ScaasRelayFee.fromData(routerData());
  }
  /// A router with crafted state (tests of states no message can make).
  static fromData(data: Cell) {
    return build(ScaasRelayFee, codeOf("relayfee"), data);
  }
  static fromAddress(a: Address) {
    return new ScaasRelayFee(a);
  }
  async getGetRelayRef(p: ContractProvider, target: Address, call: Cell, salt: bigint) {
    return (await p.get("get_relay_ref", args(target, call, salt))).stack.readBigNumber();
  }
  async getGetExecutor(p: ContractProvider, from: Address, salt: bigint) {
    return (await p.get("get_executor", args(from, salt))).stack.readAddress();
  }
  async getGetPending(p: ContractProvider, from: Address, ref: bigint) {
    const r: TupleReader | null = (await p.get("get_pending", args(from, ref))).stack.readTupleOpt();
    if (!r) return null;
    return {
      $$type: "Escrow" as const,
      from: r.readAddress(),
      ref: r.readBigNumber(),
      target: r.readAddress(),
      call: r.readCell(),
      salt: r.readBigNumber(),
      master: r.readAddress(),
      relayer: r.readAddress(),
      amount: r.readBigNumber(),
      deadline: r.readBigNumber(),
      stage: r.readBigNumber(),
      callMin: r.readBigNumber(),
    };
  }
  async getGetEscrowState(p: ContractProvider, key: bigint) {
    return (await p.get("get_escrow_state", args(key))).stack.readBigNumber();
  }
  async getGetRelayValue(p: ContractProvider, body: Cell) {
    return (await p.get("get_relay_value", args(body))).stack.readBigNumber();
  }
  async getGetRefundValue(p: ContractProvider) {
    return (await p.get("get_refund_value", [])).stack.readBigNumber();
  }
  async getGetExecStart(p: ContractProvider, call: Cell, callMin: bigint) {
    return (await p.get("get_exec_start", args(call, callMin))).stack.readBigNumber();
  }
  async getGetCallFloor(p: ContractProvider) {
    return (await p.get("get_call_floor", [])).stack.readBigNumber();
  }
  async getGetExecKeep(p: ContractProvider) {
    return (await p.get("get_exec_keep", [])).stack.readBigNumber();
  }
  async getGetCodes(p: ContractProvider) {
    const r = (await p.get("get_codes", [])).stack;
    return { $$type: "CodeSet" as const, wallet: r.readBigNumber(), mandate: r.readBigNumber() };
  }
  async getGetCodeSet(p: ContractProvider) {
    const r = (await p.get("get_code_set", [])).stack;
    const [walletHash, walletDepth, walletCells, walletBits, mandateHash, executorHash] = [0, 0, 0, 0, 0, 0].map(() =>
      r.readBigNumber(),
    );
    return { walletHash, walletDepth, walletCells, walletBits, mandateHash, executorHash };
  }
}

export class ActFail extends Base {
  static async fromInit(counter: bigint) {
    return build(ActFail, codeOf("actfail"), beginCell().storeUint(counter, 32).endCell());
  }
  static fromAddress(a: Address) {
    return new ActFail(a);
  }
  async getCounter(p: ContractProvider) {
    return (await p.get("counter", [])).stack.readBigNumber();
  }
}
