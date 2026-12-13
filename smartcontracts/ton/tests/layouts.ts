// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Frozen wire schemas of every SCaaS TON message and event, written down from the Tact 1.6.13 build (the layouts the
// node, the indexer and the connector read). `vectors/ton-layouts.json` pins their bytes for fixed inputs; the contracts,
// in whatever language, must parse and emit exactly these. Never derive a schema here from a contract's own ABI.
import { Address, beginCell, Builder, Cell, Slice } from "@ton/core";

export type Kind =
  | { k: "uint"; n: number }
  | { k: "int"; n: number }
  | { k: "coins" }
  | { k: "bool" }
  | { k: "addr" } // MsgAddressInt, std
  | { k: "addrOpt" } // `00` or std
  | { k: "ref" }
  | { k: "maybeRef" }
  | { k: "bits"; n: number } // a slice of exactly n bits
  | { k: "remaining" } // the rest of the cell (bits and refs), as a slice
  | { k: "stateInit" } // Tact's StateInit struct inline: ^code ^data
  | { k: "tail"; fields: Field[] }; // the following fields in a ref cell (Tact's allocator split)

export type Field = [string, Kind];
export type Schema = { op: number; fields: Field[] };

const u = (n: number): Kind => ({ k: "uint", n });
const coins: Kind = { k: "coins" };
const bool: Kind = { k: "bool" };
const addr: Kind = { k: "addr" };
const addrOpt: Kind = { k: "addrOpt" };
const ref: Kind = { k: "ref" };
const maybeRef: Kind = { k: "maybeRef" };
const remaining: Kind = { k: "remaining" };
const tail = (...fields: Field[]): Kind => ({ k: "tail", fields });

export const SCHEMAS: Record<string, Schema> = {
  JettonTransfer: {
    op: 0x0f8a7ea5,
    fields: [
      ["queryId", u(64)],
      ["amount", coins],
      ["destination", addr],
      ["responseDestination", addrOpt],
      ["customPayload", maybeRef],
      ["forwardTonAmount", coins],
      ["forwardPayload", remaining],
    ],
  },
  JettonTransferInternal: {
    op: 0x178d4519,
    fields: [
      ["queryId", u(64)],
      ["amount", coins],
      ["sender", addr],
      ["responseDestination", addrOpt],
      ["forwardTonAmount", coins],
      ["forwardPayload", remaining],
    ],
  },
  JettonNotification: {
    op: 0x7362d09c,
    fields: [
      ["queryId", u(64)],
      ["amount", coins],
      ["sender", addr],
      ["forwardPayload", remaining],
    ],
  },
  JettonExcesses: { op: 0xd53276db, fields: [["queryId", u(64)]] },
  JettonBurn: {
    op: 0x595f07bc,
    fields: [
      ["queryId", u(64)],
      ["amount", coins],
      ["responseDestination", addrOpt],
      ["customPayload", maybeRef],
    ],
  },
  JettonBurnNotification: {
    op: 0x7bdd97de,
    fields: [
      ["queryId", u(64)],
      ["amount", coins],
      ["sender", addr],
      ["responseDestination", addrOpt],
    ],
  },
  ProvideWalletAddress: {
    op: 0x2c76b973,
    fields: [
      ["queryId", u(64)],
      ["ownerAddress", addr],
      ["includeAddress", bool],
    ],
  },
  TakeWalletAddress: {
    op: 0xd1735400,
    fields: [
      ["queryId", u(64)],
      ["walletAddress", addr],
      ["ownerAddress", maybeRef],
    ],
  },
  SignedOp: {
    op: 0x5b0a1d01,
    fields: [
      ["op", ref],
      ["auth", ref],
      [
        "",
        tail(
          ["params", maybeRef],
          ["stateInit", maybeRef],
          ["responseDestination", addr],
          ["forwardTon", coins],
          ["matchWith", u(256)],
        ),
      ],
    ],
  },
  Mint: {
    op: 0x5b0a1d03,
    fields: [
      ["queryId", u(64)],
      ["to", addr],
      ["amount", coins],
      ["responseDestination", addrOpt],
    ],
  },
  MandatePay: {
    op: 0x5b0a1d10,
    fields: [
      ["op", ref],
      ["signature", { k: "bits", n: 512 }],
      ["responseDestination", addr],
    ],
  },
  SetMarket: {
    op: 0x5b0a1d20,
    fields: [
      ["a", addr],
      ["b", addr],
      ["enabled", bool],
      ["makerPpm", u(32)],
      ["takerPpm", u(32)],
    ],
  },
  Match: {
    op: 0x5b0a1d21,
    fields: [
      ["a", u(256)],
      ["b", u(256)],
    ],
  },
  Refund: { op: 0x5b0a1d22, fields: [["orderHash", u(256)]] },
  WithdrawFees: {
    op: 0x5b0a1d23,
    fields: [
      ["master", addr],
      ["to", addr],
      ["amount", coins],
    ],
  },
  RelayCall: {
    op: 0x5b0a1d30,
    fields: [
      ["target", addr],
      ["targetInit", { k: "stateInit" }],
      [
        "",
        tail(
          ["call", ref],
          ["salt", u(256)],
          ["payWallet", addr],
          ["payOp", ref],
          ["payAuth", ref],
          ["payStateInit", maybeRef],
          ["master", addr],
          ["deadline", u(32)],
        ),
      ],
    ],
  },
  RelayRefund: {
    op: 0x5b0a1d31,
    fields: [
      ["from", addr],
      ["ref", u(256)],
    ],
  },
  RelayProbe: { op: 0x5b0a1d32, fields: [["queryId", u(64)]] },
  RelayExec: {
    op: 0x5b0a1d33,
    fields: [
      ["ref", u(256)],
      ["target", addr],
      ["call", ref],
      ["relayer", addr],
      ["callMin", coins],
      ["", tail(["keep", coins])],
    ],
  },
  RelayOutcome: {
    op: 0x5b0a1d34,
    fields: [
      ["from", addr],
      ["ref", u(256)],
      ["ok", bool],
    ],
  },
  RelayAck: { op: 0x5b0a1d35, fields: [["digest", u(256)]] },
  MetaTransactionExecuted: {
    op: 0x9b1c0d01,
    fields: [
      ["master", addr],
      ["from", addr],
      ["digest", u(256)],
    ],
  },
  PaymentSettled: {
    op: 0x9b1c0d02,
    fields: [
      ["from", addr],
      ["to", addr],
      ["amount", coins],
      ["payRef", u(256)],
    ],
  },
  TradeSettled: {
    op: 0x9b1c0d03,
    fields: [
      ["a", u(256)],
      ["b", u(256)],
    ],
  },
  PaymentMeta: {
    op: 0x9b1c0d04,
    fields: [
      ["master", addr],
      ["payId", u(256)],
      ["meta", ref],
    ],
  },
  RelayFeePaid: {
    op: 0x9b1c0d05,
    fields: [
      ["ref", u(256)],
      ["target", addr],
      ["token", addr],
      ["", tail(["payer", addr], ["payee", addr], ["amount", coins])],
    ],
  },
  RelayFeeRefunded: {
    op: 0x9b1c0d06,
    fields: [
      ["ref", u(256)],
      ["payer", addr],
      ["relayer", addr],
      ["amount", coins],
    ],
  },
};

function storeFields(b: Builder, fields: Field[], v: any) {
  for (const [name, kind] of fields) {
    const x = name ? v[name] : undefined;
    switch (kind.k) {
      case "uint":
        b.storeUint(x, kind.n);
        break;
      case "int":
        b.storeInt(x, kind.n);
        break;
      case "coins":
        b.storeCoins(x);
        break;
      case "bool":
        b.storeBit(x);
        break;
      case "addr":
        if (!x) throw new Error(`${name}: address required`);
        b.storeAddress(x);
        break;
      case "addrOpt":
        b.storeAddress(x ?? null);
        break;
      case "ref":
        b.storeRef(x);
        break;
      case "maybeRef":
        b.storeMaybeRef(x ?? null);
        break;
      case "bits": {
        const s: Slice = Buffer.isBuffer(x) ? beginCell().storeBuffer(x).asSlice() : x;
        if (s.remainingBits !== kind.n || s.remainingRefs !== 0) throw new Error(`${name}: ${kind.n} bits`);
        b.storeSlice(s);
        break;
      }
      case "remaining":
        b.storeSlice(x);
        break;
      case "stateInit":
        b.storeRef(x.code);
        b.storeRef(x.data);
        break;
      case "tail": {
        const t = beginCell();
        storeFields(t, kind.fields, v);
        b.storeRef(t.endCell());
        break;
      }
    }
  }
}

function loadFields(s: Slice, fields: Field[], out: any) {
  for (const [name, kind] of fields) {
    switch (kind.k) {
      case "uint":
        out[name] = s.loadUintBig(kind.n);
        break;
      case "int":
        out[name] = s.loadIntBig(kind.n);
        break;
      case "coins":
        out[name] = s.loadCoins();
        break;
      case "bool":
        out[name] = s.loadBit();
        break;
      case "addr":
        out[name] = s.loadAddress();
        break;
      case "addrOpt":
        out[name] = s.loadMaybeAddress();
        break;
      case "ref":
        out[name] = s.loadRef();
        break;
      case "maybeRef":
        out[name] = s.loadMaybeRef();
        break;
      case "bits":
        out[name] = s.loadBuffer(kind.n / 8);
        break;
      case "remaining": {
        const rest = beginCell().storeSlice(s).asSlice();
        s.skip(s.remainingBits);
        while (s.remainingRefs) s.loadRef();
        out[name] = rest;
        break;
      }
      case "stateInit":
        out[name] = { $$type: "StateInit", code: s.loadRef(), data: s.loadRef() };
        break;
      case "tail": {
        const t = s.loadRef().beginParse();
        loadFields(t, kind.fields, out);
        t.endParse();
        break;
      }
    }
  }
}

/// `name`'s body: opcode, then its fields in the frozen order.
export function encode(name: string, v: any): Cell {
  const sc = SCHEMAS[name];
  const b = beginCell().storeUint(sc.op, 32);
  storeFields(b, sc.fields, v);
  return b.endCell();
}

/// Strict decode: the opcode must match and nothing may be left over in any cell.
export function decode(name: string, c: Cell | Slice): any {
  const sc = SCHEMAS[name];
  const s = c instanceof Cell ? c.beginParse() : c;
  const op = s.loadUint(32);
  if (op !== sc.op) throw new Error(`${name}: opcode ${op.toString(16)}`);
  const out: any = { $$type: name };
  loadFields(s, sc.fields, out);
  s.endParse();
  return out;
}

/// The schema name of a body by its opcode, if it is one of ours.
export function nameOf(c: Cell): string | undefined {
  const s = c.beginParse();
  if (s.remainingBits < 32) return undefined;
  const op = s.preloadUint(32);
  return Object.keys(SCHEMAS).find((n) => SCHEMAS[n].op === op);
}

// ------------------------------------------------------------------ fixed inputs (no address derived from code)

const A = (b: string) => Address.parse("0:" + b.repeat(32));
const c8 = (x: number) => beginCell().storeUint(x, 8).endCell();
const payload = beginCell()
  .storeBit(true)
  .storeRef(beginCell().storeUint(0x626d7074, 32).storeUint(7n, 256).endCell())
  .asSlice();
const empty = () => beginCell().storeBit(false).asSlice();
const big = (b: string) => BigInt("0x" + b.repeat(32));

/// Two inputs per message where a field is optional (present / absent); every value is fixed.
export const FIXED: Record<string, any> = {
  JettonTransfer: {
    queryId: 0x0102030405060708n,
    amount: 1234567n,
    destination: A("11"),
    responseDestination: A("22"),
    customPayload: c8(0xc0),
    forwardTonAmount: 50_000_000n,
    forwardPayload: payload,
  },
  "JettonTransfer/none": {
    queryId: 0n,
    amount: 0n,
    destination: A("11"),
    responseDestination: null,
    customPayload: null,
    forwardTonAmount: 0n,
    forwardPayload: empty(),
  },
  JettonTransferInternal: {
    queryId: 9n,
    amount: 1n,
    sender: A("33"),
    responseDestination: A("22"),
    forwardTonAmount: 1n,
    forwardPayload: payload,
  },
  "JettonTransferInternal/none": {
    queryId: 0n,
    amount: 5n,
    sender: A("33"),
    responseDestination: null,
    forwardTonAmount: 0n,
    forwardPayload: empty(),
  },
  JettonNotification: { queryId: 3n, amount: 25n, sender: A("44"), forwardPayload: payload },
  JettonExcesses: { queryId: 0xffffffffffffffffn },
  JettonBurn: { queryId: 1n, amount: 2n, responseDestination: A("22"), customPayload: c8(1) },
  "JettonBurn/none": { queryId: 1n, amount: 2n, responseDestination: null, customPayload: null },
  JettonBurnNotification: { queryId: 1n, amount: 2n, sender: A("55"), responseDestination: A("22") },
  "JettonBurnNotification/none": { queryId: 1n, amount: 2n, sender: A("55"), responseDestination: null },
  ProvideWalletAddress: { queryId: 4n, ownerAddress: A("66"), includeAddress: true },
  "ProvideWalletAddress/none": { queryId: 4n, ownerAddress: A("66"), includeAddress: false },
  TakeWalletAddress: {
    queryId: 4n,
    walletAddress: A("77"),
    ownerAddress: beginCell().storeAddress(A("66")).endCell(),
  },
  "TakeWalletAddress/none": { queryId: 4n, walletAddress: A("77"), ownerAddress: null },
  SignedOp: {
    op: c8(1),
    auth: c8(2),
    params: c8(3),
    stateInit: c8(4),
    responseDestination: A("88"),
    forwardTon: 200_000_000n,
    matchWith: big("ab"),
  },
  "SignedOp/none": {
    op: c8(1),
    auth: c8(2),
    params: null,
    stateInit: null,
    responseDestination: A("88"),
    forwardTon: 0n,
    matchWith: 0n,
  },
  Mint: { queryId: 0n, to: A("11"), amount: 1000n, responseDestination: A("22") },
  "Mint/none": { queryId: 0n, to: A("11"), amount: 1000n, responseDestination: null },
  MandatePay: { op: c8(5), signature: Buffer.alloc(64, 0x5e), responseDestination: A("88") },
  SetMarket: { a: A("aa"), b: A("bb"), enabled: true, makerPpm: 1000n, takerPpm: 2000n },
  Match: { a: big("01"), b: big("02") },
  Refund: { orderHash: big("03") },
  WithdrawFees: { master: A("aa"), to: A("cc"), amount: 123n },
  RelayCall: {
    target: A("44"),
    targetInit: { $$type: "StateInit", code: c8(0xc0), data: c8(0xda) },
    call: c8(6),
    salt: big("5a"),
    payWallet: A("99"),
    payOp: c8(7),
    payAuth: c8(8),
    payStateInit: c8(9),
    master: A("aa"),
    deadline: 1_800_000_600n,
  },
  "RelayCall/none": {
    target: A("44"),
    targetInit: { $$type: "StateInit", code: c8(0xc0), data: c8(0xda) },
    call: c8(6),
    salt: 0n,
    payWallet: A("99"),
    payOp: c8(7),
    payAuth: c8(8),
    payStateInit: null,
    master: A("aa"),
    deadline: 0n,
  },
  RelayRefund: { from: A("12"), ref: big("34") },
  RelayProbe: { queryId: 0x0123456789abcdefn },
  RelayExec: {
    ref: big("56"),
    target: A("44"),
    call: c8(6),
    relayer: A("88"),
    callMin: 1_000_000_000n,
    keep: 30_000_000n,
  },
  RelayOutcome: { from: A("12"), ref: big("34"), ok: true },
  "RelayOutcome/none": { from: A("12"), ref: big("34"), ok: false },
  RelayAck: { digest: big("de") },
  MetaTransactionExecuted: { master: A("aa"), from: A("12"), digest: big("de") },
  PaymentSettled: { from: A("12"), to: A("13"), amount: 1_234_567n, payRef: big("ab") },
  TradeSettled: { a: big("01"), b: big("02") },
  PaymentMeta: { master: A("aa"), payId: big("ab"), meta: c8(0x61) },
  RelayFeePaid: { ref: big("34"), target: A("44"), token: A("aa"), payer: A("12"), payee: A("88"), amount: 25n },
  RelayFeeRefunded: { ref: big("34"), payer: A("12"), relayer: A("88"), amount: 0n },
};

export const schemaOf = (key: string) => key.split("/")[0];
export const hex = (c: Cell) => c.toBoc({ idx: false, crc32: false }).toString("hex");
