// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
/// The Zether pool's builders, both digests and ZAP-0075's display check in pure Dart (ZAP-0076's Change of 2026-12-14;
/// zether-pool L3 Task 25b): every struct of §5, `UAZetherPoolExclude`, `ZetherPoolCustody` (with role 1's
/// `ZetherPoolCustodyDeposit`) and the registry's two payment records, each from named fields, byte-equal to clientkeys'
/// rows and to ua-rs's `facade::zether_pool::typed`. Every hash a struct nests (`deliveryHash`, `sigmaHash`,
/// `creditHash`, `auditorLinkHash`, the proofs', `kemPkHash` of a key) is built here from the bytes, never taken from the
/// caller: a builder refuses a field it does not name (`UAArgument`). `chainUid` is the domain's salt. Nothing here
/// takes, holds or derives a secret, and nothing signs, seals, opens, proves or decrypts: those are ua-dart-frb's (Rust).
/// UNAUDITED.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'keccak.dart';
import 'table.dart' show UAError;
import 'ua.dart' show kemAdmission, portableDomainSeparator, purposeTag;

part 'pqz_pool.dart';

UAError _arg([String? why]) => UAError('UAArgument', why);
Uint8List _k(List<Uint8List> p) => keccak256(p);
Uint8List _utf8(String s) => Uint8List.fromList(utf8.encode(s));
String _hex(Uint8List b) => '0x${b.map((x) => x.toRadixString(16).padLeft(2, '0')).join()}';

/// Each struct's own fields (the type strings of §5, ZAP-0019, ZAP-0053, ZAP-0054, ZAP-0061; CTR-GOV-0034). The last
/// five are ABI forms only: the bytes a nested hash is built from.
const _structs = <String, String>{
  'G1': 'bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1',
  'ZetherLeg': 'G1 yTo,G1 cOut,G1 cAud,G1 dAud',
  'ZetherMulti':
      'uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,uint256 decoyFee,'
      'G1 yFrom,G1 dOut,G1 cDeb,ZetherLeg[] legs,bytes sealedMemo',
  'ZetherPoolDepositHiddenStatement':
      'bytes32 chainUid,bytes32 depositor,ZetherMulti transfer,bytes32 leaf,bytes32 label,bytes32 deliveryHash,'
      'uint64 validUntilBlock',
  'ZetherPoolDepositHidden':
      'ZetherPoolDepositHiddenStatement statement,bytes32 transferProofHash,bytes32 sigmaHash,bytes32 depositProofHash',
  'ZetherPoolDepositPublic':
      'bytes32 chainUid,bytes32 depositor,uint64 denomination,bytes32 rightPair,bytes16 salt,uint64 nonce,'
      'bytes32 deliveryHash,uint64 validUntilBlock',
  'ZetherPoolWithdraw':
      'bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,uint8 leg,bytes32 recipient,'
      'uint64 amount,bytes32 relayer,uint64 fee,uint64 validUntilBlock',
  'ZetherPoolWithdrawCtx': 'ZetherPoolWithdraw w,bytes32 deliveryHash,bytes32 auditorLinkHash',
  'ZetherPoolWithdrawHidden':
      'bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,'
      'bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock',
  'ZetherPoolWithdrawHiddenCtx':
      'ZetherPoolWithdrawHidden w,bytes32 creditHash,bytes32 deliveryHash,bytes32 auditorLinkHash',
  'ZetherPoolRagequitStatement':
      'bytes32 chainUid,bytes32 label,uint32 leafIndex,uint64 amount,bytes32 nullifier,uint64 validUntilBlock',
  'ZetherPoolRagequit': 'ZetherPoolRagequitStatement statement,bytes32 proofHash',
  'ZetherPoolAspRoot': 'bytes32 chainUid,bytes32 root,uint64 seq,uint64 validUntilBlock',
  'ZetherPoolCustody': 'bytes32 msig,bytes32 member,uint8 role,bytes32 recordDigest',
  'ZetherPoolCustodyDeposit':
      'bytes32 depositDigest,bytes32 recipient,uint64 kemVersion,bytes32 kemPkHash,uint32 k,bytes32 aK',
  'UAZetherPoolExclude':
      'bytes32 from,address target,bytes32 label,bytes32 ref,bytes32[32] siblings,bytes32 chainUid,uint256 batch,'
      'uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient',
  'UAPaymentKemRecord': 'bytes32 ua,uint8 family,uint64 version,uint8 scheme,bytes32 kemPkHash',
  'UAPaymentRequestRecord':
      'bytes32 ua,uint8 family,bytes32 chainUid,address token,uint32 seq,uint64 kemVersion,bytes32 kemPkHash,uint32 k,'
      'bytes aK',
  'ZetherPoolDelivery': 'uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo',
  'ZetherPoolOpeningPok': 'G1 a,uint256 zV,uint256 zR0,uint256 zR1',
  'ZetherPoolSigma': 'G1 cCp,G1 a1,G1 a2,uint256 zV,uint256 zS,uint256 zR0,uint256 zR1,ZetherPoolOpeningPok pok',
  'ZetherPoolAuditorLink':
      'G1 cA,G1 dA,G1 cCp,G1 a1,G1 a2,G1 a3,uint256 zL,uint256 zT,uint256 zR0,uint256 zR1,ZetherPoolOpeningPok pok',
  'ZetherPoolCredit': 'G1 cW,G1 dW,G1 cWa,G1 dWa,G1 cCpW',
  ..._pqzStructs,
};

/// The payment records' types `poolTypeString` names beside the pool's own.
const _records = {'UAPaymentKemRecord', 'UAPaymentRequestRecord'};

List<(String, String)> _fields(String ty) => [
  for (final f in _structs[ty]!.split(',')) (f.substring(0, f.indexOf(' ')), f.substring(f.indexOf(' ') + 1)),
];

String _base(String ty) => ty.contains('[') ? ty.substring(0, ty.indexOf('[')) : ty;

/// EIP-712 `encodeType`: the primary type, then every struct it references, sorted by name.
String _encodeType(String primary) {
  final seen = <String>{};
  void walk(String t) {
    for (final (ft, _) in _fields(t)) {
      final b = _base(ft);
      if (_structs.containsKey(b) && seen.add(b)) walk(b);
    }
  }

  walk(primary);
  seen.remove(primary);
  return [primary, ...(seen.toList()..sort())].map((t) => '$t(${_structs[t]})').join();
}

/// The EIP-712 `encodeType` of a pool struct of §5 (a nested one too), of `ZetherPoolCustody`,
/// `ZetherPoolCustodyDeposit` or one of the two payment records; `UAArgument` for another name.
String poolTypeString(String name) {
  if (!(name.startsWith('ZetherPool') || _records.contains(name)) || !_structs.containsKey(name)) throw _arg('struct');
  return _encodeType(name);
}

Uint8List _bytes(Object? v) {
  if (v is! String || !RegExp(r'^0x([0-9a-fA-F]{2})*$').hasMatch(v)) throw _arg('hex');
  return Uint8List.fromList([for (var i = 2; i < v.length; i += 2) int.parse(v.substring(i, i + 2), radix: 16)]);
}

Uint8List _sized(Object? v, int n) {
  final b = _bytes(v);
  if (b.length != n) throw _arg('length');
  return b;
}

BigInt _uint(Object? v, int bits) {
  final BigInt x;
  if (v is int) {
    x = BigInt.from(v);
  } else if (v is String && RegExp(r'^[0-9]+$').hasMatch(v)) {
    x = BigInt.parse(v);
  } else if (bits == 256 && v is String && RegExp(r'^0x[0-9a-fA-F]{64}$').hasMatch(v)) {
    x = BigInt.parse(v.substring(2), radix: 16); // a word as the rows give a `PqzPoolDigest`'s
  } else {
    throw _arg('uint$bits');
  }
  if (x.isNegative || x.bitLength > bits) throw _arg('uint$bits');
  return x;
}

Uint8List _w(BigInt x) {
  final w = Uint8List(32);
  for (var i = 31; i >= 0 && x > BigInt.zero; i--) {
    w[i] = (x & BigInt.from(0xff)).toInt();
    x >>= 8;
  }
  return w;
}

Uint8List _pad(Uint8List b, int n, {bool left = false}) {
  final w = Uint8List(n);
  w.setRange(left ? n - b.length : 0, left ? n : b.length, b);
  return w;
}

/// One 32-byte word of an atomic value (`bytes` hashed, as EIP-712 encodes it).
Uint8List _atom(String ty, Object? v) {
  if (ty == 'bytes') return _k([_bytes(v)]);
  if (ty == 'address') return _pad(_sized(v, 20), 32, left: true);
  if (ty.startsWith('bytes')) return _pad(_sized(v, int.parse(ty.substring(5))), 32);
  if (ty == 'bool') return _w(v is bool ? (v ? BigInt.one : BigInt.zero) : throw _arg(ty));
  if (ty.startsWith('uint')) return _w(_uint(v, int.parse(ty.substring(4))));
  throw _arg(ty);
}

/// A named-field map with exactly the names given.
Map _named(Object? v, Iterable<String> names) {
  if (v is! Map || v.length != names.length || !names.every(v.containsKey)) throw _arg('named fields');
  return v;
}

Map _strict(Object? v, String ty) => _named(v, _fields(ty).map((f) => f.$2));

Uint8List _enc(String ty, Object? v) {
  final arr = RegExp(r'^(.*)\[(\d*)\]$').firstMatch(ty);
  if (arr != null) {
    if (v is! List || (arr.group(2)!.isNotEmpty && v.length != int.parse(arr.group(2)!))) throw _arg(ty);
    return _k([for (final x in v) _enc(arr.group(1)!, x)]);
  }
  return _structs.containsKey(ty) ? _hashStruct(ty, v) : _atom(ty, v);
}

Uint8List _hashStruct(String ty, Object? v) {
  final m = _strict(v, ty);
  return _k([
    _k([_utf8(_encodeType(ty))]),
    for (final (t, n) in _fields(ty)) _enc(t, m[n]),
  ]);
}

/// `abi.encode` of a static struct: its words in field order.
List<Uint8List> _abiWords(String ty, Object? v) {
  if (!_structs.containsKey(ty)) {
    if (ty == 'bytes' || ty.contains('[')) throw _arg(ty);
    return [_atom(ty, v)];
  }
  final m = _strict(v, ty);
  return [for (final (t, n) in _fields(ty)) ..._abiWords(t, m[n])];
}

/// ZAP-0055: `bytes32(0)` for the one empty form, else `keccak256(abi.encode(delivery))`.
Uint8List _deliveryHash(Object? d) {
  final m = _strict(d, 'ZetherPoolDelivery');
  final scheme = _uint(m['kemScheme'], 8);
  final parts = [
    for (final k in ['kemCt', 'sealedNote', 'creatorMemo']) _bytes(m[k]),
  ];
  if (scheme == BigInt.zero && parts.every((p) => p.isEmpty)) return Uint8List(32);
  return _k(_deliveryAbi(d));
}

/// `abi.encode(delivery)`.
List<Uint8List> _deliveryAbi(Object? d, [String ty = 'ZetherPoolDelivery']) {
  final m = _strict(d, ty);
  final parts = [
    for (final k in ['kemCt', 'sealedNote', 'creatorMemo']) _bytes(m[k]),
  ];
  final head = [_w(BigInt.from(32)), _w(_uint(m['kemScheme'], 8))], tails = <Uint8List>[];
  var off = 128;
  for (final p in parts) {
    final padded = (p.length + 31) ~/ 32 * 32;
    head.add(_w(BigInt.from(off)));
    tails
      ..add(_w(BigInt.from(p.length)))
      ..add(_pad(p, padded));
    off += 32 + padded;
  }
  return [...head, ...tails];
}

/// ZAP-0019: `keccak256(abi.encode(link.cA, link.dA, link.cCp))`, zero when the token's link is off.
Uint8List _linkHash(Object? link, Object? on) {
  _abiWords('ZetherPoolAuditorLink', link);
  if (on is! bool) throw _arg('linkOn');
  if (!on) return Uint8List(32);
  final m = link as Map;
  return _k([
    for (final k in ['cA', 'dA', 'cCp']) ..._abiWords('G1', m[k]),
  ]);
}

/// A Zether token's salted domain `("SCaaS ZetherToken", "1", chainId, contract, chainUid)`.
class PoolDomain {
  final Uint8List contract, chainUid;
  final BigInt chainId;
  PoolDomain(Uint8List contract, this.chainId, Uint8List chainUid)
    : contract = _sized(_hex(contract), 20),
      chainUid = _sized(_hex(chainUid), 32);
}

final _domainTypehash = _k([
  _utf8('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)'),
]);

Uint8List _salted(String name, Uint8List contract, BigInt chainId, Uint8List salt) => _k([
  _domainTypehash,
  _k([_utf8(name)]),
  _k([_utf8('1')]),
  _w(chainId),
  _pad(contract, 32, left: true),
  salt,
]);

Uint8List _digest(Uint8List separator, Uint8List structHash) => _k([
  Uint8List.fromList([0x19, 0x01]),
  separator,
  structHash,
]);

/// `keccak256("scaas.ua.purpose.payment-kem.v1")` (`UAKinds.PURPOSE_PAYMENT_KEM`), a portable record purpose only.
final Uint8List paymentKemPurpose = _k([_utf8('scaas.ua.purpose.payment-kem.v1')]);

/// The BLS12-381 group order `r` (a proof's `ctx = digest mod r`, ZAP-0085).
final _r = BigInt.parse('73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001', radix: 16);

/// A deep, unmodifiable copy: a built struct is a snapshot of what its digests were taken over (cx-F-9).
T? _frozen<T>(T? v) => switch (v) {
  Uint8List b => Uint8List.fromList(b).asUnmodifiableView(),
  Map m => Map.unmodifiable({for (final e in m.entries) e.key: _frozen(e.value)}),
  List l => List.unmodifiable(l.map(_frozen)),
  _ => v,
} as T?;

/// What a builder gives: the statement struct, its digest and `ctx` (a statement struct only); the signed struct, its
/// struct hash, digest and the purpose it is signed under (a signed struct only); [record] role 1's
/// `ZetherPoolCustodyDeposit`; [attested] the struct a PQZ custody attestation is over; [token] the domain's contract (the ASP
/// root's shown token). Every map and byte string is an unmodifiable copy taken when it is built.
class PoolTyped {
  final String? statementType, signedType;
  final Map? statement, signed, record;
  final Uint8List? statementDigest, structHash, signedDigest, purpose, token;
  final BigInt? ctx;
  final PoolTyped? attested;
  PoolTyped._({
    this.statementType,
    Map? statement,
    Uint8List? statementDigest,
    this.signedType,
    Map? signed,
    Uint8List? structHash,
    Uint8List? signedDigest,
    Uint8List? purpose,
    Map? record,
    Uint8List? token,
    this.attested,
  }) : statement = _frozen(statement),
       statementDigest = _frozen(statementDigest),
       signed = _frozen(signed),
       structHash = _frozen(structHash),
       signedDigest = _frozen(signedDigest),
       purpose = _frozen(purpose),
       record = _frozen(record),
       token = _frozen(token),
       ctx = statementDigest == null ? null : BigInt.parse(_hex(statementDigest).substring(2), radix: 16) % _r;
}

Map _withChainUid(PoolDomain d, Map f, List<String> names) => {
  'chainUid': _hex(d.chainUid),
  for (final n in names) n: f[n],
};

Uint8List _zSep(PoolDomain d) => _salted('SCaaS ZetherToken', d.contract, d.chainId, d.chainUid);

PoolTyped _pool(PoolDomain d, {String? stType, Map? st, String? sigType, Map? sig}) {
  final sep = _zSep(d);
  final sh = sig == null ? null : _hashStruct(sigType!, sig);
  return PoolTyped._(
    statementType: stType,
    statement: st,
    statementDigest: st == null ? null : _digest(sep, _hashStruct(stType!, st)),
    signedType: sigType,
    signed: sig,
    structHash: sh,
    signedDigest: sh == null ? null : _digest(sep, sh),
    purpose: sig == null ? null : purposeTag('zether-pool'),
    token: d.contract,
  );
}

/// §5.1, ZAP-0015: the hidden deposit, `{depositor, transfer, leaf, label, delivery, validUntilBlock, transferProof,
/// sigma, depositProof}`: its statement `ZetherPoolDepositHiddenStatement` (and `ctx`) and the signed
/// `ZetherPoolDepositHidden` over it and the hashes of the two proofs and the Σ link.
PoolTyped poolTypedDepositHidden(PoolDomain d, Map fields) {
  final f = _named(fields, const [
    'depositor',
    'transfer',
    'leaf',
    'label',
    'delivery',
    'validUntilBlock',
    'transferProof',
    'sigma',
    'depositProof',
  ]);
  final st = {
    ..._withChainUid(d, f, const ['depositor', 'transfer', 'leaf', 'label']),
    'deliveryHash': _hex(_deliveryHash(f['delivery'])),
    'validUntilBlock': f['validUntilBlock'],
  };
  final sig = {
    'statement': st,
    'transferProofHash': _hex(_k([_bytes(f['transferProof'])])),
    'sigmaHash': _hex(_k(_abiWords('ZetherPoolSigma', f['sigma']))),
    'depositProofHash': _hex(_k([_bytes(f['depositProof'])])),
  };
  return _pool(d, stType: 'ZetherPoolDepositHiddenStatement', st: st, sigType: 'ZetherPoolDepositHidden', sig: sig);
}

/// §5.2, ZAP-0017: the public deposit, `{depositor, denomination, rightPair, salt, nonce, delivery, validUntilBlock}`.
PoolTyped poolTypedDepositPublic(PoolDomain d, Map fields) {
  final f = _named(fields, const [
    'depositor',
    'denomination',
    'rightPair',
    'salt',
    'nonce',
    'delivery',
    'validUntilBlock',
  ]);
  final m = {
    ..._withChainUid(d, f, const ['depositor', 'denomination', 'rightPair', 'salt', 'nonce']),
    'deliveryHash': _hex(_deliveryHash(f['delivery'])),
    'validUntilBlock': f['validUntilBlock'],
  };
  return _pool(d, sigType: 'ZetherPoolDepositPublic', sig: m);
}

/// The withdraw's own fields with `chainUid` from the domain.
Map _wOf(PoolDomain d, Object? w, String ty) {
  final names = [for (final (_, n) in _fields(ty)) n]..remove('chainUid');
  return _withChainUid(d, _named(w, names), names);
}

/// §5.3, ZAP-0019: the withdraw's statement `ZetherPoolWithdrawCtx` and its `ctx` (unsigned: the proof is the authority),
/// `{w, delivery, link, linkOn}`, `w` the `ZetherPoolWithdraw` fields but `chainUid`.
PoolTyped poolTypedWithdraw(PoolDomain d, Map fields) {
  final f = _named(fields, const ['w', 'delivery', 'link', 'linkOn']);
  final m = {
    'w': _wOf(d, f['w'], 'ZetherPoolWithdraw'),
    'deliveryHash': _hex(_deliveryHash(f['delivery'])),
    'auditorLinkHash': _hex(_linkHash(f['link'], f['linkOn'])),
  };
  return _pool(d, stType: 'ZetherPoolWithdrawCtx', st: m);
}

/// §5.7, ZAP-0061: the hidden-amount withdraw's statement `ZetherPoolWithdrawHiddenCtx` and its `ctx`,
/// `{w, credit, delivery, link, linkOn}`, `w` the `ZetherPoolWithdrawHidden` fields but `chainUid`.
PoolTyped poolTypedWithdrawHidden(PoolDomain d, Map fields) {
  final f = _named(fields, const ['w', 'credit', 'delivery', 'link', 'linkOn']);
  final m = {
    'w': _wOf(d, f['w'], 'ZetherPoolWithdrawHidden'),
    'creditHash': _hex(_k(_abiWords('ZetherPoolCredit', f['credit']))),
    'deliveryHash': _hex(_deliveryHash(f['delivery'])),
    'auditorLinkHash': _hex(_linkHash(f['link'], f['linkOn'])),
  };
  return _pool(d, stType: 'ZetherPoolWithdrawHiddenCtx', st: m);
}

/// §5.4, ZAP-0022: the ragequit, `{label, leafIndex, amount, nullifier, validUntilBlock, proof}`: its statement
/// `ZetherPoolRagequitStatement` (and `ctx`) and the signed `ZetherPoolRagequit` over it and the proof's hash.
PoolTyped poolTypedRagequit(PoolDomain d, Map fields) {
  const names = ['label', 'leafIndex', 'amount', 'nullifier', 'validUntilBlock'];
  final f = _named(fields, [...names, 'proof']);
  final st = _withChainUid(d, f, names);
  final sig = {
    'statement': st,
    'proofHash': _hex(_k([_bytes(f['proof'])])),
  };
  return _pool(d, stType: 'ZetherPoolRagequitStatement', st: st, sigType: 'ZetherPoolRagequit', sig: sig);
}

/// §5.6, ZAP-0026: an ASP root, `{root, seq, validUntilBlock}`, signed by the pool's `aspUA`.
PoolTyped poolTypedAspRoot(PoolDomain d, Map fields) {
  const names = ['root', 'seq', 'validUntilBlock'];
  return _pool(d, sigType: 'ZetherPoolAspRoot', sig: _withChainUid(d, _named(fields, names), names));
}

/// CTR-GOV-0034, ZAP-0025: the router's `UAZetherPoolExclude` in the router's salted domain, every field by name; an
/// unbound `relayer` / `feeRecipient` (mode bit 0 / 1 clear) is zero in the signed message, as `MetaTxLib.canon`.
/// Purpose: the router's (`metatx`).
PoolTyped poolTypedExclude(Uint8List router, BigInt chainId, Uint8List chainUid, Map message) {
  final m = Map.of(_strict(message, 'UAZetherPoolExclude'));
  final mode = _uint(m['mode'], 32).toInt();
  if (mode & 1 == 0) m['relayer'] = '0x${'00' * 20}';
  if (mode & 2 == 0) m['feeRecipient'] = '0x${'00' * 20}';
  final sh = _hashStruct('UAZetherPoolExclude', m);
  final sep = _salted('SCaaS GovernanceRouter', _sized(_hex(router), 20), chainId, _sized(_hex(chainUid), 32));
  return PoolTyped._(
    signedType: 'UAZetherPoolExclude',
    signed: m,
    structHash: sh,
    signedDigest: _digest(sep, sh),
    purpose: purposeTag('metatx'),
  );
}

PoolTyped _portable(String ty, Map m, Uint8List purpose, {Map? record, PoolTyped? attested}) {
  final sh = _hashStruct(ty, m);
  return PoolTyped._(
    signedType: ty,
    signed: m,
    structHash: sh,
    signedDigest: _digest(portableDomainSeparator, sh),
    purpose: purpose,
    record: record,
    attested: attested,
  );
}

/// ZAP-0053's custody attestation `ZetherPoolCustody{msig, member, role, recordDigest}` in the portable domain: a
/// native member signs its typed digest, a UA member `uaMessage(kind, PURPOSE_ZETHER_POOL, digest)`.
PoolTyped poolTypedCustody(Uint8List msig, Uint8List member, int role, Uint8List recordDigest) => _portable(
  'ZetherPoolCustody',
  {'msig': _hex(msig), 'member': _hex(member), 'role': role, 'recordDigest': _hex(recordDigest)},
  purposeTag('zether-pool'),
);

/// Role 1's custody attestation: `recordDigest` the struct hash of `ZetherPoolCustodyDeposit` over [deposit]'s signed
/// digest (a builder's above; no digest taken from the caller) and [payee]'s five terms `{recipient, kemVersion,
/// kemPkHash, k, aK}`, all zero for a self-deposit (`null`). `UAArgument`: another struct than a deposit.
PoolTyped poolTypedCustodyDeposit(Uint8List msig, Uint8List member, PoolTyped deposit, Map? payee) {
  if (deposit.signedType != 'ZetherPoolDepositPublic' && deposit.signedType != 'ZetherPoolDepositHidden') {
    throw _arg('not a deposit');
  }
  final p = payee == null ? _noPayee : _named(payee, _payeeNames);
  final record = {'depositDigest': _hex(deposit.signedDigest!), ...p};
  final c = poolTypedCustody(msig, member, 1, _hashStruct('ZetherPoolCustodyDeposit', record));
  return _portable('ZetherPoolCustody', c.signed!, c.purpose!, record: record);
}

/// ZAP-0054: the payment KEM record `{ua, family, version, kemPk}` (`scheme = kemPk[0]`, `kemPkHash =
/// keccak256(kemPk)`), as `setPaymentKemKey` and a registration's entry sign it under `PURPOSE_PAYMENT_KEM`.
PoolTyped poolPaymentKemRecord(Map record) {
  final r = _named(record, const ['ua', 'family', 'version', 'kemPk']);
  final pk = _bytes(r['kemPk']);
  if (pk.isNotEmpty && pk[0] != 1) throw UAError('UAKemScheme', '${pk[0]}');
  if (pk.length != 1601) throw UAError('UAKemKeyLength', '${pk.length}');
  final why = kemAdmission(pk);
  if (why != null) throw UAError('UAKemCheck', why);
  final m = {
    'ua': r['ua'],
    'family': r['family'],
    'version': r['version'],
    'scheme': pk[0],
    'kemPkHash': _hex(_k([pk])),
  };
  return _portable('UAPaymentKemRecord', m, paymentKemPurpose);
}

/// ZAP-0054: a published payment request `{ua, family, chainUid, token, seq, kemVersion, kemPkHash, k, aK}`
/// (`kemPkHash` signed as given, zero included; `aK` 32 bytes for family 1, 64 for family 2).
PoolTyped poolPaymentRequestRecord(Map record) {
  final r = _named(record, [for (final (_, n) in _fields('UAPaymentRequestRecord')) n]);
  final len = switch (_uint(r['family'], 8).toInt()) {
    1 => 32,
    2 => 64,
    final f => throw UAError('UAPaymentKemFamily', '$f'),
  };
  if (_sized(r['token'], 20).every((x) => x == 0)) throw UAError('UAPaymentRequestToken');
  if (_bytes(r['aK']).length != len) throw UAError('UAPaymentRequestLength');
  return _portable('UAPaymentRequestRecord', Map.of(r), paymentKemPurpose);
}

// --- ZAP-0075: what is shown before each signature ---

/// A display check's answer: the digest to sign and no refusal, or a refusal and no digest.
typedef PoolShown = ({Uint8List? digest, String? refusal});

/// A display check's answer for a list (a registration's payment KEM entries): every digest, or a refusal and none.
typedef PoolShownList = ({List<Uint8List>? digests, String? refusal});

bool _same(Uint8List a, Uint8List b) => a.length == b.length && Iterable.generate(a.length).every((i) => a[i] == b[i]);

/// The shown named fields (decoded, nested ones included) are the struct's, every one.
bool _fieldsShown(PoolTyped t, Map s) => _same(_hashStruct(t.signedType!, s['fields']), t.structHash!);

bool _only(Map s, List<String> keys) => s.length == keys.length && keys.every(s.containsKey);

/// Role 1 shows the payee its record binds (the five terms, or `null`: "self"), each compared through the signed
/// `recordDigest`, never through the record alone; roles 2 and 3 the record's digest.
bool _custodyShown(PoolTyped t, Map s, String recordType, Map noPayee) {
  if (t.signed!['role'] != 1) return _only(s, const ['fields']) && _fieldsShown(t, s);
  final rec = t.record, p = s['payee'];
  if (rec == null) return false;
  final signed = _sized(t.signed!['recordDigest'], 32);
  Uint8List h(Map terms) => _hashStruct(recordType, {...rec, ...terms});
  final self = _same(h(noPayee), signed);
  return _only(s, const ['fields', 'payee']) &&
      _fieldsShown(t, s) &&
      (p == null) == self &&
      _same(h(p == null ? noPayee : _named(p, _payeeNames)), signed);
}

const _payeeNames = ['recipient', 'kemVersion', 'kemPkHash', 'k', 'aK'];
final _noPayee = {
  'recipient': '0x${'00' * 32}',
  'kemVersion': 0,
  'kemPkHash': '0x${'00' * 32}',
  'k': 0,
  'aK': '0x${'00' * 32}',
};

bool _check(String row, PoolTyped t, Map s) => switch (row) {
  'hiddenDeposit' => t.signedType == 'ZetherPoolDepositHidden' && _only(s, const ['fields']) && _fieldsShown(t, s),
  'publicDeposit' => t.signedType == 'ZetherPoolDepositPublic' && _only(s, const ['fields']) && _fieldsShown(t, s),
  'ragequit' => t.signedType == 'ZetherPoolRagequit' && _only(s, const ['fields']) && _fieldsShown(t, s),
  'aspRoot' =>
    t.signedType == 'ZetherPoolAspRoot' &&
        _only(s, const ['fields', 'token']) &&
        _fieldsShown(t, s) &&
        _same(_sized(s['token'], 20), t.token!),
  'exclusion' => t.signedType == 'UAZetherPoolExclude' && _only(s, const ['fields']) && _fieldsShown(t, s),
  'paymentKemVersion' => t.signedType == 'UAPaymentKemRecord' && _only(s, const ['fields']) && _fieldsShown(t, s),
  'groupPaymentKemVersion' =>
    t.signedType == 'UAPaymentKemRecord' &&
        _only(s, const ['fields', 'custodyTerms']) &&
        _fieldsShown(t, s) &&
        s['custodyTerms'] == true,
  'publishedRequest' =>
    t.signedType == 'UAPaymentRequestRecord' &&
        _only(s, const ['fields', 'zeroLimit']) &&
        _fieldsShown(t, s) &&
        s['zeroLimit'] == _sized(t.signed!['kemPkHash'], 32).every((x) => x == 0),
  'custody' => t.signedType == 'ZetherPoolCustody' && _custodyShown(t, s, 'ZetherPoolCustodyDeposit', _noPayee),
  _ => false,
};

/// ZAP-0075's display check for the row [row] of its table (`hiddenDeposit`, `publicDeposit`, `ragequit`, `aspRoot`,
/// `exclusion`, `paymentKemVersion`, `groupPaymentKemVersion`, `publishedRequest`, `custody`; a registration's entries:
/// [poolShownRegistration]): [shown] holds `fields`, the struct's named fields as shown (decoded, the nested statement
/// and transfer included), and the row's own terms: `token` (ASP root), `custodyTerms` (a group's KEM version, shown
/// `true`), `zeroLimit` (a published request, `true` exactly when its `kemPkHash` is zero), `payee` (custody role 1).
/// Every shown term equal to the struct's: the digest to sign; any term differing, missing or extra: `UAArgument` and
/// no digest. The view key export's row is no struct's (ua-dart-frb's).
PoolShown poolShown(String row, PoolTyped t, Object? shown) => _shown(shown, (s) => _check(row, t, s), t);

PoolShown _shown(Object? shown, bool Function(Map) check, PoolTyped t) {
  bool ok;
  try {
    ok = shown is Map && check(shown);
  } on UAError {
    ok = false;
  }
  return ok ? (digest: t.signedDigest, refusal: null) : (digest: null, refusal: 'UAArgument');
}

/// ZAP-0075's registration row: per family on, the entry's terms shown, entry for entry (one list, one length).
PoolShownList poolShownRegistration(List<PoolTyped> records, List<Object?> shown) {
  final each = [
    for (var i = 0; i < records.length && i < shown.length; i++) poolShown('paymentKemVersion', records[i], shown[i]),
  ];
  final ok = records.length == shown.length && each.every((s) => s.refusal == null);
  return ok ? (digests: [for (final s in each) s.digest!], refusal: null) : (digests: null, refusal: 'UAArgument');
}
