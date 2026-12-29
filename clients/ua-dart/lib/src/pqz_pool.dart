// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The PQZ pool's builders, both digests and PQP-0114's display check in pure Dart (PQP-0115's Change of 2026-12-14; pqz-pool
// L3 Task 23b), apart from the Zether pool's: the structs of PQP-0109, step 1's `PqzAuth` and its relayed envelope,
// `UAPqzPoolExclude` and `PqzPoolCustody` (role 1 with `PqzPoolCustodyDeposit`), each from named fields, byte-equal to
// clientkeys' rows and to ua-rs's `facade::pqz_pool`. The two payment records are `poolPaymentKemRecord` and
// `poolPaymentRequestRecord` (family 2). A part of pool.dart for its EIP-712 encoder only: no secret, no signature, no proof,
// no reading call (ua-dart-frb's, Rust). Every `PqzPoolDigest` of a pool struct is held to the set's q (PQP-0008), as ua-rs
// holds it; the router's exclusion path is the router's struct and is not, there as here. Not here: the `PqzVerifyRequest`
// (PQP-0113) has no builder, ua-rs builds it. UNAUDITED.
part of 'pool.dart';

const _pqzEnvelope =
    'uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient';

/// PQP-0109's structs, the two router and relayer envelopes, `PqzAuth` and the custody record's.
const _pqzStructs = <String, String>{
  'PqzPoolDigest': 'uint256 w0,uint256 w1',
  'PqzPoolDelivery': 'uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo',
  'PqzOpening': 'bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed',
  'PqzTransferArgs':
      'uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 toUA,'
      'bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes u,bytes vTo,bytes vFrom,bytes vAuditor,bytes uFrom,'
      'bytes sealedMemo,PqzOpening openingTo,PqzOpening openingAuditor',
  'PqzAuth':
      'uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,'
      'bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,'
      'uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,'
      'bytes32 memoHash,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck',
  'UAPqzPoolDepositHidden':
      'bytes32 from,PqzTransferArgs args,PqzPoolDigest commitment,PqzPoolDelivery delivery,bytes proof,bytes accHint,'
      '$_pqzEnvelope',
  'PqzPoolPublicDeposit':
      'bytes32 chainUid,address token,bytes32 depositor,uint64 denomination,uint8 passed,PqzPoolDigest precommitment,'
      'bytes16 salt,PqzPoolDelivery delivery,uint256 batch,uint256 nonce,uint64 validUntilBlock',
  'PqzPoolRagequit':
      'bytes32 chainUid,address token,bytes32 depositor,uint64 depositNo,uint32 leafIndex,PqzPoolDigest nullifier,'
      'uint8 payout,uint64 amount,uint64 keyVersion,bytes16 salt,bytes32 openingsHash,uint64 validUntilBlock',
  'PqzPoolRagequitAuth': 'PqzPoolRagequit op,bytes32 proofHash',
  'PqzPoolAspRoot':
      'bytes32 chainUid,address token,PqzPoolDigest root,uint256 batch,uint256 nonce,uint64 validUntilBlock',
  'PqzPoolNoteIn': 'bytes32 chainUid,address token,uint64 depositNo,PqzPoolDigest leaf,uint64 validUntilBlock',
  'PqzPoolWithdraw':
      'bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,'
      'PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 amount,address relayer,'
      'uint64 fee,bytes32 feeRecipient,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,'
      'uint64 validUntilBlock',
  'PqzPoolWithdrawHidden':
      'bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,'
      'PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 recipientKeyVersion,address relayer,uint64 fee,'
      'bytes32 feeRecipient,bytes32 openingsHash,PqzPoolDelivery delivery,uint64 validUntilBlock',
  'PqzPoolWithdrawStepA':
      'bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,'
      'PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,PqzPoolDigest cw,bytes8 wMemo,'
      'address relayer,uint64 fee,bytes32 feeRecipient,uint64 feeB,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,'
      'uint64 feeL,uint64 validUntilBlock',
  'PqzPoolWithdrawStepB':
      'bytes32 chainUid,address token,PqzPoolDigest nullifier,uint64 recipientKeyVersion,bytes32 openingsHash,'
      'address relayer,bytes32 feeRecipient,uint64 validUntilBlock',
  'PqzPoolLinkOpen':
      'bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes32 linkHash,address relayer,bytes32 feeRecipient,'
      'uint64 validUntilBlock',
  // the taxed step B (PPX-0041)
  'PqzPoolPayWithTax':
      'bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes16 salt,bytes32 taxAccount,bytes32 feePayee,'
      'uint64 payeeKeyVersion,uint64 taxKeyVersion,uint64 feeKeyVersion,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,'
      'uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 openingsHash,'
      'address relayer,bytes32 feeRecipient,uint64 validUntilBlock',
  'PqzPoolCustody': 'bytes32 msig,bytes32 member,uint8 role,bytes32 recordDigest',
  'PqzPoolCustodyDeposit':
      'bytes32 depositDigest,bytes32 recipient,uint64 kemVersion,bytes32 kemPkHash,uint32 k,bytes aK',
  'UAPqzPoolExclude':
      'bytes32 from,address target,uint64 depositNo,bytes32 ref,PqzPoolDigest[] path,bytes32 chainUid,$_pqzEnvelope',
};

/// `keccak256("scaas.ua.purpose.pqz-pool.v1")`: the pool's own structs and its custody attestation.
final Uint8List pqzPoolPurpose = _k([_utf8('scaas.ua.purpose.pqz-pool.v1')]);

/// PQP-0020's tag, folded into step 1's `memoHash`.
final _pqzDepositTag = _k([_utf8('SCAAS-PQZ-POOL-DEPOSIT-V1')]);

/// The EIP-712 `encodeType` of a PQZ pool struct, its envelopes', `PqzAuth`'s or the custody record's; `UAArgument` for
/// another name.
String pqzPoolTypeString(String name) => _pqzStructs.containsKey(name) ? _encodeType(name) : throw _arg('struct');

/// Each pool set's q (pqz-core/params/sets/<set>/set.toml).
final _pqzQ = {
  'n2048-kmax1024': BigInt.from(4398046510889),
  'n2304-kmax4096': BigInt.from(61275424977257),
  'n2560-kmax16384': BigInt.from(1125899864532089),
};

/// The domain of a PQZ token of the pool set [set], whose q every digest of the token's structs is held to; `UAArgument` for a
/// set with no pool.
class PqzPoolDomain extends PoolDomain {
  final String set;
  final BigInt _q;
  PqzPoolDomain(super.contract, super.chainId, super.chainUid, this.set) : _q = _pqzQ[set] ?? (throw _arg('set'));
}

/// PQP-0008: every 64-bit lane of each `PqzPoolDigest` in the struct [ty] valued [v], a nested struct's too, below the set's q,
/// as the token's `canonical` holds them (`PoolNotCanonical`); else `UAArgument`.
void _canonical(PqzPoolDomain d, String ty, Object? v) {
  final m = _strict(v, ty);
  for (final (t, n) in _fields(ty)) {
    if (ty == 'PqzPoolDigest') {
      final w = _uint(m[n], 256), lane = BigInt.parse('ffffffffffffffff', radix: 16);
      if ([0, 64, 128, 192].any((s) => (w >> s) & lane >= d._q)) throw _arg('$n: a lane of q or more');
    } else if (_structs.containsKey(t)) {
      _canonical(d, t, m[n]);
    }
  }
}

/// A PQZ token's salted domain `("SCaaS PqzToken", "1", chainId, contract, chainUid)`.
Uint8List _pqzSep(PoolDomain d) => _salted('SCaaS PqzToken', d.contract, d.chainId, d.chainUid);

PoolTyped _pqzSigned(PqzPoolDomain d, String ty, Map m, Uint8List purpose) {
  _canonical(d, ty, m);
  final sh = _hashStruct(ty, m);
  return PoolTyped._(
    signedType: ty,
    signed: m,
    structHash: sh,
    signedDigest: _digest(_pqzSep(d), sh),
    purpose: purpose,
    token: d.contract,
  );
}

/// The struct [ty]'s fields with `chainUid` and `token` from the domain; every other field given by its name.
Map _pqzOf(PoolDomain d, String ty, Map fields) {
  final names = [for (final (_, n) in _fields(ty)) n]..removeWhere((n) => n == 'chainUid' || n == 'token');
  return {..._withChainUid(d, _named(fields, names), names), 'token': _hex(d.contract)};
}

/// An unbound `relayer` / `feeRecipient` (mode bit 0 / 1 clear) zeroed, as `MetaTxLib.canon`.
Map _canon(Map message) {
  final m = Map.of(message), mode = _uint(m['mode'], 32).toInt();
  if (mode & 1 == 0) m['relayer'] = '0x${'00' * 20}';
  if (mode & 2 == 0) m['feeRecipient'] = '0x${'00' * 20}';
  return m;
}

/// `ctx` of an unsigned struct (`PqzPoolNoteIn`, `PqzPoolWithdraw`, `PqzPoolWithdrawHidden`, `PqzPoolWithdrawStepA`,
/// `PqzPoolWithdrawStepB`, `PqzPoolPayWithTax`, `PqzPoolLinkOpen`, and `PqzPoolRagequit`, the proof's half of a ragequit):
/// its struct hash, which its proof binds; [fields] all but `chainUid` and `token`. `openingsHash` and `linkHash` are fields
/// of the struct, which the token recomputes. `UAArgument` for another struct.
Uint8List pqzPoolCtx(PqzPoolDomain d, String struct, Map fields) {
  if (!const {
    'PqzPoolNoteIn',
    'PqzPoolWithdraw',
    'PqzPoolWithdrawHidden',
    'PqzPoolWithdrawStepA',
    'PqzPoolWithdrawStepB',
    'PqzPoolPayWithTax',
    'PqzPoolLinkOpen',
    'PqzPoolRagequit',
  }.contains(struct)) {
    throw _arg('struct');
  }
  final m = _pqzOf(d, struct, fields);
  _canonical(d, struct, m);
  return _hashStruct(struct, m);
}

/// PQP-0020: step 1's `memoHash`, op 1's own folded with the note's commitment and the delivery's bytes.
Uint8List _pqzFold(Object? opMemoHash, Object? commitment, Object? delivery) => _k([
  _sized(opMemoHash, 32),
  _pqzDepositTag,
  ..._abiWords('PqzPoolDigest', commitment),
  _k(_deliveryAbi(delivery, 'PqzPoolDelivery')),
]);

const _pqzNoAuditor = {'auditorUA', 'auditorKeyVersion', 'auditorCheck'};

/// Step 1 of a hidden deposit: op 1's `PqzAuth` to the pool, `{auth, opMemoHash, commitment, delivery}`; `auth` its fields but
/// `op` (1), the domain's `chainId`, `token` and `chainUid`, `memoHash`, built here ([_pqzFold]), and the three words of the
/// named auditor, zero: a pool deposit names none (ABS-0009).
PoolTyped pqzPoolTypedStep1(PqzPoolDomain d, Map fields) {
  const own = {'op', 'chainId', 'token', 'chainUid', 'memoHash', ..._pqzNoAuditor};
  final f = _named(fields, const ['auth', 'opMemoHash', 'commitment', 'delivery']);
  _canonical(d, 'PqzPoolDigest', f['commitment']);
  final auth = _named(f['auth'], _fields('PqzAuth').map((x) => x.$2).where((n) => !own.contains(n)));
  final m = {
    ...auth,
    'op': 1,
    for (final n in _pqzNoAuditor) n: n == 'auditorUA' ? _zero32 : 0,
    'chainId': '${d.chainId}',
    'token': _hex(d.contract),
    'chainUid': _hex(d.chainUid),
    'memoHash': _hex(_pqzFold(f['opMemoHash'], f['commitment'], f['delivery'])),
  };
  return _pqzSigned(d, 'PqzAuth', m, purposeTag('zether-auth'));
}

/// Step 1's relayed envelope `UAPqzPoolDepositHidden`, every field by name ([_canon]'s zeroes); purpose `metatx`.
PoolTyped pqzPoolTypedEnvelope(PqzPoolDomain d, Map message) =>
    _pqzSigned(d, 'UAPqzPoolDepositHidden', _canon(_strict(message, 'UAPqzPoolDepositHidden')), purposeTag('metatx'));

/// The public deposit `PqzPoolPublicDeposit`, its fields but `chainUid` and `token`.
PoolTyped pqzPoolTypedPublicDeposit(PqzPoolDomain d, Map fields) =>
    _pqzSigned(d, 'PqzPoolPublicDeposit', _pqzOf(d, 'PqzPoolPublicDeposit', fields), pqzPoolPurpose);

/// The ragequit `PqzPoolRagequitAuth`, `{op, proof}`: `op` the `PqzPoolRagequit` fields but `chainUid` and `token`, the
/// proof's hash built from its bytes (none: `UAArgument`).
PoolTyped pqzPoolTypedRagequit(PqzPoolDomain d, Map fields) {
  final f = _named(fields, const ['op', 'proof']), op = f['op'], proof = _bytes(f['proof']);
  if (op is! Map || proof.isEmpty) throw _arg('op, proof');
  final m = {
    'op': _pqzOf(d, 'PqzPoolRagequit', op),
    'proofHash': _hex(_k([proof])),
  };
  return _pqzSigned(d, 'PqzPoolRagequitAuth', m, pqzPoolPurpose);
}

/// An ASP root `PqzPoolAspRoot`, `{root, batch, nonce, validUntilBlock}`, signed by the pool's `aspUA`.
PoolTyped pqzPoolTypedAspRoot(PqzPoolDomain d, Map fields) =>
    _pqzSigned(d, 'PqzPoolAspRoot', _pqzOf(d, 'PqzPoolAspRoot', fields), pqzPoolPurpose);

/// CTR-GOV-0034: the router's `UAPqzPoolExclude` in the router's salted domain, every field by name ([_canon]'s zeroes);
/// purpose `metatx`.
PoolTyped pqzPoolTypedExclude(Uint8List router, BigInt chainId, Uint8List chainUid, Map message) {
  final m = _canon(_strict(message, 'UAPqzPoolExclude')), sh = _hashStruct('UAPqzPoolExclude', m);
  final sep = _salted('SCaaS GovernanceRouter', _sized(_hex(router), 20), chainId, _sized(_hex(chainUid), 32));
  return PoolTyped._(
    signedType: 'UAPqzPoolExclude',
    signed: m,
    structHash: sh,
    signedDigest: _digest(sep, sh),
    purpose: purposeTag('metatx'),
  );
}

/// PQP-0112's custody attestation `PqzPoolCustody{msig, member, role, recordDigest}` in the portable domain, for roles 2 and
/// 3: over [record], the payment KEM record or the published request built above, never a digest from the caller.
/// `UAArgument` for another record, one of another UA than [msig] or of another family than 2 (as ua-rs's `kem_record` and
/// `request_record`).
PoolTyped pqzPoolTypedCustody(Uint8List msig, Uint8List member, PoolTyped record) {
  final role = switch (record.signedType) {
    'UAPaymentKemRecord' => 2,
    'UAPaymentRequestRecord' => 3,
    _ => throw _arg('not a payment record'),
  };
  final r = record.signed!;
  if (!_same(_sized(r['ua'], 32), msig) || _uint(r['family'], 8) != BigInt.two) {
    throw _arg('a record of another UA or family');
  }
  return _pqzCustody(msig, member, role, record.signedDigest!, record);
}

PoolTyped _pqzCustody(
  Uint8List msig,
  Uint8List member,
  int role,
  Uint8List recordDigest,
  PoolTyped attested, {
  Map? record,
}) => _portable(
  'PqzPoolCustody',
  {'msig': _hex(msig), 'member': _hex(member), 'role': role, 'recordDigest': _hex(recordDigest)},
  pqzPoolPurpose,
  record: record,
  attested: attested,
);

const _pqzNoPayee = {'recipient': _zero32, 'kemVersion': 0, 'kemPkHash': _zero32, 'k': 0, 'aK': '0x'};
const _zero32 = '0x0000000000000000000000000000000000000000000000000000000000000000';

/// Role 1's custody attestation: `recordDigest` the struct hash of `PqzPoolCustodyDeposit` over [deposit]'s signed digest
/// (step 1's `PqzAuth` or the public deposit, built above) and [payee]'s five terms `{recipient, kemVersion, kemPkHash, k,
/// aK}` (`aK` 64 bytes), or `null` for a self-deposit. `UAArgument` for another struct than a deposit.
PoolTyped pqzPoolTypedCustodyDeposit(Uint8List msig, Uint8List member, PoolTyped deposit, Map? payee) {
  if (deposit.signedType != 'PqzPoolPublicDeposit' && deposit.signedType != 'PqzAuth') throw _arg('not a deposit');
  final p = payee == null ? _pqzNoPayee : _named(payee, _payeeNames);
  if (payee != null) _sized(p['aK'], 64);
  final record = {'depositDigest': _hex(deposit.signedDigest!), ...p};
  return _pqzCustody(msig, member, 1, _hashStruct('PqzPoolCustodyDeposit', record), deposit, record: record);
}

/// PQP-0114's custody row: the attestation's fields and, for role 1, its payee ([_custodyShown]), and `record`, the decoded
/// named fields of the struct it is over (the deposit's, the KEM version's or the request's), as ua-rs's `custodyDecode`.
bool _pqzCustodyShown(PoolTyped t, Map s) {
  final record = s['record'], attested = t.attested;
  return s.containsKey('record') &&
      attested != null &&
      _fieldsShown(attested, {'fields': record}) &&
      _custodyShown(t, {...s}..remove('record'), 'PqzPoolCustodyDeposit', _pqzNoPayee);
}

// --- PQP-0114: what is shown before each signature ---

/// PQP-0114's display check for the row [row] of its table: `hiddenDeposit` (step 1's `PqzAuth`), `hiddenDepositEnvelope`,
/// `publicDeposit`, `ragequit`, `aspRoot`, `exclusion`, `custody` (with `record`, and role 1 with `payee`), and the payment records'
/// `paymentKemVersion`, `groupPaymentKemVersion` and `publishedRequest`, as [poolShown]'s (a registration's entries:
/// [poolShownRegistration]). Every shown term equal to the struct's: the digest to sign; any term differing, missing or
/// extra: `UAArgument` and no digest. The verifier request's and the view key export's rows are ua-dart-frb's.
PoolShown pqzPoolShown(String row, PoolTyped t, Object? shown) => _shown(shown, (s) {
  const structs = {
    'hiddenDeposit': 'PqzAuth',
    'hiddenDepositEnvelope': 'UAPqzPoolDepositHidden',
    'publicDeposit': 'PqzPoolPublicDeposit',
    'ragequit': 'PqzPoolRagequitAuth',
    'aspRoot': 'PqzPoolAspRoot',
    'exclusion': 'UAPqzPoolExclude',
  };
  return switch (row) {
    'custody' => t.signedType == 'PqzPoolCustody' && _pqzCustodyShown(t, s),
    'paymentKemVersion' || 'groupPaymentKemVersion' || 'publishedRequest' => _check(row, t, s),
    _ => t.signedType == structs[row] && _only(s, const ['fields']) && _fieldsShown(t, s),
  };
}, t);
