// SPDX-License-Identifier: LicenseRef-SCaaS-Community-1.0
import 'dart:convert';
import 'dart:typed_data';

import 'keccak.dart';
import 'keydata.dart';
import 'table.dart';

const domainType = 'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)';
const uaAuthType = 'UAAuth(bytes32 ua,bytes32 purpose,bytes32 digest)';
const registryName = 'SCaaS UARegistry';

Uint8List _utf8(String s) => Uint8List.fromList(utf8.encode(s));
Uint8List _k(List<Uint8List> p) => keccak256(p);

final Uint8List msgTag = _k([_utf8('scaas.ua.msg.v1')]);

Kind _derived(int kind) {
  for (final s in schemes) {
    if (s.number == kind) throw UAError('UAKindNotDerived', s.name);
  }
  final k = kindInfo(kind);
  if (k.native) throw UAError('UAKindNotDerived', k.name);
  return k;
}

// tag / keyHash / message accept a kind or a scheme; id derivation and key-data validation accept kinds only
Kind _tagged(int kind) {
  for (final s in schemes) {
    if (s.number == kind) return s;
  }
  return _derived(kind);
}

String kindTagString(int kind) => 'scaas.ua.${_tagged(kind).name}.v1';
Uint8List tag(int kind) => _k([_utf8(kindTagString(kind))]);

/// Throws ArgumentError for a group outside the table (a programming error; the table is closed).
String groupTagString(String group) {
  if (!groups.contains(group)) throw ArgumentError('unknown keyHash group $group');
  return 'scaas.ua.group.$group.v1';
}

Uint8List groupTag(String group) => _k([_utf8(groupTagString(group))]);

/// The tag of a purpose version: every purpose is v1, `pop` is also v2 (UA-8: the portable PoP).
Uint8List purposeTag(String purpose, [int version = 1]) {
  if (!purposes.contains(purpose) || !(version == 1 || (purpose == 'pop' && version == 2))) {
    throw UAError('UAPurposeUnknown', purpose);
  }
  return _k([_utf8('scaas.ua.purpose.$purpose.v$version')]);
}

/// PURPOSE_POP_V2: the portable proof of possession (UA-8 P1).
final Uint8List popV2Tag = purposeTag('pop', 2);

/// `kemPk[0]` of the one enabled KEM scheme (CTR-UA-0032); 2 (ML-KEM-1024 + HQC + X25519, after FIPS 207) is reserved (`UAKemScheme`).
const kemSchemeMlkem1024X25519 = 1;

/// `0x01 ‖` ML-KEM-1024 ek ‖ X25519 pk (X-Wing order): the only KEM key the registry stores (UA-8 P7).
const kemPkLength = 1601;

Uint8List _sized(Uint8List b, int n, String what) {
  if (b.length != n) throw ArgumentError('$what must be $n bytes');
  return b;
}

String _hex(Uint8List b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

/// Why a registration of [kind] does not belong on a registry ([registrationTargetOk]): [code] `UAVerifyOnly` (register at
/// [kindHome]) or `UAKindNotOnLine` ([kindHome] zero: no generation of the line enables the kind).
class TargetError extends UAError {
  final int kind;
  final Uint8List kindHome;
  TargetError(String code, this.kind, this.kindHome)
    : super(code, 'kind 0x${kind.toRadixString(16).padLeft(4, '0')} kindHome 0x${_hex(kindHome)}');
}

/// CTR-UA-0065 (spec 2026-11-19-registry-verify-only-kinds §12 "Clients"): a registration of [kind] is sent to
/// [registry] only where [kindHome] (the registry's `kindHome(kind)`, read by the caller: no RPC here) equals it. Addresses:
/// Uint8List or hex String in any case, 20 bytes. Throws [TargetError].
void registrationTargetOk(int kind, Object? registry, Object? kindHome) {
  final reg = _sized(keyBytes(registry), 20, 'registry');
  final home = Uint8List.fromList(_sized(keyBytes(kindHome), 20, 'kindHome'));
  if (home.every((b) => b == 0)) throw TargetError('UAKindNotOnLine', kind, home);
  for (var i = 0; i < 20; i++) {
    if (home[i] != reg[i]) throw TargetError('UAVerifyOnly', kind, home);
  }
}

/// keccak256(TAG(kind) ‖ keyData); no validation (see [deriveUA]). [keyData]: Uint8List or hex String.
Uint8List uaOf(int kind, Object? keyData) => _k([tag(_derived(kind).number), keyBytes(keyData)]);

bool inNativeSpace(Uint8List id) {
  _sized(id, 32, 'id');
  for (var i = 0; i < 12; i++) {
    if (id[i] != 0) return false;
  }
  return true;
}

/// Validate, derive, refuse an id whose top 96 bits are zero (CTR-UA-0003).
Uint8List deriveUA(int kind, Object? keyData, {bool hederaNative = false}) {
  validateKeyData(kind, keyData, hederaNative: hederaNative);
  final ua = uaOf(kind, keyData);
  if (inNativeSpace(ua)) throw UAError('UAIdInNativeSpace', _hex(ua));
  return ua;
}

/// A native id left-padded to 32 bytes. [raw]: Uint8List or hex String.
Uint8List nativeId(int kind, Object? raw) {
  final k = kindInfo(kind);
  if (!k.native) throw UAError('UAKindNotNative', k.name);
  final r = keyBytes(raw);
  if (!k.lengths.contains(r.length)) throw UAError('UAKeyData', 'length');
  final id = Uint8List(32);
  id.setRange(32 - r.length, 32, r);
  if (kind == 0x0019) {
    // icp-principal (NET-ICP-0005): u8 n ‖ 0x00 × (31 − n) ‖ principal; the anonymous principal refused
    if (r.length == 1 && r[0] == 0x04) throw UAError('UAKeyData', 'anonymous principal');
    id[0] = r.length;
  }
  return id;
}

/// keccak256(GROUP(g) ‖ canonical pubkey), null for structures. Call on validated key data.
Uint8List? keyHashOf(int kind, Object? keyData) {
  final k = _tagged(kind);
  final g = k.group;
  if (g == null) return null;
  final d = keyBytes(keyData);
  final (lo, hi) = switch (kind) {
    0x0100 || 0x0101 || 0x0108 => (0, 32),
    0x0110 || 0x0111 => (1, 33),
    0x0112 || 0x0113 => (0, 64),
    _ => (0, d.length),
  };
  if (d.length < hi) throw UAError('UAKeyData', 'length');
  return _k([groupTag(g), Uint8List.sublistView(d, lo, hi)]);
}

Uint8List uaMessage(int kind, Uint8List purpose, Uint8List digest) =>
    _k([msgTag, tag(kind), _sized(purpose, 32, 'purposeTag'), _sized(digest, 32, 'digest')]);

BigInt _id(int v) {
  if (v < 0) throw ArgumentError('chainId must be non-negative');
  return BigInt.from(v);
}

/// [chainId] is a Dart int: exact up to 2^63-1 on the VM, up to 2^53 when compiled to JS.
Uint8List chainKeyHash(int chainId) => _k([_utf8('evm:${_id(chainId)}')]);

Uint8List _word(int v) {
  var x = _id(v);
  final w = Uint8List(32);
  for (var i = 31; i >= 24; i--) {
    w[i] = (x & BigInt.from(0xff)).toInt();
    x >>= 8;
  }
  return w;
}

Uint8List _addressWord(Uint8List a) {
  final w = Uint8List(32);
  w.setRange(12, 32, _sized(a, 20, 'registry'));
  return w;
}

bool _isZero(Uint8List b) => b.every((x) => x == 0);
bool _same(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

String _kindHex(int kind) => '0x${kind.toRadixString(16).padLeft(4, '0')}';

/// The portable EIP-712 domain (typed-signing TS-D1): name and version only, no chainId / verifyingContract / salt (the
/// records register a UA on every chain, CTR-UA-0007).
const portableDomainType = 'EIP712Domain(string name,string version)';
const portableDomainName = 'SCaaS UA Portable';
const portableDomainVersion = '1';

/// `DS_P = keccak256(keccak256(type) ‖ keccak256(name) ‖ keccak256(version))`.
final Uint8List portableDomainSeparator = _k([
  for (final x in [portableDomainType, portableDomainName, portableDomainVersion]) _k([_utf8(x)]),
]);

const _kemType = 'UAKemRecord(bytes32 ua,uint64 version,uint8 scheme,bytes32 kemPkHash)';
const _recordType = 'UAPortableRecord(bytes32 ua,uint16 kind,bytes32 pqzKeyHash,UAKemRecord kem)';
const _pqzKeyType = 'UAPqzKey(bytes32 ua,bytes32 pqzKeyHash)';
const _pqzKeyVersionType = 'UAPqzKeyVersion(bytes32 ua,uint64 version,bytes32 pqzKeyHash)';

/// The EIP-712 `encodeType` of each portable struct (primary, then the referenced types sorted by name).
const portableTypes = {
  'UAKemRecord': _kemType,
  'UAPortableRecord': _recordType + _kemType,
  'UARegistration': 'UARegistration(UAPortableRecord record,bytes32 pqzPopHash)' + _kemType + _recordType,
  'UAPqzKey': _pqzKeyType,
  'UAPqzKeyRecord': 'UAPqzKeyRecord(UAPqzKey key,bytes32 pqzPopHash)' + _pqzKeyType,
  'UAPqzKeyVersion': _pqzKeyVersionType,
  'UAPqzKeyVersionRecord': 'UAPqzKeyVersionRecord(UAPqzKeyVersion key,bytes32 pqzPopHash)' + _pqzKeyVersionType,
  'UAMembership': 'UAMembership(bytes32 ua,bytes32 member)',
  // CTR-UA-0044 (TODO 3ze): an msig's structure update on one registry
  'UAMsigUpdate':
      'UAMsigUpdate(bytes32 ua,bytes32 chainUid,address registry,uint64 version,uint16 threshold,UAMsigMember[] members,'
      'uint256 enabled,uint64 validUntilBlock)UAMsigMember(uint16 kind,bytes32 id,uint16 weight)',
  'UAMsigMember': 'UAMsigMember(uint16 kind,bytes32 id,uint16 weight)',
};

Uint8List portableTypehash(String name) =>
    _k([_utf8(portableTypes[name] ?? (throw ArgumentError('not a portable struct: $name')))]);

/// `keccak256(typehash(name) ‖ words)`: every portable field is a 32-byte word or a nested struct hash.
Uint8List hashStruct(String name, List<Uint8List> words) =>
    _k([portableTypehash(name), for (final w in words) _sized(w, 32, 'word')]);

/// `keccak256(0x1901 ‖ DS_P ‖ structHash)`: what `eth_signTypedData_v4` returns for a portable record.
Uint8List _typed(Uint8List structHash) => _k([
  Uint8List.fromList([0x19, 0x01]),
  portableDomainSeparator,
  structHash,
]);

final _two64 = BigInt.one << 64;

final _p25519 = (BigInt.one << 255) - BigInt.from(19);

/// The canonical X25519 values of small order: 0, 1, the two of order 8, p - 1.
final _x25519SmallOrder = [
  BigInt.zero,
  BigInt.one,
  BigInt.parse('325606250916557431795983626356110631294008115727848805560023387167927233504'),
  BigInt.parse('39382357235489614581723060781553021112529911719440698176882885853963445705823'),
  _p25519 - BigInt.one,
];

/// The public admission check of a scheme-1 `kemPk` (CTR-UA-0079), as the contracts, clientkeys and ua-rs: scheme byte 1,
/// 1,601 B, every 12-bit coefficient of `ek` below 3,329 (FIPS 203 §7.2), `pk_X` canonical (bit 255 clear, below p) and of none
/// of the five small orders. Null when admitted, else the reason. A rule on bytes only.
String? kemAdmission(Uint8List kemPk) {
  if (kemPk.isEmpty || kemPk[0] != kemSchemeMlkem1024X25519) return 'wrong scheme byte';
  if (kemPk.length != kemPkLength) return 'wrong length';
  for (var i = 1; i < 1537; i += 3) {
    if ((kemPk[i] | (kemPk[i + 1] & 15) << 8) >= 3329 || (kemPk[i + 1] >> 4 | kemPk[i + 2] << 4) >= 3329)
      return 'modulus check';
  }
  if (kemPk[1600] & 0x80 != 0) return 'pkX bit 255';
  var x = BigInt.zero;
  for (var i = 1600; i >= 1569; i--) {
    x = (x << 8) | BigInt.from(kemPk[i]);
  }
  if (x >= _p25519) return 'pkX not below p';
  return _x25519SmallOrder.contains(x) ? 'pkX small order' : null;
}

/// `hashStruct(UAKemRecord{ua, version, scheme = kemPk[0], kemPkHash = keccak256(kemPk)})`: version 0 … 2^64 − 1 (a [BigInt]:
/// a Dart int cannot hold it on the VM or in JS; version 0 = the key given at `register`, owner 2026-10-31), `kemPk` = scheme
/// byte ‖ key (`UAKemScheme` for an id other than 1, 0 included; `UAKemCheck` for a key [kemAdmission] refuses). No key (version 0, no key) is the zero record
/// `UAKemRecord{ua, 0, 0, 0}` (TS-D2: a present record has scheme ≠ 0): the `kem` word of a `UAPortableRecord`.
Uint8List kemRecordHash(Uint8List ua, BigInt version, Uint8List kemPk) {
  if (version == BigInt.zero && kemPk.isEmpty)
    return hashStruct('UAKemRecord', [ua, Uint8List(32), Uint8List(32), Uint8List(32)]);
  if (version < BigInt.zero || version >= _two64) throw UAError('UAKemVersion', '$version');
  if (kemPk.isNotEmpty && kemPk[0] != kemSchemeMlkem1024X25519) throw UAError('UAKemScheme', '${kemPk[0]}');
  if (kemPk.length != kemPkLength) throw UAError('UAKemKeyLength', '${kemPk.length}');
  final why = kemAdmission(kemPk);
  if (why != null) throw UAError('UAKemCheck', why);
  final v = Uint8List(32);
  var x = version;
  for (var i = 31; i >= 24; i--) {
    v[i] = (x & BigInt.from(0xff)).toInt();
    x >>= 8;
  }
  return hashStruct('UAKemRecord', [
    ua,
    v,
    _word(kemPk[0]),
    _k([kemPk]),
  ]);
}

/// The typed `UAKemRecord` digest `setKemKey` signs (versions ≥ 1: version 0 is the `register` key, `UAKemVersion` here).
Uint8List kemRecordDigest(Uint8List ua, BigInt version, Uint8List kemPk) {
  if (version == BigInt.zero) throw UAError('UAKemVersion', '0');
  return _typed(kemRecordHash(ua, version, kemPk));
}

/// `hashStruct(UAPortableRecord{ua, kind, pqzKeyHash, kem})`; [kemRecordHash] = [kemRecordHash] (the zero record's when none).
Uint8List portableRecordHash(Uint8List ua, int kind, Uint8List pqzKeyHash, Uint8List kemRecordHash) =>
    hashStruct('UAPortableRecord', [ua, _word(kind), pqzKeyHash, kemRecordHash]);

/// The typed `UAPortableRecord`: what `R_REG` proves over at `register` / the first `storePqzPop`.
Uint8List portableRecordDigest(Uint8List ua, int kind, Uint8List pqzKeyHash, Uint8List kemRecordHash) =>
    _typed(portableRecordHash(ua, kind, pqzKeyHash, kemRecordHash));

/// The typed `UARegistration{record, pqzPopHash}`: what the signer's `pop` signs under `uaMessage(kind, POP_V2, ·)` (and a
/// native msig member signs itself, TS-D4).
Uint8List registrationDigest(
  Uint8List ua,
  int kind,
  Uint8List pqzKeyHash,
  Uint8List kemRecordHash,
  Uint8List pqzPopHash,
) => _typed(hashStruct('UARegistration', [portableRecordHash(ua, kind, pqzKeyHash, kemRecordHash), pqzPopHash]));

/// What the UA signs for a KEM record: `uaMessage(kind, PURPOSE_KEM, kemRecordDigest)`; a KEM holder only (UAKemHolder).
Uint8List kemRecordMessage(int kind, Uint8List ua, BigInt version, Uint8List kemPk) {
  if (!isKemHolder(kind)) throw UAError('UAKemHolder', '${_kindHex(kind)} may not hold a KEM key');
  return uaMessage(kind, purposeTag('kem'), kemRecordDigest(ua, version, kemPk));
}

/// The register KEM key's record: always version 0 (owner 2026-10-31); `null` / empty = the zero record.
Uint8List _kemHash(Uint8List ua, Uint8List? kemPk) => kemRecordHash(ua, BigInt.zero, kemPk ?? Uint8List(0));

/// A KEM key holder (CTR-UA-0032, T66a): a single PQ kind only; an `msig` holds no KEM key (UAKemHolder, as the registry).
bool isKemHolder(int kind) => isPqzHolder(kind);

/// A PQZ key holder: a single-key PQ kind, or an `msig` whose key data is PQ-eligible (malformed key data is UAKeyData).
bool _holds(int kind, Uint8List keyData, Uint8List? Function(Uint8List id)? inner) {
  if (isPqzHolder(kind)) return true;
  return kind == 0x0120 && keyData.isNotEmpty && msigPqzEligible(keyData, inner);
}

/// `keyHashOf(0x0142, pqzKey)`; a key of no parameter set's length is UAKeyData.
Uint8List _pqzKeyHashOf(Object? pqzKey) {
  final k = keyBytes(pqzKey);
  if (!pqzKeyLengths.contains(k.length)) throw UAError('UAKeyData', 'PQZ key length');
  return keyHashOf(0x0142, k)!;
}

/// The proof hash from the proof bytes and / or the hash (absent = zeros; an empty or all-zero hash is absent); both given and
/// different is UAPqzPopHash, and so is `keccak256("")` (an empty proof is no proof).
Uint8List _proofHashOf(Uint8List? pqzPop, Uint8List? pqzPopHash) {
  final proof = pqzPop != null && pqzPop.isNotEmpty ? _k([pqzPop]) : null;
  if (pqzPopHash != null && pqzPopHash.isNotEmpty && pqzPopHash.length != 32) {
    throw UAError('UAPqzPopHash', 'hash must be 32 bytes');
  }
  final given = pqzPopHash != null && pqzPopHash.isNotEmpty && !_isZero(pqzPopHash) ? pqzPopHash : null;
  if (proof != null && given != null && !_same(proof, given)) throw UAError('UAPqzPopHash', 'proof and hash differ');
  final h = proof ?? given ?? Uint8List(32);
  if (_same(h, _k([Uint8List(0)]))) throw UAError('UAPqzPopHash', 'empty proof');
  return h;
}

/// The portable PoP of a registration (UA-8 P1, P2; typed-signing TS-D3), as [holderPopMessage] returns it. `kemRecordHash`
/// is hashStruct(UAKemRecord) (the zero record's when none), `portableRecordDigest` / `registrationDigest` the typed records.
/// `message` is `uaMessage(kind, POP_V2, registrationDigest)`: what the signer's `pop` signs (every kind). `memberDigest`
/// (msig only, else null) is `memberDigest(ua, message)`, what each derived member signs under `member`; a native member signs
/// `registrationDigest` itself (eth_signTypedData_v4, TS-D4).
typedef HolderPop = ({
  Uint8List pqzKeyHash,
  Uint8List pqzPopHash,
  Uint8List kemRecordHash,
  Uint8List portableRecordDigest,
  Uint8List registrationDigest,
  Uint8List message,
  Uint8List? memberDigest,
});

/// The portable PoP message of a registration. Attributes: [pqzKey] with its proof [pqzPop] (or only its hash [pqzPopHash]; a
/// relayer may hold only that) and the initial KEM key [kemPk] (its record is always version 0, owner 2026-10-31); null /
/// empty = absent. Only
/// holders may carry them (UAPqzHolder: an `msig` needs [keyData] to show it is PQ-eligible; UAKemHolder: a single PQ kind only,
/// never an `msig`); a PQZ key always
/// comes with its proof hash and only with it (UAPqzPopHash).
HolderPop holderPopMessage(
  int kind,
  Uint8List ua, {
  Uint8List? keyData,
  Object? pqzKey,
  Uint8List? pqzPop,
  Uint8List? pqzPopHash,
  Uint8List? kemPk,
  Uint8List? Function(Uint8List id)? inner,
}) {
  final hasKey = pqzKey != null && keyBytes(pqzKey).isNotEmpty;
  final hasKem = kemPk != null && kemPk.isNotEmpty;
  if (hasKey && !_holds(kind, keyData ?? Uint8List(0), inner))
    throw UAError('UAPqzHolder', '${_kindHex(kind)} may not hold a PQZ key');
  if (hasKem && !isKemHolder(kind)) throw UAError('UAKemHolder', '${_kindHex(kind)} may not hold a KEM key');
  final popHash = _proofHashOf(pqzPop, pqzPopHash);
  if (hasKey != !_isZero(popHash))
    throw UAError('UAPqzPopHash', 'a PQZ key comes with its proof hash and only with it');
  final kh = hasKey ? _pqzKeyHashOf(pqzKey) : Uint8List(32);
  final kr = _kemHash(ua, kemPk);
  final reg = registrationDigest(ua, kind, kh, kr, popHash);
  final msg = uaMessage(kind, popV2Tag, reg);
  return (
    pqzKeyHash: kh,
    pqzPopHash: popHash,
    kemRecordHash: kr,
    portableRecordDigest: portableRecordDigest(ua, kind, kh, kr),
    registrationDigest: reg,
    message: msg,
    memberDigest: kind == 0x0120 ? memberDigest(ua, msg) : null,
  );
}

/// The message `R_REG` proves over: `uaMessage(0x0142, POP_V2, portableRecordDigest(ua, kind, keyHash(0x0142, pqzKey),
/// kemRecordHash))`, [kind] the registering kind (TS-D3); [kemPk] the register KEM key (version 0), null / empty = none.
Uint8List pqzRegMessage(int kind, Uint8List ua, Object? pqzKey, [Uint8List? kemPk]) {
  final kr = _kemHash(ua, kemPk); // the KEM record first, as ua-rs and the JS
  return uaMessage(0x0142, popV2Tag, portableRecordDigest(ua, kind, _pqzKeyHashOf(pqzKey), kr));
}

/// The typed `UAPqzKey{ua, pqzKeyHash}`: what a later PQZ key's `R_REG` proves over (no proof hash: no cycle).
Uint8List pqzKeyDigest(Uint8List ua, Uint8List pqzKeyHash) => _typed(hashStruct('UAPqzKey', [ua, pqzKeyHash]));

/// The typed `UAPqzKeyRecord{UAPqzKey{ua, pqzKeyHash}, pqzPopHash}`: what `setPqzKey`'s signature signs under
/// `uaMessage(kind, PURPOSE_PQZ_KEY, ·)` (and a native msig member signs itself, TS-D4).
Uint8List pqzKeyRecordDigest(Uint8List ua, Uint8List pqzKeyHash, Uint8List pqzPopHash) => _typed(
  hashStruct('UAPqzKeyRecord', [
    hashStruct('UAPqzKey', [ua, pqzKeyHash]),
    pqzPopHash,
  ]),
);

/// The typed `UAMembership{ua, member}`: what `member` signs to accept its slot in the `msig` `ua` (CTR-UA-0037): a native member
/// this digest itself, a derived member `memberDigest(ua, uaMessage(MSIG, PURPOSE_MEMBERSHIP, ·))` under `member`.
Uint8List membershipDigest(Uint8List ua, Uint8List member) => _typed(hashStruct('UAMembership', [ua, member]));

/// CTR-UA-0044: the typed `UAMsigUpdate{ua, chainUid, registry, version, threshold, members, enabled, validUntilBlock}`, [members]
/// `(kind, id, weight)` records hashed as an EIP-712 array of `UAMsigMember`, [enabled] the uint256 bitmap (bit i = slot i): what a quorum
/// of the stored structure signs for `updateMsig` on that one registry, under `uaMessage(MSIG, PURPOSE_MSIG_UPDATE, ·)`.
Uint8List msigUpdateDigest(
  Uint8List ua,
  Uint8List chainUid,
  Uint8List registry,
  int version,
  int threshold,
  List<({int kind, Uint8List id, int weight})> members,
  BigInt enabled,
  int validUntilBlock,
) {
  if (enabled < BigInt.zero || enabled.bitLength > 256) throw ArgumentError('enabled must be a uint256');
  final en = Uint8List(32);
  var x = enabled;
  for (var i = 31; i >= 0; i--) {
    en[i] = (x & BigInt.from(0xff)).toInt();
    x >>= 8;
  }
  final hs = members.map((m) => hashStruct('UAMsigMember', [_word(m.kind), m.id, _word(m.weight)])).toList();
  return _typed(
    hashStruct('UAMsigUpdate', [
      ua,
      chainUid,
      _addressWord(registry),
      _word(version),
      _word(threshold),
      _k(hs),
      en,
      _word(validUntilBlock),
    ]),
  );
}

/// The PQZ key record of `setPqzKey` (ruling A1-I1), see [pqzKeyRecordMessage]. [message] is what the UA signs,
/// [pqzRegMessage] what the key's `R_REG` proves over.
typedef PqzKeyRecord = ({
  Uint8List pqzKeyHash,
  Uint8List pqzPopHash,
  Uint8List pqzKeyDigest,
  Uint8List recordDigest,
  Uint8List message,
  Uint8List pqzRegMessage,
  Uint8List? memberDigest,
});

/// The signed, portable, write-once PQZ key record: accepted only by a registration without a PQZ key ([alreadySet] = it has
/// one: UAPqzKeySet). The holder rules of [holderPopMessage]; the key and its proof hash are both required.
PqzKeyRecord pqzKeyRecordMessage(
  int kind,
  Uint8List ua,
  Uint8List keyData,
  Object? pqzKey, {
  Uint8List? pqzPop,
  Uint8List? pqzPopHash,
  bool alreadySet = false,
  Uint8List? Function(Uint8List id)? inner,
}) {
  if (!_holds(kind, keyData, inner)) throw UAError('UAPqzHolder', '${_kindHex(kind)} may not hold a PQZ key');
  if (alreadySet) throw UAError('UAPqzKeySet', 'write-once');
  final kh = _pqzKeyHashOf(pqzKey);
  final popHash = _proofHashOf(pqzPop, pqzPopHash);
  if (_isZero(popHash)) throw UAError('UAPqzPopHash', 'a PQZ key record needs its proof hash');
  final kd = pqzKeyDigest(ua, kh);
  final rd = pqzKeyRecordDigest(ua, kh, popHash);
  final tag = purposeTag('pqz-key');
  final msg = uaMessage(kind, tag, rd);
  return (
    pqzKeyHash: kh,
    pqzPopHash: popHash,
    pqzKeyDigest: kd,
    recordDigest: rd,
    message: msg,
    pqzRegMessage: uaMessage(0x0142, tag, kd),
    memberDigest: kind == 0x0120 ? memberDigest(ua, msg) : null,
  );
}

/// Group 3g: the typed `UAPqzKeyVersion{ua, version, pqzKeyHash}`, what version v >= 1's `R_REG` proves over.
Uint8List pqzKeyVersionDigest(Uint8List ua, int version, Uint8List pqzKeyHash) =>
    _typed(hashStruct('UAPqzKeyVersion', [ua, _word(version), pqzKeyHash]));

/// Group 3g: the typed `UAPqzKeyVersionRecord{UAPqzKeyVersion{ua, version, pqzKeyHash}, pqzPopHash}`, what the UA signs for version
/// v >= 1 under `uaMessage(kind, PURPOSE_PQZ_KEY, ·)`.
Uint8List pqzKeyVersionRecordDigest(Uint8List ua, int version, Uint8List pqzKeyHash, Uint8List pqzPopHash) => _typed(
  hashStruct('UAPqzKeyVersionRecord', [
    hashStruct('UAPqzKeyVersion', [ua, _word(version), pqzKeyHash]),
    pqzPopHash,
  ]),
);

/// PQZ key version v >= 1 of `setPqzKey(ua, version, ...)`, see [pqzKeyVersionRecordMessage].
typedef PqzKeyVersionRecord = ({
  Uint8List pqzKeyHash,
  Uint8List pqzPopHash,
  Uint8List versionDigest,
  Uint8List recordDigest,
  Uint8List message,
  Uint8List pqzRegMessage,
  Uint8List? memberDigest,
});

/// Group 3g (KV-1). [stored]: the UA's stored versions as `(version, pqzKeyHash)` (the chain's `pqzKeyAt`). Refuses version 0
/// (UAPqzKeySet: a new key gets a new version), a version other than latest + 1 or no version 0 (UAPqzKeyVersion), a key a stored
/// version holds (UAKeyInUse).
PqzKeyVersionRecord pqzKeyVersionRecordMessage(
  int kind,
  Uint8List ua,
  Uint8List keyData,
  int version,
  Object? pqzKey, {
  Uint8List? pqzPop,
  Uint8List? pqzPopHash,
  List<(int, Uint8List)> stored = const [],
  Uint8List? Function(Uint8List id)? inner,
}) {
  if (!_holds(kind, keyData, inner)) throw UAError('UAPqzHolder', '${_kindHex(kind)} may not hold a PQZ key');
  if (version == 0) throw UAError('UAPqzKeySet', 'version 0 is write-once: a new key gets a new version');
  final versions = stored.map((s) => s.$1);
  if (!versions.contains(0) || version != versions.reduce((a, b) => a > b ? a : b) + 1)
    throw UAError('UAPqzKeyVersion', '$version');
  final kh = _pqzKeyHashOf(pqzKey);
  if (stored.any((s) => _hexOf(s.$2) == _hexOf(kh))) throw UAError('UAKeyInUse', 'a stored version holds this key');
  final popHash = _proofHashOf(pqzPop, pqzPopHash);
  if (_isZero(popHash)) throw UAError('UAPqzPopHash', 'a PQZ key record needs its proof hash');
  final vd = pqzKeyVersionDigest(ua, version, kh);
  final rd = pqzKeyVersionRecordDigest(ua, version, kh, popHash);
  final tag = purposeTag('pqz-key');
  final msg = uaMessage(kind, tag, rd);
  return (
    pqzKeyHash: kh,
    pqzPopHash: popHash,
    versionDigest: vd,
    recordDigest: rd,
    message: msg,
    pqzRegMessage: uaMessage(0x0142, tag, vd),
    memberDigest: kind == 0x0120 ? memberDigest(ua, msg) : null,
  );
}

/// POP_V2, KEM, PQZ_KEY, MEMBERSHIP. Under these, and under the portable record purposes this predicate does not list
/// (ua-rs `portable_record_purposes`, clientkeys `PORTABLE_RECORD_TAGS`: pqz-scoped-key and payment-kem, ZAP-0054's payment
/// KEM record and payment request) and under msig-update, a code-less native `msig` member signs the record's typed digest
/// itself (eth_signTypedData_v4, 65-byte r ‖ s ‖ v; a contract member answers ERC-1271 over it; TS-D4); every other purpose
/// stays UAAuth (CTR-MTX-0014). `false` here alone does not mean UAAuth.
bool isPortablePurpose(Uint8List tag) =>
    [popV2Tag, purposeTag('kem'), purposeTag('pqz-key'), purposeTag('membership')].any((t) => _same(t, tag));

/// True when the classical members of an msig weigh less than its threshold (CTR-PQZ-0012): a member is PQ if its kind is in 0x0130-0x0135, or it is
/// an msig that is PQ-eligible itself. [inner]: an msig member's key data by its id, the record's; none, or an inner that holds an msig (two levels
/// only), is UAMemberUnknown: the key data alone does not show it.
bool msigPqzEligible(Object? keyData, [Uint8List? Function(Uint8List id)? inner]) {
  final d = keyBytes(keyData);
  if (d.length < 4 || d.length != 4 + 36 * ((d[2] << 8) | d[3])) throw UAError('UAKeyData', 'length');
  var classical = 0;
  for (var o = 4; o < d.length; o += 36) {
    final k = (d[o] << 8) | d[o + 1];
    final bool pq;
    if (k == 0x0120) {
      final kd = inner?.call(d.sublist(o + 2, o + 34));
      if (kd == null) throw UAError('UAMemberUnknown', _hexOf(d.sublist(o + 2, o + 34)));
      pq = msigPqzEligible(kd);
    } else {
      pq = k >= 0x0130 && k <= 0x0135;
    }
    if (!pq) classical += (d[o + 34] << 8) | d[o + 35];
  }
  return classical < ((d[0] << 8) | d[1]);
}

/// The registry's EIP-712 domain ("SCaaS UARegistry", "<generation>", chainId, registry, salt = chainUid).
class Domain {
  final int generation, chainId;
  final Uint8List registry, chainUid;
  Domain(this.generation, this.chainId, this.registry, this.chainUid);
}

Uint8List uaAuthDomainSeparator(Domain d) => _k([
  _k([_utf8(domainType)]),
  _k([_utf8(registryName)]),
  _k([_utf8('${_id(d.generation)}')]),
  _word(d.chainId),
  _addressWord(d.registry),
  _sized(d.chainUid, 32, 'chainUid'),
]);

/// EIP-712 digest of UAAuth(ua, purpose, digest): what native signers behind the registry sign, except that
/// under the portable purposes ([isPortablePurpose], and the portable record purposes it does not list: pqz-scoped-key,
/// payment-kem, and msig-update) a code-less native msig member signs the record's typed digest instead (CTR-MTX-0014, TS-D4).
Uint8List uaAuthDigest(Domain d, Uint8List ua, Uint8List purpose, Uint8List digest) => _k([
  Uint8List.fromList([0x19, 0x01]),
  uaAuthDomainSeparator(d),
  _k([
    _k([_utf8(uaAuthType)]),
    _sized(ua, 32, 'ua'),
    _sized(purpose, 32, 'purposeTag'),
    _sized(digest, 32, 'digest'),
  ]),
]);

/// `md_I = memberDigest(I, uaMessage(MSIG, member, md_U))`: what the members of the inner msig sign for its slot in an outer whose member digest is
/// [md], purpose member whatever the outer's.
Uint8List innerDigest(Uint8List inner, Uint8List md) =>
    memberDigest(inner, uaMessage(0x0120, purposeTag('member'), md));

Uint8List memberDigest(Uint8List structureUa, Uint8List uaMsg) =>
    _k([_sized(structureUa, 32, 'structureUa'), _sized(uaMsg, 32, 'uaMsg')]);

final _idPattern = RegExp(r'^0x([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$');

/// Lower-case hex; a 32-byte id with the top 96 bits zero is written as its 20-byte native id (CTR-UA-0003).
String canonicalId(String text) {
  // `$` in Dart matches only at the end (not before a trailing \n) unless multiLine is set.
  final m = _idPattern.firstMatch(text);
  if (m == null) throw UAError('UAIdFormat', text);
  final h = m.group(1)!.toLowerCase();
  return '0x${h.length == 64 && h.startsWith('0' * 24) ? h.substring(24) : h}';
}

final _id32Pattern = RegExp(r'^0x([0-9a-fA-F]{64})$');

/// How a client shows a bytes32 id before the user signs (ua-mtx-merge spec §6, MD-9): the EIP-55 address of an id in the native
/// space (top 96 bits zero, CTR-UA-0003), else the URN `urn:scaas:ua:v1:<kind name>:<hex32>` (NET-ALL-0021) under [kind], the id's
/// registry kind (0 = none known: refused, never an address). [id] is `0x` + 64 hex digits.
String idDisplay(String id, int kind) {
  final m = _id32Pattern.firstMatch(id);
  if (m == null) throw UAError('UAIdFormat', id);
  final h = m.group(1)!.toLowerCase();
  if (h.startsWith('0' * 24)) {
    final a = h.substring(24);
    final d = keccak256([Uint8List.fromList(ascii.encode(a))]);
    final up = [for (var i = 0; i < 40; i++) (d[i ~/ 2] >> (i.isEven ? 4 : 0)) & 0xf >= 8 ? a[i].toUpperCase() : a[i]];
    return '0x${up.join()}';
  }
  final k = kindInfo(kind);
  if (k.native) throw UAError('UAKindNotDerived', k.name);
  return 'urn:scaas:ua:v1:${k.name}:$h';
}

/// u16 threshold ‖ u16 count ‖ count × (u16 kind ‖ bytes32 id ‖ u16 weight). Members: (kind, id, weight).
Uint8List encodeMsig(int threshold, List<(int, Uint8List, int)> members) {
  void u16(List<int> o, int v) {
    if (v < 0 || v > 0xffff) throw ArgumentError('u16 out of range');
    o
      ..add(v >> 8)
      ..add(v & 0xff);
  }

  final o = <int>[];
  u16(o, threshold);
  u16(o, members.length);
  for (final (kind, id, weight) in members) {
    u16(o, kind);
    o.addAll(_sized(id, 32, 'member id'));
    u16(o, weight);
  }
  return Uint8List.fromList(o);
}

// ----- the registry's explicit arguments (typed-signing R1 / R1b: TS-D10 … TS-D13; owner KEM rulings 2026-10-31) -----
// Named JSON as clientkeys registrationArgs and the node job API: bytes as 0x-hex, numbers as ints.

/// The largest calldata whose EIP-7976 floor (15,000 + 64 per byte) fits the EIP-7825 cap 2^24: 261,909 B.
const registerCalldataLimit = ((1 << 24) - 15000) ~/ 64;

String _hexOf(Iterable<int>? b) => '0x${(b ?? const <int>[]).map((x) => x.toRadixString(16).padLeft(2, '0')).join()}';
final String _zeroWord = _hexOf(Uint8List(32));
int _be16(Uint8List d, int o) {
  if (d.length < o + 2) throw UAError('UAKeyData', 'length');
  return d[o] << 8 | d[o + 1];
}

void _lengthIs(bool ok) {
  if (!ok) throw UAError('UAKeyData', 'length');
}

/// `KemKey{scheme, mlkemEk, x25519}` (TS-D11) of `kemPk = scheme ‖ ek ‖ x25519`; null / empty = the empty key; a malformed key is
/// refused as the registry does ([kemRecordHash]: `UAKemScheme`, `UAKemKeyLength`, `UAKemCheck`).
Map<String, Object?> kemKeyOf(Uint8List? kemPk) {
  final pk = kemPk ?? Uint8List(0);
  if (pk.isEmpty) return {'scheme': 0, 'mlkemEk': '0x', 'x25519': _zeroWord};
  kemRecordHash(Uint8List(32), BigInt.zero, pk);
  return {
    'scheme': pk[0],
    'mlkemEk': _hexOf(pk.sublist(1, pk.length - 32)),
    'x25519': _hexOf(pk.sublist(pk.length - 32)),
  };
}

/// CTR-UA-0009 key data as `MsigStructure{threshold, members: MsigMember{kind, id, weight}[]}` (TS-D10).
Map<String, Object?> msigStructure(Object? keyData) {
  final d = keyBytes(keyData);
  _lengthIs(d.length >= 4 && d.length == 4 + 36 * _be16(d, 2));
  return {
    'threshold': _be16(d, 0),
    'members': [
      for (var o = 4; o < d.length; o += 36)
        {'kind': _be16(d, o), 'id': _hexOf(d.sublist(o + 2, o + 34)), 'weight': _be16(d, o + 34)},
    ],
  };
}

/// R1b (TS-D13): `WebAuthnKey{x, y, rpIdHash}` (0x0100), `MuSig2Key{aggKey, memberKeys}` (0x0110 / 0x0112) or `FrostKey{groupKey,
/// threshold, members: FrostMember{commitments, r, z}[]}` (0x0111 / 0x0113) of packed key data (points of 33 B on secp256k1, 64 B on
/// bn254); null for any other kind. The registry assembles the same bytes (same id).
Map<String, Object?>? typedKey(int kind, Object? keyData) {
  final d = keyBytes(keyData);
  String at(int o, int n) => _hexOf(d.sublist(o, o + n));
  if (kind == 0x0121) {
    // BlsMultiKey{aggKey, threshold, members: BlsMultiMember{key, weight}[]} (spec 2026-11-19-bls12381-multi §2)
    final n = _be16(d, 258);
    _lengthIs(d.length == 260 + 258 * n);
    return {
      'aggKey': at(0, 256),
      'threshold': _be16(d, 256),
      'members': [
        for (var i = 0; i < n; i++) {'key': at(260 + 258 * i, 256), 'weight': _be16(d, 516 + 258 * i)},
      ],
    };
  }
  if (kind == 0x0100) {
    _lengthIs(d.length == 96);
    return {'x': at(0, 32), 'y': at(32, 32), 'rpIdHash': at(64, 32)};
  }
  final s = const {0x0110: 33, 0x0111: 33, 0x0112: 64, 0x0113: 64}[kind];
  if (s == null) return null;
  if (kind == 0x0110 || kind == 0x0112) {
    final n = _be16(d, s);
    _lengthIs(d.length == s + 2 + n * s);
    return {
      'aggKey': at(0, s),
      'memberKeys': [for (var i = 0; i < n; i++) at(s + 2 + i * s, s)],
    };
  }
  final t = _be16(d, s), n = _be16(d, s + 2), per = (t + 1) * s + 32;
  _lengthIs(d.length == s + 4 + n * per);
  return {
    'groupKey': at(0, s),
    'threshold': t,
    'members': [
      for (var o = s + 4; o < d.length; o += per)
        {
          'commitments': [for (var j = 0; j < t; j++) at(o + j * s, s)],
          'r': at(o + t * s, s),
          'z': at(o + (t + 1) * s, 32),
        },
    ],
  };
}

/// One msig slot's signature: (index, inner slots, sig). A signing member's inner list is empty; an msig member's holds its (index, sig) slots and
/// its sig is null.
typedef MemberSig = (int, List<(int, Uint8List)>, Uint8List?);

List<Map<String, Object?>> _memberSigsJson(List<MemberSig> members) => [
  for (final (i, inner, s) in members)
    {
      'index': i,
      'members': [
        for (final (j, x) in inner) {'index': j, 'sig': _hexOf(x)},
      ],
      'sig': _hexOf(s),
    },
];

/// `abi.encode(InnerSig[])` of (index, sig) records: what `UAMemberSig` carries for an msig slot.
Uint8List encodeInnerSigs(List<(int, Uint8List)> members) {
  final heads = <int>[..._word(32), ..._word(members.length)], tails = <int>[];
  final at = 32 * members.length;
  for (final (i, s) in members) {
    heads.addAll(_word(at + tails.length));
    tails.addAll([..._word(i), ..._word(64), ..._word(s.length), ...s, ...Uint8List((32 - s.length % 32) % 32)]);
  }
  return Uint8List.fromList(heads + tails);
}

/// The slot a copy sends to `acceptMembership` from the bytes of its `UAMemberSig` alone, which hash to `memberSigHashOf(ua, index)` (CTR-UA-0037): an msig slot's stored bytes are
/// `abi.encode(InnerSig[])`, canonical, at most 16, followed by that member's version tag (CTR-UA-0074: 8 bytes big-endian, >= 1, when the length
/// is 8 mod 32), which comes back as its sig; a signing slot's its sig. UAUnauthorized otherwise.
MemberSig replayedMemberSig(Object? keyData, int index, Uint8List stored) {
  final slots = msigStructure(keyData)['members'] as List;
  final refused = UAError('UAUnauthorized', 'slot $index');
  if (index < 0 || index >= slots.length) throw refused;
  if ((slots[index] as Map)['kind'] != 0x0120) return (index, const [], stored);
  // CTR-UA-0074: the list followed by the member's version tag (8 bytes big-endian, >= 1) when the length is 8 mod 32
  var tag = Uint8List(0);
  if (stored.length % 32 == 8) {
    tag = stored.sublist(stored.length - 8);
    stored = stored.sublist(0, stored.length - 8);
    if (tag.every((x) => x == 0)) throw refused;
  }
  // no offset, length or index reaches 2^28, so the sums below stay exact on the VM and in JS
  int w(int o) {
    if (o + 32 > stored.length || stored.sublist(o, o + 28).any((x) => x != 0) || stored[o + 28] > 0x0f) throw refused;
    return (stored[o + 28] << 24) | (stored[o + 29] << 16) | (stored[o + 30] << 8) | stored[o + 31];
  }

  final n = w(32);
  if (w(0) != 32 || n > 16) throw refused;
  final members = <(int, Uint8List)>[];
  for (var j = 0; j < n; j++) {
    final u = 64 + w(64 + 32 * j), i = w(u), o = u + w(u + 32), l = w(o);
    if (i > 0xffff || o + 32 + l > stored.length) throw refused;
    members.add((i, stored.sublist(o + 32, o + 32 + l)));
  }
  if (!_same(encodeInnerSigs(members), stored)) throw refused;
  return (index, members, tag);
}

/// `UASig{keyData, signature, members}` (TS-D12) of `requireAuthorized` / `setKemKey` / `setPqzKey`: native — [signature]; a derived
/// single key — [keyData] (empty for the stored kinds) + [signature]; an msig — [members]. A portable record's signature never has [keyData].
Map<String, Object?> uaSig({Uint8List? keyData, Uint8List? signature, List<MemberSig> members = const []}) => {
  'keyData': _hexOf(keyData),
  'signature': _hexOf(signature),
  'members': _memberSigsJson(members),
};

/// `setKemKey(ua, version, KemKey, UASig)`; [sig] a [uaSig] (empty for the version-0 hash-commit fill); no key is no call.
Map<String, Object?> setKemKeyArgs(Uint8List ua, int version, Uint8List? kemPk, Map<String, Object?> sig) {
  if (kemPk == null || kemPk.isEmpty) throw UAError('UAKemKeyLength', '0');
  return {'ua': _hexOf(_sized(ua, 32, 'ua')), 'version': version, 'kem': kemKeyOf(kemPk), 'sig': sig};
}

/// Group 3g: `setPqzKey(ua, version, pqzKey, pqzPopHash, UASig)`; version 0 is [setPqzKeyArgs]' row.
Map<String, Object?> setPqzKeyVersionArgs(
  Uint8List ua,
  int version,
  Uint8List pqzKey,
  Uint8List pqzPopHash,
  Map<String, Object?> sig,
) => {
  'ua': _hexOf(_sized(ua, 32, 'ua')),
  'version': version,
  'pqzKey': _hexOf(pqzKey),
  'pqzPopHash': _hexOf(_sized(pqzPopHash, 32, 'pqzPopHash')),
  'sig': sig,
};

/// `setPqzKey(ua, pqzKey, pqzPopHash, UASig)`.
Map<String, Object?> setPqzKeyArgs(Uint8List ua, Uint8List pqzKey, Uint8List pqzPopHash, Map<String, Object?> sig) => {
  'ua': _hexOf(_sized(ua, 32, 'ua')),
  'pqzKey': _hexOf(pqzKey),
  'pqzPopHash': _hexOf(_sized(pqzPopHash, 32, 'pqzPopHash')),
  'sig': sig,
};

int _tail(Object? h) => 32 + ((h as String).length + 61) ~/ 64 * 32; // a `bytes` tail: length word + padded data
int _bytesArr(Object? xs) => (xs as List).fold(32, (n, x) => n + 32 + _tail(x));
int _kemLen(Object? k) => 96 + _tail((k as Map)['mlkemEk']);
int _innerSigsLen(Object? ms) => (ms as List).fold(32, (n, m) => n + 32 + 64 + _tail(m['sig']));
int _memberSigsLen(Object? ms) =>
    (ms as List).fold(32, (n, m) => n + 32 + 96 + _innerSigsLen(m['members']) + _tail(m['sig']));
int _uaSigLen(Object? s) => 96 + _tail((s as Map)['keyData']) + _tail(s['signature']) + _memberSigsLen(s['members']);
// ZAP-0054 (Task 25c): `paymentKems`, a `UAPaymentKemAttr[]` tail: per entry its offset, (family, version, kem, sig) heads,
// both tails
int _paymentKemsLen(Object? es) =>
    ((es as List?) ?? const []).fold(32, (n, e) => n + 32 + 128 + _kemLen(e['kem']) + _uaSigLen(e['sig']));
int _attrsLen(Object? a) => 160 + _tail((a as Map)['pqzKey']) + _kemLen(a['kem']) + _paymentKemsLen(a['paymentKems']);

/// The ABI calldata length (selector included) of a `register` / `registerMsig` / `registerWebAuthn` / `registerMuSig2` /
/// `registerFrost` / `setKemKey` call from its named arguments, as clientkeys `registryCalldataLength`.
int registryCalldataLength(String entry, Map<String, Object?> a) {
  if (entry == 'setKemKey') return 4 + 128 + _kemLen(a['kem']) + _uaSigLen(a['sig']);
  if (entry == 'registerMsig') {
    return 4 +
        128 +
        96 +
        96 * ((a['structure'] as Map)['members'] as List).length +
        _attrsLen(a['attrs']) +
        _memberSigsLen(a['pop']) +
        _tail(a['pqzPop']);
  }
  final rest = _attrsLen(a['attrs']) + _tail(a['pop']) + _tail(a['pqzPop']);
  final k = a['key'] as Map?;
  return switch (entry) {
    'register' => 4 + 160 + _tail(a['keyData']) + rest,
    'registerWebAuthn' => 4 + 192 + rest,
    // heads 128; key 96 + aggKey + members (offset, key, weight, key bytes)
    'registerBlsMulti' => (k!['members'] as List).fold(
      4 + 128 + 96 + _tail(k['aggKey']) + 32 + rest,
      (n, m) => n + 32 + 64 + _tail(m['key']),
    ),
    'registerMuSig2' => 4 + 160 + 64 + _tail(k!['aggKey']) + _bytesArr(k['memberKeys']) + rest,
    'registerFrost' => (k!['members'] as List).fold(
      4 + 160 + 96 + _tail(k['groupKey']) + 32 + rest,
      (n, m) => n + 32 + 96 + _bytesArr(m['commitments']) + _tail(m['r']),
    ),
    _ => throw ArgumentError('no calldata length for $entry'),
  };
}

/// The registry call of a registration (TS-D10 … TS-D13), as clientkeys `registrationArgs`: `(args, kemFill)`, `args` the named
/// arguments with `entry` — `register(kind, keyData, attrs, pop, pqzPop)`, `registerMsig(structure, attrs, pop, pqzPop)`,
/// `registerWebAuthn(key, attrs, pop, pqzPop)` or `registerMuSig2` / `registerFrost(kind, key, attrs, pop, pqzPop)` — with
/// `attrs = {pqzKey, pqzPopHash, kem: KemKey, kemPkHash, paymentKems}`. The KEM key is version 0 (owner 2026-10-31): in full,
/// or, only when the full call is over [registerCalldataLimit] (X0: PQZH n2560-kmax16384 with a PQZ key) or [kemCommit] is true,
/// the hash commit (`kem = {scheme, 0x, 0}`, `kemPkHash = keccak256(kemPk)`) plus `kemFill = setKemKey(ua, 0, kem, UASig())`,
/// open to anyone (the pop signed the same record). [kemCommit] false forces the full key. [pop]: the signer's signature;
/// [members]: an msig's.
(Map<String, Object?>, Map<String, Object?>?) registrationArgs(
  int kind,
  Object? keyData, {
  Uint8List? pqzKey,
  Uint8List? pqzPopHash,
  Uint8List? pqzPop,
  Uint8List? kemPk,
  Uint8List? pop,
  List<MemberSig> members = const [],
  bool? kemCommit,
}) {
  final d = keyBytes(keyData);
  if ((kemPk?.isNotEmpty ?? false) && !isKemHolder(kind))
    throw UAError('UAKemHolder', '${_kindHex(kind)} may not hold a KEM key');
  final popHash = (pqzKey?.isNotEmpty ?? false) || (pqzPopHash?.isNotEmpty ?? false)
      ? _proofHashOf(pqzPop, pqzPopHash)
      : Uint8List(32);
  final attrs = <String, Object?>{
    'pqzKey': _hexOf(pqzKey),
    'pqzPopHash': _hexOf(popHash),
    'kem': kemKeyOf(kemPk),
    'kemPkHash': _zeroWord,
    // ZAP-0054 (Task 25c): the payment KEM entries at registration; none built here (their path is L3)
    'paymentKems': <Object?>[],
  };
  final tail = <String, Object?>{'attrs': attrs, 'pqzPop': _hexOf(pqzPop)};
  final key = typedKey(kind, d);
  final args = <String, Object?>{
    ...switch (kind) {
      0x0120 => {'entry': 'registerMsig', 'structure': msigStructure(d)},
      0x0100 => {'entry': 'registerWebAuthn', 'key': key},
      0x0121 => {'entry': 'registerBlsMulti', 'key': key},
      0x0110 || 0x0112 => {'entry': 'registerMuSig2', 'kind': kind, 'key': key},
      0x0111 || 0x0113 => {'entry': 'registerFrost', 'kind': kind, 'key': key},
      _ => {'entry': 'register', 'kind': kind, 'keyData': _hexOf(d)},
    },
    ...tail,
    'pop': kind == 0x0120 ? _memberSigsJson(members) : _hexOf(pop),
  };
  final full = kemPk ?? Uint8List(0);
  if (full.isEmpty || !(kemCommit ?? registryCalldataLength(args['entry'] as String, args) > registerCalldataLimit))
    return (args, null);
  args['attrs'] = {
    ...attrs,
    'kem': {'scheme': full[0], 'mlkemEk': '0x', 'x25519': _zeroWord},
    'kemPkHash': _hexOf(_k([full])),
  };
  return (args, setKemKeyArgs(uaOf(kind, d), 0, full, uaSig()));
}
