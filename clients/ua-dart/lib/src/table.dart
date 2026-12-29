// SPDX-License-Identifier: LicenseRef-SCaaS-Community-1.0
/// An error whose [code] every implementation and the vector files share.
class UAError implements Exception {
  final String code;
  final String? reason;
  UAError(this.code, [this.reason]);
  @override
  String toString() => reason == null ? code : '$code: $reason';
}

/// One row of the kind table; [lengths] empty = variable-length key data; [group] null = none.
class Kind {
  final int number;
  final String name;
  final bool native;
  final List<int> lengths;
  final String? group;
  const Kind(this.number, this.name, this.native, this.lengths, this.group);
}

const kinds = <Kind>[
  Kind(0x0001, 'evm-eoa', true, [20], null),
  Kind(0x0002, 'evm-contract', true, [20], null),
  Kind(0x0003, 'hedera-native', true, [20], null),
  Kind(0x0010, 'solana-ed25519', true, [32], null),
  Kind(0x0011, 'stellar-account', true, [32], null),
  Kind(0x0012, 'soroban-contract', true, [32], null),
  Kind(0x0013, 'aptos-account', true, [32], null),
  Kind(0x0014, 'sui-address', true, [32], null),
  Kind(0x0015, 'cosmos-account', true, [20, 32], null),
  Kind(0x0016, 'ton-wallet', true, [32], null),
  Kind(0x0017, 'near-account', true, [32], null),
  Kind(0x0018, 'algorand-address', true, [32], null),
  // NET-ICP-0005: a principal of 1 to 29 bytes
  Kind(0x0019, 'icp-principal', true, [
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    10,
    11,
    12,
    13,
    14,
    15,
    16,
    17,
    18,
    19,
    20,
    21,
    22,
    23,
    24,
    25,
    26,
    27,
    28,
    29,
  ], null),
  Kind(0x0100, 'webauthn-p256', false, [96], 'p256'),
  Kind(0x0101, 'p256', false, [64], 'p256'),
  Kind(0x0102, 'ed25519', false, [32], 'ed25519'),
  Kind(0x0103, 'bip340', false, [32], 'secp256k1'),
  Kind(0x0104, 'schnorr-bn254', false, [64], 'bn254-g1'),
  Kind(0x0105, 'schnorr-bls12381', false, [128], 'bls12381-g1'),
  Kind(0x0106, 'bls12381-minsig', false, [256], 'bls12381-g2'),
  Kind(0x0107, 'bls-bn254-minsig', false, [128], 'bn254-g2'),
  Kind(0x0110, 'musig2-secp256k1', false, [], 'secp256k1'),
  Kind(0x0111, 'frost-secp256k1', false, [], 'secp256k1'),
  Kind(0x0112, 'musig2-bn254', false, [], 'bn254-g1'),
  Kind(0x0113, 'frost-bn254', false, [], 'bn254-g1'),
  Kind(0x0120, 'msig', false, [], null),
  Kind(0x0130, 'mldsa44', false, [1312], 'mldsa44'),
  Kind(0x0131, 'mldsa65', false, [1952], 'mldsa65'),
  Kind(0x0132, 'fndsa512', false, [897], 'fndsa512'),
  Kind(0x0133, 'slhdsa128s', false, [32], 'slhdsa128s'),
  Kind(0x0141, 'zether-bls12381', false, [128], 'bls12381-g1'),
  Kind(0x0108, 'secp256k1', false, [64], 'secp256k1'), // 2026-10-17, appended as in kinds.json
  Kind(0x0134, 'mldsa87', false, [2592], 'mldsa87'), // CTR-UA-0039, 2026-11-04, appended as in kinds.json
  Kind(0x0135, 'fndsa1024', false, [1793], 'fndsa1024'), // CTR-UA-0040, 2026-11-04, appended as in kinds.json
  Kind(
    0x0121,
    'bls12381-multi',
    false,
    [],
    null,
  ), // spec 2026-11-19-bls12381-multi, appended as in kinds.json; no keyHash
];

/// Schemes are not kinds (UA-6 U14): 0x0142 is the PQZ key attribute of a PQ holder; it keeps its tag and keyHash group.
/// The public key lengths of the PQZ parameter sets (PqzSet.PK).
const pqzKeyLengths = <int>[16384, 18432, 20480, 22528];
const schemes = <Kind>[Kind(0x0142, 'pqz-mlwe', false, pqzKeyLengths, 'pqz-mlwe')];

const groups = <String>[
  'p256',
  'ed25519',
  'secp256k1',
  'bn254-g1',
  'bls12381-g1',
  'bls12381-g2',
  'bn254-g2',
  'mldsa44',
  'mldsa65',
  'fndsa512',
  'slhdsa128s',
  'mldsa87',
  'fndsa1024',
  'pqz-mlwe',
];

const purposes = <String>[
  'pop',
  'metatx',
  'metatx-cancel',
  'member',
  'zether-auth',
  'zether-owner',
  'keyop',
  'payee-fee',
  'vp',
  'vc-anchor',
  'trade',
  'kem',
  'pqz-key',
  'membership',
  'msig-update',
  'pqz-verdict',
  'auditor-consent',
  'zether-pool',
];

/// The governance bits 0-34 (spec 2026-11-02-governance §1.2), (name, type) by bit. The disclosure sentences are read by the app
/// from smartcontracts/vectors/governance/governance_bits.json; bits 35-127 are free, 128-255 the application's bitLabel(bit).
const governanceBits = <(String, String)>[
  ('PAYABLE', 'capability'), ('MINTABLE', 'power'), ('BURNABLE', 'capability'), ('RATE_ADJUSTABLE', 'power'),
  ('WRAP_DISABLEABLE', 'power'), ('FREEZE', 'power'), ('FORCE', 'power'), ('PAUSE', 'power'), ('ALLOWLIST', 'power'),
  ('DENYLIST', 'power'),
  ('RECORD', 'power'),
  ('LISTING', 'power'),
  ('FEE_ROUTING', 'power'),
  ('', 'unused'),
  ('', 'unused'),
  ('ARBITRATE', 'reserved'),
  ('CORRECT', 'reserved'),
  ('RESCUABLE', 'capability'),
  ('PUBLISH', 'power'),
  ('DEPRECATE', 'power'),
  ('ENABLE_KIND', 'power'),
  ('MODERATE', 'power'),
  ('OPERATOR_TRANSFER', 'power'),
  ('TAX', 'power'),
  ('PQZ_PROOF', 'power'),
  // group 3l (wrap limits spec 2026-11-10 §2): the hybrids' wrap controls
  ('WRAP_LIMIT', 'capability'), ('WRAP_LIST', 'power'), ('REDEEMER', 'power'),
  // round 3s (CTR-GOV-0024): 8, 9 the token's lists (powers), 28 the compliance registry check
  ('KYC', 'capability'),
  // CTR-DEX-0032 (owner 2026-11-12): the DEX's closed markets
  ('CLOSED_MARKETS', 'capability'),
  // round 3zb + 3zc (CTR-GOV-0029, CTR-GOV-0030): the Normal kinds' burner role, the wrapped kinds' adjustable caps
  ('BURNER', 'power'), ('SUPPLY_CAP_ADJUSTABLE', 'capability'),
  // the setAuditor round (CTR-GOV-0031): the confidential kinds' auditor replacement
  ('AUDITOR', 'power'),
  // CTR-GOV-0035, CTR-GOV-0036 (owner 2026-12-22): a hidden relayer fee's minimums, the per-seller tax account
  ('RELAY_FEE_MIN', 'power'), ('TAX_ACCOUNT', 'power'),
];

/// Throws UAKindUnknown. [kind] must be 0..0xffff to match (a wider int is simply unknown).
Kind kindInfo(int kind) {
  for (final k in kinds) {
    if (k.number == kind) return k;
  }
  throw UAError('UAKindUnknown', '0x${kind.toRadixString(16).padLeft(4, '0')}');
}

bool _single(int k) => (k >= 0x0100 && k <= 0x0108) || (k >= 0x0110 && k <= 0x0113) || (k >= 0x0130 && k <= 0x0135);
bool isNative(int kind) => kinds.any((k) => k.number == kind && k.native);
bool isZether(int kind) => kind == 0x0141;
bool isSigning(int kind) => kind == 0x0120 || kind == 0x0121 || kind == 0x0141 || _single(kind);

/// The kinds whose signatures have a surplus form (spec 2026-11-19-bls12381-multi §5.3): bls12381-multi only.
bool hasSurplusForm(int kind) => kind == 0x0121;

/// Kinds that may hold a PQZ key attribute: mldsa44, mldsa65, fndsa512, mldsa87, fndsa1024 (CTR-UA-0039 / -0040; an msig per
/// [msigPqzEligible]).
bool isPqzHolder(int kind) => (kind >= 0x0130 && kind <= 0x0132) || kind == 0x0134 || kind == 0x0135;

/// An msig too, one level down: a record that holds one is refused as a member by the registry.
bool isMember(int kind, [bool hederaNative = false]) =>
    _single(kind) ||
    kind == 0x0120 ||
    kind == 0x0121 ||
    kind == 0x0001 ||
    kind == 0x0002 ||
    (hederaNative && kind == 0x0003);
