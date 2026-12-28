// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// pqz-pool L3 Task 23b (PQP-0115's Change of 2026-12-14, PQP-0119, RFP-0004): the PQZ pool's builders, both digests and
// PQP-0114's display check in Dart against the generator's rows of every pool set, each list's count asserted. The lists
// ua-dart has no call for (`verifyRequests`, `verifyIds`, `verifyRefusals` of typed-signer.json) are ua-dart-frb's
// (test/pqz_pool_test.dart there). No row file is written by hand. UNAUDITED.
import 'dart:convert';
import 'dart:typed_data';

import 'package:scaas_ua/scaas_ua.dart';
import 'package:test/test.dart';

import 'host_io.dart' if (dart.library.js_interop) 'host_node.dart';

String _text(String path) {
  final e = env('UA_VECTORS');
  if (e != null) return readIfExists('$e/../$path') ?? (throw StateError('$e/../$path not found'));
  for (var dir = cwd(); dir.isNotEmpty; dir = dir.substring(0, dir.lastIndexOf('/'))) {
    final t = readIfExists('$dir/smartcontracts/vectors/$path');
    if (t != null) return t;
  }
  throw StateError('smartcontracts/vectors/$path not found above ${cwd()}');
}

/// A file with every number of 16 digits or more kept as its digits (a u64 is exact on the VM and in JS).
dynamic _vec(String path) =>
    jsonDecode(_text(path).replaceAllMapped(RegExp(r'([:\[,]\s*)(\d{16,})(?=\s*[,\]}])'), (m) => '${m[1]}"${m[2]}"'));

Uint8List _b(Object? s) {
  final h = (s as String).substring(2);
  return Uint8List.fromList([for (var i = 0; i < h.length; i += 2) int.parse(h.substring(i, i + 2), radix: 16)]);
}

String _hx(List<int> b) => '0x${b.map((x) => x.toRadixString(16).padLeft(2, '0')).join()}';
String _zeros(int n) => '0x${'00' * n}';
Uint8List _kk(String s) => keccak256([Uint8List.fromList(utf8.encode(s))]);

String _code(void Function() f) {
  try {
    f();
  } on UAError catch (e) {
    return e.code;
  }
  return '';
}

Map _less(Object? m, List<String> keys) => {...m as Map}..removeWhere((k, _) => keys.contains(k));

/// [m] with the field at [path] replaced.
Map _with(Object? m, List<String> path, Object? to) => {
  ...m as Map,
  path.first: path.length == 1 ? to : _with(m[path.first], path.sublist(1), to),
};

const _sets = ['n2048-kmax1024', 'n2304-kmax4096', 'n2560-kmax16384'];

class _Set {
  _Set(this.name)
    : typed = _vec('pqz-pool/$name/typed.json') as Map,
      auth = _vec('pqz-pool/$name/auth.json') as Map,
      signer = _vec('pqz-pool/$name/typed-signer.json') as Map;
  final String name;
  final Map typed, auth, signer;
  late final proof = (_vec('pqz-pool/$name/proofs/RAGEQUIT-PUB-A0C0L0U0-mds.bin.json') as Map)['proof'] as String;

  PqzPoolDomain dom(Map d) =>
      PqzPoolDomain(_b(d['contract']), BigInt.parse('${d['chainId']}'), _b(d['chainUid']), name);

  /// A signed row's struct built from its named fields: `value`'s, less what the domain gives.
  PoolTyped build(Map r) {
    final v = r['value'] as Map;
    late final d = dom(r['domain'] as Map); // a portable record's domain names no contract
    const own = ['chainUid', 'token'];
    return switch (r['struct']) {
      'UAPqzPoolDepositHidden' => pqzPoolTypedEnvelope(d, v),
      'PqzPoolPublicDeposit' => pqzPoolTypedPublicDeposit(d, _less(v, own)),
      'PqzPoolAspRoot' => pqzPoolTypedAspRoot(d, _less(v, own)),
      'PqzPoolRagequitAuth' => pqzPoolTypedRagequit(d, {'op': _less(v['op'], own), 'proof': proof}),
      'PqzAuth' => pqzPoolTypedStep1(d, {
        'auth': _less(v, [...own, 'op', 'chainId', 'memoHash', ..._aud]),
        'opMemoHash': r['opMemoHash'],
        'commitment': r['commitment'],
        'delivery': r['delivery'],
      }),
      'UAPaymentKemRecord' => poolPaymentKemRecord(v),
      'UAPaymentRequestRecord' => poolPaymentRequestRecord(v),
      final s => throw StateError('no builder for $s'),
    };
  }

  List<Map> get signed => [...typed['signed'], ...auth['signed'], ...signer['poolSigned']].cast<Map>();

  PoolTyped custody(Map r) {
    final m = r['value'] as Map, rec = build(r['record'] as Map);
    return m['role'] == 1
        ? pqzPoolTypedCustodyDeposit(_b(m['msig']), _b(m['member']), rec, r['record']['payee'] as Map?)
        : pqzPoolTypedCustody(_b(m['msig']), _b(m['member']), rec);
  }
}

const _aud = ['auditorUA', 'auditorKeyVersion', 'auditorCheck'];
final _all = [for (final s in _sets) _Set(s)];
final _ops = (_vec('typed/typed_ops.json') as Map)['ops'] as Map;
PoolTyped _exclusion(Map m) {
  final d = _ops['UAPqzPoolExclude']['domains']['gov_router']['domain'] as Map;
  return pqzPoolTypedExclude(_b(d['verifyingContract']), BigInt.parse(d['chainId'] as String), _b(d['salt']), m);
}

void main() {
  test('pqz_typed_rows', () {
    for (final s in _all) {
      final th = s.typed['typehashes'] as List;
      for (final r in [...th, ...s.signer['custodyTypes']]) {
        final ts = pqzPoolTypeString((r['name'] ?? r['struct']) as String);
        expect([ts, _hx(_kk(ts))], [r['typeString'], r['typehash']], reason: '${s.name} ${r['name']}');
      }
      var built = 0;
      for (final r in s.typed['ctx']) {
        final v = r['value'] as Map, d = PqzPoolDomain(_b(v['token']), BigInt.one, _b(v['chainUid']), s.name);
        final f = _less(v, ['chainUid', 'token']);
        built++;
        expect(_hx(pqzPoolCtx(d, r['struct'] as String, f)), r['ctx'], reason: '${s.name} ${r['struct']}');
        expect(_code(() => pqzPoolCtx(d, r['struct'] as String, v)), 'UAArgument', reason: 'the domain\'s own fields');
      }
      var signs = 0;
      for (final r in s.signed) {
        final t = s.build(r), why = '${s.name} ${r['struct']}';
        expect(_hx(t.signedDigest!), r['digest'], reason: why);
        if (r['hashStruct'] != null) expect(_hx(t.structHash!), r['hashStruct'], reason: why);
        if (r['purposeTag'] != null) expect(_hx(t.purpose!), r['purposeTag'], reason: why);
        for (final x in r['signs'] ?? []) {
          expect(_hx(uaMessage(x['kind'] as int, t.purpose!, t.signedDigest!)), x['message'], reason: why);
          signs++;
        }
      }
      expect(
        [th.length, s.signer['custodyTypes'].length, built, s.signed.length, signs],
        [12, 2, s.name == 'n2048-kmax1024' ? 72 : 74, 8, 6], // no shared fee group with the auditor there
        reason: s.name,
      );
    }
    expect(_code(() => pqzPoolTypeString('ZetherPoolWithdraw')), 'UAArgument');
    expect(_code(() => poolTypeString('PqzPoolWithdraw')), 'UAArgument');
  });

  // PPX-0041: every term of the taxed step B is in its digest, a rate is a u32, and it is approved, never signed
  test('pqz_pay_with_tax_binds_every_field', () {
    final s = _all[1], rows = (s.typed['ctx'] as List).where((r) => r['struct'] == 'PqzPoolPayWithTax').toList();
    expect(rows.length, 12);
    final v = rows.first['value'] as Map, own = ['chainUid', 'token'];
    String ctx(Map m) => _hx(
      pqzPoolCtx(
        PqzPoolDomain(_b(m['token']), BigInt.one, _b(m['chainUid']), s.name),
        'PqzPoolPayWithTax',
        _less(m, own),
      ),
    );
    expect(ctx(v), rows.first['ctx']);
    for (final k in v.keys) {
      final was = v[k];
      final to = was is Map
          ? {...was, 'w0': _zeros(32)}
          : was is String && was.startsWith('0x')
          ? '0x01${was.substring(4)}'
          : '${BigInt.parse('$was') + BigInt.one}';
      expect(ctx({...v, k: to}) == rows.first['ctx'], isFalse, reason: '$k');
      if (!own.contains(k)) expect(_code(() => ctx(_less(v, [k as String]))), 'UAArgument', reason: 'no $k');
    }
    for (final k in ['taxRateLo', 'taxRateHi', 'feeRateLo']) {
      expect(_code(() => ctx({...v, k: 4294967295})), '', reason: 'control: $k');
      expect(_code(() => ctx({...v, k: '4294967296'})), 'UAArgument', reason: k);
    }
  });

  test('pqz_builders_refuse', () {
    final s = _all[1], d = s.dom(s.signed[0]['domain'] as Map);
    final env = s.signed[0]['value'] as Map, rq = s.auth['signed'][0] as Map;
    final op = _less(rq['value']['op'], ['chainUid', 'token']);
    // a nested hash given in place of its bytes or its fields, a field missing, a value past its type
    for (final (what, f) in <(String, void Function())>[
      ('proofHash', () => pqzPoolTypedRagequit(d, {'op': op, 'proofHash': _zeros(32)})),
      ('no proof', () => pqzPoolTypedRagequit(d, {'op': op, 'proof': '0x'})),
      ('delivery as a hash', () => pqzPoolTypedEnvelope(d, {...env, 'delivery': _zeros(32)})),
      ('a field missing', () => pqzPoolTypedEnvelope(d, _less(env, ['nonce']))),
      (
        'a u64 past its range',
        () => pqzPoolTypedRagequit(d, {
          'op': {...op, 'amount': '18446744073709551616'},
          'proof': '0x01',
        }),
      ),
      ('a struct with no ctx', () => pqzPoolCtx(d, 'PqzPoolAspRoot', {})),
    ]) {
      expect(_code(f), 'UAArgument', reason: what);
    }
    final hid = (s.signer['custody'] as List).firstWhere((r) => r['name'] == 'A/hidden/X')['record'] as Map;
    final a = {
      'auth': _less(hid['value'], ['op', 'chainId', 'token', 'chainUid', 'memoHash', ..._aud]),
      'opMemoHash': hid['opMemoHash'],
      'commitment': hid['commitment'],
      'delivery': hid['delivery'],
    };
    expect(_hx(pqzPoolTypedStep1(d, a).signedDigest!), hid['digest'], reason: 'step 1');
    expect(_code(() => pqzPoolTypedStep1(d, _with(a, ['auth', 'memoHash'], hid['value']['memoHash']))), 'UAArgument');
    // a pool deposit names no auditor (ABS-0009): the three words are the builder's zeros, never the caller's
    for (final n in _aud) {
      expect(_code(() => pqzPoolTypedStep1(d, _with(a, ['auth', n], hid['value'][n]))), 'UAArgument', reason: n);
    }
    // step 1's memoHash folds the delivery's bytes (typed.json `fold`)
    for (final r in s.typed['fold']) {
      final t = pqzPoolTypedStep1(d, {
        ...a,
        'opMemoHash': r['m1'],
        'commitment': r['commitment'],
        'delivery': r['delivery'],
      });
      expect(t.signed!['memoHash'], r['memoHash']);
    }
    expect((s.typed['fold'] as List).length, 2);
  });

  // CLI-UAL-0004: an error says what kind of thing was refused, never the caller's own text
  test('errors_hold_no_caller_text', () {
    const mark = 'caller-text-7f3a';
    final s = _all[1], d = s.dom(s.signed[0]['domain'] as Map);
    final sig = {'keyData': '0x', 'signature': '0x', 'members': const []};
    final args = {
      'attrs': {
        'pqzKey': '0x',
        'kem': {'mlkemEk': '0x'},
      },
      'pop': '0x',
      'pqzPop': '0x',
      'sig': sig,
    };
    for (final (what, want, f) in <(String, String, void Function())>[
      ('pqzPoolTypeString', 'UAArgument: struct', () => pqzPoolTypeString(mark)),
      ('pqzPoolCtx', 'UAArgument: struct', () => pqzPoolCtx(d, mark, {})),
      ('PqzPoolDomain', 'UAArgument: set', () => PqzPoolDomain(d.contract, d.chainId, d.chainUid, mark)),
      ('poolTypeString', 'UAArgument: struct', () => poolTypeString(mark)),
      ('purposeTag', 'UAPurposeUnknown', () => purposeTag(mark)),
      ('canonicalId', 'UAIdFormat', () => canonicalId(mark)),
      ('idDisplay', 'UAIdFormat', () => idDisplay(mark, 0x0131)),
      ('groupTagString', 'Invalid argument(s): unknown keyHash group', () => groupTagString(mark)),
      ('portableTypehash', 'Invalid argument(s): not a portable struct', () => portableTypehash(mark)),
      (
        'registryCalldataLength',
        'Invalid argument(s): no calldata length for this entry',
        () => registryCalldataLength(mark, args),
      ),
    ]) {
      var got = 'accepted';
      try {
        f();
      } catch (e) {
        got = '$e';
      }
      expect(got, want, reason: what);
    }
    // the control: the same calls take a name of their table
    expect(pqzPoolTypeString('PqzPoolWithdraw'), startsWith('PqzPoolWithdraw('));
    expect(poolTypeString('ZetherPoolWithdraw'), startsWith('ZetherPoolWithdraw('));
    expect(PqzPoolDomain(d.contract, d.chainId, d.chainUid, s.name).set, s.name);
    expect(registryCalldataLength('register', {...args, 'keyData': '0x'}), greaterThan(0));
  });

  // PQP-0008: a lane equal to the set's q is refused in each word, alone and in a nested struct; q - 1 is taken.
  test('pqz_digest_lane_of_q_refused', () {
    for (final s in _all) {
      final q = BigInt.parse('${(_vec('pqz-pool/${s.name}/notes.json') as Map)['q']}');
      String word(BigInt x, int lane) => '0x${(x << (64 * lane)).toRadixString(16).padLeft(64, '0')}';
      final [env, _, dep, asp, rq, ...] = s.signed;
      final own = ['chainUid', 'token'], d = s.dom(asp['domain'] as Map);
      final hid = (s.signer['custody'] as List).firstWhere((r) => r['name'] == 'A/hidden/X')['record'] as Map;
      final ctx = (s.typed['ctx'] as List).firstWhere((r) => r['struct'] == 'PqzPoolWithdraw') as Map;
      final a = {
        'auth': _less(hid['value'], ['op', 'chainId', 'token', 'chainUid', 'memoHash', ..._aud]),
        'opMemoHash': hid['opMemoHash'],
        'commitment': hid['commitment'],
        'delivery': hid['delivery'],
      };
      for (final (what, f) in <(String, void Function(String, String))>[
        ('root', (w, x) => pqzPoolTypedAspRoot(d, _with(_less(asp['value'], own), ['root', w], x))),
        ('envelope', (w, x) => pqzPoolTypedEnvelope(d, _with(env['value'], ['commitment', w], x))),
        ('step 1', (w, x) => pqzPoolTypedStep1(d, _with(a, ['commitment', w], x))),
        ('deposit', (w, x) => pqzPoolTypedPublicDeposit(d, _with(_less(dep['value'], own), ['precommitment', w], x))),
        (
          'ragequit, nested',
          (w, x) => pqzPoolTypedRagequit(d, {
            'op': _with(_less(rq['value']['op'], own), ['nullifier', w], x),
            'proof': '0x01',
          }),
        ),
        ('ctx', (w, x) => pqzPoolCtx(d, 'PqzPoolWithdraw', _with(_less(ctx['value'], own), ['changeLeaf', w], x))),
      ]) {
        for (final w in ['w0', 'w1']) {
          for (var lane = 0; lane < 4; lane++) {
            expect(_code(() => f(w, word(q, lane))), 'UAArgument', reason: '${s.name} $what $w $lane');
            expect(_code(() => f(w, word(q - BigInt.one, lane))), '', reason: 'control: ${s.name} $what $w $lane');
          }
        }
      }
    }
    expect(_code(() => PqzPoolDomain(_b(_zeros(20)), BigInt.one, _b(_zeros(32)), 'n2816-kmax65536')), 'UAArgument');
  });

  test('pqz_unbound_relayer_zeroed', () {
    final r = _ops['UAPqzPoolExclude'] as Map, m = r['message'] as Map, dm = r['domains']['gov_router'] as Map;
    final t = _exclusion(m);
    expect([_hx(t.signedDigest!), _hx(t.structHash!)], [dm['digest'], r['structHash']]);
    expect(_hx(t.purpose!), _hx(purposeTag('metatx')));
    final u = _exclusion({...m, 'mode': 0, 'relayer': '0x${'00' * 19}aa', 'feeRecipient': '0x${'00' * 19}bb'});
    final z = _exclusion({...m, 'mode': 0, 'relayer': _zeros(20), 'feeRecipient': _zeros(20)});
    expect(_hx(u.signedDigest!), _hx(z.signedDigest!), reason: 'an unbound relayer and fee recipient');
    final e = _ops['UAPqzPoolDepositHidden'] as Map, d = e['domains']['pqz'] as Map, dd = d['domain'] as Map;
    final chain = BigInt.parse(dd['chainId'] as String);
    final at = PqzPoolDomain(_b(dd['verifyingContract']), chain, _b(dd['salt']), 'n2560-kmax16384');
    expect(_hx(pqzPoolTypedEnvelope(at, e['message'] as Map).signedDigest!), d['digest'], reason: 'the envelope');
    // typed.json: the first envelope row's unbound relayer is not zero in its inputs
    expect(_all[1].signed[0]['value']['relayer'] == _zeros(20), isFalse);
    expect(_all[1].build(_all[1].signed[0]).signed!['relayer'], _zeros(20));
  });

  test('pqz_custody_rows', () {
    for (final s in _all) {
      final rows = s.signer['custody'] as List;
      expect(rows.length, 14);
      for (final r in rows) {
        final t = s.custody(r as Map), why = '${s.name} ${r['name']}';
        expect(_hx(s.build(r['record'] as Map).signedDigest!), r['record']['digest'], reason: why);
        expect(
          [t.signed!['recordDigest'], _hx(t.structHash!), _hx(t.signedDigest!), _hx(t.purpose!)],
          [r['value']['recordDigest'], r['hashStruct'], r['digest'], r['purposeTag']],
          reason: why,
        );
        for (final x in r['signs']) {
          final d = t.signedDigest!;
          final m = x['form'] == 'typedDigest' ? d : uaMessage(x['kind'] as int, t.purpose!, d);
          expect(_hx(m), x['message'], reason: why);
        }
      }
    }
    final s = _all[1], id = _b(_zeros(32)), asp = s.build(s.signed[3]), dep = s.build(s.signed[2]);
    expect(asp.signedType, 'PqzPoolAspRoot');
    expect(_code(() => pqzPoolTypedCustodyDeposit(id, id, asp, null)), 'UAArgument');
    expect(_code(() => pqzPoolTypedCustody(id, id, dep)), 'UAArgument', reason: 'a deposit is role 1\'s');
    // roles 2 and 3: the group's own record, of family 2
    for (final name in ['A/kem', 'A/request']) {
      final r = (s.signer['custody'] as List).firstWhere((r) => r['name'] == name) as Map;
      final v = r['record']['value'] as Map, m = _b(r['value']['msig']);
      final build = v.containsKey('kemPk') ? poolPaymentKemRecord : poolPaymentRequestRecord;
      final one = {...v, 'family': 1, if (v.containsKey('aK')) 'aK': _zeros(32)};
      expect(_code(() => pqzPoolTypedCustody(m, id, build(v))), '', reason: 'control: $name');
      expect(_code(() => pqzPoolTypedCustody(id, id, build(v))), 'UAArgument', reason: '$name: another UA');
      expect(_code(() => pqzPoolTypedCustody(m, id, build(one))), 'UAArgument', reason: '$name: family 1');
    }
    final payee = (s.signer['custody'] as List)[1]['record']['payee'] as Map;
    expect(_code(() => pqzPoolTypedCustodyDeposit(id, id, dep, {...payee, 'aK': _zeros(63)})), 'UAArgument');
  });

  // the registry's request rows (family 2): each digest and uaMessage, the zero and the non-zero kemPkHash
  test('payment_record_digests_built_in_dart', () {
    final p = _vec('ua/payment_request.json') as Map, kind = p['signer']['kind'] as int;
    final two = <Object?>{};
    for (final (r, t) in [
      for (final r in p['rows']) (r, poolPaymentRequestRecord(r['record'] as Map)),
      for (final r in p['kemRecords']) (r, poolPaymentKemRecord(r['record'] as Map)),
    ]) {
      expect([_hx(t.structHash!), _hx(t.signedDigest!)], [r['hashStruct'], r['digest']]);
      expect(_hx(uaMessage(kind, t.purpose!, t.signedDigest!)), r['message']);
      if ('${t.signed!['family']}' == '2' && t.signedType == 'UAPaymentRequestRecord') {
        two.add(t.signed!['kemPkHash'] == _zeros(32));
      }
    }
    expect(
      [p['rows'].length, p['kemRecords'].length, two],
      [
        4,
        2,
        {true, false},
      ],
    );
  });

  // PQP-0114's display check: per row the equal terms give the digest; each differing term, one at a time, and a term not of
  // the row are refused with no digest returned.
  test('pqz_display_rows', () {
    final s = _all[1], seen = <String>{};
    void row(String name, PoolTyped t, Map<String, Map> changed, [Map more = const {}]) {
      final shown = {'fields': t.signed, ...more};
      final ok = pqzPoolShown(name, t, shown);
      expect([ok.refusal, ok.digest == null ? null : _hx(ok.digest!)], [null, _hx(t.signedDigest!)], reason: name);
      for (final e in {
        ...changed,
        'an extra term': {...shown, 'extra': 1},
        'no fields': more,
      }.entries) {
        final x = pqzPoolShown(name, t, {...e.value});
        expect([x.refusal, x.digest], ['UAArgument', null], reason: '$name: ${e.key}');
      }
      seen.add(name);
    }

    Map fields(PoolTyped t, List<String> path, Object? to, [Map more = const {}]) => {
      'fields': _with(t.signed, path, to),
      ...more,
    };
    final custody = s.signer['custody'] as List;
    final hid = s.build(custody.firstWhere((r) => r['name'] == 'A/hidden/X')['record'] as Map);
    row('hiddenDeposit', hid, {
      'fee': fields(hid, ['fee'], '6'),
      'memoHash': fields(hid, ['memoHash'], _zeros(32)),
    });
    final [env, _, dep, asp, rq, ...] = [for (final r in s.signed) s.build(r)];
    row('hiddenDepositEnvelope', env, {
      'fee': fields(env, ['fee'], 6),
      'recipient key version': fields(env, ['args', 'keyVersion'], 4),
    });
    row('publicDeposit', dep, {
      'denomination': fields(dep, ['denomination'], 999999),
      'passed': fields(dep, ['passed'], 0),
    });
    row('ragequit', rq, {
      'value': fields(rq, ['op', 'amount'], 1),
      'payout': fields(rq, ['op', 'payout'], 2),
    });
    row('aspRoot', asp, {
      'root': fields(asp, ['root', 'w0'], _zeros(32)),
      'token': fields(asp, ['token'], _zeros(20)),
    });
    final ex = _exclusion(_ops['UAPqzPoolExclude']['message'] as Map);
    row('exclusion', ex, {
      'deposit number': fields(ex, ['depositNo'], 4),
      'ref': fields(ex, ['ref'], _zeros(32)),
      'chain word': fields(ex, ['chainUid'], _zeros(32)),
    });
    final p = _vec('ua/payment_request.json') as Map;
    final kem = poolPaymentKemRecord((p['kemRecords'] as List).last['record'] as Map);
    final version = {
      'version': ['version'],
      'kemPkHash': ['kemPkHash'],
    };
    row('paymentKemVersion', kem, {
      for (final e in version.entries) e.key: fields(kem, e.value, e.key == 'version' ? 77 : _zeros(32)),
    });
    row(
      'groupPaymentKemVersion',
      kem,
      {
        'no custody terms': {'fields': kem.signed, 'custodyTerms': false},
        'version': fields(kem, ['version'], 77, {'custodyTerms': true}),
      },
      {'custodyTerms': true},
    );
    for (final r in (p['rows'] as List).where((r) => '${r['record']['family']}' == '2')) {
      final t = poolPaymentRequestRecord(r['record'] as Map), zero = t.signed!['kemPkHash'] == _zeros(32);
      row(
        'publishedRequest',
        t,
        {
          'the zero word\'s limit': {'fields': t.signed, 'zeroLimit': !zero},
          'k': fields(t, ['k'], 77, {'zeroLimit': zero}),
        },
        {'zeroLimit': zero},
      );
    }
    final x = custody.firstWhere((r) => r['name'] == 'A/public/X') as Map, c1 = s.custody(x);
    final payee = x['record']['payee'] as Map;
    row(
      'custody',
      c1,
      {
        'member': fields(c1, ['member'], _zeros(32), {'payee': payee, 'record': c1.attested!.signed}),
        'payee k': {
          'fields': c1.signed,
          'payee': {...payee, 'k': 7},
          'record': c1.attested!.signed,
        },
        'self for a payee': {'fields': c1.signed, 'payee': null, 'record': c1.attested!.signed},
        'no deposit shown': {'fields': c1.signed, 'payee': payee},
        'denomination': {
          'fields': c1.signed,
          'payee': payee,
          'record': _with(c1.attested!.signed, ['denomination'], 999999),
        },
      },
      {'payee': payee, 'record': c1.attested!.signed},
    );
    final c1s = s.custody(custody.firstWhere((r) => r['name'] == 'A/public/self') as Map);
    row(
      'custody',
      c1s,
      {
        'a payee for self': {'fields': c1s.signed, 'payee': payee, 'record': c1s.attested!.signed},
      },
      {'payee': null, 'record': c1s.attested!.signed},
    );
    final c3 = s.custody(custody.firstWhere((r) => r['name'] == 'A/request') as Map);
    final asked = {'record': c3.attested!.signed};
    row('custody', c3, {
      'recordDigest': fields(c3, ['recordDigest'], _zeros(32), asked),
      'no request shown': {'fields': c3.signed},
      'k': {
        'fields': c3.signed,
        'record': _with(c3.attested!.signed, ['k'], 77),
      },
    }, asked);
    expect(seen.length, 10);
    // a row named for another struct, and the Zether pool's check on a PQZ struct: refused
    for (final o in [
      pqzPoolShown('ragequit', asp, {'fields': asp.signed}),
      poolShown('publicDeposit', dep, {'fields': dep.signed}),
      poolShown('custody', c3, {'fields': c3.signed}),
      pqzPoolShown('noSuchRow', dep, {'fields': dep.signed}),
    ]) {
      expect([o.refusal, o.digest], ['UAArgument', null]);
    }
  });
}
