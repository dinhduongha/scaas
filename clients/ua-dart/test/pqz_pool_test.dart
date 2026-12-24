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

/// The taxed step B (PPX-0041): its rows are clientkeys'; no builder here yet, as in ua-rs: the name is refused.
const _payWithTax = 'PqzPoolPayWithTax';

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

  PoolDomain dom(Map d) => PoolDomain(_b(d['contract']), BigInt.parse('${d['chainId']}'), _b(d['chainUid']));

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
        'auth': _less(v, [...own, 'op', 'chainId', 'memoHash']),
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
        if (r['name'] == _payWithTax) {
          expect(_code(() => pqzPoolTypeString(_payWithTax)), 'UAArgument');
          continue;
        }
        final ts = pqzPoolTypeString((r['name'] ?? r['struct']) as String);
        expect([ts, _hx(_kk(ts))], [r['typeString'], r['typehash']], reason: '${s.name} ${r['name']}');
      }
      var built = 0;
      for (final r in s.typed['ctx']) {
        final v = r['value'] as Map, d = PoolDomain(_b(v['token']), BigInt.one, _b(v['chainUid']));
        final f = _less(v, ['chainUid', 'token']);
        if (r['struct'] == _payWithTax) {
          expect(_code(() => pqzPoolCtx(d, _payWithTax, f)), 'UAArgument');
          continue;
        }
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
        [12, 2, 62, 8, 6],
        reason: s.name,
      );
    }
    expect(_code(() => pqzPoolTypeString('ZetherPoolWithdraw')), 'UAArgument');
    expect(_code(() => poolTypeString('PqzPoolWithdraw')), 'UAArgument');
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
      'auth': _less(hid['value'], ['op', 'chainId', 'token', 'chainUid', 'memoHash']),
      'opMemoHash': hid['opMemoHash'],
      'commitment': hid['commitment'],
      'delivery': hid['delivery'],
    };
    expect(_hx(pqzPoolTypedStep1(d, a).signedDigest!), hid['digest'], reason: 'step 1');
    expect(_code(() => pqzPoolTypedStep1(d, _with(a, ['auth', 'memoHash'], hid['value']['memoHash']))), 'UAArgument');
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

  test('pqz_unbound_relayer_zeroed', () {
    final r = _ops['UAPqzPoolExclude'] as Map, m = r['message'] as Map, dm = r['domains']['gov_router'] as Map;
    final t = _exclusion(m);
    expect([_hx(t.signedDigest!), _hx(t.structHash!)], [dm['digest'], r['structHash']]);
    expect(_hx(t.purpose!), _hx(purposeTag('metatx')));
    final u = _exclusion({...m, 'mode': 0, 'relayer': '0x${'00' * 19}aa', 'feeRecipient': '0x${'00' * 19}bb'});
    final z = _exclusion({...m, 'mode': 0, 'relayer': _zeros(20), 'feeRecipient': _zeros(20)});
    expect(_hx(u.signedDigest!), _hx(z.signedDigest!), reason: 'an unbound relayer and fee recipient');
    final e = _ops['UAPqzPoolDepositHidden'] as Map, d = e['domains']['pqz'] as Map, dd = d['domain'] as Map;
    final at = PoolDomain(_b(dd['verifyingContract']), BigInt.parse(dd['chainId'] as String), _b(dd['salt']));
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
        'member': fields(c1, ['member'], _zeros(32), {'payee': payee}),
        'payee k': {
          'fields': c1.signed,
          'payee': {...payee, 'k': 7},
        },
        'self for a payee': {'fields': c1.signed, 'payee': null},
      },
      {'payee': payee},
    );
    final c1s = s.custody(custody.firstWhere((r) => r['name'] == 'A/public/self') as Map);
    row(
      'custody',
      c1s,
      {
        'a payee for self': {'fields': c1s.signed, 'payee': payee},
      },
      {'payee': null},
    );
    final c3 = s.custody(custody.firstWhere((r) => r['name'] == 'A/request') as Map);
    row('custody', c3, {
      'record': fields(c3, ['recordDigest'], _zeros(32)),
    });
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
