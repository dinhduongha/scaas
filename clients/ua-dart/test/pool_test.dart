// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// zether-pool L3 Task 25b (ZAP-0076's Change of 2026-12-14): the pool's builders, both digests and ZAP-0075's display
// check in pure Dart, held to clientkeys' rows by this reader of its own (typed.json, typed/typed_ops.json's exclusion row,
// ua/payment_request.json); each list's count asserted. No secret in Dart: `dart_holds_no_secret` lists the package's
// exported names from its source. The derivation, delivery, proving and reading rows are ua-dart-frb's (Task 25), never
// read here. Runs on the VM and under `dart test -p node`. UNAUDITED.
import 'dart:convert';
import 'dart:typed_data';

import 'package:scaas_ua/scaas_ua.dart';
import 'package:test/test.dart';

import 'host_io.dart' if (dart.library.js_interop) 'host_node.dart';

/// `smartcontracts/vectors/<path>`, found by walking up from the current directory (or from `$UA_VECTORS/..`).
String _text(String path) {
  final e = env('UA_VECTORS');
  if (e != null) return readIfExists('$e/../$path') ?? (throw StateError('$e/../$path not found'));
  var dir = cwd();
  while (true) {
    final t = readIfExists('$dir/smartcontracts/vectors/$path');
    if (t != null) return t;
    final i = dir.lastIndexOf('/');
    if (i <= 0) throw StateError('smartcontracts/vectors/$path not found above ${cwd()}');
    dir = dir.substring(0, i);
  }
}

/// A file of this package, found the same way (`clients/ua-dart/<path>`).
String _own(String path) {
  var dir = cwd();
  while (true) {
    final t = readIfExists('$dir/$path') ?? readIfExists('$dir/clients/ua-dart/$path');
    if (t != null) return t;
    final i = dir.lastIndexOf('/');
    if (i <= 0) throw StateError('$path not found above ${cwd()}');
    dir = dir.substring(0, i);
  }
}

dynamic _vec(String path) => jsonDecode(_text(path));

Uint8List _b(Object? s) {
  final h = (s as String).substring(2);
  return Uint8List.fromList([for (var i = 0; i < h.length; i += 2) int.parse(h.substring(i, i + 2), radix: 16)]);
}

String _hx(List<int> b) => '0x${b.map((x) => x.toRadixString(16).padLeft(2, '0')).join()}';
String _zeros(int n) => '0x${'00' * n}';
Uint8List _kk(String s) => keccak256([Uint8List.fromList(utf8.encode(s))]);
final _r = BigInt.parse('73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001', radix: 16);
BigInt _big(String h) => BigInt.parse(h.substring(2), radix: 16);

/// A deep copy with the value at [path] replaced (a term changed on the Dart side only).
dynamic _with(dynamic v, List<Object> path, Object? to) {
  if (path.isEmpty) return to;
  final k = path.first, rest = path.sublist(1);
  if (v is Map) return {...v, k: _with(v[k], rest, to)};
  final l = List.of(v as List);
  l[k as int] = _with(l[k], rest, to);
  return l;
}

String _code(void Function() f) {
  try {
    f();
  } on UAError catch (e) {
    return e.code;
  }
  return '';
}

// --- typed.json's inputs rebuilt from the generator's word stream (keccak256(tag)), as ua-rs's zether_pool_typed.rs ---

String _w(String tag) => _hx(_kk(tag));
String _by(String tag, int n) {
  final out = <int>[];
  for (var j = 0; out.length < n; ++j) {
    out.addAll(_kk('$tag/$j'));
  }
  return _hx(out.sublist(0, n));
}

Map _g1(String tag) => {'x0': _w('$tag.x0'), 'x1': _w('$tag.x1'), 'y0': _w('$tag.y0'), 'y1': _w('$tag.y1')};
Map _o() => {'x0': _zeros(32), 'x1': _zeros(32), 'y0': _zeros(32), 'y1': _zeros(32)};
String _scalar(String tag) => (_big(_w(tag)) % _r).toString();
Map _pok(String tag) => {
  'a': _g1('$tag.a'),
  'zV': _scalar('$tag.zV'),
  'zR0': _scalar('$tag.zR0'),
  'zR1': _scalar('$tag.zR1'),
};
Map _delivery(bool populated) => populated
    ? {'kemScheme': 1, 'kemCt': _by('kemCt', 1600), 'sealedNote': _by('sealedNote', 93), 'creatorMemo': _by('memo', 49)}
    : {'kemScheme': 0, 'kemCt': '0x', 'sealedNote': '0x', 'creatorMemo': '0x'};
Map _link(bool on) => {
  for (final k in ['cA', 'dA', 'cCp', 'a1', 'a2', 'a3']) k: on ? _g1('link.$k') : _o(),
  for (final k in ['zL', 'zT', 'zR0', 'zR1']) k: on ? _scalar('link.$k') : '0',
  'pok': on ? _pok('link.pok') : {'a': _o(), 'zV': '0', 'zR0': '0', 'zR1': '0'},
};
Map _depositHidden(bool populated) => {
  'depositor': _w('depositor'),
  'transfer': {
    'accSeq': 7,
    'sendCounter': 3,
    'validUntilBlock': '1000000',
    'salt': _by('t.salt', 16),
    'beneficiaryUA': _w('t.beneficiaryUA'),
    'decoyFee': '0',
    'yFrom': _g1('t.yFrom'),
    'dOut': _g1('t.dOut'),
    'cDeb': _g1('t.cDeb'),
    'legs': [
      {'yTo': _g1('hPool'), 'cOut': _g1('t.cOut'), 'cAud': _g1('t.cAud'), 'dAud': _g1('t.dAud')},
    ],
    'sealedMemo': _by('t.sealedMemo', 77),
  },
  'leaf': _w('leaf'),
  'label': _w('label'),
  'delivery': _delivery(populated),
  'validUntilBlock': 999000,
  'transferProof': _by('transferProof', 1312),
  'sigma': {
    'cCp': _g1('sigma.cCp'),
    'a1': _g1('sigma.a1'),
    'a2': _g1('sigma.a2'),
    'pok': _pok('sigma.pok'),
    for (final k in ['zV', 'zS', 'zR0', 'zR1']) k: _scalar('sigma.$k'),
  },
  'depositProof': _by('depositProof', 384),
};
Map _depositPublic() => {
  'depositor': _w('pub.depositor'),
  'denomination': 1000000,
  'rightPair': _w('pub.rightPair'),
  'salt': _by('pub.salt', 16),
  'nonce': 4,
  'delivery': _delivery(true),
  'validUntilBlock': 998000,
};
Map _withdraw(int leg, bool on, bool populated) => {
  'w': {
    'leg': leg,
    'recipient': _w('w.recipient'),
    'amount': 250000,
    'relayer': _w('w.relayer'),
    'fee': 1500,
    'validUntilBlock': 997000,
    for (final k in ['root', 'aspRoot', 'nullifier', 'changeLeaf']) k: _w('w.$k'),
  },
  'delivery': _delivery(populated),
  'link': _link(on),
  'linkOn': on,
};
Map _withdrawHidden(bool on, bool populated) => {
  'w': {
    'fee': 900,
    'validUntilBlock': 996000,
    for (final k in ['root', 'aspRoot', 'nullifier', 'changeLeaf', 'recipient', 'wMemo', 'relayer']) k: _w('wh.$k'),
  },
  'credit': {
    'cW': _g1('c.cW'),
    'dW': _g1('c.dW'),
    'cWa': on ? _g1('c.cWa') : _o(),
    'dWa': on ? _g1('c.dWa') : _o(),
    'cCpW': _g1('c.cCpW'),
  },
  'delivery': _delivery(populated),
  'link': _link(on),
  'linkOn': on,
};
Map _ragequit() => {
  'label': _w('rq.label'),
  'leafIndex': 41,
  'amount': 500000,
  'nullifier': _w('rq.nullifier'),
  'validUntilBlock': 995000,
  'proof': _by('rq.proof', 512),
};
Map _aspRoot() => {'root': _w('asp.root'), 'seq': 12, 'validUntilBlock': 994000};

final _T = _vec('zether-pool/typed.json') as Map;
PoolDomain _dom() {
  final d = _T['domain'];
  return PoolDomain(_b(d['verifyingContract']), BigInt.from(d['chainId'] as int), _b(d['salt']));
}

PoolTyped _row(String name) {
  final d = _dom();
  return switch (name) {
    'depositHidden/delivery' => poolTypedDepositHidden(d, _depositHidden(true)),
    'depositHidden/self' => poolTypedDepositHidden(d, _depositHidden(false)),
    'depositPublic' => poolTypedDepositPublic(d, _depositPublic()),
    'withdraw/public/link' => poolTypedWithdraw(d, _withdraw(1, true, true)),
    'withdraw/zether/nolink' => poolTypedWithdraw(d, _withdraw(2, false, false)),
    'withdrawHidden/link' => poolTypedWithdrawHidden(d, _withdrawHidden(true, true)),
    'withdrawHidden/nolink' => poolTypedWithdrawHidden(d, _withdrawHidden(false, false)),
    'ragequit' => poolTypedRagequit(d, _ragequit()),
    'aspRoot' => poolTypedAspRoot(d, _aspRoot()),
    _ => throw StateError('no row $name'),
  };
}

Map _fieldsOf(String name) => switch (name) {
  'depositHidden/delivery' => _depositHidden(true),
  'depositHidden/self' => _depositHidden(false),
  'depositPublic' => _depositPublic(),
  'withdraw/public/link' => _withdraw(1, true, true),
  'withdraw/zether/nolink' => _withdraw(2, false, false),
  'withdrawHidden/link' => _withdrawHidden(true, true),
  'withdrawHidden/nolink' => _withdrawHidden(false, false),
  'ragequit' => _ragequit(),
  'aspRoot' => _aspRoot(),
  _ => throw StateError('no row $name'),
};

PoolTyped _build(String name, Map fields) {
  final d = _dom();
  final f = switch (name.split('/').first) {
    'depositHidden' => poolTypedDepositHidden,
    'depositPublic' => poolTypedDepositPublic,
    'withdraw' => poolTypedWithdraw,
    'withdrawHidden' => poolTypedWithdrawHidden,
    'ragequit' => poolTypedRagequit,
    'aspRoot' => poolTypedAspRoot,
    _ => throw StateError('no row $name'),
  };
  return f(d, fields);
}

final _exclOp = (_vec('typed/typed_ops.json') as Map)['ops']['UAZetherPoolExclude'] as Map;
PoolTyped _exclusion(Map message) {
  final dd = _exclOp['domains']['gov_router']['domain'];
  return poolTypedExclude(_b(dd['verifyingContract']), BigInt.parse(dd['chainId'] as String), _b(dd['salt']), message);
}

final _P = _vec('ua/payment_request.json') as Map;

/// What a display check gives: the digest and no refusal, or a refusal and no digest.
void _shownOk(PoolShown s, String want, String ctx) {
  expect(s.refusal, isNull, reason: ctx);
  expect(s.digest == null ? null : _hx(s.digest!), want, reason: ctx);
}

void _shownRefused(PoolShown s, String ctx) {
  expect(s.refusal, 'UAArgument', reason: ctx);
  expect(s.digest, isNull, reason: '$ctx: a digest beside the refusal');
}

void main() {
  test('typed_rows', () {
    final structs = _T['structs'] as List;
    expect(structs.length, 10);
    for (final r in structs) {
      final ts = poolTypeString(r['name'] as String);
      expect(ts, r['typeString'], reason: r['name']);
      expect(_hx(_kk(ts)), r['typehash'], reason: r['name']);
    }
    expect(_code(() => poolTypeString('UAZetherPoolExclude')), 'UAArgument');
    final rows = _T['rows'] as List;
    expect(rows.length, 9);
    final zp = _hx(purposeTag('zether-pool'));
    for (final r in rows) {
      final name = r['name'] as String, t = _row(name);
      if (r.containsKey('statementDigest')) {
        expect(_hx(t.statementDigest!), r['statementDigest'], reason: name);
        expect(t.ctx.toString(), '${r['ctx']}', reason: name);
        expect(t.ctx, _big(r['statementDigest'] as String) % _r, reason: name);
      } else {
        expect([t.statementDigest, t.ctx], [null, null], reason: name);
      }
      if (r.containsKey('signedDigest')) {
        expect([_hx(t.signedDigest!), _hx(t.purpose!)], [r['signedDigest'], zp], reason: name);
      } else {
        expect([t.signedDigest, t.purpose], [null, null], reason: name);
      }
      // no caller-supplied hash: a hash field or chainUid among the named fields refused, nothing built
      for (final k in [
        'deliveryHash',
        'sigmaHash',
        'creditHash',
        'auditorLinkHash',
        'transferProofHash',
        'depositProofHash',
        'proofHash',
        'chainUid',
      ]) {
        expect(_code(() => _build(name, {..._fieldsOf(name), k: '0x${'01' * 32}'})), 'UAArgument', reason: '$name $k');
      }
      // a nested struct given as its hash (a word in place of its fields): refused, nothing built
      final f = _fieldsOf(name);
      for (final k in ['delivery', 'sigma', 'credit', 'link'].where(f.containsKey)) {
        expect(_code(() => _build(name, {...f, k: '0x${'01' * 32}'})), 'UAArgument', reason: '$name $k as a hash');
      }
      // a field missing, and one byte short: refused
      final first = f.keys.first as String;
      expect(_code(() => _build(name, {...f}..remove(first))), 'UAArgument', reason: '$name without $first');
    }
    // one byte short in a bytes32 word and a uint64 past its range: refused
    expect(_code(() => _build('aspRoot', {..._aspRoot(), 'root': _zeros(31)})), 'UAArgument');
    expect(_code(() => _build('aspRoot', {..._aspRoot(), 'seq': '18446744073709551616'})), 'UAArgument');
    expect(_code(() => _build('aspRoot', {..._aspRoot(), 'seq': '18446744073709551615'})), '');
  });

  test('exclusion_row', () {
    final dm = _exclOp['domains']['gov_router'], m = _exclOp['message'] as Map;
    expect(m['mode'], 0);
    final t = _exclusion(m);
    expect([_hx(t.signedDigest!), _hx(t.purpose!)], [dm['digest'], _hx(purposeTag('metatx'))]);
    // an unbound relayer and fee recipient (mode 0) are zero in the signed message, as MetaTxLib.canon
    final u = _exclusion({...m, 'relayer': '0x${'00' * 19}aa', 'feeRecipient': '0x${'00' * 19}bb'});
    expect(_hx(u.signedDigest!), dm['digest'], reason: 'an unbound relayer and fee recipient');
    expect(u.signed!['relayer'], _zeros(20));
    // bound (mode 3): the relayer moves the digest
    expect(_hx(_exclusion({...m, 'mode': 3, 'relayer': '0x${'00' * 19}aa'}).signedDigest!) == dm['digest'], isFalse);
    expect(_code(() => _exclusion({...m, 'siblings': (m['siblings'] as List).sublist(1)})), 'UAArgument');
  });

  test('custody_rows', () {
    final c = _T['custody'] as Map, zp = purposeTag('zether-pool');
    expect(
      [poolTypeString('ZetherPoolCustody'), _hx(_kk(c['typeString'] as String))],
      [c['typeString'], c['typehash']],
    );
    final dep = poolTypedDepositPublic(_dom(), _depositPublic());
    final rows = c['rows'] as List;
    expect(rows.length, 6);
    for (final r in rows) {
      final m = r['message'] as Map, name = r['name'] as String;
      final PoolTyped t;
      if (m['role'] == 1) {
        expect(_hx(dep.signedDigest!), r['depositRecord']['depositDigest'], reason: name);
        t = poolTypedCustodyDeposit(_b(m['msig']), _b(m['member']), dep, r['depositRecord']['payee'] as Map?);
        expect(t.signed!['recordDigest'], m['recordDigest'], reason: name);
      } else {
        t = poolTypedCustody(_b(m['msig']), _b(m['member']), m['role'] as int, _b(m['recordDigest']));
      }
      expect(
        [_hx(t.structHash!), _hx(t.signedDigest!), _hx(t.purpose!)],
        [r['structHash'], r['typedDigest'], _hx(zp)],
        reason: name,
      );
      if (r.containsKey('uaMessage')) {
        expect(_hx(uaMessage(r['memberKind'] as int, zp, t.signedDigest!)), r['uaMessage'], reason: name);
      }
    }
    expect(_code(() => poolTypedCustodyDeposit(_b(_zeros(32)), _b(_zeros(32)), _row('aspRoot'), null)), 'UAArgument');
    final rec = c['depositRecord'] as Map;
    expect(
      [poolTypeString('ZetherPoolCustodyDeposit'), _hx(_kk(rec['typeString'] as String))],
      [rec['typeString'], rec['typehash']],
    );
    final recRows = rec['rows'] as List;
    expect(recRows.length, 7);
    for (final r in recRows) {
      final payee = r['name'] == 'self'
          ? null
          : {
              for (final k in ['recipient', 'kemVersion', 'kemPkHash', 'k', 'aK']) k: r[k],
            };
      final t = poolTypedCustodyDeposit(_b('0x${'01' * 32}'), _b('0x${'02' * 32}'), dep, payee);
      expect(t.signed!['recordDigest'], r['recordDigest'], reason: r['name']);
      expect(r['recordDigest'] == r['depositDigest'], isFalse);
    }
  });

  test('payment_record_digests_built_in_dart', () {
    expect([_P['type'], _hx(_kk(_P['type'] as String))], [poolTypeString('UAPaymentRequestRecord'), _P['typehash']]);
    expect(
      [_P['kemRecordType'], _hx(_kk(_P['kemRecordType'] as String))],
      [poolTypeString('UAPaymentKemRecord'), _P['kemRecordTypehash']],
    );
    expect(_hx(paymentKemPurpose), _P['purpose']);
    final kind = _P['signer']['kind'] as int;
    final rows = _P['rows'] as List;
    expect(rows.length, 4);
    var zero = 0;
    for (final r in rows) {
      final t = poolPaymentRequestRecord(r['record'] as Map);
      expect([_hx(t.structHash!), _hx(t.signedDigest!)], [r['hashStruct'], r['digest']]);
      expect(_hx(uaMessage(kind, t.purpose!, t.signedDigest!)), r['message']);
      if (r['record']['kemPkHash'] == _zeros(32)) zero++;
    }
    expect(zero, 2, reason: 'the zero and the non-zero kemPkHash rows');
    final kem = _P['kemRecords'] as List;
    expect(kem.length, 2);
    for (final r in kem) {
      final t = poolPaymentKemRecord(r['record'] as Map);
      expect([_hx(t.structHash!), _hx(t.signedDigest!)], [r['hashStruct'], r['digest']]);
      expect(_hx(uaMessage(kind, t.purpose!, t.signedDigest!)), r['message']);
    }
    // the key's hash is built from its bytes, never taken from the caller
    final k0 = kem[0]['record'] as Map;
    expect(_code(() => poolPaymentKemRecord({...k0, 'kemPkHash': _zeros(32)})), 'UAArgument');
    expect(
      _code(() => poolPaymentRequestRecord({...rows[0]['record'] as Map, 'aK': _zeros(31)})),
      'UAPaymentRequestLength',
    );
  });

  // ZAP-0075's display check, one row of its table each: the equal terms give the digest, each differing term (one at a
  // time, on the Dart side only) is refused with no digest returned. The view key export's row is no struct's: ua-dart-frb's.
  test('display_rows', () {
    void row(String rowName, PoolTyped t, Map shown, Map<String, Map> changed) {
      _shownOk(poolShown(rowName, t, shown), _hx(t.signedDigest!), '$rowName: equal terms');
      for (final e in changed.entries) {
        _shownRefused(poolShown(rowName, t, e.value), '$rowName: ${e.key}');
      }
      _shownRefused(poolShown(rowName, t, {...shown, 'extra': 1}), '$rowName: a term not of the row');
    }

    Map f(PoolTyped t) => {'fields': t.signed};
    final hid = _row('depositHidden/delivery');
    row('hiddenDeposit', hid, f(hid), {
      'transfer fee': {
        'fields': _with(hid.signed, ['statement', 'transfer', 'decoyFee'], '1'),
      },
      'transfer leg': {
        'fields': _with(hid.signed, ['statement', 'transfer', 'legs', 0, 'cOut', 'x0'], _zeros(32)),
      },
      'depositor': {
        'fields': _with(hid.signed, ['statement', 'depositor'], _zeros(32)),
      },
    });
    final pub = _row('depositPublic');
    row('publicDeposit', pub, f(pub), {
      'denomination': {
        'fields': _with(pub.signed, ['denomination'], 999999),
      },
      'nonce': {
        'fields': _with(pub.signed, ['nonce'], 5),
      },
    });
    final rq = _row('ragequit');
    row('ragequit', rq, f(rq), {
      'value': {
        'fields': _with(rq.signed, ['statement', 'amount'], 500001),
      },
      'label': {
        'fields': _with(rq.signed, ['statement', 'label'], _zeros(32)),
      },
    });
    final asp = _row('aspRoot'), token = _T['domain']['verifyingContract'];
    row(
      'aspRoot',
      asp,
      {...f(asp), 'token': token},
      {
        'root': {
          'fields': _with(asp.signed, ['root'], _zeros(32)),
          'token': token,
        },
        'seq': {
          'fields': _with(asp.signed, ['seq'], 13),
          'token': token,
        },
        'token': {...f(asp), 'token': _zeros(20)},
      },
    );
    final ex = _exclusion(_exclOp['message'] as Map);
    row('exclusion', ex, f(ex), {
      'label': {
        'fields': _with(ex.signed, ['label'], _zeros(32)),
      },
      'ref': {
        'fields': _with(ex.signed, ['ref'], _zeros(32)),
      },
      'chain word': {
        'fields': _with(ex.signed, ['chainUid'], _zeros(32)),
      },
    });
    final kr = (_P['kemRecords'] as List).map((r) => poolPaymentKemRecord(r['record'] as Map)).toList();
    row('paymentKemVersion', kr[0], f(kr[0]), {
      'family': {
        'fields': _with(kr[0].signed, ['family'], 2),
      },
      'version': {
        'fields': _with(kr[0].signed, ['version'], 10),
      },
      'kemPkHash': {
        'fields': _with(kr[0].signed, ['kemPkHash'], _zeros(32)),
      },
    });
    row(
      'groupPaymentKemVersion',
      kr[0],
      {...f(kr[0]), 'custodyTerms': true},
      {
        'no custody terms': {...f(kr[0]), 'custodyTerms': false},
        'version': {
          'fields': _with(kr[0].signed, ['version'], 10),
          'custodyTerms': true,
        },
      },
    );
    // registration with payment KEM entries: per family on, the entry's terms, entry for entry
    final regShown = [for (final t in kr) f(t)];
    final reg = poolShownRegistration(kr, regShown);
    expect([reg.refusal, reg.digests?.map(_hx).toList()], [null, kr.map((t) => _hx(t.signedDigest!)).toList()]);
    for (final bad in [
      [
        regShown[0],
        _with(regShown[1], ['fields', 'version'], '1'),
      ],
      [regShown[0]],
    ]) {
      final x = poolShownRegistration(kr, bad);
      expect([x.refusal, x.digests], ['UAArgument', null], reason: 'registration: entry for entry');
    }
    final pr = (_P['rows'] as List).map((r) => poolPaymentRequestRecord(r['record'] as Map)).toList();
    final zeroReq = pr.firstWhere((t) => t.signed!['kemPkHash'] == _zeros(32));
    final keyReq = pr.firstWhere((t) => t.signed!['kemPkHash'] != _zeros(32));
    row(
      'publishedRequest',
      keyReq,
      {...f(keyReq), 'zeroLimit': false},
      {
        'chain': {
          'fields': _with(keyReq.signed, ['chainUid'], _zeros(32)),
          'zeroLimit': false,
        },
        'token': {
          'fields': _with(keyReq.signed, ['token'], '0x${'00' * 19}01'),
          'zeroLimit': false,
        },
        'version': {
          'fields': _with(keyReq.signed, ['kemVersion'], 1),
          'zeroLimit': false,
        },
        'k': {
          'fields': _with(keyReq.signed, ['k'], 6),
          'zeroLimit': false,
        },
        'kemPkHash': {
          'fields': _with(keyReq.signed, ['kemPkHash'], _zeros(32)),
          'zeroLimit': false,
        },
      },
    );
    row(
      'publishedRequest',
      zeroReq,
      {...f(zeroReq), 'zeroLimit': true},
      {
        'the zero word without its stated limit': {...f(zeroReq), 'zeroLimit': false},
      },
    );
    final c = _T['custody'] as Map;
    final dep = poolTypedDepositPublic(_dom(), _depositPublic());
    final r1 = (c['rows'] as List)[0] as Map, payee = r1['depositRecord']['payee'] as Map;
    final m1 = r1['message'] as Map;
    final cus1 = poolTypedCustodyDeposit(_b(m1['msig']), _b(m1['member']), dep, payee);
    row(
      'custody',
      cus1,
      {...f(cus1), 'payee': payee},
      {
        'member': {
          'fields': _with(cus1.signed, ['member'], _zeros(32)),
          'payee': payee,
        },
        'role': {
          'fields': _with(cus1.signed, ['role'], 2),
          'payee': payee,
        },
        'payee recipient': {
          ...f(cus1),
          'payee': _with(payee, ['recipient'], _zeros(32)),
        },
        'payee k': {
          ...f(cus1),
          'payee': _with(payee, ['k'], 3),
        },
        'self for a payee': {...f(cus1), 'payee': null},
      },
    );
    final m2 = (c['rows'] as List)[2]['message'] as Map;
    final cus2 = poolTypedCustody(_b(m2['msig']), _b(m2['member']), 2, _b(m2['recordDigest']));
    row('custody', cus2, f(cus2), {
      'record': {
        'fields': _with(cus2.signed, ['recordDigest'], _zeros(32)),
      },
    });
    // a row named for another struct: refused
    _shownRefused(poolShown('ragequit', asp, f(asp)), 'aspRoot shown as a ragequit');
  });

  // cx-F-9 (ZAP-0075, ZAP-0053 role 1): a built struct is a snapshot. Its maps and bytes cannot be changed after the digest
  // was taken, nor through the caller's own maps; role 1's payee is compared with the signed recordDigest.
  test('built_structs_are_snapshots', () {
    final c = _T['custody'] as Map;
    final r1 = (c['rows'] as List)[0] as Map;
    final payee = Map.of(r1['depositRecord']['payee'] as Map), m1 = r1['message'] as Map;
    final dep = poolTypedDepositPublic(_dom(), _depositPublic());
    final cus = poolTypedCustodyDeposit(_b(m1['msig']), _b(m1['member']), dep, payee);
    final other = _with(payee, ['recipient'], _zeros(32)) as Map;
    final shown = {'fields': cus.signed, 'payee': payee};
    // the caller's payee map changed after building: the record holds what was built
    payee['recipient'] = _zeros(32);
    _shownOk(
      poolShown('custody', cus, {...shown, 'payee': r1['depositRecord']['payee']}),
      _hx(cus.signedDigest!),
      'kept',
    );
    for (final (what, change) in <(String, void Function())>[
      ('record', () => cus.record!['recipient'] = _zeros(32)),
      ('record cleared', () => cus.record!.clear()),
      ('signed', () => cus.signed!['role'] = 2),
      ('digest', () => cus.signedDigest![0] ^= 1),
      ('nested fields', () => (_row('depositHidden/delivery').signed!['statement'] as Map).clear()),
    ]) {
      expect(change, throwsUnsupportedError, reason: what);
    }
    _shownRefused(poolShown('custody', cus, {...shown, 'payee': other}), 'another payee');
    _shownOk(
      poolShown('custody', cus, {...shown, 'payee': r1['depositRecord']['payee']}),
      _hx(cus.signedDigest!),
      'after',
    );
  });

  // No secret in Dart (ZAP-0076's Change of 2026-12-14): the exported names, read from the library's source, hold no
  // signing, derivation, KEM, seal, open, proving or reading call and no call with a seed, key or secret parameter; the
  // dependency list holds no KEM, AEAD or signature package. A scratch export of one such call is the positive control.
  test('dart_holds_no_secret', () {
    final lib = _own('lib/scaas_ua.dart');
    final files = {
      for (final f in ['keydata', 'table', 'ua', 'keccak']) 'src/$f.dart': _own('lib/src/$f.dart'),
      // pool.dart with its part, the PQZ pool's builders (pqz-pool L3 Task 23b)
      'src/pool.dart': _own('lib/src/pool.dart') + _own('lib/src/pqz_pool.dart'),
    };
    final found = noSecretFindings(lib, files, _own('pubspec.yaml'));
    expect(found, isEmpty);
    expect(
      exportedNames(lib, files),
      containsAll([
        'poolTypedDepositHidden',
        'poolShown',
        'poolPaymentRequestRecord',
        'pqzPoolTypedStep1',
        'pqzPoolShown',
      ]),
    );
    // positive controls: one such call exported, one such package depended on
    final scratch = {
      ...files,
      'src/pool.dart': '${files['src/pool.dart']}\nUint8List signPoolStruct(Uint8List key) => key;\n',
    };
    expect(noSecretFindings(lib, scratch, _own('pubspec.yaml')), isNotEmpty);
    final verb = {
      ...files,
      'src/pool.dart': '${files['src/pool.dart']}\nUint8List pqzPoolSignDeposit(Map m) => _k([]);\n',
    };
    expect(noSecretFindings(lib, verb, _own('pubspec.yaml')), ['name pqzPoolSignDeposit']);
    final seeded = {
      ...files,
      'src/pool.dart': '${files['src/pool.dart']}\nUint8List poolBox(Uint8List seed) => seed;\n',
    };
    expect(noSecretFindings(lib, seeded, _own('pubspec.yaml')), isNotEmpty);
    expect(noSecretFindings(lib, files, 'name: x\ndependencies:\n  pointycastle: 3.9.1\n'), isNotEmpty);
  });
}

// --- dart_holds_no_secret's reader of the library's source (test code, kept here so a mutant of the library cannot
// --- change it) ---

/// The names `lib` exports: each `export` directive's `show` list, or every public top-level name of the file.
List<String> exportedNames(String lib, Map<String, String> files) {
  final out = <String>[];
  for (final m in RegExp(r"export\s+'([^']+)'([^;]*);").allMatches(lib)) {
    final show = RegExp(r'show\s+([\s\S]*)').firstMatch(m.group(2)!);
    if (show != null) {
      out.addAll(show.group(1)!.split(',').map((s) => s.trim()).where((s) => s.isNotEmpty));
    } else {
      out.addAll(_topLevel(files[m.group(1)!] ?? (throw StateError('no source for ${m.group(1)}'))).keys);
    }
  }
  return out;
}

/// Public top-level declarations of a source: name -> parameter text ('' for a class, a const or a typedef).
Map<String, String> _topLevel(String src) {
  final out = <String, String>{};
  for (final m in RegExp(r'^(?:class|typedef|enum|extension type)\s+([A-Za-z]\w*)', multiLine: true).allMatches(src)) {
    out[m.group(1)!] = '';
  }
  for (final m in RegExp(r'^(?:final |const )[\w<>?, ]*?\b([a-zA-Z]\w*)\s*=', multiLine: true).allMatches(src)) {
    out[m.group(1)!] = '';
  }
  for (final m in RegExp(r'^[A-Za-z][\w<>?, ()]*?\s([a-zA-Z]\w*)\(', multiLine: true).allMatches(src)) {
    var depth = 1, i = m.end;
    while (i < src.length && depth > 0) {
      if (src[i] == '(') depth++;
      if (src[i] == ')') depth--;
      i++;
    }
    out[m.group(1)!] = src.substring(m.end, i - 1);
  }
  return out;
}

final _verb = RegExp(
  r'^(?:(?:pqz)?pool)?(sign|seal|open|prove|decrypt|encrypt|decaps|encaps|recover|scan|import|export|unlock|withdraw|ragequit|deposit)',
  caseSensitive: false,
);
final _secretWord = RegExp(
  r'seed|secret|private|mnemonic|passphrase|password|nsec|spendkey|viewkey|kemsk',
  caseSensitive: false,
);
final _keyParam = RegExp(r'\b(key|sk|signingKey|signer|ask|nk)\b');
final _depDenied = RegExp(
  r'crypto|pointycastle|sodium|ed25519|secp256k1|ecdsa|elliptic|kyber|mlkem|ml_kem|x25519|aes|chacha|hpke|bip39|bip32|web3',
);

/// The findings of `dart_holds_no_secret` (empty: none); `deriveUA` (a UA id from public key data, CTR-UA-0007) is no
/// secret derivation, so `derive` is denied in every other name.
List<String> noSecretFindings(String lib, Map<String, String> files, String pubspec) {
  final found = <String>[];
  final params = <String, String>{for (final s in files.values) ..._topLevel(s)};
  for (final n in exportedNames(lib, files)) {
    if (_verb.hasMatch(n) || _secretWord.hasMatch(n) || (n.toLowerCase().contains('derive') && n != 'deriveUA')) {
      found.add('name $n');
    }
    final p = params[n] ?? '';
    if (_secretWord.hasMatch(p) || _keyParam.hasMatch(p)) found.add('parameter of $n: $p');
  }
  final deps = RegExp(r'^dependencies:\s*\n((?:[ \t]+.*\n?)*)', multiLine: true).firstMatch(pubspec);
  for (final l in (deps?.group(1) ?? '').split('\n')) {
    final name = l.trim().split(':').first;
    if (name.isNotEmpty && _depDenied.hasMatch(name)) found.add('dependency $name');
  }
  return found;
}
