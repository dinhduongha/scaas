// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// pqz-pool L3 Task 23 (PQP-0115, PQP-0119, RFP-0004): the PQZ pool's command doors through this binding, on pool_test.dart's
// helpers; mirrors clients/ua-cxx/tests/pqz_pool_rows.hpp. Every row of a list is read, its count asserted and its outcome
// compared by code; a refusal gives nothing. Rows that need a secret or fixed randomness go through ua-c's test-only
// library, opened by dart:ffi beside the binding. UNAUDITED.
import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart' show ExternalLibrary;
import 'package:scaas_ua/scaas_ua.dart' as dart_ua;
import 'package:scaas_ua_frb/scaas_ua_frb.dart';
import 'package:test/test.dart';

import 'pool_test.dart' hide main;

const set_ = 'n2304-kmax4096';
// the taxed step B (PPX-0041): counted apart, a set has rows of it for the forms it admits
const payWithTax = 'PqzPoolPayWithTax';
final chain = '0x${'07' * 32}';

/// A file or an answer with every number of 16 digits or more kept as its digits: a u64 is exact.
dynamic exact(String t) =>
    jsonDecode(t.replaceAllMapped(RegExp(r'([:\[,]\s*)(\d{16,})(?=\s*[,\]}])'), (m) => '${m[1]}"${m[2]}"'));
dynamic load_(String name) => exact(File('$repo/smartcontracts/vectors/$name').readAsStringSync());
dynamic qvec(String name) => load_('pqz-pool/$set_/$name');
String want(Map r) => (r['error'] ?? 'accept') as String;

Future<Out> got(Future<String> Function() f) async {
  try {
    return ('accept', exact(await f()));
  } on UAError catch (e) {
    return (outcome(e.code), null);
  }
}

late UaPqzPoolHandles none;
Future<Out> free(String cmd, Object body, [UaPqzPoolHandles? h]) =>
    got(() => pqzPoolCall(cmd: cmd, requestJson: jsonEncode(body), h: h ?? none));
dynamic ok(String ctx, Out o) => o.$1 == 'accept' ? o.$2 : throw StateError('$ctx: ${o.$1}');
Future<dynamic> qok(String cmd, Object body) async => ok(cmd, await free(cmd, body));

final entries = qvec('entries-fixture.json'),
    delivery = qvec('delivery.json'),
    viewkeys = load_('pqz-pool/viewkeys.json');
Map ptoken([Map x = const {}]) => {
  'chainUid': chain,
  'token': '0x${'11' * 20}',
  'set': set_,
  'hashMatrix': 0,
  'poolPsid': entries['tokens'][0]['poolPsid'],
  ...x,
};
Future<Out> import_(String key, String ua, String chainUid, List<UaPqzPoolView> to) => got(() async {
  final k = SecretBytes.take(bytes(key));
  try {
    final (v, a) = await (await W('pq_kat')).pqzPoolViewImport(
      viewKey: k,
      requestJson: jsonEncode({'ua': ua, 'chainUid': chainUid, 'records': viewkeys['kemRecords'], 'readsAgreed': true}),
    );
    to.add(v);
    return a;
  } finally {
    k.dispose();
  }
});
Future<UaPqzPoolView> view(String name, String chainUid) async {
  final h = <UaPqzPoolView>[];
  final r = (viewkeys['viewKeys'] as List).firstWhere((r) => r['name'] == name) as Map;
  final a = ok(name, await import_(r['bytes'] as String, viewkeys['ua'] as String, chainUid, h));
  eq(a['check'], r['check'], name);
  return h.single;
}

Future<UaPqzPoolSpend> spend(Object? ua) async => (await W('pq_kat')).pqzPoolSpend(ua: bytes(ua as String));
final vw = TestDoor.it.wallet('pq_kat');
Out door(String cmd, Object body, [Object? ua]) {
  final (st, o) = TestDoor.it.pqzCall(cmd, body, vw, ua == null ? null : _spend(ua as String));
  return (outcome(st), o);
}

final _spends = <String, ffi.Pointer<ffi.Void>>{};
ffi.Pointer<ffi.Void> _spend(String ua) => _spends[ua] ??= TestDoor.it.pqzSpend(vw, ua);

void main() {
  setUpAll(() async {
    final path = Platform.environment['SCAAS_UA_LIB'] ?? 'rust/target/debug/libscaas_ua_frb.so';
    await ScaasUa.init(externalLibrary: ExternalLibrary.open(path));
    none = await pqzPoolHandlesNew();
  });

  test('surface_is_full', () async {
    var src = File('$repo/clients/ua-rs/src/facade/pqz_pool/cmd.rs').readAsStringSync();
    src = src.substring(src.indexOf('pub const PQZ_POOL_COMMANDS'));
    src = src.substring(0, src.indexOf('\n];'));
    final names = [for (final m in RegExp(r'\bc\(\s*"([A-Za-z]+)",').allMatches(src)) m.group(1)!];
    eq([for (final c in jsonDecode(await pqzPoolCommands()) as List) c['name']], names, 'the list');
    eq(names.length, 58, 'count');
    done();
  });

  test('refusals_at_the_door', () async {
    final body = {'token': ptoken(), 'depositNo': 7};
    await qok('poolLabel', body);
    for (final k in ['seed', 'ask', 'nk', 'rho', 'note']) {
      eq(out(await free('poolLabel', {...body, k: '0x01'})), ['Argument', null], k);
      final t = {
        'token': ptoken({k: '0x01'}),
        'depositNo': 7,
      };
      eq(out(await free('poolLabel', t)), ['Argument', null], k);
    }
    // a viewing handle has no proving, signing or link command; its control: the address both handles answer
    final v = await view('full/default', chain), s = await spend(delivery['payee']);
    for (final c in ['poolWithdraw', 'poolLink', 'poolDepositPublic', 'poolRagequit']) {
      eq((await got(() => v.call(cmd: c, requestJson: '{}', h: none))).$1, 'Argument', c);
    }
    final at = jsonEncode({'token': ptoken(), 'version': 1, 'k': 1});
    eq(
      await v.call(cmd: 'poolAddress', requestJson: at, h: none),
      await s.call(cmd: 'poolAddress', requestJson: at, h: none),
      'address',
    );
    // a key handle a command does not take
    final w = await W('pq_kat'), h = await pqzPoolHandlesNew(), key = await w.pqzKey(account: 0, index: 0);
    h.setPqz(k: key);
    eq((await free('poolLabel', body, h)).$1, 'Argument', 'a handle not taken');
    Future<UaPqzScopedKey> scoped(BigInt v, [int kind = 0x0130]) => walletPqzScopedKey(
      w: w,
      account: 0,
      index: 0,
      ua: Uint8List(32),
      kind: kind,
      chainUid: Uint8List(32),
      token: const [],
      version: v,
    );
    eq(await codeOf(() => scoped((BigInt.one << 64) + BigInt.one)), 'UAArgument', 'a version outside u64');
    eq(await codeOf(() => scoped(BigInt.one)), '', 'the control');
    // MOK-0014: an `msig`'s key is held, never derived; a kind outside u16 is no kind, never its low half
    for (final kind in [0x0120, 65536 + 0x0130]) {
      eq(await codeOf(() => scoped(BigInt.one, kind)), 'UAArgument', '$kind');
    }
    done();
  });

  Future<Map> typed(Map r, [Map x = const {}]) async => await qok('poolTypedData', {
    'struct': r['struct'],
    'domain': r['domain'],
    'message': r['message'] ?? r['value'],
    ...x,
  });

  test('pool_purposes_refused_on_the_digest_door', () async {
    final s = qvec('typed-signer.json'), shown = await typed(s['poolSigned'][0]);
    final meta = await typed(qvec('typed.json')['signed'][0]);
    final k = await (await W('pq_kat')).uaKey(kind: 0x0108, account: 0, index: 0);
    Future<String> sign(Object? tag, Map t) =>
        codeOf(() => k.signUa(purpose: U8Array32(bytes(tag as String)), digest: U8Array32(bytes(t['digest']))));
    for (final tag in [shown['purpose'], s['verifyRequests'][0]['purposeTag']]) {
      eq(await sign(tag, shown), 'UAPurposeUnknown', tag);
    }
    eq(await sign(meta['purpose'], meta), '', 'the control');
    done();
  });

  test('typed_rows', () async {
    final s = qvec('typed-signer.json');
    var n = 0, signs = 0;
    for (final r in [...qvec('typed.json')['signed'], ...qvec('auth.json')['signed'], ...s['poolSigned']]) {
      eq((await typed(r))['digest'], r['digest'], r['struct']);
      for (final x in r['signs'] ?? []) {
        final o = await typed(r, {'kind': x['kind']});
        eq([o['message'], o['purpose']], [x['message'], r['purposeTag']], r['struct']);
        ++signs;
      }
      ++n;
    }
    eq([n, signs], [8, 6], 'typed rows');
    final ty = qvec('typed.json'), th = {for (final r in ty['typehashes']) r['name']: r['typehash']};
    var built = 0, tax = 0;
    for (final r in ty['ctx']) {
      final q = {'struct': r['struct'], 'domain': ty['signed'][0]['domain'], 'message': r['value']};
      r['struct'] == payWithTax ? ++tax : ++built;
      final o = await typed(q);
      eq([o['structHash'], o['typehash']], [r['ctx'], th[r['struct']]], r['struct']);
    }
    eq([built, tax >= 10, th.length], [62, true, 12], 'ctx rows');
    for (final r in s['custody']) {
      final o = await qok('poolTypedCustody', r['value']);
      eq([o['digest'], o['structHash']], [r['digest'], r['hashStruct']], r['name']);
    }
    var role1 = 0; // role 1's record over the deposit's digest and its payee, null for a self-deposit
    for (final r in s['custody']) {
      final c = r['record'] as Map, d = c['deposit'];
      if (d == null) continue;
      final o = await qok('poolTypedCustodyDeposit', {'depositDigest': c['digest'], 'payee': c['payee']});
      eq([o['structHash'], o['typed']['message']], [d['hashStruct'], d['value']], r['name']);
      ++role1;
    }
    eq(role1, 8, 'role-1 custody rows');
    final base = {for (final r in s['verifyRequests']) r['name']: r as Map};
    for (final r in base.values) {
      eq((await qok('poolRequestId', pick(r, ['request'])))['requestId'], r['requestId'], r['name']);
      final o = await qok('poolTypedVerifyRequest', pick(r, ['domain', 'class', 'requestId', 'request']));
      eq(o['digest'], r['digest'], r['name']);
    }
    for (final r in s['verifyRefusals']) {
      final b = {
        ...pick(base[r['of']]!, ['domain', 'request']),
        ...pick(r, ['class', 'requestId']),
      };
      final (st, o) = await free('poolTypedVerifyRequest', b);
      eq([st, o?['digest']], [want(r), r['digest']], r['name']);
    }
    for (final r in s['verifyIds']) {
      final q = {...base[r['of']]!['request'] as Map, r['field']: r['value']};
      eq((await qok('poolRequestId', {'request': q}))['requestId'], r['requestId'], r['field']);
    }
    for (final r in s['verifyWire']) {
      eq((await qok('poolRequestId', pick(r, ['request'])))['requestId'], r['requestId'], r['name']);
    }
    final ns = [
      for (final k in ['custody', 'verifyRequests', 'verifyRefusals', 'verifyIds', 'verifyWire']) s[k].length,
    ];
    eq(ns, [14, 9, 3, 11, 18], 'counts');
    done();
  });

  test('typed_ops_and_payment_rows', () async {
    final ops = load_('typed/typed_ops.json')['ops'];
    void same(Map o, Map d, Map r) =>
        eq([o['digest'], o['structHash'], o['typehash']], [d['digest'], r['structHash'], r['typehash']], r['typehash']);
    var r = ops['UAPqzPoolExclude'], d = r['domains']['gov_router'], dom = d['domain'];
    final exclude = {
      'router': dom['verifyingContract'],
      'chainId': dom['chainId'],
      'chainUid': dom['salt'],
      'message': r['message'],
    };
    same(await qok('poolTypedExclude', exclude), d, r);
    r = ops['UAPqzPoolDepositHidden'];
    d = r['domains']['pqz'];
    dom = d['domain'];
    final at = {'contract': dom['verifyingContract'], 'chainId': dom['chainId'], 'chainUid': dom['salt']};
    same(await typed({'struct': 'UAPqzPoolDepositHidden', 'domain': at, 'message': r['message']}), d, r);
    final p = load_('ua/payment_request.json');
    for (final x in p['rows']) {
      final o = await qok('poolPaymentRequestRecord', pick(x, ['record']));
      eq([o['hash'], o['digest']], [x['hashStruct'], x['digest']], 'request record');
    }
    for (final x in p['kemRecords']) {
      eq((await qok('poolPaymentKemRecord', pick(x, ['record'])))['digest'], x['digest'], 'KEM record');
    }
    eq([p['rows'].length, p['kemRecords'].length], [4, 2], 'counts');
    done();
  });

  test('derivation_rows', () async {
    final d = qvec('derive.json'), s = qvec('seeds.json');
    final psid = {for (final t in entries['tokens']) t['poolConfig']['hashMatrix']: t['poolPsid']};
    for (final r in d['labels']) {
      final m = r['matrix'] == 'p2' ? 1 : 0;
      final t = ptoken({'chainUid': r['chainUid'], 'token': r['token'], 'hashMatrix': m, 'poolPsid': psid[m]});
      final label = [for (final w in r['label']) BigInt.parse('$w').toRadixString(16).padLeft(16, '0')].join();
      final o = await qok('poolLabel', {'token': t, 'depositNo': r['depositNo']});
      eq(o['label'], '0x$label', r['depositNo']);
    }
    eq(d['labels'].length, 6, 'labels');
    var n = 0;
    for (final u in s['ua']) {
      for (final r in u['lines']) {
        eq(ok('line', door('line', {'set': set_, 'ua': u['ua'], 'row': r}))['out'], r['out'], r['line']);
        ++n;
      }
      final vs = u['kem']['versions'] as List;
      eq(
        ok(
          'paymentKem',
          door('paymentKem', {
            'ua': u['ua'],
            'versions': [for (final v in vs) v['version']],
          }),
        ),
        {
          'root': u['kem']['root'],
          'seeds': [for (final v in vs) v['seed']],
        },
        'payment KEM',
      );
    }
    eq(n, 48, 'lines');
    n = 0;
    for (final x in s['chainNotes']) {
      // a note's key chain: ak, o and the payee's a_k
      for (final (i, d) in (x['d_k'] as List).indexed) {
        final body = {
          'set': set_,
          ...pick(x, ['matrix', 'ask', 'nk']),
          'd': d,
        };
        eq(ok('chain', door('chain', body)), {'ak': x['ak'], 'o': x['o'], 'a': x['a_k'][i]}, x['matrix']);
        ++n;
      }
    }
    eq(n, 4, 'chain notes');
    done();
  });

  // `view_key_bytes_cross_as_a_secret_buffer`: import and export take and give a `SecretBytes`, the JSON answer holds none of
  // the bytes (the Rust side of the rule: `secrets_never_cross_the_codec`)
  test('view_key_rows', () async {
    for (final r in viewkeys['viewKeyMalformed']) {
      final h = <UaPqzPoolView>[];
      final (st, _) = await import_(r['bytes'], r['ua'], chain, h);
      eq([st, h.length], [want(r), st == 'accept' ? 1 : 0], r['name']);
    }
    final s = await spend(viewkeys['ua']);
    Future<String> exported(Map b) => codeOf(() => s.viewKeyExport(requestJson: jsonEncode(b)));
    for (final r in viewkeys['viewKeys']) {
      final body = {
        for (final k in ['tier', 'dedications', 'version', 'knownVersions'])
          if (r[k] != null) k: r[k],
      };
      final text = await s.call(cmd: 'poolViewKeyExport', requestJson: jsonEncode(body), h: none);
      final shown = exact(text) as Map;
      eq([shown.length, shown['terms']['check']], [1, r['check']], r['name']);
      eq(await exported(body), 'UAArgument', 'unconfirmed');
      final SecretBytes key = await s.viewKeyExport(requestJson: jsonEncode({...body, 'confirmed': shown['terms']}));
      eq(hx(SecretBytes.view(key)), r['bytes'], r['name']);
      key.dispose();
      final other = {...shown['terms'] as Map, 'publishStep': 'another line'};
      eq(await exported({...body, 'confirmed': other}), 'UAPolicyRefused', 'other terms');
    }
    eq([viewkeys['viewKeyMalformed'].length, viewkeys['viewKeys'].length], [32, 6], 'counts');
    done();
  });

  test('wire_rows', () async {
    final q = qvec('requests.json');
    for (final r in q['requests']) {
      final (st, o) = await free('poolRequestRead', {'request': r['fields'], 'origin': r['origin']});
      eq(st, want(r), r['name']);
      if (o != null) eq([num_(o['kemVersion']), o['k']], [num_(r['kemVersion']), r['k']], r['name']);
    }
    for (final r in q['resends']) {
      final (st, o) = await free('poolResendRead', {'resend': r['fields']});
      eq(st, want(r), r['name']);
      if (o != null) eq([num_(o['depositNo']), o['leafIndex']], [num_(r['depositNo']), r['leafIndex']], r['name']);
    }
    eq([q['requests'].length, q['resends'].length], [57, 19], 'counts');
    done();
  });

  // the registry's storage words of payment KEM family 2: each outcome; a built request is the payee's own, at the record's k
  // and aK (requests.json's published rows at the set the generator read, each below every set's q)
  test('published_request_rows', () async {
    final s = load_('ua/payment_request_state_family2.json');
    final ak = {
      for (final r in load_('pqz-pool/n2048-kmax1024/requests.json')['requests']) r['name']: r['fields']['aK'],
    };
    final token = ptoken({'chainUid': s['chainUid'], 'token': s['token']});
    for (final r in s['rows']) {
      final (st, o) = await free('poolPublishedRequest', {
        'token': token,
        for (final k in ['words', 'code', 'payee', 'seq', 'agreed']) k: r[k],
      });
      eq(st == 'accept' ? 'built' : st, r['outcome'], r['name']);
      if (o == null) continue;
      final q = o['request'], top = r['name'] == 'secp256k1/k-max';
      eq(
        [q['recipient'], q['kemVersion'], q['k'], q['aK']],
        [
          r['payee'],
          '0x0000000000000001',
          top ? '0xffffffff' : '0x00000001',
          ak[top ? 'published/k-max' : 'published/genuine'],
        ],
        r['name'],
      );
    }
    eq(s['rows'].length, 25, 'published');
    done();
  });

  // an ASP's list on both hash instances: the root and the followed path, or the refusal
  test('asp_rows', () async {
    final d = qvec('trees.json');
    final psid = {for (final t in entries['tokens']) t['poolConfig']['hashMatrix']: t['poolPsid']};
    String elem(Object? v) =>
        '0x${[for (final w in v as List) BigInt.parse('$w').toRadixString(16).padLeft(16, '0')].join()}';
    for (final r in d['asp']) {
      final m = r['matrix'] == 'p2' ? 1 : 0, p = r['path'];
      final (st, o) = await free('poolAspTree', {
        'token': ptoken({'chainUid': d['chainUid'], 'token': d['token'], 'hashMatrix': m, 'poolPsid': psid[m]}),
        'list': [
          for (final x in r['list']) {'position': x['position'], 'label': elem(x['label'])},
        ],
        if (p != null) 'follow': {'index': p['index']},
      });
      eq(st, want(r), r['name']);
      if (o == null) continue;
      final path = p == null
          ? null
          : {
              'index': p['index'],
              'leaf': elem(p['leaf']),
              'siblings': [for (final x in p['siblings']) elem(x)],
            };
      eq([o['root'], o['path']], [elem(r['root']), path], r['name']);
    }
    eq(d['asp'].length, 12, 'asp');
    done();
  });

  test('delivery_rows', () async {
    final payee = delivery['payee'], payer = delivery['payer'];
    // refused by a length or by the anchor the pages give, before the KEM key is used
    const before = {
      'kemCt/short',
      'kemCt/long',
      'sealedNote/short',
      'sealedNote/long',
      'anchor/word-q',
      'anchor/not-given',
      'anchor/leaf-not-given',
    };
    int uses() => int.parse(num_(ok('counters', door('counters', {}))['kemUses']));
    for (final r in delivery['deliveries']) {
      final n = uses();
      final (st, o) = door('open', {'row': r}, payee);
      eq([st, uses() - n], [want(r), before.contains(r['name']) ? 0 : 1], '${r['name']} key uses');
      if (o == null) continue;
      eq(pick(o, ['v', 'k']), pick(r['opened'], ['v', 'k']), r['name']);
      const parts = ['kemCt', 'sealedNote', 'creatorMemo'];
      eq(pick(ok('seal', door('seal', {'row': r}, payer)), parts), pick(r, parts), r['name']);
    }
    for (final r in delivery['memos']) {
      final (st, o) = door('memoOpen', {'row': r}, payer);
      eq(st, want(r), r['name']);
      if (o != null) eq(o['a'], r['opened']['a'], r['name']);
    }
    eq([delivery['deliveries'].length, delivery['memos'].length], [20, 13], 'counts');
    done();
  });

  /// The fields the test door makes the bodies of entries-fixture.json's first mds token from.
  final mds = (entries['tokens'] as List).firstWhere((t) => t['poolConfig']['hashMatrix'] == 0) as Map;
  final entriesBodies = {
    'token': ptoken({'chainUid': entries['chainUid'], 'token': mds['address'], 'poolPsid': mds['poolPsid']}),
    'domain': {'contract': mds['address'], 'chainId': entries['chainId'], 'chainUid': entries['chainUid']},
    'denomination': 1000000,
  };

  // each key handle accepted in its slot, refused in the others on the same body; the auditor's key is its scope's own
  test('key_handles_in_their_slots', () async {
    final ua = delivery['payee'] as String, w = await W('pq_kat');
    final body = ok('keyed', door('keyed', {...entriesBodies, 'ua': ua}, ua));
    final auditor = await walletPqzScopedKey(
      w: w,
      account: 0,
      index: 0,
      ua: bytes(ua),
      kind: 0x0130,
      chainUid: bytes(entries['chainUid']),
      token: bytes(mds['address']),
      version: BigInt.two,
    );
    eq(hx(auditor.pk()), body['pk'], "the scope's own key");
    final signer = await w.uaKey(kind: 0x0131, account: 0, index: 0), pqz = await w.pqzKey(account: 0, index: 0);
    final hs = [for (var i = 0; i < 5; ++i) await pqzPoolHandlesNew()]; // signers, auditor, PQZ, UA, none
    hs[0].pushSigner(k: signer);
    hs[1].setAuditor(k: auditor);
    hs[2].setPqz(k: pqz);
    hs[3].setUa(k: signer);
    for (final (own, cmd, field) in [(0, 'poolSignAspRoot', 'signAspRoot'), (1, 'poolLinkRead', 'linkRead')]) {
      for (final (i, h) in hs.indexed) {
        final (st, o) = await free(cmd, body[field], h);
        eq([cmd, i, st], [cmd, i, i == own ? 'accept' : 'Argument'], 'slot');
        if (own == 1 && i == 1) eq(num_(o['depositNo']), '7', 'the deposit number');
      }
    }
    done();
  });

  test('proves_and_reads', () async {
    final ua = delivery['payee'];
    final body = ok('bodies', door('bodies', entriesBodies, ua));
    final withdraw = jsonEncode(body['withdraw']), recover = jsonEncode(body['recover']);
    final s = await spend(ua), v = await view('full/default', entries['chainUid']);
    final other = await view('full/default', chain);
    final o = ok('withdraw', await got(() => s.call(cmd: 'poolWithdraw', requestJson: withdraw, h: none)));
    eq(num_(o['op']['amount']), '400', 'amount');
    eq((o['proof'] as String).length > 1000, true, 'a proof');
    eq(
      (await got(() => v.call(cmd: 'poolWithdraw', requestJson: withdraw, h: none))).$1,
      'Argument',
      'a view proves nothing',
    );
    for (final r in [
      await got(() => s.call(cmd: 'poolRecover', requestJson: recover, h: none)),
      await got(() => v.call(cmd: 'poolRecover', requestJson: recover, h: none)),
    ]) {
      final l = ok('recover', r)['lines'][0];
      eq([l['end'], num_(l['notes'][0]['v'])], ['live', '1000000'], 'the note');
    }
    eq(
      (await got(() => other.call(cmd: 'poolRecover', requestJson: recover, h: none))).$1,
      'Argument',
      "another chain's handle",
    );
    done();
  });

  // Task 23b (PQP-0115's Change of 2026-12-14): for each signing call, the signature this binding returns verifies under the
  // key over the digest ua-dart built from the same named fields, and over no digest of a field changed on the Dart side.
  test('signing_path', () async {
    final w0 = await W('pq_kat'), key = await w0.uaKey(kind: 0x0131, account: 0, index: 0);
    final kq = await w0.pqzKey(account: 0, index: 0);
    final kd = key.keyData(), ua = hx(dart_ua.deriveUA(0x0131, kd));
    final t = (entries['tokens'] as List).firstWhere((t) => t['poolConfig']['hashMatrix'] == 0), token = t['address'];
    final chainUid = entries['chainUid'], chainId = entries['chainId'];
    final pool = ptoken({'chainUid': chainUid, 'token': token, 'poolPsid': t['poolPsid']});
    final dom = {'contract': token, 'chainId': chainId, 'chainUid': chainUid};
    final at = dart_ua.PqzPoolDomain(bytes(token), BigInt.parse('$chainId'), bytes(chainUid), set_);
    final own = {'token': token, 'chainUid': chainUid}, by = {'ua': 0};
    Map less(Map m, List<String> ks) => {...m}..removeWhere((k, _) => ks.contains(k));
    var n = 0;
    void verifies(String row, dart_ua.PoolTyped built, dart_ua.PoolTyped changed, Object? sig) {
      bool over(dart_ua.PoolTyped x) =>
          ok(
                'verify',
                door('verify', {
                  'kind': 0x0131,
                  'keyData': hx(kd),
                  'message': hx(dart_ua.uaMessage(0x0131, x.purpose!, x.signedDigest!)),
                  'signature': sig,
                }),
              )['ok']
              as bool;
      eq([over(built), over(changed)], [true, false], row);
      ++n;
    }

    final h = await pqzPoolHandlesNew();
    h.pushSigner(k: key);
    Future<dynamic> sign(String cmd, Map body, [UaPqzPoolHandles? hh]) async => ok(cmd, await free(cmd, body, hh ?? h));
    final word = '0x${'00000000000000ab' * 4}';

    // the ASP root
    final asp = {
      'root': {'w0': word, 'w1': word},
      'batch': 0,
      'nonce': 3,
      'validUntilBlock': 900,
    };
    final a = await sign('poolSignAspRoot', {
      'domain': dom,
      'root': {...asp, ...own},
      'shown': {...asp, ...own, 'chainId': chainId, 'root': '$word${word.substring(2)}'},
      'by': by,
    });
    verifies(
      'aspRoot',
      dart_ua.pqzPoolTypedAspRoot(at, asp),
      dart_ua.pqzPoolTypedAspRoot(at, {...asp, 'nonce': 4}),
      a['ua']['signature'],
    );

    // the public deposit, a self-deposit of this handle
    final s = await spend(ua);
    Future<dynamic> own_(String cmd, Map body, [UaPqzPoolHandles? hh]) async =>
        ok(cmd, await got(() => s.call(cmd: cmd, requestJson: jsonEncode(body), h: hh ?? h)));
    final terms = {'denomination': 1000000, 'batch': 0, 'nonce': 1, 'validUntilBlock': 900};
    final d = await own_('poolDepositPublic', {
      'token': pool,
      'domain': dom,
      'modes': {'creator': false, 'namedAsp': false, 'readsAgreed': true},
      ...terms,
      'shown': {...terms, ...own, 'chainId': chainId, 'depositor': ua, 'creator': false},
      'lines': [],
      'by': by,
    });
    final dep = less(d['deposit'], ['chainUid', 'token']);
    verifies(
      'publicDeposit',
      dart_ua.pqzPoolTypedPublicDeposit(at, dep),
      dart_ua.pqzPoolTypedPublicDeposit(at, {...dep, 'denomination': 1000001}),
      d['signature']['ua']['signature'],
    );

    // the ragequit: the signature binds the proof's bytes, whatever they are
    final op = {
      ...less(qvec('auth.json')['signed'][0]['value']['op'], ['chainUid', 'token']),
      'depositor': ua,
    };
    final rq = await sign('poolSignRagequit', {
      'domain': dom,
      'op': {...op, ...own},
      'proof': '0x0102',
      'shown': {
        ...own,
        'chainId': chainId,
        'depositor': ua,
        'depositNo': op['depositNo'],
        'validUntilBlock': op['validUntilBlock'],
        'payout': {
          'public': {'value': op['amount']},
        },
      },
      'by': by,
    });
    verifies(
      'ragequit',
      dart_ua.pqzPoolTypedRagequit(at, {'op': op, 'proof': '0x0102'}),
      dart_ua.pqzPoolTypedRagequit(at, {'op': op, 'proof': '0x0103'}),
      rq['ua']['signature'],
    );

    // the exclusion, from this key's UA
    final x = load_('typed/typed_ops.json')['ops']['UAPqzPoolExclude'], xd = x['domains']['gov_router']['domain'];
    final m = {...x['message'] as Map, 'from': ua};
    final e = await sign('poolSignExclude', {
      'router': xd['verifyingContract'],
      'chainId': xd['chainId'],
      'chainUid': xd['salt'],
      'message': m,
      'shown': {
        'op': 'UAPqzPoolExclude',
        'contract': xd['verifyingContract'],
        'chainId': xd['chainId'],
        'chainUid': xd['salt'],
        'message': m,
        'maxFee': m['fee'],
        'now': 1,
        'maxWindow': m['validUntil'],
      },
    });
    dart_ua.PoolTyped ex(Map m) => dart_ua.pqzPoolTypedExclude(
      bytes(xd['verifyingContract']),
      BigInt.parse('${xd['chainId']}'),
      bytes(xd['salt']),
      m,
    );
    verifies('exclusion', ex(m), ex({...m, 'depositNo': 99}), e['signature']);

    // the payment KEM record of family 2, version 1, and the published request at k = 1, both kemPkHash words
    final kem = await w0.paymentKemKey(ua: bytes(ua), family: 2, version: BigInt.one), hash = hx(kem.kemPkHash());
    final kh = await pqzPoolHandlesNew();
    kh.setUa(k: key);
    final uh = await pqzPoolHandlesNew();
    uh.setUa(k: key);
    kh.setPaymentKem(k: kem);
    final rec = {'ua': ua, 'family': 2, 'version': 1, 'kemPk': hx(kem.kemPk())};
    final k = await sign('poolSignPaymentKemRecord', {
      'shown': {'family': 2, 'version': 1, 'kemPkHash': hash, 'custodyTerms': false},
    }, kh);
    verifies(
      'paymentKemRecord',
      dart_ua.poolPaymentKemRecord(rec),
      dart_ua.poolPaymentKemRecord({...rec, 'version': 2}),
      k['signature'],
    );
    final ak = (await own_('poolAddress', {'token': pool, 'version': 1, 'k': 1}, none))['address'];
    for (final kemPkHash in [hash, zeros(32)]) {
      final r = {'ua': ua, 'family': 2, ...own, 'seq': 0, 'kemVersion': 1, 'kemPkHash': kemPkHash, 'k': 1, 'aK': ak};
      final q = await own_('poolSignPaymentRequest', {
        'token': pool,
        'record': r,
        'read': {'kemPkHash': hash, 'requestCount': 0, 'readsAgreed': true},
        'shown': {...own, 'version': 1, 'k': 1, 'kemPkHash': kemPkHash, 'zeroLimit': kemPkHash == zeros(32)},
      }, uh);
      verifies(
        'paymentRequest $kemPkHash',
        dart_ua.poolPaymentRequestRecord(r),
        dart_ua.poolPaymentRequestRecord({...r, 'k': 2}),
        q['signature'],
      );
    }

    // a custody attestation (role 2): this member's seed made the group's payment KEM version
    final msig = qvec('typed-signer.json')['custodyMsig']['id'] as String, g = await spend(msig);
    final gk = await w0.paymentKemKey(ua: bytes(msig), family: 2, version: BigInt.one);
    final grec = {'ua': msig, 'family': 2, 'version': 1, 'kemPk': hx(gk.kemPk())};
    Future<dynamic> group(String cmd, Map body, UaPqzPoolHandles hh) async =>
        ok(cmd, await got(() => g.call(cmd: cmd, requestJson: jsonEncode(body), h: hh)));
    final body = {
      'record': {
        'kemRecord': {...grec, 'kemPkHash': hx(gk.kemPkHash())},
      },
    };
    final c = await group('poolCustodyAttest', {
      ...body,
      'shown': {'msig': msig, 'member': ua, 'role': 2},
      'confirmed': (await group('poolCustodyDecode', body, none))['record'],
    }, h);
    dart_ua.PoolTyped custody(Map r) =>
        dart_ua.pqzPoolTypedCustody(bytes(msig), bytes(ua), dart_ua.poolPaymentKemRecord(r));
    verifies('custody', custody(grec), custody({...grec, 'version': 2}), c['attestation']['signature']);

    // step 1 of a hidden deposit from an account one public shield funded, relayed: its `PqzAuth`, then the envelope around it
    final pk = kq.pk(), at20 = '0x${'c1' * 20}';
    String w(Object v) => '0x${BigInt.parse('$v').toRadixString(16).padLeft(64, '0')}';
    String pad(Object? a) => '0x${'00' * 12}${(a as String).substring(2)}';
    final account = {
      ...own,
      'ua': ua,
      'block': 5,
      'psid': '0x${(qvec('step1.json')['rows'][0]['stmt'] as String).substring(66, 130)}',
      'account': [w(1), zeros(32), zeros(32), zeros(32)],
      'pending': [
        {'index': 0, 'word': '0x${'00' * 12}${w(1000).substring(50)}${'00' * 4}${w(4).substring(50)}'},
      ],
      'accWords': [],
      'sendCounterWord': zeros(32),
      'keyVersion': 0,
      'keyVersions': '0x${'00' * 15}01${'00' * 16}',
      'blobs': [
        {'address': at20, 'code': '0x00${hx(pk).substring(2)}'},
      ],
      'keyRecord': '0x${'00' * 11}01${'c1' * 20}',
    };
    // mode 0x23: the relayer, the fee recipient and the fee bound
    final relayer = '0x${'aa' * 20}', feeTo = '0x${'bb' * 20}';
    final relay = {
      'from': ua,
      'batch': '4',
      'nonce': '9',
      'validUntil': '1900000100',
      'mode': 0x23,
      'relayer': relayer,
      'fee': '5',
      'feeRecipient': feeTo,
    };
    final binding = hx(
      dart_ua.keccak256([
        dart_ua.keccak256([utf8.encode('SCAAS-PQZ-UA-ENVELOPE-V1')]),
        for (final x in [
          w(chainId),
          chainUid,
          pad(token),
          ua,
          w(4),
          w(9),
          w(1900000100),
          w(0x23),
          pad(relayer),
          w(5),
          pad(feeTo),
        ])
          bytes(x as String),
      ]),
    );
    final step1 = {
      'pool': dom,
      'registry': '0x${'22' * 20}',
      'depositor': ua,
      'amount': 400,
      'fee': 7,
      'beneficiary': '0x${'be' * 32}',
      'shieldIn': 0,
      'auditor': false,
      'mode': 'bundle',
      'verification': 'precompile',
      'envelope': binding,
      'validUntilBlock': 900,
    };
    final sh = await pqzPoolHandlesNew();
    sh.pushSigner(k: key);
    sh.setPqz(k: kq);
    final hid = await own_('poolDepositHidden', {
      'token': pool,
      'modes': {'creator': false, 'namedAsp': false, 'readsAgreed': true},
      'account': account,
      'terms': step1,
      'shown': {
        'terms': step1,
        'lines': ['step2Unsigned'],
      },
      'by': by,
    }, sh);
    // the commitment's words, as the typed structs name them
    final c64 = (hid['commitment'] as String).substring(2),
        commitment = {'w0': '0x${c64.substring(0, 64)}', 'w1': '0x${c64.substring(64)}'};
    final fold = {
      // the named auditor's three words too: a pool deposit names none, `pqzPoolTypedStep1` writes them zero (ABS-0009)
      'auth': less(hid['auth'], [
        ...['op', 'chainId', 'token', 'chainUid', 'memoHash'],
        ...['auditorUA', 'auditorKeyVersion', 'auditorCheck'],
      ]),
      'opMemoHash': hid['opMemoHash'],
      'commitment': commitment,
      'delivery': hid['delivery'],
    };
    verifies(
      'step1',
      dart_ua.pqzPoolTypedStep1(at, fold),
      dart_ua.pqzPoolTypedStep1(at, {...fold, 'opMemoHash': zeros(32)}),
      hid['signature']['ua']['signature'],
    );
    // the statement ends `u, vTo, vFrom` without an auditor
    final st = bytes(hid['stmt']), end = st.length, u = end - 256 - pk.length;
    const noOpening = {
      'mlkemCt': '0x',
      'x25519Eph': '0x0000000000000000000000000000000000000000000000000000000000000000',
      'sealedSeed': '0x',
    };
    final env = {
      ...relay,
      'args': {
        'p': hid['p'],
        'validUntilBlock': 900,
        'shieldIn': 0,
        'fromUA': ua,
        'keyVersion': hid['keyVersion'],
        'toUA': hid['auth']['to'],
        'beneficiaryUA': step1['beneficiary'],
        'salt': hid['salt'],
        'ownTag': hid['ownTag'],
        'u': hx(st.sublist(u, end - 256)),
        'vTo': hx(st.sublist(end - 256, end - 128)),
        'vFrom': hx(st.sublist(end - 128)),
        'vAuditor': '0x',
        'uFrom': '0x',
        'sealedMemo': '0x',
        'openingTo': noOpening,
        'openingAuditor': noOpening,
      },
      'commitment': commitment,
      'delivery': hid['delivery'],
      'proof': hid['proof'],
      'accHint': '0x',
    };
    final es = await sign('poolSignEnvelope', {
      'domain': dom,
      'stmt': hid['stmt'],
      'message': env,
      'step1': {'shown': hid['digest']},
      'shown': {
        'op': 'UAPqzPoolDepositHidden',
        'contract': token,
        'chainId': chainId,
        'chainUid': chainUid,
        'message': env,
        'maxFee': '6',
        'feeRecipient': feeTo,
        'relayer': relayer,
        'now': 1900000000,
        'maxWindow': 3600,
      },
      'by': by,
    });
    verifies(
      'envelope',
      dart_ua.pqzPoolTypedEnvelope(at, env),
      dart_ua.pqzPoolTypedEnvelope(at, {...env, 'nonce': '10'}),
      es['ua']['signature'],
    );
    eq(n, 10, 'signing rows');
    done();
  });
}
