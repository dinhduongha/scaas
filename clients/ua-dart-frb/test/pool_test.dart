// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// zether-pool L3 Task 25 (ZAP-0076, ZAP-0079): the pool's command doors through this binding; mirrors
// clients/ua-cxx/tests/pool_test.cpp. The rows whose expected value is a public output go through the product library; the
// rows that need fixed randomness, the test string or a secret's value go through ua-c's test-only library (controller call
// 25d: clients/ua-c/target/vectors/debug, or SCAAS_UA_C_VECTORS_LIB), opened by dart:ffi beside the binding, never by it
// (load() refuses its feature bits). A missing test-only library is a failure, never a skip. Each list's count is asserted;
// each refusal's exact code is read. The tests run in order: the proving keys' refusals before any load. Needs the native
// library: (cd rust && cargo build) -> rust/target/debug/libscaas_ua_frb.so, or SCAAS_UA_LIB. UNAUDITED.
import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:math' show min;
import 'dart:typed_data';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart' show ExternalLibrary;
import 'package:scaas_ua/scaas_ua.dart' as dart_ua;
import 'package:scaas_ua_frb/scaas_ua_frb.dart';
import 'package:test/test.dart';

final repo = '../..';
dynamic readJson(String path) => jsonDecode(File('$repo/$path').readAsStringSync());
dynamic vec(String name) => readJson('smartcontracts/vectors/$name');
dynamic pvec(String name) => vec('zether-pool/$name');

Uint8List bytes(String s) {
  final h = s.startsWith('0x') ? s.substring(2) : s;
  return Uint8List.fromList([for (var i = 0; i < h.length; i += 2) int.parse(h.substring(i, i + 2), radix: 16)]);
}

String hx(List<int> b) => '0x${b.map((x) => x.toRadixString(16).padLeft(2, '0')).join()}';
String zeros(int n) => '0x${'00' * n}';
SecretBytes secs(String s) => SecretBytes.take(Uint8List.fromList(utf8.encode(s)));

// --- comparison: got and want as JSON with sorted keys; the message names both (a mutant's kill text reads it) ---

String canon(Object? v) {
  if (v is List) return '[${v.map(canon).join(',')}]';
  if (v is Map) {
    final ks = v.keys.map((k) => '$k').toList()..sort();
    return '{${ks.map((k) => '${jsonEncode(k)}:${canon(v[k])}').join(',')}}';
  }
  return jsonEncode(v);
}

final errs = <String>[];
void eq(Object? got, Object? want, Object? ctx) {
  if (canon(got) != canon(want)) errs.add('$ctx: got ${canon(got)}, want ${canon(want)}');
}

void fail_(String m) => errs.add(m);

/// A list's row count (RFP-0004 item 1), at once: a row of a shape the reader does not know must not crash the loop
/// before the count is reported.
void count(Object? rows, int n, String ctx) {
  final got = (rows as List).length;
  if (got != n) fail('$ctx: got $got, want $n');
}

void done() {
  final e = List.of(errs);
  errs.clear();
  if (e.isNotEmpty) fail(e.join('\n'));
}

/// A JSON number or a decimal string as its digits, the rows' two forms of one value.
String num_(Object? v) => '$v';
int bit(Object? v) => (v == true || (v is! bool && num_(v) == '1')) ? 1 : 0;
Map<String, dynamic> pick(Map r, List<String> keys) => {for (final k in keys) k: r[k]};
Map<String, dynamic> merge(Map a, Map b) => {...a, ...b};
String outcome(String st) => st.isEmpty ? 'accept' : st.substring(2);

/// An answer: (the error code or "", the value or null).
typedef Out = (String, dynamic);
Future<Out> pj(Future<String> Function() f) async {
  try {
    return ('', jsonDecode(await f()));
  } on UAError catch (e) {
    return (e.code, null);
  }
}

List<Object?> out(Out o) => [o.$1, o.$2];
Future<String> codeOf(Future<void> Function() f) async {
  try {
    await f();
  } on UAError catch (e) {
    return e.code;
  }
  return '';
}

// --- 256-bit words ---

final r_ = BigInt.parse('73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001', radix: 16);
const rHex = '0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001';
const rMinus1 = '0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000';
BigInt big(String h) => BigInt.parse(h.substring(2), radix: 16);
String word(BigInt x) => '0x${x.toRadixString(16).padLeft(64, '0')}';

// --- ua-c's test-only library (its own C ABI, through dart:ffi: its symbols stay apart from this binding's) ---

typedef _Call = int Function(
  ffi.Pointer<ffi.Void>,
  ffi.Pointer<ffi.Void>,
  ffi.Pointer<ffi.Uint8>,
  ffi.Pointer<ffi.Uint8>,
  ffi.Pointer<ffi.Uint8>,
  ffi.Pointer<ffi.Size>,
);

class TestDoor {
  TestDoor._(this.lib) {
    final libc = ffi.DynamicLibrary.process();
    _malloc = libc.lookupFunction<ffi.Pointer<ffi.Void> Function(ffi.Size), ffi.Pointer<ffi.Void> Function(int)>(
      'malloc',
    );
    _free = libc.lookupFunction<ffi.Void Function(ffi.Pointer<ffi.Void>), void Function(ffi.Pointer<ffi.Void>)>('free');
    features = lib.lookupFunction<ffi.Uint64 Function(), int Function()>('scaas_ua_features');
    _statusName = lib.lookupFunction<ffi.Pointer<ffi.Uint8> Function(ffi.Int32), ffi.Pointer<ffi.Uint8> Function(int)>(
      'scaas_ua_status_name',
    );
    _fromMnemonic = lib
        .lookupFunction<
          ffi.Int32 Function(ffi.Pointer<ffi.Uint8>, ffi.Pointer<ffi.Uint8>, ffi.Pointer<ffi.Pointer<ffi.Void>>),
          int Function(ffi.Pointer<ffi.Uint8>, ffi.Pointer<ffi.Uint8>, ffi.Pointer<ffi.Pointer<ffi.Void>>)
        >('scaas_ua_wallet_from_mnemonic');
    _walletFree = lib.lookupFunction<ffi.Void Function(ffi.Pointer<ffi.Void>), void Function(ffi.Pointer<ffi.Void>)>(
      'scaas_ua_wallet_free',
    );
    _poolSpend = lib
        .lookupFunction<
          ffi.Int32 Function(
            ffi.Pointer<ffi.Void>,
            ffi.Pointer<ffi.Uint8>,
            ffi.Pointer<ffi.Uint8>,
            ffi.Pointer<ffi.Uint8>,
            ffi.Pointer<ffi.Pointer<ffi.Void>>,
          ),
          int Function(
            ffi.Pointer<ffi.Void>,
            ffi.Pointer<ffi.Uint8>,
            ffi.Pointer<ffi.Uint8>,
            ffi.Pointer<ffi.Uint8>,
            ffi.Pointer<ffi.Pointer<ffi.Void>>,
          )
        >('scaas_ua_wallet_pool_spend');
    _spendFree = lib.lookupFunction<ffi.Void Function(ffi.Pointer<ffi.Void>), void Function(ffi.Pointer<ffi.Void>)>(
      'scaas_ua_pool_spend_free',
    );
    _call = lib
        .lookupFunction<
          ffi.Int32 Function(
            ffi.Pointer<ffi.Void>,
            ffi.Pointer<ffi.Void>,
            ffi.Pointer<ffi.Uint8>,
            ffi.Pointer<ffi.Uint8>,
            ffi.Pointer<ffi.Uint8>,
            ffi.Pointer<ffi.Size>,
          ),
          _Call
        >('scaas_ua_vectors_pool_call');
    _keccak = lib
        .lookupFunction<
          ffi.Int32 Function(ffi.Pointer<ffi.Uint8>, ffi.Size, ffi.Pointer<ffi.Uint8>),
          int Function(ffi.Pointer<ffi.Uint8>, int, ffi.Pointer<ffi.Uint8>)
        >('scaas_ua_keccak256');
  }
  // the PQZ pool's twins (test/pqz_pool_test.dart)
  late final _pqzCall = lib
      .lookupFunction<
        ffi.Int32 Function(
          ffi.Pointer<ffi.Void>,
          ffi.Pointer<ffi.Void>,
          ffi.Pointer<ffi.Uint8>,
          ffi.Pointer<ffi.Uint8>,
          ffi.Pointer<ffi.Uint8>,
          ffi.Pointer<ffi.Size>,
        ),
        _Call
      >('scaas_ua_vectors_pqz_pool_call');
  late final _pqzPoolSpend = lib
      .lookupFunction<
        ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Uint8>, ffi.Pointer<ffi.Pointer<ffi.Void>>),
        int Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Uint8>, ffi.Pointer<ffi.Pointer<ffi.Void>>)
      >('scaas_ua_wallet_pqz_pool_spend');

  final ffi.DynamicLibrary lib;
  late final int Function() features;
  late final ffi.Pointer<ffi.Void> Function(int) _malloc;
  late final void Function(ffi.Pointer<ffi.Void>) _free;
  late final ffi.Pointer<ffi.Uint8> Function(int) _statusName;
  late final int Function(ffi.Pointer<ffi.Uint8>, ffi.Pointer<ffi.Uint8>, ffi.Pointer<ffi.Pointer<ffi.Void>>)
  _fromMnemonic;
  late final void Function(ffi.Pointer<ffi.Void>) _walletFree;
  late final int Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Pointer<ffi.Uint8>,
    ffi.Pointer<ffi.Pointer<ffi.Void>>,
  )
  _poolSpend;
  late final void Function(ffi.Pointer<ffi.Void>) _spendFree;
  late final _Call _call;
  late final int Function(ffi.Pointer<ffi.Uint8>, int, ffi.Pointer<ffi.Uint8>) _keccak;

  static TestDoor? _the;
  static TestDoor get it {
    if (_the != null) return _the!;
    final p = Platform.environment['SCAAS_UA_C_VECTORS_LIB'] ?? '../ua-c/target/vectors/debug/libscaas_ua_c.so';
    final d = TestDoor._(ffi.DynamicLibrary.open(p));
    if (d.features() & UaFeature.vectors == 0)
      throw StateError('testdoor: the test-only library is not a vectors build');
    _the = d;
    final (st, _) = d.call('unlock', {});
    if (st.isNotEmpty) throw StateError('testdoor: unlock $st');
    return d;
  }

  ffi.Pointer<ffi.Uint8> _bytes(List<int> b) {
    final p = _malloc(b.length + 1).cast<ffi.Uint8>();
    final v = p.asTypedList(b.length + 1);
    v.setAll(0, b);
    v[b.length] = 0;
    return p;
  }

  void _freeAll(List<ffi.Pointer> ps) {
    for (final p in ps) {
      _free(p.cast());
    }
  }

  String statusName(int st) {
    final p = _statusName(st);
    var n = 0;
    while (p[n] != 0) {
      ++n;
    }
    return utf8.decode(p.asTypedList(n));
  }

  ffi.Pointer<ffi.Void> wallet(String id) {
    final m = mnemonic(id);
    final w = _bytes(utf8.encode(m['words'] as String)), pp = _bytes(utf8.encode(m['passphrase'] as String));
    final out = _malloc(8).cast<ffi.Pointer<ffi.Void>>();
    final st = _fromMnemonic(w, pp, out);
    final h = out.value;
    _freeAll([w, pp, out]);
    if (st != 0) throw StateError('testdoor wallet: ${statusName(st)}');
    _owned.add((_walletFree, h));
    return h;
  }

  ffi.Pointer<ffi.Void> spend(Map r, [ffi.Pointer<ffi.Void>? w]) {
    w ??= wallet(r['id'] as String);
    final ua = _bytes(bytes(r['ua'])), c = _bytes(bytes(r['chainUid'])), t = _bytes(bytes(r['token']));
    final out = _malloc(8).cast<ffi.Pointer<ffi.Void>>();
    final st = _poolSpend(w, ua, c, t, out);
    final h = out.value;
    _freeAll([ua, c, t, out]);
    if (st != 0) throw StateError('testdoor spend: ${statusName(st)}');
    _owned.add((_spendFree, h));
    return h;
  }

  final _owned = <(void Function(ffi.Pointer<ffi.Void>), ffi.Pointer<ffi.Void>)>[];

  /// The PQZ pool's spend handle of [ua] on this library's wallet [w].
  ffi.Pointer<ffi.Void> pqzSpend(ffi.Pointer<ffi.Void> w, String ua) {
    final u = _bytes(bytes(ua)), out = _malloc(8).cast<ffi.Pointer<ffi.Void>>();
    final st = _pqzPoolSpend(w, u, out);
    final h = out.value;
    _freeAll([u, out]);
    if (st != 0) throw StateError('testdoor PQZ spend: ${statusName(st)}');
    return h;
  }

  Out call(String cmd, Object body, {ffi.Pointer<ffi.Void>? w, ffi.Pointer<ffi.Void>? s}) =>
      _run(_call, cmd, body, w, s);
  Out pqzCall(String cmd, Object body, ffi.Pointer<ffi.Void> w, [ffi.Pointer<ffi.Void>? s]) =>
      _run(_pqzCall, cmd, body, w, s);
  Out _run(_Call _call, String cmd, Object body, ffi.Pointer<ffi.Void>? w, ffi.Pointer<ffi.Void>? s) {
    final c = _bytes(utf8.encode(cmd)), q = _bytes(utf8.encode(jsonEncode(body)));
    final n = _malloc(8).cast<ffi.Size>();
    var cap = 1 << 20;
    var buf = _malloc(cap).cast<ffi.Uint8>();
    try {
      n.value = cap;
      var st = _call(w ?? ffi.nullptr, s ?? ffi.nullptr, c, q, buf, n);
      if (st == 9) {
        // SCAAS_UA_ERR_BUFFER: n is the size it needs
        _free(buf.cast());
        cap = n.value;
        buf = _malloc(cap).cast<ffi.Uint8>();
        st = _call(w ?? ffi.nullptr, s ?? ffi.nullptr, c, q, buf, n);
      }
      if (st != 0) return (statusName(st), null);
      return ('', jsonDecode(utf8.decode(buf.asTypedList(n.value - 1))));
    } finally {
      _freeAll([c, q, n, buf]);
    }
  }

  Uint8List keccak(List<int> data) {
    final d = _bytes(data), o = _malloc(32).cast<ffi.Uint8>();
    try {
      if (_keccak(d, data.length, o) != 0) throw StateError('keccak');
      return Uint8List.fromList(o.asTypedList(32));
    } finally {
      _freeAll([d, o]);
    }
  }
}

Out vcall(String cmd, Object body, {ffi.Pointer<ffi.Void>? w, ffi.Pointer<ffi.Void>? s}) =>
    TestDoor.it.call(cmd, body, w: w, s: s);
Map vok(String cmd, Object body, {ffi.Pointer<ffi.Void>? w, ffi.Pointer<ffi.Void>? s}) {
  final (st, r) = vcall(cmd, body, w: w, s: s);
  if (st.isNotEmpty) throw StateError('$cmd: $st');
  return (r ?? {}) as Map;
}

Uint8List keccak(List<int> b) => TestDoor.it.keccak(b);
String kk(String s) => hx(keccak(utf8.encode(s)));

// --- the wallets; this binding's doors ---

final keysV = vec('ua/keys.json');
Map mnemonic(String id) => (keysV['mnemonics'] as List).firstWhere((m) => m['id'] == id) as Map;
final _wallets = <String, UaWallet>{};
Future<UaWallet> W(String id) async => _wallets[id] ??= await walletFromMnemonic(
  words: secs(mnemonic(id)['words'] as String),
  bip39Passphrase: secs(mnemonic(id)['passphrase'] as String),
);
final D = pvec('derivations.json');
String seedOf(Object? ua) => (D['seeds'] as List).firstWhere((r) => r['ua'] == ua)['id'] as String;

Future<UaPoolHandles> handles() => poolHandlesNew();
Future<UaPoolSpend> pspend(Map r, [UaWallet? w]) async => (w ?? await W(r['id'] as String)).poolSpend(
  ua: bytes(r['ua']),
  chainUid: bytes(r['chainUid']),
  token: bytes(r['token']),
);
Future<Out> spendCmd(UaPoolSpend s, String cmd, Object body, [UaPoolHandles? h]) async {
  final hh = h ?? await handles();
  return pj(() => s.call(cmd: cmd, requestJson: jsonEncode(body), h: hh));
}

Future<Out> freeCall(String cmd, Object body, [UaPoolHandles? h]) async {
  final hh = h ?? await handles();
  return pj(() => poolCall(cmd: cmd, requestJson: jsonEncode(body), h: hh));
}

String purposeHex(String name) => hx(purposeTag(purpose: name).inner);
Map typedDom(Map tv) {
  final d = tv['domain'];
  return {'contract': d['verifyingContract'], 'chainId': d['chainId'], 'chainUid': d['salt']};
}

String transcriptPath() => '$repo/smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json';
Future<void> loadRelease() async {
  final t = File(transcriptPath()).readAsBytesSync();
  await poolKeysLoad(transcript: t);
  await poolKeysLoad(transcript: t); // a second load changes nothing
}

// typed.json's inputs rebuilt from the generator's word stream (keccak256(tag)), as zether_pool_typed.rs does
String w_(String tag) => kk(tag);
String by(String tag, int n) {
  final out = <int>[];
  for (var j = 0; out.length < n; ++j) {
    out.addAll(keccak(utf8.encode('$tag/$j')));
  }
  return hx(out.sublist(0, n));
}

Map g1(String tag) => {'x0': w_('$tag.x0'), 'x1': w_('$tag.x1'), 'y0': w_('$tag.y0'), 'y1': w_('$tag.y1')};
Map o() => {'x0': zeros(32), 'x1': zeros(32), 'y0': zeros(32), 'y1': zeros(32)};
String scalar(String tag) => word(big(w_(tag)) % r_);
Map pok(String tag) => {
  'a': g1('$tag.a'),
  'zV': scalar('$tag.zV'),
  'zR0': scalar('$tag.zR0'),
  'zR1': scalar('$tag.zR1'),
};
Map delivery(bool populated) => populated
    ? {'kemScheme': 1, 'kemCt': by('kemCt', 1600), 'sealedNote': by('sealedNote', 93), 'creatorMemo': by('memo', 49)}
    : {'kemScheme': 0, 'kemCt': '0x', 'sealedNote': '0x', 'creatorMemo': '0x'};
Map link(bool on) => {
  for (final k in ['cA', 'dA', 'cCp', 'a1', 'a2', 'a3']) k: on ? g1('link.$k') : o(),
  for (final k in ['zL', 'zT', 'zR0', 'zR1']) k: on ? scalar('link.$k') : '0',
  'pok': on ? pok('link.pok') : {'a': o(), 'zV': '0', 'zR0': '0', 'zR1': '0'},
};
Map depositHidden(bool populated) {
  final tr = {
    'accSeq': 7,
    'sendCounter': 3,
    'validUntilBlock': '1000000',
    'salt': by('t.salt', 16),
    'beneficiaryUA': w_('t.beneficiaryUA'),
    'decoyFee': '0',
    'yFrom': g1('t.yFrom'),
    'dOut': g1('t.dOut'),
    'cDeb': g1('t.cDeb'),
    'legs': [
      {'yTo': g1('hPool'), 'cOut': g1('t.cOut'), 'cAud': g1('t.cAud'), 'dAud': g1('t.dAud')},
    ],
    'sealedMemo': by('t.sealedMemo', 77),
  };
  final sigma = {
    'cCp': g1('sigma.cCp'),
    'a1': g1('sigma.a1'),
    'a2': g1('sigma.a2'),
    'pok': pok('sigma.pok'),
    for (final k in ['zV', 'zS', 'zR0', 'zR1']) k: scalar('sigma.$k'),
  };
  return {
    'depositor': w_('depositor'),
    'transfer': tr,
    'leaf': w_('leaf'),
    'label': w_('label'),
    'delivery': delivery(populated),
    'validUntilBlock': 999000,
    'transferProof': by('transferProof', 1312),
    'sigma': sigma,
    'depositProof': by('depositProof', 384),
  };
}

Map depositPublic() => {
  'depositor': w_('pub.depositor'),
  'denomination': 1000000,
  'rightPair': w_('pub.rightPair'),
  'salt': by('pub.salt', 16),
  'nonce': 4,
  'delivery': delivery(true),
  'validUntilBlock': 998000,
};
Map withdraw(int leg, bool on, bool populated) => {
  'w': {
    'leg': leg,
    'recipient': w_('w.recipient'),
    'amount': 250000,
    'relayer': w_('w.relayer'),
    'fee': 1500,
    'validUntilBlock': 997000,
    for (final k in ['root', 'aspRoot', 'nullifier', 'changeLeaf']) k: w_('w.$k'),
  },
  'delivery': delivery(populated),
  'link': link(on),
  'linkOn': on,
};
Map withdrawHidden(bool on, bool populated) => {
  'w': {
    'fee': 900,
    'validUntilBlock': 996000,
    for (final k in ['root', 'aspRoot', 'nullifier', 'changeLeaf', 'recipient', 'wMemo', 'relayer']) k: w_('wh.$k'),
  },
  'credit': {
    'cW': g1('c.cW'),
    'dW': g1('c.dW'),
    'cWa': on ? g1('c.cWa') : o(),
    'dWa': on ? g1('c.dWa') : o(),
    'cCpW': g1('c.cCpW'),
  },
  'delivery': delivery(populated),
  'link': link(on),
  'linkOn': on,
};
Map aspRoot() => {'root': w_('asp.root'), 'seq': 12, 'validUntilBlock': 994000};
(String, Map) row(String name) => switch (name) {
  'depositHidden/delivery' => ('poolTypedDepositHidden', depositHidden(true)),
  'depositHidden/self' => ('poolTypedDepositHidden', depositHidden(false)),
  'depositPublic' => ('poolTypedDepositPublic', depositPublic()),
  'withdraw/public/link' => ('poolTypedWithdraw', withdraw(1, true, true)),
  'withdraw/zether/nolink' => ('poolTypedWithdraw', withdraw(2, false, false)),
  'withdrawHidden/link' => ('poolTypedWithdrawHidden', withdrawHidden(true, true)),
  'withdrawHidden/nolink' => ('poolTypedWithdrawHidden', withdrawHidden(false, false)),
  'ragequit' => (
    'poolTypedRagequit',
    {
      'label': w_('rq.label'),
      'leafIndex': 41,
      'amount': 500000,
      'nullifier': w_('rq.nullifier'),
      'validUntilBlock': 995000,
      'proof': by('rq.proof', 512),
    },
  ),
  'aspRoot' => ('poolTypedAspRoot', aspRoot()),
  _ => throw StateError('no row $name'),
};

Future<(String, String, String)> typeString(String name) async {
  final (st, got) = await freeCall('poolTypeString', {'name': name});
  final ts = st.isEmpty ? got['typeString'] as String : '';
  return (st, ts, st.isEmpty ? kk(ts) : '');
}

Map committed(Map e) {
  final c = pick(e, ['circuitId', 'w', 'deliveryHash', 'digest', 'ctx', 'proof']);
  for (final k in ['link', 'sigma']) {
    if (e[k] is Map) c[k] = merge(e[k], {'pok': e[k]['pok']['bytes']});
  }
  for (final k in ['credit', 'keyEpoch']) {
    if (e.containsKey(k)) c[k] = e[k];
  }
  return c;
}

Uint8List be32(int i) {
  final b = Uint8List(32);
  for (var j = 0; j < 8; ++j) {
    b[31 - j] = (i >> (8 * j)) & 0xff;
  }
  return b;
}

int beInt(List<int> b, int from, int to) {
  var x = 0;
  for (var i = from; i < to; ++i) {
    x = (x << 8) | b[i];
  }
  return x;
}

void main() {
  setUpAll(() async {
    final path = Platform.environment['SCAAS_UA_LIB'] ?? 'rust/target/debug/libscaas_ua_frb.so';
    await ScaasUa.init(externalLibrary: ExternalLibrary.open(path));
    TestDoor.it;
  });
  tearDown(UaLoadHook.reset);

  // --- the surface and the door ---

  test('binding_refuses_the_test_only_library', () async {
    final vf = BigInt.from(TestDoor.it.features());
    UaLoadHook.reportedFeatures = () => vf;
    eq(await codeOf(() async => load()), 'UAAbiMismatch', "the test-only library's features");
    // positive control: the same bits without `vectors`
    UaLoadHook.reportedFeatures = () => (vf & ~BigInt.from(UaFeature.vectors)) | kRequiredFeatures;
    eq(await codeOf(() async => load()), '', 'control');
    UaLoadHook.reset();
    eq(features() & BigInt.from(UaFeature.vectors) == BigInt.zero, true, 'the product library is not a vectors build');
    done();
  });

  test('commands_are_the_facade_list', () async {
    // surface_is_full: the binding's list is ua-rs's POOL_COMMANDS, read from its source, not written here
    var src = File('$repo/clients/ua-rs/src/facade/zether_pool/cmd.rs').readAsStringSync();
    src = src.substring(src.indexOf('pub const POOL_COMMANDS'));
    src = src.substring(0, src.indexOf('\n];'));
    final names = [for (final m in RegExp(r'\bc\(\s*"([A-Za-z]+)",').allMatches(src)) m.group(1)!];
    final list = jsonDecode(await poolCommands()) as List;
    for (final c in list) {
      final d = c['doors'] as int;
      if (d == 0 || (d & ~15) != 0) fail_('doors ${canon(c)}');
    }
    eq([for (final c in list) c['name']], names, 'the list');
    eq(names.length, 54, 'count');
    done();
  });

  test('refusals_at_the_door', () async {
    eq((await freeCall('poolTypeString', {'name': 'ZetherPoolRagequit'})).$1, '', 'control');
    for (final k in ['transcript', 'key']) {
      eq(out(await freeCall('poolTypeString', {'name': 'ZetherPoolRagequit', k: {}})), ['UAArgument', null], k);
    }
    Object deep = 'x';
    for (var i = 0; i < 9; ++i) {
      deep = [deep];
    }
    eq((await freeCall('poolTypeString', {'name': deep})).$1, 'UAArgument', 'deep');
    eq((await freeCall('poolTypeString', {'name': 'a' * (1 << 20)})).$1, 'UAArgument', 'big');
    eq((await freeCall('poolNoSuchCommand', {})).$1, 'UAArgument', 'unknown');
    eq((await freeCall('poolAddress', {'version': 1, 'k': 1})).$1, 'UAArgument', 'a spend command on the free door');
    final s = await pspend(D['seeds'][0] as Map);
    eq(
      (await spendCmd(s, 'poolAddress', {'version': 1, 'k': 1, 'transcript': {}})).$1,
      'UAArgument',
      'transcript field',
    );
    done();
  });

  test('keys_through_the_abi', () async {
    // the transcript is a byte input of the binding, never a command field: one byte changed and one byte long refused
    final t = File(transcriptPath()).readAsBytesSync();
    final changed = Uint8List.fromList(t);
    changed[changed.length ~/ 2] ^= 1;
    eq(await codeOf(() => poolKeysLoad(transcript: changed)), 'UAPoolTranscript', 'changed');
    eq(await codeOf(() => poolKeysLoad(transcript: [...t, 0])), 'UAPoolTranscript', 'long');
    done();
  });

  // --- derivations.json ---

  test('derivation_rows', () async {
    var n = 0;
    for (final r in D['seeds'] as List) {
      final s = await pspend(r as Map);
      eq(out(await spendCmd(s, 'poolAddress', {'version': 0, 'k': 0})), [
        '',
        {'address': r['a0']},
      ], r['id']);
      for (final ver in r['versions'] as List) {
        for (final a in ver['addresses'] as List) {
          eq(out(await spendCmd(s, 'poolAddress', {'version': ver['version'], 'k': a['k']})), [
            '',
            {'address': a['a']},
          ], '${r['id']} ${ver['version']}');
          ++n;
        }
      }
    }
    eq(n, 8, 'addresses');
    n = 0;
    for (final r in D['paymentKem'] as List) {
      final w = await W(seedOf(r['ua']));
      for (final ver in r['versions'] as List) {
        final k = await w.paymentKemKey(
          ua: bytes(r['ua']),
          family: r['family'] as int,
          version: BigInt.parse(num_(ver['version'])),
        );
        eq([hx(k.kemPk()), hx(k.kemPkHash())], [ver['kemPk'], ver['kemPkHash']], ver['version']);
        ++n;
      }
    }
    eq(n, 4, 'payment KEM keys');
    done();
  });

  test('view_key_rows', () async {
    final s = await pspend(D['seeds'][0] as Map);
    eq((D['viewKeys'] as List).length, 8, 'count');
    for (final r in D['viewKeys'] as List) {
      final name = r['name'];
      final body = {'tier': r['tier'], 'dedications': r['dedications']};
      if (r['scope'] == 1) body['version'] = r['version'];
      if (r.containsKey('knownVersions')) body['knownVersions'] = r['knownVersions'];
      final (st, shown) = await spendCmd(s, 'poolViewKeyExport', body);
      eq([st, shown?.containsKey('bytes'), shown?['terms']?['check']], ['', false, r['check']], name);
      final confirmed = merge(body, {'confirmed': r['check']});
      final (st2, got) = await spendCmd(s, 'poolViewKeyExport', confirmed);
      eq([st2, got?.containsKey('bytes')], ['', false], name); // review cx-F-7: never in JSON
      final key = await s.viewKeyExport(requestJson: jsonEncode(confirmed));
      eq(hx(SecretBytes.view(key)), r['bytes'], name);
      key.dispose();
      var c = r['check'] as String;
      c = c.substring(0, c.length - 1) + (c.endsWith('0') ? '1' : '0');
      var code = '';
      try {
        (await s.viewKeyExport(requestJson: jsonEncode(merge(body, {'confirmed': c})))).dispose();
      } on UAError catch (e) {
        code = e.code;
      }
      eq(code, 'UAPolicyRefused', name);
    }
    // each version by its digits (the answer's numbers, the rows' strings)
    Object? ints(Object? v) => v == null ? null : [for (final x in v as List) num_(x)];
    var refused = 0;
    count(D['viewKeyImport'], 16, 'imports');
    for (final r in D['viewKeyImport'] as List) {
      final name = r['name'];
      var st = '';
      String? o_;
      UaPoolView? v;
      try {
        (v, o_) = await poolViewImport(
          viewKey: SecretBytes.take(bytes(r['bytes'])),
          requestJson: jsonEncode(pick(r, ['named', 'kemRecords'])),
        );
      } on UAError catch (e) {
        st = e.code;
      }
      if (r.containsKey('error')) {
        eq([st, v != null], ['UA${r['error']}', false], name);
        ++refused;
        continue;
      }
      eq(st, '', name);
      final got = jsonDecode(o_!) as Map;
      eq(got['check'], r['check'], name);
      for (final k in ['rebuilt', 'outside', 'knownVersions']) {
        eq(ints(got[k]), ints(r[k]), '$name $k');
      }
      if (r.containsKey('genuineCheck') && got['check'] == r['genuineCheck']) fail_('$name: the genuine check');
      if (name == 'genuine/full') {
        // the view handle's export: terms by JSON, the bytes apart
        final q = {
          'dedications': [],
          'knownVersions': ['1'],
        };
        final sh = jsonDecode(
          await v!.call(cmd: 'poolViewKeyExport', requestJson: jsonEncode(q), h: await poolHandlesNew()),
        ) as Map;
        eq(sh.containsKey('bytes'), false, 'view door');
        final k2 = await v.viewKeyExport(requestJson: jsonEncode(merge(q, {'confirmed': sh['terms']['check']})));
        eq(hx(SecretBytes.view(k2).sublist(0, 2)), '0x0100', 'view key head');
        k2.dispose();
      }
    }
    eq(refused, 11, 'refused');
    done();
  });

  test('derivation_secret_rows', () async {
    // the test-only library: fs, seeds, rho / change / memo key, KEM seeds, box and record keys, malformed view keys
    eq((D['fs'] as List).length, 2, 'fs');
    for (final r in D['fs'] as List) {
      final body = {'s': r['s'], 'info': r['info'], 'injectedFirstZero': r['injectedFirstZero'] ?? false};
      eq(vok('fs', body)['out'], r['out'], r['name']);
    }
    eq((D['seeds'] as List).length, 2, 'seeds');
    for (final r in D['seeds'] as List) {
      final w = TestDoor.it.wallet(r['id'] as String);
      eq(vok('seed', {}, w: w)['bip39Seed'], r['bip39Seed'], r['id']);
      final s = TestDoor.it.spend(r as Map, w);
      final c = vok('chain', {}, s: s);
      for (final k in ['poolSeed', 'fvkSeed', 'ivkSeed', 'ask', 'nk', 'ak', 'o', 'd0']) {
        eq(c[k], r[k], '${r['id']} $k');
      }
      for (final ver in r['versions'] as List) {
        eq(vok('ivkSeedV', {'version': ver['version']}, s: s)['ivkSeedV'], ver['ivkSeedV'], ver['version']);
        for (final a in ver['addresses'] as List) {
          eq(
            vok('diversifier', {'version': ver['version'], 'k': a['k']}, s: s)['d'],
            a['d'],
            '${r['id']}${ver['version']}${a['k']}',
          );
        }
      }
    }
    final s = TestDoor.it.spend(D['seeds'][0] as Map);
    eq((D['rho'] as List).length, 3, 'rho');
    for (final r in D['rho'] as List) {
      eq(vok('rho', pick(r, ['source', 'nonce', 'salt', 'owner']), s: s)['rho'], r['rho'], r['name']);
    }
    final ch = D['change'];
    eq(vok('rhoChange', {'nf': ch['nf']}, s: s)['rho'], ch['lineage'], 'lineage');
    eq((ch['free'] as List).length, 2, 'free');
    for (final x in ch['free'] as List) {
      eq(vok('rhoChange', {'nf': ch['nf'], 'owner2': x['owner2']}, s: s)['rho'], x['rho'], 'free');
    }
    final m = D['creatorMemoKey'];
    eq(vok('creatorMemoKey', {'leaf': m['leaf']}, s: s)['key'], m['key'], 'memo key');
    // a word >= r refused, r - 1 the accept twin
    eq(vcall('creatorMemoKey', {'leaf': rHex}, s: s).$1, 'UAArgument', 'r');
    eq(vcall('creatorMemoKey', {'leaf': rMinus1}, s: s).$1, '', 'r - 1');
    var n = 0;
    for (final r in D['paymentKem'] as List) {
      final w = TestDoor.it.wallet(seedOf(r['ua']));
      final vs = [for (final ver in r['versions'] as List) ver['version']];
      final got = vok('paymentKemRoot', {'ua': r['ua'], 'family': r['family'], 'versions': vs}, w: w);
      eq(got['root'], r['root'], 'root');
      for (var i = 0; i < (r['versions'] as List).length; ++i, ++n) {
        eq(got['seeds'][i], r['versions'][i]['seed'], r['versions'][i]['version']);
      }
    }
    eq(n, 4, 'KEM seeds');
    final bx = D['box'], h0 = bx['handles'][0];
    eq(h0['name'], 'spend', 'spend');
    final got = vok('boxKeyAad', {}, s: s);
    eq([got['key'], got['aad']], [h0['key'], h0['aad']], 'box');
    final brows = [...bx['handles'] as List, ...bx['changed']['rows'] as List];
    eq(brows.length, 10, 'box rows');
    for (final r in brows) {
      final g = vok('boxKeyAad', pick(r, ['branchSeed', 'ua', 'chainUid', 'token', 'tier', 'scope', 'version']));
      eq([g['key'], g['aad']], [r['key'], r['aad']], canon(r));
    }
    final rec = D['record'];
    for (var i = 0; i < 2; ++i) {
      final r = rec['handles'][i];
      final g = vok('recordKeyAad', {'type': r['type'], 'uaScope': i == 1}, s: s);
      eq([g['key'], g['aad']], [r['key'], r['aad']], r['name']);
    }
    final rrows = [...rec['handles'] as List, ...rec['changed']['rows'] as List];
    eq(rrows.length, 5, 'record rows');
    for (final r in rrows) {
      final g = vok(
        'recordKeyAad',
        pick(r, ['branchSeed', 'ua', 'chainUid', 'token', 'tier', 'scope', 'version', 'type', 'recordScope', 'label']),
      );
      eq([g['key'], g['aad']], [r['key'], r['aad']], canon(r));
    }
    var accepted = 0;
    count(D['viewKeyMalformed'], 61, 'malformed');
    for (final r in D['viewKeyMalformed'] as List) {
      final o_ = vcall('viewKeyParse', {'bytes': r['bytes']});
      if (r.containsKey('accept')) {
        eq(out(o_), ['', {}], r['name']);
        ++accepted;
      } else {
        eq(out(o_), ['UA${r['error']}', null], r['name']);
      }
    }
    eq(accepted, 10, 'accepted');
    done();
  });

  // review C-6 (RFP-0004): trees.json asp.rows through the free door's poolAspTree, the count and the exact code
  test('asp_rows', () async {
    final rows = pvec('trees.json')['asp']['rows'] as List;
    count(rows, 6, 'asp rows');
    for (final r in rows) {
      final (st, got) = await freeCall('poolAspTree', {
        'list': r['list'],
        if (r.containsKey('label')) 'label': r['label'],
      });
      eq(outcome(st), r['outcome'], r['name']);
      if (st.isEmpty) {
        eq([got['root'], got['path']], [r['root'], r['path']], r['name']);
      } else if (got != null) {
        fail_('${r['name']}: an answer beside a refusal');
      }
    }
    done();
  });

  // --- delivery.json `sealing` (`rows` has no ua-rs reader: controller call 25e) ---

  test('delivery_rows', () async {
    final sl = pvec('delivery.json')['sealing'];
    count(sl['requests'], 30, 'requests');
    for (final r in sl['requests'] as List) {
      final p = r['paying'];
      final (st, got) = await freeCall('poolRequestCheck', {
        'request': r['fields'],
        'chainUid': p['chainUid'],
        'token': p['token'],
      });
      eq(outcome(st), r['outcome'], r['name']);
      if (st.isEmpty) {
        eq([num_(got['kemVersion']), got['k'], got['aK']], [num_(r['kemVersion']), r['k'], r['aK']], r['name']);
      } else if (got != null) {
        fail_('${r['name']}: an answer beside a refusal');
      }
    }
    count(sl['resends'], 14, 'resends');
    for (final r in sl['resends'] as List) {
      final (st, got) = await freeCall('poolResendCheck', {'resend': r['fields']});
      eq(outcome(st), r['outcome'], r['name']);
      if (st.isEmpty) {
        eq([num_(got['leafIndex']), num_(got['kemVersion'])], [num_(r['leafIndex']), num_(r['kemVersion'])], r['name']);
      } else if (got != null) {
        fail_('${r['name']}: an answer beside a refusal');
      }
    }
    final c = sl['control'], q = c['request'];
    final (st, got) = await freeCall('poolRequestCheck', {
      'request': q,
      'chainUid': q['chainUid'],
      'token': q['token'],
    });
    eq([st, got?['kemVersion'], got?['k']], ['', 1, 1], 'control');
    final s = await pspend(D['seeds'][0] as Map);
    final body = {'version': 1, 'leafIndex': 41, 'leaf': c['leaf'], 'kemCt': c['kemCt'], 'sealedNote': c['sealedNote']};
    final (st2, g) = await spendCmd(s, 'poolOpenDelivery', body);
    final n = c['opened'];
    eq([st2, g?['position'], num_(g?['v']), g?['label']], ['', 41, num_(n['v']), n['label']], 'open');
    eq([bit(g?['passed']), num_(g?['k'])], [bit(n['passed']), num_(n['k'])], 'open');
    if ((g as Map).containsKey('rho') || canon(g).contains((n['rho'] as String).substring(2))) {
      fail_("the note's rho in the answer");
    }
    done();
  });

  test('delivery_secret_rows', () async {
    final sl = pvec('delivery.json')['sealing'];
    eq((sl['sealed'] as List).length, 3, 'sealed');
    for (final r in sl['sealed'] as List) {
      final got = vok('sealTo', pick(r, ['kemSeed', 'm', 'e', 'chainUid', 'token', 'note', 'owner']));
      for (final k in ['kemPkHash', 'kemCt', 'sealedNote', 'leaf', 'aad']) {
        eq(got[k], r[k], '${r['name']} $k');
      }
      final key = vok('deliveryKey', {
        'kemSecret': r['kemSecret'],
        'chainUid': r['chainUid'],
        'token': r['token'],
        'anchor': got['leaf'],
      });
      eq([key['key'], key['aad']], [r['key'], r['aad']], r['name']);
      if (r['creatorMemo'] is Map) {
        final m = r['creatorMemo'];
        final body = {
          'fvkSeed': m['fvkSeed'],
          'chainUid': r['chainUid'],
          'token': r['token'],
          'leaf': got['leaf'],
          'owner': r['owner'],
          'passed': r['note']['passed'],
        };
        eq(vok('creatorMemoSeal', body)['memo'], m['memo'], r['name']);
      }
    }
    count(sl['openings'], 26, 'openings');
    for (final r in sl['openings'] as List) {
      final mode = r['mode'] as String, name = r['name'];
      if (mode == 'delivery') {
        final (st, got) = vcall(
          'openWith',
          pick(r, ['kemSeed', 'kemCt', 'sealedNote', 'chainUid', 'token', 'leaf', 'owner']),
        );
        eq(outcome(st), r['outcome'], name);
        if (st.isEmpty) {
          final n = r['note'];
          eq(
            [num_(got['v']), got['label'], got['rho'], bit(got['passed']), num_(got['k'])],
            [num_(n['v']), n['label'], n['rho'], bit(n['passed']), num_(n['k'])],
            name,
          );
        } else if (got != null) {
          fail_('$name: an answer beside a refusal');
        }
      } else if (mode == 'aead') {
        final k = vok('deliveryKey', {
          'kemSecret': zeros(32),
          'chainUid': r['chainUid'],
          'token': r['token'],
          'anchor': r['anchor'],
        });
        eq(k['aad'] == r['aad'], r['family'] == 1, name);
        var st = '';
        String? pt;
        try {
          final o_ = await aeadOpen(
            algId: 2,
            key32: SecretBytes.take(bytes(r['key'])),
            nonce12: Uint8List(12),
            aad: bytes(r['aad']),
            data: bytes(r['sealedNote']),
          );
          pt = hx(SecretBytes.view(o_));
          o_.dispose();
        } on UAError catch (e) {
          st = e.code;
        }
        eq(outcome(st), r['outcome'], name);
        if (st.isEmpty) eq(pt, r['plaintext'], name);
      } else if (mode == 'creatorMemo') {
        final (st, got) = vcall('creatorMemoOpen', pick(r, ['fvkSeed', 'chainUid', 'token', 'leaf', 'memo']));
        eq(outcome(st), r['outcome'], name);
        if (st.isEmpty) eq([got['owner'], bit(got['passed'])], [r['owner'], bit(r['passed'])], name);
      } else {
        fail_('$name: mode $mode');
      }
    }
    final c = sl['control'], fx = sl['sealed'][0];
    final s = TestDoor.it.spend(D['seeds'][0] as Map);
    final body = {
      'request': c['request'],
      'note': merge(c['note'], {'passed': 0}),
      'm': fx['m'],
      'e': fx['e'],
      'creator': false,
    };
    final got = vok('sealDelivery', body, s: s);
    eq(pick(got, ['leaf', 'kemCt', 'sealedNote']), pick(c, ['leaf', 'kemCt', 'sealedNote']), 'control sealed');
    done();
  });

  // --- typed.json (typed_ops.json's exclusion row), through the builders ---

  test('typed_rows', () async {
    final tv = pvec('typed.json'), dom = typedDom(tv), zp = purposeHex('zether-pool');
    eq((tv['structs'] as List).length, 10, 'structs');
    for (final r in tv['structs'] as List) {
      final (st, ts, th) = await typeString(r['name'] as String);
      eq([st, ts, th], ['', r['typeString'], r['typehash']], r['name']);
    }
    eq(out(await freeCall('poolTypeString', {'name': 'UAZetherPoolExclude'})), ['UAArgument', null], 'exclude');
    eq((tv['rows'] as List).length, 9, 'rows');
    for (final r in tv['rows'] as List) {
      final (cmd, fields) = row(r['name'] as String);
      final (st, x) = await freeCall(cmd, {'domain': dom, 'fields': fields});
      eq(st, '', r['name']);
      if (r.containsKey('statementDigest')) {
        eq(x['statementDigest'], r['statementDigest'], r['name']);
        eq(big(x['ctx'] as String).toString(), num_(r['ctx']), r['name']);
        eq(big(x['ctx'] as String).toString(), (big(r['statementDigest'] as String) % r_).toString(), r['name']);
      } else {
        eq([x['statementDigest'], x['ctx']], [null, null], r['name']);
      }
      if (r.containsKey('signedDigest')) {
        eq([x['signedDigest'], x['purpose']], [r['signedDigest'], zp], r['name']);
      } else {
        eq([x['signedDigest'], x['purpose']], [null, null], r['name']);
      }
      // no caller-supplied hash: a hash field or chainUid among the named fields refused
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
        final f = merge(fields, {k: '0x${'01' * 32}'});
        eq(out(await freeCall(cmd, {'domain': dom, 'fields': f})), ['UAArgument', null], '${r['name']} $k');
      }
    }
    // the exclusion row: an unbound relayer and fee recipient zeroed
    final op = vec('typed/typed_ops.json')['ops']['UAZetherPoolExclude'];
    final dm = op['domains']['gov_router'], dd = dm['domain'];
    final body = {
      'router': dd['verifyingContract'],
      'chainId': dd['chainId'],
      'chainUid': dd['salt'],
      'message': op['message'],
    };
    final (st, got) = await freeCall('poolTypedExclude', body);
    eq([st, got?['signedDigest'], got?['purpose']], ['', dm['digest'], purposeHex('metatx')], 'exclusion');
    eq(op['message']['mode'], 0, 'mode');
    final m = merge(op['message'], {'relayer': '0x${'00' * 19}aa', 'feeRecipient': '0x${'00' * 19}bb'});
    final (st2, got2) = await freeCall('poolTypedExclude', merge(body, {'message': m}));
    eq([st2, got2?['signedDigest'], got2?['signed']?['message']?['relayer']], ['', dm['digest'], zeros(20)], 'unbound');
    done();
  });

  test('custody_rows', () async {
    final tv = pvec('typed.json'), dom = typedDom(tv), zp = purposeHex('zether-pool'), c = tv['custody'];
    Future<Map> custodyDeposit(Object? payee, Object? msig, Object? member) async {
      final (st, got) = await freeCall('poolTypedCustodyDeposit', {
        'msig': msig,
        'member': member,
        'domain': dom,
        'deposit': depositPublic(),
        'payee': payee,
      });
      eq(st, '', 'custody deposit');
      return got as Map;
    }

    final m1 = '0x${'01' * 32}', m2 = '0x${'02' * 32}';
    final (cst, cts, cth) = await typeString('ZetherPoolCustody');
    eq([cst, cts, cth], ['', c['typeString'], c['typehash']], 'custody');
    final dep = (await freeCall('poolTypedDepositPublic', {'domain': dom, 'fields': depositPublic()})).$2;
    eq((c['rows'] as List).length, 6, 'custody rows');
    for (final r in c['rows'] as List) {
      final m = r['message'];
      Object? dg;
      if (m['role'] == 1) {
        eq(dep['signedDigest'], r['depositRecord']['depositDigest'], r['name']);
        final x = await custodyDeposit(r['depositRecord']['payee'], m['msig'], m['member']);
        dg = x['signedDigest'];
        eq([x['purpose'], x['signed']['message']['recordDigest']], [zp, m['recordDigest']], r['name']);
      } else {
        final (st, got) = await freeCall('poolTypedCustody', pick(m, ['msig', 'member', 'role', 'recordDigest']));
        eq(st, '', r['name']);
        dg = got?['digest'];
      }
      eq(dg, r['typedDigest'], r['name']);
      if (r.containsKey('uaMessage')) {
        final um = uaMessage(
          kind: r['memberKind'] as int,
          purpose: purposeTag(purpose: 'zether-pool'),
          digest: U8Array32(bytes(dg as String)),
        );
        eq(hx(um.inner), r['uaMessage'], r['name']);
      }
    }
    eq(
      out(
        await freeCall('poolTypedCustodyDeposit', {
          'msig': m1,
          'member': m2,
          'domain': dom,
          'deposit': aspRoot(),
          'payee': null,
        }),
      ),
      ['UAArgument', null],
      'not a deposit',
    );
    final rec = c['depositRecord'];
    final (rst, rts, rth) = await typeString('ZetherPoolCustodyDeposit');
    eq([rst, rts, rth], ['', rec['typeString'], rec['typehash']], 'deposit record');
    eq((rec['rows'] as List).length, 7, 'deposit record rows');
    for (final r in rec['rows'] as List) {
      final payee = r['name'] == 'self' ? null : pick(r, ['recipient', 'kemVersion', 'kemPkHash', 'k', 'aK']);
      final x = await custodyDeposit(payee, m1, m2);
      eq(x['signed']['message']['recordDigest'], r['recordDigest'], r['name']);
      if (r['recordDigest'] == r['depositDigest']) fail_("${r['name']}: the record's digest is the deposit's");
    }
    // the cosigner's check, 25 rows; review E-5: the msig's first structure and its current ones (the row's, none: the
    // first); the members as read (the row's `membersRead` when it names them) give key data only
    final sc = c['scenario'];
    count(c['checks'], 25, 'checks');
    for (final r in c['checks'] as List) {
      final members = [
        for (final m in (r['membersRead'] ?? sc['members']) as List) pick(m, ['kind', 'id', 'keyData']),
      ];
      final att = merge(r['attestation']['message'], {'signature': r['attestation']['signature']});
      Map asked;
      if (r['role'] == 1) {
        asked = {
          'deposit': merge(r['record'], {'payee': r['payee']}),
        };
      } else if (r['role'] == 2) {
        asked = {'kemRecord': r['record']};
      } else {
        Object? req;
        for (final q in (sc['requests'] as Map).values) {
          if ((await freeCall('poolPaymentRequestRecord', {'record': q})).$2['digest'] == r['asked']) req = q;
        }
        final kept = r['kept'] == null ? null : merge(r['kept']['message'], {'signature': r['kept']['signature']});
        asked = {
          'request': {'record': req, 'kept': kept, 'registered': r['registeredKemPkHash']},
        };
      }
      final got = out(
        await freeCall('poolCustodyCheck', {
          'msig': sc['msig'],
          'first': sc['first'],
          'structures': r['structures'] ?? [],
          'members': members,
          'asked': asked,
          'attestation': att,
        }),
      );
      if (r['outcome'] == 'verified') {
        eq(got, [
          '',
          {'verified': r['member']},
        ], r['name']);
      } else if (r['outcome'] == 'notVerified') {
        eq(got, ['', 'notVerified'], r['name']);
      } else {
        eq(got, ['UA${r['outcome']}', null], r['name']);
      }
    }
    done();
  });

  test('custody_attest_rows', () async {
    // typed.json `attesting` (7) on seed A's handle for the scenario's msig, signed by member A (its native key imported,
    // keccak256("custody.key.A")) through the spend door: the own three each the cosigner row's; another seed's refused
    final tv = pvec('typed.json'), c = tv['custody'], sc = c['scenario'];
    final w = await W(sc['seeds']['A'] as String);
    final a = await walletImportNativeKey(
      w: w,
      networkName: 'evm',
      secretKey: SecretBytes.take(keccak(utf8.encode('custody.key.A'))),
    );
    final s = await w.poolSpend(ua: bytes(sc['msig']), chainUid: bytes(sc['chainUid']), token: bytes(sc['token']));
    final h = await handles();
    h.pushSigner(k: a);
    final reg = hx(keccak(bytes(sc['kemRecords']['A1']['kemPk'])));
    count(c['attesting'], 7, 'attesting');
    for (final r in c['attesting'] as List) {
      final role = r['role'] as int, name = r['name'];
      final twin = (c['checks'] as List).firstWhere((x) => x['name'] == 'role$role/native');
      final Map rec;
      if (role == 1) {
        rec = {
          'deposit': {'domain': typedDom(r as Map), 'deposit': r['deposit'], 'payee': null, 'delivery': r['delivery']},
        };
      } else if (role == 2) {
        rec = {
          'kemRecord': merge(r['record'], {'kemPkHash': hx(keccak(bytes(r['record']['kemPk'])))}),
        };
      } else {
        rec = {
          'request': {'record': r['record'], 'registered': reg},
        };
      }
      final ta = twin['attestation'];
      final shown = {'msig': sc['msig'], 'member': ta['message']['member'], 'role': role};
      // the decoded record first (shown without its record signs nothing), then the attestation over it (Codex P4-3)
      var (st, got) = await spendCmd(s, 'poolCustodyAttest', {'record': rec, 'shown': shown}, h);
      if (st == '') {
        (st, got) = await spendCmd(s, 'poolCustodyAttest', {
          'record': rec,
          'shown': {...shown, 'record': got?['record']},
        }, h);
      }
      if (r['outcome'] == 'Argument') {
        eq([st, got], ['UAArgument', null], name);
        continue;
      }
      eq(
        [st, got?['attestation']],
        [
          '',
          merge(ta['message'], {'signature': ta['signature']}),
        ],
        name,
      );
      eq([got?['attestation']?['recordDigest'], got?['record']?['role']], [r['recordDigest'], role], name);
    }
    done();
  });

  // --- the registration call, the class (b) routes, the payment records ---

  test('registration_calldata_rows', () async {
    final rc = vec('ua/portable.json')['registrationCalldata'];
    final seen = <String>{};
    for (final r in rc['rows'] as List) {
      eq((r['args']['attrs']['paymentKems'] as List).length, r['paymentKemCount'], 'count');
      final (st, got) = await pj(() => registryCalldata(argsJson: jsonEncode(r['args'])));
      final cd = got?['calldata'] as String?;
      eq([st, cd, cd?.substring(0, 10)], ['', r['calldata'], r['selector']], '${r['entry']}${r['paymentKemCount']}');
      seen.add('${r['entry']}/${r['paymentKemCount']}');
    }
    eq(seen.length, 18, 'six entries x 0, 1, 2');
    eq(kk(rc['uaRegistered']['signature'] as String), rc['uaRegistered']['topic0'], 'topic0');
    final a0 = rc['rows'][0]['args'] as Map;
    eq(
      (await pj(() => registryCalldata(argsJson: jsonEncode(merge(a0, {'entry': 'setKemKey'}))))).$1,
      'UAArgument',
      'another entry',
    );
    eq(
      (await pj(() => registryCalldata(argsJson: jsonEncode(merge(a0, {'extra': 1}))))).$1,
      'UAArgument',
      'an extra field',
    );
    done();
  });

  test('class_b_routes_refuse_the_pool_purpose', () async {
    // the binding's msig route (uasig with `msig`) takes no record: the record half of R4-1 has no export here
    final zp = purposeTag(purpose: 'zether-pool').inner, mt = purposeTag(purpose: 'metatx').inner;
    final digest = Uint8List(32)..fillRange(0, 32, 7);
    final k = await (await W('pq_kat')).uaKey(kind: 0x0108, account: 0, index: 0);
    eq(await codeOf(() => k.signUa(purpose: zp, digest: digest)), 'UAArgument', 'sign_ua');
    eq(await codeOf(() => k.signUa(purpose: mt, digest: digest)), '', 'sign_ua control');
    Future<String> sig(Map req, List<UaKey> ks) => codeOf(() async {
      final l = await keyListNew();
      for (final x in ks) {
        l.push(k: x);
      }
      await uasig(requestJson: jsonEncode(req), keys: l);
    });
    eq(await sig({'purpose': hx(zp), 'digest': hx(digest), 'key': 0}, [k]), 'UAArgument', 'uasig key');
    eq(await sig({'purpose': hx(mt), 'digest': hx(digest), 'key': 0}, [k]), '', 'uasig key control');
    eq(await codeOf(() => webauthnChallenge(purpose: zp, digest: digest)), 'UAArgument', 'webauthn');
    eq(await codeOf(() => webauthnChallenge(purpose: mt, digest: digest)), '', 'webauthn control');
    final r = (vec('ua/sign.json')['msig'] as List).firstWhere((x) => !(x as Map).containsKey('refused'));
    final keys = <UaKey>[];
    Future<int> pos(Map x) async {
      final kj = x['key'];
      keys.add(
        await (await W(kj['mnemonic'] as String))
            .uaKey(kind: kj['kind'] as int, account: kj['account'] as int, index: kj['index'] as int),
      );
      return keys.length - 1;
    }

    final slots = [];
    for (final s in r['slots'] as List) {
      if (s.containsKey('members')) {
        slots.add({
          'index': s['index'],
          'members': [
            for (final x in s['members'] as List) {'index': x['index'], 'key': await pos(x as Map)},
          ],
        });
      } else {
        slots.add({'index': s['index'], 'key': await pos(s as Map)});
      }
    }
    final m = {'keyData': r['keyData'], 'slots': slots, if (r.containsKey('inner')) 'inner': r['inner']};
    eq(await sig({'purpose': hx(zp), 'digest': r['digest'], 'msig': m}, keys), 'UAArgument', 'uasig msig');
    eq(await sig({'purpose': r['purposeTag'], 'digest': r['digest'], 'msig': m}, keys), '', 'uasig msig control');
    done();
  });

  test('payment_rows', () async {
    final p = vec('ua/payment_request.json');
    eq([(p['rows'] as List).length, (p['kemRecords'] as List).length], [4, 2], 'counts');
    for (final r in p['rows'] as List) {
      final (st, got) = await freeCall('poolPaymentRequestRecord', {'record': r['record']});
      eq([st, got?['hash'], got?['digest']], ['', r['hashStruct'], r['digest']], 'request record');
    }
    for (final r in p['kemRecords'] as List) {
      final rec = merge(r['record'], {'kemPkHash': hx(keccak(bytes(r['record']['kemPk'])))});
      final (st, got) = await freeCall('poolPaymentKemRecord', {'record': rec});
      eq([st, got?['digest']], ['', r['digest']], 'KEM record');
    }
    final s = vec('ua/payment_request_state.json');
    final aK = D['seeds'][0]['versions'][0]['addresses'][0]['a'];
    final pk = D['paymentKem'][0]['versions'];
    final hashes = [hx(keccak(bytes(pk[0]['kemPk']))), hx(keccak(bytes(pk[1]['kemPk'])))];
    count(s['rows'], 23, 'published rows');
    for (final r in s['rows'] as List) {
      final name = r['name'] as String;
      final body = merge(pick(r, ['words', 'code', 'payee', 'seq', 'agreed']), {
        'chainUid': s['chainUid'],
        'token': s['token'],
      });
      final (st, got) = await freeCall('poolPublishedRequestCheck', body);
      eq(st.isEmpty ? 'built' : st.substring(2), r['outcome'], name);
      if (st.isEmpty) {
        eq(got, {
          'recipient': r['payee'],
          'kemVersion': 1,
          'kemPkHash': hashes[name.endsWith('/B-record') ? 1 : 0],
          'k': 1,
          'aK': aK,
        }, name);
      } else if (got != null) {
        fail_('$name: an answer beside a refusal');
      }
    }
    done();
  });

  // --- the entry rows (the test-only library) ---

  test('entry_rows', () async {
    (Map, Map) pair(String f) {
      final fix = pvec('$f-fixture.json')['rows'][0] as Map, ent = pvec('$f-entries.json')['rows'][0] as Map;
      eq(fix['name'], ent['name'], f);
      return (fix, ent);
    }

    final fix = pvec('entries-fixture.json')['rows'][0], e = pvec('entries.json')['rows'][0];
    eq([fix['name'], e['seed']], [e['name'], 100], 'the deposit row');
    final empty = {'kemScheme': 0, 'kemCt': '0x', 'sealedNote': '0x', 'creatorMemo': '0x'};
    final got = vok('depositHiddenRow', {'row': fix, 'delivery': empty, 'seed': 100});
    for (final k in [
      'D',
      'statement',
      'memo',
      'transferProof',
      'label',
      'leaf',
      'entryRef',
      'depositor',
      'cCp',
      'depositProof',
    ]) {
      eq(got[k], e[k], k);
    }
    eq(got['D'], fix['D'], 'D');
    final sg = e['sigma'];
    eq(got['sigma'], merge(pick(sg, ['a1', 'a2', 'zV', 'zS', 'zR0', 'zR1']), {'pok': sg['pok']['bytes']}), 'sigma');
    for (final f in ['withdraw', 'link', 'hidden', 'asp', 'exclude', 'integrated']) {
      final (fx, en) = pair(f);
      eq(vok('withdrawRow', {'row': fx}), committed(en), f);
    }
    for (final f in ['ragequit', 'exclude-ragequit']) {
      final (fx, en) = pair(f);
      final g = vok('ragequitRow', {'row': fx});
      final pub = g['public'], fl = g['fields'];
      eq(
        [g['circuitId'], pub[0], pub[4], pub[6], fl['nullifier'], fl['proof'], g['digest']],
        [en['circuitId'], en['leaf'], en['nullifier'], en['ctx'], en['nullifier'], en['proof'], en['digest']],
        f,
      );
    }
    done();
  });

  // --- every page set of state.json (review C-10) ---

  test('state_read', () async {
    // ZAP-0079: every page set read at the pinned layout (namespaces.json zetherPool) and scanned by each handle its
    // expect names: the answer is the page set's expect (the notes the forge writer stored from the prover's sealed
    // notes, each nullifier the page set published), the counts asserted. Read page by page as the door takes a run (one
    // page of `page` leaves and its records), each call handed the box the one before returned (controller call 1:
    // many_imports does not fit one command).
    const page = 100;
    final st = pvec('state.json');
    final root = bytes(readJson('smartcontracts/evm/test/v2/layout/namespaces.json')['zetherPool']['root'] as String);
    List<int> field(int n) => [...root.sublist(0, 31), n];
    String at(int i, List<int> slot) => hx(keccak([...be32(i), ...slot]));
    var (sets, handles, notes) = (0, 0, 0);
    for (final h in st['histories'] as List) {
      for (final ps in h['pageSets'] as List) {
        final words = {for (final w in ps['words'] as List) w[0] as String: w[1] as String};
        final code = {for (final c in ps['code'] as List) (c[0] as String).toLowerCase(): c[1]};
        Uint8List wordAt(String slot) => bytes(words[slot] ?? zeros(32));
        final next = ps['nextIndex'] as int;
        final leaves = [for (var i = 0; i < next; ++i) hx(wordAt(at(i, field(68))))];
        final records = <Map>[];
        for (var i = ps['deliveryFirst'] as int; i < (ps['deliveryEnd'] as int); ++i) {
          final w = wordAt(at(i, field(75)));
          records.add({'leafIndex': beInt(w, 28, 32), 'code': code[hx(w.sublist(8, 28))]});
        }
        for (final e in ps['expect'] as List) {
          final ctx = '${h['name']}/${ps['name']} ${e['seed']} ${e['ua']}';
          final w = await W(e['seed'] as String);
          final s = await w.poolSpend(ua: bytes(e['ua']), chainUid: bytes(h['chainUid']), token: bytes(h['token']));
          final got = [];
          Object kept = [];
          for (var start = 0; start < next; start += page) {
            final body = {
              'versions': [1],
              'creator': h['creator'],
              'entries': kept,
              'run': {
                'start': start,
                'pages': [leaves.sublist(start, min(start + page, next))],
                'nextIndex': next,
                'deliveries': [
                  for (final r in records)
                    if ((r['leafIndex'] as int) >= start && (r['leafIndex'] as int) < start + page) r,
                ],
              },
            };
            final (st1, o) = await spendCmd(s, 'poolScan', body);
            eq([st1, o?['stale']], ['', []], '$ctx page $start');
            got.addAll(o['notes'] as List);
            kept = o['kept'];
          }
          final want = e['notes'] as List;
          eq(got.length, want.length, '$ctx: the notes');
          for (var i = 0; i < min(got.length, want.length); ++i) {
            final (n, x) = (got[i], want[i]);
            eq(
              {
                'position': n['position'],
                'v': n['v'],
                'label': n['label'],
                'k': n['k'],
                'kemVersion': n['kemVersion'],
                'passed': n['passed'],
                'nullifier': x['nullifier'] == null ? null : n['nullifier'],
              },
              x,
              ctx,
            );
          }
          eq((kept as List).length, got.length, '$ctx: one kept entry per note');
          handles++;
          notes += want.length;
        }
        sets++;
      }
    }
    eq([(st['histories'] as List).length, sets, handles, notes], [19, 30, 126, 1061], 'counts');
    done();
  });

  // --- the proving keys (keys_through_the_abi's refusals ran first: this file's tests run in order) ---

  // its own timeout: the key digests and the verifications take 24 s on the owner's machine and 88 s on one core
  // (taskset -c 0); on the CI runner, beside the other test files, they ran past the default 30 s (ci-full 49642669123)
  test('release_proofs', () async {
    await loadRelease();
    var n = 0;
    final keys = pvec('keys-release.json') as List;
    for (final r in keys) {
      final (st, got) = await freeCall('poolKeyDigest', {'circuitId': r['circuitId']});
      if (st.isEmpty) {
        eq(got['digest'], r['digest'], r['circuitId']);
        ++n;
      }
    }
    eq(n, keys.length, 'key digests'); // review B-9: every row's digest, none skipped
    final pr = pvec('proofs-release.json')['rows'] as List;
    Future<Out> verify(int c, Map r) => freeCall('poolVerifyRagequit', {
      'circuitId': c,
      'public': '0x${[for (final x in r['public'] as List) (x as String).substring(2)].join()}',
      'proof': r['proof'],
    });
    for (final c in [16, 17]) {
      final (st, got) = await verify(c, pr[c] as Map);
      eq(
        [pr[c]['circuitId'], st, got],
        [
          c,
          '',
          {'verified': true},
        ],
        '$c',
      );
    }
    eq(pr[0]['circuitId'], 0, 'withdraw row');
    eq((await verify(0, pr[0] as Map)).$1, 'UAPoolCircuit', 'own circuit');
    eq((await verify(16, pr[0] as Map)).$1, 'UAPoolProof', 'as a ragequit');
    for (final c in [15, 18, 19, 20]) {
      eq((await verify(c, pr[0] as Map)).$1, 'UAPoolCircuit', '$c');
    }
    done();
  }, timeout: Timeout(Duration(minutes: 3)));

  test('proving_end_to_end', () async {
    // seed 0's public deposit, then its ragequit (circuit 16) proved on the handle and verified by poolVerifyRagequit
    await loadRelease();
    final r = D['seeds'][0] as Map;
    final s = await pspend(r);
    final dom = {'contract': r['token'], 'chainId': 22779, 'chainUid': r['chainUid']};
    final shown = {'amount': 1000, 'fee': 0, 'auditor': false, 'payee': null, 'groupTerms': false, 'attesting': null};
    final dep = {
      'domain': dom,
      'denomination': 1000,
      'payee': null,
      'nonce': 3,
      'validUntilBlock': 1,
      'creator': false,
      'dummy': false,
    };
    final (st, d) = await spendCmd(s, 'poolDepositPublic', {'args': dep, 'shown': shown});
    eq(st, '', 'deposit');
    final opening = {'v': 1000, 'label': d['label'], 'source': 2, 'nonce': 3, 'salt': d['fields']['salt']};
    final args = {
      'domain': dom,
      'creator': false,
      'index': 0,
      'pages': [
        [d['leaf']],
      ],
      'opening': {'deposit': opening},
      'record': {'depositor': r['ua'], 'source': 2, 'nonce': 3},
      'validUntilBlock': 1,
    };
    final rq = {'depositor': r['ua'], 'value': 1000};
    final (st2, q) = await spendCmd(s, 'poolRagequit', {'args': args, 'shown': rq});
    eq([st2, q?['circuitId']], ['', 16], 'ragequit');
    eq(
      out(
        await freeCall('poolVerifyRagequit', {'circuitId': 16, 'public': q['public'], 'proof': q['fields']['proof']}),
      ),
      [
        '',
        {'verified': true},
      ],
      'verified',
    );
    final bad = merge(args, {
      'opening': {
        'deposit': merge(opening, {'v': 999}),
      },
    });
    if ((await spendCmd(s, 'poolRagequit', {'args': bad, 'shown': rq})).$1.isEmpty) fail_('a changed opening proved');
    done();
  });

  // zether-pool L3 Task 25b: the signing path. For each signing call, the digest ua-dart builds in pure Dart from the
  // same named fields is the digest this binding's call signs: the signature it returns recovers to the signer's key over
  // ua-dart's digest, and over ua-dart's digest of the fields with one term changed on the Dart side only it does not.
  // (The hidden deposit's Zether signature follows a proof: its digest is the typed rows' builder, read in both
  // packages.)
  test('signing_path', () async {
    final w = await W('pq_kat');
    final key = await w.uaKey(kind: 0x0108, account: 0, index: 0);
    final kd = key.keyData(), ua = hx(dart_ua.deriveUA(0x0108, kd));
    final zp = dart_ua.purposeTag('zether-pool');
    final tv = pvec('typed.json'), td = tv['domain'];
    final dom = dart_ua.PoolDomain(
      bytes(td['verifyingContract']),
      BigInt.from(td['chainId'] as int),
      bytes(td['salt']),
    );
    // the recovery itself against payment_request.json's signatures (positive control)
    final pr = vec('ua/payment_request.json');
    for (final r in [...pr['rows'] as List, ...pr['kemRecords'] as List]) {
      eq(hx(ecRecover(bytes(r['message']), bytes(r['signature'])) ?? []), pr['signer']['keyData'], 'recovery');
    }
    final h = await handles();
    h.pushSigner(k: key);
    h.setUa(k: key);
    void verifies(String row, Uint8List purpose, Uint8List digest, Uint8List changed, String sig) {
      Uint8List msg(Uint8List d) => dart_ua.uaMessage(0x0108, purpose, d);
      eq(hx(ecRecover(msg(digest), bytes(sig)) ?? []), hx(kd), '$row: over ua-dart\'s digest');
      if (hx(ecRecover(msg(changed), bytes(sig)) ?? []) == hx(kd)) fail_('$row: verifies over a changed term');
    }

    // the ASP root
    final asp = {'root': kk('asp.root'), 'seq': 12, 'validUntilBlock': 994000};
    final (st1, a) = await freeCall('poolSignAspRoot', {
      'domain': typedDom(tv),
      'fields': asp,
      'shown': {'root': asp['root'], 'seq': 12, 'token': td['verifyingContract']},
      'by': {'ua': 0},
    }, h);
    eq(st1, '', 'aspRoot');
    verifies(
      'aspRoot',
      zp,
      dart_ua.poolTypedAspRoot(dom, asp).signedDigest!,
      dart_ua.poolTypedAspRoot(dom, merge(asp, {'seq': 13})).signedDigest!,
      a['ua']['signature'] as String,
    );
    // the exclusion, from this key's UA
    final op = vec('typed/typed_ops.json')['ops']['UAZetherPoolExclude'];
    final dd = op['domains']['gov_router']['domain'];
    final m = merge(op['message'], {'from': ua});
    final (st2, x) = await freeCall('poolSignExclude', {
      'router': dd['verifyingContract'],
      'chainId': dd['chainId'],
      'chainUid': dd['salt'],
      'message': m,
      'shown': {'label': m['label'], 'reference': m['ref'], 'chainUid': dd['salt']},
    }, h);
    eq(st2, '', 'exclusion');
    dart_ua.PoolTyped ex(Map msg) => dart_ua.poolTypedExclude(
      bytes(dd['verifyingContract']),
      BigInt.parse(dd['chainId'] as String),
      bytes(dd['salt']),
      msg,
    );
    verifies(
      'exclusion',
      dart_ua.purposeTag('metatx'),
      ex(m).signedDigest!,
      ex(merge(m, {'label': kk('another label')})).signedDigest!,
      x['signature'] as String,
    );
    // the payment KEM record of version 1, family 1
    final pk = await w.paymentKemKey(ua: bytes(ua), family: 1, version: BigInt.one);
    h.setPaymentKem(k: pk);
    final rec = {'ua': ua, 'family': 1, 'version': 1, 'kemPk': hx(pk.kemPk())};
    final (st3, k3) = await freeCall('poolSignPaymentKemRecord', {
      'shown': {'family': 1, 'version': 1, 'kemPkHash': hx(pk.kemPkHash()), 'custodyTerms': false},
    }, h);
    eq(st3, '', 'payment KEM record');
    verifies(
      'paymentKemRecord',
      dart_ua.paymentKemPurpose,
      dart_ua.poolPaymentKemRecord(rec).signedDigest!,
      dart_ua.poolPaymentKemRecord(merge(rec, {'version': 2})).signedDigest!,
      k3['signature'] as String,
    );
    // the published request at k = 1, the non-zero and the zero kemPkHash
    final chainUid = D['fixture']['chainUid'], token = D['fixture']['token'];
    final s = await w.poolSpend(ua: bytes(ua), chainUid: bytes(chainUid), token: bytes(token));
    final (st4, ad) = await spendCmd(s, 'poolAddress', {'version': 1, 'k': 1}, h);
    eq(st4, '', 'address');
    for (final hash in [hx(pk.kemPkHash()), zeros(32)]) {
      final r = {
        'ua': ua,
        'family': 1,
        'chainUid': chainUid,
        'token': token,
        'seq': 1,
        'kemVersion': 1,
        'kemPkHash': hash,
        'k': 1,
        'aK': ad['address'],
      };
      final shown = {
        'chainUid': chainUid,
        'token': token,
        'version': 1,
        'k': 1,
        'kemPkHash': hash,
        'zeroLimit': hash == zeros(32),
      };
      final body = {'record': r, 'registered': hx(pk.kemPkHash()), 'shown': shown, 'count': 1};
      final (st5, q) = await spendCmd(s, 'poolSignPaymentRequest', body, h);
      eq(st5, '', 'request $hash');
      // another count than the record's `seq` signs nothing
      final (st5b, _) = await spendCmd(s, 'poolSignPaymentRequest', merge(body, {'count': 2}), h);
      eq(st5b, 'UAArgument', 'another count $hash');
      verifies(
        'paymentRequest $hash',
        dart_ua.paymentKemPurpose,
        dart_ua.poolPaymentRequestRecord(r).signedDigest!,
        dart_ua.poolPaymentRequestRecord(merge(r, {'k': 2})).signedDigest!,
        q['signature'] as String,
      );
    }
    // the public deposit, signed by this UA's key on its own spend handle
    final pdom = {'contract': token, 'chainId': 22779, 'chainUid': chainUid};
    final (st6, d) = await spendCmd(s, 'poolDepositPublic', {
      'args': {
        'domain': pdom,
        'denomination': 1000,
        'payee': null,
        'nonce': 3,
        'validUntilBlock': 1,
        'creator': false,
        'dummy': false,
      },
      'shown': {'amount': 1000, 'fee': 0, 'auditor': false, 'payee': null, 'groupTerms': false, 'attesting': null},
      'by': {'ua': 0},
    }, h);
    eq(st6, '', 'public deposit');
    final pd = dart_ua.PoolDomain(bytes(token), BigInt.from(22779), bytes(chainUid));
    final fields = d['fields'] as Map;
    verifies(
      'depositPublic',
      zp,
      dart_ua.poolTypedDepositPublic(pd, fields).signedDigest!,
      dart_ua.poolTypedDepositPublic(pd, merge(fields, {'denomination': 1001})).signedDigest!,
      d['signature']['ua']['signature'] as String,
    );
    eq(hx(dart_ua.poolTypedDepositPublic(pd, fields).signedDigest!), d['digest'], 'depositPublic digest');
    // the ragequit of that deposit, signed by its depositor (review B-8, controller call 2026-12-16 2): the label is
    // the landed deposit's record's (depositor, source 2, nonce 3); the struct carries the proof's hash only, so a
    // proof's bytes need no proving run here
    final rq = {
      'label': d['label'],
      'leafIndex': 0,
      'amount': 1000,
      'nullifier': kk('rq.nullifier'),
      'validUntilBlock': 1,
      'proof': hx(utf8.encode('a proof\'s bytes')),
    };
    final (st7, g) = await freeCall('poolSignRagequit', {
      'domain': pdom,
      'record': {'depositor': ua, 'source': 2, 'nonce': 3},
      'shown': {'depositor': ua, 'value': 1000},
      'ragequit': rq,
      'by': {'ua': 0},
    }, h);
    eq(st7, '', 'ragequit');
    verifies(
      'ragequit',
      zp,
      dart_ua.poolTypedRagequit(pd, rq).signedDigest!,
      dart_ua.poolTypedRagequit(pd, merge(rq, {'proof': hx(utf8.encode('another proof'))})).signedDigest!,
      g['ua']['signature'] as String,
    );
    done();
  });
}

// --- secp256k1 public key recovery (test code: what a verifier does with a 65-byte r ‖ s ‖ v signature) ---

final _p = BigInt.parse('fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f', radix: 16);
final _n = BigInt.parse('fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141', radix: 16);
final _g = (
  BigInt.parse('79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', radix: 16),
  BigInt.parse('483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8', radix: 16),
);

(BigInt, BigInt)? _add((BigInt, BigInt)? a, (BigInt, BigInt)? b) {
  if (a == null) return b;
  if (b == null) return a;
  final BigInt l;
  if (a.$1 == b.$1) {
    if ((a.$2 + b.$2) % _p == BigInt.zero) return null;
    l = BigInt.from(3) * a.$1 * a.$1 * (BigInt.two * a.$2).modInverse(_p) % _p;
  } else {
    l = (b.$2 - a.$2) * (b.$1 - a.$1).modInverse(_p) % _p;
  }
  final x = (l * l - a.$1 - b.$1) % _p;
  return (x, (l * (a.$1 - x) - a.$2) % _p);
}

(BigInt, BigInt)? _mul(BigInt k, (BigInt, BigInt) pt) {
  (BigInt, BigInt)? r, q = pt;
  for (; k > BigInt.zero; k >>= 1) {
    if (k.isOdd) r = _add(r, q);
    q = _add(q, q);
  }
  return r;
}

/// The 64-byte public key `x ‖ y` that signed the 32-byte [digest] with [sig] (`r ‖ s ‖ v`), or null.
Uint8List? ecRecover(Uint8List digest, Uint8List sig) {
  if (sig.length != 65) return null;
  BigInt b(List<int> x) => big(hx(x));
  final r = b(sig.sublist(0, 32)), s = b(sig.sublist(32, 64)), v = sig[64] >= 27 ? sig[64] - 27 : sig[64];
  var y = (r * r * r + BigInt.from(7)) % _p;
  y = y.modPow((_p + BigInt.one) >> 2, _p);
  if (y.isOdd != (v & 1 == 1)) y = _p - y;
  final ri = r.modInverse(_n), e = b(digest) % _n;
  final q = _add(_mul(s * ri % _n, (r, y)), _mul((_n - e) * ri % _n, _g));
  return q == null ? null : Uint8List.fromList([...bytes(word(q.$1)), ...bytes(word(q.$2))]);
}
