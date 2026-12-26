// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The body of wallet_test.dart's `handle_freed_once`, which starts it in a process of its own: `liveHandles` counts every handle of
// the process, and beside other tests a handle of theirs that the GC finalizes in between moves the count.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:scaas_ua_frb/scaas_ua_frb.dart';

// package:test's `expect` runs inside a test alone
void live(int n, String when) {
  final l = liveHandles();
  if (l != n) throw StateError('$when: $l live handles, not $n');
}

Future<void> main() async {
  final path = Platform.environment['SCAAS_UA_LIB'] ?? 'rust/target/debug/libscaas_ua_frb.so';
  await ScaasUa.init(externalLibrary: ExternalLibrary.open(path));
  final vectors = Platform.environment['SCAAS_UA_VECTORS'] ?? '../../smartcontracts/vectors/ua';
  final keys = jsonDecode(File('$vectors/keys.json').readAsStringSync());
  final m = (keys['mnemonics'] as List).firstWhere((m) => m['id'] == 'twelve_words');
  SecretBytes secret(String k) => SecretBytes.take(utf8.encode(m[k] as String));
  live(0, 'at the start');
  final wl = await walletFromMnemonic(words: secret('words'), bip39Passphrase: secret('passphrase'));
  final k = await wl.uaKey(kind: 0x0102, account: 0, index: 0);
  final k30 = await wl.uaKey(kind: 0x0130, account: 0, index: 0);
  final kk = await keyKemKey(k: k30, version: BigInt.zero);
  live(4, 'a wallet and three keys');
  k.dispose();
  k.dispose(); // a second dispose frees nothing
  live(3, 'one key disposed twice');
  var refused = false;
  try {
    k.keyData();
  } catch (_) {
    refused = true;
  }
  if (!refused) throw StateError('a disposed handle answered');
  kk.dispose();
  k30.dispose();
  wl.dispose();
  live(0, 'each handle freed once, the wallet too');
  print('handles freed once');
  exit(0); // the bridge's port keeps the process
}
