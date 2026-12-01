// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// user-profiles plan W7: the FRB surface of the user profiles. A temporary root (0700); new, list shows "default", create,
// open, sdk, lock, open again; the refusals by code. Needs the reference library: run.sh builds clients/scaas-sdk/ffi first.
import 'dart:io';
import 'dart:typed_data';

import 'package:scaas_sdk/scaas_sdk.dart';
import 'package:test/test.dart';

import 'support.dart';

void main() {
  setUpAll(() async => loadScaasSdk(lib));

  test('user profiles: first run default, create, open, the Sdk, lock, open again, by code', () async {
    final root = Directory.systemTemp.createTempSync('scaas-sdk-dart-user-profiles-');
    addTearDown(() => root.deleteSync(recursive: true));
    await Process.run('chmod', ['700', root.path]);
    expect(await failure(() => openProfiles(root.path, kdfMaxKib: 1 << 20, expectApi: generatedApiVersion + 1)), 'AbiMismatch');
    final ps = await openProfiles(root.path, kdfMaxKib: 1 << 20);
    expect((await ps.list()).map((p) => p.name), ['default']);
    final work = await ps.create(name: 'Work');
    expect(await ps.list(), hasLength(2));
    final p = await ps.open(id: work.id);
    expect(await failure(() => ps.open(id: work.id)), 'ProfileInUse');
    expect(await failure(() => ps.open(id: '01890000-0000-7000-8000-000000000000')), 'ProfileUnknown');
    final sdk = await p.sdk(chainProfiles: [], gasTables: []);
    expect(await sdk.vault().seeds(), isEmpty);
    await p.lock();
    expect(await failure(() => sdk.vault().seeds()), 'ProfileLocked', reason: 'the lock closed the Sdk');
    await (await ps.open(id: work.id)).lock();
    expect(ps.events(), isEmpty);
  });

  test('a foreign keychain through FRB: the marker written, an exception is VaultIo, never "no item" (review F-1)', () async {
    final root = Directory.systemTemp.createTempSync('scaas-sdk-dart-keychain-');
    addTearDown(() => root.deleteSync(recursive: true));
    await Process.run('chmod', ['700', root.path]);
    final kc = MemKeychain();
    final ps = await openProfiles(root.path, kdfMaxKib: 1 << 20, keychain: kc);
    final work = await ps.create(name: 'Work');
    final p = await ps.open(id: work.id);
    const pp = 'a profile passphrase 7';
    await p.setPassphrase(passphrase: sec(pp));
    await p.lock();
    final mine = kc.items.keys.where((n) => n.startsWith('scaas.profile.${work.id}.')).toList();
    expect(mine, contains('scaas.profile.${work.id}.protected'));
    expect(mine.length, greaterThanOrEqualTo(2), reason: 'the marker and the anchor: $mine');
    kc.explode = true;
    expect(await failure(() => ps.open(id: work.id, unlock: ProfileUnlock.passphrase(sec(pp)))), 'VaultIo');
    kc.explode = false;
    // review F-1-open: a keychain whose write throws is VaultIo, never Ok. A passphrase set's writes come after its commit
    // and are best-effort (review A-2: the set succeeds, the marker is written at the next protected open), so the open is
    // where the write error shows; the control opens once the keychain writes again
    final home = await ps.create(name: 'Home');
    final h = await ps.open(id: home.id);
    kc.explodePut = true;
    await h.setPassphrase(passphrase: sec(pp));
    await h.lock();
    expect(await failure(() => ps.open(id: home.id, unlock: ProfileUnlock.passphrase(sec(pp)))), 'VaultIo');
    kc.explodePut = false;
    await (await ps.open(id: home.id, unlock: ProfileUnlock.passphrase(sec(pp)))).lock();
    await (await ps.open(id: work.id, unlock: ProfileUnlock.passphrase(sec(pp)))).lock();
  });

  test('the raw profilesNew: a keychain closure that throws is VaultIo, never Internal (review F-5)', () async {
    final root = Directory.systemTemp.createTempSync('scaas-sdk-dart-raw-keychain-');
    addTearDown(() => root.deleteSync(recursive: true));
    await Process.run('chmod', ['700', root.path]);
    var explode = false;
    final items = <String, Uint8List>{};
    final ps = await profilesNew(
      expectApi: generatedApiVersion,
      needFeatures: BigInt.from(requiredFeatures),
      root: root.path,
      limits: limitsDefault(),
      kdfMaxKib: 1 << 20,
      keychain: true,
      keychainGet: (name) {
        if (explode) throw StateError('keychain down');
        final b = items[name];
        return KeychainAnswer(ok: true, found: b != null, bytes: b ?? Uint8List(0));
      },
      keychainPut: (name, bytes) {
        items[name] = bytes;
        return true;
      },
      keychainRemove: (name) {
        items.remove(name);
        return true;
      },
      authCreatePasskey: (_, __, ___) => throw UnimplementedError(),
      authGetAssertion: (_, __) => throw UnimplementedError(),
      authPlatformSecret: (_, __, ___, ____, _____) => throw UnimplementedError(),
      authP256Generate: (_) => throw UnimplementedError(),
      authP256Sign: (_, __, ___) => throw UnimplementedError(),
    );
    final work = await ps.create(name: 'Work');
    final p = await ps.open(id: work.id);
    const pp = 'a profile passphrase 7';
    await p.setPassphrase(passphrase: sec(pp));
    await p.lock();
    explode = true;
    expect(await failure(() => ps.open(id: work.id, unlock: ProfileUnlock.passphrase(sec(pp)))), 'VaultIo');
    explode = false;
    await (await ps.open(id: work.id, unlock: ProfileUnlock.passphrase(sec(pp)))).lock();
  });

  test('a key lock through FRB: ImportKey.keyPassphrase lowered, locked, a wrong passphrase by code (review D-3)', () async {
    final root = Directory.systemTemp.createTempSync('scaas-sdk-dart-key-lock-');
    addTearDown(() => root.deleteSync(recursive: true));
    await Process.run('chmod', ['700', root.path]);
    final ps = await openProfiles(root.path, kdfMaxKib: 1 << 20);
    final work = await ps.create(name: 'Work');
    final p = await ps.open(id: work.id);
    await p.setPassphrase(passphrase: sec('a profile passphrase 7'));
    final sdk = await p.sdk(chainProfiles: [], gasTables: []);
    final vault = sdk.vault();
    await vault.generate(req: Generate(label: 'Main', vaultPassphrase: sec(pass)));
    final seed = (await vault.seeds()).single.id;
    const kp = 'a key passphrase 11';
    final raw = Uint8List.fromList(List.generate(32, (i) => i + 7));
    final key = await vault.importKey(
        req: ImportKey(seed: seed, network: 'evm', secret: secretOf(raw), vaultPassphrase: sec(pass), keyPassphrase: sec(kp)));
    await vault.lockKey(seed: seed, key: key);
    expect(await failure(() => vault.unlockKey(seed: seed, key: key, unlock: Unlock.passphrase(sec('not the one 11')))),
        'VaultOpen');
    await vault.unlockKey(seed: seed, key: key, unlock: Unlock.passphrase(sec(kp)));
    await p.lock();
  });
}

/// An app's keychain in memory (review F-1); `explode` throws from a read (writes still work, so a read error taken for "no
/// item" would rewrite the marker and the anchor and open: the mutant the test kills); `explodePut` from a write (review
/// F-1-open).
class MemKeychain implements ProfileKeychain {
  final items = <String, Uint8List>{};
  bool explode = false;
  bool explodePut = false;

  @override
  Future<Uint8List?> get(String name) async {
    if (explode) throw StateError('keychain down');
    return items[name];
  }

  @override
  Future<void> put(String name, Uint8List bytes) async {
    if (explodePut) throw StateError('keychain full');
    items[name] = bytes;
  }

  @override
  Future<void> remove(String name) async {
    items.remove(name);
  }
}
