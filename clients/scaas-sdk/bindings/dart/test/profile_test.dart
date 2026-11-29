// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// user-profiles plan W7: the FRB surface of the user profiles. A temporary root (0700); new, list shows "default", create,
// open, sdk, lock, open again; the refusals by code. Needs the reference library: run.sh builds clients/scaas-sdk/ffi first.
import 'dart:io';

import 'package:scaas_sdk/scaas_sdk.dart';
import 'package:test/test.dart';

import 'support.dart';

void main() {
  setUpAll(() async => loadScaasSdk(lib));

  test('user profiles: first run default, create, open, the Sdk, lock, open again, by code', () async {
    final root = Directory.systemTemp.createTempSync('scaas-sdk-dart-user-profiles-');
    addTearDown(() => root.deleteSync(recursive: true));
    await Process.run('chmod', ['700', root.path]);
    expect(await failure(() => openProfiles(root.path, expectApi: generatedApiVersion + 1)), 'AbiMismatch');
    final ps = await openProfiles(root.path);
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
}
