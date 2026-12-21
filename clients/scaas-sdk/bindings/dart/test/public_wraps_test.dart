// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Public wraps review E-1 / Codex C-11 (CLI-SDK-0012, PWR-0015): `Wallet::create_public_wraps`' result reaches Dart by value:
// `PublicWrapResult`, `NotNow` and `NotPossible` are sealed classes a caller reads by an exhaustive switch (no opaque handle),
// and `PublicWrapsCreated` carries the sends and their operations. No library is loaded: the shapes are the generated code's.
import 'package:scaas_sdk/scaas_sdk.dart';
import 'package:test/test.dart';

String read(PublicWrapResult r) => switch (r) {
      PublicWrapResult_Exists(:final address) => 'exists $address',
      PublicWrapResult_Created(:final address) => 'created $address',
      PublicWrapResult_NotPossible(reason: NotPossible_UnderlyingRefused(:final error)) => 'refused $error',
      PublicWrapResult_NotPossible(:final reason) => 'not possible ${reason.runtimeType}',
      PublicWrapResult_NotNow(reason: NotNow_NotYet(:final publicFrom)) => 'not yet $publicFrom',
      PublicWrapResult_NotNow(:final reason) => 'not now ${reason.runtimeType}',
    };

void main() {
  test('a create_public_wraps result is read by value in Dart', () {
    final r = PublicWrapsCreated(
      wrapKind: WrapKind.pqz,
      d0: const PublicWrapResult.created(address: '0x01'),
      d2: const PublicWrapResult.notPossible(reason: NotPossible.underlyingRefused(error: 'UnderlyingInvalid')),
      d6: PublicWrapResult.notNow(reason: NotNow.notYet(publicFrom: BigInt.from(7))),
      sends: const ['0xaa'],
      ops: const ['op-1'],
    );
    expect([read(r.d0), read(r.d2), read(r.d6)], ['created 0x01', 'refused UnderlyingInvalid', 'not yet 7']);
    expect(read(const PublicWrapResult.exists(address: '0x02')), 'exists 0x02');
    expect(r.d2, const PublicWrapResult.notPossible(reason: NotPossible.underlyingRefused(error: 'UnderlyingInvalid')));
    expect([...r.sends, ...r.ops], ['0xaa', 'op-1']);
  });
}
