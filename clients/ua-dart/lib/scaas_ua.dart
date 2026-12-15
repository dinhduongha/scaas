// SPDX-License-Identifier: LicenseRef-SCaaS-Community-1.0
/// SCaaS Universal Account identity layer (accounts.md §1.3-§1.6) in pure Dart; same rules as the Rust, JS, Python,
/// Go and C# libraries (smartcontracts/vectors/ua pins all). Runs on the VM and compiled to JS. UNAUDITED.
library;

export 'src/keydata.dart' show validateKeyData, blsMultiCompress, blsMultiExpand;
export 'src/table.dart'
    show
        UAError,
        Kind,
        kinds,
        schemes,
        pqzKeyLengths,
        groups,
        purposes,
        governanceBits,
        kindInfo,
        isNative,
        isZether,
        isSigning,
        hasSurplusForm,
        isPqzHolder,
        isMember;
export 'src/ua.dart';
export 'src/keccak.dart' show keccak256;
export 'src/pool.dart';
