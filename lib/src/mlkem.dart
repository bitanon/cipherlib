// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// ML-KEM (FIPS 203) as one library: the KEM, its K-PKE layer and the
// polynomial arithmetic. The barrel shows only [MLKEM]; the `$` functions
// are hooks for known-answer tests.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart'
    show HashDigest, Shake256, sha3_256, sha3_512;
import 'package:hashlib/random.dart' show randomBytes;

import 'algorithms/mlkem/arith_64bit.dart'
    if (dart.library.js_interop) 'algorithms/mlkem/arith_32bit.dart';

export 'algorithms/mlkem/arith_64bit.dart'
    if (dart.library.js_interop) 'algorithms/mlkem/arith_32bit.dart'
    show $rejUniform;
import 'core/checks.dart' show validateLength;
import 'core/kem.dart';
import 'utils/wipe.dart';

part 'algorithms/mlkem/kpke.dart';
part 'algorithms/mlkem/mlkem.dart';
part 'algorithms/mlkem/mlkem_core.dart';
