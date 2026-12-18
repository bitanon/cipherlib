// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// ML-DSA (FIPS 204) as one library: the signature scheme, its algorithms and
// the polynomial arithmetic. The barrel shows only [MLDSA]; the `$`
// functions are hooks for known-answer tests.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;
import 'package:hashlib/hashlib.dart' show BlockHashSink, Shake256;
import 'package:hashlib/random.dart' show randomBytes;

import 'algorithms/mldsa/arith_64bit.dart'
    if (dart.library.js_interop) 'algorithms/mldsa/arith_32bit.dart';
import 'core/checks.dart' show validateLength;
import 'core/key_pair.dart';
import 'core/signature.dart';
import 'utils/wipe.dart';

part 'algorithms/mldsa/mldsa.dart';
part 'algorithms/mldsa/mldsa_core.dart';
