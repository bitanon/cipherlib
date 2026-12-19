// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// SLH-DSA (FIPS 205) as one library: the signature scheme, its algorithms
// (WOTS+, XMSS, the hypertree and FORS) and the hash functions of its two
// families. The barrel shows only [SLHDSA]; the `$` functions are hooks for
// known-answer tests.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;
import 'package:hashlib/hashlib.dart'
    show BlockHashBase, BlockHashSink, ChainingStateSink, HMAC, sha256, sha512;
import 'package:hashlib/random.dart' show randomBytes;

import 'algorithms/slhdsa/hash.dart';
import 'algorithms/slhdsa/shake_64bit.dart'
    if (dart.library.js_interop) 'algorithms/slhdsa/shake_32bit.dart';
import 'core/checks.dart' show validateLength;
import 'core/key_pair.dart';
import 'core/signature.dart';
import 'utils/wipe.dart';

part 'algorithms/slhdsa/slhdsa.dart';
part 'algorithms/slhdsa/slhdsa_core.dart';
part 'algorithms/slhdsa/slhdsa_hash.dart';
