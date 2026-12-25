// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// XMSS and XMSS^MT (RFC 8391, NIST SP 800-208) as one library: the
// verification of the stateful hash-based signatures, and the hash functions
// of their four families. The barrel shows only [XMSS] and [XMSSMT].

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;

import 'algorithms/xmss/hash.dart';
import 'algorithms/xmss/sha256_64bit.dart'
    if (dart.library.js_interop) 'algorithms/xmss/sha256_32bit.dart';
import 'algorithms/xmss/shake_64bit.dart'
    if (dart.library.js_interop) 'algorithms/xmss/shake_32bit.dart';
import 'core/checks.dart' show lengthError;

part 'algorithms/xmss/xmss.dart';
part 'algorithms/xmss/xmss_core.dart';
