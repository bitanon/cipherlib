// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// LMS and HSS (RFC 8554, RFC 9858) as one library: the verification of the
// stateful hash-based signatures, and the hash functions of their four
// families. The barrel shows only [LMS] and [HSS].

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;

import 'algorithms/lms/hash.dart';
import 'algorithms/lms/sha256_64bit.dart'
    if (dart.library.js_interop) 'algorithms/lms/sha256_32bit.dart';
import 'algorithms/lms/shake_64bit.dart'
    if (dart.library.js_interop) 'algorithms/lms/shake_32bit.dart';
import 'core/checks.dart' show lengthError;

part 'algorithms/lms/lms.dart';
part 'algorithms/lms/lms_core.dart';
