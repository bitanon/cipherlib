// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// FrodoKEM and eFrodoKEM (draft-longa-cfrg-frodokem-04, the text of
// ISO/IEC 18033-2:2006/Amd 2) as one library: the two KEMs, the scheme
// they share and its matrix arithmetic. The barrel shows only [FrodoKEM]
// and [EFrodoKEM]; `$frodoEncaps` is a hook for known-answer tests.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show HashDigest, Shake128, Shake256;
import 'package:hashlib/random.dart' show randomBytes;

import 'algorithms/frodokem/matrix_64bit.dart'
    if (dart.library.js_interop) 'algorithms/frodokem/matrix_32bit.dart';
import 'core/checks.dart' show validateLength;
import 'core/kem.dart';
import 'utils/wipe.dart';

part 'algorithms/frodokem/frodokem.dart';
part 'algorithms/frodokem/matrix.dart';
part 'algorithms/frodokem/scheme.dart';
