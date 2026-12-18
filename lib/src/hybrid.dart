// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The hybrid KEMs of draft-irtf-cfrg-concrete-hybrid-kems-04 over ML-KEM and
// a NIST curve, as one library. The barrel shows only [MLKEM1024P384];
// `$mlkem1024p384EncapsDerand` is a hook for known-answer tests.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;
import 'package:hashlib/hashlib.dart' show HashDigest, Shake256, sha3_256;
import 'package:hashlib/random.dart' show randomBytes;

import 'core/checks.dart' show lengthError, validateLength;
import 'core/kem.dart';
import 'ec.dart' show $p384Group;
import 'mlkem.dart' show $encapsInternal, MLKEM;
import 'utils/wipe.dart';

part 'algorithms/hybrid/mlkem1024p384.dart';
