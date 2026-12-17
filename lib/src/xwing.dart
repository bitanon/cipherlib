// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// X-Wing (draft-connolly-cfrg-xwing-kem-11) as one library, over ML-KEM-768
// and X25519. The barrel shows only [XWing]; `$xwingEncapsDerand` is a hook
// for known-answer tests.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;
import 'package:hashlib/hashlib.dart' show HashDigest, Shake256, sha3_256;
import 'package:hashlib/random.dart' show randomBytes;

import 'core/checks.dart' show lengthError, validateLength;
import 'core/kem.dart';
import 'mlkem.dart' show $encapsInternal, MLKEM;
import 'utils/wipe.dart';
import 'x25519.dart' show $x25519, X25519;

part 'algorithms/xwing/xwing.dart';
