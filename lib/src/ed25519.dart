// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Ed25519 (RFC 8032) as one library: the signature scheme and its
// arithmetic modulo the group order. The curve arithmetic is a part of the
// X25519 twins, whose field it shares. The barrel shows only [Ed25519] and
// [Ed25519ph]; the `$edVrf` functions are the edwards25519 suites of ECVRF
// (RFC 9381) for `ecvrf.dart`, with `$edVrfH` and `$edEll2` as their hashes
// to the curve for the tests, and the other `$` functions are hooks for
// known-answer tests.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;
import 'package:hashlib/hashlib.dart' show sha512;
import 'package:hashlib/random.dart' show randomBytes;

import 'algorithms/x25519/arith_64bit.dart'
    if (dart.library.js_interop) 'algorithms/x25519/arith_32bit.dart';
import 'core/checks.dart' show lengthError, validateLength;
import 'core/key_info.dart';
import 'core/key_pair.dart';
import 'core/pem.dart';
import 'core/signature.dart';
import 'core/xmd.dart';
import 'utils/wipe.dart';

part 'algorithms/ed25519/ed25519.dart';
part 'algorithms/ed25519/scalar.dart';
part 'algorithms/ed25519/vrf.dart';
