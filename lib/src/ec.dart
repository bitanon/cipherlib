// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Elliptic curves y^2 = x^3 - 3x + b of prime order as one library: points,
// ECDH and ECDSA on P-256, P-384 and P-521, over the Montgomery arithmetic
// of a twin, 32-bit limbs on the VM and 16-bit on the web. The barrel shows
// only [ECDH] and [ECDSA]; `$p384Group` is the P-384 group of the hybrid
// KEMs.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;
import 'package:hashlib/hashlib.dart'
    show HMAC, HashDigest, sha256, sha384, sha512;
import 'package:hashlib/random.dart' show randomBytes;

import 'algorithms/ec/arith_64bit.dart'
    if (dart.library.js_interop) 'algorithms/ec/arith_32bit.dart';
import 'core/checks.dart' show lengthError;
import 'core/der.dart';
import 'core/key_info.dart';
import 'core/key_pair.dart';
import 'core/pem.dart';
import 'core/signature.dart';
import 'utils/wipe.dart';

part 'algorithms/ec/curve.dart';
part 'algorithms/ec/ecdh.dart';
part 'algorithms/ec/ecdsa.dart';
part 'algorithms/ec/key.dart';
part 'algorithms/ec/p256.dart';
part 'algorithms/ec/p384.dart';
part 'algorithms/ec/p521.dart';
