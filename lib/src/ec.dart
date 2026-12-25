// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Elliptic curves of prime order as one library: points, ECDH and ECDSA on
// P-256, P-384 and P-521, which are y^2 = x^3 - 3x + b, and on secp256k1,
// which is y^2 = x^3 + 7, with the Schnorr signatures of BIP 340 on that
// one, and on the Brainpool curves of RFC 5639, each through its twist with
// a = -3, over the Montgomery arithmetic of a twin, 32-bit limbs on the VM and
// 16-bit on the web. The barrel shows only [ECDH], [ECDSA] and [Schnorr];
// `$p384Group` is the P-384 group of the hybrid KEMs, `$p256Dhkem`,
// `$p384Dhkem` and `$p521Dhkem` are the Diffie-Hellman of HPKE with
// `$p256Scalar`, `$p384Scalar` and `$p521Scalar` as its test of a private
// key, the `$p256Vrf` functions are the P-256 suites of ECVRF (RFC 9381) for
// `ecvrf.dart`, with `$p256VrfH` and `$p256Sswu` as their hashes to the
// curve for the tests, and `$schnorrSign` signs with the auxiliary bytes
// given, for the tests.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;
import 'package:hashlib/hashlib.dart'
    show HMAC, HashDigest, sha256, sha384, sha512;
import 'package:hashlib/random.dart' show randomBytes;

import 'algorithms/ec/arith_64bit.dart'
    if (dart.library.js_interop) 'algorithms/ec/arith_32bit.dart';
import 'core/checks.dart' show lengthError, validateLength;
import 'core/der.dart';
import 'core/key_info.dart';
import 'core/key_pair.dart';
import 'core/pem.dart';
import 'core/signature.dart';
import 'core/xmd.dart';
import 'utils/wipe.dart';

part 'algorithms/ec/bp256.dart';
part 'algorithms/ec/bp384.dart';
part 'algorithms/ec/bp512.dart';
part 'algorithms/ec/curve.dart';
part 'algorithms/ec/curve_a0.dart';
part 'algorithms/ec/ecdh.dart';
part 'algorithms/ec/ecdsa.dart';
part 'algorithms/ec/key.dart';
part 'algorithms/ec/p256.dart';
part 'algorithms/ec/p384.dart';
part 'algorithms/ec/p521.dart';
part 'algorithms/ec/rfc6979.dart';
part 'algorithms/ec/schnorr.dart';
part 'algorithms/ec/secp256k1.dart';
part 'algorithms/ec/vrf.dart';
