// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// RSA keys as one library: the numbers of a key as limbs over the
// Montgomery product of a twin, 28-bit limbs on the VM and 16-bit on the
// web; the public and the private operation; key generation; and the DER
// and PEM forms of a key. The barrel shows [RSA], [RSAKeyPair],
// [RSAPrivateKey] and [RSAPublicKey]; tests reach the operations through
// the `$` functions.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;
import 'package:hashlib/random.dart' show randomBytes;

import 'algorithms/rsa/arith_64bit.dart'
    if (dart.library.js_interop) 'algorithms/rsa/arith_32bit.dart';
import 'core/der.dart';
import 'core/pem.dart';
import 'utils/wipe.dart';

part 'algorithms/rsa/bignum.dart';
part 'algorithms/rsa/key.dart';
part 'algorithms/rsa/keygen.dart';
