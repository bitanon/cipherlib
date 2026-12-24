// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// RSA keys and finite-field Diffie-Hellman as one library, over the same
// numbers: limbs over the Montgomery product of a twin, 28-bit limbs on
// the VM and 20-bit on the web. For RSA, the public and the private
// operation, key generation, and the DER and PEM forms of a key; for DH,
// the groups and the key agreement. The barrel shows [DH], [RSA], the keys
// and the schemes; tests reach the RSA operations through the `$`
// functions.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;
import 'package:hashlib/hashlib.dart'
    show BlockHashBase, HashDigest, sha1, sha256, sha384, sha512;
import 'package:hashlib/random.dart' show randomBytes;

import 'algorithms/rsa/arith_64bit.dart'
    if (dart.library.js_interop) 'algorithms/rsa/arith_32bit.dart';
import 'core/aead.dart' show AuthenticationException, authenticationError;
import 'core/checks.dart' show lengthError, validateLength;
import 'core/der.dart';
import 'core/kem.dart' show KEMBase, KEMSecret;
import 'core/key_pair.dart';
import 'core/pem.dart';
import 'utils/wipe.dart';

part 'algorithms/dh/dh.dart';
part 'algorithms/dh/groups.dart';
part 'algorithms/rsa/bignum.dart';
part 'algorithms/rsa/encryption.dart';
part 'algorithms/rsa/key.dart';
part 'algorithms/rsa/keygen.dart';
part 'algorithms/rsa/signature.dart';
