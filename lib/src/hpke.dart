// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// HPKE (RFC 9180, and draft-ietf-hpke-hpke-06 which revises it) as one
// library: the suite, its DHKEMs over X25519 and the NIST curves, the key
// schedule and the two contexts. The barrel shows [HPKE], [HPKEAEAD],
// [HPKEKDF], [HPKEKEM], [HPKERecipient], [HPKESealed] and [HPKESender];
// `$hpkeSender` encapsulates with the ephemeral key of a seed,
// `$hpkeSequence` is the message counter of a context, and
// `$hpkeCandidates` runs the candidate loop of DeriveKeyPair with the test
// of a scalar given, for the tests.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;
import 'package:hashlib/hashlib.dart'
    show HKDF, HMAC, HashDigest, sha256, sha384, sha512;
import 'package:hashlib/random.dart' show randomBytes;

import 'aes.dart' show AES, AESGCM;
import 'chacha20.dart' show ChaCha20Poly1305;
import 'core/aead.dart' show AuthenticationException;
import 'core/checks.dart' show disposedError, lengthError, validateLength;
import 'core/key_pair.dart';
import 'ec.dart'
    show
        $p256Dhkem,
        $p256Scalar,
        $p384Dhkem,
        $p384Scalar,
        $p521Dhkem,
        $p521Scalar;
import 'utils/wipe.dart';
import 'x25519.dart' show $x25519, X25519;

part 'algorithms/hpke/context.dart';
part 'algorithms/hpke/dhkem.dart';
part 'algorithms/hpke/hpke.dart';
part 'algorithms/hpke/labeled.dart';
