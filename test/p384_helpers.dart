// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// What the ECDH and ECDSA tests share about P-384.

import 'dart:typed_data';

import 'package:cipherlib/codecs.dart';

/// P-384's field prime, 2^384 - 2^128 - 2^96 + 2^32 - 1, as 48 bytes
final p384p = fromHex('ffffffffffffffffffffffffffffffff'
    'fffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff');

/// P-384's group order n, as 48 bytes (SEC 2, section 3.2.1)
final p384n = fromHex('ffffffffffffffffffffffffffffffff'
    'ffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973');

/// The compressed form of the uncompressed point [q]: 02 or 03 by the
/// parity of y, then x
Uint8List compress(List<int> q) =>
    Uint8List.fromList([2 + (q[96] & 1), ...q.sublist(1, 49)]);
