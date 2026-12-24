// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// X25519 (RFC 7748) as one library: the class and its ladder. The barrel
// shows only [X25519]; `$x25519` is a hook for X-Wing and for known-answer
// tests.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;
import 'package:hashlib/hashlib.dart' show HashDigest;
import 'package:hashlib/random.dart' show randomBytes;

import 'algorithms/x25519/arith_64bit.dart'
    if (dart.library.js_interop) 'algorithms/x25519/arith_32bit.dart';
import 'core/checks.dart' show validateLength;
import 'core/key_info.dart';
import 'core/key_pair.dart';
import 'core/pem.dart';
import 'utils/wipe.dart';

part 'algorithms/x25519/x25519.dart';
