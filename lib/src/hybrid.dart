// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The hybrid KEMs as one library: X-Wing (draft-connolly-cfrg-xwing-kem-11)
// over ML-KEM-768 and X25519, and those of
// draft-irtf-cfrg-concrete-hybrid-kems-04 over ML-KEM and a NIST curve. The
// barrel shows only [MLKEM1024P384] and [XWing]; `$mlkem1024p384EncapsDerand`
// and `$xwingEncapsDerand` are hooks for known-answer tests.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;
import 'package:hashlib/hashlib.dart' show HashDigest, Shake256, sha3_256;
import 'package:hashlib/random.dart' show randomBytes;

import 'core/checks.dart' show lengthError, validateLength;
import 'core/kem.dart';
import 'ec.dart' show $p384Group;
import 'mlkem.dart' show $encapsInternal, MLKEM;
import 'utils/wipe.dart';
import 'x25519.dart' show $x25519, X25519;

part 'algorithms/hybrid/mlkem1024p384.dart';
part 'algorithms/hybrid/xwing.dart';

/// The seed expansion of both KEMs: SHAKE256 of [sk] to [n] bytes, the
/// ML-KEM seed d || z, then the traditional key's.
@pragma('vm:prefer-inline')
Uint8List _expand(Uint8List sk, int n) {
  final h = Shake256(n).createSink()..add(sk);
  final x = h.digest().bytes;
  h.dispose();
  return x;
}

/// The combiner of both KEMs: SHA3-256(ss_M || ss_T || ct_T || pk_T ||
/// [label]). Zeroes [ssM], [ssT] and the hash's state.
@pragma('vm:prefer-inline')
HashDigest _combine(Uint8List ssM, Uint8List ssT, Uint8List ctT, Uint8List pkT,
    List<int> label) {
  final h = sha3_256.createSink()
    ..add(ssM)
    ..add(ssT)
    ..add(ctT)
    ..add(pkT)
    ..add(label);
  final ss = h.digest();
  h.dispose();
  wipe(ssM);
  wipe(ssT);
  return ss;
}
