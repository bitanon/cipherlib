// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../hpke.dart';

// HMAC with each hash of the KDFs. They are named here, as inside
// [HPKEKDF] the names of the hashes are its own values.
const _hmacSha256 = HMAC(sha256);
const _hmacSha384 = HMAC(sha384);
const _hmacSha512 = HMAC(sha512);

/// `HPKE-v1`, which starts every labeled input (RFC 9180, section 4)
const _v1 = [0x48, 0x50, 0x4b, 0x45, 0x2d, 0x76, 0x31];

/// LabeledExtract(salt, label, ikm) of RFC 9180, section 4, with the KDF of
/// [mac] under the [suite] id: HKDF-Extract of `HPKE-v1`, the suite, the
/// [label] and the [ikm]. An empty [salt] is the zero bytes of RFC 5869:
/// HMAC pads its key with zeros.
///
/// The caller zeroes the result.
Uint8List _labeledExtract(
    HMAC mac, List<int> suite, List<int> salt, List<int> label, List<int> ikm) {
  final keyed = mac.by(salt);
  final sink = keyed.createSink()
    ..add(_v1)
    ..add(suite)
    ..add(label)
    ..add(ikm);
  final prk = sink.digest().bytes;
  sink.dispose();
  keyed.dispose();
  return prk;
}

/// LabeledExpand(prk, label, info, L) of RFC 9180, section 4, with the KDF
/// of [mac] under the [suite] id: HKDF-Expand of the [prk] to [length]
/// bytes, with the info [length] in two bytes, `HPKE-v1`, the suite, the
/// [label] and the [info], which holds bytes and no secret.
Uint8List _labeledExpand(HMAC mac, List<int> suite, Uint8List prk,
    List<int> label, Uint8List info, int length) {
  final labeled = Uint8List(9 + suite.length + label.length + info.length);
  labeled[0] = length >>> 8;
  labeled[1] = length & 0xFF;
  int p = 2;
  for (int i = 0; i < 7; ++i) {
    labeled[p++] = _v1[i];
  }
  for (int i = 0; i < suite.length; ++i) {
    labeled[p++] = suite[i];
  }
  for (int i = 0; i < label.length; ++i) {
    labeled[p++] = label[i];
  }
  labeled.setRange(p, labeled.length, info);
  return HKDF(mac, info: labeled, keyLength: length).expand(prk).bytes;
}
