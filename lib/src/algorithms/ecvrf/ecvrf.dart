// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ecvrf.dart';

/// ECVRF, the verifiable random function of [RFC 9381][rfc] on an elliptic
/// curve: the holder of a private key turns an input into an output that
/// nobody else can tell from random bytes, and a proof with which anyone who
/// has the public key checks that output.
///
/// ```dart
/// const vrf = ECVRF.edwards25519Ell2();
/// final keys = vrf.keygen();
/// final proof = vrf.prove(keys.privateKey, input);
/// final output = vrf.proofToHash(proof);
///
/// // with the public key, the input and the proof
/// final checked = vrf.verify(keys.publicKey, input, proof);
/// if (checked == null) throw StateError('not a proof of the input');
/// ```
///
/// A key has one output for an input, and one proof: proving is
/// deterministic, and no other output has a proof that [verify] takes. The
/// keys are those of `ECDSA.p256()` on P-256, and of `Ed25519` on
/// edwards25519.
///
/// The four suites of the RFC differ in the curve, and in how they hash the
/// input to a point of it. Try-and-increment, of [ECVRF.p256Tai] and
/// [ECVRF.edwards25519Tai], takes a time that depends on the input, though
/// never on the private key: where the input is a secret, use
/// [ECVRF.p256Sswu] or [ECVRF.edwards25519Ell2], whose maps of RFC 9380
/// take the same steps for every input. A proof of one suite is none of
/// another.
///
/// [rfc]: https://www.rfc-editor.org/rfc/rfc9381
///
/// {@category Signatures}
final class ECVRF {
  /// ECVRF-P256-SHA256-TAI: P-256 with SHA-256, hashing the input to the
  /// curve by try-and-increment. Proofs are 81 bytes and outputs 32.
  const ECVRF.p256Tai() : _suite = const _P256Suite(false);

  /// ECVRF-P256-SHA256-SSWU: P-256 with SHA-256, hashing the input to the
  /// curve by the simplified SWU map of RFC 9380. Proofs are 81 bytes and
  /// outputs 32.
  const ECVRF.p256Sswu() : _suite = const _P256Suite(true);

  /// ECVRF-EDWARDS25519-SHA512-TAI: edwards25519 with SHA-512, hashing the
  /// input to the curve by try-and-increment. Proofs are 80 bytes and
  /// outputs 64.
  const ECVRF.edwards25519Tai() : _suite = const _EdwardsSuite(false);

  /// ECVRF-EDWARDS25519-SHA512-ELL2: edwards25519 with SHA-512, hashing the
  /// input to the curve by the Elligator 2 map of RFC 9380. Proofs are 80
  /// bytes and outputs 64.
  const ECVRF.edwards25519Ell2() : _suite = const _EdwardsSuite(true);

  final _Suite _suite;

  /// The name of the suite in RFC 9381, such as
  /// `ECVRF-EDWARDS25519-SHA512-ELL2`.
  String get name => _suite.name;

  /// Byte length of a private key: 32
  int get privateKeySize => 32;

  /// Byte length of a public key made by [keygen]: 65 on P-256, an
  /// uncompressed point, and 32 on edwards25519
  int get publicKeySize => _suite.publicKeySize;

  /// Byte length of a proof: 81 on P-256, and 80 on edwards25519
  int get proofSize => _suite.proofSize;

  /// Byte length of an output: 32 on P-256, and 64 on edwards25519
  int get outputSize => _suite.outputSize;

  /// Byte length of the seed of [keygen]: 40 on P-256, and 32 on
  /// edwards25519
  int get seedSize => _suite.seedSize;

  /// Generates a [KeyPair]: a random one, or the one of a [seed] of
  /// [seedSize] bytes. It is the key pair that `ECDSA.p256().keygen` makes
  /// on P-256, and `Ed25519().keygen` on edwards25519.
  ///
  /// Throws [ArgumentError] if a provided [seed] is not [seedSize] bytes.
  KeyPair keygen({List<int>? seed}) => _suite.keygen(seed);

  /// Returns the public key of the [privateKey], [publicKeySize] bytes.
  ///
  /// Throws [ArgumentError] if [privateKey] is not a private key of the
  /// curve: on P-256, 32 bytes from 1 to n - 1; on edwards25519, 32 bytes,
  /// or 64 of which the last 32 are the public key of the first.
  Uint8List publicKey(List<int> privateKey) => _suite.publicKey(privateKey);

  /// Returns the proof of the [input] under the [privateKey], [proofSize]
  /// bytes: the same one for the same key and input. [proofToHash] gives
  /// the output of it.
  ///
  /// Throws [ArgumentError] if [privateKey] is not a private key of the
  /// curve, as [publicKey] does.
  Uint8List prove(List<int> privateKey, List<int> input) =>
      _suite.prove(privateKey, input);

  /// Returns the output of the [input] under the key of [publicKey],
  /// [outputSize] bytes, if the [proof] proves it, and `null` if not: for a
  /// proof of another length, one that is not a point of the curve and two
  /// numbers in range, or one of another input, key or suite.
  ///
  /// The public key is validated, as the RFC asks where a key may come
  /// from an adversary: it is a point of the curve, on P-256 in either
  /// SEC 1 form, and on edwards25519 not one of small order.
  ///
  /// Throws [ArgumentError] if [publicKey] is not such a key.
  Uint8List? verify(List<int> publicKey, List<int> input, List<int> proof) =>
      _suite.verify(publicKey, input, proof);

  /// Returns the output of a [proof] that [prove] made, [outputSize] bytes.
  ///
  /// It checks no proof: the output of a proof from someone else is the one
  /// that [verify] returns.
  ///
  /// Throws [ArgumentError] if [proof] is not [proofSize] bytes, or not a
  /// point of the curve and two numbers in range.
  Uint8List proofToHash(List<int> proof) => _suite.hash(proof);
}

/// A suite of RFC 9381, section 5.5
abstract class _Suite {
  const _Suite();

  String get name;
  int get publicKeySize;
  int get proofSize;
  int get outputSize;
  int get seedSize;
  KeyPair keygen(List<int>? seed);
  Uint8List publicKey(List<int> privateKey);
  Uint8List prove(List<int> privateKey, List<int> input);
  Uint8List? verify(List<int> publicKey, List<int> input, List<int> proof);
  Uint8List hash(List<int> proof);
}

/// ECVRF-P256-SHA256-SSWU if [sswu], and ECVRF-P256-SHA256-TAI if not
final class _P256Suite extends _Suite {
  const _P256Suite(this.sswu);

  final bool sswu;

  @override
  String get name => sswu ? 'ECVRF-P256-SHA256-SSWU' : 'ECVRF-P256-SHA256-TAI';

  @override
  int get publicKeySize => 65;

  @override
  int get proofSize => 81;

  @override
  int get outputSize => 32;

  @override
  int get seedSize => 40;

  @override
  KeyPair keygen(List<int>? seed) => $p256VrfKeygen(seed);

  @override
  Uint8List publicKey(List<int> privateKey) => $p256VrfPublic(privateKey);

  @override
  Uint8List prove(List<int> privateKey, List<int> input) =>
      $p256VrfProve(sswu, privateKey, input);

  @override
  Uint8List? verify(List<int> publicKey, List<int> input, List<int> proof) =>
      $p256VrfVerify(sswu, publicKey, input, proof);

  @override
  Uint8List hash(List<int> proof) => $p256VrfHash(sswu, proof);
}

/// ECVRF-EDWARDS25519-SHA512-ELL2 if [ell2], and
/// ECVRF-EDWARDS25519-SHA512-TAI if not
final class _EdwardsSuite extends _Suite {
  const _EdwardsSuite(this.ell2);

  final bool ell2;

  @override
  String get name =>
      ell2 ? 'ECVRF-EDWARDS25519-SHA512-ELL2' : 'ECVRF-EDWARDS25519-SHA512-TAI';

  @override
  int get publicKeySize => 32;

  @override
  int get proofSize => 80;

  @override
  int get outputSize => 64;

  @override
  int get seedSize => 32;

  @override
  KeyPair keygen(List<int>? seed) => $edVrfKeygen(seed);

  @override
  Uint8List publicKey(List<int> privateKey) => $edVrfPublic(privateKey);

  @override
  Uint8List prove(List<int> privateKey, List<int> input) =>
      $edVrfProve(ell2, privateKey, input);

  @override
  Uint8List? verify(List<int> publicKey, List<int> input, List<int> proof) =>
      $edVrfVerify(ell2, publicKey, input, proof);

  @override
  Uint8List hash(List<int> proof) => $edVrfHash(ell2, proof);
}
