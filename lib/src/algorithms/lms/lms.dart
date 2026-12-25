// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../lms.dart';

/// LMS is the Leighton-Micali Signature, a stateful hash-based signature
/// scheme: a public key is the root of a tree of one-time keys, and a
/// signature shows one of them with its path to the root. Its security
/// rests on its hash function alone, so a quantum computer does not break
/// it, and verifying takes only hashes. It signs firmware and software
/// updates (CNSA 2.0, NIST SP 800-208).
///
/// This class verifies signatures; it does not sign or generate keys. A
/// private key is a state that changes with every signature, and signing
/// twice from one state lets anyone forge, which is why SP 800-208 keeps
/// signing and key generation inside hardware modules.
///
/// A public key names its own parameter set with two type codes: a tree of
/// height 5, 10, 15, 20 or 25, a Winternitz width of 1, 2, 4 or 8 bits, and
/// one of the hash functions SHA-256, SHA-256/192, SHAKE256/256 and
/// SHAKE256/192. [verify] accepts every such set, and a signature only of
/// the set of its key.
///
/// A key or signature of the hierarchical form, which starts with a number
/// of levels, belongs to [HSS]: most protocols carry that form, also for a
/// single tree.
///
/// This implementation is based on [RFC 8554][rfc8554] and the parameter
/// sets of [RFC 9858][rfc9858].
///
/// [rfc8554]: https://www.rfc-editor.org/rfc/rfc8554
/// [rfc9858]: https://www.rfc-editor.org/rfc/rfc9858
///
/// {@category Signatures}
final class LMS {
  /// The verification of LMS signatures, of any parameter set.
  const LMS();

  /// The name of the algorithm
  String get name => 'LMS';

  /// Returns whether the [signature] of the [message] verifies under the
  /// [publicKey] (RFC 8554, Algorithm 6). A signature of another parameter
  /// set or length than the key's is not valid.
  ///
  /// Throws [ArgumentError] if [publicKey] is not an LMS public key: 56 or
  /// 48 bytes that start with an LMS type and an LM-OTS type of one hash
  /// function.
  bool verify(List<int> publicKey, List<int> message, List<int> signature) =>
      _lms(_publicKey(publicKey, 0), message, signature);
}

/// HSS is the Hierarchical Signature System over [LMS]: a tree whose
/// one-time keys sign the public keys of further trees, down to the one that
/// signs the message. A key of up to 8 levels signs far more messages than a
/// single tree, which costs its owner a long key generation. A signature
/// holds one LMS signature and public key for each level below the first.
///
/// This class verifies signatures; it does not sign or generate keys, for
/// the reason given at [LMS].
///
/// A public key is the number of levels, 1 to 8, then the LMS public key of
/// the first. With one level this is LMS with 4 bytes in front, the form
/// CMS (RFC 9708) and X.509 certificates (RFC 9802) carry. Each level names
/// its own parameter set, as in [LMS].
///
/// This implementation is based on [RFC 8554][rfc8554] and the parameter
/// sets of [RFC 9858][rfc9858].
///
/// [rfc8554]: https://www.rfc-editor.org/rfc/rfc8554
/// [rfc9858]: https://www.rfc-editor.org/rfc/rfc9858
///
/// {@category Signatures}
final class HSS {
  /// The verification of HSS signatures, of any parameter sets.
  const HSS();

  /// The name of the algorithm
  String get name => 'HSS';

  /// Returns whether the [signature] of the [message] verifies under the
  /// [publicKey] (RFC 8554, section 6.3). A signature of another number of
  /// levels than the key's, or with a signed public key that is not an LMS
  /// public key, is not valid.
  ///
  /// Throws [ArgumentError] if [publicKey] is not an HSS public key: a
  /// number of levels from 1 to 8 in 4 bytes, then an LMS public key of 56
  /// or 48 bytes.
  bool verify(List<int> publicKey, List<int> message, List<int> signature) {
    final pk = _publicKey(publicKey, 4);
    final int levels = _u32(pk, 0);
    if (levels < 1 || levels > 8) _badLevels();
    return _hss(pk, message, signature);
  }
}
