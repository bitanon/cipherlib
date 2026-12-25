// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../xmss.dart';

/// XMSS is the eXtended Merkle Signature Scheme, a stateful hash-based
/// signature scheme: a public key is the root of a tree of one-time keys,
/// and a signature shows one of them with its path to the root. Its security
/// rests on its hash function alone, so a quantum computer does not break
/// it, and verifying takes only hashes. It signs firmware and software
/// updates (CNSA 2.0, NIST SP 800-208).
///
/// This class verifies signatures; it does not sign or generate keys. A
/// private key is a state that changes with every signature, and signing
/// twice from one state lets anyone forge, which is why SP 800-208 keeps
/// signing and key generation inside hardware modules.
///
/// A public key names its own parameter set in its first 4 bytes: a tree of
/// height 10, 16 or 20, and one of the hash functions SHA-256, SHA-256/192,
/// SHAKE256/256 and SHAKE256/192. [verify] accepts the twelve sets of NIST
/// SP 800-208, and a signature only of the set of its key. The other sets of
/// RFC 8391, on SHA-512, SHAKE128 and SHAKE256 with 64 bytes, are not
/// approved and not accepted.
///
/// A key of the multi-tree form belongs to [XMSSMT]. The two number their
/// parameter sets apart, so a key does not tell which of them it is of: the
/// protocol does.
///
/// This implementation is based on [RFC 8391][rfc8391] and the parameter
/// sets of [NIST SP 800-208][sp800208].
///
/// [rfc8391]: https://www.rfc-editor.org/rfc/rfc8391
/// [sp800208]: https://csrc.nist.gov/pubs/sp/800/208/final
///
/// {@category Signatures}
final class XMSS {
  /// The verification of XMSS signatures, of any parameter set of NIST SP
  /// 800-208.
  const XMSS();

  /// The name of the algorithm
  String get name => 'XMSS';

  /// Returns whether the [signature] of the [message] verifies under the
  /// [publicKey] (RFC 8391, Algorithm 14). A signature of another length
  /// than that of the key's parameter set, or of a leaf the tree does not
  /// have, is not valid.
  ///
  /// Throws [ArgumentError] if [publicKey] is not an XMSS public key: the
  /// number of a parameter set of NIST SP 800-208 in 4 bytes, then a root
  /// and a seed of 32 bytes each, or of 24.
  bool verify(List<int> publicKey, List<int> message, List<int> signature) {
    final pk = _publicKey(publicKey, _xmssFamily);
    final int oid = _u32(pk, 0);
    final int h = (oid - 1) % 3;
    return _verify(
      pk,
      message,
      signature,
      _xmssFamily(oid),
      h == 0 ? 10 : (h == 1 ? 16 : 20),
      1,
      4,
    );
  }
}

/// XMSS^MT is the multi-tree form of [XMSS]: a tree whose one-time keys sign
/// the roots of further trees, down to the one that signs the message. A key
/// of up to 12 layers signs far more messages than a single tree of a height
/// its owner can still generate. A signature holds one one-time signature
/// and path for each layer.
///
/// This class verifies signatures; it does not sign or generate keys, for
/// the reason given at [XMSS].
///
/// A public key names its own parameter set in its first 4 bytes: a total
/// height of 20, 40 or 60 in 2 to 12 layers, and one of the hash functions
/// SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192. [verify] accepts the
/// 32 sets of NIST SP 800-208, and a signature only of the set of its key.
///
/// This implementation is based on [RFC 8391][rfc8391] and the parameter
/// sets of [NIST SP 800-208][sp800208].
///
/// [rfc8391]: https://www.rfc-editor.org/rfc/rfc8391
/// [sp800208]: https://csrc.nist.gov/pubs/sp/800/208/final
///
/// {@category Signatures}
final class XMSSMT {
  /// The verification of XMSS^MT signatures, of any parameter set of NIST
  /// SP 800-208.
  const XMSSMT();

  /// The name of the algorithm
  String get name => 'XMSSMT';

  /// Returns whether the [signature] of the [message] verifies under the
  /// [publicKey] (RFC 8391, Algorithm 17). A signature of another length
  /// than that of the key's parameter set, or of a leaf the tree does not
  /// have, is not valid.
  ///
  /// Throws [ArgumentError] if [publicKey] is not an XMSS^MT public key:
  /// the number of a parameter set of NIST SP 800-208 in 4 bytes, then a
  /// root and a seed of 32 bytes each, or of 24.
  bool verify(List<int> publicKey, List<int> message, List<int> signature) {
    final pk = _publicKey(publicKey, _xmssmtFamily);
    final int oid = _u32(pk, 0);
    final int h = _heights[(oid - 1) & 7];
    return _verify(
      pk,
      message,
      signature,
      _xmssmtFamily(oid),
      h,
      _layers[(oid - 1) & 7],
      (h + 7) >>> 3,
    );
  }
}
