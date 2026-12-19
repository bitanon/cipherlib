// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

/// The hash functions of one parameter set, with the address they hash.
///
/// A setter writes one field of the address and leaves the others, so a
/// caller sets to zero the fields FIPS 205 clears with a new type.
abstract class $SlhHash {
  $SlhHash(this.n);

  /// The security parameter: the byte length of every hash value
  final int n;

  /// Takes the [n] bytes of PK.seed from [pk] at [o]. It comes once, before
  /// any hash.
  void seed(Uint8List pk, int o);

  /// Sets the layer of the address.
  void layer(int v);

  /// Sets the tree of the address, of which [hi] and [lo] are the high and
  /// the low 32 bits.
  void tree(int hi, int lo);

  /// Sets the type of the address, and no other field.
  void type(int v);

  /// Sets the key pair of the address.
  void keyPair(int v);

  /// Sets the chain of a WOTS+ address, or the height of a tree address.
  void word1(int v);

  /// Sets the hash of a WOTS+ address, or the index of a tree address.
  void word2(int v);

  /// F, and PRF with SK.seed for the input: writes at [out] from [o] the
  /// hash of the [n] bytes of [inp] from [i].
  void f(Uint8List out, int o, Uint8List inp, int i);

  /// The chaining function (FIPS 205, Algorithm 5): applies F [steps] times
  /// to the [n] bytes of [buf] from [o], in place, with the hash of the
  /// address going from [start] up.
  void chain(Uint8List buf, int o, int start, int steps);

  /// H: writes at [out] from [o] the hash of the [n] bytes of [l] from [li],
  /// then those of [r] from [ri].
  void h(Uint8List out, int o, Uint8List l, int li, Uint8List r, int ri);

  /// T_l: writes at [out] from [o] the hash of the [len] bytes of [inp] from
  /// [i].
  void t(Uint8List out, int o, Uint8List inp, int i, int len);

  /// PRF_msg: the randomizer R of a signature, from the [n] bytes of SK.prf
  /// in [sk] from [o], the [n] bytes of [optRand], and the message, which is
  /// [prefix] then [message].
  Uint8List prfMsg(
    Uint8List sk,
    int o,
    Uint8List optRand,
    Uint8List prefix,
    List<int> message,
  );

  /// H_msg: the [m] bytes a message is signed by, from the [n] bytes of R
  /// in [sig], the 2 [n] bytes of PK.seed and PK.root in [pk] from [o], and
  /// the message, which is [prefix] then [message].
  Uint8List hMsg(
    Uint8List sig,
    Uint8List pk,
    int o,
    Uint8List prefix,
    List<int> message,
    int m,
  );

  /// Sets to zero everything a hash left behind.
  void erase();
}
