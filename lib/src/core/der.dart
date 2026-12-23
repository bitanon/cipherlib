// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The DER of key encodings, read strictly: one-byte tags, lengths in their
// shortest form, and nothing left over. It reads and writes only what
// SubjectPublicKeyInfo, PKCS #8 and PKCS #1 hold.

import 'dart:typed_data';

/// The tag of an INTEGER
const int derInteger = 0x02;

/// The tag of a BIT STRING
const int derBitString = 0x03;

/// The tag of an OCTET STRING
const int derOctetString = 0x04;

/// The tag of a NULL
const int derNull = 0x05;

/// The tag of an OBJECT IDENTIFIER
const int derOid = 0x06;

/// The tag of a SEQUENCE
const int derSequence = 0x30;

/// Reads the values of [data] from [pos] to [end], one after another.
///
/// Every failure is the [ArgumentError] of [fail], which names the argument
/// [name] and the length of the whole encoding, never its bytes.
final class DerReader {
  DerReader(this.data, this.name, [this.pos = 0, int? end])
      : end = end ?? data.length;

  /// The whole encoding
  final Uint8List data;

  /// The name of the argument that held it
  final String name;

  /// The position of the next value
  int pos;

  /// The position after the last value
  final int end;

  /// Whether every value is read
  bool get isDone => pos == end;

  /// The tag of the next value, or -1 at the end
  int get tag => pos < end ? data[pos] : -1;

  /// Throws the [ArgumentError] of an encoding that is not valid.
  Never fail() =>
      throw ArgumentError.value(data.length, name, 'not a valid encoding');

  /// Reads a value of the tag [tag] and returns a reader of its content.
  DerReader read(int tag) {
    final data = this.data;
    int i = pos;
    if (end - i < 2 || data[i] != tag) fail();
    int n = data[i + 1];
    i += 2;
    if (n >= 0x80) {
      // the long form, in the fewest bytes, for a length of 128 or more
      final count = n & 0x7F;
      if (count == 0 || count > 4 || end - i < count || data[i] == 0) fail();
      n = 0;
      for (int k = 0; k < count; ++k) {
        n = (n << 8) | data[i + k];
      }
      i += count;
      if (n < 0x80) fail();
    }
    if (end - i < n) fail();
    pos = i + n;
    return DerReader(data, name, i, i + n);
  }

  /// Reads an INTEGER that is not negative, and returns the position and
  /// the length of its bytes without the sign byte.
  (int, int) integer() {
    final r = read(derInteger);
    final data = this.data;
    int i = r.pos;
    final n = r.end - i;
    if (n == 0 || data[i] >= 0x80) fail();
    if (data[i] == 0 && n > 1) {
      // a zero in front only where the next byte has its top bit set
      if (data[i + 1] < 0x80) fail();
      ++i;
    }
    return (i, r.end - i);
  }

  /// Reads an INTEGER below 256 and returns it.
  int small() {
    final (i, n) = integer();
    if (n != 1) fail();
    return data[i];
  }

  /// Reads a value of the tag [tag] whose content is [content].
  void expect(int tag, List<int> content) {
    final r = read(tag);
    if (r.end - r.pos != content.length) fail();
    for (int k = 0; k < content.length; ++k) {
      if (data[r.pos + k] != content[k]) fail();
    }
  }

  /// Fails unless every value is read.
  void done() {
    if (pos != end) fail();
  }
}

/// Returns the value of the tag [tag] whose content is the [parts] one
/// after another.
Uint8List derValue(int tag, List<Uint8List> parts) {
  int n = 0;
  for (final part in parts) {
    n += part.length;
  }
  int head = 2;
  for (int v = n; n >= 0x80 && v > 0; v >>>= 8) {
    ++head;
  }
  final out = Uint8List(head + n);
  out[0] = tag;
  if (n < 0x80) {
    out[1] = n;
  } else {
    out[1] = 0x80 | (head - 2);
    for (int k = head - 1, v = n; k >= 2; --k, v >>>= 8) {
      out[k] = v & 0xFF;
    }
  }
  int i = head;
  for (final part in parts) {
    out.setRange(i, i + part.length, part);
    i += part.length;
  }
  return out;
}

/// Returns the INTEGER of the big-endian number [bytes], which is not
/// negative: without its leading zeros, and with one where its top bit is
/// set.
Uint8List derUnsigned(Uint8List bytes) {
  int i = 0;
  while (i < bytes.length - 1 && bytes[i] == 0) {
    ++i;
  }
  final pad = bytes.isEmpty || bytes[i] >= 0x80 ? 1 : 0;
  final body = Uint8List(pad + bytes.length - i);
  body.setRange(pad, body.length, bytes, i);
  final out = derValue(derInteger, [body]);
  for (int k = 0; k < body.length; ++k) {
    body[k] = 0;
  }
  return out;
}
