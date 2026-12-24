// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The textual encoding of RFC 7468: one block of base64 between a BEGIN
// and an END line that name what it holds.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show PemData, fromPem, toPem;

/// Returns the PEM text of [der] under [label], in lines of 64 characters
/// that each end with a line feed.
String pemEncode(String label, Uint8List der) => toPem(PemData(label, der));

/// Returns the label and the bytes of the one PEM block that is [text].
///
/// White space may come before the block, after it and anywhere in its
/// base64. Throws an [ArgumentError] that names [name] and the length of
/// the text, never its content, for anything else: text around the block,
/// a second block, the header lines of the older encrypted form, or base64
/// that is not padded, not in the standard alphabet or otherwise not valid.
(String, Uint8List) pemDecode(String text, String name) {
  try {
    final block = fromPem(text);
    return (block.label, block.bytes);
  } on FormatException {
    throw ArgumentError.value(text.length, name, 'not a valid PEM text');
  }
}
