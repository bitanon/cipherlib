// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The textual encoding of RFC 7468: one block of base64 between a BEGIN
// and an END line that name what it holds.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show fromBase64, toBase64;

const String _begin = '-----BEGIN ';
const String _end = '-----END ';
const String _dashes = '-----';

/// Returns the PEM text of [der] under [label], in lines of 64 characters
/// that each end with a line feed.
String pemEncode(String label, Uint8List der) {
  final text = toBase64(der);
  final out = StringBuffer('$_begin$label$_dashes\n');
  for (int i = 0; i < text.length; i += 64) {
    final end = i + 64 < text.length ? i + 64 : text.length;
    out
      ..write(text.substring(i, end))
      ..write('\n');
  }
  out.write('$_end$label$_dashes\n');
  return out.toString();
}

/// Returns the label and the bytes of the one PEM block that is [text].
///
/// Spaces, tabs and line ends may come before the block, after it and
/// between its lines. Throws an [ArgumentError] that names [name] and the
/// length of the text, never its content, for anything else: text around
/// the block, a second block, the header lines of the older encrypted form,
/// or base64 that is not valid.
(String, Uint8List) pemDecode(String text, String name) {
  final s = text.trim();
  if (!s.startsWith(_begin)) _fail(text, name);
  final head = s.indexOf(_dashes, _begin.length);
  if (head < 0) _fail(text, name);
  final label = s.substring(_begin.length, head);
  final tail = '$_end$label$_dashes';
  if (!s.endsWith(tail) || s.length < head + _dashes.length + tail.length) {
    _fail(text, name);
  }
  final body = StringBuffer();
  final stop = s.length - tail.length;
  for (int i = head + _dashes.length; i < stop; ++i) {
    final c = s.codeUnitAt(i);
    if (c != 0x20 && c != 0x09 && c != 0x0A && c != 0x0D) {
      body.writeCharCode(c);
    }
  }
  try {
    return (label, fromBase64(body.toString()));
  } on FormatException {
    _fail(text, name);
  }
}

Never _fail(String text, String name) =>
    throw ArgumentError.value(text.length, name, 'not a valid PEM text');
