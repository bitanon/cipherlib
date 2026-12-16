// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

/// Sets every byte of [data] to zero, and no byte outside it.
///
/// A [Uint32List] of up to 256 words (1 KiB) is zeroed in place, 8 words a
/// step, with nothing allocated. On the VM that is 4.4-5.4x faster than
/// zeroing it as bytes at 8 words, 2.1x at 64 words and 1.4-1.9x at the
/// limit. Any other list is zeroed as bytes, as [_wipeBytes] does: past that
/// limit its memmove wins.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
void wipe(TypedData data) {
  if (data is Uint8List) {
    _wipeBytes(data);
  } else if (data is Uint32List && data.length <= 256) {
    _wipeWords32(data);
  } else {
    _wipeBytes(
      Uint8List.view(data.buffer, data.offsetInBytes, data.lengthInBytes),
    );
  }
}

/// Sets every byte of [bytes] to zero.
///
/// Below 56 bytes it stores 8 zeros a step. From 56 bytes it copies from a
/// block of zeros, made per call and at most 4 KiB, with `setRange`, a
/// memmove. On the VM that is 1.7x faster than storing one byte a step at
/// 57 bytes, 9x at 1 KiB and 27x at 64 KiB, and faster than storing 8 zeros
/// a step from 128 bytes. The block is never kept, so the package holds no
/// memory for it.
///
/// It is never inlined: a wipe runs once per message, not per block, and
/// each inlined copy made the code around it larger.
@pragma('vm:never-inline')
@pragma('vm:unsafe:no-bounds-checks')
void _wipeBytes(Uint8List bytes) {
  // In range: every index written is below [n], the length of [bytes].
  final int n = bytes.length;
  int i = 0;
  if (n < 56) {
    for (final int m = n & ~7; i < m; i += 8) {
      bytes[i] = 0;
      bytes[i + 1] = 0;
      bytes[i + 2] = 0;
      bytes[i + 3] = 0;
      bytes[i + 4] = 0;
      bytes[i + 5] = 0;
      bytes[i + 6] = 0;
      bytes[i + 7] = 0;
    }
    for (; i < n; i++) {
      bytes[i] = 0;
    }
    return;
  }
  final zeros = Uint8List(n < 4096 ? n : 4096);
  for (; n - i > 4096; i += 4096) {
    bytes.setRange(i, i + 4096, zeros);
  }
  bytes.setRange(i, n, zeros);
}

/// Sets every word of [words] to zero, 8 words a step. It is never inlined,
/// as [_wipeBytes] is not.
@pragma('vm:never-inline')
@pragma('vm:unsafe:no-bounds-checks')
void _wipeWords32(Uint32List words) {
  // In range: every index written is below [n], the length of [words].
  final int n = words.length;
  int i = 0;
  for (final int m = n & ~7; i < m; i += 8) {
    words[i] = 0;
    words[i + 1] = 0;
    words[i + 2] = 0;
    words[i + 3] = 0;
    words[i + 4] = 0;
    words[i + 5] = 0;
    words[i + 6] = 0;
    words[i + 7] = 0;
  }
  for (; i < n; i++) {
    words[i] = 0;
  }
}
