// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Prints the arithmetic modulo L of Ed25519, the order of its base point:
// ref10's sc_reduce and sc_muladd on 21-bit limbs, written out. It first
// runs the same steps on 64-bit ints over random and extreme inputs, and
// checks each result against BigInt arithmetic and every value on the way
// against 2^52, so that the printed code is exact on the web too, where an
// int is a double.
//
//   dart run tool/ed25519_scalar_gen.dart

import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

final _l = BigInt.two.pow(252) +
    BigInt.parse('27742317777372353535851937790883648493');

/// The digits that fold limb i >= 12 into limbs i - 12 to i - 7: as
/// 2^252 = -(L - 2^252) modulo L, they are L - 2^252 in six signed 21-bit
/// digits, negated.
List<int> _foldDigits() {
  var v = _l - BigInt.two.pow(252);
  final out = <int>[];
  for (var i = 0; i < 6; i++) {
    var d = (v & BigInt.from(0x1fffff)).toInt();
    if (d >= 1 << 20) d -= 1 << 21;
    out.add(-d);
    v = (v - BigInt.from(d)) >> 21;
  }
  if (v != BigInt.zero) throw StateError('L - 2^252 needs more digits');
  return out;
}

final _k = _foldDigits();

/// A step: fold limb i, or carry limb i into i + 1, rounded or floored.
class _Op {
  const _Op(this.kind, this.i);
  final String kind;
  final int i;
}

List<_Op> _ops(String kind, Iterable<int> limbs) =>
    [for (final i in limbs) _Op(kind, i)];

// ref10's order: fold the top limbs, carry, fold again, then two final
// passes that leave each limb in [0, 2^21)
final _reduceTail = [
  ..._ops('fold', [23, 22, 21, 20, 19, 18]),
  ..._ops('round', [6, 8, 10, 12, 14, 16]),
  ..._ops('round', [7, 9, 11, 13, 15]),
  ..._ops('fold', [17, 16, 15, 14, 13, 12]),
  ..._ops('round', [0, 2, 4, 6, 8, 10]),
  ..._ops('round', [1, 3, 5, 7, 9, 11]),
  ..._ops('fold', [12]),
  ..._ops('floor', List.generate(12, (i) => i)),
  ..._ops('fold', [12]),
  ..._ops('floor', List.generate(11, (i) => i)),
];
final _mulAddHead = [
  ..._ops('round', List.generate(12, (i) => 2 * i)),
  ..._ops('round', List.generate(11, (i) => 2 * i + 1)),
];

/// The 21-bit limbs of a little-endian [n]-limb number; the last takes
/// every bit above.
List<int> _limbs(Uint8List data, int n) {
  var v = BigInt.zero;
  for (var i = data.length - 1; i >= 0; i--) {
    v = (v << 8) | BigInt.from(data[i]);
  }
  final out = <int>[];
  for (var i = 0; i < n - 1; i++) {
    out.add(((v >> (21 * i)) & BigInt.from(0x1fffff)).toInt());
  }
  out.add((v >> (21 * (n - 1))).toInt());
  return out;
}

BigInt _value(Uint8List data) {
  var v = BigInt.zero;
  for (var i = data.length - 1; i >= 0; i--) {
    v = (v << 8) | BigInt.from(data[i]);
  }
  return v;
}

/// Runs the steps on ints, keeping the largest magnitude seen in [peak].
class _Sim {
  int peak = 0;

  int see(int v) {
    if (v.abs() > peak) peak = v.abs();
    return v;
  }

  List<int> run(List<int> s, List<_Op> ops) {
    for (final op in ops) {
      final i = op.i;
      if (op.kind == 'fold') {
        for (var j = 0; j < 6; j++) {
          s[i - 12 + j] = see(s[i - 12 + j] + see(s[i] * _k[j]));
        }
        s[i] = 0;
      } else {
        final q = (op.kind == 'round' ? s[i] + (1 << 20) : s[i]) >> 21;
        s[i + 1] = see(s[i + 1] + q);
        s[i] = see(s[i] - (q << 21));
      }
    }
    return s;
  }

  BigInt pack(List<int> s) {
    var v = BigInt.zero;
    for (var i = 11; i >= 0; i--) {
      if (s[i] < 0 || s[i] >= 1 << 22) throw StateError('limb $i: ${s[i]}');
      v = (v << 21) + BigInt.from(s[i]);
    }
    if (v >= _l) throw StateError('not reduced: $v');
    return v;
  }

  BigInt reduce(Uint8List x) => pack(run(_limbs(x, 24), _reduceTail));

  BigInt mulAdd(Uint8List a, Uint8List b, Uint8List c) {
    final la = _limbs(a, 12), lb = _limbs(b, 12), lc = _limbs(c, 12);
    final s = List.filled(24, 0);
    for (var k = 0; k < 23; k++) {
      var t = k < 12 ? lc[k] : 0;
      for (var i = max(0, k - 11); i <= min(11, k); i++) {
        t = see(t + see(la[i] * lb[k - i]));
      }
      s[k] = t;
    }
    return pack(run(s, [..._mulAddHead, ..._reduceTail]));
  }
}

Uint8List _bytes(BigInt v, int n) {
  final out = Uint8List(n);
  for (var i = 0; i < n; i++) {
    out[i] = ((v >> (8 * i)) & BigInt.from(0xff)).toInt();
  }
  return out;
}

void _check() {
  if (_k.join(',') != '666643,470296,654183,-997805,136657,-683901') {
    throw StateError('fold digits: $_k');
  }
  final sim = _Sim();
  final rnd = Random(8032);
  Uint8List random(int n) =>
      Uint8List.fromList(List.generate(n, (_) => rnd.nextInt(256)));
  final edge64 = [
    for (final b in [0x00, 0x7f, 0x80, 0xff])
      Uint8List(64)..fillRange(0, 64, b),
    _bytes(_l - BigInt.one, 64),
    _bytes(_l * BigInt.from(8), 64),
  ];
  for (final x in [...edge64, for (var i = 0; i < 20000; i++) random(64)]) {
    if (sim.reduce(x) != _value(x) % _l) throw StateError('reduce');
  }
  final edge32 = [
    for (final b in [0x00, 0x7f, 0x80, 0xff])
      Uint8List(32)..fillRange(0, 32, b),
    _bytes(_l - BigInt.one, 32),
    _bytes(_l, 32),
  ];
  final trios = [
    for (final a in edge32)
      for (final b in edge32)
        for (final c in edge32) [a, b, c],
    for (var i = 0; i < 20000; i++) [random(32), random(32), random(32)],
  ];
  for (final t in trios) {
    final want = (_value(t[0]) * _value(t[1]) + _value(t[2])) % _l;
    if (sim.mulAdd(t[0], t[1], t[2]) != want) throw StateError('mulAdd');
  }
  if (sim.peak >= 1 << 52) throw StateError('peak 2^${sim.peak.bitLength}');
}

// ------------------------------------------------------------- Dart text

/// Dart for limb [i] of [n] 21-bit limbs read from the list [v].
String _load(String v, int n, int i) {
  final bit = 21 * i, o = bit >> 3, sh = bit & 7;
  final last = i == n - 1;
  final width = last ? 8 * (n == 12 ? 32 : 64) - bit : 21;
  final count = (sh + width + 7) >> 3;
  var e = [
    '$v[$o]',
    for (var j = 1; j < count; j++) '$v[${o + j}] << ${8 * j}',
  ].join(' | ');
  if (count > 1) e = '($e)';
  if (sh != 0) e = last ? '$e >> $sh' : '($e >> $sh)';
  return last ? e : '$e & 0x1fffff';
}

/// The statement `head = terms;`, split as `dart format` splits it: on one
/// line if it fits, else after `=` if the sum fits on the next, else at
/// each `+`.
String _sum(String head, List<String> terms) {
  final e = terms.join(' + ');
  if (head.length + e.length + 6 <= 80) return '  $head = $e;';
  if (e.length + 7 <= 80) return '  $head =\n      $e;';
  return '  $head = ${terms.join(' +\n      ')};';
}

/// A carry from limb i: rounded, so that limb i ends in [-2^20, 2^20), or
/// floored, so that it ends in [0, 2^21). The web divides, as a shift there
/// keeps 32 bits.
List<String> _carry(_Op op) {
  final i = op.i;
  final v = op.kind == 'round' ? '(s$i + 1048576)' : 's$i';
  return [
    '  q = _isJS ? ($v / 2097152).floor() : $v >> 21;',
    '  s${i + 1} += q;',
    '  s$i -= q * 2097152;',
  ];
}

List<String> _fold(int i) => [
      for (var j = 0; j < 6; j++)
        '  s${i - 12 + j} ${_k[j] > 0 ? '+=' : '-='} s$i * ${_k[j].abs()};',
    ];

/// The steps; limb 12 takes carries again after its fold, so it starts
/// from zero.
List<String> _steps(List<_Op> ops) => [
      for (final op in ops) ...[
        ...op.kind == 'fold' ? _fold(op.i) : _carry(op),
        if (op.kind == 'fold' && op.i == 12) '  s12 = 0;',
      ],
    ];

/// ref10's packing: byte j from the limbs over its bits.
List<String> _pack() => [
      for (var j = 0; j < 32; j++)
        '  out[$j] = ${[
          for (var i = 0; i < 12; i++)
            if (21 * i < 8 * j + 8 && (i < 11 ? 21 * i + 21 : 256) > 8 * j)
              8 * j - 21 * i > 0
                  ? 's$i >> ${8 * j - 21 * i}'
                  : 8 * j - 21 * i < 0
                      ? 's$i << ${21 * i - 8 * j}'
                      : 's$i',
        ].join(' | ')};',
    ];

String _emit() {
  final out = <String>[
    '/// Writes [s], 64 bytes as a little-endian number, modulo L to the 32',
    '/// bytes of [out]: ref10\'s sc_reduce. [out] may be [s].',
    'void \$scReduce(Uint8List out, Uint8List s) {',
    for (var i = 0; i < 24; i++) _sum('int s$i', [_load('s', 24, i)]),
    '  int q;',
    ..._steps(_reduceTail),
    ..._pack(),
    '}',
    '',
    '/// Writes (a * b + c) modulo L to the 32 bytes of [out], from 32-byte',
    '/// little-endian [a], [b] and [c]: ref10\'s sc_muladd. [out] may be any',
    '/// of them.',
    'void \$scMulAdd(Uint8List out, Uint8List a, Uint8List b, Uint8List c) {',
    for (final v in ['a', 'b', 'c'])
      for (var i = 0; i < 12; i++) _sum('final int $v$i', [_load(v, 12, i)]),
    for (var k = 0; k < 23; k++)
      _sum('int s$k', [
        if (k < 12) 'c$k',
        for (var i = max(0, k - 11); i <= min(11, k); i++) 'a$i * b${k - i}',
      ]),
    '  int s23 = 0, q;',
    ..._steps([..._mulAddHead, ..._reduceTail]),
    ..._pack(),
    '}',
  ];
  return out.join('\n');
}

void main() {
  _check();
  stdout.writeln(_emit());
}
