// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

/// The points of a curve y^2 = x^3 + b, whose a is 0: the complete formulas
/// of Renes, Costello and Batina, "Complete addition formulas for prime
/// order elliptic curves" (2016), section 3.3, with 3 b at [_sB]. Like the
/// ones for a = -3, they take every pair of points, the point at infinity
/// too, in the same steps.
extension _CurveA0 on _Curve {
  /// Writes twice the point at [p] to [r]: Algorithm 9. [r] may be [p].
  void dbl0(Uint32List s, int r, int p) {
    final f = fp;
    final l = f.m.length;
    final t0 = l + 2 + _sT0 * l, t1 = t0 + l, t2 = t1 + l;
    final x3 = l + 2 + _sX3 * l, y3 = x3 + l, z3 = y3 + l;
    final b3 = l + 2 + _sB * l;
    final x = p, y = p + l, z = y + l;
    f.mul(s, t0, y, y);
    f.add(s, z3, t0, t0);
    f.add(s, z3, z3, z3);
    f.add(s, z3, z3, z3);
    f.mul(s, t1, y, z);
    f.mul(s, t2, z, z);
    f.mul(s, t2, b3, t2);
    f.mul(s, x3, t2, z3);
    f.add(s, y3, t0, t2);
    f.mul(s, z3, t1, z3);
    f.add(s, t1, t2, t2);
    f.add(s, t2, t1, t2);
    f.sub(s, t0, t0, t2);
    f.mul(s, y3, t0, y3);
    f.add(s, y3, x3, y3);
    f.mul(s, t1, x, y);
    f.mul(s, x3, t0, t1);
    f.add(s, x3, x3, x3);
    s.setRange(r, r + 3 * l, s, x3);
  }

  /// Adds the affine point (x, y) at [q] to the point at [p], and writes the
  /// sum to [r] where [keep] is all ones, or leaves [r] as it is where it is
  /// 0: Algorithm 8. It takes the point at infinity as [p], and both steps
  /// run whatever [keep] is. [r] may be [p].
  void addAffine0(Uint32List s, int r, int p, int q, int keep) {
    final f = fp;
    final l = f.m.length;
    final t0 = l + 2 + _sT0 * l, t1 = t0 + l, t2 = t1 + l, t3 = t2 + l;
    final t4 = t3 + l, x3 = l + 2 + _sX3 * l, y3 = x3 + l, z3 = y3 + l;
    final b3 = l + 2 + _sB * l;
    final x1 = p, y1 = p + l, z1 = y1 + l;
    final x2 = q, y2 = q + l;
    f.mul(s, t0, x1, x2);
    f.mul(s, t1, y1, y2);
    f.add(s, t3, x2, y2);
    f.add(s, t4, x1, y1);
    f.mul(s, t3, t3, t4);
    f.add(s, t4, t0, t1);
    f.sub(s, t3, t3, t4);
    f.mul(s, t4, y2, z1);
    f.add(s, t4, t4, y1);
    f.mul(s, y3, x2, z1);
    f.add(s, y3, y3, x1);
    f.add(s, x3, t0, t0);
    f.add(s, t0, x3, t0);
    f.mul(s, t2, b3, z1);
    f.add(s, z3, t1, t2);
    f.sub(s, t1, t1, t2);
    f.mul(s, y3, b3, y3);
    f.mul(s, x3, t4, y3);
    f.mul(s, t2, t3, t1);
    f.sub(s, x3, t2, x3);
    f.mul(s, y3, y3, t0);
    f.mul(s, t1, t1, z3);
    f.add(s, y3, t1, y3);
    f.mul(s, t0, t0, t3);
    f.mul(s, z3, z3, t4);
    f.add(s, z3, z3, t0);
    for (int j = 0; j < 3 * l; ++j) {
      final v = s[r + j];
      s[r + j] = v ^ ((s[x3 + j] ^ v) & keep);
    }
  }

  /// Writes the sum of the points at [p] and [q] to [r]: Algorithm 7. It
  /// also doubles (p == q). [r] may be [p] or [q].
  void add0(Uint32List s, int r, int p, int q) {
    final f = fp;
    final l = f.m.length;
    final t0 = l + 2 + _sT0 * l, t1 = t0 + l, t2 = t1 + l, t3 = t2 + l;
    final t4 = t3 + l, x3 = l + 2 + _sX3 * l, y3 = x3 + l, z3 = y3 + l;
    final b3 = l + 2 + _sB * l;
    final x1 = p, y1 = p + l, z1 = y1 + l;
    final x2 = q, y2 = q + l, z2 = y2 + l;
    f.mul(s, t0, x1, x2);
    f.mul(s, t1, y1, y2);
    f.mul(s, t2, z1, z2);
    f.add(s, t3, x1, y1);
    f.add(s, t4, x2, y2);
    f.mul(s, t3, t3, t4);
    f.add(s, t4, t0, t1);
    f.sub(s, t3, t3, t4);
    f.add(s, t4, y1, z1);
    f.add(s, x3, y2, z2);
    f.mul(s, t4, t4, x3);
    f.add(s, x3, t1, t2);
    f.sub(s, t4, t4, x3);
    f.add(s, x3, x1, z1);
    f.add(s, y3, x2, z2);
    f.mul(s, x3, x3, y3);
    f.add(s, y3, t0, t2);
    f.sub(s, y3, x3, y3);
    f.add(s, x3, t0, t0);
    f.add(s, t0, x3, t0);
    f.mul(s, t2, b3, t2);
    f.add(s, z3, t1, t2);
    f.sub(s, t1, t1, t2);
    f.mul(s, y3, b3, y3);
    f.mul(s, x3, t4, y3);
    f.mul(s, t2, t3, t1);
    f.sub(s, x3, t2, x3);
    f.mul(s, y3, y3, t0);
    f.mul(s, t1, t1, z3);
    f.add(s, y3, t1, y3);
    f.mul(s, t0, t0, t3);
    f.mul(s, z3, z3, t4);
    f.add(s, z3, z3, t0);
    s.setRange(r, r + 3 * l, s, x3);
  }
}
