// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'package:microbench/microbench.dart';

/// The message sizes of the cipher tables, largest first.
const messageSizes = [1 << 20, 1 << 10, 1 << 5];

/// The renderer that `--format` or `--out` asks for, else plain text for the
/// terminal.
TableRenderer get renderer =>
    BenchmarkSettings.current.renderer ?? const TextTableRenderer();

/// Measures one table, titled [title], with a column per input in [inputs],
/// headed by [label], and a group per entry of [groups], whose rows it builds
/// for one input. The first row of a group, cipherlib, is the baseline of its
/// ratios. A group is built only when its column is measured, so the inputs
/// of other groups do not stay live and add garbage collection work to the
/// libraries that allocate.
///
/// Every row returns the bytes it produced (a decrypting row, the plaintext
/// it recovered), so `--verify` checks that the rows of a group did the same
/// work. Options such as `--quick`, `--filter` and `--save` come from the
/// command line through `runMain`.
Future<Comparison> measureTable<T>(
  String title,
  List<T> inputs,
  String Function(T input) label,
  Map<String, List<Benchmark> Function(T input)> groups, {
  Metric metric = Metric.throughput,
}) {
  return runComparison(
    title: title,
    groupHeader: 'Algorithm',
    rowHeader: 'Library',
    metric: metric,
    renderer: renderer,
    columns: [for (final input in inputs) label(input)],
    groups: {
      for (final entry in groups.entries)
        entry.key: (c) => entry.value(inputs[c]),
    },
  );
}

/// [measureTable] with a column per message size in [sizes].
Future<Comparison> measureSizes(
  String title,
  Map<String, List<Benchmark> Function(int size)> groups, {
  List<int> sizes = messageSizes,
  String unit = 'message',
}) {
  return measureTable(
    title,
    sizes,
    (size) => '${formatSize(size)} $unit',
    groups,
  );
}
