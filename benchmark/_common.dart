// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'package:microbench/microbench.dart';

/// The message sizes of the cipher tables, largest first.
const messageSizes = [1 << 20, 1 << 10, 1 << 5];

/// Measures one table, titled [title], with a column per input in [inputs],
/// headed by [label], and a suite per entry of [suites], whose rows it builds
/// for one input. The first row of a suite, cipherlib, is the baseline of its
/// ratios. A suite is built only when its column is measured, so the inputs
/// of other suites do not stay live and add garbage collection work to the
/// libraries that allocate.
///
/// Every row returns the bytes it produced (a decrypting row, the plaintext
/// it recovered), so `--verify` checks that the rows of a suite did the same
/// work. Options such as `--quick`, `--filter` and `--save` come from the
/// command line through `microbench`.
Future<Comparison> measureTable<T>(
  String title,
  List<T> inputs,
  String Function(T input) label,
  Map<String, List<Benchmark> Function(T input)> suites, {
  Metric metric = Metric.throughput,
}) {
  return compareTable(
    title: title,
    suiteHeader: 'Algorithm',
    rowHeader: 'Library',
    metric: metric,
    columns: [for (final input in inputs) label(input)],
    suites: {
      for (final entry in suites.entries)
        entry.key: (c) => entry.value(inputs[c]),
    },
  );
}

/// [measureTable] with a column per message size in [sizes].
Future<Comparison> measureSizes(
  String title,
  Map<String, List<Benchmark> Function(int size)> suites, {
  List<int> sizes = messageSizes,
  String unit = 'message',
}) {
  return measureTable(
    title,
    sizes,
    (size) => '${formatSize(size)} $unit',
    suites,
  );
}
