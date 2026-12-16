// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:convert';
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';

/// The message size: 1 MiB.
const messageSize = 1 << 20;

/// The chunk size of a stream: 64 KiB, as `File.openRead` reads.
const chunkSize = 64 << 10;

/// A cipher over the whole message in one call: the baseline row.
class OneShotBenchmark extends SyncBenchmark {
  final Uint8List Function(Uint8List message) encrypt;
  final Uint8List input;

  OneShotBenchmark(this.encrypt, int size)
      : input = Uint8List.fromList(List.filled(size, 0x3f)),
        super('one-shot', size);

  @override
  Object? run() => encrypt(input);
}

/// The same message through `Stream.transform`, in [chunkSize] chunks.
class StreamBenchmark extends AsyncBenchmark {
  final Converter<List<int>, Uint8List> Function() encryptor;
  final List<Uint8List> chunks;

  StreamBenchmark(this.encryptor, int size)
      : chunks = _chunks(Uint8List.fromList(List.filled(size, 0x3f))),
        super('stream', size);

  static List<Uint8List> _chunks(Uint8List input) => [
        for (int i = 0; i < input.length; i += chunkSize)
          Uint8List.sublistView(
            input,
            i,
            i + chunkSize < input.length ? i + chunkSize : input.length,
          ),
      ];

  @override
  Future<Object?> run() async {
    final out = await Stream<List<int>>.fromIterable(chunks)
        .transform(encryptor())
        .toList();
    // Joined only when `--verify` compares it with the one-shot row
    return out.expand((c) => c);
  }
}

/// Each cipher with a stream engine: its one-shot call and its stream, both
/// making a new keyed object per run, as the other tables do.
final streams = <String, List<Benchmark> Function(int size)>{
  "AES-128 / CBC": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(16, 0x87));
    return [
      OneShotBenchmark((m) => AES(key).cbc().encrypt(m, iv: iv), size),
      StreamBenchmark(() => AES(key).cbc().encryptor(iv: iv), size),
    ];
  },
  "AES-128 / CTR": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(16, 0x87));
    return [
      OneShotBenchmark((m) => AES(key).ctr().encrypt(m, iv: iv), size),
      StreamBenchmark(() => AES(key).ctr().encryptor(iv: iv), size),
    ];
  },
  "AES-128 / CFB-64": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(16, 0x87));
    return [
      OneShotBenchmark((m) => AES(key).cfb64().encrypt(m, iv: iv), size),
      StreamBenchmark(() => AES(key).cfb64().encryptor(iv: iv), size),
    ];
  },
  "AES-128 / OFB-64": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(16, 0x87));
    return [
      OneShotBenchmark((m) => AES(key).ofb64().encrypt(m, iv: iv), size),
      StreamBenchmark(() => AES(key).ofb64().encryptor(iv: iv), size),
    ];
  },
  "AES-128 / GCM": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final nonce = Uint8List.fromList(List.filled(12, 0x87));
    return [
      OneShotBenchmark((m) => AES(key).gcm().encrypt(m, nonce: nonce), size),
      StreamBenchmark(() => AES(key).gcm().encryptor(nonce: nonce), size),
    ];
  },
  "AES-128 / XTS": (size) {
    final key = Uint8List.fromList(List.generate(32, (i) => 0x9f ^ i));
    final iv = Uint8List.fromList(List.filled(16, 0x87));
    return [
      OneShotBenchmark((m) => AES.xts(key).encrypt(m, tweak: iv), size),
      StreamBenchmark(() => AES.xts(key).encryptor(tweak: iv), size),
    ];
  },
  "Blowfish-128 / CBC": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(8, 0x87));
    return [
      OneShotBenchmark((m) => Blowfish(key).cbc().encrypt(m, iv: iv), size),
      StreamBenchmark(() => Blowfish(key).cbc().encryptor(iv: iv), size),
    ];
  },
  "Blowfish-128 / CTR": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(8, 0x87));
    return [
      OneShotBenchmark((m) => Blowfish(key).ctr().encrypt(m, iv: iv), size),
      StreamBenchmark(() => Blowfish(key).ctr().encryptor(iv: iv), size),
    ];
  },
  "Twofish-128 / CBC": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(16, 0x87));
    return [
      OneShotBenchmark((m) => Twofish(key).cbc().encrypt(m, iv: iv), size),
      StreamBenchmark(() => Twofish(key).cbc().encryptor(iv: iv), size),
    ];
  },
  "Twofish-128 / CTR": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(16, 0x87));
    return [
      OneShotBenchmark((m) => Twofish(key).ctr().encrypt(m, iv: iv), size),
      StreamBenchmark(() => Twofish(key).ctr().encryptor(iv: iv), size),
    ];
  },
  "ChaCha20": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    final nonce = Uint8List.fromList(List.filled(12, 0x87));
    return [
      OneShotBenchmark((m) => ChaCha20(key).encrypt(m, nonce: nonce), size),
      StreamBenchmark(() => ChaCha20(key).encryptor(nonce: nonce), size),
    ];
  },
  "ChaCha20 / Poly1305": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    final nonce = Uint8List.fromList(List.filled(12, 0x87));
    return [
      OneShotBenchmark(
          (m) => ChaCha20Poly1305(key).encrypt(m, nonce: nonce), size),
      StreamBenchmark(
          () => ChaCha20Poly1305(key).encryptor(nonce: nonce), size),
    ];
  },
  "XChaCha20": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    final nonce = Uint8List.fromList(List.filled(24, 0x87));
    return [
      OneShotBenchmark((m) => XChaCha20(key).encrypt(m, nonce: nonce), size),
      StreamBenchmark(() => XChaCha20(key).encryptor(nonce: nonce), size),
    ];
  },
  "XChaCha20 / Poly1305": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    final nonce = Uint8List.fromList(List.filled(24, 0x87));
    return [
      OneShotBenchmark(
          (m) => XChaCha20Poly1305(key).encrypt(m, nonce: nonce), size),
      StreamBenchmark(
          () => XChaCha20Poly1305(key).encryptor(nonce: nonce), size),
    ];
  },
  "Salsa20": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    final nonce = Uint8List.fromList(List.filled(8, 0x87));
    return [
      OneShotBenchmark((m) => Salsa20(key).encrypt(m, nonce: nonce), size),
      StreamBenchmark(() => Salsa20(key).encryptor(nonce: nonce), size),
    ];
  },
  "XSalsa20": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    final nonce = Uint8List.fromList(List.filled(24, 0x87));
    return [
      OneShotBenchmark((m) => XSalsa20(key).encrypt(m, nonce: nonce), size),
      StreamBenchmark(() => XSalsa20(key).encryptor(nonce: nonce), size),
    ];
  },
  "XOR": (size) {
    final key = Uint8List.fromList(List.filled(100, 0x9f));
    return [
      OneShotBenchmark((m) => XOR(key).encrypt(m), size),
      StreamBenchmark(() => XOR(key).encryptor(), size),
    ];
  },
};

/// Stream throughput against one-shot, one suite per cipher. The ratio of
/// the stream row is the cost of streaming. Try
/// `dart run benchmark/streams.dart --quick`.
Future<void> main(List<String> args) => microbench(args, () async {
      await compareTable(
        title: 'Streams',
        suiteHeader: 'Algorithm',
        rowHeader: 'Path',
        metric: Metric.throughput,
        columns: ['1 MiB message, 64 KiB chunks'],
        suites: {
          for (final entry in streams.entries)
            entry.key: (c) => entry.value(messageSize),
        },
      );
    });
