// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:convert' show Converter;
import 'dart:typed_data';

import 'core/checks.dart' show checkWebLength, disposedError;
import 'core/converter.dart' show CipherSink;
import 'utils/wipe.dart';

part 'algorithms/xor.dart';
