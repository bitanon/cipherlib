// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

export 'arith_64bit.dart'
    if (dart.library.js_interop) 'arith_32bit.dart'
    if (dart.library.js) 'arith_32bit.dart';
