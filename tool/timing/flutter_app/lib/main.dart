// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The timing checks of tool/timing in a Flutter app, so they run as the
/// library runs on a phone: Flutter AOT, and on 64-bit Android with
/// compressed pointers (small integers of 31 bits). Build in release mode.
/// The run starts by itself; every line goes to the screen and to logcat
/// (tag "flutter"), and the last line is "CT-TIMING DONE".
///
/// `timing/` is a copy of tool/timing (ct_timing.dart, clock_io.dart,
/// clock_js.dart), made by the build script before `flutter build`.
library;

import 'dart:async';
import 'dart:io';
import 'dart:isolate';

import 'package:flutter/material.dart';

import 'timing/ct_timing.dart' as ct;

void main() => runApp(const _App());

void _run(SendPort out) {
  runZoned(
    () {
      print('Platform: ${Platform.operatingSystem} '
          '${Platform.operatingSystemVersion}');
      print('Dart: ${Platform.version}');
      print('CPUs: ${Platform.numberOfProcessors}');
      ct.main(const ['1']);
      print('CT-TIMING DONE');
    },
    zoneSpecification: ZoneSpecification(
      print: (self, parent, zone, line) {
        parent.print(zone, 'CT $line');
        out.send(line);
      },
    ),
  );
}

class _App extends StatefulWidget {
  const _App();
  @override
  State<_App> createState() => _AppState();
}

class _AppState extends State<_App> {
  final _lines = <String>[];

  @override
  void initState() {
    super.initState();
    final port = ReceivePort();
    port.listen((m) => setState(() => _lines.add('$m')));
    Isolate.spawn(_run, port.sendPort);
  }

  @override
  Widget build(BuildContext context) => MaterialApp(
        home: Scaffold(
          body: SafeArea(
            child: ListView(
              padding: const EdgeInsets.all(8),
              children: [
                for (final l in _lines)
                  Text(l,
                      style: const TextStyle(
                          fontFamily: 'monospace', fontSize: 10)),
              ],
            ),
          ),
        ),
      );
}
