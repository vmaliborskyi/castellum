// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Checks the shape of lib/. Run from the repository root:
///
///   dart run tool/check_lib.dart
///
/// Fails (exit code 1) when:
/// - lib/ has a public library other than core.dart, safe.dart and
///   primitives.dart;
/// - a file under lib/ is not reachable from those three (dead code);
/// - a file imports a path outside lib/ of this package.
library;

import 'dart:io';

const publicLibraries = {
  'lib/core.dart',
  'lib/safe.dart',
  'lib/primitives.dart',
};

final _directive = RegExp(
  r"""^\s*(?:import|export|part)\s+'([^']+)'((?:\s+if\s*\([^)]*\)\s*'[^']+')*)""",
  multiLine: true,
);
final _conditional = RegExp(r"""if\s*\([^)]*\)\s*'([^']+)'""");

String _resolve(String from, String uri) {
  if (uri.startsWith('package:castellum/')) {
    return 'lib/${uri.substring('package:castellum/'.length)}';
  }
  return File.fromUri(Uri.file(from).resolve(uri)).path.replaceAll('\\', '/');
}

void main() {
  final root = Directory.current.path.replaceAll('\\', '/');
  String rel(String p) => p.replaceAll('\\', '/').replaceFirst('$root/', '');
  final files = {
    for (final f in Directory('lib').listSync(recursive: true))
      if (f is File && f.path.endsWith('.dart')) rel(f.absolute.path),
  };
  final problems = <String>[];

  for (final f in files) {
    if (!f.startsWith('lib/src/') && !publicLibraries.contains(f)) {
      problems.add('$f: a public library besides the three');
    }
  }

  final seen = <String>{};
  final stack = [...publicLibraries];
  while (stack.isNotEmpty) {
    final f = stack.removeLast();
    if (!seen.add(f) || !files.contains(f)) continue;
    final text = File(f).readAsStringSync();
    for (final m in _directive.allMatches(text)) {
      final uris = [
        m.group(1)!,
        ..._conditional.allMatches(m.group(2) ?? '').map((c) => c.group(1)!),
      ];
      for (final uri in uris) {
        if (uri.startsWith('dart:') ||
            (uri.startsWith('package:') &&
                !uri.startsWith('package:castellum/'))) {
          continue;
        }
        final target = _resolve(f, uri);
        if (!files.contains(target)) {
          problems.add('$f imports $uri, which is not in lib/');
          continue;
        }
        stack.add(target);
      }
    }
  }
  for (final f in files.difference(seen)) {
    problems.add('$f: not reachable from the public libraries');
  }

  if (problems.isEmpty) {
    stdout.writeln(
      'lib check: ${files.length} files, all reachable from '
      '${publicLibraries.join(', ')}.',
    );
    return;
  }
  problems.sort();
  stderr.writeln('lib check failed:');
  for (final p in problems) {
    stderr.writeln('  $p');
  }
  exitCode = 1;
}
