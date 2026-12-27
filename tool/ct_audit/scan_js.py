#!/usr/bin/env python3
"""Find dart2js helper calls that branch on their operand, mapped back to
Castellum source lines through the source map.

Usage: scan_js.py <compiled.js> <compiled.js.map> [allowlist]

Every hit must be listed in the allowlist (default: allowlist.txt next to
this script; tab-separated: kind, file, source line, reason) with the
reason it is safe: a public value, or a value that is
always positive (then the helper always takes the same path). Exit code 1
when a hit is not listed, so a new helper on secret data cannot slip in.

dart2js turns some integer operators into helpers with a branch on the
value (not only on the operator's other argument):
  x >> k   -> _shrOtherPositive: branch on x > 0
  x % m    -> $mod: branches on result == 0 and result > 0
  x ~/ m   -> $tdiv / _tdivFast: branch on x fitting in int32
Raw JS operators (& | ^ >>> on values dart2js knows are non-negative)
have no such branch. On secret data these helpers are data-dependent
timing. This tool lists every place in our code where they appear, for a
person to judge which ones touch secrets.
"""
import json
import re
import sys
from collections import defaultdict

PATTERNS = {
    'shr-sign': re.compile(r'_shrOtherPositive\$1\('),
    'mod': re.compile(r'\$mod\$1\(|\.\$mod\('),
    'tdiv': re.compile(r'\$tdiv\$1\(|_tdivFast\$1\(|\.\$tdiv\(|_tdivSlow\$1\('),
    'floor/toInt': re.compile(r'\.floor\$0\(|\.toInt\$0\(|\.round\$0\('),
    'bigint': re.compile(r'_BigIntImpl|\.modPow\$2\(|\.modInverse\$1\('),
}

B64 = {c: i for i, c in enumerate(
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/')}


def vlq(seg):
    out, val, shift = [], 0, 0
    for ch in seg:
        d = B64[ch]
        val += (d & 31) << shift
        if d & 32:
            shift += 5
        else:
            out.append(-(val >> 1) if val & 1 else val >> 1)
            val, shift = 0, 0
    return out


def load_map(path):
    m = json.load(open(path))
    sources = m['sources']
    lines = []
    src = sl = sc = 0
    for gl in m['mappings'].split(';'):
        col = 0
        row = []
        for seg in gl.split(','):
            if not seg:
                continue
            f = vlq(seg)
            col += f[0]
            if len(f) >= 4:
                src += f[1]
                sl += f[2]
                sc += f[3]
                row.append((col, src, sl))
        lines.append(row)
    return sources, lines


def lookup(lines, gl, gc):
    row = lines[gl] if gl < len(lines) else []
    best = None
    for col, src, sl in row:
        if col <= gc:
            best = (src, sl)
        else:
            break
    return best


def load_allow(path):
    allow = {}
    for raw in open(path, encoding='utf-8'):
        line = raw.rstrip('\n')
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        kind, f, text, reason = [s.strip() for s in line.split('\t', 3)]
        allow[(kind, f, text)] = reason
    return allow


def main():
    import os
    js, mp = sys.argv[1], sys.argv[2]
    allow_path = sys.argv[3] if len(sys.argv) > 3 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), 'allowlist.txt')
    allow = load_allow(allow_path) if os.path.exists(allow_path) else {}
    # Only our own library: <repo>/lib/src, the repository being the one
    # this script lives in (tool/ct_audit/..).
    filt = os.path.normpath(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), '..', '..', 'lib',
        'src')) + '/'
    sources, lines = load_map(mp)
    hits = defaultdict(lambda: defaultdict(int))
    with open(js, encoding='utf-8') as fh:
        for gl, text in enumerate(fh):
            if len(text) > 4000:  # embedded test vectors
                continue
            for kind, rx in PATTERNS.items():
                for mo in rx.finditer(text):
                    loc = lookup(lines, gl, mo.start())
                    if loc is None:
                        continue
                    name = sources[loc[0]]
                    if filt not in name or '/test/' in name:
                        continue
                    hits[kind][(name, loc[1] + 1)] += 1
    used, missing = set(), []
    for kind in PATTERNS:
        items = sorted(hits[kind])
        print(f'== {kind}: {len(items)} source lines')
        for name, l in items:
            short = 'lib/src/' + name.split('/lib/src/', 1)[-1]
            path = name[len('file://'):] if name.startswith('file://') else name
            try:
                text = open(path, encoding='utf-8').read().split('\n')[l - 1].strip()
            except (OSError, IndexError):
                text = '?'
            key = (kind, short, text)
            if key in allow:
                used.add(key)
                print(f'  ok   {short}:{l}  {text}')
            else:
                missing.append(f'{kind}\t{short}\t{text}\t?')
                print(f'  NEW  {short}:{l}  {text}')
    stale = [k for k in allow if k not in used]
    for k in stale:
        print('  stale allowlist entry: ' + '\t'.join(k))
    if missing:
        print(f'NOT LISTED: {len(missing)} (add with a reason, or fix):')
        for m in missing:
            print(m)
        print('SCAN: FAIL')
        sys.exit(1)
    print(f'SCAN: OK ({sum(len(h) for h in hits.values())} hits, all listed;'
          f' {len(stale)} stale entries)')


if __name__ == '__main__':
    main()
