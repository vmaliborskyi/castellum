#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Vitaliy Maliborskiy
"""Classifies the conditional jumps of one function in a Dart AOT listing
(objdump -d -M intel of gen_snapshot's assembly), so that a jump which
could depend on secret data stands out among the runtime's own checks.

Usage: aot_jcc.py LISTING FUNCTION [--strict]
Known kinds: stack checks, bounds checks that throw, Smi tag and overflow
checks (box only outside 63 bits), write barriers, CPU-feature flags, null
and sentinel checks, throw paths. Everything else is printed with its two
preceding instructions. With --strict, the only other jumps allowed are
loop bounds against the constant 256 (0x100); anything else fails."""
import re, sys
dis, func = sys.argv[1], sys.argv[2]
strict = '--strict' in sys.argv[3:]
lines = open(dis).read().split('\n')
start = next((i for i, l in enumerate(lines) if l.endswith('<%s>:' % func)), None)
if start is None:
    print('function', func, 'not in the listing (inlined or renamed)')
    sys.exit(2 if strict else 0)
end = next(i for i in range(start + 1, len(lines)) if re.match(r'^[0-9a-f]+ <.*>:$', lines[i]))
body = []
for l in lines[start + 1:end]:
    parts = l.split('\t')
    if len(parts) >= 2 and parts[-1].strip():
        addr = parts[0].strip().rstrip(':')
        body.append((addr, parts[-1].strip()))
addr_idx = {a: i for i, (a, _) in enumerate(body)}
def target(ins):
    m = re.search(r'\s([0-9a-f]+) <', ins)
    return m.group(1) if m else None
def first_at(t, n=3):
    i = addr_idx.get(t)
    return [body[j][1] for j in range(i, min(i + n, len(body)))] if i is not None else []
counts, unexplained = {}, []
for i, (a, ins) in enumerate(body):
    m = re.match(r'^(j[a-z]+)\s', ins)
    if not m or m.group(1) == 'jmp':
        continue
    prev = body[i - 1][1] if i else ''
    prev2 = body[i - 2][1] if i > 1 else ''
    t = target(ins)
    dest = ' | '.join(first_at(t, 2))
    kind = None
    if re.match(r'cmp\s+rsp,QWORD PTR \[r14\+0x48\]', prev): kind = 'stack-check'
    elif m.group(1) in ('jo', 'jno'): kind = 'smi-overflow(box only if >63-bit)'
    elif 'RangeError' in dest or 'r14+0x208' in dest: kind = 'bounds-check->throw'
    elif re.match(r'sar\s+\w+,1$', prev) and m.group(1) in ('jae', 'jb'): kind = 'smi-tag-check'
    elif re.match(r'test\s+al,0x1', prev) or 'BYTE PTR [rax-0x1]' in prev: kind = 'write-barrier'
    elif 'ArrayWriteBarrier' in dest or 'WriteBarrier' in dest: kind = 'write-barrier'
    elif re.match(r'cmp\s+BYTE PTR \[r14\+', prev): kind = 'cpu-feature/isolate-flag'
    elif re.match(r'cmp\s+\w+,QWORD PTR \[r14\+0x80\]', prev) or re.match(r'cmp\s+\w+,QWORD PTR \[r15', prev): kind = 'null/sentinel check'
    elif re.match(r'test\s+al,0x10', prev): kind = 'iterator moveNext'
    elif 'Throw' in dest or 'StateError' in dest or 'MlDsaException' in dest: kind = 'throw-path'
    if kind:
        counts[kind] = counts.get(kind, 0) + 1
    else:
        unexplained.append((a, prev2, prev, ins, dest))
print('function', func, 'jcc total', sum(counts.values()) + len(unexplained))
for k, v in sorted(counts.items(), key=lambda x: -x[1]):
    print('  %-40s %d' % (k, v))
print('  UNEXPLAINED', len(unexplained))
for a, p2, p, ins, dest in unexplained:
    print('%s: %-36s ; %-36s ; %-32s -> %s' % (a, p2, p, ins, dest))
if strict:
    bad = [u for u in unexplained if not re.match(r'cmp\s+\w+,0x100$', u[2])]
    if bad:
        print('  FAIL: %d jump(s) not explained' % len(bad))
        sys.exit(1)
    print('  OK (strict)')
