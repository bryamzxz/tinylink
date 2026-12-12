#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Bryam (bryamzxz)
"""Object-code guard for the post-quantum crypto (ML-KEM-768, Keccak).

The constant-time and stack claims of crypto/mlkem768.c and
crypto/keccak.c were established on the object code of one compiler
(Xtensa GCC 14.2, ESP-IDF v5.5.6). A toolchain or flag change can undo
them without a single source line changing — the KyberSlash class of
bugs is a compiler turning `x / q` or a reduction into a division whose
time depends on a secret. This script reads the two firmware objects of a
finished build and fails when:

  * a division instruction (quou / quos / remu / rems) appears;
  * an object references a symbol outside its allow-list — a libgcc
    helper (__divsi3, __umodsi3, __muldi3, ...) or anything else the
    review did not see;
  * a function's stack frame (`entry a1, N`) exceeds the reviewed size,
    or a function the table does not know appears. keccak_f1600's frame
    depends on a per-function optimization attribute (see keccak.c): if
    a compiler stops honouring it the frame more than doubles, and this
    is where that shows.

It does not prove constant time: which branches depend on what is a
manual audit of the disassembly, to be repeated when this script's
tables have to change (docs/SECURITY-MODEL.md).

Usage (inside an exported ESP-IDF, after `idf.py build`):

    tools/crypto_objcheck.py --build build [--objdump xtensa-esp32-elf-objdump]
"""
import argparse
import os
import re
import subprocess
import sys

OBJ_DIR = 'esp-idf/tinylink/CMakeFiles/__idf_tinylink.dir/src/crypto'

# Reviewed frames, bytes (Xtensa GCC 14.2 -O2; 1.4.18).
CHECKS = {
    'mlkem768.c.obj': {
        'frames': {
            'ntt': 80, 'invntt': 96, 'cbd2': 32, 'cbd2_add': 64,
            'poly_tobytes': 32, 'basemul_acc_packed': 48,
            'stream_mul_acc': 112,
            'mlkem768_keygen': 96, 'mlkem768_decaps': 128,
        },
        'symbols': {
            'keccak_init', 'keccak_absorb', 'keccak_finalize',
            'keccak_squeeze', 'keccak_f1600',
            'memcpy', 'memset', 'tl_secure_zero',
        },
    },
    'keccak.c.obj': {
        'frames': {
            'keccak_f1600': 368, 'keccak_init': 32, 'keccak_absorb': 48,
            'keccak_oneshot': 256, 'keccak_finalize': 32,
            'keccak_squeeze': 32, 'sha3_256': 32, 'sha3_512': 32,
            'shake128': 32, 'shake256': 32,
        },
        'symbols': {'memcpy', 'memset', 'tl_secure_zero'},
    },
}
# Only in builds with CONFIG_TINYLINK_BENCH_MLKEM (never a release):
# present or absent, not sized here.
OPTIONAL = {'mlkem768_encaps'}

DIV = re.compile(r'\b(quou|quos|remu|rems)\b')
FUNC = re.compile(r'^[0-9a-f]+ <([^>]+)>:$')
ENTRY = re.compile(r'\bentry\s+a1,\s*(0x[0-9a-f]+|\d+)')


def run(cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def check(objdump, path, spec):
    errors = []
    own = set()
    undefined = set()
    for line in run([objdump, '-t', path]).splitlines():
        f = line.split()
        if len(f) < 4:
            continue
        name = f[-1]
        if '*UND*' in f:
            undefined.add(name)
        elif ' F ' in line:
            own.add(name)
    for name in sorted(undefined - spec['symbols']):
        errors.append('references %s (not in the reviewed list)' % name)

    frames = {}
    fn = None
    for line in run([objdump, '-d', path]).splitlines():
        m = FUNC.match(line)
        if m:
            fn = m.group(1)
            continue
        if DIV.search(line):
            errors.append('%s: division instruction: %s' % (fn, line.strip()))
        m = ENTRY.search(line)
        if m and fn is not None:
            frames[fn] = max(frames.get(fn, 0), int(m.group(1), 0))
    for name, size in sorted(frames.items()):
        base = name.split('.')[0]          # ipa clones: foo.part.0, foo.isra.0
        if base in OPTIONAL:
            continue
        limit = spec['frames'].get(base)
        if limit is None:
            errors.append('%s: function not in the reviewed table '
                          '(frame %d B)' % (name, size))
        elif size > limit:
            errors.append('%s: frame %d B, reviewed %d B' % (name, size, limit))
    for name in sorted(set(spec['frames']) - {n.split('.')[0] for n in frames}):
        # Inlined away or renamed: the table no longer describes the object.
        errors.append('%s: in the reviewed table, not in the object' % name)
    return frames, errors


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--build', required=True, help='idf.py build directory')
    ap.add_argument('--objdump', default='xtensa-esp32-elf-objdump')
    args = ap.parse_args()

    bad = 0
    for obj, spec in CHECKS.items():
        path = os.path.join(args.build, OBJ_DIR, obj)
        if not os.path.exists(path):
            print('%s: missing (%s)' % (obj, path))
            bad += 1
            continue
        frames, errors = check(args.objdump, path, spec)
        for e in errors:
            print('%s: %s' % (obj, e))
        bad += len(errors)
        print('%s: %d functions, deepest frame %d B — %s'
              % (obj, len(frames), max(frames.values(), default=0),
                 'no division, references and frames as reviewed'
                 if not errors else '%d problem(s)' % len(errors)))
    print('crypto_objcheck: %s' % ('FAIL' if bad else 'OK'))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
