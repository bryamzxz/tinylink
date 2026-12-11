#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Bryam (bryamzxz)
"""Regenerate tools/test/keccak_kat.h, the FIPS 202 vectors of test_keccak.c.

Two independent sources:
  * the NIST CAVP SHA-3 byte-oriented vectors (SHA3_256 / SHA3_512 /
    SHAKE128 / SHAKE256 ShortMsg, LongMsg, VariableOut, Monte), a subset
    chosen around the rate boundaries; download and unpack
      https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha-3bytetestvectors.zip
      https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/shakebytetestvectors.zip
    into one directory and pass it;
  * Python's hashlib (OpenSSL's SHA-3) for lengths the CAVP files do not
    have: messages of rate-1, rate, rate+1, 2·rate-1 .. 3·rate+7 bytes and
    SHAKE outputs across one and two block boundaries. Messages are
    msg[i] = (i·167 + len·13 + 1) mod 256, which test_keccak.c rebuilds.

Every CAVP entry used is also recomputed with hashlib and must match, and
the Monte Carlo checkpoints are replayed with the SHA3VS procedures (an
error here means the reading of the .rsp files is wrong, not the C code).

    python3 -I tools/test/gen_keccak_vectors.py <cavp-dir> > tools/test/keccak_kat.h
"""
import hashlib
import os
import re
import sys

ALG = {"SHA3_256": (hashlib.sha3_256, 136), "SHA3_512": (hashlib.sha3_512, 72),
       "SHAKE128": (hashlib.shake_128, 168), "SHAKE256": (hashlib.shake_256, 136)}


def rsp(d, name):
    with open(os.path.join(d, name)) as f:
        return f.read()


def gen_msg(n):
    return bytes(((i * 167 + n * 13 + 1) & 0xFF) for i in range(n))


def digest(alg, msg, outlen):
    fn = ALG[alg][0]
    return fn(msg).digest(outlen) if alg.startswith("SHAKE") else fn(msg).digest()


def main():
    d = sys.argv[1]
    hashes = []   # (alg, msg hex, out hex, origin)
    for alg in ALG:
        rate = ALG[alg][1]
        txt = rsp(d, alg + "ShortMsg.rsp")
        key = "Output" if alg.startswith("SHAKE") else "MD"
        entries = re.findall(r"Len = (\d+)\nMsg = (\w+)\n%s = (\w+)" % key, txt)
        want = {0, 1, 3, 4, 7, 8, 9, 16, 31, 32, 33, 64, rate // 2, rate - 8, rate - 1, rate}
        for bits, m, md in entries:
            n = int(bits) // 8
            if n in want:
                msg = bytes.fromhex(m)[:n]
                assert digest(alg, msg, len(md) // 2).hex() == md, (alg, n)
                hashes.append((alg, msg.hex(), md, "CAVP %sShortMsg len %d" % (alg, n)))
        txt = rsp(d, alg + "LongMsg.rsp")
        for bits, m, md in re.findall(r"Len = (\d+)\nMsg = (\w+)\n%s = (\w+)" % key, txt)[:2]:
            msg = bytes.fromhex(m)
            assert digest(alg, msg, len(md) // 2).hex() == md, (alg, bits)
            hashes.append((alg, m, md, "CAVP %sLongMsg len %d" % (alg, len(msg))))
        if alg.startswith("SHAKE"):
            txt = rsp(d, alg + "VariableOut.rsp")
            ent = re.findall(r"COUNT = \d+\nOutputlen = (\d+)\nMsg = (\w+)\nOutput = (\w+)", txt)
            picked, seen = [], set()
            for olen, m, out in ent:
                ob = int(olen) // 8
                if ob in seen:
                    continue
                if ob in (16, 17, 31, 32, 33, 64, rate - 1, rate, rate + 1) or ob == max(int(e[0]) for e in ent) // 8:
                    seen.add(ob)
                    assert digest(alg, bytes.fromhex(m), ob).hex() == out
                    picked.append((alg, m, out, "CAVP %sVariableOut outlen %d" % (alg, ob)))
            hashes.extend(picked)

    gen = []   # (alg, msglen, outlen, out hex)
    for alg in ALG:
        rate = ALG[alg][1]
        out_fixed = 32 if alg == "SHA3_256" else 64 if alg == "SHA3_512" else None
        for n in (rate - 1, rate, rate + 1, 2 * rate - 1, 2 * rate, 2 * rate + 1, 3 * rate + 7):
            ol = out_fixed or 32
            gen.append((alg, n, ol, digest(alg, gen_msg(n), ol).hex()))
        if not out_fixed:
            for ol in (rate - 1, rate, rate + 1, 2 * rate + 5, 4 * rate):
                gen.append((alg, 33, ol, digest(alg, gen_msg(33), ol).hex()))

    # Monte Carlo (SHA3VS §6.2.3 / §6.3.3): first two checkpoints.
    monte = []
    for alg in ("SHA3_256", "SHA3_512"):
        txt = rsp(d, alg + "Monte.rsp")
        seed = re.search(r"Seed = (\w+)", txt).group(1)
        mds = re.findall(r"COUNT = \d+\nMD = (\w+)", txt)[:2]
        md = bytes.fromhex(seed)
        for want in mds:
            for _ in range(1000):
                md = ALG[alg][0](md).digest()
            assert md.hex() == want, alg
        monte.append((alg, seed, 0, 0, mds))
    for alg in ("SHAKE128", "SHAKE256"):
        txt = rsp(d, alg + "Monte.rsp")
        mn = int(re.search(r"Minimum Output Length \(bits\) = (\d+)", txt).group(1)) // 8
        mx = int(re.search(r"Maximum Output Length \(bits\) = (\d+)", txt).group(1)) // 8
        msg = re.search(r"^Msg = (\w+)", txt, re.M).group(1)
        outs = re.findall(r"COUNT = \d+\nOutputlen = \d+\nOutput = (\w+)", txt)[:2]
        out, olen = bytes.fromhex(msg), mx
        for want in outs:
            for _ in range(1000):
                out = ALG[alg][0](out[:16].ljust(16, b"\0")).digest(olen)
                olen = mn + int.from_bytes(out[-2:], "big") % (mx - mn + 1)
            assert out.hex() == want, alg
        monte.append((alg, msg, mn, mx, outs))

    p = print
    p("// SPDX-License-Identifier: MIT")
    p("// Copyright (c) 2026 Bryam (bryamzxz)")
    p("//")
    p("// GENERATED by tools/test/gen_keccak_vectors.py from the NIST CAVP SHA-3")
    p("// byte vectors (sha-3bytetestvectors.zip, shakebytetestvectors.zip) and")
    p("// Python hashlib. Do not edit.")
    p("")
    p("#pragma once")
    p("")
    p("enum kat_alg { KAT_SHA3_256, KAT_SHA3_512, KAT_SHAKE128, KAT_SHAKE256 };")
    p("")
    p("struct kat_hash { enum kat_alg alg; const char *msg; const char *out; const char *origin; };")
    p("static const struct kat_hash kat_hashes[] = {")
    for alg, m, out, origin in hashes:
        p('    { KAT_%s, "%s",\n      "%s", "%s" },' % (alg, m, out, origin))
    p("};")
    p("")
    p("/* msg[i] = (i*167 + msglen*13 + 1) mod 256 */")
    p("struct kat_gen { enum kat_alg alg; unsigned msglen; unsigned outlen; const char *out; };")
    p("static const struct kat_gen kat_gens[] = {")
    for alg, n, ol, out in gen:
        p('    { KAT_%s, %d, %d,\n      "%s" },' % (alg, n, ol, out))
    p("};")
    p("")
    p("struct kat_monte { enum kat_alg alg; const char *seed; unsigned minout, maxout; const char *out[2]; };")
    p("static const struct kat_monte kat_montes[] = {")
    for alg, seed, mn, mx, outs in monte:
        p('    { KAT_%s, "%s", %d, %d,\n      { "%s",\n        "%s" } },' % (alg, seed, mn, mx, outs[0], outs[1]))
    p("};")


if __name__ == "__main__":
    main()
