#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Bryam (bryamzxz)
#
# Regenerate tools/test/wg_hybrid_vectors.h: tinylink's initiator against
# the unmodified responder of tailscale/wireguard-go.
#
#   run.sh <wireguard-go clone> [revision] [work dir]
#
# <wireguard-go clone>: a clone of github.com/tailscale/wireguard-go; it is
# only read. [revision]: the one Tailscale pins (go.mod of the release;
# default 5d2f71d36889, pinned by v1.106.4). That revision is exported into
# the work dir and the oracle added to the copy's `device` package as a
# test file (it reads unexported handshake state). Needs `go`, `git` and a
# C compiler.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
clone="$(cd "${1:?usage: run.sh <wireguard-go clone> [revision] [work dir]}" && pwd)"
rev="${2:-5d2f71d36889}"
work="${3:-$(mktemp -d)}"
src="$here/../../../../components/tinylink/src"
wg="$work/wireguard-go"
rm -rf "$wg" && mkdir -p "$wg"
git -C "$clone" archive "$rev" | tar -x -C "$wg"
cp "$here/tl_oracle_test.go" "$wg/device/zz_tl_oracle_test.go"

cat > "$work/oracle.sh" <<ORACLE
#!/usr/bin/env bash
set -e
export TL_IN="$work/in.json" TL_OUT="$work/out.json"
cd "$wg" && go test ./device -run TestTLOracle -count=1 >/dev/null
ORACLE
chmod +x "$work/oracle.sh"

${CC:-gcc} -O2 -std=c11 -D_DEFAULT_SOURCE -Wno-unterminated-string-initialization \
    -I"$src" -I"$src/crypto" -o "$work/gen_vectors" "$here/gen_vectors.c" \
    "$src/wg_handshake.c" "$src/wg_proto.c" \
    "$src/crypto/mlkem768.c" "$src/crypto/keccak.c" \
    "$src/crypto/blake2s.c" "$src/crypto/curve25519.c" "$src/crypto/curve25519_fiat32.c" \
    "$src/crypto/hkdf_blake2s.c" "$src/crypto/chacha20.c" \
    "$src/crypto/poly1305_donna.c" "$src/crypto/chacha20poly1305.c"
(cd "$work" && ./gen_vectors ./oracle.sh) > "$work/wg_hybrid_vectors.h"
cp "$work/wg_hybrid_vectors.h" "$here/../../wg_hybrid_vectors.h"
echo "wrote tools/test/wg_hybrid_vectors.h" >&2
