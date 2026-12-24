#!/usr/bin/env bash
# Build a lean OpenSSL 4.x (SONAME libcrypto.so.4 / libssl.so.4) without
# zlib/brotli/zstd compression dependencies, in an isolated directory.
#
# Usage:
#   OPENSSL_SRC=/path/to/openssl-4.x OUT_DIR=/tmp/mutsumi-lean-openssl \
#     scripts/build-lean-openssl.sh
#
# The script never writes to /usr/lib, /usr/local/lib or the source tree.
set -euo pipefail

SRC="${OPENSSL_SRC:?set OPENSSL_SRC to an OpenSSL 4.x source tree}"
OUT="${OUT_DIR:-/tmp/mutsumi-lean-openssl}"
PREFIX="${PREFIX:-$OUT/install}"
JOBS="${JOBS:-$(nproc)}"
MAKE_BIN="${MAKE:-make}"

case "$OUT" in
  /|/usr|/usr/*|/lib|/lib32|/lib64|/etc|/var)
    echo "refusing unsafe OUT_DIR: $OUT" >&2
    exit 1
    ;;
esac
case "$PREFIX" in
  /usr|/usr/*|/lib|/lib32|/lib64)
    echo "refusing unsafe PREFIX: $PREFIX" >&2
    exit 1
    ;;
esac

if [ ! -d "$OUT/src" ]; then
  mkdir -p "$OUT"
  cp -a "$SRC" "$OUT/src"
fi

cd "$OUT/src"
./Configure linux-x86_64 shared \
  no-zlib no-brotli no-zstd \
  no-tests no-docs no-apps no-demos \
  --prefix="$PREFIX" --openssldir="$OUT/ssl"

"$MAKE_BIN" -j"$JOBS"
"$MAKE_BIN" install_sw

LIBDIR="$PREFIX/lib64"
for lib in libcrypto.so.4 libssl.so.4; do
  if [ ! -f "$LIBDIR/$lib" ]; then
    echo "missing built library: $LIBDIR/$lib" >&2
    exit 1
  fi
done
if readelf -d "$LIBDIR/libcrypto.so.4" | grep -qE 'NEEDED.*(libz\.|libbrotli|libzstd)'; then
  echo "lean libcrypto still depends on compression libraries" >&2
  exit 1
fi
if command -v strip >/dev/null 2>&1; then
  strip --strip-unneeded "$LIBDIR/libcrypto.so.4" "$LIBDIR/libssl.so.4"
fi

echo "lean OpenSSL installed to $LIBDIR"
echo "use with: LD_LIBRARY_PATH=$LIBDIR <binary>"
