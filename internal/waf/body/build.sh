#!/bin/bash
# Builds hpanel_body for both architectures (needs clang and lld). Servers have
# no compiler, so the results are kept in the repository; the same versions of
# clang and lld give the same files.
set -euo pipefail
cd "$(dirname "$0")"
for a in amd64:x86_64 arm64:aarch64; do
  clang --target="${a#*:}-linux-gnu" -O2 -Wall -Wextra -fPIC -shared -fuse-ld=lld -nostdlib \
    -fvisibility=hidden -fno-ident -fno-asynchronous-unwind-tables \
    -Wl,--build-id=none,-s,-z,noexecstack,-z,relro,-z,now,-soname,hpanel_body.so -o "hpanel_body_${a%:*}.so" hpanel_body.c
done
sha256sum hpanel_body_*.so
