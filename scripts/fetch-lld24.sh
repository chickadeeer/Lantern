#!/usr/bin/env bash
# Installs LLVM 24's ld64.lld (and libLLVM 24) into ~/.local/llvm24 without root.
#
# Why: the Swift 6.4.1 toolset ships ld64.lld 21, which cannot link arm64e
# objects that use ARM64_RELOC_AUTHENTICATED_POINTER relocations
# ("INVALID relocation has width 8 bytes, but must be 0 bytes"). LLVM 24's
# ld64.lld supports the arm64e target and authenticated chained fixups.
#
# Uses the apt.llvm.org Debian trixie development snapshot (lld-24, libllvm24)
# and extracts the .deb files with dpkg-deb -x. No sudo, no system changes.
set -euo pipefail

DEST="${LLD24_DEST:-$HOME/.local/llvm24}"
INDEX="https://apt.llvm.org/trixie/dists/llvm-toolchain-trixie/main/binary-amd64/Packages.gz"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

curl -fsSL -m 60 -o "$WORK/Packages.gz" "$INDEX"
zcat "$WORK/Packages.gz" > "$WORK/Packages"
index_file() {
    awk -v pkg="$1" -v RS="" '$0 ~ "^Package: " pkg "\n" {print}' "$WORK/Packages" \
        | grep -m1 '^Filename:' | awk '{print $2}'
}

for pkg in lld-24 libllvm24; do
    rel="$(index_file "$pkg")"
    if [ -z "$rel" ]; then
        echo "error: package $pkg not found in $INDEX" >&2
        exit 1
    fi
    echo "downloading $pkg..."
    curl -fsSL -m 300 -o "$WORK/$pkg.deb" "https://apt.llvm.org/trixie/$rel"
    dpkg-deb -x "$WORK/$pkg.deb" "$DEST"
done

LLD="$DEST/usr/bin/ld64.lld-24"
LIB="$DEST/usr/lib/x86_64-linux-gnu"
if [ ! -x "$LLD" ]; then
    echo "error: $LLD not found after extraction" >&2
    exit 1
fi
LD_LIBRARY_PATH="$LIB" "$LLD" --version | head -1
echo "ld64.lld 24 ready at $LLD (library dir $LIB)"
