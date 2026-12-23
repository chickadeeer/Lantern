#!/usr/bin/env bash
# Builds the two arm64 iOS helper binaries bundled in Lantern and Lantern Helper.
# Requires the portable signing core in Sources/CLanternSign/*.c.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TC="${TC:-$HOME/.local/share/swift-6.4.1-RELEASE-debian13/usr}"
D="${D:-$HOME/.swiftpm/swift-sdks/darwin.artifactbundle}"
SDK="${SDK:-$D/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS27.3.sdk}"
LLD="$D/toolset/bin/ld64.lld"
# The Swift toolchain's ld64.lld (LLVM 21) cannot link arm64e objects that use
# authenticated pointer relocations. LLVM 24's ld64.lld supports arm64e and
# chained fixups; scripts/fetch-lld24.sh installs it in ~/.local/llvm24.
LLD24="${LLD24:-$HOME/.local/llvm24/usr/bin/ld64.lld-24}"
LLD24_LIB="${LLD24_LIB:-$HOME/.local/llvm24/usr/lib/x86_64-linux-gnu}"
CLANG="$TC/bin/clang"
BUILD="$ROOT/Helpers/build"
OBJ="$BUILD/obj"
mkdir -p "$BUILD/generated" "$OBJ"

if [ ! -x "$CLANG" ]; then
    echo "error: clang not found at $CLANG" >&2
    exit 1
fi
if [ ! -x "$LLD" ]; then
    echo "error: lld not found at $LLD" >&2
    exit 1
fi
if [ ! -d "$SDK" ]; then
    echo "error: iPhoneOS SDK not found at $SDK" >&2
    exit 1
fi

bash "$ROOT/scripts/gen-signer-identity.sh"

shopt -s nullglob
CORE_SRCS=( "$ROOT"/Sources/CLanternSign/*.c )
if [ "${#CORE_SRCS[@]}" -eq 0 ]; then
    echo "error: Sources/CLanternSign/*.c is missing (signing core not present yet)" >&2
    exit 2
fi

echo "building host signer..."
gcc -O2 -std=c11 -I "$ROOT/Sources/CLanternSign/include" \
    -o "$BUILD/host_sign" "$ROOT/scripts/host_sign.c" "${CORE_SRCS[@]}"

echo "compiling signing core for arm64 iOS..."
CORE_OBJS=()
for src in "${CORE_SRCS[@]}"; do
    name="$(basename "${src%.c}")"
    obj="$OBJ/$name.o"
    "$CLANG" -target arm64-apple-ios16.0 -isysroot "$SDK" -O2 \
        -I "$ROOT/Sources/CLanternSign/include" -c "$src" -o "$obj"
    CORE_OBJS+=( "$obj" )
done

echo "compiling helper sources..."
HELPER_CFLAGS=( -target arm64-apple-ios16.0 -isysroot "$SDK" -O2 -fobjc-arc
    -I "$ROOT/Sources/CLanternSign/include" -I "$BUILD/generated" -I "$ROOT/Helpers/src" )
for m in lantern_signer lantern-coretrust lantern-helper; do
    "$CLANG" "${HELPER_CFLAGS[@]}" -c "$ROOT/Helpers/src/$m.m" -o "$OBJ/$m.o"
done

link_helper() {
    local out="$1"; shift
    local log="$BUILD/link.log"
    if ! "$LLD" -arch arm64 -platform_version ios 16.0.0 16.0 \
        -syslibroot "$SDK" -adhoc_codesign -o "$out" "$@" \
        -framework Foundation -framework CoreFoundation -framework Security \
        -lobjc -lSystem >"$log" 2>&1; then
        cat "$log" >&2
        echo "error: linking $out failed" >&2
        exit 1
    fi
    # lld prints a harmless iOS platform warning; keep any other output.
    grep -v "does not support linking for platform iOS" "$log" >&2 || true
}

echo "linking helpers..."
link_helper "$BUILD/lantern-coretrust.unsigned" \
    "$OBJ/lantern-coretrust.o" "$OBJ/lantern_signer.o" "${CORE_OBJS[@]}"
link_helper "$BUILD/lantern-helper.unsigned" \
    "$OBJ/lantern-helper.o" "$OBJ/lantern_signer.o" "${CORE_OBJS[@]}"

echo "compiling ported TrollInstallerX exploit sources (stage 1 kernel step)..."
# Ported from TrollInstallerX (MIT, Copyright (c) 2024 alfiecg24), commit 863f3b7.
# See Helpers/exploit/tix/ and THIRD_PARTY_NOTICES.md.
# The port has __arm64e__ code paths (info.c, kernel.c, primitives.c) and the
# target iPhone SE 2 is arm64e, so lantern-takeover is a universal binary with
# arm64 and arm64e slices, like TrollInstallerX builds for arm64e devices.
TIX="$ROOT/Helpers/exploit/tix"
# Exploit objects and binaries are built in the WSL filesystem:
# Windows Defender quarantines kfd object files written under /mnt/c.
EXPLOIT_ROOT="${LANTERN_EXPLOIT_BUILD:-$HOME/.cache/lantern-exploit-build}"
EXPLOIT_OBJ="$EXPLOIT_ROOT/obj"
mkdir -p "$EXPLOIT_OBJ"
TIX_SRCS=(
    "$TIX/kfd/kfd.m"
    "$TIX/libjailbreak/info.c"
    "$TIX/libjailbreak/kernel.c"
    "$TIX/libjailbreak/primitives.c"
    "$TIX/libjailbreak/primitives_IOSurface.m"
    "$TIX/libjailbreak/translation.c"
    "$TIX/libjailbreak/util.c"
    "$TIX/libjailbreak/vnode.m"
    "$TIX/patchfinder/patchfind.c"
    "$ROOT/Helpers/src/lantern-takeover.m"
)

build_takeover_slice() {
    local arch="$1"
    local objdir="$EXPLOIT_OBJ/$arch"
    mkdir -p "$objdir"
    local flags=( -target "$arch-apple-ios16.0" -isysroot "$SDK" -O2 -fobjc-arc -fblocks -w
        -I "$TIX" -I "$TIX/External/include" -I "$TIX/External/include/libarchive"
        -I "$TIX/kfd" -I "$TIX/patchfinder" -I "$ROOT/Sources/CLanternSign/include" )
    local objs=()
    local src base obj
    for src in "${TIX_SRCS[@]}"; do
        base="$(basename "${src%.*}")"
        obj="$objdir/$base.o"
        "$CLANG" "${flags[@]}" -c "$src" -o "$obj"
        objs+=( "$obj" )
    done
    # util.m keeps a separate object name because util.c already produces util.o.
    "$CLANG" "${flags[@]}" -c "$TIX/libjailbreak/util.m" -o "$objdir/util_m.o"
    objs+=( "$objdir/util_m.o" )

    echo "linking lantern-takeover ($arch)..."
    local log="$BUILD/link-takeover-$arch.log"
    local uns="$EXPLOIT_ROOT/lantern-takeover-$arch.unsigned"
    local linker="$LLD"
    local -a linker_env=()
    if [ "$arch" = "arm64e" ]; then
        if [ ! -x "$LLD24" ]; then
            echo "error: arm64e linking needs LLVM 24 ld64.lld at $LLD24" >&2
            echo "       run 'bash scripts/fetch-lld24.sh' first (user-level, no sudo)" >&2
            exit 1
        fi
        linker="$LLD24"
        linker_env=( "LD_LIBRARY_PATH=$LLD24_LIB" )
    fi
    if ! env "${linker_env[@]}" "$linker" -arch "$arch" -platform_version ios 16.0.0 16.0 \
        -syslibroot "$SDK" -adhoc_codesign -o "$uns" \
        "${objs[@]}" \
        -L "$TIX/External/lib" -lxpf -lgrabkernel2 -lpartial \
        -framework Foundation -framework CoreFoundation -framework Security \
        -framework UIKit -framework IOSurface -framework CoreGraphics -framework IOKit \
        -larchive -lcompression -lz -lobjc -lSystem >"$log" 2>&1; then
        cat "$log" >&2
        echo "error: linking lantern-takeover ($arch) failed" >&2
        exit 1
    fi
    grep -v "does not support linking for platform iOS" "$log" >&2 || true
    "$BUILD/host_sign" "$uns" "$EXPLOIT_ROOT/lantern-takeover-$arch" \
        "$ROOT/Helpers/entitlements/lantern-takeover.plist"
    rm -f "$uns"
}

build_takeover_slice arm64
build_takeover_slice arm64e
python3 "$ROOT/scripts/fat_macho.py" -o "$EXPLOIT_ROOT/lantern-takeover" \
    "$EXPLOIT_ROOT/lantern-takeover-arm64" "$EXPLOIT_ROOT/lantern-takeover-arm64e"
rm -f "$EXPLOIT_ROOT/lantern-takeover-arm64" "$EXPLOIT_ROOT/lantern-takeover-arm64e"

echo "signing helpers ad-hoc with their entitlements..."
"$BUILD/host_sign" "$BUILD/lantern-coretrust.unsigned" "$BUILD/lantern-coretrust" \
    "$ROOT/Helpers/entitlements/lantern-coretrust.plist"
"$BUILD/host_sign" "$BUILD/lantern-helper.unsigned" "$BUILD/lantern-helper" \
    "$ROOT/Helpers/entitlements/lantern-helper.plist"
rm -f "$BUILD/lantern-coretrust.unsigned" "$BUILD/lantern-helper.unsigned"

echo "built helpers:"
ls -l "$BUILD/lantern-coretrust" "$BUILD/lantern-helper" "$EXPLOIT_ROOT/lantern-takeover"
file "$BUILD/lantern-coretrust" "$BUILD/lantern-helper" "$EXPLOIT_ROOT/lantern-takeover" || true
echo "lantern-takeover output: $EXPLOIT_ROOT/lantern-takeover"
