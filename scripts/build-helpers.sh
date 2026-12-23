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
TIX="$ROOT/Helpers/exploit/tix"
# Exploit objects and the unsigned binary are built in the WSL filesystem:
# Windows Defender quarantines kfd object files written under /mnt/c.
EXPLOIT_ROOT="${LANTERN_EXPLOIT_BUILD:-$HOME/.cache/lantern-exploit-build}"
EXPLOIT_OBJ="$EXPLOIT_ROOT/obj"
mkdir -p "$EXPLOIT_OBJ"
TIX_FLAGS=( -target arm64-apple-ios16.0 -isysroot "$SDK" -O2 -fobjc-arc -fblocks -w
    -I "$TIX" -I "$TIX/External/include" -I "$TIX/External/include/libarchive"
    -I "$TIX/kfd" -I "$TIX/patchfinder" -I "$ROOT/Sources/CLanternSign/include" )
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
TIX_OBJS=()
for src in "${TIX_SRCS[@]}"; do
    base="$(basename "${src%.*}")"
    obj="$EXPLOIT_OBJ/$base.o"
    "$CLANG" "${TIX_FLAGS[@]}" -c "$src" -o "$obj"
    TIX_OBJS+=( "$obj" )
done
# util.m keeps a separate object name because util.c already produces util.o.
"$CLANG" "${TIX_FLAGS[@]}" -c "$TIX/libjailbreak/util.m" -o "$EXPLOIT_OBJ/util_m.o"
TIX_OBJS+=( "$EXPLOIT_OBJ/util_m.o" )

echo "linking lantern-takeover..."
TAKEOVER_LOG="$BUILD/link-takeover.log"
if ! "$LLD" -arch arm64 -platform_version ios 16.0.0 16.0 \
    -syslibroot "$SDK" -adhoc_codesign -o "$EXPLOIT_ROOT/lantern-takeover.unsigned" \
    "${TIX_OBJS[@]}" \
    -L "$TIX/External/lib" -lxpf -lgrabkernel2 -lpartial \
    -framework Foundation -framework CoreFoundation -framework Security \
    -framework UIKit -framework IOSurface -framework CoreGraphics -framework IOKit \
    -larchive -lcompression -lz -lobjc -lSystem >"$TAKEOVER_LOG" 2>&1; then
    cat "$TAKEOVER_LOG" >&2
    echo "error: linking lantern-takeover failed" >&2
    exit 1
fi
grep -v "does not support linking for platform iOS" "$TAKEOVER_LOG" >&2 || true

echo "signing helpers ad-hoc with their entitlements..."
"$BUILD/host_sign" "$BUILD/lantern-coretrust.unsigned" "$BUILD/lantern-coretrust" \
    "$ROOT/Helpers/entitlements/lantern-coretrust.plist"
"$BUILD/host_sign" "$BUILD/lantern-helper.unsigned" "$BUILD/lantern-helper" \
    "$ROOT/Helpers/entitlements/lantern-helper.plist"
"$BUILD/host_sign" "$EXPLOIT_ROOT/lantern-takeover.unsigned" "$EXPLOIT_ROOT/lantern-takeover" \
    "$ROOT/Helpers/entitlements/lantern-takeover.plist"
rm -f "$BUILD/lantern-coretrust.unsigned" "$BUILD/lantern-helper.unsigned" "$EXPLOIT_ROOT/lantern-takeover.unsigned"

echo "built helpers:"
ls -l "$BUILD/lantern-coretrust" "$BUILD/lantern-helper" "$EXPLOIT_ROOT/lantern-takeover"
file "$BUILD/lantern-coretrust" "$BUILD/lantern-helper" "$EXPLOIT_ROOT/lantern-takeover" || true
echo "lantern-takeover output: $EXPLOIT_ROOT/lantern-takeover"
