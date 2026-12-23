#!/usr/bin/env bash
# Builds the bundled helpers, then both IPAs (Lantern and Lantern Helper).
# The xtool build is staged in the WSL filesystem because Windows Defender
# quarantines the stage 1 exploit binary (lantern-takeover) when it is written
# under /mnt/c. Only the finished IPAs, checksums and manifest are written to
# the LanternIPAs checkout. This script never commits or pushes.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.local/bin:$PATH"

BUILD_ROOT="${LANTERN_BUILD_ROOT:-$HOME/.cache/lantern-build}"
EXPLOIT_ROOT="${LANTERN_EXPLOIT_BUILD:-$HOME/.cache/lantern-exploit-build}"
# The folder name must match the parent package identity ("Lantern") that
# LanternHelper/Package.swift depends on.
STAGE="$BUILD_ROOT/Lantern"
IPAS_DIR="${LANTERN_IPAS_DIR:-$ROOT/../LanternIPAs}"
mkdir -p "$BUILD_ROOT"

echo "== 1/6 Build helper binaries =="
bash scripts/build-helpers.sh

echo "== 2/6 Stage the xtool project in the WSL filesystem =="
mkdir -p "$STAGE/Resources" "$STAGE/LanternHelper/Resources"
rm -rf "$STAGE/Sources" "$STAGE/Tests" "$STAGE/LanternHelper/Sources" "$STAGE/LanternHelper/Tests"
cp "$ROOT/Package.swift" "$ROOT/xtool.yml" "$STAGE/"
cp -r "$ROOT/Sources" "$STAGE/Sources"
# SwiftPM expects the declared test target paths to exist even for app builds.
cp -r "$ROOT/Tests" "$STAGE/Tests"
cp "$ROOT/LanternHelper/Package.swift" "$ROOT/LanternHelper/xtool.yml" "$STAGE/LanternHelper/"
cp -r "$ROOT/LanternHelper/Sources" "$STAGE/LanternHelper/Sources"
cp -r "$ROOT/LanternHelper/Tests" "$STAGE/LanternHelper/Tests"

for name in lantern-helper lantern-coretrust; do
    cp "$ROOT/Helpers/build/$name" "$STAGE/Resources/$name"
    chmod 0755 "$STAGE/Resources/$name"
done
# Stage 1 (Tips takeover) lives only in Lantern Helper, together with the
# ported TrollInstallerX xpf library it loads from its own folder.
rm -f "$STAGE/Resources/lantern-takeover" "$STAGE/Resources/libxpf.dylib"
for name in lantern-helper lantern-coretrust; do
    cp "$ROOT/Helpers/build/$name" "$STAGE/LanternHelper/Resources/$name"
    chmod 0755 "$STAGE/LanternHelper/Resources/$name"
done
cp "$EXPLOIT_ROOT/lantern-takeover" "$STAGE/LanternHelper/Resources/lantern-takeover"
chmod 0755 "$STAGE/LanternHelper/Resources/lantern-takeover"
cp "$ROOT/Helpers/exploit/tix/External/lib/libxpf.dylib" "$STAGE/LanternHelper/Resources/libxpf.dylib"
chmod 0755 "$STAGE/LanternHelper/Resources/libxpf.dylib"

echo "== 3/6 Build Lantern.ipa =="
rm -f "$STAGE/xtool/Lantern.ipa"
(cd "$STAGE" && xtool dev build -c release --ipa)
test -f "$STAGE/xtool/Lantern.ipa"

echo "== 4/6 Build LanternHelper.ipa =="
rm -f "$STAGE/LanternHelper/xtool/LanternHelper.ipa"
(cd "$STAGE/LanternHelper" && xtool dev build -c release --ipa)
test -f "$STAGE/LanternHelper/xtool/LanternHelper.ipa"

echo "== 5/6 Check IPA contents =="
for ipa in "$STAGE/xtool/Lantern.ipa" "$STAGE/LanternHelper/xtool/LanternHelper.ipa"; do
    echo "-- $(basename "$ipa")"
    unzip -l "$ipa" | grep -E "Payload/[^/]+\.app/(lantern-helper|lantern-coretrust|Info\.plist)$" || {
        echo "ERROR: $ipa is missing bundled helpers" >&2
        exit 1
    }
done
unzip -l "$STAGE/LanternHelper/xtool/LanternHelper.ipa" | grep -E "Payload/[^/]+\.app/(lantern-takeover|libxpf\.dylib)$" || {
    echo "ERROR: LanternHelper.ipa is missing the stage 1 takeover files" >&2
    exit 1
}
# Stage 1 must carry both arm64 and arm64e slices: the target iPhone SE 2 is
# arm64e and the ported code has __arm64e__ paths.
TAKEOVER_INFO="$(unzip -p "$STAGE/LanternHelper/xtool/LanternHelper.ipa" Payload/LanternHelper.app/lantern-takeover | file -)"
echo "$TAKEOVER_INFO"
for arch in arm64 arm64e; do
    echo "$TAKEOVER_INFO" | grep -q "$arch" || {
        echo "ERROR: lantern-takeover in LanternHelper.ipa has no $arch slice" >&2
        exit 1
    }
done

echo "== 6/6 Checksums, manifest, copy to LanternIPAs =="
mkdir -p "$IPAS_DIR"
cp "$STAGE/xtool/Lantern.ipa" "$IPAS_DIR/Lantern.ipa"
cp "$STAGE/LanternHelper/xtool/LanternHelper.ipa" "$IPAS_DIR/LanternHelper.ipa"
LANTERN_SHA="$(sha256sum "$IPAS_DIR/Lantern.ipa" | awk '{print $1}')"
HELPER_SHA="$(sha256sum "$IPAS_DIR/LanternHelper.ipa" | awk '{print $1}')"
printf '%s  %s\n' "$LANTERN_SHA" "Lantern.ipa" > "$IPAS_DIR/Lantern.ipa.sha256"
printf '%s  %s\n' "$HELPER_SHA" "LanternHelper.ipa" > "$IPAS_DIR/LanternHelper.ipa.sha256"
cat > "$IPAS_DIR/lantern-manifest.json" <<EOF
{
  "version": 1,
  "apps": [
    {
      "name": "Lantern",
      "asset": "Lantern.ipa",
      "sha256": "$LANTERN_SHA",
      "bundleID": "com.lantern.installer"
    },
    {
      "name": "Lantern Helper",
      "asset": "LanternHelper.ipa",
      "sha256": "$HELPER_SHA",
      "bundleID": "com.lantern.helper",
      "targetBundleID": "com.apple.tips"
    }
  ]
}
EOF

echo "Done."
echo "Lantern.ipa        $LANTERN_SHA"
echo "LanternHelper.ipa  $HELPER_SHA"
echo "Outputs in $IPAS_DIR (not committed, not pushed)"
