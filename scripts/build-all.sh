#!/usr/bin/env bash
# Builds the bundled helpers, then both IPAs (Lantern and Lantern Helper).
# Copies the signed helper binaries into each app bundle as resources, runs
# xtool, checks the IPA contents, and copies outputs + checksums into the
# LanternIPAs checkout when it exists. It never commits or pushes.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.local/bin:$PATH"

echo "== 1/6 Build helper binaries =="
bash scripts/build-helpers.sh

echo "== 2/6 Copy helpers into app resources =="
mkdir -p Resources LanternHelper/Resources
for name in lantern-helper lantern-coretrust; do
    cp "Helpers/build/$name" "Resources/$name"
    cp "Helpers/build/$name" "LanternHelper/Resources/$name"
    chmod 0755 "Resources/$name" "LanternHelper/Resources/$name"
done

echo "== 3/6 Build Lantern.ipa =="
rm -f xtool/Lantern.ipa
xtool dev build -c release --ipa
test -f xtool/Lantern.ipa
cp xtool/Lantern.ipa Lantern.ipa

echo "== 4/6 Build LanternHelper.ipa =="
rm -f LanternHelper/xtool/LanternHelper.ipa
(cd LanternHelper && xtool dev build -c release --ipa)
test -f LanternHelper/xtool/LanternHelper.ipa
cp LanternHelper/xtool/LanternHelper.ipa LanternHelper.ipa

echo "== 5/6 Check IPA contents =="
for ipa in Lantern.ipa LanternHelper.ipa; do
    echo "-- $ipa"
    unzip -l "$ipa" | grep -E "Payload/[^/]+\.app/(lantern-helper|lantern-coretrust|Info.plist)$" || {
        echo "ERROR: $ipa is missing bundled helpers" >&2
        exit 1
    }
done

echo "== 6/6 Checksums, manifest, copy to LanternIPAs =="
LANTERN_SHA="$(sha256sum Lantern.ipa | awk '{print $1}')"
HELPER_SHA="$(sha256sum LanternHelper.ipa | awk '{print $1}')"
printf '%s  %s\n' "$LANTERN_SHA" "Lantern.ipa" > Lantern.ipa.sha256
printf '%s  %s\n' "$HELPER_SHA" "LanternHelper.ipa" > LanternHelper.ipa.sha256
cat > lantern-manifest.json <<EOF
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

IPAS_DIR="${LANTERN_IPAS_DIR:-$ROOT/../LanternIPAs}"
if [ -d "$IPAS_DIR" ]; then
    cp Lantern.ipa LanternHelper.ipa Lantern.ipa.sha256 LanternHelper.ipa.sha256 lantern-manifest.json "$IPAS_DIR/"
    echo "Copied IPAs and checksums to $IPAS_DIR (not committed, not pushed)"
else
    echo "LanternIPAs folder not found at $IPAS_DIR; outputs stay in $ROOT"
fi

echo "Done."
echo "Lantern.ipa        $LANTERN_SHA"
echo "LanternHelper.ipa  $HELPER_SHA"
