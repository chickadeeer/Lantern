# Lantern decisions and open questions

Source of truth for design rules is `AGENTS.md`. This file records choices made
while building, and questions that still need the user's answer.

## Decisions

### Core and build layout

- **Build layout**: SwiftPM package with app product `Lantern` (SwiftUI, iOS
  16+) and library product `LanternCore` for logic tested off-device.
  `CLanternZ` wraps zlib for raw inflate/deflate; `CLanternSign` is the signing
  core. `LanternHelper/` is a second xtool SwiftPM package that depends on
  `LanternCore` from the parent folder. Both `xtool.yml` files set `product:`.
- **SHA-256** is implemented in pure Swift in `LanternCore` so it works on
  Linux tests and on device without extra dependencies.
- **Logs**: each install, swap, restore, or uninstall attempt writes one JSONL
  file. Events are `attempt_started`, `environment`, `path_chosen`, `step`,
  `entitlements`, `crash_report`, `outcome`. One attempt never writes into
  another attempt's file. Logs are capped, rotated and exportable as one file.
- **No icon is generated.** The app builds without an icon until the user
  supplies the 16-bit lantern artwork.
- **No dry run, no safe mode, no jailbreak launcher.** Only the CoreTrust
  signing path and the ad-hoc jailbreak registration path are implemented.

### Entitlements

- **Main apps** (`Lantern`, `Lantern Helper`) request no special entitlements.
- **Helper binaries** carry privileged entitlements because they are the
  specific executables that need them (app container management, app bundle
  storage access, LaunchServices registration, uninstall). They are signed
  ad-hoc at build time with their own plists:
  - `Helpers/entitlements/lantern-helper.plist`: `platform-application`,
    `com.apple.private.security.container-required=false`,
    `com.apple.private.security.no-sandbox`,
    `com.apple.private.security.container-manager`,
    `com.apple.private.MobileContainerManager.allowed`,
    `com.apple.private.coreservices.canmaplsdatabase`,
    `com.apple.lsapplicationworkspace.rebuildappdatabases`,
    `com.apple.private.security.storage.AppBundles`,
    `com.apple.private.security.storage.MobileDocuments`,
    `com.apple.private.security.storage-exempt.heritable`,
    MobileInstallation SPI keys and `com.apple.private.uninstall.deletion`,
    `com.apple.multitasking.termination`, `com.apple.runningboard.process-state`.
  - `Helpers/entitlements/lantern-coretrust.plist`: the subset needed for
    reading Apple binaries and writing signed binaries.
- **Installed apps**: requested entitlements come from the IPA. CoreTrust keeps
  the requested set; ad-hoc strips `no-sandbox`, `platform-application` and
  other risky/TrollStore-only keys (`Entitlements.trollStoreOnlyKeys` +
  `additionalRiskyKeys`). The helper adds
  `com.apple.private.security.container-required = <bundleID>` when absent
  (CoreTrust reference behaviour) and `jb.pmap_cs.custom_trust =
  PMAP_CS_APP_STORE` for ad-hoc signing (Dopamine custom trust).

### CoreTrust and ad-hoc helpers

- **Own code only.** TrollStore and SideStore sources were read read-only to
  understand the mechanisms and the helper CLI shape. No snippets were copied;
  the signing core, CMS/DER code, Mach-O signer, helper commands and Swift
  integration are written for Lantern. SideStore is AGPL-3.0 and none of its
  code is used.
- **Toolchain**: helper binaries are built with the Swift toolchain clang and
  `ld64.lld` 21.1.6 (SwiftPM iOS cross-build did not work). They are linked as
  arm64 Mach-O iOS 16 executables with Foundation/CoreFoundation/Security, then
  ad-hoc signed by Lantern's own C signer (`scripts/host_sign.c`) with the
  entitlement plists.
- **CoreTrust mechanism**: the helper extracts a template from an on-device
  Apple-signed binary (Tips first, then other candidates): the primary App
  Store SHA-1 CodeDirectory and Apple CMS. The template is cached in
  `Documents/State/appstore-template.bin` (`LNTT` magic, version 1, CD blob,
  CMS DER) and reused. Lantern generates its own RSA-2048 self-signed identity
  at build time (critical Apple-style OIDs, stored only in gitignored
  `Helpers/build/generated/lantern_identity.h`), adds a second CMS signer with
  the CoreTrust cdhashes attributes, and writes the real SHA-256 CodeDirectory
  in slot `0x1000` with the template kept in slot 0. No template bytes are
  committed.
- **Fallback contract**: helper exits `10` when no CoreTrust template is
  available and `20` when signing fails. The Swift layers try CoreTrust first
  and retry the same app ad-hoc on `10`/`20`. Other operation failures (`30`)
  do not fall back. When no helper binary is present, the call fails cleanly
  with a logged error.
- **Ad-hoc path**: signs with the shared signer in ad-hoc mode, creates a
  bundle container under `/var/containers/Bundle/Application/<uuid>/` or via
  MobileContainerManager, writes a `_Lantern` marker in the container, and
  registers with LaunchServices as `System` (or `User` when AppSync's
  FrontBoard dylib is present).
- **First install** stays ad-hoc, because CoreTrust needs an installed app to
  extract a template. After the marker `Documents/State/bootstrap.done` exists,
  CoreTrust is first. This is unchanged from the design rules.
- **Swap last**: every replacement checksum-hashes the IPA once, inspects the
  IPA and entitlements, unpacks into staging, validates the bundle, then asks
  the helper to sign, back up the original target into
  `Documents/State/SwapBackups/<bundleID>-<UTCstamp>/<Name>.app`, replace the
  target contents, and register it. The helper restores the backup
  automatically if the copy or registration fails. Restore and clean uninstall
  go through the helper too.
- **Bundling**: both helper binaries are copied into each app bundle as top
  level resources (`Resources/lantern-helper`, `Resources/lantern-coretrust`
  in `xtool.yml`, generated by `scripts/build-all.sh` from `Helpers/build`).
  At app start the app copies them to `Documents/State/Helpers` and sets mode
  `0755`.
- **Lantern Helper**: a separate small app (`com.lantern.helper`). It fetches
  the latest release of `chickadeeer/LanternIPAs` via `ReleaseClient`, shows
  `.ipa` assets, requires a SHA-256 from `<asset>.sha256` or
  `lantern-manifest.json`, verifies it before inspection, shows requested
  entitlements and risky keys, lets the user pick the target with Tips
  (`com.apple.tips`) as default and the Victim app highlighted, asks for
  confirmation, runs the same `SwapEngine` (CoreTrust first, ad-hoc fallback),
  and offers restore and log export. If the repo has no release, a direct
  `https://` URL + SHA-256 fallback is shown. The release manifest used by the
  build script is `lantern-manifest.json` with `"version": 1` and an `apps`
  array (`name`, `asset`, `sha256`, `bundleID`, optional `targetBundleID`).

## Build notes (WSL)

- `xtool dev build -c release --ipa` packages with the system `zip` tool, which
  is not installed. A user-level `zip` shim (Python zipfile) lives at
  `~/.local/bin/zip`; xtool finds it through `~/.lantern-env.sh`.
- `swift test` on Linux needed a user-level `libncurses.so.6` symlink inside the
  Swift 6.4.1 toolchain lib folder.
- Since the root package has two library products, `xtool.yml` must set
  `product: Lantern`; `LanternHelper/xtool.yml` sets `product: LanternHelper`.
- `xtool.yml` `resources:` copies top-level files into the `.app` root; zip
  entries keep mode `0777`/executable bits.
- Built IPAs are unsigned by default. Add `--sign` only when installing to a
  registered device.

## Current status

- Root package: 69 Linux tests pass (`swift test`).
- Helper package: 4 Linux tests pass.
- Both helpers build and are bundled in both IPAs. `bash scripts/build-all.sh`
  builds helpers, both IPAs, checks helper presence, and copies outputs plus
  checksums and manifest to `LanternIPAs`.
- No on-device run yet: no USB device is visible to WSL (`xtool devices` waits).
  Helper runtime behavior (MCM/LS registration, CoreTrust template extraction,
  CoreTrust multiple-signer validation, ad-hoc custom trust, swaps, restores,
  uninstalls) is implemented but unverified on iOS 16.6.1.
- Both repos are pushed (`chickadeeer/Lantern` `main`, `chickadeeer/LanternIPAs` `main`) and release `v1.0.0` is published in `LanternIPAs`. Git identity is set locally to `chickadeeer` and the GitHub no-reply address `223742328+chickadeeer@users.noreply.github.com`. Duplicate build outputs were removed from the project root, `xtool/` and `LanternHelper/xtool/` before the first commit; only the copies in `LanternIPAs` remain. See `docs/PROGRESS.md` for the push log.

## Open questions

- Where should the CoreTrust helper binary come from? **Resolved by design**:
  Lantern builds its own helper and bundles it; the device supplies the Apple
  template at runtime. On-device verification is still needed.
- Which repo URLs should ship as built-in defaults? Currently only user-added
  repos are supported.
- Does the user want `.ipa` files opened from Files to import into Lantern?
- Should the helper spawn itself under a root persona with
  `com.apple.private.persona-mgmt` in the main app's entitlements? This is not
  implemented; the helper runs as the app's user (`mobile`) and performs
  operations through MobileContainerManager/LaunchServices, matching the
  rootless approach. Needs a device test before deciding.
- If on-device CoreTrust or ad-hoc signing rejects helper-specific
  entitlements, should helper binaries be signed in the app's install path
  (they are re-signed when the app bundle is signed, because the signer signs
  every Mach-O in the bundle) or split into a separate privileged helper
  install? Needs a device test.
