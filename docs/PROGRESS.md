# Lantern progress

Running log of what is built, what passes, what fails, and what needs the user.

## Current status (2026-12-23)

### Built

- **Lantern core** (`Sources/LanternCore`): SHA-256 (pure Swift), ZIP reader and
  writer, Mach-O parser, IPA inspector, entitlements handling and plist
  output, provisioning profile parser, JSONL attempt logs with rotation and
  one-file export, panic report scanner, repo browser, install queue and
  snapshots, JSON state store, GitHub release client with SHA-256 verification,
  helper protocol and `HelperClient`, `SwapEngine` (replace, restore, clean
  uninstall), and `InstallerEngine` wired to the bundled helper.
- **Signing core** (`Sources/CLanternSign`): own C code for SHA-1/SHA-256,
  base64, big-integer RSA PKCS#1 v1.5 SHA-256 signing, DER/CMS construction,
  CodeDirectory/superblob generation and Mach-O signing. Supports ad-hoc
  signing and the CoreTrust multiple-signer layout. No code copied from
  TrollStore or SideStore.
- **Bundled helpers** (`Helpers/src`, `scripts/build-helpers.sh`):
  - `lantern-helper`: `list-apps`, `sign`, `install`, `swap`, `restore`,
    `uninstall`, `version`.
  - `lantern-coretrust`: standalone signing CLI (`version`, `sign`).
  - Both are arm64 Mach-O executables for iOS 16+, each signed ad-hoc at
    build time with its own entitlements plist in `Helpers/entitlements/`.
  - CoreTrust template is extracted on the device from an Apple-signed binary
    (Tips first), cached as `Documents/State/appstore-template.bin` (`LNTT`
    format), and reused. No template bytes are shipped in the repo.
  - Ad-hoc path registers apps as `System`, or `User` when AppSync is present.
  - The generated signing identity lives only in gitignored
    `Helpers/build/generated/lantern_identity.h`.
- **Lantern app** (`Sources/Lantern`): tabs Apps, Repos, Queue, Swaps, Logs.
  Installs and swaps now call the bundled helper; every attempt gets its own
  JSON-lines log. Swaps show detected targets from the helper (Tips default
  selection), keep backups, and have restore plus clean uninstall.
- **Lantern Helper app** (`LanternHelper/`): fetches the latest release from
  `chickadeeer/LanternIPAs`, picks an `.ipa` asset, verifies SHA-256 from the
  `.sha256` asset or `lantern-manifest.json` (fail closed when no hash),
  inspects and shows entitlements (marking risky keys), lets the user pick a
  target (Tips default; Victim test app highlighted; custom bundle ID
  allowed), asks for confirmation, backs up the target and replaces it
  (CoreTrust first, ad-hoc fallback), and offers restore plus log export. A
  direct `https://` URL + SHA-256 fallback is included for when the repo has
  no release yet.
- **IPAs** (built with `bash scripts/build-all.sh`):
  - `Lantern.ipa` — 849,957 bytes, SHA-256
    `9411f31b4694d386978bb8edcfbc1e584252034d9c165af50e76ae1b1450f513`.
  - `LanternHelper.ipa` — 692,036 bytes, SHA-256
    `fcb51b4815891147200a839bbf940bb28b772b7f3731646ca2eb7269e11ab805`.
  - Both IPAs are unsigned. Both contain `Payload/<App>.app/lantern-helper` and
    `lantern-coretrust` with executable permissions, plus `Info.plist`.
  - Copies of both IPAs, `.sha256` files and `lantern-manifest.json` are in
    `C:\Users\Chickadee\Downloads\LanternIPAs`, committed, pushed and
    published as release `v1.0.0`.

### Passes

- Root package: `swift test --scratch-path /tmp/lantern-main` → **69 tests,
  0 failures** (includes helper fallback, ad-hoc entitlement stripping, swap
  logging, restore, uninstall, installer first-install ad-hoc, helper
  installer tests).
- Lantern Helper package: `swift test --scratch-path /tmp/lantern-helper-tests`
  → **4 tests, 0 failures**.
- `bash scripts/build-helpers.sh` → exit 0; both helpers report as arm64 Mach-O
  executables and are ad-hoc signed with their entitlement slots.
- `bash scripts/build-all.sh` → exit 0; both IPAs written, helper presence in
  both IPAs checked, checksums and manifest generated.
- Fixed during integration: `InstallerEngine.validateBundle` appended the
  IPA-relative main executable path to the bundle path twice. It now resolves
  the executable inside the extracted bundle.

### Not verified / fails

- **No on-device test yet.** `xtool devices` waits with "Waiting for devices
  to be connected…" and no USB device is visible. Therefore none of these have
  run on iOS 16.6.1: helper execution as mobile user, MCM container creation,
  LaunchServices registration, ad-hoc custom-trust entitlement, CoreTrust
  template extraction from Tips, CoreTrust multiple-signer install/swap,
  Victim test, Tips replacement, restore, clean uninstall.
- Both IPAs are unsigned; installing Lantern itself on the phone still needs a
  signing path (for example `xtool dev build --sign` with the user's Apple ID /
  registered device, or a TrollStore-style install).
- `chickadeeer/LanternIPAs` has no release yet. The Helper's release screen
  will show an error until the user publishes one; the direct URL + SHA-256
  fallback works in the meantime.
- Both repos are pushed and release `v1.0.0` is published. See the push and
  release log below.

### Needs the user

1. **Device test:** connect the iPhone SE 2 (iOS 16.6.1, rootless) and install
   the IPAs. Test order: install Lantern (first install is ad-hoc), check
   `list-apps`/Victim, swap Victim with Lantern Helper, verify Victim opens,
   then test Tips. Check log export if anything fails.
2. **App icon:** still needed; no icon is generated.
3. **Helper entitlements review:** the helper binaries carry privileged
   entitlements (listed in `docs/DECISIONS.md`) because they perform container
   and LaunchServices operations. The main apps request none. If the phone's
   jailbreak/install path does not accept these for helpers, we need to adjust
   the helper signing or spawn approach.

## Push and release log

Git identity is set locally in both repos to `chickadeeer` and
`223742328+chickadeeer@users.noreply.github.com` (GitHub no-reply address;
the user approved the name `chickadeeer`).

- **2026-12-23 — `chickadeeer/LanternIPAs`**
  - Push: `main` at commit `8b5ba47` (full: `8b5ba470f96dbe395abaa673297235463fc71e97`),
    message "Release Lantern 1.0.0 and Lantern Helper 1.0.0 IPAs".
  - What changed: first commit on `main`. Added `Lantern.ipa`,
    `LanternHelper.ipa`, their `.sha256` files and `lantern-manifest.json`.
  - What was released: GitHub release `v1.0.0` ("Lantern 1.0.0", marked
    latest) at https://github.com/chickadeeer/LanternIPAs/releases/tag/v1.0.0
    with assets `Lantern.ipa` (849,957 B), `LanternHelper.ipa` (692,036 B),
    `Lantern.ipa.sha256`, `LanternHelper.ipa.sha256` and
    `lantern-manifest.json`. Both IPAs remain unsigned.
- **2026-12-23 — `chickadeeer/Lantern`**
  - Push: `main` at commit `33b5092` (full: `33b50923cc6c65020a3cce2361eaf5951b12f7f8`),
    message "Build Lantern app and Lantern Helper with bundled signing helpers".
  - What changed: first commit on `main`. Added the full source: SwiftPM
    packages (`Sources/`, `Tests/`, `Package.swift`, `xtool.yml`), helper
    source and entitlement plists (`Helpers/`), the `LanternHelper/` app
    package, build scripts, `AGENTS.md`, `.gitignore` and `docs/`.
    Committed tree has no build output, no IPA, no helper binaries, no
    generated identity header and no `.xip`.
  - Before this commit, duplicate outputs were deleted from the project root
    (`Lantern.ipa`, `LanternHelper.ipa`, their `.sha256`, `lantern-manifest.json`)
    and the `xtool/` and `LanternHelper/xtool/` folders. The single current
    copies stay in `LanternIPAs` only.
  - What was released: none (source push only).
- **2026-12-23 — `chickadeeer/Lantern` (log update)**
  - This file is updated in a follow-up commit that records the pushes above.
    See the repo history for its hash.

## Earlier status (first scaffold)

- Core modules and SwiftUI tabs built; 39 Linux tests passed; unsigned
  `Lantern.ipa` built. Helpers were then looked up at fixed `/var/jb` paths and
  were not bundled. Superseded by the work above.
