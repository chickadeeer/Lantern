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
  - `lantern-takeover` (stage 1, new): `version`, `takeover`, `restore`.
    Runs the kernel step ported from TrollInstallerX (kfd indirect flow,
    arm64e iOS 16.5.1 - 16.6.1), downloads the kernelcache into
    `Documents/State/kernelcache`, backs up the target bundle to
    `Documents/State/TipsBackup/<bundle>-<stamp>/Tips.app`, merges the helper
    UI keys into the target `Info.plist`, replaces the target executable with
    the Lantern Helper executable, copies `lantern-helper`,
    `lantern-coretrust`, `lantern-takeover` and `libxpf.dylib` into the target
    bundle, writes `.LanternTips`, and restores the backup on `restore`. Root
    access ends when the command exits; no uid change, no general jailbreak.
    Arm64 Mach-O, 255,764 B, links `@loader_path/libxpf.dylib`.
  - All three are arm64 Mach-O executables for iOS 16+, each signed ad-hoc at
    build time with its own entitlements plist in `Helpers/entitlements/`
    (`lantern-takeover.plist` is empty).
  - Stage 1 sources ported from TrollInstallerX (MIT, commit `863f3b7`) live
    in `Helpers/exploit/tix/` with `LICENSE.md` and `PROVENANCE.md`;
    `THIRD_PARTY_NOTICES.md` has the full notices.
  - CoreTrust template is extracted on the device from an Apple-signed binary
    (Tips first), cached as `Documents/State/appstore-template.bin` (`LNTT`
    format), and reused. No template bytes are shipped in the repo.
  - Ad-hoc path registers apps as `System`, or `User` when AppSync is present.
  - The generated signing identity lives only in gitignored
    `Helpers/build/generated/lantern_identity.h`.
- **Lantern app** (`Sources/Lantern`): tabs Apps, Repos, Queue, Swaps, Logs,
  plus an About sheet that credits TrollInstallerX and kfd. Installs and swaps
  call the bundled helper; every attempt gets its own JSON-lines log. Swaps
  show detected targets from the helper (Tips default selection), keep
  backups, and have restore plus clean uninstall.
- **Lantern Helper app** (`LanternHelper/`): two-stage flow in the UI.
  - Stage 1 section: "Back up Tips and take over Tips" (confirmation dialog,
    runs `TipsTakeoverEngine`/`lantern-takeover`, shows steps), backup path,
    and "Restore original Tips from backup". Shows when the app is running as
    Tips.
  - Stage 2 section: installs the verified `Lantern.ipa`
    (`com.lantern.installer`) through `InstallerEngine` with CoreTrust first
    and ad-hoc fallback per app, after writing `Documents/State/bootstrap.done`;
    Lantern is not re-signed after install.
  - About and credits section (TrollInstallerX, kfd, notices pointer).
  - Existing flows kept: releases from `chickadeeer/LanternIPAs`, SHA-256
    verification, inspection, target picker (Tips default, Victim
    highlighted), backup/replace/restore, log export, direct URL fallback.
- **Landing engine** (`Sources/LanternCore/TipsTakeover.swift`,
  `Credits.swift`, `LogStore.startCustomAttempt`): `TipsTakeoverRecord`
  (`Documents/State/tips-takeover.json`), `TipsTakeoverClient` for
  `lantern-takeover`, `TipsTakeoverEngine` with JSONL attempt logs, step
  parsing from stderr, outcome, panic scan and record removal on restore.
- **Docs**: new `README.md`, `THIRD_PARTY_NOTICES.md`,
  `Helpers/exploit/tix/PROVENANCE.md`, updated `docs/DECISIONS.md`,
  `docs/HELPER_CONTRACT.md` (lantern-takeover section) and this file.
- **IPAs** (built with `bash scripts/build-all.sh` in WSL cache):
  - `Lantern.ipa` — 909,260 bytes, SHA-256
    `46799a19bf925b7d4333908687e0bc77c5443b4c7e516cf25c1becc0346ee0b0`.
  - `LanternHelper.ipa` — 946,364 bytes, SHA-256
    `24cb928dcf3319f306eea79df0974bf24e0a7f7c9904bd88f7df2bad11e158cb`.
  - Both IPAs are unsigned. Both contain `Payload/<App>.app/lantern-helper` and
    `lantern-coretrust`; `LanternHelper.ipa` also contains `lantern-takeover`
    (255,764 B) and `libxpf.dylib` (372,096 B).
  - Copies of both IPAs, `.sha256` files and `lantern-manifest.json` are in
    `C:\Users\Chickadee\Downloads\LanternIPAs` and are part of this scope's
    push (release `v1.1.0`).

### Passes

- Root package: `swift test --scratch-path /tmp/lantern-main` → **78 tests,
  0 failures** (includes helper fallback, ad-hoc entitlement stripping, swap
  logging, restore, uninstall, installer first-install ad-hoc, helper
  installer tests, and the new `TipsTakeoverTests`: command args, takeover
  JSON/stderr parsing, exit-code mapping, record save/remove, engine logging,
  optional stage 1 helper install).
- Lantern Helper package: `swift test --scratch-path /tmp/lantern-helper-tests`
  → **4 tests, 0 failures**.
- `bash scripts/build-helpers.sh` → exit 0; all three binaries report as arm64
  Mach-O executables and are ad-hoc signed with their entitlement slots.
- `bash scripts/build-all.sh` → exit 0; both IPAs built in
  `~/.cache/lantern-build/Lantern` (staging moved off `/mnt/c` because Windows
  Defender deletes kfd objects and `lantern-takeover` there), helper presence
  checked (takeover + libxpf in Lantern Helper only), checksums and manifest
  generated. Fixed during integration: staging folder must be named `Lantern`
  for the helper package's package identity, and must include `Tests/` and
  `LanternHelper/Tests/`.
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

### Stage 1 / stage 2: unverified and blocked

- **No device test of stage 1 or stage 2.** Per the scope, the current
  jailbroken phone is not touched. Testing waits for the user's approval of
  the restore and the test plan on a stock, empty phone.
- `lantern-takeover` is arm64 only (TrollInstallerX builds arm64e for arm64e
  devices); the target iPhone SE 2 is arm64e, so an arm64e slice may be needed
  before device testing. It has not been run on any device.
- Stage 1 relies on a normal-signed helper (privileged entitlements stripped)
  running the kfd kernel step to write into Tips. The device check in
  `lantern-takeover` requires arm64e and iOS 16.5.1 - 16.6.1; iOS 16.6.1 is in
  range but unverified.
- Stage 2 depends on the Tips-occupying helper being able to register and
  install apps (see the open question in `AGENTS.md`). Unverified.
- Backup/restore of the real Tips bundle, kernelcache download, Info.plist
  merge and the `.LanternTips` marker are implemented but have never run on
  iOS.

### Needs the user

1. **Approve restore + test plan and provide a stock, empty phone** (test
   order: install Lantern Helper with a normal signer → stage 1 + confirm Tips
   is the helper and restore works → stage 2 install Lantern → Victim
   swap/restore → then Tips with Lantern).
2. **App icon:** still needed; no icon is generated.
3. **Helper entitlements review:** the helper binaries carry privileged
   entitlements (listed in `docs/DECISIONS.md`) because they perform container
   and LaunchServices operations. The main apps request none. A normal signer
   strips them; stage 1 compensates with the kernel step and stage 2 relies on
   the Tips slot. Needs device confirmation.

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
- **2026-12-23 — `chickadeeer/Lantern`**
  - Push: `main` at commit `f4fc9bf` (full: `f4fc9bfe6d422b9657b916e766dd510fa0258502`),
    message "Add two-stage Tips takeover with TrollInstallerX kernel step and
    credits".
  - What changed: stage 1 kernel step ported from TrollInstallerX (MIT, commit
    `863f3b7`) under `Helpers/exploit/tix/` with `LICENSE.md` and
    `PROVENANCE.md`; new `Helpers/src/lantern-takeover.m` and empty
    `Helpers/entitlements/lantern-takeover.plist`; `scripts/build-helpers.sh`
    and `scripts/build-all.sh` (WSL cache staging, stage 1 resources in
    Lantern Helper); `Sources/LanternCore/{TipsTakeover.swift,Credits.swift}`
    and `LogStore.startCustomAttempt`; `HelperProtocol` takeover/restore
    commands and optional stage 1 helper install; Lantern Helper stage 1/2 UI
    and About; Lantern `AboutView`; `Tests/LanternCoreTests/TipsTakeoverTests.swift`;
    `THIRD_PARTY_NOTICES.md`, `README.md`, updated docs and `AGENTS.md` scope
    text.
  - Checked before committing: no build outputs, no own binaries, no IPA, no
    generated identity header, no signing material and no `.xip`. The only
    binary files committed are the unmodified prebuilt third-party libraries
    vendored from TrollInstallerX (`libxpf.dylib`, `libgrabkernel2.a`,
    `libpartial.a`) needed to build `lantern-takeover`.
  - What was released: none (source push only).
- **2026-12-23 — `chickadeeer/LanternIPAs`**
  - Push: `main` at commit `050148f` (full: `050148f31545c17ce4c172a93d532b72cf4bd5bd`),
    message "Release Lantern 1.1.0 and Lantern Helper 1.1.0 IPAs".
  - What changed: rebuilt `Lantern.ipa` (909,260 B, SHA-256
    `46799a19bf925b7d4333908687e0bc77c5443b4c7e516cf25c1becc0346ee0b0`) and
    `LanternHelper.ipa` (946,364 B, SHA-256
    `24cb928dcf3319f306eea79df0974bf24e0a7f7c9904bd88f7df2bad11e158cb`, now
    with `lantern-takeover` and `libxpf.dylib`), plus `.sha256` files and
    `lantern-manifest.json`.
  - What was released: GitHub release `v1.1.0` ("Lantern 1.1.0", marked
    latest) at https://github.com/chickadeeer/LanternIPAs/releases/tag/v1.1.0
    with all five assets. Release notes state that stage 1/2 are not device
    tested, that tests wait for a stock empty phone after approval, and credit
    TrollInstallerX (MIT) and kfd.
- **2026-12-23 — `chickadeeer/Lantern` (log update)**
  - This file is updated in a follow-up commit that records the pushes above.
    See the repo history for its hash.

## Earlier status (first scaffold)

- Core modules and SwiftUI tabs built; 39 Linux tests passed; unsigned
  `Lantern.ipa` built. Helpers were then looked up at fixed `/var/jb` paths and
  were not bundled. Superseded by the work above.
