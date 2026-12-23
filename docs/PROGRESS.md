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
    bundle, writes `.LanternTips` (three lines: `LANTERN_TIPS_V1`, helper
    bundle ID, backup path), logs `backup ... infoPlist=1` and a read-back
    `plist_merge` check, and restores the backup on `restore`. Root access ends
    when the command exits; no uid change, no general jailbreak.
    Universal Mach-O with arm64 and arm64e slices, 534,548 B, links
    `@loader_path/libxpf.dylib`.
  - The arm64e slice is linked with LLVM 24's `ld64.lld` (apt.llvm.org
    package extracted to `~/.local/llvm24` by `scripts/fetch-lld24.sh`), because
    the Swift toolchain's LLVM 21 `ld64.lld` cannot link arm64e authenticated
    pointer relocations. `scripts/fat_macho.py` combines the two ad-hoc signed
    slices. All exploit build outputs stay in `~/.cache/lantern-exploit-build`.
  - All three are arm64 (takeover: arm64 + arm64e) Mach-O executables for
    iOS 16+, each signed ad-hoc at build time with its own entitlements plist
    in `Helpers/entitlements/` (`lantern-takeover.plist` is empty).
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
    Tips. When running as Tips, the restore record is rebuilt from the
    `.LanternTips` marker (`TipsTakeoverRecord.fromMarker`), because Tips has
    its own data container.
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
  `docs/DEVICE_TEST_CHECKLIST.md`, `Helpers/exploit/tix/PROVENANCE.md`;
  updated `docs/DECISIONS.md`, `docs/HELPER_CONTRACT.md` (lantern-takeover
  section) and this file. README has the antivirus false-positive note.
- **IPAs** (built with `bash scripts/build-all.sh` in WSL cache; rebuilt after
  the arm64e slice and marker fallback):
  - `Lantern.ipa` — 909,804 bytes, SHA-256
    `59ad4ead30120ad83a7f9a5e966dac1d2741087e8c2ee6bbcd457be89fde8975`.
  - `LanternHelper.ipa` — 1,034,667 bytes, SHA-256
    `a7c968502521bf5c04377825c17ad29364f150457cd5503faa4c4a0f44f9e9f8`.
  - Both IPAs are unsigned. Both contain `Payload/<App>.app/lantern-helper` and
    `lantern-coretrust`; `LanternHelper.ipa` also contains universal
    `lantern-takeover` (534,548 B, arm64 + arm64e) and `libxpf.dylib`
    (372,096 B).
  - Copies of both IPAs, `.sha256` files and `lantern-manifest.json` are in
    `C:\Users\Chickadee\Downloads\LanternIPAs`. Release `v1.1.0` is marked
    **pre-release** pending the device test; its assets are updated to this
    build. No new release is published.
- **Device test checklist** (`docs/DEVICE_TEST_CHECKLIST.md`): step-by-step
  checks for install, stage 1, backup check, Info.plist merge check, restore,
  stage 2, Victim swap/restore, and Tips swap, each with the expected result
  and the confirming JSONL log line. Not run on any phone.

### Passes

- Root package: `swift test --scratch-path /tmp/lantern-main` → **79 tests,
  0 failures** (includes helper fallback, ad-hoc entitlement stripping, swap
  logging, restore, uninstall, installer first-install ad-hoc, helper
  installer tests, and `TipsTakeoverTests`: command args, takeover JSON/stderr
  parsing, exit-code mapping, record save/remove, marker record rebuild,
  engine logging, optional stage 1 helper install).
- Lantern Helper package: `swift test --scratch-path /tmp/lantern-helper-tests`
  → **4 tests, 0 failures**.
- `bash scripts/fetch-lld24.sh` → installed LLVM 24 `ld64.lld` in
  `~/.local/llvm24` (user-level, no sudo).
- `bash scripts/build-helpers.sh` → exit 0; `lantern-takeover` is a universal
  Mach-O with arm64 and arm64e slices (534,548 B), each slice linked and
  ad-hoc signed; arm64e uses LLVM 24 `ld64.lld` with chained fixups.
- `bash scripts/build-all.sh` → exit 0; both IPAs built in
  `~/.cache/lantern-build/Lantern`, helper presence checked (takeover + libxpf
  in Lantern Helper only), the bundled takeover checked for both arm64 and
  arm64e slices, checksums and manifest generated.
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
- Release `v1.1.0` on `chickadeeer/LanternIPAs` is marked **pre-release**
  pending the device test. `v1.0.0` remains the marked latest release. No new
  release until the device test passes and the user approves.

### Stage 1 / stage 2: unverified and blocked

- **No device test of stage 1 or stage 2.** Per the scope, the current
  jailbroken phone is not touched. Testing waits for the user's approval of
  the restore and the test plan on a stock, empty phone.
- `lantern-takeover` now has arm64 and arm64e slices; the arm64e slice is
  linked with LLVM 24 `ld64.lld` (chained fixups) because the Swift
  toolchain's LLVM 21 linker cannot link the arm64e authenticated pointer
  relocations. The arm64e slice has never run on a device.
- Stage 1 relies on a normal-signed helper (privileged entitlements stripped)
  running the kfd kernel step to write into Tips. The device check in
  `lantern-takeover` requires arm64e and iOS 16.5.1 - 16.6.1; iOS 16.6.1 is in
  range but unverified.
- Stage 2 depends on the Tips-occupying helper being able to register and
  install apps (see the open question in `AGENTS.md`). Unverified.
- Backup/restore of the real Tips bundle, kernelcache download, Info.plist
  merge (read-back check logged as `plist_merge`), backup item check
  (`infoPlist=1`) and the `.LanternTips` marker / restore-record rebuild from
  Tips are implemented but have never run on iOS.
- Device test checklist written (`docs/DEVICE_TEST_CHECKLIST.md`, not run).
  Release `v1.1.0` is pre-release pending the test. No new release until the
  test passes and the user approves.

### Needs the user

1. **Approve restore + test plan and provide a stock, empty phone** (test
   order: install Lantern Helper with a normal signer → stage 1 + confirm Tips
   is the helper and restore works → stage 2 install Lantern → Victim
   swap/restore → then Tips with Lantern). Use
   `docs/DEVICE_TEST_CHECKLIST.md`.
2. **App icon:** still needed; no icon is generated.
3. **Pre-release:** release `v1.1.0` stays pre-release until the device test
   passes and the user approves.
4. **Helper entitlements review:** the helper binaries carry privileged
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

- **2026-12-23 — `chickadeeer/Lantern`**
  - Push: `main` at commit `5b5ebd0` (full: `5b5ebd0e9a602e13e5239f8a88b5b433b6c2a3cf`),
    message "Add arm64e slice to lantern-takeover and device test checklist".
  - What changed: `lantern-takeover` now builds as a universal arm64 + arm64e
    binary (arm64e linked with LLVM 24 `ld64.lld`; `scripts/fetch-lld24.sh`,
    `scripts/fat_macho.py`, `scripts/build-helpers.sh`, `scripts/build-all.sh`
    slice checks; exploit outputs stay in `~/.cache/lantern-exploit-build`).
    `lantern-takeover.m` logs the backup item count / `infoPlist=1` and a
    read-back `plist_merge` step. Tips-slot restore record is rebuilt from
    `.LanternTips` (`TipsTakeoverRecord.fromMarker`, `HelperModel`, test).
    README has the antivirus false-positive note and LLVM 24 build step;
    new `docs/DEVICE_TEST_CHECKLIST.md`; updated `docs/DECISIONS.md`,
    `docs/HELPER_CONTRACT.md` and this file.
  - Checked before committing: no build outputs, no own binaries, no IPA, no
    generated identity header, no signing material and no `.xip`. `~/.local`
    LLVM 24 files and all exploit build outputs are outside the repo.
  - What was released: none (source push only).
- **2026-12-23 — `chickadeeer/LanternIPAs`**
  - Push: `main` at commit `7c9b44d` (full: `7c9b44d10d2997ac9405ce340fcdc28860b59f8a`),
    message "Update Lantern 1.1.0 pre-release IPAs with arm64e takeover".
  - What changed: rebuilt `Lantern.ipa` (909,804 B, SHA-256
    `59ad4ead30120ad83a7f9a5e966dac1d2741087e8c2ee6bbcd457be89fde8975`) and
    `LanternHelper.ipa` (1,034,667 B, SHA-256
    `a7c968502521bf5c04377825c17ad29364f150457cd5503faa4c4a0f44f9e9f8`, with
    universal `lantern-takeover`, 534,548 B), plus `.sha256` files and
    `lantern-manifest.json`.
  - Release change: release `v1.1.0` was marked **pre-release** (`isPrerelease:
    true`, `isLatest: false`) pending the device test; `v1.0.0` is still the
    marked latest release. The five `v1.1.0` assets were replaced in place
    (`gh release upload --clobber`) and the notes now state pre-release status,
    the new hashes, the arm64e slice, the antivirus false-positive note and the
    device test checklist. No new release was published.
- **2026-12-23 — `chickadeeer/Lantern` (log update)**
  - This file is updated in a follow-up commit that records the push above and
    the release change. See the repo history for its hash.

## Earlier status (first scaffold)

- Core modules and SwiftUI tabs built; 39 Linux tests passed; unsigned
  `Lantern.ipa` built. Helpers were then looked up at fixed `/var/jb` paths and
  were not bundled. Superseded by the work above.
