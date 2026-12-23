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

### Two-stage flow (Lantern Helper)

- **Scope**: per the authoritative sections in `AGENTS.md`, Lantern Helper
  takes over Tips first (stage 1), then installs Lantern from the Tips slot
  (stage 2). Rooting is limited to the one kernel step needed to write into
  Tips; after the swap the root access ends. No rootless bootstrap, no
  `/var/jb` setup, no package manager, no tweak injection, no jailbreak
  detection bypass, no other exploit code.
- **Port source**: only TrollInstallerX by alfiecg24 (MIT License, commit
  `863f3b7`, reference clone `~/lantern-reference/TrollInstallerX`) is copied
  into `Helpers/exploit/tix/` (`kfd/`, `libjailbreak/` subset, `patchfinder/`,
  `External/include`, prebuilt `External/lib/{libxpf.dylib,libgrabkernel2.a,libpartial.a}`,
  `LICENSE.md`, `PROVENANCE.md`). Only the indirect flow (kfd
  `krw_init_landa` + patchfinder + vnode redirect) is used, which matches the
  arm64e iOS 16.5.1 - 16.6.1 range. No PPL bypass or dmaFail is used. No code
  is copied from SideStore (AGPL-3.0) or TrollStore. The MIT notice is kept
  in the ported files and in `THIRD_PARTY_NOTICES.md`; TrollInstallerX and kfd
  are credited in `README.md`, the Lantern About screen and Lantern Helper's
  About section.
- **`lantern-takeover`** (`Helpers/src/lantern-takeover.m`, bundled only in
  Lantern Helper): commands `version`, `takeover`, `restore`; one JSON object
  on stdout; `[step] name | ok=N | detail` lines on stderr that the Swift
  layer records into the attempt log; exit codes 2 bad args, 40 unsupported
  device, 41 kernelcache failure, 42 patchfinder failure, 43 kfd failure, 45
  target/backup failure, 46 swap/merge failure. The kernel step only lifts the
  sandbox for the process with `mac_label_set`; it does not change uid or
  leave root active. Kernelcache is downloaded by `grab_kernelcache`
  (`libgrabkernel2`) to `Documents/State/kernelcache`. The tool vnode-redirects
  a work directory onto the target app bundle (default `/Applications/Tips.app`,
  or a resolved `--target-path`).
- **arm64e slice**: `lantern-takeover` is a universal binary with arm64 and
  arm64e slices. The ported code has `#ifdef __arm64e__` paths (`info.c`,
  `kernel.c`, `primitives.c`) and the target iPhone SE 2 is arm64e, so both
  slices are required. The Swift toolchain's `ld64.lld` (LLVM 21, from the
darwin SDK artifact) cannot link arm64e objects that use
  `ARM64_RELOC_AUTHENTICATED_POINTER` relocations (`INVALID relocation has
  width 8 bytes, but must be 0 bytes`). LLVM 24's `ld64.lld` links arm64e and
  writes authenticated chained fixups. `scripts/fetch-lld24.sh` downloads the
  apt.llvm.org Debian trixie snapshot packages `lld-24` and `libllvm24` and
  extracts them to `~/.local/llvm24` (user-level, no sudo, no system change);
  `build-helpers.sh` uses it for the arm64e slice only. Each slice is linked
  and ad-hoc signed separately with `host_sign`, then `scripts/fat_macho.py`
  combines them into the fat binary. Exploit objects, slices and the fat
  binary stay in `~/.cache/lantern-exploit-build`. `build-all.sh` checks that
  the IPA's `lantern-takeover` has both slices.
- **Tips takeover**: before the swap the complete original bundle is copied to
  `Documents/State/TipsBackup/<bundleID>-<UTCstamp>/Tips.app`. The target's
  `Info.plist` keeps Tips identity, name and icons, while the helper's UI keys
  are merged in when missing; the merged plist is read back and checked (log
  step `plist_merge`: `CFBundleIdentifier` and `CFBundleExecutable` unchanged,
  helper keys added; failure rolls the backup back with exit 46). The `backup`
  step logs the backup path, item count and `infoPlist=1`. The target
  executable is replaced with the `LanternHelper` executable;
  `lantern-helper`, `lantern-coretrust`, `lantern-takeover` and `libxpf.dylib`
  are copied into the target bundle so stage 2 works from the Tips slot; a
  `.LanternTips` marker is written with three lines (`LANTERN_TIPS_V1`,
  helper bundle ID, backup path). Restore copies the backup back with the same
  kernel step and removes the marker. The takeover record is saved to
  `Documents/State/tips-takeover.json` and removed after a successful restore.
  The Tips-slot helper runs with Tips' data container, so on launch as Tips it
  rebuilds the restore record from the `.LanternTips` marker
  (`TipsTakeoverRecord.fromMarker`) when `tips-takeover.json` is not in that
  container. `libxpf.dylib` is linked with `@loader_path`, so it must sit next
  to `lantern-takeover` (it does in both bundles/folders).
- **Stage 2**: `HelperModel.confirmInstallLantern` writes
  `Documents/State/bootstrap.done` before installing so `InstallerPolicy` uses
  CoreTrust first with ad-hoc fallback per app, then calls the same
  `InstallerEngine`/helper install path. Lantern is not re-signed after
  install. The user must pick the verified `Lantern.ipa` (`com.lantern.installer`)
  from the release screen first.
- **Helper entitlements**: `lantern-takeover` is ad-hoc signed with an empty
  entitlements plist (`Helpers/entitlements/lantern-takeover.plist`). Normal
  signers strip privileged entitlements from the other helpers; stage 1 relies
  on the kernel step and stage 2 relies on running from the Tips slot. This is
  unverified on device.
- **Test order** (only on a stock, empty phone after user approval): normal
  signer install of Lantern Helper → stage 1 + restore check → stage 2 install
  of Lantern → Victim swap/restore → Tips swap with Lantern. The current
  jailbroken phone is not touched. Step-by-step checks, expected results and
  confirming log lines are in `docs/DEVICE_TEST_CHECKLIST.md`.
- **Release status**: release `v1.1.0` on `chickadeeer/LanternIPAs` is marked
  pre-release pending the device test because it contains the kernel exploit
  code. No new release is published until the device test passes and the user
  approves. Rebuilt pre-release assets can be uploaded to the same `v1.1.0`
  pre-release while it is pending.
- **Antivirus**: Defender and similar tools may quarantine `lantern-takeover`,
  kfd objects or `LanternHelper.ipa`. This is a known false positive from the
  ported kernel code, not a Lantern payload. The README says so and says not
  to add antivirus exclusions to any system.
- **Credits**: `THIRD_PARTY_NOTICES.md` added; About screens in both apps and
  the README credit TrollInstallerX (MIT) and kfd.

## Build notes (WSL)

- **Exploit build outputs and staging stay in WSL**: Windows Defender
  quarantines kfd objects and `lantern-takeover` written under `/mnt/c`
  (`Invalid argument`, then the file disappears). `build-helpers.sh` builds the
  exploit objects and `lantern-takeover` in `~/.cache/lantern-exploit-build`;
  `build-all.sh` stages the whole xtool project in
  `~/.cache/lantern-build/Lantern` (folder name must stay `Lantern`: the
  helper package depends on package identity `Lantern`), builds there, and
  writes only the IPAs, checksums and manifest to `../LanternIPAs`. The stage
  copy must include `Tests/` and `LanternHelper/Tests/` because SwiftPM checks
  the declared test target paths even for app builds.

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

- Root package: 79 Linux tests pass (`swift test`, includes
  `TipsTakeoverTests`).
- Helper package: 4 Linux tests pass.
- Stage 1 kernel step ported from TrollInstallerX builds into
  `lantern-takeover` (universal arm64 + arm64e Mach-O, links
  `@loader_path/libxpf.dylib`), bundled in Lantern Helper only.
  `bash scripts/build-all.sh` builds helpers, both IPAs, checks helper presence
  and that the bundled takeover has both slices, and copies outputs plus
  checksums and manifest to `LanternIPAs`.
- Release `v1.1.0` is marked pre-release pending the device test. No new
  release until the device test passes and the user approves.
- No device test of stage 1 or stage 2 yet; the current phone is not touched.
  Device tests wait for the user's approval of the restore and the test plan
  on a stock, empty phone. See `docs/DEVICE_TEST_CHECKLIST.md`.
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
