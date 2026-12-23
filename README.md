# Lantern

Lantern is a TrollStore-style IPA installer for jailbroken iOS devices (iOS 16,
rootless and stock test flows). It is never installed by TrollStore.

Lantern has two apps:

- **Lantern** (`Lantern.ipa`, bundle `com.lantern.installer`): import IPAs,
  verify SHA-256, inspect bundles and entitlements, install apps through the
  CoreTrust path with the ad-hoc fallback per app, queue installs, browse
  repos, swap a system app with an IPA (backup, restore, clean uninstall) and
  export JSON-lines attempt logs.
- **Lantern Helper** (`LanternHelper.ipa`, bundle `com.lantern.helper`): small
  helper app that does the two-stage install flow.

## Install flow

Stage 1: Lantern Helper takes over Tips.

1. Install Lantern Helper with a normal signer (Apple ID, xtool, or Sideloadly).
   No TrollStore is involved.
2. Lantern Helper runs a kernel step ported from TrollInstallerX (`kfd`, only
   the indirect method for arm64e on iOS 16.5.1 - 16.6.1) to write into Tips.
   `lantern-takeover` is a universal binary with arm64 and arm64e slices (the
   ported code has `__arm64e__` paths, and the target iPhone SE 2 is arm64e).
3. Before the swap it backs up the complete original Tips bundle; a restore
   action is always available.
4. It replaces Tips with itself. Tips stays the Tips slot, and Lantern Helper
   now occupies it as a system app.

Root access ends when the kernel step finishes. Lantern adds no general
jailbreak: no rootless bootstrap, no `/var/jb` setup, no Sileo, no tweak
injection, no jailbreak detection bypass.

Stage 2: Lantern Helper, now running as Tips, installs Lantern.

1. Download and verify `Lantern.ipa` from the latest release of
   `chickadeeer/LanternIPAs`.
2. The helper installs the verified IPA through the CoreTrust path, with the
   ad-hoc fallback per app.
3. Lantern is not re-signed after install, so it keeps the entitlements it was
   built with.

Device tests happen only on a stock, empty phone after the user approves the
restore and the test plan. The current jailbroken phone is not touched. Release
`v1.1.0` on `chickadeeer/LanternIPAs` stays a pre-release until the device test
passes and the user approves. The step-by-step checks are in
`docs/DEVICE_TEST_CHECKLIST.md`.

## Layout

- `Sources/LanternCore`: installer logic, IPA inspection, signing/entitlement
  helpers, logs, release client, helper protocol, `TipsTakeover`.
- `Sources/Lantern`: Lantern app UI (Apps, Repos, Queue, Swaps, Logs, About).
- `Sources/CLanternSign`, `Sources/CLanternZ`: C signing core and zlib wrapper.
- `Helpers/src`: `lantern-helper` and `lantern-coretrust` sources, plus
  `lantern-takeover` (stage 1).
- `Helpers/exploit/tix`: code and headers ported from TrollInstallerX (MIT).
- `LanternHelper/`: Lantern Helper app package.
- `Tests/`, `LanternHelper/Tests/`: Linux unit tests.
- `scripts/build-helpers.sh`, `scripts/build-all.sh`: build helpers and both
  IPAs in WSL; outputs go to `../LanternIPAs`, not into this repo.
- `docs/`: decisions, progress log, helper contract.

## Build and test

Run inside WSL after `source ~/.lantern-env.sh` (see `AGENTS.md` for the
toolchain setup):

```bash
bash scripts/fetch-lld24.sh   # once: LLVM 24 ld64.lld for the arm64e slice
bash scripts/build-helpers.sh
swift test --scratch-path /tmp/lantern-main
(cd LanternHelper && swift test --scratch-path /tmp/lantern-helper-tests)
bash scripts/build-all.sh
```

`fetch-lld24.sh` puts LLVM 24's `ld64.lld` in `~/.local/llvm24` without root.
The Swift toolchain's `ld64.lld` (LLVM 21) cannot link arm64e objects that use
authenticated pointer relocations; LLVM 24's linker can. `build-all.sh` stages
the project in `~/.cache/lantern-build/Lantern` because Windows Defender
removes the kfd objects and `lantern-takeover` on `/mnt/c`. Exploit build
outputs stay in WSL `~/.cache/lantern-exploit-build`.

## Antivirus warnings

Windows Defender and similar antivirus tools may quarantine
`lantern-takeover`, the kfd object files, or `LanternHelper.ipa`. This is a
known false positive caused by the kernel exploit code ported from
TrollInstallerX (`kfd`). It is not a Lantern payload or malware. The build
scripts keep the exploit build outputs in the WSL filesystem
(`~/.cache/lantern-exploit-build`, `~/.cache/lantern-build`) for this reason.
Do not add antivirus exclusions to any system to work around it. If Defender
removes a file, restore it from the build cache or rebuild in WSL.

## Credits

- **TrollInstallerX** by alfiecg24, MIT License (commit `863f3b7`,
  https://github.com/alfiecg24/TrollInstallerX) - the stage 1 kernel step in
  `Helpers/exploit/tix/` and `Helpers/src/lantern-takeover.m` is ported from
  it. The copyright notice is kept in the ported files and full license text
  is in `THIRD_PARTY_NOTICES.md`. Stage 1 is not device-tested yet; check
  `docs/DEVICE_TEST_CHECKLIST.md`.
- **kfd** by felix-pb, MIT License (https://github.com/felix-pb/kfd) - kernel
  read/write primitives, used through the TrollInstallerX copy.
- No code from SideStore (AGPL-3.0) or TrollStore is used.

See `THIRD_PARTY_NOTICES.md` for details.
