# Device test checklist: stage 1 and stage 2

Status: **NOT RUN**. No part of stage 1 or stage 2 has run on a phone yet.

Rules:
- Run this only on a stock, empty phone, and only after the user approves the
  restore and the test plan. Do not touch the current jailbroken phone.
- Do not publish a release from this test. Release `v1.1.0` stays a pre-release
  until the test passes and the user approves.
- Logs: each attempt writes one JSON-lines file in the helper app's data
  container at `Documents/Logs/attempt-<UTCstamp>-<suffix>.jsonl`. Use
  "Export logs" in the app to share one file. Every line is one JSON object:
  `kind` is the event type. Step lines look like
  `{"kind":"step","fields":{"step":"kfd","ok":"true","detail":"kernel read/write ready"}}`.
  The outcome line looks like
  `{"kind":"outcome","fields":{"outcome":"success","summary":"..."}}`.

## 0. Before the test (on the PC)

- [ ] Phone is stock and empty: no jailbreak, no TrollStore, no Lantern yet.
- [ ] Phone is an arm64e device on iOS 16.5.1 - 16.6.1 (iPhone SE 2 =
      iPhone12,8 on iOS 16.6.1). Note the iOS version from Settings > General >
      About.
- [ ] Phone has Wi-Fi or mobile data for the kernelcache download.
- [ ] Get both IPAs from the `v1.1.0` pre-release (or from the build output)
      and check SHA-256:
      - `Lantern.ipa`: 909,804 bytes, SHA-256
        `59ad4ead30120ad83a7f9a5e966dac1d2741087e8c2ee6bbcd457be89fde8975`
      - `LanternHelper.ipa`: 1,034,667 bytes, SHA-256
        `a7c968502521bf5c04377825c17ad29364f150457cd5503faa4c4a0f44f9e9f8`
- [ ] Check `LanternHelper.ipa` contents (WSL): `unzip -l LanternHelper.ipa`
      shows `lantern-helper`, `lantern-coretrust`, `lantern-takeover` and
      `libxpf.dylib`. `unzip -p LanternHelper.ipa
      Payload/LanternHelper.app/lantern-takeover | file -` shows arm64 and
      arm64e slices.
- [ ] Record the original Tips state: open Tips and confirm it opens. Note its
      name and icon on the Home Screen.

## A. Install and launch Lantern Helper (test order a)

### A1. Install with a normal signer
- Check: install `LanternHelper.ipa` with a normal signer (Apple ID, xtool, or
  Sideloadly). No TrollStore.
- Expected: install succeeds. Home Screen shows "Lantern Helper".
- Log line: none (no attempt yet).

### A2. Launch Lantern Helper
- Check: open Lantern Helper. Look at the Stage 1, Stage 2 and About sections.
- Expected: app opens. "Stage 1 · Take over Tips" shows "Back up Tips and take
  over Tips" and it is enabled. No "lantern-takeover is not available" warning.
  Stage 2 says to download and verify `Lantern.ipa` first. About and credits
  shows TrollInstallerX and kfd links.
- Log line: none (no attempt yet).

### A3. Download and verify Lantern.ipa
- Check: in the release section, download `Lantern.ipa` (or use the direct URL
  with the SHA-256 above). Wait for verification and inspection.
- Expected: SHA-256 matches the manifest. Inspection shows bundle
  `com.lantern.installer` and no errors. The "Install Lantern" button in
  Stage 2 becomes enabled.
- Log line: none (no attempt yet; verification is shown in the UI).

## B. Stage 1: back up and take over Tips (test order b)

Close Tips before starting. Keep the phone online for the first kernelcache
download.

### B1. Run the takeover
- Check: tap "Back up Tips and take over Tips" and confirm.
- Expected steps in the UI and in the log (each is a `kind:"step"` line unless
  noted). The Step 1 attempt log is in the **original Lantern Helper**
  container's `Documents/Logs`:
  - `{"step":"locate_takeover","ok":"true","detail":".../Documents/State/Helpers/lantern-takeover"}`
  - `{"step":"device_check","ok":"true","detail":"arm64e device in the supported iOS range"}`
    (if not: exit 40 and error text; stop the test)
  - `{"step":"kernelcache","ok":"true","detail":"<path>/Documents/State/kernelcache"}`
    First run first shows a "downloading kernelcache for this device" line. If
    exit 41, check the network and retry.
  - `{"step":"patchfind","ok":"true","detail":"offsets ready"}`
  - `{"step":"kfd","ok":"true","detail":"kernel read/write ready"}`
  - `{"step":"unsandbox","ok":"true","detail":"process sandbox lifted for this run"}`
    (or "no sandbox label found; continuing")
  - `{"step":"resolve_target","ok":"true","detail":"com.apple.tips at <Tips.app path>"}`
  - backup check line, see B2.
  - `{"step":"plist_merge","ok":"true","detail":"kept CFBundleIdentifier=com.apple.tips CFBundleExecutable=Tips; merged <N> helper keys"}`
    (Info.plist merge check, see B3)
  - `{"step":"replace","ok":"true","detail":"Tips now runs the Lantern Helper binary"}`
  - `{"step":"takeover_tips","ok":"true","exitCode":"0","detail":"backup=<backup path> target=<Tips.app path>"}`
  - `{"step":"save_record","ok":"true","detail":".../Documents/State/tips-takeover.json"}`
  - `{"kind":"outcome","fields":{"outcome":"success","summary":"Tips now runs Lantern Helper"}}`
- Expected end state: UI shows "Tips now runs Lantern Helper. Backup:
  <path>. Open Tips to continue with stage 2."

### B2. Backup check
- Check: the `backup` step line and the takeover result must give the same
  backup path: `.../Documents/State/TipsBackup/com.apple.tips-<UTCstamp>/Tips.app`.
- Expected log line:
  `{"kind":"step","fields":{"step":"backup","ok":"true","detail":"<backup path> (items=<N> infoPlist=1)"}}`.
  `infoPlist=1` is required; if `infoPlist=0` or `ok=false`, stop and report.
- Check the contents: if the test setup gives file access to the helper's data
  container (for example `xtool` debug), list the backup folder. It must contain
  `Info.plist`, the `Tips` executable, and the original Tips resources (icons,
  strings, assets). Its `Info.plist` must have `CFBundleIdentifier =
  com.apple.tips` and `CFBundleExecutable = Tips`. On a stock phone without
  shell access, rely on the `backup ... infoPlist=1` line and on the restore
  test in B4.

### B3. Tips is the helper, and Info.plist merge check
- Check on the Home Screen: the app is still named "Tips" with the original
  Tips icon. No new app icon appears for the helper slot.
- Check: open Tips. Expected: the Lantern Helper UI opens (Stage 1 occupied,
  Stage 2, About and credits). Stage 1 shows "Running as Tips (system app
  slot)", the state "Lantern Helper occupies Tips", and the backup path.
- Info.plist merge check:
  - Log line: `plist_merge ... kept CFBundleIdentifier=com.apple.tips CFBundleExecutable=Tips; merged <N> helper keys`.
    If the merge check fails, the helper exits 46 and rolls the backup back.
  - With file access to `/Applications/Tips.app` (or the reported Tips.app
    path), read `Info.plist`: `CFBundleIdentifier` is still `com.apple.tips`,
    `CFBundleExecutable` is still `Tips`, the display name and icon keys are
    the original ones, and helper UI keys are present where Tips lacked them.
  - The Tips executable name is unchanged (`Tips`) and it is now the Lantern
    Helper executable. `lantern-helper`, `lantern-coretrust`, `lantern-takeover`
    and `libxpf.dylib` are inside the Tips bundle. `.LanternTips` exists and
    contains three lines: `LANTERN_TIPS_V1`, `com.lantern.helper`, and the
    backup path.
- Check: the tips-takeover record exists in the original helper container at
  `Documents/State/tips-takeover.json`. The Tips-slot helper rebuilds its
  restore record from `.LanternTips` when it launches as Tips.
- Check: no general jailbreak was added. No Sileo or package manager appears,
  no `/var/jb` bootstrap is created, and no tweak or bypass is installed. Root
  access ends when the takeover command exits.

### B4. Restore check (working restore)
- Check: open the original Lantern Helper app (the normal-signed one; its data
  container holds the takeover record and backup). Stage 1 shows the occupied
  state and an enabled "Restore original Tips from backup" button.
- Tap "Restore original Tips from backup" and confirm "Restore original Tips".
- Expected steps in the restore attempt log:
  - `{"step":"locate_takeover","ok":"true",...}`
  - `{"step":"device_check","ok":"true","detail":"arm64e device in the supported iOS range"}`
  - `{"step":"kernelcache","ok":"true",...}`, `patchfind`, `kfd`, `unsandbox`
    lines as in B1 (the kernel step runs again for the restore)
  - `{"step":"resolve_target","ok":"true","detail":"com.apple.tips at <Tips.app path>"}`
  - `{"step":"restore","ok":"true",...}` (helper line "copying <backup> back into <Tips.app>" and then "<bundle> restored from backup")
  - `{"step":"restore_tips","ok":"true","exitCode":"0","detail":"restored=com.apple.tips from=<backup path>"}`
  - `{"kind":"outcome","fields":{"outcome":"success","summary":"Original com.apple.tips restored"}}`
- Expected end state: UI shows "Original Tips restored from backup." The
  takeover record is removed (`tips-takeover.json` is gone) and Stage 1 shows
  Tips is not taken over.
- Check after restore: open Tips. Expected: the original Apple Tips app opens.
  `.LanternTips` and the four Lantern files are gone from the Tips bundle, and
  the original executable is back.
- Note: a restore can also start from the Tips-slot helper; the record is
  rebuilt from `.LanternTips`. After a restore started from Tips, the original
  helper's saved record is stale until a later refresh; use the original
  helper for this check.

### B5. Take over Tips again for stage 2
- Check: after B4, run Stage 1 again from the original Lantern Helper app
  ("Back up Tips and take over Tips", confirm). A new backup folder with a new
  timestamp is created; the first backup stays in place.
- Expected: same log lines as B1 (`device_check`, `kernelcache` reused,
  `patchfind`, `kfd`, `unsandbox`, `resolve_target`, `backup ... infoPlist=1`,
  `plist_merge`, `replace`, `takeover_tips`, `save_record`, outcome success).
- Open Tips: the Lantern Helper UI opens again with Stage 2 ready.

## C. Stage 2: install Lantern from the Tips slot (test order c)

- Check: in Tips (Lantern Helper UI), download and verify `Lantern.ipa` again
  for this container (Stage 2 needs a verified IPA in the Tips container).
  Confirm the SHA-256 matches the value in section 0.
- Check: tap "Install Lantern (CoreTrust first, ad-hoc fallback)" and confirm.
- Expected steps in the Stage 2 attempt log (in the Tips container's
  `Documents/Logs`):
  - `{"kind":"attempt_started",...}` with `sha256` equal to the Lantern.ipa
    SHA-256 above.
  - `{"step":"checksum_sha256","ok":"true","detail":"<same sha256>"}`
  - `{"step":"inspect_ipa","ok":"true","detail":"bundle=com.lantern.installer binaries=<N> extensions=0"}`
  - `{"step":"unpack","ok":"true",...}`
  - `{"step":"validate_bundle","ok":"true","detail":"bundle=com.lantern.installer executable=Lantern arch=arm64..."}`
  - `{"step":"check_nested_code","ok":"true",...}`
  - `{"kind":"path_chosen","fields":{"path":"coretrust","reason":"CoreTrust first"}}`
    (CoreTrust is first because Stage 2 writes `bootstrap.done` before the
    install)
  - `{"kind":"entitlements",...}` with `dropped` empty when CoreTrust is used
    (`requested` and `granted` keys match, apart from the added
    `container-required` key). Lantern is not re-signed after install; the
    entitlements it was built with are kept.
  - `{"step":"write_entitlements","ok":"true",...}`
  - `{"step":"coretrust_locate_helper","ok":"true",...}`
  - `{"step":"coretrust_install","ok":"true","exitCode":"0","detail":"mode=coretrust bundle=com.lantern.installer appPath=<path> registeredAs=System signedBinaries=<N>"}`
  - If CoreTrust fails with exit 10 or 20, expect a second
    `{"kind":"path_chosen","fields":{"path":"adhoc",...}}` and
    `adhoc_install` lines; this is the allowed per-app fallback. Record which
    path was used.
  - `{"kind":"outcome","fields":{"outcome":"success","summary":"Installed via CoreTrust"}}`
    (or "Installed via Ad-hoc" for the fallback).
- Expected end state: UI shows "Lantern installed via <path>. Lantern is not
  re-signed after install." A Lantern icon appears on the Home Screen.
- Check: open Lantern. Expected: the Apps screen opens, with About and credits
  showing TrollInstallerX and kfd. No re-sign step runs after install.
- If stage 2 fails, export the log from Tips and stop the test. The open
  question from `AGENTS.md` applies: confirm the Tips-occupying helper can
  register and install apps.

## D. Victim swap and restore with Lantern (test order d)

- Check: in the Lantern app, open Swaps. Select the Victim target (default test
  app) and `Lantern.ipa` as the swap source, confirm the swap.
- Expected steps in the swap attempt log:
  - `checksum_sha256`, `inspect_ipa`, `check_nested_code`, `unpack`,
    `validate_bundle`, `locate_helper` all `ok=true`
  - `{"kind":"path_chosen",...}` with `path=coretrust` or `adhoc`
  - `{"kind":"entitlements",...}`
  - `{"step":"write_entitlements","ok":"true",...}`
  - `{"step":"swap_coretrust" or "swap_adhoc","ok":"true","exitCode":"0","detail":"mode=... targetBundleID=<victim> targetAppPath=<path> backupPath=<SwapBackups path> installedBundleID=com.lantern.installer ..."}`
  - `{"kind":"outcome","fields":{"outcome":"success","summary":"Replaced <victim> via <path>"}}`
- Check: the Victim backup path is saved under
  `Documents/State/SwapBackups/<bundleID>-<UTCstamp>/<Name>.app` (note it from
  the report).
- Check: open Victim. Expected: it is the swapped app (Lantern UI), replacing
  the original Victim.
- Check: restore Victim from the Swaps restore action. Expected log:
  `{"step":"restore","ok":"true","exitCode":"0",...}` with detail for the
  restored path, and outcome success.
- Check: open Victim again. Expected: the original Victim app opens.

## E. Tips swap with Lantern (test order e, last)

- Check: only after D passes, open the Lantern app Swaps tab, select Tips and
  swap it with the verified `Lantern.ipa`.
- Expected: swap log lines as in D, with `targetBundleID=com.apple.tips` and a
  backup under `Documents/State/SwapBackups/com.apple.tips-<stamp>/Tips.app`.
- Check: open Tips. Expected: the Lantern app UI opens in the Tips slot.
- Check: restore Tips from the Swaps restore action. Expected: the original
  Tips bundle is restored and opens as Apple Tips.
- Check: no root access remains after the kernel steps. Reboot the phone and
  confirm it boots normally, Tips opens, and no jailbreak apps or `/var/jb`
  bootstrap exist.

## Result record

Fill in for each step: pass/fail, path used (CoreTrust or Ad-hoc), log file
name, and any error text. Save the exported logs with the test report. Do not
publish a release from this test; the user approves the release after the
device test passes.
