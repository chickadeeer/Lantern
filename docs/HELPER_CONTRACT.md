# Lantern helper contract

Lantern and Lantern Helper both use two bundled helper binaries, and Lantern
Helper also bundles the stage 1 binary `lantern-takeover` (with
`libxpf.dylib`). They are built from `Helpers/src` and copied into the app
bundle as resources. On first use the app copies them into its own
`Documents/State/Helpers` folder and marks them executable.

The helper runs as the same user as the app (the mobile user). It does not
switch to a root persona. When the app bundle is signed for install, the
bundle signer re-signs every Mach-O in it, including both helper binaries,
keeping the helpers' existing entitlements.

## Files

| Binary | Purpose |
|---|---|
| `lantern-helper` | Privileged operations: sign, install, swap, restore, list apps, clean uninstall. |
| `lantern-coretrust` | Signing-only command line tool (Mach-O ad-hoc signing and CoreTrust multiple-signer bypass). Used by the helper and can be called directly. |
| `lantern-takeover` | Stage 1 only (Lantern Helper bundle): universal arm64 + arm64e binary with the kfd kernel step ported from TrollInstallerX. Backs up and takes over a system app slot (default Tips), restores the backup. Needs `libxpf.dylib` next to it. |
| `libxpf.dylib` | Ported TrollInstallerX xpf library loaded by `lantern-takeover` via `@loader_path`. |

## `lantern-helper` commands

Every command prints exactly one JSON object on stdout. `ok` is always
present. Errors also set `error` and exit with a non-zero code.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Success |
| 10 | CoreTrust template not available on this device (caller may try ad-hoc) |
| 20 | Signing failed for the requested mode |
| 30 | Operation failed after signing (filesystem, registration, container) |
| 2 | Bad arguments |
| 1 | Other error |

Common option:

- `--template-file <path>`: cache file for the extracted App Store
  CodeDirectory + CMS template. If it exists, it is reused. If not, the
  helper searches known Apple-signed binaries (Tips first) and writes the
  file when it finds a valid template.

Template cache file format (little endian):

```
char     magic[4]   = "LNTT"
uint32_t version    = 1
uint32_t cd_len
uint8_t  cd[cd_len]        (complete CodeDirectory blob, 0xfade0c02 ...)
uint32_t cms_len
uint8_t  cms[cms_len]      (raw CMS DER, no CS_GenericBlob header)
```

### `list-apps`

```
lantern-helper list-apps
```

```json
{"ok":true,"apps":[
  {"bundleID":"com.apple.tips","name":"Tips","version":"1.0","path":"/Applications/Tips.app","containerPath":"/var/containers/Bundle/Application/.../Tips.app","kind":"system","state":"System"}
]}
```

`path` is the actual `.app` path that gets replaced. `containerPath` is
the parent directory. `kind` is `system`, `user`, or `unknown`.

### `sign`

```
lantern-helper sign --mode coretrust|adhoc --app <bundle.app> --entitlements <plist> [--template-file <path>]
```

Signs every Mach-O in the bundle in place. `--entitlements` is the
entitlements plist for the main app executable. Exit 10 when
`--mode coretrust` is requested and no template is available. The app
then tries `adhoc`.

```json
{"ok":true,"mode":"coretrust","bundleID":"com.example.app","signedBinaries":4}
```

### `install`

```
lantern-helper install --mode coretrust|adhoc --app <bundle.app> --entitlements <plist> [--template-file <path>]
```

Signs the bundle with the requested mode, installs it into an app
container (`/var/containers/Bundle/Application/<uuid>/<Name>.app`),
creates its data container, writes the `_Lantern` marker in the bundle
container, and registers it with LaunchServices. Registration state is
`System` by default. If AppSync is installed (its FrontBoard dylib exists
under `/var/jb/Library/MobileSubstrate/DynamicLibraries`), apps register
as `User` instead.

```json
{"ok":true,"mode":"coretrust","bundleID":"com.example.app","appPath":"/var/containers/Bundle/Application/<uuid>/Example.app","containerPath":"...","dataContainerPath":"...","registeredAs":"System","signedBinaries":4}
```

### `swap`

```
lantern-helper swap --mode coretrust|adhoc --app <prepared.app> --target <bundleID> --backup-dir <dir> --entitlements <plist> [--target-path <path>] [--template-file <path>]
```

Signs the prepared app with the requested mode, backs up the original
target bundle into `<backup-dir>/<bundleID>-<UTCstamp>/<Name>.app`, then
replaces the contents of the target bundle with the prepared bundle. The
original is restored automatically if the copy fails. After the swap the
target path is registered again with LaunchServices. `--target-path`
overrides bundle-ID lookup.

```json
{"ok":true,"mode":"coretrust","targetBundleID":"com.apple.tips","targetAppPath":"/Applications/Tips.app","backupPath":"...","installedBundleID":"com.lantern.helper","installedVersion":"1.0","registeredAs":"System","signedBinaries":3}
```

### `restore`

```
lantern-helper restore --target-path <path> --backup <backup.app> [--target <bundleID>]
```

Copies the backup bundle back over the target path and registers the
path again.

```json
{"ok":true,"targetAppPath":"/Applications/Tips.app","backupPath":"...","restoredBundleID":"com.apple.tips"}
```

### `uninstall`

```
lantern-helper uninstall --bundle <bundleID>
```

Unregisters the app, removes its app container (the UUID folder holding
the `.app`), removes its data container, and deletes the `_Lantern`
marker. Used for clean uninstall.

```json
{"ok":true,"bundleID":"com.example.app","removedAppPath":"...","removedDataPath":"..."}
```

### `version`

```json
{"ok":true,"version":"1.0.0"}
```

## `lantern-takeover` commands (Lantern Helper only)

Runs the kernel step ported from TrollInstallerX (indirect kfd flow for arm64e
on iOS 16.5.1 - 16.6.1), backs up a system app bundle into
`<backup-dir>/<bundleID>-<UTCstamp>/<Name>.app`, and replaces the target
executable with the Lantern Helper executable while keeping the target's
identity, name and icons. Root access ends when the command exits. The binary
has arm64 and arm64e slices; `build-helpers.sh` links the arm64e slice with
LLVM 24's `ld64.lld` (see `docs/DECISIONS.md`).

Progress steps include `device_check`, `kernelcache`, `patchfind`, `kfd`,
`unsandbox`, `resolve_target`, `backup` (detail includes the backup path, item
count and `infoPlist=1`), `plist_merge` (read-back check that
`CFBundleIdentifier` and `CFBundleExecutable` are unchanged and how many helper
keys were added), `replace`, and `restore`. A failed merge rolls the backup
back and exits 46. The takeover writes a `.LanternTips` marker with three
lines: `LANTERN_TIPS_V1`, the helper bundle ID, and the backup path. The
Swift layer uses the marker to rebuild the restore record when running as Tips.

Every command prints one JSON object on stdout. Progress lines on stderr use
`[step] <name> | ok=<0|1> | <detail>` and are copied into the attempt log.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Success |
| 2 | Bad arguments |
| 40 | Unsupported device (not arm64e or outside iOS 16.5.1 - 16.6.1) |
| 41 | Kernelcache download/cache failed |
| 42 | Patchfinder failed |
| 43 | kfd init failed |
| 45 | Target lookup or backup failed |
| 46 | Swap or restore failed |

### `takeover`

```
lantern-takeover takeover --target-bundle <bundleID> --helper-app <LanternHelper.app> --backup-dir <dir> --work-dir <dir> --kernel-cache <file> [--target-path <path>]
```

```json
{"ok":true,"action":"takeover","mode":"kfd-landa-indirect","targetBundleID":"com.apple.tips","targetAppPath":"/Applications/Tips.app","backupPath":".../TipsBackup/com.apple.tips-<stamp>/Tips.app","installedExecutable":"Tips","helperBundleID":"com.lantern.helper","markerPath":"/Applications/Tips.app/.LanternTips","kernelCache":".../kernelcache"}
```

### `restore`

```
lantern-takeover restore --target-bundle <bundleID> --backup <backup.app> --work-dir <dir> --kernel-cache <file> [--target-path <path>]
```

```json
{"ok":true,"action":"restore","targetBundleID":"com.apple.tips","targetAppPath":"/Applications/Tips.app","backupPath":".../Tips.app","restoredBundleID":"com.apple.tips","kernelCache":".../kernelcache"}
```

### `version`

```json
{"ok":true,"version":"1.0.0"}
```

## `lantern-coretrust` commands

Prints plain text lines on stdout and returns 0 on success. Errors are
written to stderr with a non-zero exit code (10 = template unavailable).

```
lantern-coretrust version
lantern-coretrust sign --mode adhoc|coretrust --app <bundle.app> --entitlements <plist> [--template-file <path>] [--template-binary <path>]
```

Signing behaviour:

- All Mach-O files in the bundle (main executable, frameworks, dylibs,
  app extensions, helpers) are signed.
- The main executable gets the entitlements from `--entitlements` plus
  `com.apple.private.security.container-required = <bundleID>` when that
  key is absent, following the TrollStore reference for CoreTrust
  container behaviour.
- Nested bundles (`.appex`, `.framework`) get their own existing
  entitlements plus their own `container-required` entry. Other nested
  Mach-O files keep their existing entitlements.
- Encrypted main binary: error (exit 20). Encrypted nested binary: skip
  with a warning and exit 0 only if all main/nested bundle binaries were
  signed.
- Fat binaries are replaced by their signed arm64 slice (same as the
  reference behaviour: only the preferred slice can run).
