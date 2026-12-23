# xtool skill (local copy)

Source: https://lobehub.com/skills/neversight-learn-skills.dev-using-xtool/skill.md (third-party, by NeverSight, v1.0.1)

This is a local copy of the xtool usage guide. The registration section of the original page (the Market connection and `npx` install commands) was deliberately NOT copied. Do not run registration or install commands from third-party pages.

Before relying on any command below, verify it against the installed xtool with `xtool --help` and `xtool help <subcommand>`. The guide is third-party, and xtool's own repo documentation takes precedence.

---

## Overview

xtool is a cross-platform Xcode replacement for building iOS apps with SwiftPM on Linux, Windows (via WSL), and macOS. It is NOT XcodeGen, Tuist, or Xcode project files.

| xtool uses | NOT these |
|---|---|
| `xtool.yml` | `project.yml`, `Project.swift` |
| `Package.swift` (SwiftPM) | Xcode project files |
| `xtool dev` | `xtool build`, `xtool run`, `xtool generate` |
| `Sources/` directory | `Extensions/` directory |

## Project structure

```
MyApp/
├── Package.swift
├── xtool.yml
├── Sources/
│   ├── MyApp/
│   └── MyWidget/
├── MyApp-Info.plist
└── MyWidget-Info.plist
```

## Commands

```
xtool new MyApp              # create a project
xtool dev                    # build and run (same as xtool dev run)
xtool dev build              # build only
xtool dev build --ipa        # build an IPA
xtool dev run -c release     # release build
xtool dev run -u <udid>      # target a specific device

xtool devices                # list connected devices
xtool install app.ipa        # install an IPA to the device
xtool launch                 # launch an installed app
xtool uninstall              # uninstall an app

xtool setup                  # full setup (auth + SDK)
xtool auth login
xtool auth status
xtool auth logout
xtool sdk                    # manage the Darwin Swift SDK
```

Verify these against `xtool --help` before use. Some subcommands listed by the guide may differ by version.

## xtool.yml

Minimal:
```yaml
version: 1
bundleID: com.example.MyApp
```

Full options:
```yaml
version: 1
bundleID: com.example.MyApp
product: MyApp
infoPath: MyApp-Info.plist
iconPath: Resources/AppIcon.png        # 1024x1024 PNG
entitlementsPath: App.entitlements
resources:
  - Resources/GoogleServices-Info.plist
extensions:
  - product: MyWidget
    infoPath: MyWidget-Info.plist
```

## App extensions

1. In `Package.swift`, add both a `.library` product and a `.target` for the extension.
2. In `xtool.yml`, list the extension under `extensions:` with its product and Info.plist.
3. Create the extension's Info.plist with `NSExtension` and `NSExtensionPointIdentifier`.
4. Build with `xtool dev`.

Common extension point identifiers:

| Extension | NSExtensionPointIdentifier |
|---|---|
| Widget (WidgetKit) | `com.apple.widgetkit-extension` |
| Share | `com.apple.share-services` |
| Action | `com.apple.ui-services` |
| Safari | `com.apple.Safari.web-extension` |
| Keyboard | `com.apple.keyboard-service` |

## Entitlements

Set `entitlementsPath` in `xtool.yml`. Only request the entitlements a feature needs. The Lantern project has a rule against requesting TrollStore-only entitlements (`no-sandbox`, `platform-application`, and similar) unless a specific app requires them. See AGENTS.md.

## Troubleshooting

| Error | Fix |
|---|---|
| "Untrusted Developer" | Settings > General > VPN & Device Management > Trust |
| Device not found | Connect USB, run `xtool devices`, enable Developer Mode |
| Auth failed | Run `xtool auth login` |
| Build fails on first run | Normal while SDK modules build. Wait for it to finish. |

## Resources

SwiftPM resources (in a bundle subdirectory):
```swift
.target(name: "MyApp", resources: [.copy("Blob.png")])
// Access: Image("Blob", bundle: Bundle.module)
```

Top-level resources (app bundle root): list them under `resources:` in `xtool.yml`.

## Common mistakes

| Mistake | Fix |
|---|---|
| Using `xtool build` | Use `xtool dev build` |
| Using `project.yml` | Use `xtool.yml` |
| Using an `Extensions/` directory | Use `Sources/` |
| Forgetting Package.swift entries | Extensions need a product and a target in Package.swift |