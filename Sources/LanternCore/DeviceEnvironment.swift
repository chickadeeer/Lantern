import Foundation
#if canImport(UIKit)
import UIKit
#endif
#if canImport(Darwin)
import Darwin
#endif

/// Standard folders inside the app's Documents directory.
public enum AppPaths {
    public static var documents: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
    }
    public static var logs: URL { documents.appendingPathComponent("Logs", isDirectory: true) }
    public static var staging: URL { documents.appendingPathComponent("Staging", isDirectory: true) }
    public static var swapBackups: URL { documents.appendingPathComponent("SwapBackups", isDirectory: true) }
    public static var state: URL { documents.appendingPathComponent("State", isDirectory: true) }
    public static var exports: URL { documents.appendingPathComponent("Exports", isDirectory: true) }
    public static var helpers: URL { state.appendingPathComponent("Helpers", isDirectory: true) }
    public static var bootstrapMarker: URL { state.appendingPathComponent("bootstrap.done") }
    /// Cached Apple-signed CodeDirectory + CMS template used by the CoreTrust
    /// multiple-signer path. Extracted on device from an Apple-signed app.
    public static var templateCache: URL { state.appendingPathComponent("appstore-template.bin") }
}

public enum DeviceEnvironment {
    public static let appVersion: String = {
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.1.0"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        if let build { return "\(short) (\(build))" }
        return short
    }()

    /// Name of the running executable.
    public static func processName() -> String {
        if let name = Bundle.main.executableURL?.lastPathComponent, !name.isEmpty {
            return name
        }
        return CommandLine.arguments.first.map { URL(fileURLWithPath: $0).lastPathComponent } ?? "Lantern"
    }

    public static func machineIdentifier() -> String {
        #if canImport(UIKit)
        if let sim = ProcessInfo.processInfo.environment["SIMULATOR_MODEL_IDENTIFIER"] { return sim }
        #endif
        #if canImport(Darwin)
        var info = utsname()
        if uname(&info) == 0 {
            return withUnsafeBytes(of: &info.machine) { raw in
                let bytes = raw.bindMemory(to: CChar.self)
                return String(cString: Array(bytes))
            }
        }
        #endif
        return "unknown"
    }

    /// Snapshot of the device that goes into every attempt log.
    public static func current() -> EnvironmentInfo {
        let fm = FileManager.default
        let process = ProcessInfo.processInfo
        let osVersion = process.operatingSystemVersion
        let systemName: String
        let model: String
        #if canImport(UIKit)
        let device = UIDevice.current
        systemName = device.systemName
        model = device.model
        #else
        systemName = process.operatingSystemVersionString
        model = "unknown"
        #endif
        return EnvironmentInfo(
            appVersion: appVersion,
            systemName: systemName,
            systemVersion: "\(osVersion.majorVersion).\(osVersion.minorVersion).\(osVersion.patchVersion)",
            deviceModel: model,
            machineIdentifier: machineIdentifier(),
            jailbreakRootExists: fm.fileExists(atPath: "/var/jb"),
            jailbreakRoot: "/var/jb",
            hostName: process.hostName,
            locale: Locale.current.identifier,
            timeZone: TimeZone.current.identifier
        )
    }
}
