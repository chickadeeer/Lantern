import Foundation
import CLanternZ

/// Result of running one external helper command.
public struct CommandResult: Codable, Hashable, Sendable {
    public var executable: String
    public var arguments: [String]
    public var exitCode: Int32?
    public var launched: Bool
    public var stdout: String
    public var stderr: String
    public var launchError: String?
    public var timedOut: Bool

    public init(executable: String, arguments: [String], exitCode: Int32? = nil,
                launched: Bool = false, stdout: String = "", stderr: String = "",
                launchError: String? = nil, timedOut: Bool = false) {
        self.executable = executable
        self.arguments = arguments
        self.exitCode = exitCode
        self.launched = launched
        self.stdout = stdout
        self.stderr = stderr
        self.launchError = launchError
        self.timedOut = timedOut
    }
}

/// Runs a helper binary. Tests inject a fake to avoid touching the device.
public protocol CommandRunning: Sendable {
    func run(executable: String, arguments: [String], timeout: TimeInterval) -> CommandResult
}

/// Real runner. Uses posix_spawn through the C shim, so it works the same on
/// Linux (tests) and on iOS (where Foundation.Process is not available).
public struct DefaultCommandRunner: CommandRunning {
    public init() {}

    public func run(executable: String, arguments: [String], timeout: TimeInterval = 120) -> CommandResult {
        guard FileManager.default.isExecutableFile(atPath: executable) else {
            return CommandResult(executable: executable, arguments: arguments, launched: false,
                                 launchError: "Helper not found or not executable: \(executable)")
        }
        let tmp = FileManager.default.temporaryDirectory
        let outURL = tmp.appendingPathComponent("lantern-out-\(UUID().uuidString)")
        let errURL = tmp.appendingPathComponent("lantern-err-\(UUID().uuidString)")
        defer {
            try? FileManager.default.removeItem(at: outURL)
            try? FileManager.default.removeItem(at: errURL)
        }

        let argvStrings = [executable] + arguments
        var argv: [UnsafeMutablePointer<CChar>?] = argvStrings.map { strdup($0) }
        argv.append(nil)
        defer { for p in argv { free(p) } }

        var exitCode: Int32 = -1
        let rc = argv.withUnsafeBufferPointer { buffer -> Int32 in
            executable.withCString { exePtr in
                outURL.path.withCString { outPtr in
                    errURL.path.withCString { errPtr in
                        lantern_spawn(exePtr, buffer.baseAddress, outPtr, errPtr, timeout, &exitCode)
                    }
                }
            }
        }

        let out = (try? String(contentsOf: outURL, encoding: .utf8)) ?? ""
        let err = (try? String(contentsOf: errURL, encoding: .utf8)) ?? ""
        switch rc {
        case 0:
            return CommandResult(executable: executable, arguments: arguments, exitCode: exitCode,
                                 launched: true, stdout: String(out.prefix(16_000)),
                                 stderr: String(err.prefix(16_000)))
        case -2:
            return CommandResult(executable: executable, arguments: arguments, exitCode: nil,
                                 launched: true, stdout: String(out.prefix(16_000)),
                                 stderr: String(err.prefix(16_000)), timedOut: true)
        default:
            return CommandResult(executable: executable, arguments: arguments, exitCode: nil,
                                 launched: false, stdout: String(out.prefix(16_000)),
                                 stderr: String(err.prefix(16_000)),
                                 launchError: "Could not start \(executable)")
        }
    }
}
