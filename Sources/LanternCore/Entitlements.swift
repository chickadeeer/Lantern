import Foundation

/// Entitlement helpers: parsing, serializing, and flagging risky keys.
public enum Entitlements {
    /// Entitlements that need TrollStore-style signing (or a jailbreak) to be honored.
    public static let trollStoreOnlyKeys: [String] = [
        "platform-application",
        "no-sandbox",
        "com.apple.private.security.no-sandbox",
        "com.apple.private.security.no-container",
        "com.apple.private.security.container-required",
        "com.apple.private.security.storage.AppDataContainers",
        "run-unsigned-code",
    ]

    /// Additional keys that are risky to request on a normal (free or jailbroken) install.
    public static let additionalRiskyKeys: [String] = [
        "get-task-allow",
        "com.apple.private.cs.debugger",
        "task_for_pid-allow",
    ]

    /// All keys Lantern warns about.
    public static var riskyEntitlementKeys: [String] {
        trollStoreOnlyKeys + additionalRiskyKeys
    }

    /// Parse an entitlements plist (XML or binary) into a dictionary.
    public static func parse(plistData: Data) throws -> [String: PlistValue] {
        let value: PlistValue
        do {
            value = try PlistValue(plistData: plistData)
        } catch {
            throw LanternError.plistParse("Entitlements plist could not be parsed: \(error.localizedDescription)")
        }
        guard let dict = value.dictionaryValue else {
            throw LanternError.plistParse("Entitlements plist root is not a dictionary")
        }
        return dict
    }

    /// Serialize entitlements as an XML plist.
    public static func xmlData(_ entitlements: [String: PlistValue]) throws -> Data {
        let object = entitlements.mapValues(\.anyValue)
        do {
            return try PropertyListSerialization.data(fromPropertyList: object, format: .xml, options: 0)
        } catch {
            throw LanternError.plistParse("Entitlements could not be serialized: \(error.localizedDescription)")
        }
    }

    /// Present keys that need TrollStore-only signing, sorted.
    public static func containsTrollStoreOnlyKeys(_ entitlements: [String: PlistValue]) -> [String] {
        trollStoreOnlyKeys.filter { entitlements[$0] != nil }.sorted()
    }

    /// Present keys that are risky to request, sorted.
    public static func riskyKeys(_ entitlements: [String: PlistValue]) -> [String] {
        riskyEntitlementKeys.filter { entitlements[$0] != nil }.sorted()
    }

    /// Compare what an IPA asked for with what an install path grants.
    public static func comparison(requested: [String: PlistValue],
                                  granted: [String: PlistValue]) -> EntitlementComparison {
        EntitlementComparison(requested: requested, granted: granted)
    }
}
