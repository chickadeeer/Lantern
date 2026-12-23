import Foundation

/// Reads the XML (or binary) plist embedded in a CMS-signed `embedded.mobileprovision`.
public enum ProvisioningProfile {
    public static func parse(_ data: Data) throws -> ProvisioningInfo {
        let payload = try extractPlist(from: data)
        let value: PlistValue
        do {
            value = try PlistValue(plistData: payload)
        } catch {
            throw LanternError.plistParse("Provisioning profile plist could not be parsed: \(error.localizedDescription)")
        }
        guard let dict = value.dictionaryValue else {
            throw LanternError.plistParse("Provisioning profile plist root is not a dictionary")
        }

        let name = dict["Name"]?.stringValue
        let teamName = dict["TeamName"]?.stringValue
        let teamID = dict["TeamIdentifier"]?.arrayValue?.first?.stringValue
        let expiration = dict["ExpirationDate"].flatMap { value -> Date? in
            if case .date(let d) = value { return d }
            return nil
        }
        let platforms = dict["Platforms"]?.arrayValue?.compactMap(\.stringValue) ?? []
        let entitlements = dict["Entitlements"]?.dictionaryValue ?? [:]
        let appID = entitlements["application-identifier"]?.stringValue
        let isExpired = expiration.map { $0 < Date() }

        return ProvisioningInfo(
            name: name,
            teamID: teamID,
            teamName: teamName,
            applicationIdentifier: appID,
            expirationDate: expiration,
            entitlements: entitlements,
            isExpired: isExpired,
            platforms: platforms
        )
    }

    private static func extractPlist(from data: Data) throws -> Data {
        let xmlStart = Data("<?xml".utf8)
        let xmlEnd = Data("</plist>".utf8)

        if let start = data.range(of: xmlStart),
           let end = data.range(of: xmlEnd, options: [], in: start.lowerBound..<data.endIndex) {
            return data.subdata(in: start.lowerBound..<end.upperBound)
        }

        let binaryMagic = Data("bplist00".utf8)
        if let start = data.range(of: binaryMagic) {
            let candidate = data.subdata(in: start.lowerBound..<data.endIndex)
            if (try? PropertyListSerialization.propertyList(from: candidate, options: [], format: nil)) != nil {
                return candidate
            }
            return candidate
        }

        throw LanternError.plistParse("No plist payload found in provisioning profile")
    }
}
