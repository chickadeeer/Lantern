import Foundation

/// Credits shown in the apps' About screens and in README.md.
public enum LanternCredits {
    public static let trollInstallerXName = "TrollInstallerX"
    public static let trollInstallerXAuthor = "alfiecg24"
    public static let trollInstallerXLicense = "MIT License"
    public static let trollInstallerXURL = URL(string: "https://github.com/alfiecg24/TrollInstallerX")!
    public static let kfdURL = URL(string: "https://github.com/felix-pb/kfd")!

    /// Short notice used in About sections.
    public static let stageOneNotice =
        "Stage 1 (the kernel step that takes over Tips) uses code ported from TrollInstallerX by alfiecg24, MIT License. TrollInstallerX contains kfd by felix-pb (MIT License). See THIRD_PARTY_NOTICES.md in the Lantern source repository."

    /// One-line credit for footers and README.
    public static let creditLine =
        "TrollInstallerX by alfiecg24 (MIT License) — kernel step ported for the Tips takeover."
}
