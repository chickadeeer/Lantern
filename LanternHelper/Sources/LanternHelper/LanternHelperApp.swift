#if canImport(SwiftUI) && canImport(UIKit)
import SwiftUI

@main
struct LanternHelperApp: App {
    @StateObject private var model = HelperModel()

    var body: some Scene {
        WindowGroup {
            HelperRootView()
                .environmentObject(model)
                .onAppear { model.start() }
        }
    }
}
#endif
