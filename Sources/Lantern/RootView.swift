#if canImport(SwiftUI) && canImport(UIKit)
import SwiftUI

struct RootView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        TabView {
            AppsView()
                .tabItem { Label("Apps", systemImage: "square.and.arrow.down") }
            ReposView()
                .tabItem { Label("Repos", systemImage: "globe") }
            QueueView()
                .tabItem { Label("Queue", systemImage: "list.bullet") }
            SwapsView()
                .tabItem { Label("Swaps", systemImage: "arrow.triangle.2.circlepath") }
            LogsView()
                .tabItem { Label("Logs", systemImage: "doc.text.magnifyingglass") }
        }
        .overlay(alignment: .bottom) {
            VStack(spacing: 4) {
                if let busy = model.busyMessage {
                    BannerOverlay(text: busy) {}
                }
                if let banner = model.banner {
                    BannerOverlay(text: banner) { model.banner = nil }
                }
                if let status = model.helperStatus {
                    BannerOverlay(text: status) { model.helperStatus = nil }
                }
            }
        }
    }
}

#endif
