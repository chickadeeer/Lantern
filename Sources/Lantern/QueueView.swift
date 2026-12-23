#if canImport(SwiftUI) && canImport(UIKit)
import SwiftUI
import LanternCore

struct QueueView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        NavigationStack {
            List {
                Section {
                    if model.queue.isEmpty {
                        Text("Queue is empty. Pick IPAs in Apps or Repos to install them in the background.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    ForEach(model.queue) { item in
                        QueueRow(item: item)
                    }
                } header: {
                    HStack {
                        Text("Install queue")
                        Spacer()
                        if model.queue.contains(where: { $0.status == .succeeded || $0.status == .cancelled }) {
                            Button("Clear finished") { model.clearFinished() }
                                .font(.caption)
                        }
                    }
                } footer: {
                    Text("Each install attempt writes its own JSON-lines log. CoreTrust is tried first. Ad-hoc is the backup for the same app.")
                }

                if !model.snapshots.isEmpty {
                    Section("Snapshots before install") {
                        ForEach(model.snapshots.prefix(10)) { snap in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(snap.appDisplayName).font(.caption.bold())
                                Text("\(snap.bundleIdentifier ?? "unknown bundle") · \(snap.date.formatted(date: .abbreviated, time: .shortened))")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                Text(snap.existedBefore ? "Existed before: \(snap.installedAppPath ?? "yes")" : "New install (not installed before)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            .navigationTitle("Queue")
        }
    }
}

struct QueueRow: View {
    @EnvironmentObject var model: AppModel
    let item: QueueItem

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                statusIcon
                Text(item.appName ?? URL(fileURLWithPath: item.ipaPath).deletingPathExtension().lastPathComponent)
                    .font(.headline)
                Spacer()
                Text(item.status.rawValue.capitalized)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if let bundleID = item.bundleIdentifier {
                Text(bundleID).font(.caption2).foregroundStyle(.secondary)
            }
            HStack(spacing: 12) {
                Text("Attempts: \(item.attempts)").font(.caption2).foregroundStyle(.secondary)
                if let path = item.usedPath {
                    Text("Path: \(path.displayName)").font(.caption2).foregroundStyle(.secondary)
                }
            }
            if let error = item.lastError {
                Text(error).font(.caption).foregroundStyle(.red)
            }
            HStack(spacing: 12) {
                if item.status == .running {
                    ProgressView().scaleEffect(0.7)
                }
                if item.canRetry {
                    Button("Retry") { model.retry(item) }
                        .font(.caption)
                }
                if item.status == .queued || item.status == .failed {
                    Button("Cancel") { model.cancel(item) }
                        .font(.caption)
                }
                if item.status != .running {
                    Button("Remove", role: .destructive) { model.remove(item) }
                        .font(.caption)
                }
            }
        }
        .padding(.vertical, 2)
    }

    @ViewBuilder
    private var statusIcon: some View {
        switch item.status {
        case .queued: Image(systemName: "clock").foregroundStyle(.secondary)
        case .running: Image(systemName: "arrow.down.circle").foregroundStyle(.blue)
        case .succeeded: Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
        case .failed: Image(systemName: "xmark.octagon.fill").foregroundStyle(.red)
        case .cancelled: Image(systemName: "minus.circle").foregroundStyle(.secondary)
        }
    }
}

#endif
