#if canImport(SwiftUI) && canImport(UIKit)
import SwiftUI
import LanternCore

struct LogsView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Button {
                        model.exportLogs()
                    } label: {
                        Label("Export all logs as one file", systemImage: "square.and.arrow.up")
                    }
                } footer: {
                    Text("Logs are JSON lines, one file per install attempt. Old attempts are removed when the total size hits the cap.")
                }

                Section("Install attempts") {
                    if model.logSummaries.isEmpty {
                        Text("No attempts logged yet.").font(.footnote).foregroundStyle(.secondary)
                    }
                    ForEach(model.logSummaries) { summary in
                        NavigationLink {
                            LogDetailView(summary: summary)
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    Text(summary.appName ?? summary.ipaPath.map { URL(fileURLWithPath: $0).lastPathComponent } ?? summary.id)
                                        .font(.headline)
                                    Spacer()
                                    Text(summary.outcome ?? "incomplete")
                                        .font(.caption)
                                        .foregroundStyle(summary.outcome == "success" ? .green : .orange)
                                }
                                Text(summary.startedAt?.formatted(date: .abbreviated, time: .shortened) ?? summary.id)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                if let sha = summary.sha256 {
                                    Text("SHA-256 \(sha.prefix(24))…").font(.caption2.monospaced()).foregroundStyle(.secondary)
                                }
                                Text("\(summary.byteSize) bytes · path \(summary.usedPath ?? "—")")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                Section {
                    if model.panicReports.isEmpty {
                        Text("No kernel panic or crash reports found in readable report folders.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    ForEach(model.panicReports) { report in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Image(systemName: report.kind == .panic ? "exclamationmark.octagon.fill" : "exclamationmark.triangle")
                                    .foregroundStyle(report.kind == .panic ? .red : .orange)
                                Text(report.fileName).font(.caption.bold())
                                Spacer()
                                if let date = report.modifiedAt {
                                    Text(date.formatted(date: .abbreviated, time: .shortened))
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Text(report.summary).font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    HStack {
                        Text("Kernel panic and crash reports")
                        Spacer()
                        Button("Rescan") { model.refreshPanicReports() }.font(.caption)
                    }
                }
            }
            .navigationTitle("Logs")
            .onAppear { model.refreshLogs() }
            .sheet(item: $model.exportFile) { file in
                ShareSheet(url: file.url)
            }
        }
    }
}

struct LogDetailView: View {
    @EnvironmentObject var model: AppModel
    let summary: AttemptLogSummary

    var body: some View {
        List {
            Section("Events") {
                let events = model.events(for: summary)
                if events.isEmpty {
                    Text("No parseable events.").font(.caption).foregroundStyle(.secondary)
                }
                ForEach(Array(events.enumerated()), id: \.offset) { _, event in
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Text(event.kind).font(.caption.bold().monospaced())
                            Spacer()
                            Text(event.timestamp.formatted(date: .omitted, time: .standard))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        if let message = event.message, !message.isEmpty {
                            Text(message).font(.caption).foregroundStyle(.secondary)
                        }
                        ForEach(event.fields.keys.sorted(), id: \.self) { key in
                            Text("\(key): \(event.fields[key] ?? "")")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            Section("Raw JSON lines") {
                Text(model.logText(for: summary))
                    .font(.caption2.monospaced())
                    .textSelection(.enabled)
            }
        }
        .navigationTitle("Attempt \(summary.id)")
        .navigationBarTitleDisplayMode(.inline)
    }
}

#endif
