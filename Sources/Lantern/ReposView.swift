#if canImport(SwiftUI) && canImport(UIKit)
import SwiftUI
import LanternCore

struct ReposView: View {
    @EnvironmentObject var model: AppModel
    @State private var showAdd = false
    @State private var newName = ""
    @State private var newURL = ""

    var body: some View {
        NavigationStack {
            List {
                if model.repos.isEmpty {
                    Section {
                        Text("No repos yet. Add an AltStore or TrollStore-style source JSON URL. Lantern shows the apps it finds there.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                ForEach(model.repos) { repo in
                    Section {
                        if model.loadingRepos.contains(repo.id) {
                            HStack(spacing: 8) {
                                ProgressView()
                                Text("Fetching \(repo.url.absoluteString)…").font(.caption)
                            }
                        }
                        if let error = model.repoErrors[repo.id] {
                            Label(error, systemImage: "exclamationmark.triangle")
                                .font(.caption)
                                .foregroundStyle(.red)
                        }
                        let apps = model.repoApps[repo.id] ?? []
                        if !model.loadingRepos.contains(repo.id) && model.repoErrors[repo.id] == nil && apps.isEmpty {
                            Text("No apps found in this repo.").font(.caption).foregroundStyle(.secondary)
                        }
                        ForEach(apps) { app in
                            RepoAppRow(app: app) {
                                model.downloadAndEnqueue(app)
                            }
                        }
                    } header: {
                        HStack {
                            Text(repo.name)
                            Spacer()
                            Button("Refresh") { Task { await model.fetch(repo) } }
                                .font(.caption)
                            Button(role: .destructive) { model.removeRepo(repo) } label: {
                                Image(systemName: "trash")
                            }
                            .font(.caption)
                        }
                    } footer: {
                        Text(repo.url.absoluteString).font(.caption2)
                    }
                }
            }
            .navigationTitle("Repos")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Add repo") { showAdd = true }
                }
            }
            .alert("Add repo", isPresented: $showAdd) {
                TextField("Name (optional)", text: $newName)
                TextField("https://example.com/apps.json", text: $newURL)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Button("Cancel", role: .cancel) { newName = ""; newURL = "" }
                Button("Add") {
                    model.addRepo(name: newName, urlString: newURL)
                    newName = ""
                    newURL = ""
                }
            } message: {
                Text("Enter the URL of an AltStore or TrollStore-style source JSON.")
            }
        }
    }
}

struct RepoAppRow: View {
    let app: RepoApp
    let queue: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            AsyncImage(url: app.iconURL) { image in
                image.resizable().scaledToFit()
            } placeholder: {
                Image(systemName: "app.dashed").foregroundStyle(.secondary)
            }
            .frame(width: 40, height: 40)
            .clipShape(RoundedRectangle(cornerRadius: 8))

            VStack(alignment: .leading, spacing: 2) {
                Text(app.name).font(.headline)
                Text([app.version.map { "v\($0)" }, app.developerName].compactMap { $0 }.joined(separator: " · "))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if let desc = app.localizedDescription ?? app.versionDescription, !desc.isEmpty {
                    Text(desc).font(.caption2).foregroundStyle(.secondary).lineLimit(2)
                }
            }
            Spacer()
            Button {
                queue()
            } label: {
                Label("Get", systemImage: "arrow.down.circle")
            }
            .buttonStyle(.borderless)
            .font(.caption)
        }
    }
}

#endif
