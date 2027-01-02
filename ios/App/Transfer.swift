import AmanfoldKit
import SwiftUI
import UniformTypeIdentifiers

private let maxFile = 40 * 1024 * 1024

/// The chosen file's bytes, refusing one over the limit before reading it.
private func read(_ url: URL) throws -> Data {
    let scoped = url.startAccessingSecurityScopedResource()
    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
    if let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size > maxFile {
        throw AmanfoldError.Import(reason: "too_large")
    }
    return try Data(contentsOf: url)
}

private struct Count: View {
    let label: String
    let n: Int
    var body: some View {
        if n > 0 {
            HStack {
                Text(L(label))
                Spacer()
                Text(n, format: .number).font(.af(.body, semibold: true))
            }
        }
    }
}

struct ImportView: View {
    @EnvironmentObject var session: AmanfoldSession
    @State private var picking = false
    @State private var busy = false
    @State private var error: String?
    /// An encrypted backup waiting for its password.
    @State private var locked: Data?
    @State private var password = ""
    @State private var file: ImportFile?
    @State private var found: ImportSummary?
    @State private var done: ImportDone?
    /// "" is the personal vault: never a shared one unless chosen here.
    @State private var vaultId = ""

    private var shared: [VaultTag] { session.vaults().filter { $0.shared && !$0.readOnly } }

    var body: some View {
        Form {
            if let done {
                Section(L("import_done")) {
                    Count(label: "import_added", n: done.added)
                    Count(label: "import_duplicates", n: done.duplicates)
                    Count(label: "import_failed", n: done.failed)
                }
                if found?.source != "Amanfold" { Section { Banner(L("import_after")) } }
                Section { Button(L("import_another"), action: reset) }
            } else if let found {
                preview(found)
            } else {
                choose
            }
        }
        .navigationTitle(L("import_title"))
        // Any type: iOS does not know .1pux or .amanfold files.
        .fileImporter(isPresented: $picking, allowedContentTypes: [.data]) { result in
            work {
                let url = try result.get()
                let data = try await Task.detached { try read(url) }.value
                locked = nil
                if importNeedsPassword(data: data) { locked = data } else { try await open(data, nil) }
            }
        }
    }

    @ViewBuilder private var choose: some View {
        Section {
            Text(L("import_body"))
            Text(L("import_how")).font(.af(.footnote)).foregroundStyle(Brand.muted)
        }
        Section {
            if let locked {
                SecretField(L("import_backup_password"), text: $password)
                Button(busy ? L("working") : L("continue_")) { work { try await open(locked, password) } }
                    .disabled(busy || password.isEmpty)
            }
            if let error { Banner(error, danger: true) }
            Button(busy && locked == nil ? L("working") : L("choose_file")) { picking = true }.disabled(busy)
        }
    }

    @ViewBuilder private func preview(_ s: ImportSummary) -> some View {
        Section(L("import_found", s.source)) {
            Count(label: "logins", n: Int(s.logins))
            Count(label: "cards", n: Int(s.cards))
            Count(label: "secure_notes", n: Int(s.notes))
            Count(label: "other_items", n: Int(s.others))
        }
        if !s.notices.isEmpty {
            Section {
                DisclosureGroup(L("import_notices", s.notices.count)) {
                    ForEach(Array(s.notices.enumerated()), id: \.offset) { _, n in
                        Text(verbatim: noticeText(n)).font(.af(.footnote))
                    }
                }
            }
        }
        Section {
            if !shared.isEmpty {
                Picker(L("import_vault"), selection: $vaultId) {
                    Text(L("personal_vault")).tag("")
                    ForEach(shared, id: \.id) { v in Text(verbatim: vaultName(v.name)).tag(v.id) }
                }
            }
            if let error { Banner(error, danger: true) }
            Button(busy ? L("working") : L("import_run")) {
                work {
                    guard let file else { return }
                    done = try await session.importFile(file, to: vaultId.isEmpty ? nil : vaultId)
                }
            }
            .disabled(busy)
        }
    }

    private func noticeText(_ n: ImportNotice) -> String {
        let why: String
        switch n.kind {
        case "passkey": why = L("notice_passkey")
        case "attachment": why = L("notice_attachment")
        case "too_large": why = L("notice_too_large")
        case "trashed": why = L("notice_trashed")
        default: why = L("notice_empty")
        }
        // Isolated, so a title in the other direction cannot reorder the line.
        return "\u{2068}\(n.title.isEmpty ? L("untitled") : n.title)\u{2069} (\(why))"
    }

    private func open(_ data: Data, _ pw: String?) async throws {
        let f = try await session.openImport(data, password: pw)
        found = f.summary()
        file = f
        locked = nil
        password = ""
    }

    private func reset() {
        done = nil
        found = nil
        file = nil
        error = nil
        vaultId = ""
    }

    private func work(_ body: @escaping @MainActor () async throws -> Void) {
        busy = true
        error = nil
        Task { @MainActor in
            do { try await body() } catch { self.error = problem(of: error).text }
            busy = false
        }
    }
}

/// An export handed to the system's "save to" sheet.
private struct ExportDocument: FileDocument {
    static let readableContentTypes: [UTType] = [.data]
    static let writableContentTypes: [UTType] = [.data, .json, .commaSeparatedText]
    let data: Data
    init(data: Data) { self.data = data }
    init(configuration: ReadConfiguration) throws { data = configuration.file.regularFileContents ?? Data() }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: data) }
}

struct ExportView: View {
    @EnvironmentObject var session: AmanfoldSession
    @State private var format = ExportFormat.backup
    @State private var backup1 = ""
    @State private var backup2 = ""
    @State private var understood = false
    @State private var shared = false
    @State private var master = ""
    @State private var busy = false
    @State private var error: String?
    @State private var ready: ExportFile?
    @State private var saving = false
    @State private var done: ExportFile?

    private var isBackup: Bool { format == .backup }
    private var ok: Bool {
        !master.isEmpty && (isBackup ? backup1.unicodeScalars.count >= 10 && backup1 == backup2 : understood)
    }

    var body: some View {
        Form {
            if let done {
                Section {
                    Text(L("export_done", Int(done.items)))
                    if done.leftOut > 0 { Text(L("export_left_out", Int(done.leftOut))) }
                    if !isBackup { Banner(L("export_warning"), danger: true) }
                }
            } else {
                options
            }
        }
        .navigationTitle(L("export_title"))
        .fileExporter(isPresented: $saving, document: ready.map { ExportDocument(data: $0.data) },
                      contentType: contentType, defaultFilename: fileName) { result in
            switch result {
            case .success: done = ready
            case .failure(let e): error = problem(of: e).text
            }
            ready = nil
        }
    }

    @ViewBuilder private var options: some View {
        Section {
            Text(L("export_body"))
            Picker(L("export_format"), selection: $format) {
                Text(L("export_backup")).tag(ExportFormat.backup)
                Text(L("export_json")).tag(ExportFormat.json)
                Text(L("export_csv")).tag(ExportFormat.csv)
            }
            .pickerStyle(.inline)
            .onChange(of: format) { _, _ in understood = false }
        }
        Section {
            if isBackup {
                SecretField(L("export_backup_password"), text: $backup1)
                SecretField(L("export_backup_repeat"), text: $backup2)
                if !backup2.isEmpty && backup1 != backup2 { Banner(L("passwords_differ"), danger: true) }
                Text(L("export_backup_hint")).font(.af(.footnote)).foregroundStyle(Brand.muted)
            } else {
                Banner(L("export_warning"), danger: true)
                Toggle(L("export_understand"), isOn: $understood)
            }
            Toggle(L("export_shared"), isOn: $shared)
        }
        Section {
            SecretField(L("master_password"), text: $master)
            if let error { Banner(error, danger: true) }
            Button(busy ? L("working") : L("export_run"), action: run).disabled(busy || !ok)
        }
    }

    private var contentType: UTType {
        switch format {
        case .backup: return .data
        case .json: return .json
        case .csv: return .commaSeparatedText
        }
    }

    private var fileName: String {
        let day = Date().formatted(.iso8601.year().month().day())
        switch format {
        case .backup: return "amanfold-\(day).amanfold"
        case .json: return "amanfold-\(day).json"
        case .csv: return "amanfold-\(day).csv"
        }
    }

    private func run() {
        busy = true
        error = nil
        Task {
            do {
                ready = try await session.export(format, masterPassword: master, backupPassword: isBackup ? backup1 : nil, shared: shared)
                master = ""
                saving = true
            } catch {
                self.error = problem(of: error).text
            }
            busy = false
        }
    }
}
