// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import SwiftUI

/// One journaled event the user can revisit — an error or an informational
/// message (the journal covers both; the screen filters by `severity`).
/// `title` names the class of event, `summary` is the one-line text the
/// banner showed, and `details` is the technical trail the user must CHOOSE
/// to see — never shown by default. `contact` and `context` are reserved
/// for support routing; they are nil until a source provides them, and the
/// journal renders them only when present.
struct ErrorJournalEntry: Codable, Identifiable, Equatable {
    let id: Int64
    let timestamp: Double
    let title: String
    let summary: String
    var severity: JournalSeverity = .error
    var details: String?
    var contact: String?
    var context: String?
}

/// A journal entry's class: a failure, or an informational message.
enum JournalSeverity: String, Codable, CaseIterable {
    case error
    case info
}

/// The last N messages, newest first — the Swift port of the Kotlin
/// sample's `ErrorJournal` (the store behind the "Recent messages" menu
/// row). Errors and info messages alike used to be a transient banner and
/// nothing else: they auto-dismissed in seconds, so the user could never
/// read what happened. The journal keeps them — persisted across app
/// restarts (a JSON file in the app's Application Support directory) —
/// capped (the oldest entry falls out) — and the screen reveals the
/// technical details only on request, with severity filters
/// (errors / info / all).
///
/// The cap is the Diagnostics setting (`journalMaxEntriesStorageKey`,
/// default 10 — the one journal knob the Kotlin settings audit found
/// unexposed as a hard-coded constant). The persistence is fail-soft: a
/// corrupt or unreadable store starts an empty journal, and a write
/// failure drops the persist, never the message — the in-memory entry
/// stands whatever the disk does.
final class ErrorJournal: ObservableObject {

    /// The kept entries, newest first.
    @Published private(set) var entries: [ErrorJournalEntry] = []

    private let store: URL?
    private let defaults: UserDefaults
    private var lastId: Int64

    /// - Parameters:
    ///   - store: the JSON file to persist under; nil = memory-only (tests).
    ///   - defaults: where the capacity setting is read (`journalMaxEntriesStorageKey`).
    init(store: URL? = ErrorJournal.defaultStoreLocation(), defaults: UserDefaults = .standard) {
        self.store = store
        self.defaults = defaults
        let loaded = Self.load(from: store)
        entries = loaded
        lastId = loaded.map(\.id).max() ?? 0
    }

    /// The app-support location of the journal store (Kotlin:
    /// `filesDir/message_journal.json`).
    static func defaultStoreLocation() -> URL? {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        do {
            try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
            return base.appendingPathComponent("message_journal.json")
        } catch {
            return nil
        }
    }

    /// The persisted capacity setting's key (Diagnostics — "Error journal
    /// capacity"). Unset = the default 10.
    static let journalMaxEntriesStorageKey = "siros_error_journal_max_entries"
    static let defaultMaxEntries = 10

    /// The current cap — the setting when stored (clamped to >= 1), the
    /// default otherwise.
    var maxEntries: Int {
        if defaults.object(forKey: Self.journalMaxEntriesStorageKey) == nil {
            return Self.defaultMaxEntries
        }
        return max(1, defaults.integer(forKey: Self.journalMaxEntriesStorageKey))
    }

    /// One new entry. `details`, when given, lands verbatim (the raw
    /// engine message beside the human summary, the Kotlin flow-error
    /// record's shape).
    func record(
        title: String,
        summary: String,
        severity: JournalSeverity = .error,
        details: String? = nil,
        context: String? = nil,
        contact: String? = nil,
        timestamp: Double = Date().timeIntervalSince1970
    ) {
        lastId += 1
        let entry = ErrorJournalEntry(
            id: lastId,
            timestamp: timestamp,
            title: title,
            summary: summary,
            severity: severity,
            details: details,
            contact: contact,
            context: context
        )
        entries = ([entry] + entries).prefix(maxEntries).map { $0 }
        persist()
    }

    /// Sets and persists the journal's capacity — through the journal's
    /// OWN defaults instance, the same one [maxEntries] reads. (Writing
    /// to `UserDefaults.standard` while the journal reads an injected
    /// suite made the write invisible to the journal; in the live app the
    /// two are the same instance, so only the injection contract showed
    /// it.)
    func setMaxEntries(_ cap: Int) {
        defaults.set(max(1, cap), forKey: Self.journalMaxEntriesStorageKey)
        trimToCap()
    }

    /// Empties the journal (the screen's Clear action).
    func clear() {
        entries = []
        persist()
    }

    /// Trims to the current cap immediately — a smaller cap drops the
    /// oldest entries past it right away, not lazily at the next record
    /// (Kotlin's `setMaxEntries` trim behavior).
    func trimToCap() {
        let cap = maxEntries
        guard entries.count > cap else { return }
        entries = Array(entries.prefix(cap))
        persist()
    }

    // MARK: - Persistence (fail-soft, atomic-ish: write then rename)

    /// The persisted entries, or an empty list when nothing is readable —
    /// a corrupt store starts empty, never crashes on boot.
    private static func load(from store: URL?) -> [ErrorJournalEntry] {
        guard let store, let data = try? Data(contentsOf: store) else { return [] }
        let decoder = JSONDecoder()
        guard let loaded = try? decoder.decode([ErrorJournalEntry].self, from: data) else { return [] }
        return loaded
    }

    /// Writes the current entries, fail-soft (a failure drops the persist,
    /// never the message).
    private func persist() {
        guard let store else { return }
        let encoder = JSONEncoder()
        guard let data = try? encoder.encode(entries) else { return }
        let tmp = store.deletingLastPathComponent().appendingPathComponent(store.lastPathComponent + ".tmp")
        do {
            try data.write(to: tmp, options: .atomic)
            // Rename over the old store: a crash mid-write never truncates
            // the previous contents.
            if (try? FileManager.default.replaceItemAt(store, withItemAt: tmp)) == nil {
                _ = try? FileManager.default.moveItem(at: tmp, to: store)
            }
        } catch {
            // The in-memory entry stands whatever the disk does.
        }
    }
}
