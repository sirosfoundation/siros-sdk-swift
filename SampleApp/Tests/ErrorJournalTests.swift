// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosSampleApp

/// The message journal (the Kotlin sample's `ErrorJournal` port - the store
/// behind the menu's "Recent messages" sheet).
final class ErrorJournalTests: XCTestCase {

    private var storeURL: URL!
    private var defaults: UserDefaults!
    private var suiteName: String!

    override func setUpWithError() throws {
        suiteName = "ErrorJournalTests.\(UUID().uuidString)"
        defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        storeURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("journal-\(UUID().uuidString).json")
    }

    override func tearDown() {
        defaults.removePersistentDomain(forName: suiteName)
        try? FileManager.default.removeItem(at: storeURL)
        super.tearDown()
    }

    private func makeJournal(cap: Int? = nil) -> ErrorJournal {
        if let cap {
            defaults.set(cap, forKey: ErrorJournal.journalMaxEntriesStorageKey)
        }
        return ErrorJournal(store: storeURL, defaults: defaults)
    }

    // MARK: - Recording

    func testRecordKeepsNewestFirstAndCapsAtTheSetting() {
        let journal = makeJournal()
        for i in 1...12 {
            journal.record(title: "t", summary: "message \(i)", timestamp: Double(i))
        }
        // Default cap 10: the oldest two fell out, newest first.
        XCTAssertEqual(journal.entries.count, 10)
        XCTAssertEqual(journal.entries.first?.summary, "message 12")
        XCTAssertEqual(journal.entries.last?.summary, "message 3")
    }

    func testCapacitySettingIsReadLiveAndClamped() {
        let journal = makeJournal(cap: 2)
        journal.record(title: "t", summary: "one")
        journal.record(title: "t", summary: "two")
        journal.record(title: "t", summary: "three")
        XCTAssertEqual(journal.entries.map(\.summary), ["three", "two"])

        // A stored 0 coerces to 1, never an empty-by-accident journal.
        defaults.set(0, forKey: ErrorJournal.journalMaxEntriesStorageKey)
        XCTAssertEqual(journal.maxEntries, 1)
        journal.record(title: "t", summary: "four")
        XCTAssertEqual(journal.entries.map(\.summary), ["four"])
    }

    func testSeveritiesAndReservedFieldsRoundTrip() throws {
        let journal = makeJournal()
        journal.record(
            title: "Request failed",
            summary: "engine unreachable",
            details: "ConnectionError: refused",
            context: "flow: f-1",
            contact: "support@example.org"
        )
        journal.record(title: "Notification", summary: "2 credentials received", severity: .info)

        // The journal is newest-first (its own ordering test pins that):
        // the notification recorded last is the FIRST entry, the error
        // recorded first is the last — the error's reserved fields are
        // asserted on the error itself, not on a position.
        let error = try XCTUnwrap(journal.entries.first { $0.severity == .error })
        XCTAssertEqual(error.details, "ConnectionError: refused")
        XCTAssertEqual(error.context, "flow: f-1")
        XCTAssertEqual(error.contact, "support@example.org")
        XCTAssertEqual(journal.entries.first?.severity, .info)
    }

    // MARK: - Clear and trim

    func testClearEmptiesTheJournal() {
        let journal = makeJournal()
        journal.record(title: "t", summary: "s")
        XCTAssertFalse(journal.entries.isEmpty)
        journal.clear()
        XCTAssertTrue(journal.entries.isEmpty)
    }

    func testTrimToCapDropsOldestImmediately() {
        let journal = makeJournal(cap: 10)
        for i in 1...10 {
            journal.record(title: "t", summary: "m\(i)", timestamp: Double(i))
        }
        defaults.set(3, forKey: ErrorJournal.journalMaxEntriesStorageKey)
        journal.trimToCap()
        XCTAssertEqual(journal.entries.map(\.summary), ["m10", "m9", "m8"])
    }

    // MARK: - Persistence (fail-soft)

    func testEntriesPersistAcrossStoreReload() throws {
        let journal = makeJournal(cap: 10)
        journal.record(title: "Error", summary: "boom")
        journal.record(title: "Notification", summary: "ok", severity: .info)

        // A fresh instance over the same store reads the same entries.
        let reloaded = makeJournal()
        XCTAssertEqual(reloaded.entries.count, 2)
        XCTAssertEqual(reloaded.entries.first?.summary, "ok")
        XCTAssertEqual(reloaded.entries.first?.severity, .info)
        XCTAssertEqual(reloaded.entries.last?.summary, "boom")
        // Ids keep climbing after a reload - no collision with persisted ids.
        reloaded.record(title: "t", summary: "third")
        XCTAssertEqual(reloaded.entries.first?.id, journal.entries.first!.id + 1)
    }

    func testCorruptStoreStartsEmptyNeverCrashes() throws {
        try Data("not json at all".utf8).write(to: storeURL)
        let journal = makeJournal()
        XCTAssertTrue(journal.entries.isEmpty)
        // Recording still works and repairs the store.
        journal.record(title: "t", summary: "after corrupt")
        let reloaded = makeJournal()
        XCTAssertEqual(reloaded.entries.first?.summary, "after corrupt")
    }

    func testMemoryOnlyJournalNeverTouchesDisk() {
        let journal = ErrorJournal(store: nil, defaults: defaults)
        journal.record(title: "t", summary: "s")
        XCTAssertEqual(journal.entries.count, 1)
    }

    // MARK: - The view-model funnels

    @MainActor
    func testSetErrorAndSetInfoJournalThroughTheFunnel() {
        let vm = WalletViewModel()
        // The VM's own journal persists to the app's real store - swap in a
        // memory-only one (it is a mutable `lazy var`) so the funnel test
        // never touches it.
        vm.errorJournal = ErrorJournal(store: nil, defaults: defaults)

        vm.setError("something broke", context: "test error")
        vm.setInfo("all good", context: "test info")

        XCTAssertEqual(vm.errorJournal.entries.count, 2)
        XCTAssertEqual(vm.errorJournal.entries.first?.severity, .info)
        XCTAssertEqual(vm.errorJournal.entries.first?.summary, "all good")
        XCTAssertEqual(vm.errorJournal.entries.first?.context, "test info")
        XCTAssertEqual(vm.errorJournal.entries.last?.severity, .error)
        XCTAssertEqual(vm.errorJournal.entries.last?.summary, "something broke")
        XCTAssertEqual(vm.errorJournal.entries.last?.context, "test error")
        XCTAssertTrue(vm.showError)
        XCTAssertTrue(vm.showInfo)

        // The banner clears without touching the journal.
        vm.clearError()
        vm.clearInfo()
        XCTAssertEqual(vm.errorJournal.entries.count, 2)
    }

    @MainActor
    func testUpdateJournalMaxEntriesPersistsAndTrims() {
        let vm = WalletViewModel()
        vm.errorJournal = ErrorJournal(store: nil, defaults: defaults)
        for i in 1...8 {
            vm.errorJournal.record(title: "t", summary: "m\(i)", timestamp: Double(i))
        }
        vm.updateJournalMaxEntries(3)

        XCTAssertEqual(defaults.integer(forKey: ErrorJournal.journalMaxEntriesStorageKey), 3)
        XCTAssertEqual(vm.errorJournal.entries.map(\.summary), ["m8", "m7", "m6"])
    }
}
