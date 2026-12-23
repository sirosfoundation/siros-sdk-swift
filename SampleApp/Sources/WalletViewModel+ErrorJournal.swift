// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// The journal's view-model wiring: the INFO funnel (`setInfo`, Kotlin's
/// `reportInfo`) and the journal-cap setting. The ERROR funnel is
/// `setError` itself (WalletViewModel.swift); the store is `errorJournal`.
extension WalletViewModel {

    /// The INFO funnel: a non-error confirmation journalled alongside the
    /// errors (severity INFO) and shown as the info banner. The journal
    /// covers both classes; the screen filters by severity. Callers that
    /// used to assign `infoMessage`/`showInfo` directly go through here so
    /// the message is kept, not just flashed.
    func setInfo(
        _ message: String,
        title: String = localizedString("journal.titleInfo"),
        details: String? = nil,
        context: String? = nil
    ) {
        infoMessage = message
        showInfo = true
        errorJournal.record(
            title: title,
            summary: message,
            severity: .info,
            details: details,
            context: context
        )
    }

    /// Sets and persists the journal's capacity (the Diagnostics setting);
    /// the journal trims immediately — a smaller cap drops the oldest
    /// entries past it right away, not lazily at the next record.
    func updateJournalMaxEntries(_ cap: Int) {
        let clamped = max(1, cap)
        UserDefaults.standard.set(clamped, forKey: ErrorJournal.journalMaxEntriesStorageKey)
        errorJournal.trimToCap()
    }
}
