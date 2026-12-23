// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import SwiftUI

/// The "Recent messages" journal — the Swift port of the Kotlin sample's
/// `ErrorJournalScreen`: the last N messages, newest first, with clickable
/// severity filters (All / Errors / Info — each carrying its count). Each
/// entry shows its title and one-line summary, and its technical details
/// behind an explicit "Show technical details" reveal (never shown by
/// default). The reserved contact/context lines render only when a source
/// provided them. Below the entries: the account's presentation aggregate
/// (the journal is the wallet's messages-and-activity surface), with the
/// full history one tap away.
struct ErrorJournalView: View {
    @EnvironmentObject var viewModel: WalletViewModel
    @ObservedObject var journal: ErrorJournal
    @Environment(\.dismiss) private var dismiss

    /// The severity filter: All (default), Errors, Info. Chip state
    /// survives recomposition but not the sheet's own closing — a reopen
    /// starts at All.
    @State private var filter: JournalSeverity?

    private var filtered: [ErrorJournalEntry] {
        guard let filter else { return journal.entries }
        return journal.entries.filter { $0.severity == filter }
    }

    private func count(of severity: JournalSeverity?) -> Int {
        guard let severity else { return journal.entries.count }
        return journal.entries.filter { $0.severity == severity }.count
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    // The severity filters: All / Errors / Info (clickable,
                    // the count rides each).
                    Picker(localizedString("journal.title"), selection: $filter) {
                        Text("\(localizedString("journal.filterAll")) (\(count(of: nil)))").tag(JournalSeverity?.none)
                        Text("\(localizedString("journal.filterErrors")) (\(count(of: .error)))").tag(JournalSeverity?.some(.error))
                        Text("\(localizedString("journal.filterInfo")) (\(count(of: .info)))").tag(JournalSeverity?.some(.info))
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()

                    if filtered.isEmpty {
                        Text(localizedString(journal.entries.isEmpty ? "journal.empty" : "journal.filterEmpty"))
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(filtered) { entry in
                            ErrorJournalCard(entry: entry)
                        }
                    }
                } header: {
                    Text(localizedString("journal.title"))
                }

                // The presentations, AGGREGATE: the journal is the wallet's
                // messages-and-activity surface, so it carries the account's
                // presentation totals — count, the zero-knowledge share, the
                // most recent one — with the full list one tap away in the
                // history screen. NOT a per-record list here: the journal's
                // rows are messages, not records.
                let history = viewModel.currentPresentationHistory
                Section(localizedString("settings.presentationHistory")) {
                    let zkCount = history.filter(\.zkProof).count
                    let last = history.map(\.timestamp).max()
                    Text(localizedString(zkCount > 0 ? "journal.presentationsWithZk" : "journal.presentations", history.count))
                        .font(.body.weight(.medium))
                    if let last {
                        // The presentation-history record's timestamp is Int64 epoch
                        // milliseconds (see formatTimestamp); Date wants seconds.
                        Text(localizedString("journal.lastPresentation", Self.timeFormatter.string(from: Date(timeIntervalSince1970: TimeInterval(last) / 1000))))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if !history.isEmpty {
                        Button(localizedString("journal.viewHistory")) {
                            dismiss()
                            viewModel.openHistory()
                        }
                    }
                }
            }
            .navigationTitle(localizedString("journal.title"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(localizedString("common.done")) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if !journal.entries.isEmpty {
                        Button(localizedString("journal.clear")) { journal.clear() }
                    }
                }
            }
        }
    }

    private static let timeFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .short
        formatter.timeStyle = .medium
        return formatter
    }()
}

/// One journal entry: the card shows the title, time and summary; the tap
/// reveals the technical details.
private struct ErrorJournalCard: View {
    let entry: ErrorJournalEntry
    @State private var expanded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(entry.title)
                .font(.body.weight(.semibold))
                // A failure titles in the error color; an info message in
                // the ordinary text color (the severity is the title's hue).
                .foregroundColor(entry.severity == .error ? SirosTheme.error : SirosTheme.ink)
            Text(Self.timeFormatter.string(from: Date(timeIntervalSince1970: entry.timestamp)))
                .font(.caption)
                .foregroundColor(SirosTheme.secondaryText)
            Text(entry.summary)
                .font(.subheadline)
                .foregroundColor(SirosTheme.ink)
            if expanded {
                // The technical trail the user must choose to see, the
                // reserved contact/context lines when a source provided them.
                Divider()
                if let contact = entry.contact {
                    Text(localizedString("journal.contact", contact))
                        .font(.caption)
                }
                if let context = entry.context {
                    Text(localizedString("journal.context", context))
                        .font(.caption)
                }
                Text(localizedString("journal.detailsLabel"))
                    .font(.caption)
                    .foregroundColor(SirosTheme.secondaryText)
                let details = entry.details ?? localizedString("journal.detailsNone")
                Text(details)
                    .font(.caption.monospaced())
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
                    .background(
                        RoundedRectangle(cornerRadius: 6)
                            .fill(SirosTheme.ink.opacity(0.07))
                    )
            } else {
                Text(localizedString("journal.showDetails"))
                    .font(.caption.weight(.semibold))
                    .foregroundColor(SirosTheme.brandOnPage)
            }
        }
        .contentShape(Rectangle())
        .onTapGesture { expanded.toggle() }
        .accessibilityIdentifier("error-journal-entry")
    }

    private static let timeFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .short
        formatter.timeStyle = .medium
        return formatter
    }()
}
