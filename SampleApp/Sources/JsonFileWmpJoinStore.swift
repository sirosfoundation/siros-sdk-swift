// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import CryptoKit
import Foundation
import Security
import SirosWallet

/// The encryption boundary of the WMP join store, kept small so
/// persistence and migration are testable without a Keychain — the Kotlin
/// sample's `WmpJoinCipher` seam, mirrored.
protocol WmpJoinCipher {
    func encrypt(_ plaintext: Data) throws -> Data
    func decrypt(_ ciphertext: Data) throws -> Data
}

/// AES-256-GCM under a Keychain-held symmetric key — the iOS twin of the
/// Kotlin sample's `AndroidWmpJoinCipher` (a non-exportable
/// Android-Keystore key). The key is generated once (256-bit, CryptoKit)
/// and stored as a `kSecClassGenericPassword` Keychain item marked
/// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` and
/// non-synchronizable — never in UserDefaults, never in a file. A fresh
/// nonce is drawn per encryption: the wire form is CryptoKit's `combined`
/// (nonce ‖ ciphertext ‖ GCM tag), so the file on disk is ciphertext
/// through and through.
///
/// Security review #379 (HIGH): the store's records carry the WMP
/// **resumption token** (the bearer credential that resumes the wallet's
/// MLS/WMP group session with the engine) and the invited AS's
/// **dynamic-client-registration secret** — they never appear in
/// plaintext files, exactly the Kotlin twin's invariant.
struct KeychainWmpJoinCipher: WmpJoinCipher {

    private let service: String
    private let account: String

    init(
        service: String = "org.siros.sdk.sample.wmp-join-cipher",
        account: String = "v1"
    ) {
        self.service = service
        self.account = account
    }

    /// Loads the key, creating and storing it on first use. A concurrent
    /// first-use race resolves through `errSecDuplicateItem`: the loser of
    /// the `SecItemAdd` re-reads the winner's key.
    private func key() throws -> SymmetricKey {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        var readQuery = query
        readQuery[kSecReturnData as String] = true
        readQuery[kSecAttrSynchronizable as String] = false

        var item: CFTypeRef?
        var status = SecItemCopyMatching(readQuery as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data {
            return SymmetricKey(data: data)
        }
        guard status == errSecItemNotFound else {
            throw cipherError("reading the WMP join key failed (status \(status))")
        }

        let key = SymmetricKey(size: .bits256)
        let keyData = key.withUnsafeBytes { Data($0) }
        query[kSecValueData as String] = keyData
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        query[kSecAttrSynchronizable as String] = false
        status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem {
            // Another thread (or an earlier run) created it first: use theirs.
            var raced: CFTypeRef?
            let raceStatus = SecItemCopyMatching(readQuery as CFDictionary, &raced)
            if raceStatus == errSecSuccess, let data = raced as? Data {
                return SymmetricKey(data: data)
            }
        }
        guard status == errSecSuccess else {
            throw cipherError("storing the WMP join key failed (status \(status))")
        }
        return key
    }

    func encrypt(_ plaintext: Data) throws -> Data {
        let sealed = try AES.GCM.seal(plaintext, using: try key())
        guard let combined = sealed.combined else {
            throw cipherError("AES.GCM produced no combined representation")
        }
        return combined
    }

    func decrypt(_ ciphertext: Data) throws -> Data {
        let box = try AES.GCM.SealedBox(combined: ciphertext)
        return try AES.GCM.open(box, using: try key())
    }

    private func cipherError(_ message: String) -> NSError {
        NSError(
            domain: "org.siros.sdk.sample.wmp-join-cipher",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: message]
        )
    }
}

/// Joined-group persistence: provider URL, session and latest resumption
/// token. Restores resume those sessions rather than re-consuming
/// invitations.
///
/// Encrypted at rest (security review #379, HIGH): the records carry WMP
/// resumption tokens and the invited AS's dynamic client secrets, so the
/// store file is AES-GCM ciphertext under the Keychain-held key
/// (`wmp-joins.enc`, in app-private Application Support — the Kotlin
/// twin's `filesDir/wmp-joins.enc`). Resumption tokens and dynamic client
/// secrets never appear in plaintext files. The legacy plaintext
/// `wmp-joins.json` — which this store used to write straight into the
/// backup-synced `Documents/` directory — migrates on the next
/// read/write: load once, encrypt, replace the file, and delete the
/// plaintext only after the encrypted replacement exists. The public
/// shape (`load`/`save`/`remove`/`clear`) is unchanged; the UI and every
/// caller are untouched.
final class JsonFileWmpJoinStore: @unchecked Sendable {
    private struct Document: Codable {
        var joins: [WmpJoinRecord] = []
    }

    /// The encrypted store — never plaintext, never in `Documents/`.
    private let fileURL: URL
    /// The legacy plaintext file inside the store's own directory (the
    /// pre-encryption name) — migrated on first read.
    private let legacyFileURL: URL
    /// The pre-encryption store lived in `Documents/` (#379's evidence):
    /// the default init also checks there for a not-yet-migrated file.
    private let legacyDocumentsFileURL: URL?
    private let cipher: WmpJoinCipher
    private let lock = NSLock()

    /// The app's store: encrypted, in Application Support (app-private,
    /// not user-visible, not iTunes-file-shared), migrating any plaintext
    /// `Documents/wmp-joins.json` left by the pre-encryption build.
    convenience init() {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        try? FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
        let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        self.init(directory: support, cipher: KeychainWmpJoinCipher(), legacyDirectories: [documents])
    }

    /// - Parameters:
    ///   - directory: where the encrypted store (and this directory's own
    ///     legacy plaintext file) live.
    ///   - cipher: the encryption boundary (tests inject a Keychain-free
    ///     cipher; production uses the Keychain-held key).
    ///   - legacyDirectories: extra places the pre-encryption plaintext
    ///     file may still sit, checked on first read.
    init(directory: URL, cipher: WmpJoinCipher = KeychainWmpJoinCipher(), legacyDirectories: [URL] = []) {
        self.fileURL = directory.appendingPathComponent("wmp-joins.enc")
        self.legacyFileURL = directory.appendingPathComponent("wmp-joins.json")
        self.legacyDocumentsFileURL = legacyDirectories.first?
            .appendingPathComponent("wmp-joins.json")
        self.cipher = cipher
    }

    func load() -> [WmpJoinRecord] {
        lock.lock()
        defer { lock.unlock() }
        return read().joins
    }

    func save(_ record: WmpJoinRecord) {
        lock.lock()
        defer { lock.unlock() }
        var document = read()
        document.joins.removeAll { $0.providerUrl == record.providerUrl }
        document.joins.append(record)
        write(document)
    }

    func remove(providerUrl: String) {
        lock.lock()
        defer { lock.unlock() }
        var document = read()
        document.joins.removeAll { $0.providerUrl == providerUrl }
        write(document)
    }

    func clear() {
        lock.lock()
        defer { lock.unlock() }
        try? FileManager.default.removeItem(at: fileURL)
        deleteLegacy()
    }

    // MARK: - Read/migrate

    /// The encrypted store, the legacy plaintext migrating in, or an empty
    /// document. A missing, corrupt or tampered store is simply an empty
    /// store (fail-soft); the legacy plaintext file is deleted only after
    /// the encrypted replacement has been written successfully — and an
    /// UNREADABLE legacy file is deleted too: never leave a partially
    /// readable plaintext token file behind (the Kotlin migration's rule).
    private func read() -> Document {
        if let data = try? Data(contentsOf: fileURL) {
            guard let plaintext = try? cipher.decrypt(data),
                  let document = try? JSONDecoder().decode(Document.self, from: plaintext) else {
                return Document()
            }
            return document
        }
        guard let legacy = readLegacy() else { return Document() }
        // write() deletes the legacy plaintext itself, and only once the
        // encrypted replacement exists on disk (below) - never before.
        _ = write(legacy)
        return legacy
    }

    /// The first readable legacy plaintext document, deleting any legacy
    /// file that exists but cannot be read.
    private func readLegacy() -> Document? {
        var legacy: Document?
        for url in [legacyFileURL, legacyDocumentsFileURL].compactMap({ $0 })
        where FileManager.default.fileExists(atPath: url.path) {
            if let data = try? Data(contentsOf: url),
               let document = try? JSONDecoder().decode(Document.self, from: data) {
                legacy = document
            } else {
                try? FileManager.default.removeItem(at: url)
            }
        }
        return legacy
    }

    // MARK: - Write

    /// Encrypted write only. A failed encode, encrypt or file write drops
    /// the persist - never the secret, never a plaintext fallback (#379) -
    /// and the legacy plaintext is deleted ONLY once the encrypted
    /// replacement exists on disk (the Kotlin migration's ordering: the
    /// plaintext is never removed while the encrypted file failed to land).
    @discardableResult
    private func write(_ document: Document) -> Bool {
        guard let data = try? JSONEncoder().encode(document),
              let encrypted = try? cipher.encrypt(data) else { return false }
        do {
            try encrypted.write(to: fileURL, options: .atomic)
        } catch {
            return false
        }
        deleteLegacy()
        return true
    }

    private func deleteLegacy() {
        try? FileManager.default.removeItem(at: legacyFileURL)
        if let legacyDocumentsFileURL {
            try? FileManager.default.removeItem(at: legacyDocumentsFileURL)
        }
    }
}
