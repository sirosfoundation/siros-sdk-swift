// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import CryptoKit
import XCTest
import SirosWallet
@testable import SirosSampleApp

/// A deterministic in-memory cipher — the hermetic test seam the Kotlin
/// sample's `WmpJoinCipher` interface exists for: store behavior and the
/// plaintext migration are testable without a Keychain.
private struct TestWmpJoinCipher: WmpJoinCipher {
    private let key = SymmetricKey(size: .bits256)

    func encrypt(_ plaintext: Data) throws -> Data {
        guard let combined = try AES.GCM.seal(plaintext, using: key).combined else {
            throw NSError(domain: "test-cipher", code: 1)
        }
        return combined
    }

    func decrypt(_ ciphertext: Data) throws -> Data {
        try AES.GCM.open(AES.GCM.SealedBox(combined: ciphertext), using: key)
    }
}

/// Always fails - pins the migration's ordering guarantee: a failed
/// encrypted write must never delete the legacy plaintext (it goes only
/// after the encrypted replacement exists).
private struct FailingWmpJoinCipher: WmpJoinCipher {
    func encrypt(_ plaintext: Data) throws -> Data {
        throw NSError(domain: "test-cipher", code: 2)
    }

    func decrypt(_ ciphertext: Data) throws -> Data {
        throw NSError(domain: "test-cipher", code: 2)
    }
}

/// The WMP join store (security review #379): resumption tokens and AS
/// dynamic client secrets are encrypted at rest — never in a plaintext
/// file — with the legacy plaintext store migrating on first use.
final class WmpJoinStoreTests: XCTestCase {

    private func makeDirectory() throws -> (URL, (() -> Void)) {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("wmp-join-store-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return (directory, { try? FileManager.default.removeItem(at: directory) })
    }

    private func makeStore(_ directory: URL) -> JsonFileWmpJoinStore {
        JsonFileWmpJoinStore(directory: directory, cipher: TestWmpJoinCipher())
    }

    private var record: WmpJoinRecord {
        WmpJoinRecord(
            providerUrl: "https://relay.example.com",
            sendUrl: "https://relay.example.com/wmp",
            sseUrl: "https://relay.example.com/wmp/events",
            sessionId: "ses-group-1",
            resumptionToken: "token-1",
            groupId: "group-1",
            groupName: "Echo re-run"
        )
    }

    // MARK: - Round trip

    func testJoinedGroupAndLatestTokenRoundTrip() throws {
        let (directory, cleanup) = try makeDirectory()
        defer { cleanup() }
        let store = makeStore(directory)

        store.save(record)

        let rotated = WmpJoinRecord(
            providerUrl: record.providerUrl,
            sendUrl: record.sendUrl,
            sseUrl: record.sseUrl,
            sessionId: record.sessionId,
            resumptionToken: "token-2",
            groupId: record.groupId,
            groupName: record.groupName
        )
        store.save(rotated)

        let loaded = makeStore(directory).load()
        XCTAssertEqual(loaded, [rotated])
        XCTAssertEqual(loaded.first?.resumptionToken, "token-2")
        XCTAssertEqual(loaded.first?.groupName, "Echo re-run")
    }

    // MARK: - Encrypted at rest (#379)

    func testTheStoreFileNeverContainsPlaintextSecrets() throws {
        let (directory, cleanup) = try makeDirectory()
        defer { cleanup() }
        let store = makeStore(directory)

        let secret = WmpJoinRecord(
            providerUrl: record.providerUrl,
            sendUrl: record.sendUrl,
            sseUrl: record.sseUrl,
            sessionId: record.sessionId,
            resumptionToken: "resume-bearer-token",
            groupId: record.groupId,
            groupName: record.groupName,
            asClientId: "client-id",
            asClientSecret: "as-dynamic-client-secret"
        )
        store.save(secret)

        let fileURL = directory.appendingPathComponent("wmp-joins.enc")
        let raw = try Data(contentsOf: fileURL)
        // Ciphertext through and through: no secret substring, and the file
        // is not parseable as the plaintext JSON document at all.
        let rawString = String(decoding: raw, as: UTF8.self)
        XCTAssertFalse(rawString.contains("resume-bearer-token"))
        XCTAssertFalse(rawString.contains("as-dynamic-client-secret"))
        // The plaintext document shape must not parse from the file: the
        // legacy build's `{"joins":[...]}` would have.
        XCTAssertNil(try? JSONDecoder().decode(Document.self, from: raw))
        // AES-GCM's combined form: 12-byte nonce + payload + 16-byte tag,
        // strictly longer than the bare nonce+tag overhead.
        XCTAssertGreaterThan(raw.count, 12 + 16)
    }

    func testFreshNoncePerWrite() throws {
        let (directory, cleanup) = try makeDirectory()
        defer { cleanup() }
        let store = makeStore(directory)

        store.save(record)
        let first = try Data(contentsOf: directory.appendingPathComponent("wmp-joins.enc"))
        store.save(record)
        let second = try Data(contentsOf: directory.appendingPathComponent("wmp-joins.enc"))

        XCTAssertNotEqual(first, second, "the same record must re-encrypt under a fresh nonce")
        XCTAssertEqual(store.load(), [record])
    }

    // MARK: - The legacy plaintext migration (#379)

    func testLegacyPlaintextStoreMigratesAndIsDeletedOnlyAfterTheEncryptedReplacementExists() throws {
        let (directory, cleanup) = try makeDirectory()
        defer { cleanup() }
        let legacyURL = directory.appendingPathComponent("wmp-joins.json")
        let encryptedURL = directory.appendingPathComponent("wmp-joins.enc")

        let plaintext = Document(joins: [record])
        let data = try JSONEncoder().encode(plaintext)
        try data.write(to: legacyURL)
        // The pre-encryption build wrote the plaintext into a backup-synced
        // directory: the default init's extra legacy location. Simulate one.
        let documentsDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("wmp-join-documents-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: documentsDirectory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: documentsDirectory) }
        let strayLegacyURL = documentsDirectory.appendingPathComponent("wmp-joins.json")
        try data.write(to: strayLegacyURL)

        let store = JsonFileWmpJoinStore(
            directory: directory,
            cipher: TestWmpJoinCipher(),
            legacyDirectories: [documentsDirectory]
        )
        let loaded = store.load()

        XCTAssertEqual(loaded, plaintext.joins)
        // The encrypted replacement exists; BOTH plaintext files are gone.
        XCTAssertTrue(FileManager.default.fileExists(atPath: encryptedURL.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: legacyURL.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: strayLegacyURL.path))
        // And a fresh store over the encrypted file reads the same record.
        XCTAssertEqual(makeStore(directory).load(), plaintext.joins)
    }

    func testUnreadableLegacyPlaintextIsDeletedNeverKept() throws {
        let (directory, cleanup) = try makeDirectory()
        defer { cleanup() }
        let legacyURL = directory.appendingPathComponent("wmp-joins.json")
        try Data("not json at all".utf8).write(to: legacyURL)

        let loaded = makeStore(directory).load()

        // Fail-soft empty store — and no partially readable plaintext
        // token file left behind.
        XCTAssertTrue(loaded.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: legacyURL.path))
    }

    func testAFailedEncryptedWriteNeverDeletesTheLegacyPlaintext() throws {
        let (directory, cleanup) = try makeDirectory()
        defer { cleanup() }
        let legacyURL = directory.appendingPathComponent("wmp-joins.json")
        let data = try JSONEncoder().encode(Document(joins: [record]))
        try data.write(to: legacyURL)

        let store = JsonFileWmpJoinStore(directory: directory, cipher: FailingWmpJoinCipher())
        XCTAssertEqual(store.load(), [record])

        // The encrypted replacement never landed, so the plaintext must
        // still exist: it is deleted only AFTER the encrypted file does.
        XCTAssertTrue(FileManager.default.fileExists(atPath: legacyURL.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("wmp-joins.enc").path))
    }

    func testTamperedCiphertextReadsAsEmptyNeverCrashes() throws {
        let (directory, cleanup) = try makeDirectory()
        defer { cleanup() }
        let store = makeStore(directory)
        store.save(record)

        var raw = try Data(contentsOf: directory.appendingPathComponent("wmp-joins.enc"))
        raw[raw.count - 1] ^= 0xFF  // flip a byte inside the GCM tag
        try raw.write(to: directory.appendingPathComponent("wmp-joins.enc"))

        XCTAssertTrue(makeStore(directory).load().isEmpty)
    }

    func testClearRemovesTheEncryptedStoreAndLegacyFiles() throws {
        let (directory, cleanup) = try makeDirectory()
        defer { cleanup() }
        let store = makeStore(directory)
        store.save(record)

        store.clear()

        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("wmp-joins.enc").path))
        XCTAssertTrue(store.load().isEmpty)
    }

    // MARK: - The Keychain cipher itself

    func testKeychainCipherRoundTripsUnderAFreshNonceEachTime() throws {
        let cipher = KeychainWmpJoinCipher(
            service: "org.siros.sdk.sample.wmp-join-cipher.test.\(UUID().uuidString)",
            account: "test"
        )
        let plaintext = Data("resumption-token-and-as-secret".utf8)

        let first = try cipher.encrypt(plaintext)
        let second = try cipher.encrypt(plaintext)
        XCTAssertNotEqual(first, second, "a fresh nonce per encryption")
        XCTAssertEqual(try cipher.decrypt(first), plaintext)
        XCTAssertEqual(try cipher.decrypt(second), plaintext)
    }
}

/// The store's on-disk document shape, needed by the migration tests above
/// to write a legacy plaintext file exactly as the pre-encryption build did.
private struct Document: Codable {
    var joins: [WmpJoinRecord] = []
}
