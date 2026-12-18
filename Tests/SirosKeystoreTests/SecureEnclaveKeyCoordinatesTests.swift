// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosKeystore

final class SecureEnclaveKeyCoordinatesTests: XCTestCase {
    func testRawP256PointSplitsIntoCoordinates() throws {
        let raw = Data((0..<64).map { UInt8($0) })
        let (x, y) = try SecureEnclaveKeyCoordinates.split(raw)

        XCTAssertEqual(x, raw.prefix(32))
        XCTAssertEqual(y, raw.suffix(32))
    }

    func testWrongLengthFailsClosed() {
        for length in [0, 1, 63, 65] {
            XCTAssertThrowsError(try SecureEnclaveKeyCoordinates.split(Data(count: length))) { error in
                guard case SecureEnclaveKeystoreError.signingFailed = error else {
                    return XCTFail("unexpected error: \(error)")
                }
            }
        }
    }
}
