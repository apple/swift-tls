//===----------------------------------------------------------------------===//
//
// This source file is part of the Swift open source project
//
// Copyright (c) 2026 Apple Inc. and the Swift project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of Swift project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import XCTest
#if canImport(CryptoKit)
import CryptoKit
#elseif canImport(Crypto)
@preconcurrency import Crypto
#endif
#if canImport(SwiftTLS) && !SWIFTTLS_BUILTIN_TESTS
@testable import SwiftTLS
#endif

// Availability due to `RawSpan`
@available(SwiftTLS 0.1.0, *)
class ExternalPreSharedKeyTests: XCTestCase {
    func testPSKImporterInterface() throws {
        let externalIdentity = ByteBuffer("test psk identity")
        let epsk = SymmetricKey(size: SymmetricKeySize.bits128)
        let context = ByteBuffer("test context")

        let EPSK = try EPSK(externalIdentity: externalIdentity, epsk: epsk, context: context)
        XCTAssertEqual(EPSK.externalIdentity, externalIdentity)
        XCTAssertEqual(EPSK.epsk, epsk)
        XCTAssertEqual(EPSK.context, context)

        let importedIdentity256 = try EPSK.generateImportedIdentity(for: TLSKDFIdentifier.HKDF_SHA256)
        let importedIdentity384 = try EPSK.generateImportedIdentity(for: TLSKDFIdentifier.HKDF_SHA384)
        XCTAssertEqual(importedIdentity256.externalIdentity, externalIdentity)
        XCTAssertEqual(importedIdentity384.externalIdentity, externalIdentity)
        XCTAssertEqual(importedIdentity256.context, context)
        XCTAssertEqual(importedIdentity384.context, context)
        XCTAssertEqual(importedIdentity256.targetProtocol, .tlsv13)
        XCTAssertEqual(importedIdentity384.targetProtocol, .tlsv13)
        XCTAssertEqual(importedIdentity256.targetKDF, 0x0001)
        XCTAssertEqual(importedIdentity384.targetKDF, 0x0002)

        let serializedIdentity256 = importedIdentity256.serialize()
        let serializedIdentity384 = importedIdentity384.serialize()
        let deserializedIdentity256 = try ImportedIdentity(serialized: serializedIdentity256.bytes)
        let deserializedIdentity384 = try ImportedIdentity(serialized: serializedIdentity384.bytes)
        XCTAssertEqual(deserializedIdentity256, importedIdentity256)
        XCTAssertEqual(deserializedIdentity384, importedIdentity384)
    }

    func testPSKImporterInterfaceNoContext() throws {
        // context is optional in RFC 9258
        let externalIdentity = ByteBuffer("test psk identity")
        let epsk = SymmetricKey(size: SymmetricKeySize.bits128)
        let context: ByteBuffer? = nil

        let EPSK = try EPSK(externalIdentity: externalIdentity, epsk: epsk, context: context)
        XCTAssertEqual(EPSK.externalIdentity, externalIdentity)
        XCTAssertEqual(EPSK.epsk, epsk)
        XCTAssertEqual(EPSK.context, context)

        let importedIdentity256 = try EPSK.generateImportedIdentity(for: TLSKDFIdentifier.HKDF_SHA256)
        let importedIdentity384 = try EPSK.generateImportedIdentity(for: TLSKDFIdentifier.HKDF_SHA384)
        XCTAssertEqual(importedIdentity256.externalIdentity, externalIdentity)
        XCTAssertEqual(importedIdentity384.externalIdentity, externalIdentity)
        XCTAssertEqual(importedIdentity256.context, context)
        XCTAssertEqual(importedIdentity384.context, context)
        XCTAssertEqual(importedIdentity256.targetProtocol, .tlsv13)
        XCTAssertEqual(importedIdentity384.targetProtocol, .tlsv13)
        XCTAssertEqual(importedIdentity256.targetKDF, 0x0001)
        XCTAssertEqual(importedIdentity384.targetKDF, 0x0002)

        let serializedIdentity256 = importedIdentity256.serialize()
        let serializedIdentity384 = importedIdentity384.serialize()
        let deserializedIdentity256 = try ImportedIdentity(serialized: serializedIdentity256.bytes)
        let deserializedIdentity384 = try ImportedIdentity(serialized: serializedIdentity384.bytes)
        XCTAssertEqual(deserializedIdentity256, importedIdentity256)
        XCTAssertEqual(deserializedIdentity384, importedIdentity384)
    }

    func testLongImportedIdentityRejected() throws {
        let trashBytes = Data(repeating: UInt8(1), count: Int(UInt16.max)+1)
        let externalIdentity = ByteBuffer(data: trashBytes)
        let epsk = SymmetricKey(size: SymmetricKeySize.bits128)
        let context = ByteBuffer("test context")
        let EPSK = try EPSK(externalIdentity: externalIdentity, epsk: epsk, context: context)

        XCTAssertThrowsError(try EPSK.generateImportedIdentity(for: TLSKDFIdentifier.HKDF_SHA256)) { error in
            XCTAssertEqual(error as? TLSError, .importedIdentityTooLong)
        }
    }

    func testShortEPSKRejected() throws {
        let externalIdentity = ByteBuffer("test psk identity")
        let epsk = SymmetricKey(size: SymmetricKeySize(bitCount: 64))
        let context = ByteBuffer("test context")

        XCTAssertThrowsError(try EPSK(externalIdentity: externalIdentity, epsk: epsk, context: context)) {
            error in XCTAssertEqual(error as? TLSError, .insufficientLengthForEPSK)
        }
    }

    /// An empty `external_identity` cannot be encoded, so reject it at configuration time rather
    /// than letting the server silently skip the PSK when it fails to parse back.
    func testEmptyExternalIdentityEPSKRejected() throws {
        let externalIdentity = ByteBuffer()
        let epsk = SymmetricKey(size: SymmetricKeySize.bits128)
        let context = ByteBuffer("test context")

        XCTAssertThrowsError(try EPSK(externalIdentity: externalIdentity, epsk: epsk, context: context)) {
            error in XCTAssertEqual(error as? TLSError, .emptyExternalIdentity)
        }
    }

    // MARK: - ImportedIdentity.init(serialized:) validation

    /// Builds a serialized `ImportedIdentity` field by field so individual fields can be made
    /// invalid. The defaults produce the canonical encoding.
    private func serializedIdentity(
        externalIdentity: Data = Data("identityB".utf8),
        context: Data = Data("contxtB".utf8),
        targetProtocol: UInt16 = 0x0304,
        targetKDF: UInt16 = 0x0002,
        trailingBytes: Data = Data()
    ) -> Data {
        var bytes = Data()
        bytes.append(UInt8(externalIdentity.count >> 8))
        bytes.append(UInt8(externalIdentity.count & 0xff))
        bytes.append(contentsOf: externalIdentity)
        bytes.append(UInt8(context.count >> 8))
        bytes.append(UInt8(context.count & 0xff))
        bytes.append(contentsOf: context)
        bytes.append(UInt8(targetProtocol >> 8))
        bytes.append(UInt8(targetProtocol & 0xff))
        bytes.append(UInt8(targetKDF >> 8))
        bytes.append(UInt8(targetKDF & 0xff))
        bytes.append(contentsOf: trailingBytes)
        return bytes
    }

    func testCanonicalSerializedIdentityParses() throws {
        let serialized = self.serializedIdentity()

        XCTAssertEqual(Array(serialized), [
            0x00, 0x09, 0x69, 0x64, 0x65, 0x6e, 0x74, 0x69, 0x74, 0x79, 0x42, // "identityB"
            0x00, 0x07, 0x63, 0x6f, 0x6e, 0x74, 0x78, 0x74, 0x42,             // "contxtB"
            0x03, 0x04,                                                       // TLS 1.3
            0x00, 0x02,                                                       // HKDF-SHA384
        ])

        let identity = try ImportedIdentity(serialized: serialized.bytes)
        XCTAssertEqual(identity.externalIdentity, ByteBuffer("identityB"))
        XCTAssertEqual(identity.context, ByteBuffer("contxtB"))
        XCTAssertEqual(identity.targetProtocol, .tlsv13)
        XCTAssertEqual(identity.targetKDF, TLSKDFIdentifier.HKDF_SHA384.rawValue)
        XCTAssertEqual(identity.serialize(), serialized)
    }

    // Trailing bytes used to be silently ignored, so `canonical || deadbeef` parsed and then
    // reserialized to the canonical form -- two distinct wire identities aliasing to one.
    func testSerializedIdentityWithTrailingBytesRejected() throws {
        let serialized = self.serializedIdentity(trailingBytes: Data([0xde, 0xad, 0xbe, 0xef]))
        XCTAssertThrowsError(try ImportedIdentity(serialized: serialized.bytes)) { error in
            XCTAssertEqual(error as? TLSError, .invalidSerializedImportedIdentity)
        }
        // negotiatePSK goes through this, and must now skip the identity rather than alias it.
        XCTAssertNil(ImportedIdentity.getImportedIdentity(serialized: serialized.bytes))
    }

    // A single trailing byte is enough to make the encoding non-canonical.
    func testSerializedIdentityWithOneTrailingByteRejected() throws {
        let serialized = self.serializedIdentity(trailingBytes: Data([0x00]))
        XCTAssertThrowsError(try ImportedIdentity(serialized: serialized.bytes)) { error in
            XCTAssertEqual(error as? TLSError, .invalidSerializedImportedIdentity)
        }
    }

    func testSerializedIdentityWithNonTLS13TargetProtocolRejected() throws {
        for targetProtocol: UInt16 in [0x0000, 0x0303, 0x0305, 0xdead] {
            let serialized = self.serializedIdentity(targetProtocol: targetProtocol)
            XCTAssertThrowsError(try ImportedIdentity(serialized: serialized.bytes)) { error in
                XCTAssertEqual(error as? TLSError, .invalidSerializedImportedIdentity, "target_protocol \(targetProtocol)")
            }
        }
    }

    func testSerializedIdentityWithEmptyExternalIdentityRejected() throws {
        // RFC 9258 section 5.1 declares `external_identity<1..2^16-1>`.
        let serialized = self.serializedIdentity(externalIdentity: Data())
        XCTAssertThrowsError(try ImportedIdentity(serialized: serialized.bytes)) { error in
            XCTAssertEqual(error as? TLSError, .invalidSerializedImportedIdentity)
        }
    }

    func testSerializedIdentityWithEmptyContextAccepted() throws {
        // `context<0..2^16-1>` may legitimately be empty, and parses back to nil.
        let serialized = self.serializedIdentity(context: Data())
        let identity = try ImportedIdentity(serialized: serialized.bytes)
        XCTAssertEqual(identity.externalIdentity, ByteBuffer("identityB"))
        XCTAssertNil(identity.context)
        XCTAssertEqual(identity.serialize(), serialized)
    }

    func testTruncatedSerializedIdentityRejected() throws {
        let canonical = self.serializedIdentity()
        for truncatedLength in 0..<canonical.count {
            let truncated = Data(canonical.prefix(truncatedLength))
            XCTAssertThrowsError(try ImportedIdentity(serialized: truncated.bytes)) { error in
                XCTAssertEqual(error as? TLSError, .invalidSerializedImportedIdentity, "length \(truncatedLength)")
            }
        }
    }

    // Deliberately still accepted. What to do with an unrecognized target_kdf is a negotiation
    // policy question -- which KDF the server actually derives for -- not a parse question, so
    // it is handled in negotiatePSK rather than here. If parsing ever starts rejecting unknown
    // target_kdf values, update this test on purpose.
    func testSerializedIdentityWithUnknownTargetKDFStillParses() throws {
        let serialized = self.serializedIdentity(targetKDF: 0x9999)
        let identity = try ImportedIdentity(serialized: serialized.bytes)
        XCTAssertEqual(identity.targetKDF, 0x9999)
    }
}
