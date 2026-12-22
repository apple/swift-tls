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

#if canImport(Foundation) && !SWIFTTLS_EMBEDDED
import Foundation
#endif
#if canImport(CryptoKit)
import CryptoKit
#elseif canImport(Crypto)
@preconcurrency import Crypto
#endif

// Availability due to `RawSpan`
@available(SwiftTLS 0.1.0, *)
struct EPSK {
    let externalIdentity: ByteBuffer
    let epsk: SymmetricKey
    let context: ByteBuffer?

    init(externalIdentity: ByteBuffer, epsk: SymmetricKey, context: ByteBuffer?) throws(TLSError) {
        guard epsk.bitCount >= 128 else {
            throw TLSError.insufficientLengthForEPSK
        }

        // RFC 9258 section 5.1 declares `external_identity<1..2^16-1>`. Rejecting it here makes
        // the misconfiguration loud, rather than letting `getImportedIdentity` return nil later
        // and the server silently skip a PSK it was configured with.
        guard externalIdentity.readableBytes > 0 else {
            throw TLSError.emptyExternalIdentity
        }

        self.externalIdentity = externalIdentity
        self.epsk = epsk
        self.context = context
    }

    internal func generateImportedIdentity(for targetKDF: TLSKDFIdentifier) throws(TLSError) -> ImportedIdentity {
        return try ImportedIdentity(externalIdentity: externalIdentity, context: context, targetProtocol: .tlsv13, targetKDF: targetKDF.rawValue)
    }

    func deriveImportedPSKs(for targetKDFs: [TLSKDFIdentifier]) throws(TLSError) -> [ImportedPSK] {
        guard !targetKDFs.isEmpty else {
            throw TLSError.missingTargetKDFs
        }
        var importedPSKs: [ImportedPSK] = []
        let zeros = Array(repeating: UInt8(0), count: SHA256.Digest.byteCount)
        // SHA256 is default specified by RFC 9258:
        // "The hash function used for HMAC-based Key Derivation Function (HKDF) [RFC5869] is that which is associated with the EPSK.
        // It is not the hash function associated with ImportedIdentity.target_kdf. If the EPSK does not have such an associated hash
        // function, SHA-256 [SHA2] SHOULD be used."
        let epskx = HKDF<SHA256>.extract(inputKeyMaterial: epsk, salt: zeros)
        for targetKDF in targetKDFs {
            let importedIdentity = try generateImportedIdentity(for: targetKDF)
            let ipskx = HKDF<SHA256>.expandLabel(secret: epskx, label: "derived psk", context: SHA256.hash(data: importedIdentity.serialize()), length: targetKDF.outputLength)
            importedPSKs.append(ImportedPSK(importedIdentity: importedIdentity, ipskx: ipskx))
        }
        return importedPSKs
    }
}

struct TLSKDFIdentifier: Sendable {
    public let rawValue: UInt16
    public let outputLength: Int

    init(rawValue: UInt16,  outputLength: Int) {
        self.rawValue = rawValue
        self.outputLength = outputLength
    }

    static func cipherSuiteToKDFIdentifier(cipherSuite: CipherSuite) throws(TLSError) -> TLSKDFIdentifier {
        if cipherSuite == .TLS_AES_256_GCM_SHA384 {
            return TLSKDFIdentifier.HKDF_SHA384
        } else if cipherSuite == .TLS_AES_128_GCM_SHA256 ||
                    cipherSuite == .TLS_CHACHA20_POLY1305_SHA256 {
            return TLSKDFIdentifier.HKDF_SHA256
        } else {
            throw TLSError.unknownCiphersuite
        }
    }
}

extension TLSKDFIdentifier: Hashable { }

extension TLSKDFIdentifier {
    static let HKDF_SHA256 = TLSKDFIdentifier(rawValue: 0x0001, outputLength: 32)
    static let HKDF_SHA384 = TLSKDFIdentifier(rawValue: 0x0002, outputLength: 48)
}

// Availability due to `RawSpan`
@available(SwiftTLS 0.1.0, *)
protocol PSKProtocol {
    var identity: ByteBuffer { get }
    var key: SymmetricKey { get }
}

// Availability due to `RawSpan`
@available(SwiftTLS 0.1.0, *)
enum PSK: Equatable {
    case imported(ImportedPSK)
    case rawEPSK(RawEPSK)
}

// Availability due to `RawSpan`
@available(SwiftTLS 0.1.0, *)
struct GeneralEPSK: Equatable, PSKProtocol {
    let innerPSK: PSK

    var identity: ByteBuffer {
        switch innerPSK {
        case .imported(let psk):
            return psk.identity
        case .rawEPSK(let psk):
            return psk.identity
        }
    }

    var key: SymmetricKey {
        switch innerPSK {
        case .imported(let psk):
            return psk.key
        case .rawEPSK(let psk):
            return psk.key
        }
    }

    var isImported: Bool {
        switch innerPSK {
        case .imported:
            return true
        case .rawEPSK:
            return false
        }
    }

    var targetKDF: UInt16? {
        switch innerPSK {
        case .imported(let importedPSK):
            return importedPSK.importedIdentity.targetKDF
        case .rawEPSK(_):
            return nil
        }
    }

    init(_ importedPSK: ImportedPSK) {
        self.innerPSK = .imported(importedPSK)
    }

    init(_ rawEPSK: RawEPSK) {
        self.innerPSK = .rawEPSK(rawEPSK)
    }
}

// Availability due to `RawSpan`
@available(SwiftTLS 0.1.0, *)
struct ImportedPSK: Equatable, PSKProtocol {
    let importedIdentity: ImportedIdentity
    let ipskx: SymmetricKey

    var identity : ByteBuffer { ByteBuffer(data: importedIdentity.serialize()) }
    var key: SymmetricKey { ipskx }
}

// Availability due to `RawSpan`
@available(SwiftTLS 0.1.0, *)
struct RawEPSK: Equatable, PSKProtocol {
    let identity: ByteBuffer
    let epsk: SymmetricKey
    var key: SymmetricKey { epsk }
}

// Availability due to `RawSpan`
@available(SwiftTLS 0.1.0, *)
struct ImportedIdentity: Hashable {
    let externalIdentity: ByteBuffer
    let context: ByteBuffer?
    /// RFC 9258 imported PSKs are only defined for TLS 1.3, so this is always `.tlsv13`.
    let targetProtocol: ProtocolVersion
    let targetKDF: UInt16

    init(externalIdentity: ByteBuffer, context: ByteBuffer?, targetProtocol: ProtocolVersion, targetKDF: UInt16) throws(TLSError) {
        // reject any ImportedIdentity that exceeds 2^16 - 1 octets (max size of PSK extension)
        guard externalIdentity.readableBytes + (context?.readableBytes ?? 0) + 8 <= UInt16.max else {
            throw TLSError.importedIdentityTooLong
        }

        self.externalIdentity = externalIdentity
        self.context = context
        self.targetProtocol = targetProtocol
        self.targetKDF = targetKDF
    }

    func serialize() -> Data {
        var buffer = ByteBuffer()
        buffer.writeUInt16LengthPrefixedImmutableBuffer(self.externalIdentity)
        if let context {
            buffer.writeUInt16LengthPrefixedImmutableBuffer(context)
        } else {
            buffer.writeInteger(0, as: UInt16.self)
        }
        buffer.writeProtocolVersion(self.targetProtocol)
        buffer.writeInteger(self.targetKDF)

        return buffer.readableBytesView
    }

    init(serialized: RawSpan) throws(TLSError) {
        var buffer = InputBuffer(storage: serialized)
        guard let externalIdentity = buffer.readLengthPrefixed(lengthAs: UInt16.self, { ByteBuffer(copying: $0.bytes) }),
              let context = buffer.readLengthPrefixed(lengthAs: UInt16.self, { ByteBuffer(copying: $0.bytes) }),
              let targetProtocol = buffer.readProtocolVersion(),
              let targetKDF = buffer.readInteger(as: UInt16.self) else {
            throw TLSError.invalidSerializedImportedIdentity
        }

        // Trailing bytes are not a valid encoding of an ImportedIdentity, the same excess-bytes
        // rule `InputBuffer.readVariableLengthVector` applies to every other vector we parse.
        guard buffer.byteCount == 0 else {
            throw TLSError.invalidSerializedImportedIdentity
        }

        // RFC 9258 section 5.1 declares `external_identity<1..2^16-1>`, so an empty one is not
        // a valid encoding. `context<0..2^16-1>` may legitimately be empty.
        guard externalIdentity.readableBytes > 0 else {
            throw TLSError.invalidSerializedImportedIdentity
        }

        guard targetProtocol == .tlsv13 else {
            throw TLSError.invalidSerializedImportedIdentity
        }

        self.externalIdentity = externalIdentity
        self.context = context.readableBytes > 0 ? context : nil
        self.targetProtocol = targetProtocol
        self.targetKDF = targetKDF
    }

    static func getImportedIdentity(serialized: RawSpan) -> ImportedIdentity? {
        do {
            return try ImportedIdentity(serialized: serialized)
        } catch {
            return nil
        }
    }
}

// Availability due to `RawSpan`
@available(SwiftTLS 0.1.0, *)
extension ByteBuffer {
    mutating func writeUInt16LengthPrefixedImmutableBuffer(_ byteBuffer: ByteBuffer) {
        self.writeInteger(UInt16(byteBuffer.readableBytes))
        self.writeImmutableBuffer(byteBuffer)
    }
}
