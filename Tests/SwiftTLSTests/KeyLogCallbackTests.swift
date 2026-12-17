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
import Synchronization
#if canImport(CryptoKit)
import CryptoKit
#elseif canImport(Crypto)
@preconcurrency import Crypto
#endif
#if canImport(SwiftTLS) && !SWIFTTLS_BUILTIN_TESTS
@testable @_spi(SwiftTLSProtocol) @_spi(SwiftTLSOptions) import SwiftTLS
#endif

// One parsed key line.
struct KeyLogLine {
    var label: String
    var clientRandom: String
    var secret: String

    // Parses a line, requiring the exact `<LABEL> <hex> <hex>\n` shape the format specifies.
    init?(_ bytes: [UInt8]) {
        guard bytes.last == UInt8(ascii: "\n") else { return nil }
        let fields = String(decoding: bytes.dropLast(), as: UTF8.self).split(separator: " ", omittingEmptySubsequences: false)
        guard fields.count == 3 else { return nil }
        self.label = String(fields[0])
        self.clientRandom = String(fields[1])
        self.secret = String(fields[2])
    }
}

// Collects the lines handed to a key log callback.
// Availability due to `Mutex`
@available(SwiftTLS 0.1.0, *)
final class KeyLogCollector: Sendable {
    private let lines = Mutex<[[UInt8]]>([])

    @Sendable func record(_ line: [UInt8]) {
        self.lines.withLock { $0.append(line) }
    }

    var callback: @Sendable ([UInt8]) -> Void {
        self.record
    }

    var raw: [[UInt8]] {
        self.lines.withLock { $0 }
    }

    var parsed: [KeyLogLine] {
        self.raw.compactMap { KeyLogLine($0) }
    }

    var labels: [String] {
        self.parsed.map { $0.label }
    }

    // The secret logged for `label`, or nil if the label was never emitted.
    func secret(for label: String) -> String? {
        self.parsed.first { $0.label == label }?.secret
    }
}

// The secrets the client hands to its record layer, by direction and level.
// Availability due to `RawSpan`
@available(SwiftTLS 0.1.0, *)
final class InstalledSecrets {
    private(set) var write: [String: String] = [:]
    private(set) var read: [String: String] = [:]

    func record(_ result: PartialHandshakeResult) {
        if let level = result.newWriteEncryptionLevel { Self.store(level, in: &self.write) }
        if let level = result.newReadEncryptionLevel { Self.store(level, in: &self.read) }
    }

    private static func store(_ level: EncryptionLevel, in secrets: inout [String: String]) {
        switch level {
        case .earlyData(let secret): secrets["early"] = hex(secret)
        case .handshake(let secret): secrets["handshake"] = hex(secret)
        case .application(let secret): secrets["application"] = hex(secret)
        }
    }

    private static func hex(_ secret: SymmetricKey) -> String {
        secret.withUnsafeBytes { $0.map { String(format: "%02x", $0) }.joined() }
    }
}

// Availability due to `RawSpan`
@available(SwiftTLS 0.1.0, *)
final class KeyLogCallbackTests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
    }

    var configurationGenerator = try! TestConfigurationGenerator()

    // The handshake-traffic and application-traffic labels, emitted on every handshake.
    static let trafficLabels = [
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0",
        "SERVER_TRAFFIC_SECRET_0",
    ]

    static let earlyLabel = "CLIENT_EARLY_TRAFFIC_SECRET"

    // The ClientHello random read straight off the wire, independent of the code under test.
    func clientRandomOnTheWire(_ clientHelloBytes: ByteBuffer) throws -> String {
        let view = Array(clientHelloBytes.readableBytesView)
        try XCTSkipUnless(view.count >= 38, "ClientHello too short to contain a random")
        return view[6..<38].map { String(format: "%02x", $0) }.joined()
    }

    // The logged lines match the secrets the client installed for each direction.
    func assertDirections(
        _ collector: KeyLogCollector,
        _ installed: InstalledSecrets,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        let expected: [(label: String, installed: String?)] = [
            ("CLIENT_HANDSHAKE_TRAFFIC_SECRET", installed.write["handshake"]),
            ("SERVER_HANDSHAKE_TRAFFIC_SECRET", installed.read["handshake"]),
            ("CLIENT_TRAFFIC_SECRET_0", installed.write["application"]),
            ("SERVER_TRAFFIC_SECRET_0", installed.read["application"]),
        ]
        for (label, secret) in expected {
            XCTAssertNotNil(secret, "the client never installed the secret for \(label)", file: file, line: line)
            XCTAssertEqual(collector.secret(for: label), secret, "\(label) is not the secret for its direction", file: file, line: line)
        }
    }

    // Runs a complete handshake and returns the ClientHello bytes.
    @discardableResult
    func runHandshake(
        clientStateMachine: inout HandshakeStateMachine,
        serverStateMachine: inout ServerHandshakeStateMachine,
        earlyServerFinished: Bool = false,
        clientInstalled: InstalledSecrets? = nil
    ) throws -> ByteBuffer {
        let started = try clientStateMachine.startHandshake()
        clientInstalled?.record(started)
        var clientHelloBytes = started.handshakeBytesToSend!
        let clientHelloCopy = clientHelloBytes

        serverStateMachine.receivedNetworkData(&clientHelloBytes)
        var result = try serverStateMachine.processHandshake()!
        var serverHelloBytes = try XCTUnwrap(result.handshakeBytesToSend)

        clientStateMachine.receivedNetworkData(&serverHelloBytes)
        let serverHelloResult = try clientStateMachine.processHandshake()!
        clientInstalled?.record(serverHelloResult)

        result = try serverStateMachine.processHandshake()!
        var encryptedExtensionsBytes = try XCTUnwrap(result.handshakeBytesToSend)
        clientStateMachine.receivedNetworkData(&encryptedExtensionsBytes)
        XCTAssertNil(try clientStateMachine.processHandshake())

        if !earlyServerFinished {
            result = try serverStateMachine.processHandshake()!
            var certificateBytes = try XCTUnwrap(result.handshakeBytesToSend)
            clientStateMachine.receivedNetworkData(&certificateBytes)
            XCTAssertNil(try clientStateMachine.processHandshake())

            result = try serverStateMachine.processHandshake()!
            var certificateVerifyBytes = try XCTUnwrap(result.handshakeBytesToSend)
            clientStateMachine.receivedNetworkData(&certificateVerifyBytes)
            XCTAssertNil(try clientStateMachine.processHandshake())
        }

        result = try serverStateMachine.processHandshake()!
        var serverFinishedBytes = try XCTUnwrap(result.handshakeBytesToSend)
        clientStateMachine.receivedNetworkData(&serverFinishedBytes)
        result = try clientStateMachine.processHandshake()!
        clientInstalled?.record(result)

        var clientSecondFlightBytes = try XCTUnwrap(result.handshakeBytesToSend)
        serverStateMachine.receivedNetworkData(&clientSecondFlightBytes)
        _ = try serverStateMachine.processHandshake()!
        XCTAssertEqual(serverStateMachine.stateDescription, "readyForData")

        return clientHelloCopy
    }

    // MARK: - Format

    func testLineFormat() throws {
        let clientRandom = [UInt8](repeating: 0xAB, count: 32)
        let secret = SymmetricKey(data: [UInt8](repeating: 0x01, count: 48))
        let line = keyLogLine(label: "CLIENT_TRAFFIC_SECRET_0", clientRandom: clientRandom, secret: secret)

        XCTAssertEqual(
            String(decoding: line, as: UTF8.self),
            "CLIENT_TRAFFIC_SECRET_0 "
                + String(repeating: "ab", count: 32) + " "
                + String(repeating: "01", count: 48) + "\n"
        )
    }

    // Every byte value must render as two lowercase hex digits, high nibble first.
    func testLineFormatHexCoversAllByteValues() throws {
        let allBytes = (0...255).map { UInt8($0) }
        let line = keyLogLine(
            label: "L",
            clientRandom: allBytes,
            secret: SymmetricKey(data: [UInt8]())
        )
        let parsed = try XCTUnwrap(KeyLogLine(line))

        XCTAssertEqual(parsed.clientRandom, allBytes.map { String(format: "%02x", $0) }.joined())
        XCTAssertEqual(parsed.secret, "")
    }

    // MARK: - Full handshake

    func testKeyLogCallbackReceivesTrafficSecrets() throws {
        let clientCollector = KeyLogCollector()
        let serverCollector = KeyLogCollector()

        var clientConfig = configurationGenerator.getClientConfigWithOptions()
        var serverConfig = configurationGenerator.getServerConfigWithOptions()
        clientConfig.keyLogCallback = clientCollector.callback
        serverConfig.keyLogCallback = serverCollector.callback

        var clientStateMachine = try HandshakeStateMachine(configuration: clientConfig)
        var serverStateMachine = try ServerHandshakeStateMachine(configuration: serverConfig)
        let installed = InstalledSecrets()
        let clientHelloBytes = try runHandshake(
            clientStateMachine: &clientStateMachine,
            serverStateMachine: &serverStateMachine,
            clientInstalled: installed
        )

        // Both peers log the four traffic secrets and no early secret.
        XCTAssertEqual(clientCollector.labels.sorted(), Self.trafficLabels.sorted())
        XCTAssertEqual(serverCollector.labels.sorted(), Self.trafficLabels.sorted())
        XCTAssertFalse(clientCollector.labels.contains(Self.earlyLabel))
        XCTAssertFalse(serverCollector.labels.contains(Self.earlyLabel))

        // The peers must agree on every secret.
        for label in Self.trafficLabels {
            let clientSecret = try XCTUnwrap(clientCollector.secret(for: label), "client never logged \(label)")
            let serverSecret = try XCTUnwrap(serverCollector.secret(for: label), "server never logged \(label)")
            XCTAssertEqual(clientSecret, serverSecret, "peers disagree on \(label)")
            // TLS_AES_256_GCM_SHA384 is the negotiated suite, so secrets are 48 bytes.
            XCTAssertEqual(clientSecret.count, 96, "\(label) is not a 48-byte secret")
        }

        // CLIENT labels must carry the secrets the client sends with, SERVER labels the ones it receives with.
        assertDirections(clientCollector, installed)

        // Each label carries its own secret.
        let secrets = Self.trafficLabels.compactMap { clientCollector.secret(for: $0) }
        XCTAssertEqual(Set(secrets).count, Self.trafficLabels.count, "two labels share one secret")

        // Wireshark keys each line by the ClientHello random.
        let expectedRandom = try clientRandomOnTheWire(clientHelloBytes)
        for line in clientCollector.parsed + serverCollector.parsed {
            XCTAssertEqual(line.clientRandom, expectedRandom, "wrong client random on \(line.label)")
        }
    }

    // A handshake with no callback configured still completes.
    func testHandshakeCompletesWithoutCallback() throws {
        var clientStateMachine = try HandshakeStateMachine(configuration: configurationGenerator.getClientConfigWithOptions())
        var serverStateMachine = try ServerHandshakeStateMachine(configuration: configurationGenerator.getServerConfigWithOptions())
        try runHandshake(clientStateMachine: &clientStateMachine, serverStateMachine: &serverStateMachine)
    }

    // MARK: - PSK

    // With a PSK in play the early secret can be used for 0-RTT, so both peers log it too.
    func testKeyLogCallbackLogsEarlySecretWithEPSK() throws {
        let clientCollector = KeyLogCollector()
        let serverCollector = KeyLogCollector()

        var clientConfig = configurationGenerator.getClientEPSKConfiguration()
        var serverConfig = configurationGenerator.getServerEPSKConfiguration()
        clientConfig.keyLogCallback = clientCollector.callback
        serverConfig.keyLogCallback = serverCollector.callback

        var clientStateMachine = try HandshakeStateMachine(configuration: clientConfig)
        var serverStateMachine = try ServerHandshakeStateMachine(configuration: serverConfig)
        let installed = InstalledSecrets()
        let clientHelloBytes = try runHandshake(
            clientStateMachine: &clientStateMachine,
            serverStateMachine: &serverStateMachine,
            earlyServerFinished: true,
            clientInstalled: installed
        )
        XCTAssert(clientStateMachine.negotiatedEPSK)
        XCTAssert(serverStateMachine.negotiatedEPSK)

        let expectedLabels = (Self.trafficLabels + [Self.earlyLabel]).sorted()
        XCTAssertEqual(clientCollector.labels.sorted(), expectedLabels)
        XCTAssertEqual(serverCollector.labels.sorted(), expectedLabels)

        // The early secret is the one the client protects 0-RTT data with.
        XCTAssertEqual(clientCollector.secret(for: Self.earlyLabel), installed.write["early"])
        assertDirections(clientCollector, installed)

        // Both sides derive the same early secret.
        let clientEarly = try XCTUnwrap(clientCollector.secret(for: Self.earlyLabel))
        let serverEarly = try XCTUnwrap(serverCollector.secret(for: Self.earlyLabel))
        XCTAssertEqual(clientEarly, serverEarly)

        let expectedRandom = try clientRandomOnTheWire(clientHelloBytes)
        for line in clientCollector.parsed + serverCollector.parsed {
            XCTAssertEqual(line.clientRandom, expectedRandom, "wrong client random on \(line.label)")
        }
    }
}
