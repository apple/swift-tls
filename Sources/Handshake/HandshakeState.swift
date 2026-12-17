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

#if canImport(Darwin) || SWIFTTLS_EXCLAVEKIT
import os.log
// Availability due to `os.log`'s `Logger`
@available(macOS 11, iOS 14, tvOS 14, watchOS 7, *)
private let logger = Logger(subsystem: "com.apple.security.swifttls", category: "HandshakeState")
#elseif SWIFTTLS_EMBEDDED || SWIFTTLS_DRIVERKIT
private let logger = Logger(label: "com.apple.security.swifttls.HandshakeState")
#elseif canImport(Logging)
// Linux Logging
import Logging
private let logger = Logger(label: "com.apple.security.swifttls.HandshakeState")
#endif

// Availability due to `RawSpan`
@available(SwiftTLS 0.1.0, *)
enum HandshakeState {

    /// Ready, but the handshake has not yet started
    case idle(IdleState)

    /// The client hello has been sent to the server
    case clientHello(ClientHelloState)

    /// The client has received the server hello
    case serverHello(ServerHelloState)

    /// The client has received the server's encrypted extensions
    case serverEncryptedExtensions(EncryptedExtensionsState)

    /// The client has received a certificate request from the server
    case serverCertificateRequest(ServerCertificateRequestState)

    /// The client has received the server's certificate.
    ///
    /// When using callbacks for verification, the verification result might not be directly available.
    /// The state machine transitions to `awaitingVerification` in case it needs to wait,
    /// and to `serverCertificateVerify` if the result is directly available.
    case serverCertificate(ServerCertificateState)

    /// The client received the server's certificate verification, but is awaiting the verification result.
    ///
    /// This is an intermediate state between `serverCertificate` and `serverCertificateVerify`
    /// when verification is performed by a callback that did not return a result directly. Once the result is
    /// available, transition to `serverCertificateVerify`.
    case awaitingVerification(AwaitingVerificationState)

    /// The client received the server's certificate verification
    case serverCertificateVerify(ServerCertificateVerifyState)

    /// The client is awaiting the certificate data to include in its own `Certificate` message.
    ///
    /// Unlike the other awaiting states this one sits *inside* the client's second flight:
    /// the server's Finished has been consumed, but no client bytes have been emitted yet.
    case awaitingClientCertificate(AwaitingClientCertificateState)

    /// The client is awaiting the signature to include in its own `CertificateVerify` message.
    ///
    /// The `Certificate` message has already been built and folded into the transcript, and is
    /// held in `accumulated` until the rest of the flight can be produced.
    case awaitingClientSignature(AwaitingClientSignatureState)

    /// The client has received `ServerFinished`, verified the server, and sent
    /// the client's second flight, which includes:
    /// - `ClientCertificate` (if a certificate request was received; empty if no real cert/rpk was available).
    /// - `ClientCertificateVerify` (if a certificate or rpk was available).
    /// - `ClientFinished`.
    ///
    /// The handshake is now complete in the client's view.
    case readyForData(ReadyState)

    mutating func sendingClientHello(
        _ clientHello: inout ClientHello,
        sessionToResume: SessionTicket?,
        epsks: [GeneralEPSK],
        ephemeralKeyShare: GeneratedEphemeralPrivateKey?,
        currentTime: Date?
    ) throws(TLSError) -> PartialHandshakeResult {
        switch self {
        case .idle(let state):
            let (newState, clientHelloBytes) = try ClientHelloState.sendingClientHello(
                originalState: state,
                clientHello: &clientHello,
                sessionToResume: sessionToResume,
                epsks: epsks,
                useRawEPSKs: state.configuration.useRawEPSKs,
                ephemeralKeyShare: ephemeralKeyShare,
                currentTime: currentTime
            )
            let clientEarlySecret = newState.keyScheduler.clientEarlyTrafficSecret!
            self = .clientHello(newState)
            return PartialHandshakeResult(handshakeBytesToSend: clientHelloBytes, newWriteEncryptionLevel: .earlyData(secret: clientEarlySecret))
        default:
            preconditionFailure()
        }
    }

    mutating func receivedServerHello(_ serverHello: ServerHello, bytes: ByteBuffer, clock: some SwiftTLSClock) throws(TLSError) -> (newReadKey: EncryptionLevel, newWriteKey: EncryptionLevel) {
        switch self {
        case .clientHello(let clientHelloState):
            let newState = try ServerHelloState(originalState: clientHelloState, serverHello: serverHello, serverHelloBytes: bytes, clock: clock)
            guard let clientTrafficSecret = newState.keyScheduler.clientHandshakeTrafficSecret,
                  let serverTrafficSecret = newState.keyScheduler.serverHandshakeTrafficSecret else {
                preconditionFailure()
            }
            self = .serverHello(newState)
            return (.handshake(secret: serverTrafficSecret), .handshake(secret: clientTrafficSecret))
        default:
            preconditionFailure()
        }
    }

    mutating func receivedServerEncryptedExtensions(_ encryptedExtensions: EncryptedExtensions, extensionBytes: ByteBuffer) throws(TLSError) {
        switch self {
        case .serverHello(let serverHelloState):
            self = .serverEncryptedExtensions(
                try EncryptedExtensionsState(originalState: serverHelloState, encryptedExtensions: encryptedExtensions, extensionBytes: extensionBytes)
            )
        default:
            preconditionFailure()
        }
    }

    mutating func receivedServerCertificateRequest(_ serverCertificateRequest: CertificateRequest, certificateRequestBytes: ByteBuffer) throws(TLSError) {
        switch self {
        case .serverEncryptedExtensions(let encryptedExtensionsState):
            guard !encryptedExtensionsState.epskNegotiated,
                  !encryptedExtensionsState.sessionResumed
            else {
                // this should be handled in `processHandshake`, but we double check here
                logger.error("invalid state transition. Processing certificate request when EPSK negotiated.")
                throw TLSError.internalError(reason: "invalid transition to process cert request")
            }

            self = .serverCertificateRequest(
                try ServerCertificateRequestState(originalState: encryptedExtensionsState, serverCertificateRequest: serverCertificateRequest, certificateRequestBytes: certificateRequestBytes)
            )
        default:
            preconditionFailure()
        }
    }

    mutating func receivedServerCertificate(_ serverCertificateMessage: CertificateMessage, certificateBytes: ByteBuffer) throws(TLSError) {
        switch self {
        case .serverEncryptedExtensions(let encryptedExtensionState):
            self = .serverCertificate(
                try ServerCertificateState(originalState: encryptedExtensionState, serverCertificate: serverCertificateMessage, certificateBytes: certificateBytes)
            )
        case .serverCertificateRequest(let serverCertificateRequestState):
            self = .serverCertificate(
                try ServerCertificateState(originalState: serverCertificateRequestState, serverCertificate: serverCertificateMessage, certificateBytes: certificateBytes)
            )
        default:
            preconditionFailure()
        }
    }

    mutating func receivedServerCertificateVerify(certificateVerify: CertificateVerify, certificateVerifyBytes: ByteBuffer, deliverResultCallback: (@Sendable (PendingAsyncResult) -> Void)?) throws(TLSError) -> AuthenticationResult {
        switch self {
        case .serverCertificate(let certificateState):

            // Verify that the signature algorithm matches the client's offer.
            if !certificateState.sessionData.signatureAlgorithmOffer.contains(certificateVerify.algorithm) {
                logger.error("server used unexpected signature algorithm: \(certificateVerify.algorithm.rawValue)")
                throw TLSError.illegalParameter
            }

            switch certificateState.configuration.verificationMethod {
            case .certificateCallbacks(let asyncVerifier):
                guard let certificates = try? certificateState.certificates.exportList() else {
                    logger.error("exporting certificates failed")
                    throw TLSError.certificateError
                }
                // Transcription Hash
                let transcriptHash = try certificateState.keyScheduler.dataToSignInServerCertificateVerify().readableBytesView
                // Bundle authentication data.
                var verificationInfo = VerificationInfo(
                    certificates: certificates,
                    signatureAlgorithm: certificateVerify.algorithm.rawValue,
                    signature: certificateVerify.signature.readableBytesView,
                    transcriptHash: transcriptHash
                )
                if let deliverCallback = deliverResultCallback {
                    verificationInfo.deliverResult = { result in
                        deliverCallback(.verification(result))
                    }
                }
                // Pass it to our authentication callback.
                switch asyncVerifier.verifyHandshake(verificationInfo) {
                case .valid:
                    self = .serverCertificateVerify(
                        try ServerCertificateVerifyState.verifiedPeer(originalState: certificateState, certificateVerifyBytes: certificateVerifyBytes)
                    )
                    return .finished
                case .invalid(let reason):
                    logger.error("verification failed: \(reason)")
                    throw TLSError.certificateError
                case .waiting:
                    guard verificationInfo.deliverResult != nil else {
                        logger.error("verification callback returned .waiting but no deliverResultCallback is set")
                        throw TLSError.handshakeError
                    }
                    // We need to ask again later.
                    self = .awaitingVerification(
                        try .init(originalState: certificateState, asyncVerifier: asyncVerifier, verificationInfo: verificationInfo, certificateVerifyBytes: certificateVerifyBytes)
                    )
                    // --> Go into asynchronous verification state.
                    return .delayed
                }
            case .rawPublicKey(let validPublicKeys):
                guard try certificateState.certificates.verifyServerCertificateVerifySignature(
                    message: certificateVerify,
                    validKeys: validPublicKeys,
                    keyScheduler: certificateState.keyScheduler
                ) else {
                    logger.error("verification failed")
                    throw TLSError.certificateError
                }
                self = .serverCertificateVerify(
                    try ServerCertificateVerifyState.verifiedPeer(originalState: certificateState, certificateVerifyBytes: certificateVerifyBytes)
                )
                return .finished
            default:
                guard try certificateState.certificates.verifyServerCertificateVerifySignature(
                    message: certificateVerify,
                    validKeys: [],
                    keyScheduler: certificateState.keyScheduler
                ) else {
                    logger.error("verification failed")
                    throw TLSError.certificateError
                }
                self = .serverCertificateVerify(
                    try ServerCertificateVerifyState.verifiedPeer(originalState: certificateState, certificateVerifyBytes: certificateVerifyBytes)
                )
                return .finished
            }
        default:
            preconditionFailure()
        }
    }

    /// Returns bytes for `ClientFinished`, or bytes for
    /// `Client Certificate | [Client Certificate Verify] | Client Finished`
    /// if client authentication with a certificate or RPK is requested.
    mutating func receivedServerFinished(serverFinished: FinishedMessage, serverFinishedBytes: ByteBuffer, serializer: inout TLSMessageSerializer, deliverResultCallback: (@Sendable (PendingAsyncResult) -> Void)?) throws(TLSError) -> PartialHandshakeResult? {
        switch self {
        case .serverCertificateVerify(var state) where state.sendClientCertificateMessage:
            // process Server finished:
            guard try state.keyScheduler.serverFinishedPayload() == serverFinished.verifyData.readableBytesView else {
                logger.error("invalid server finished payload")
                throw TLSError.negotiationFailed
            }
            try state.keyScheduler.postServerFinished(serverFinishedBytes: serverFinishedBytes)
            return try self.sendClientSecondFlight(
                from: state,
                serializer: &serializer,
                deliverResultCallback: deliverResultCallback
            )
        case .serverCertificateVerify(let state):
            let (newState, clientFinished) =
                try ReadyState.receivingServerFinished(
                    originalState: state, serverFinished: serverFinished,
                    serverFinishedBytes: serverFinishedBytes,
                    serializer: &serializer)
            guard let clientTrafficSecret = newState.keyScheduler.clientApplicationTrafficSecret,
                  let serverTrafficSecret = newState.keyScheduler.serverApplicationTrafficSecret else {
                preconditionFailure()
            }

            self = .readyForData(newState)
            return .init(handshakeBytesToSend: clientFinished, newWriteEncryptionLevel: .application(secret: clientTrafficSecret), newReadEncryptionLevel: .application(secret: serverTrafficSecret))
        case .serverEncryptedExtensions(let state) where state.epskNegotiated || state.sessionResumed:
            let (newState, clientFinished) =
                try ReadyState.receivingServerFinished(
                    originalState: state, serverFinished: serverFinished,
                    serverFinishedBytes: serverFinishedBytes,
                    serializer: &serializer)
            guard let clientTrafficSecret = newState.keyScheduler.clientApplicationTrafficSecret,
                  let serverTrafficSecret = newState.keyScheduler.serverApplicationTrafficSecret else {
                preconditionFailure()
            }

            self = .readyForData(newState)
            return .init(handshakeBytesToSend: clientFinished, newWriteEncryptionLevel: .application(secret: clientTrafficSecret), newReadEncryptionLevel: .application(secret: serverTrafficSecret))

        default:
            preconditionFailure()
        }
    }

    mutating func receivedNewSessionTicket(newSessionTicket: NewSessionTicket, currentTime: Date) throws(TLSError) -> PartialHandshakeResult {
        switch self {
        case .readyForData(let state):
            // newSessionTicket is valid in the ready for data state, but at no other time.
            let ticket = try state.prepareSessionTicket(message: newSessionTicket, currentTime: currentTime)
            logger.notice("generated new session ticket")
            return .init(handshakeBytesToSend: nil, newWriteEncryptionLevel: nil, sessionTicket: ticket.serialize())
        default:
            preconditionFailure()
        }
    }

    // MARK: - The client's second flight
    //
    // Certificate, CertificateVerify and Finished are produced as one flight. Each of the
    // first two may need data from a callback that is not ready yet, so the flight is built
    // as a cascade: every stage either continues into the next or parks, carrying the bytes
    // produced so far. Nothing is emitted until the whole flight is ready.

    /// Resolves the client's certificate list, then continues the flight.
    /// Returns `nil` when parked awaiting a callback.
    mutating func sendClientSecondFlight(
        from state: ServerCertificateVerifyState,
        serializer: inout TLSMessageSerializer,
        deliverResultCallback: (@Sendable (PendingAsyncResult) -> Void)?
    ) throws(TLSError) -> PartialHandshakeResult? {
        let negotiatedType = state.sessionData.clientCertificateType
        let offeredSignatureAlgorithms = state.clientCertificateSignatureAlgorithms ?? []
        var certificateList: [CertificateMessage.CertificateEntry] = []

        switch state.configuration.authenticationMethod {
        case .rawPublicKeyAuth(let clientKey):
            // Only P256 raw public keys are supported on this path.
            if negotiatedType == .rawPublicKey,
               offeredSignatureAlgorithms.contains(where: { $0 == .ecdsa_secp256r1_sha256 }) {
                certificateList = [
                    .init(opaqueCertificateData: ByteBuffer(data: clientKey.publicKey.derRepresentation), extensions: [])
                ]
            } else {
                // Configured to authenticate but unable to: the peer will reject this if it
                // requires client authentication.
                logger.error("client raw public key is not usable for the negotiated parameters, sending empty certificate message")
            }

        case .certificateAuthCallbacks(let asyncAuthenticator):
            var certificateInfo = CertificateInfo(peerOffer: PeerOffer(
                certificateRequestSignatureAlgorithms: offeredSignatureAlgorithms,
                certificateType: negotiatedType,
                serverName: state.configuration.serverName,
                alpn: state.serverALPN
            ))
            if let deliverCallback = deliverResultCallback {
                certificateInfo.deliverResult = { result in
                    deliverCallback(.certificate(result))
                }
            }

            switch asyncAuthenticator.getCertificateChain(certificateInfo) {
            case .available(let list):
                certificateList = try Self.clientCertificateEntries(from: list, negotiatedType: negotiatedType)
            case .unavailable(let reason):
                // As above: the client was configured to authenticate and could not.
                logger.error("authenticator has no suitable client certificate: '\(reason)', sending empty certificate message")
            case .waiting:
                guard certificateInfo.deliverResult != nil else {
                    logger.error("certificate callback returned .waiting but no deliverResultCallback is set")
                    throw TLSError.handshakeError
                }
                self = .awaitingClientCertificate(
                    AwaitingClientCertificateState(originalState: state, certificateInfo: certificateInfo)
                )
                return nil
            }

        default:
            // Not an error on this side: the client never advertised that it could present a
            // certificate, so an empty Certificate message is the expected response.
            logger.info("client is not configured to authenticate, sending empty certificate message")
        }

        return try self.continueAfterClientCertificate(
            from: state,
            certificateList: certificateList,
            accumulated: ByteBuffer(),
            serializer: &serializer,
            deliverResultCallback: deliverResultCallback
        )
    }

    /// Builds the Certificate message, resolves the signature, then continues the flight.
    /// Returns `nil` when parked awaiting a callback.
    mutating func continueAfterClientCertificate(
        from state: ServerCertificateVerifyState,
        certificateList: [CertificateMessage.CertificateEntry],
        accumulated: ByteBuffer,
        serializer: inout TLSMessageSerializer,
        deliverResultCallback: (@Sendable (PendingAsyncResult) -> Void)?
    ) throws(TLSError) -> PartialHandshakeResult? {
        var flight = accumulated
        var (certificateState, certificateBytes) = try ClientCertificateState.sendingClientCertificate(
            originalState: state,
            certificateList: certificateList
        )
        flight.writeBuffer(&certificateBytes)

        // An empty Certificate message is not followed by a CertificateVerify.
        guard certificateState.sentCertificate else {
            let verifyState = try ClientCertificateVerifyState.skippingClientCertificateVerify(originalState: certificateState)
            return try self.finishClientSecondFlight(from: verifyState, accumulated: flight, serializer: &serializer)
        }

        let keyScheduler = certificateState.keyScheduler
        let dataToSign = try keyScheduler.dataToSignInClientCertificateVerify().readableBytesView

        switch certificateState.configuration.authenticationMethod {
        case .rawPublicKeyAuth(let clientKey):
            let algorithm = SignatureScheme.ecdsa_secp256r1_sha256
            let signature = try clientKey.sign(bytes: dataToSign, signatureScheme: algorithm.rawValue)
            return try self.continueAfterClientSignature(
                from: certificateState,
                signature: signature,
                algorithm: algorithm,
                accumulated: flight,
                serializer: &serializer
            )

        case .certificateAuthCallbacks(let asyncAuthenticator):
            var signatureInfo = SignatureInfo(
                transcriptHash: dataToSign,
                peerOffer: PeerOffer(
                    certificateRequestSignatureAlgorithms: certificateState.clientCertificateSignatureAlgorithms ?? [],
                    certificateType: certificateState.sessionData.clientCertificateType,
                    serverName: certificateState.configuration.serverName,
                    alpn: certificateState.serverALPN
                )
            )
            if let deliverCallback = deliverResultCallback {
                signatureInfo.deliverResult = { result in
                    deliverCallback(.signature(result))
                }
            }

            switch asyncAuthenticator.signTranscriptHash(signatureInfo) {
            case .available(let signature, let signatureAlgorithm):
                guard signatureInfo.peerOffer.signatureAlgorithms.contains(signatureAlgorithm) else {
                    logger.error("callback selected signature algorithm not offered by peer")
                    throw TLSError.handshakeFailure
                }
                return try self.continueAfterClientSignature(
                    from: certificateState,
                    signature: signature,
                    algorithm: SignatureScheme(rawValue: signatureAlgorithm),
                    accumulated: flight,
                    serializer: &serializer
                )
            case .unavailable(let reason):
                logger.error("authenticator failed to provide signature: '\(reason)'")
                throw TLSError.handshakeFailure
            case .waiting:
                guard signatureInfo.deliverResult != nil else {
                    logger.error("signature callback returned .waiting but no deliverResultCallback is set")
                    throw TLSError.handshakeError
                }
                self = .awaitingClientSignature(
                    AwaitingClientSignatureState(
                        originalState: certificateState,
                        signatureInfo: signatureInfo,
                        accumulated: flight
                    )
                )
                return nil
            }

        default:
            // Unreachable: sentCertificate is only true when the client can authenticate.
            logger.error("client has a certificate to verify but no way to sign for it")
            throw TLSError.handshakeError
        }
    }

    /// Builds the CertificateVerify message, then finishes the flight.
    mutating func continueAfterClientSignature(
        from state: ClientCertificateState,
        signature: Data,
        algorithm: SignatureScheme,
        accumulated: ByteBuffer,
        serializer: inout TLSMessageSerializer
    ) throws(TLSError) -> PartialHandshakeResult {
        var flight = accumulated
        var (verifyState, verifyBytes) = try ClientCertificateVerifyState.sendingClientCertificateVerify(
            originalState: state,
            signature: signature,
            algorithm: algorithm
        )
        flight.writeBuffer(&verifyBytes)
        return try self.finishClientSecondFlight(from: verifyState, accumulated: flight, serializer: &serializer)
    }

    /// Appends Finished, switches to application keys and completes the handshake.
    mutating func finishClientSecondFlight(
        from state: ClientCertificateVerifyState,
        accumulated: ByteBuffer,
        serializer: inout TLSMessageSerializer
    ) throws(TLSError) -> PartialHandshakeResult {
        var flight = accumulated
        var keyScheduler = state.keyScheduler
        var clientFinishedBuffer = ByteBuffer()
        let clientFinished = try keyScheduler.clientFinishedPayload()
        serializer.writeHandshakeMessage(.finished(.init(verifyData: ByteBuffer(bytes: clientFinished))), into: &clientFinishedBuffer)
        try keyScheduler.postClientFinished(clientFinishedBytes: clientFinishedBuffer)
        flight.writeBuffer(&clientFinishedBuffer)

        let readyState = ReadyState(configuration: state.configuration,
                         negotiatedCipherSuite: state.negotiatedCipherSuite,
                         negotiatedGroup: state.negotiatedGroup,
                         certificates: state.certificates,
                         serverALPN: state.serverALPN,
                         serverQUICTransportParameters: state.serverQUICTransportParameters,
                         earlyDataAccepted: state.earlyDataAccepted,
                         keyScheduler: keyScheduler,
                         epskNegotiated: false,
                         epskNegotiationAttempted: state.epskNegotiationAttempted)
        guard let clientTrafficSecret = readyState.keyScheduler.clientApplicationTrafficSecret,
              let serverTrafficSecret = readyState.keyScheduler.serverApplicationTrafficSecret else {
            preconditionFailure()
        }
        self = .readyForData(readyState)
        logger.info("client sending client certificate, certificate verify, and client finished")
        return .init(handshakeBytesToSend: flight, newWriteEncryptionLevel: .application(secret: clientTrafficSecret), newReadEncryptionLevel: .application(secret: serverTrafficSecret))
    }

    /// Validates a certificate list supplied by a callback and converts it to message entries.
    static func clientCertificateEntries(
        from list: CertificateList,
        negotiatedType: CertificateType
    ) throws(TLSError) -> [CertificateMessage.CertificateEntry] {
        guard list.type == negotiatedType else {
            logger.error("authenticator provided a certificate of a type that was not negotiated")
            throw TLSError.negotiationFailed
        }
        if list.type == .rawPublicKey {
            guard list.entries.count == 1 else {
                logger.error("unexpected number of raw public keys")
                throw TLSError.handshakeError
            }
        }
        return list.entries.map {
            .init(opaqueCertificateData: ByteBuffer(data: $0), extensions: [])
        }
    }
}

// Availability due to `RawSpan`
@available(SwiftTLS 0.1.0, *)
extension HandshakeState {
    struct IdleState {
        var configuration: HandshakeStateMachine.Configuration

        var sessionToResume: SessionTicket?

        var keyScheduler: ClientSessionKeyManager<SHA384>

        init(
            configuration: HandshakeStateMachine.Configuration,
            sessionToResume: SessionTicket?,
        ) {
            self.configuration = configuration
            self.sessionToResume = sessionToResume
            self.keyScheduler = ClientSessionKeyManager(keyLogCallback: configuration.keyLogCallback)
        }
    }

    struct ClientHelloState {
        var configuration: HandshakeStateMachine.Configuration
        var expectedLegacySessionID: LegacySessionID
        var allowedCipherSuites: [CipherSuite]
        var serverCertificateTypes: [CertificateType]
        var clientCertificateTypes: [CertificateType]
        var signatureAlgorithmOffer: [SignatureScheme]
        var ephemeralKeyShare: GeneratedEphemeralPrivateKey?
        var keyScheduler: ClientSessionKeyManager<SHA384>
        var sessionToResume: SessionTicket?
        var epsks: [GeneralEPSK]

        init(
            configuration: HandshakeStateMachine.Configuration,
            expectedLegacySessionID: LegacySessionID,
            allowedCipherSuites: [CipherSuite],
            serverCertificateTypes: [CertificateType],
            clientCertificateTypes: [CertificateType],
            signatureAlgorithmOffer: [SignatureScheme],
            ephemeralKeyShare: GeneratedEphemeralPrivateKey?,
            keyScheduler: ClientSessionKeyManager<SHA384>,
            sessionToResume: SessionTicket?,
            epsks: [GeneralEPSK]
        ) {
            self.configuration = configuration
            self.expectedLegacySessionID = expectedLegacySessionID
            self.allowedCipherSuites = allowedCipherSuites
            self.serverCertificateTypes = serverCertificateTypes
            self.clientCertificateTypes = clientCertificateTypes
            self.signatureAlgorithmOffer = signatureAlgorithmOffer
            self.ephemeralKeyShare = ephemeralKeyShare
            self.keyScheduler = keyScheduler
            self.sessionToResume = sessionToResume
            self.epsks = epsks
        }

        static func sendingClientHello(
            originalState: IdleState,
            clientHello: inout ClientHello,
            sessionToResume: SessionTicket?,
            epsks: [GeneralEPSK],
            useRawEPSKs: Bool,
            ephemeralKeyShare: GeneratedEphemeralPrivateKey?,
            currentTime: Date?
        ) throws(TLSError) -> (state: ClientHelloState, clientHelloBytes: ByteBuffer) {
            var keyScheduler = originalState.keyScheduler
            let clientHelloBytes = try keyScheduler.sendingClientHello(clientHello: &clientHello, sessionToResume: sessionToResume, epsks: epsks, useRawEPSKs: useRawEPSKs, currentTime: currentTime)
            let newState = Self(
                configuration: originalState.configuration,
                expectedLegacySessionID: clientHello.legacySessionID,
                allowedCipherSuites: clientHello.cipherSuites,
                serverCertificateTypes: clientHello.serverCertificateTypes,
                clientCertificateTypes: clientHello.clientCertificateTypes,
                signatureAlgorithmOffer: clientHello.signatureAlgorithms.map { SignatureScheme(rawValue: $0) },
                ephemeralKeyShare: ephemeralKeyShare,
                keyScheduler: keyScheduler,
                sessionToResume: sessionToResume,
                epsks: epsks)
            return (state: newState, clientHelloBytes: clientHelloBytes)
        }
    }

    struct ServerHelloState {
        var configuration: HandshakeStateMachine.Configuration
        var sessionData: SessionData
        var keyScheduler: ClientSessionKeyManager<SHA384>
        var negotiatedCipherSuite: CipherSuite?
        var negotiatedGroup: NamedGroup?
        var signatureAlgorithmOffer: [SignatureScheme]
        var epskNegotiated: Bool = false
        var sessionResumed: Bool = false
        var pskNegotiatedIndex: UInt16?
        let epskNegotiationAttempted: Bool

        init(originalState clientHelloState: ClientHelloState, serverHello: ServerHello, serverHelloBytes: ByteBuffer, clock: some SwiftTLSClock) throws(TLSError) {
            logger.debug("validating server hello")

            // Let's validate this ServerHello. As we have no configuration at the moment, this validation is manual.
            // The rules:
            //
            // - helloRetryRequest is forbidden
            // - the server must have echoed our legacy session ID
            // - the legacy version number must be TLSv1.2
            // - the chosen compression option must be zero
            // - the supported version must be TLSV1.3

            guard !serverHello.isHelloRetryRequest,
                  serverHello.legacySessionIDEcho == clientHelloState.expectedLegacySessionID,
                  serverHello.legacyVersion == .tlsv12,
                  serverHello.legacyCompressionMethod == 0,
                  serverHello.supportedVersion == .tlsv13 else {
                logger.error("server hello invalid for QUIC")
                throw TLSError.handshakeInvalidMessage
            }

            guard let negotiatedCipherSuite = clientHelloState.allowedCipherSuites.confirmNegotiated(serverHello.cipherSuite) else {
                #if SWIFTTLS_EXCLAVECORE
                logger.error("server hello chose a cipher suite we didn't offer (\(String(describing:serverHello.cipherSuite))")
                #else
                logger.error("server hello chose a cipher suite we didn't offer (\(serverHello.cipherSuite))")
                #endif
                throw TLSError.negotiationFailed
            }
            self.negotiatedCipherSuite = negotiatedCipherSuite
            self.signatureAlgorithmOffer = clientHelloState.signatureAlgorithmOffer

            var serverKeyShare: Extension.KeyShare.KeyShareEntry?
            var sessionToResume: SessionTicket?
            var EPSKSelected: GeneralEPSK?

            var observedExtensionTypes = Set<ExtensionType>()

            for ext in serverHello.extensions {
                let (inserted, _) = observedExtensionTypes.insert(ext.type)

                if !inserted {
                    #if SWIFTTLS_EXCLAVECORE
                    logger.error("server offered duplicate extension of type \(String(describing: ext.type)) on server hello")
                    #else
                    logger.error("server offered duplicate extension of type \(ext.type) on server hello")
                    #endif
                    throw TLSError.handshakeInvalidMessage
                }


                switch ext {
                case .keyShare(.serverHello(let offeredKeyShare)):
                    serverKeyShare = offeredKeyShare
                    break

                case .preSharedKey(.serverHello(let acceptedIndex)):
                    if let session = clientHelloState.sessionToResume {
                        guard acceptedIndex == 0 else {
                            logger.error("server hello is trying to resume a session we didn't offer")
                            throw TLSError.negotiationFailed
                        }

                        guard negotiatedCipherSuite == session.cipherSuite else {
                            #if SWIFTTLS_EXCLAVECORE
                            logger.error("server negotiated cipher suite \(String(describing: negotiatedCipherSuite)), expected \(String(describing: session.cipherSuite))")
                            #else
                            logger.error("server negotiated cipher suite \(negotiatedCipherSuite), expected \(session.cipherSuite)")
                            #endif
                            throw TLSError.negotiationFailed
                        }
                        logger.debug("resuming session")
                        sessionToResume = session
                        self.sessionResumed = true
                        self.pskNegotiatedIndex = acceptedIndex
                    } else if !clientHelloState.epsks.isEmpty {
                        guard acceptedIndex == 0 else {
                            logger.error("server hello is trying to use a psk at an index we didn't offer")
                            throw TLSError.negotiationFailed
                        }

                        logger.debug("external psk accepted by server")
                        EPSKSelected = clientHelloState.epsks[0]
                        self.epskNegotiated = true
                        self.pskNegotiatedIndex = acceptedIndex
                    } else {
                        logger.error("server hello sent a pre_shared_key extension when we didn't offer psks")
                        throw TLSError.negotiationFailed
                    }

                default:
                    // We ignore other extensions here
                    ()
                }
            }

            let sharedSecret: SymmetricKey
            let expectedGroup = clientHelloState.configuration.fixedKeyExchangeGroup
            guard let keyShare = serverKeyShare,
                (keyShare.group == expectedGroup) else {
                logger.error("unsupported server key share, expected secp384 or x25519 or x25519-MLKEM768 got \(serverKeyShare?.description ?? "nil")")
                throw TLSError.negotiationFailed
            }

            guard let ephemeralKeyShare = clientHelloState.ephemeralKeyShare else {
                logger.error("missing key share")
                throw TLSError.negotiationFailed
            }

            logger.debug("valid TLS1.3 server hello, constructing shared secret.")
            sharedSecret = try ephemeralKeyShare.decap(ciphertextData: keyShare.keyExchange.readableBytesView)

            self.negotiatedGroup = keyShare.group

            // We need these to validate against EncryptedExtensions later.
            if let sessionToResume = sessionToResume {
                self.sessionData = .resumingSession(sessionToResume)
            } else {
                self.sessionData = .newSession(.init(negotiatedCipherSuite: negotiatedCipherSuite,
                                                     negotiatedGroup: self.negotiatedGroup!,
                                                     serverCertificateTypes: clientHelloState.serverCertificateTypes,
                                                     clientCertificateTypes: clientHelloState.clientCertificateTypes,
                                                     signatureAlgorithmOffer: clientHelloState.signatureAlgorithmOffer))
            }

            let resumptionFailed = sessionToResume == nil && clientHelloState.sessionToResume != nil
            self.epskNegotiationAttempted = !clientHelloState.epsks.isEmpty
            let epskFailed = EPSKSelected == nil && !clientHelloState.epsks.isEmpty

            self.configuration = clientHelloState.configuration
            self.keyScheduler = clientHelloState.keyScheduler
            try self.keyScheduler.postServerHello(ecdheSecret: .init(data: sharedSecret),
                                                  serverHelloBytes: serverHelloBytes,
                                                  pskFailed: resumptionFailed || epskFailed)
            logger.debug("server hello valid")
        }

        enum SessionData {
            case newSession(NewSession)
            case resumingSession(SessionTicket)

            struct NewSession {
                var negotiatedCipherSuite: CipherSuite
                var negotiatedGroup: NamedGroup
                var serverCertificateTypes: [CertificateType]
                var clientCertificateTypes: [CertificateType]
                var signatureAlgorithmOffer: [SignatureScheme]
            }
        }
    }

    struct EncryptedExtensionsState {
        var configuration: HandshakeStateMachine.Configuration
        var sessionData: SessionData?
        var serverALPN: ApplicationLayerProtocol?
        var serverQUICTransportParameters: ByteBuffer?
        var earlyDataAccepted: Bool = false
        var keyScheduler: ClientSessionKeyManager<SHA384>
        var epskNegotiated: Bool
        var sessionResumed: Bool
        let epskNegotiationAttempted: Bool

        init(originalState serverHelloState: ServerHelloState, encryptedExtensions: EncryptedExtensions, extensionBytes: ByteBuffer) throws(TLSError) {
            logger.debug("validating encrypted extensions")

            var serverCertificateType: CertificateType?

            var clientCertificateType: CertificateType?

            var observedExtensionTypes = Set<ExtensionType>()

            for ext in encryptedExtensions.extensions {
                let (inserted, _) = observedExtensionTypes.insert(ext.type)

                if !inserted {
                    #if SWIFTTLS_EXCLAVECORE
                    logger.error("server offered duplicate extension of type \(String(describing: ext.type)) on encrypted extensions")
                    #else
                    logger.error("server offered duplicate extension of type \(ext.type) on encrypted extensions")
                    #endif
                    throw TLSError.handshakeInvalidMessage
                }

                switch ext {
                case .alpn(.selection(let serverALPN)):
                    guard let offeredALPN = serverHelloState.configuration.alpn else {
                        // We didn't send ALPN, invalid.
                        logger.error("server unexpectedly offered alpn")
                        throw TLSError.unsupportedExtension
                    }

                    guard offeredALPN.contains(where: { $0.utf8.elementsEqual(serverALPN.utf8) }) else {
                        logger.error("server selected alpn we did not offer")
                        throw TLSError.illegalParameter
                    }

                    self.serverALPN = serverALPN
                case .quicTransportParameters(let serverTransportParameters):
                    guard serverHelloState.configuration.quicTransportParameters != nil else {
                        // We didn't send transport parameters, invalid.
                        logger.error("server unexpectedly offered transport parameters")
                        throw TLSError.unsupportedExtension
                    }

                    self.serverQUICTransportParameters = serverTransportParameters.opaqueOffer
                case .serverCertificateType(.selection(let selectedType)):
                    if case .none = serverHelloState.configuration.verificationMethod {
                        logger.error("server unexpectedly sent server_certificate_type extension")
                        throw TLSError.unsupportedExtension
                    }

                    let verifiableTypes = serverHelloState.configuration.verifiableServerCertificateTypes
                    guard verifiableTypes.contains(selectedType) else {
                        logger.error("server reported unsupported certificate type")
                        throw TLSError.negotiationFailed
                    }

                    // If the only supported type is x509 these extensions should be omitted.
                    guard verifiableTypes != [.x509] else {
                        logger.error("server unexpectedly sent server_certificate_type extension")
                        throw TLSError.negotiationFailed
                    }
                    serverCertificateType = selectedType
                case .clientCertificateType(.selection(let selectedType)):
                    logger.info("got client cert type ext")
                    let providableTypes = serverHelloState.configuration.providableClientCertificateTypes
                    guard !providableTypes.isEmpty else {
                        logger.error("server unexpectedly sent client_certificate_type extension")
                        throw TLSError.unsupportedExtension
                    }

                    // The server must choose from what this client offered; anything else is a
                    // type we have no credential for. Mirrors the server_certificate_type check
                    // above.
                    guard providableTypes.contains(selectedType) else {
                        logger.error("server selected a client certificate type we did not offer")
                        throw TLSError.negotiationFailed
                    }
                    clientCertificateType = selectedType
                case .earlyData:
                    // this checks if either resumed or external PSK
                    if (serverHelloState.epskNegotiated || serverHelloState.sessionResumed), let index = serverHelloState.pskNegotiatedIndex, index == 0 {
                        if case .resumingSession(let session) = serverHelloState.sessionData, session.maxEarlyDataSize == 0 {
                            logger.error("server unexpectedly offered early data for session with max early data size 0")
                            throw TLSError.negotiationFailed
                        }
                        logger.info("server accepted early data")
                        self.earlyDataAccepted = true
                    } else {
                        logger.error("server unexpectedly offered early data")
                        throw TLSError.negotiationFailed
                    }
                default:
                    // Ignore unknown extensions
                    ()
                }
            }

            switch serverHelloState.sessionData {
            case .newSession(let newSession):
                guard let negotiatedType = newSession.serverCertificateTypes.confirmNegotiated(serverCertificateType ?? .x509) else {
#if SWIFTTLS_EXCLAVECORE
                    logger.error("server chose non-offered certificate type \(String(describing: serverCertificateType ?? .x509))")
#else
                    logger.error("server chose non-offered certificate type \(serverCertificateType ?? .x509)")
#endif
                    throw TLSError.negotiationFailed
                }
                // RFC 7250 section 4.2 has a server that will not request a client certificate
                // omit `client_certificate_type` entirely, so an absent extension is not a
                // selection of the default type and there is nothing to confirm against our
                // offer. Only check what the server actually chose. `.x509` stays the default
                // for presentation if a CertificateRequest arrives anyway, and
                // `sendClientSecondFlight` sends an empty certificate message when we cannot
                // provide that type.
                let negotiatedClientCertType: CertificateType
                if let clientCertificateType {
                    guard let confirmed = newSession.clientCertificateTypes.confirmNegotiated(clientCertificateType) else {
#if SWIFTTLS_EXCLAVECORE
                        logger.error("server chose non-offered client certificate type \(String(describing: clientCertificateType))")
#else
                        logger.error("server chose non-offered client certificate type \(clientCertificateType)")
#endif
                        throw TLSError.negotiationFailed
                    }
                    negotiatedClientCertType = confirmed
                } else {
                    negotiatedClientCertType = .x509
                }

                self.sessionData = .newSession(.init(negotiatedCipherSuite: newSession.negotiatedCipherSuite,
                                                     negotiatedGroup: newSession.negotiatedGroup,
                                                     serverCertificateType: negotiatedType,
                                                     clientCertificateType: negotiatedClientCertType,
                                                     signatureAlgorithmOffer: newSession.signatureAlgorithmOffer))
            case .resumingSession(let resumedSession):
                guard serverCertificateType == nil else {
                    logger.error("server provided server_certificate_type extension while resuming")
                    throw TLSError.negotiationFailed
                }
                self.sessionData = .resumingSession(resumedSession)
            }
            self.configuration = serverHelloState.configuration
            self.keyScheduler = serverHelloState.keyScheduler
            self.epskNegotiated = serverHelloState.epskNegotiated
            self.sessionResumed = serverHelloState.sessionResumed
            self.epskNegotiationAttempted = serverHelloState.epskNegotiationAttempted
            try self.keyScheduler.addPreFinishedMessageToTransportHash(extensionBytes)

            logger.debug("encrypted extensions valid")
        }

        enum SessionData {
            case newSession(NewSession)
            case resumingSession(SessionTicket)

            // We should have another session type for epsks
            struct NewSession {
                var negotiatedCipherSuite: CipherSuite
                var negotiatedGroup: NamedGroup
                var serverCertificateType: CertificateType
                var clientCertificateType: CertificateType
                var signatureAlgorithmOffer: [SignatureScheme]
                var serverName: String?
            }

            var negotiatedCipherSuite: CipherSuite {
                switch self {
                case .newSession(let newSession):
                    return newSession.negotiatedCipherSuite
                case .resumingSession(let resumingSession):
                    return resumingSession.cipherSuite
                }
            }

            var negotiatedGroup: NamedGroup? {
                switch self {
                case .newSession(let newSession):
                    return newSession.negotiatedGroup
                case .resumingSession(let resumingSession):
                    return resumingSession.group
                }
            }
        }

        var isResumption: Bool {
            switch self.sessionData {
            case .newSession:
                return false
            case .resumingSession:
                return true
            case nil:
                return false
            }
        }
    }

    struct ServerCertificateRequestState {
        var configuration: HandshakeStateMachine.Configuration
        var sessionData: EncryptedExtensionsState.SessionData?
        var negotiatedCipherSuite: CipherSuite
        var negotiatedGroup: NamedGroup
        var serverALPN: ApplicationLayerProtocol?
        var serverQUICTransportParameters: ByteBuffer?
        var earlyDataAccepted: Bool
        var keyScheduler: ClientSessionKeyManager<SHA384>
        let epskNegotiationAttempted: Bool
        let sendClientCertificateMessage: Bool
        let clientCertificateSignatureAlgorithms: [SignatureScheme]?

        init(originalState encryptedExtensionsState: EncryptedExtensionsState, serverCertificateRequest: CertificateRequest, certificateRequestBytes: ByteBuffer) throws(TLSError) {
            logger.debug("processing certificate request")
            // Check that the context string is empty since:
            // RFC 8446
            // This field SHALL be zero
            // length unless used for the post-handshake authentication exchanges
            // described in Section 4.6.2.
            guard serverCertificateRequest.certificateRequestContext.readableBytes == 0 else {
                logger.error("received unexpected context: \(serverCertificateRequest.certificateRequestContext.readableBytes)")
                throw TLSError.handshakeInvalidMessage
            }

            // A set of extensions describing the parameters of the
            // certificate being requested.  The "signature_algorithms" extension
            // MUST be specified, and other extensions may optionally be included
            // if defined for this message.  Clients MUST ignore unrecognized
            // extensions.
            guard serverCertificateRequest.extensions.count > 0 else {
                logger.error("received certificate request with no extensions")
                throw TLSError.handshakeInvalidMessage
            }

            let serverSupportedSignatureAlgorithms = serverCertificateRequest.extensions.first(where: { ext in ext.type == .signatureAlgorithms})
            switch serverSupportedSignatureAlgorithms! {
                case .signatureAlgorithms(let sigAlgs):
                    self.clientCertificateSignatureAlgorithms = sigAlgs.schemes
                default:
                    self.clientCertificateSignatureAlgorithms = nil
            }
            // TODO: Should do more to check for duplicate extensions on all messages
            guard serverCertificateRequest.extensions.count(where: { ext in ext.type == .signatureAlgorithms}) == 1 else {
                logger.error("received certificate request without exactly one 'signature_algorithms' extension.")
                throw TLSError.handshakeInvalidMessage
            }

            guard case .newSession(let newSessionData) = encryptedExtensionsState.sessionData else {
                logger.error("received server certificate request message while resuming session")
                throw TLSError.handshakeUnexpectedMessage
            }
            self.sessionData = encryptedExtensionsState.sessionData

            // If the server requests client authentication but no cert is available.
            // According to RFC 8446:
            //   If the server requests client authentication but no
            //   suitable certificate is available, the client MUST send a Certificate
            //   message containing no certificates (i.e., with the "certificate_list"
            //   field having length 0).
            self.sendClientCertificateMessage = true

            self.configuration = encryptedExtensionsState.configuration
            self.negotiatedCipherSuite = newSessionData.negotiatedCipherSuite
            self.negotiatedGroup = newSessionData.negotiatedGroup
            self.serverALPN = encryptedExtensionsState.serverALPN
            self.serverQUICTransportParameters = encryptedExtensionsState.serverQUICTransportParameters
            self.earlyDataAccepted = encryptedExtensionsState.earlyDataAccepted
            self.keyScheduler = encryptedExtensionsState.keyScheduler
            self.epskNegotiationAttempted = encryptedExtensionsState.epskNegotiationAttempted
            try self.keyScheduler.addPreFinishedMessageToTransportHash(certificateRequestBytes)
        }
    }

    struct ServerCertificateState {
        var configuration: HandshakeStateMachine.Configuration
        var sessionData: EncryptedExtensionsState.SessionData.NewSession
        var negotiatedCipherSuite: CipherSuite
        var negotiatedGroup: NamedGroup
        var serverALPN: ApplicationLayerProtocol?
        var serverQUICTransportParameters: ByteBuffer?
        var earlyDataAccepted: Bool
        var certificates: PeerCertificateBundle
        var keyScheduler: ClientSessionKeyManager<SHA384>
        let epskNegotiationAttempted: Bool
        let sendClientCertificateMessage: Bool
        let clientCertificateSignatureAlgorithms: [SignatureScheme]?

        init(originalState: ServerCertificateRequestState, serverCertificate: CertificateMessage, certificateBytes: ByteBuffer) throws(TLSError) {
            logger.debug("validating certificate")

            // Quickly check that the context string is empty.
            guard serverCertificate.certificateRequestContext.readableBytes == 0 else {
                logger.error("received unexpected context: \(serverCertificate.certificateRequestContext.readableBytes)")
                throw TLSError.handshakeInvalidMessage
            }

            guard case .newSession(let newSessionData) = originalState.sessionData else {
                logger.error("received server certificate message while resuming session")
                throw TLSError.handshakeUnexpectedMessage
            }

            // This is mostly a straight copy, but we unpack the certificates too.
            self.configuration = originalState.configuration
            self.sessionData = newSessionData
            self.negotiatedCipherSuite = originalState.negotiatedCipherSuite
            self.negotiatedGroup = originalState.negotiatedGroup
            self.serverALPN = originalState.serverALPN
            self.serverQUICTransportParameters = originalState.serverQUICTransportParameters
            self.earlyDataAccepted = originalState.earlyDataAccepted
            self.certificates = try PeerCertificateBundle(expectedCertificateType: newSessionData.serverCertificateType,
                                                          peerCertificateMessage: serverCertificate, fromClient: false)
            self.keyScheduler = originalState.keyScheduler
            self.epskNegotiationAttempted = originalState.epskNegotiationAttempted
            self.sendClientCertificateMessage = originalState.sendClientCertificateMessage
            self.clientCertificateSignatureAlgorithms = originalState.clientCertificateSignatureAlgorithms
            try self.keyScheduler.addPreFinishedMessageToTransportHash(certificateBytes)

            logger.debug("certificate valid")
        }

        init(originalState encryptedExtensionsState: EncryptedExtensionsState, serverCertificate: CertificateMessage, certificateBytes: ByteBuffer) throws(TLSError) {
            logger.debug("validating certificate")

            // Quickly check that the context string is empty.
            guard serverCertificate.certificateRequestContext.readableBytes == 0 else {
                logger.error("received unexpected context: \(serverCertificate.certificateRequestContext.readableBytes)")
                throw TLSError.handshakeInvalidMessage
            }

            guard case .newSession(let newSessionData) = encryptedExtensionsState.sessionData else {
                logger.error("received server certificate message while resuming session")
                throw TLSError.handshakeUnexpectedMessage
            }
            self.sessionData = newSessionData

            // This is mostly a straight copy, but we unpack the certificates too.
            self.configuration = encryptedExtensionsState.configuration
            self.negotiatedCipherSuite = newSessionData.negotiatedCipherSuite
            self.negotiatedGroup = newSessionData.negotiatedGroup
            self.serverALPN = encryptedExtensionsState.serverALPN
            self.serverQUICTransportParameters = encryptedExtensionsState.serverQUICTransportParameters
            self.earlyDataAccepted = encryptedExtensionsState.earlyDataAccepted
            self.certificates = try PeerCertificateBundle(expectedCertificateType: newSessionData.serverCertificateType,
                                                          peerCertificateMessage: serverCertificate, fromClient: false)
            self.keyScheduler = encryptedExtensionsState.keyScheduler
            self.epskNegotiationAttempted = encryptedExtensionsState.epskNegotiationAttempted
            self.sendClientCertificateMessage = false
            self.clientCertificateSignatureAlgorithms = nil
            try self.keyScheduler.addPreFinishedMessageToTransportHash(certificateBytes)

            logger.debug("certificate valid")
        }
    }

    struct AwaitingVerificationState {
        var configuration: HandshakeStateMachine.Configuration
        var sessionData: EncryptedExtensionsState.SessionData.NewSession
        var negotiatedCipherSuite: CipherSuite
        var negotiatedGroup: NamedGroup
        var certificates: PeerCertificateBundle
        var serverALPN: ApplicationLayerProtocol?
        var serverQUICTransportParameters: ByteBuffer?
        var earlyDataAccepted: Bool
        var keyScheduler: ClientSessionKeyManager<SHA384>
        let epskNegotiationAttempted: Bool
        let sendClientCertificateMessage: Bool
        let clientCertificateSignatureAlgorithms: [SignatureScheme]?
        var verificationInfo: VerificationInfo
        var certificateVerifyBytes: ByteBuffer
        var asyncVerifier: AsyncVerifier

        init(originalState state: ServerCertificateState, asyncVerifier: AsyncVerifier, verificationInfo: VerificationInfo, certificateVerifyBytes: ByteBuffer) throws(TLSError) {
            self.configuration = state.configuration
            self.sessionData = state.sessionData
            self.negotiatedCipherSuite = state.negotiatedCipherSuite
            self.negotiatedGroup = state.negotiatedGroup
            self.certificates = state.certificates
            self.serverALPN = state.serverALPN
            self.serverQUICTransportParameters = state.serverQUICTransportParameters
            self.earlyDataAccepted = state.earlyDataAccepted
            self.keyScheduler = state.keyScheduler
            self.epskNegotiationAttempted = state.epskNegotiationAttempted
            self.sendClientCertificateMessage = state.sendClientCertificateMessage
            self.clientCertificateSignatureAlgorithms = state.clientCertificateSignatureAlgorithms
            self.asyncVerifier = asyncVerifier
            self.verificationInfo = verificationInfo
            self.certificateVerifyBytes = certificateVerifyBytes
        }
    }

    struct ServerCertificateVerifyState {
        var configuration: HandshakeStateMachine.Configuration
        var sessionData: EncryptedExtensionsState.SessionData.NewSession
        var negotiatedCipherSuite: CipherSuite
        var negotiatedGroup: NamedGroup
        var certificates: PeerCertificateBundle
        var serverALPN: ApplicationLayerProtocol?
        var serverQUICTransportParameters: ByteBuffer?
        var earlyDataAccepted: Bool
        var keyScheduler: ClientSessionKeyManager<SHA384>
        let epskNegotiationAttempted: Bool
        let sendClientCertificateMessage: Bool
        let clientCertificateSignatureAlgorithms: [SignatureScheme]?

        init(originalState state: ServerCertificateState, certificateVerifyBytes: ByteBuffer) throws(TLSError) {
            self.configuration = state.configuration
            self.sessionData = state.sessionData
            self.negotiatedCipherSuite = state.negotiatedCipherSuite
            self.negotiatedGroup = state.negotiatedGroup
            self.certificates = state.certificates
            self.serverALPN = state.serverALPN
            self.serverQUICTransportParameters = state.serverQUICTransportParameters
            self.earlyDataAccepted = state.earlyDataAccepted
            self.keyScheduler = state.keyScheduler
            self.epskNegotiationAttempted = state.epskNegotiationAttempted
            self.sendClientCertificateMessage = state.sendClientCertificateMessage
            self.clientCertificateSignatureAlgorithms = state.clientCertificateSignatureAlgorithms
            try self.keyScheduler.addPreFinishedMessageToTransportHash(certificateVerifyBytes)
        }

        init(originalState state: AwaitingVerificationState, certificateVerifyBytes: ByteBuffer) throws(TLSError) {
            self.configuration = state.configuration
            self.sessionData = state.sessionData
            self.negotiatedCipherSuite = state.negotiatedCipherSuite
            self.negotiatedGroup = state.negotiatedGroup
            self.certificates = state.certificates
            self.serverALPN = state.serverALPN
            self.serverQUICTransportParameters = state.serverQUICTransportParameters
            self.earlyDataAccepted = state.earlyDataAccepted
            self.keyScheduler = state.keyScheduler
            self.epskNegotiationAttempted = state.epskNegotiationAttempted
            self.sendClientCertificateMessage = state.sendClientCertificateMessage
            self.clientCertificateSignatureAlgorithms = state.clientCertificateSignatureAlgorithms
            try self.keyScheduler.addPreFinishedMessageToTransportHash(certificateVerifyBytes)
        }

        static func verifiedPeer(originalState state: ServerCertificateState, certificateVerifyBytes: ByteBuffer) throws(TLSError) -> ServerCertificateVerifyState {
            return try .init(originalState: state, certificateVerifyBytes: certificateVerifyBytes)
        }

        static func verifiedPeer(originalState state: AwaitingVerificationState, certificateVerifyBytes: ByteBuffer) throws(TLSError) -> ServerCertificateVerifyState {
            return try .init(originalState: state, certificateVerifyBytes: certificateVerifyBytes)
        }
    }

    struct AwaitingClientCertificateState {
        var originalState: ServerCertificateVerifyState
        var certificateInfo: CertificateInfo

        // Metadata mirrored from `originalState` so the state machine's accessors can read it.
        var negotiatedCipherSuite: CipherSuite { originalState.negotiatedCipherSuite }
        var negotiatedGroup: NamedGroup { originalState.negotiatedGroup }
        var serverALPN: ApplicationLayerProtocol? { originalState.serverALPN }
        var serverQUICTransportParameters: ByteBuffer? { originalState.serverQUICTransportParameters }
        var earlyDataAccepted: Bool { originalState.earlyDataAccepted }
        var epskNegotiationAttempted: Bool { originalState.epskNegotiationAttempted }

        init(originalState: ServerCertificateVerifyState, certificateInfo: CertificateInfo) {
            self.originalState = originalState
            self.certificateInfo = certificateInfo
        }
    }

    struct AwaitingClientSignatureState {
        var originalState: ClientCertificateState
        var signatureInfo: SignatureInfo
        /// The client's `Certificate` message, held until the rest of the flight is ready.
        var accumulated: ByteBuffer

        var negotiatedCipherSuite: CipherSuite { originalState.negotiatedCipherSuite }
        var negotiatedGroup: NamedGroup { originalState.negotiatedGroup }
        var serverALPN: ApplicationLayerProtocol? { originalState.serverALPN }
        var serverQUICTransportParameters: ByteBuffer? { originalState.serverQUICTransportParameters }
        var earlyDataAccepted: Bool { originalState.earlyDataAccepted }
        var epskNegotiationAttempted: Bool { originalState.epskNegotiationAttempted }

        init(originalState: ClientCertificateState, signatureInfo: SignatureInfo, accumulated: ByteBuffer) {
            self.originalState = originalState
            self.signatureInfo = signatureInfo
            self.accumulated = accumulated
        }
    }

    struct ClientCertificateState {
        // only valid transition is ServerCertificateVerifyState -> ClientCertificateState
        var configuration: HandshakeStateMachine.Configuration
        var sessionData: EncryptedExtensionsState.SessionData.NewSession
        var negotiatedCipherSuite: CipherSuite
        var negotiatedGroup: NamedGroup
        var certificates: PeerCertificateBundle
        var serverALPN: ApplicationLayerProtocol?
        var serverQUICTransportParameters: ByteBuffer?
        var earlyDataAccepted: Bool
        var keyScheduler: ClientSessionKeyManager<SHA384>
        let epskNegotiationAttempted: Bool
        let sendClientCertificateMessage: Bool
        let clientCertificateSignatureAlgorithms: [SignatureScheme]?
        /// `false` when an empty Certificate message was sent, in which case no
        /// CertificateVerify may follow it.
        let sentCertificate: Bool

        init(originalState state: ServerCertificateVerifyState, keyScheduler: ClientSessionKeyManager<SHA384>, sentCertificate: Bool) throws(TLSError) {
            self.configuration = state.configuration
            self.sessionData = state.sessionData
            self.negotiatedCipherSuite = state.negotiatedCipherSuite
            self.negotiatedGroup = state.negotiatedGroup
            self.certificates = state.certificates
            self.serverALPN = state.serverALPN
            self.serverQUICTransportParameters = state.serverQUICTransportParameters
            self.earlyDataAccepted = state.earlyDataAccepted
            self.keyScheduler = keyScheduler
            self.epskNegotiationAttempted = state.epskNegotiationAttempted
            self.sendClientCertificateMessage = state.sendClientCertificateMessage
            self.clientCertificateSignatureAlgorithms = state.clientCertificateSignatureAlgorithms
            self.sentCertificate = sentCertificate
        }

        /// Builds the Certificate message from an already-resolved certificate list.
        ///
        /// An empty list is the RFC 8446 "no suitable certificate" signal.
        static func sendingClientCertificate(
            originalState serverCertificateVerifyState: ServerCertificateVerifyState,
            certificateList: [CertificateMessage.CertificateEntry]
        ) throws(TLSError) -> (state: ClientCertificateState, clientCertificateBytes: ByteBuffer) {
            let clientCertificateMessage = CertificateMessage(
                certificateRequestContext: ByteBuffer(),
                certificateList: certificateList
            )

            var keyScheduler = serverCertificateVerifyState.keyScheduler
            var clientCertificateBytes = ByteBuffer()
            clientCertificateBytes.writeHandshakeMessage(clientCertificateMessage)
            try keyScheduler.addPostFinishedMessageToTransportHash(clientCertificateBytes)
            let newState = try Self(
                originalState: serverCertificateVerifyState,
                keyScheduler: keyScheduler,
                sentCertificate: !certificateList.isEmpty
            )
            return (newState, clientCertificateBytes)
        }
    }

    struct ClientCertificateVerifyState {
        var configuration: HandshakeStateMachine.Configuration
        var negotiatedCipherSuite: CipherSuite
        var negotiatedGroup: NamedGroup
        var certificates: PeerCertificateBundle
        var serverALPN: ApplicationLayerProtocol?
        var serverQUICTransportParameters: ByteBuffer?
        var earlyDataAccepted: Bool
        var keyScheduler: ClientSessionKeyManager<SHA384>
        let epskNegotiationAttempted: Bool
        let sendClientCertificateMessage: Bool
        let clientCertificateSignatureAlgorithms: [SignatureScheme]?

        init(originalState state: ClientCertificateState, keyScheduler: ClientSessionKeyManager<SHA384>) throws(TLSError) {
            self.configuration = state.configuration
            self.negotiatedCipherSuite = state.negotiatedCipherSuite
            self.negotiatedGroup = state.negotiatedGroup
            self.certificates = state.certificates
            self.serverALPN = state.serverALPN
            self.serverQUICTransportParameters = state.serverQUICTransportParameters
            self.earlyDataAccepted = state.earlyDataAccepted
            self.keyScheduler = keyScheduler
            self.epskNegotiationAttempted = state.epskNegotiationAttempted
            self.sendClientCertificateMessage = state.sendClientCertificateMessage
            self.clientCertificateSignatureAlgorithms = state.clientCertificateSignatureAlgorithms
        }

        // only valid transition is ClientCertificateState -> ClientCertificateVerifyState
        /// No CertificateVerify follows an empty Certificate message.
        static func skippingClientCertificateVerify(originalState clientCertificateState: ClientCertificateState) throws(TLSError) -> ClientCertificateVerifyState {
            return try Self.init(originalState: clientCertificateState, keyScheduler: clientCertificateState.keyScheduler)
        }

        /// Builds the CertificateVerify message from an already-resolved signature.
        static func sendingClientCertificateVerify(
            originalState clientCertificateState: ClientCertificateState,
            signature: Data,
            algorithm: SignatureScheme
        ) throws(TLSError) -> (state: ClientCertificateVerifyState, clientCertificateVerifyBytes: ByteBuffer) {
            var keyScheduler = clientCertificateState.keyScheduler
            let clientCertificateVerifyMessage = CertificateVerify(
                algorithm: algorithm,
                signature: ByteBuffer(data: signature)
                )
            var clientCertificateVerifyBytes = ByteBuffer()
            clientCertificateVerifyBytes.writeHandshakeMessage(clientCertificateVerifyMessage)
            try keyScheduler.addPostFinishedMessageToTransportHash(clientCertificateVerifyBytes)
            let newState = try Self(originalState: clientCertificateState, keyScheduler: keyScheduler)

            return (newState, clientCertificateVerifyBytes)
        }
    }

    // could get here from EE, ServerCertificateVerifyState, or ClientCertificateVerifyState
    struct ReadyState {

        var configuration: HandshakeStateMachine.Configuration

        var negotiatedCipherSuite: CipherSuite?

        var negotiatedGroup: NamedGroup?

        var certificates: PeerCertificateBundle?

        var serverALPN: ApplicationLayerProtocol?

        var serverQUICTransportParameters: ByteBuffer?

        var earlyDataAccepted: Bool

        var keyScheduler: ClientSessionKeyManager<SHA384>

        var epskNegotiated: Bool

        let epskNegotiationAttempted: Bool

        init(
            configuration: HandshakeStateMachine.Configuration,
            negotiatedCipherSuite: CipherSuite?,
            negotiatedGroup: NamedGroup?,
            certificates: PeerCertificateBundle?,
            serverALPN: ApplicationLayerProtocol?,
            serverQUICTransportParameters: ByteBuffer?,
            earlyDataAccepted: Bool,
            keyScheduler: ClientSessionKeyManager<SHA384>,
            epskNegotiated: Bool,
            epskNegotiationAttempted: Bool
        ) {
            self.configuration = configuration
            self.negotiatedCipherSuite = negotiatedCipherSuite
            self.negotiatedGroup = negotiatedGroup
            self.certificates = certificates
            self.serverALPN = serverALPN
            self.serverQUICTransportParameters = serverQUICTransportParameters
            self.earlyDataAccepted = earlyDataAccepted
            self.keyScheduler = keyScheduler
            self.epskNegotiated = epskNegotiated
            self.epskNegotiationAttempted = epskNegotiationAttempted
        }

        func prepareSessionTicket(message: NewSessionTicket, currentTime: Date) throws(TLSError) -> SessionTicket {
            let ticketPSK = try self.keyScheduler.generateSessionTicketPSK(ticketNonce: message.ticketNonce)
            guard let peerCertificates = self.certificates else {
                throw TLSError.sessionMissingPeerCertificates
            }
            guard let negotiatedCipherSuite, let negotiatedGroup else {
                throw TLSError.sessionMissingNegotiatedCipherSuiteOrGroup
            }
            return try SessionTicket(message: message,
                                     psk: ticketPSK,
                                     cipherSuite: negotiatedCipherSuite,
                                     group: negotiatedGroup,
                                     alpn: self.serverALPN,
                                     certificateBundle: peerCertificates,
                                     currentTime: currentTime)
        }

        /// Creates a `ReadyState` and returns `ClientFinished` bytes
        static func receivingServerFinished(originalState state: ServerCertificateVerifyState,
                                            serverFinished: FinishedMessage,
                                            serverFinishedBytes: ByteBuffer,
                                            serializer: inout TLSMessageSerializer) throws(TLSError) -> (ReadyState, ByteBuffer) {

            var keyScheduler = state.keyScheduler
            guard try keyScheduler.serverFinishedPayload() == serverFinished.verifyData.readableBytesView else {
                logger.error("invalid server finished payload")
                throw TLSError.negotiationFailed
            }
            try keyScheduler.postServerFinished(serverFinishedBytes: serverFinishedBytes)

            let clientFinished = try keyScheduler.clientFinishedPayload()
            var clientFinishedBuffer = ByteBuffer()
            serializer.writeHandshakeMessage(.finished(.init(verifyData: ByteBuffer(bytes: clientFinished))), into: &clientFinishedBuffer)
            try keyScheduler.postClientFinished(clientFinishedBytes: clientFinishedBuffer)

            let state = Self(configuration: state.configuration,
                             negotiatedCipherSuite: state.negotiatedCipherSuite,
                             negotiatedGroup: state.negotiatedGroup,
                             certificates: state.certificates,
                             serverALPN: state.serverALPN,
                             serverQUICTransportParameters: state.serverQUICTransportParameters,
                             earlyDataAccepted: state.earlyDataAccepted,
                             keyScheduler: keyScheduler,
                             epskNegotiated: false,
                             epskNegotiationAttempted: state.epskNegotiationAttempted
                            )

            return (state, clientFinishedBuffer)
        }

        /// Creates a `ReadyState` and returns `ClientFinished` bytes.
        ///
        /// Called when client authentication with a certificate or RPK is in progress.
        static func receivingServerFinished(originalState state: ClientCertificateVerifyState,
                                            serverFinished: FinishedMessage,
                                            serverFinishedBytes: ByteBuffer,
                                            serializer: inout TLSMessageSerializer) throws(TLSError) -> (ReadyState, ByteBuffer) {

            var keyScheduler = state.keyScheduler
            guard try keyScheduler.serverFinishedPayload() == serverFinished.verifyData.readableBytesView else {
                logger.error("invalid server finished payload")
                throw TLSError.negotiationFailed
            }
            try keyScheduler.postServerFinished(serverFinishedBytes: serverFinishedBytes)

            let clientFinished = try keyScheduler.clientFinishedPayload()
            var clientFinishedBuffer = ByteBuffer()
            serializer.writeHandshakeMessage(.finished(.init(verifyData: ByteBuffer(bytes: clientFinished))), into: &clientFinishedBuffer)
            try keyScheduler.postClientFinished(clientFinishedBytes: clientFinishedBuffer)

            let state = Self(configuration: state.configuration,
                             negotiatedCipherSuite: state.negotiatedCipherSuite,
                             negotiatedGroup: state.negotiatedGroup,
                             certificates: state.certificates,
                             serverALPN: state.serverALPN,
                             serverQUICTransportParameters: state.serverQUICTransportParameters,
                             earlyDataAccepted: state.earlyDataAccepted,
                             keyScheduler: keyScheduler,
                             epskNegotiated: false,
                             epskNegotiationAttempted: state.epskNegotiationAttempted
                             )

            return (state, clientFinishedBuffer)
        }

        /// Creates a `ReadyState` and returns `ClientFinished` bytes.
        ///
        /// Called during resumption or using an external psk
        static func receivingServerFinished(originalState state: EncryptedExtensionsState,
                                            serverFinished: FinishedMessage,
                                            serverFinishedBytes: ByteBuffer,
                                            serializer: inout TLSMessageSerializer) throws(TLSError) -> (ReadyState, ByteBuffer) {

            guard state.sessionResumed || state.epskNegotiated else {
                logger.error("received server finished message while not resuming session or using an external pre shared key")
                throw TLSError.handshakeUnexpectedMessage
            }

            var negotiatedCipherSuite: CipherSuite?
            var negotiatedGroup: NamedGroup?
            var peerCertificates: PeerCertificateBundle?
            if case .resumingSession(let ticket) = state.sessionData {
                negotiatedCipherSuite = ticket.cipherSuite
                negotiatedGroup = ticket.group
                peerCertificates = ticket.certificateBundle
            } else if let sessionData = state.sessionData {
                // external psk used
                negotiatedCipherSuite = sessionData.negotiatedCipherSuite
                negotiatedGroup = sessionData.negotiatedGroup
                peerCertificates = nil
            }

            var keyScheduler = state.keyScheduler
            guard try keyScheduler.serverFinishedPayload() == serverFinished.verifyData.readableBytesView else {
                logger.error("invalid server finished payload")
                throw TLSError.negotiationFailed
            }
            try keyScheduler.postServerFinished(serverFinishedBytes: serverFinishedBytes)

            let clientFinished = try keyScheduler.clientFinishedPayload()
            var clientFinishedBuffer = ByteBuffer()
            serializer.writeHandshakeMessage(.finished(.init(verifyData: ByteBuffer(bytes: clientFinished))), into: &clientFinishedBuffer)
            try keyScheduler.postClientFinished(clientFinishedBytes: clientFinishedBuffer)

            let state = Self(configuration: state.configuration,
                             negotiatedCipherSuite: negotiatedCipherSuite,
                             negotiatedGroup: negotiatedGroup,
                             certificates: peerCertificates,
                             serverALPN: state.serverALPN,
                             serverQUICTransportParameters: state.serverQUICTransportParameters,
                             earlyDataAccepted: state.earlyDataAccepted,
                             keyScheduler: keyScheduler,
                             epskNegotiated: state.epskNegotiated,
                             epskNegotiationAttempted: state.epskNegotiationAttempted
                             )

            return (state, clientFinishedBuffer)
        }

        func generateHashForAuthenticator(transcript: ByteBuffer) -> ByteBuffer {
            return self.keyScheduler.generateHashForAuthenticator(transcript: transcript)
        }

        func generateHMACForAuthenticator(transcript: ByteBuffer, key: SymmetricKey) -> ByteBuffer {
            return self.keyScheduler.generateHMACForAuthenticator(transcript: transcript, key:key)
        }
    }
}

// Availability due to `RawSpan`
@available(SwiftTLS 0.1.0, *)
extension HandshakeState {
    var logDescription: String {
        switch self {
        case .idle:
            return "idle"
        case .clientHello:
            return "clientHello"
        case .serverHello:
            return "serverHello"
        case .serverEncryptedExtensions:
            return "serverEncryptedExtensions"
        case .serverCertificateRequest:
            return "serverCertificateRequest"
        case .awaitingVerification:
            return "awaitingVerification"
        case .awaitingClientCertificate:
            return "awaitingClientCertificate"
        case .awaitingClientSignature:
            return "awaitingClientSignature"
        case .serverCertificate:
            return "serverCertificate"
        case .serverCertificateVerify:
            return "serverCertificateVerify"
        case .readyForData:
            return "readyForData"
        }
    }
}
