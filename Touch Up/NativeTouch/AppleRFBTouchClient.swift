import Darwin
import Foundation

/// Connection state for macOS 27.3+ native VNC (`0x26`) touch forwarding.
public enum NativeTouchConnectionState: Equatable, Sendable {
    case disabled
    case connecting
    case ready(displays: [AppleRFBDisplayRecord])
    case unsupported(reason: String)
    case error(reason: String)

    public var isReady: Bool {
        if case .ready = self { return true }
        return false
    }

    public var readyDisplays: [AppleRFBDisplayRecord] {
        if case .ready(let displays) = self { return displays }
        return []
    }
}

public enum AppleRFBTouchClientError: Error, LocalizedError, Equatable, Sendable {
    case serviceUnavailable(String)
    case authenticationFailed(String)
    case unsupported(String)
    case connectionClosed(stage: String)
    case ioError(String)

    public var errorDescription: String? {
        switch self {
        case .serviceUnavailable(let msg): return msg
        case .authenticationFailed(let msg): return msg
        case .unsupported(let msg): return msg
        case .connectionClosed(let stage): return "Disconnected from local Screen Sharing (\(stage))"
        case .ioError(let msg): return msg
        }
    }

    public var isUnsupported: Bool {
        if case .unsupported = self { return true }
        return false
    }

    /// Distinguishes retryable transient session/network errors from permanent errors (unsupported protocol or bad credentials).
    public var isRetryable: Bool {
        switch self {
        case .unsupported, .authenticationFailed:
            return false
        case .serviceUnavailable, .connectionClosed, .ioError:
            return true
        }
    }
}

/// Lightweight zero-frame native touch (`0x26`) client for local macOS 27.3 Screen Sharing (`RFB 003.889`).
///
/// - Authenticates to `127.0.0.1:5900` via Apple DH (type 30) or SRP-6a (type 36);
/// - Verifies `0x26` native touch capability, control permission, and `0x12` encryption support;
/// - Establishes AES-128-CBC record encryption, reads `0x451` display layout, and disarms video frames via `AutoFrameBufferUpdate(0xFFFFFFFF)`;
/// - Maintains single-owner FD lifecycle (`ioQueue` is the sole `close()` owner; `disconnect()` only calls `shutdown()`).
public final class AppleRFBTouchClient: @unchecked Sendable {
    public typealias StateHandler = @Sendable (NativeTouchConnectionState) -> Void

    private let host: String
    private let port: UInt16
    private let stateHandler: StateHandler

    private let ioQueue = DispatchQueue(label: "de.schafe.Touch-Up.nativeTouch.io", qos: .userInteractive)
    private let txLock = NSLock()

    private var socketFD: Int32 = -1
    private var cipher: AppleRFBRecordCipher?
    private var currentDisplays: [AppleRFBDisplayRecord] = []
    private var isRunning = false
    private var generation: UInt64 = 0

    private static let maxSkippablePayloadBytes = 16 * 1024 * 1024

    public init(
        host: String = "127.0.0.1",
        port: UInt16 = 5900,
        onStateChange: @escaping StateHandler
    ) {
        self.host = host
        self.port = port
        self.stateHandler = onStateChange
    }

    deinit {
        disconnectInternal(notify: false)
    }

    /// Connects asynchronously, verifies credentials and `0x26` native touch support, and keeps a zero-frame session open.
    public func connect(username: String, password: String) async -> Result<[AppleRFBDisplayRecord], AppleRFBTouchClientError> {
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedUser.isEmpty, !password.isEmpty else {
            let err = AppleRFBTouchClientError.authenticationFailed("Enter your local macOS username and password")
            stateHandler(.error(reason: err.localizedDescription))
            return .failure(err)
        }

        disconnectInternal(notify: false)
        let myGen: UInt64 = txLock.withLock {
            generation &+= 1
            isRunning = true
            return generation
        }
        stateHandler(.connecting)

        return await withCheckedContinuation { continuation in
            ioQueue.async { [weak self] in
                guard let self else {
                    continuation.resume(returning: .failure(.connectionClosed(stage: "Client deallocated")))
                    return
                }
                do {
                    let session = try self.performHandshake(username: trimmedUser, password: password, generation: myGen)
                    // ioQueue is the sole close() owner of session.fd; detach under txLock first to prevent concurrent send/shutdown races.
                    defer {
                        self.txLock.withLock {
                            if self.socketFD == session.fd {
                                self.socketFD = -1
                                self.cipher = nil
                                self.currentDisplays = []
                            }
                        }
                        Darwin.close(session.fd)
                    }

                    let stillActive = self.txLock.withLock { () -> Bool in
                        guard self.isRunning, self.generation == myGen else { return false }
                        self.socketFD = session.fd
                        self.cipher = session.cipher
                        self.currentDisplays = session.layout.displays
                        return true
                    }
                    guard stillActive else {
                        continuation.resume(returning: .failure(.connectionClosed(stage: "Connection cancelled")))
                        return
                    }

                    self.stateHandler(.ready(displays: session.layout.displays))
                    continuation.resume(returning: .success(session.layout.displays))

                    self.runReceiveLoop(
                        fd: session.fd,
                        reader: session.reader,
                        generation: myGen
                    )
                } catch let err as AppleRFBTouchClientError {
                    let wasRunning = self.cleanupSocket(matchingGeneration: myGen)
                    if wasRunning {
                        if err.isUnsupported {
                            self.stateHandler(.unsupported(reason: err.localizedDescription))
                        } else {
                            self.stateHandler(.error(reason: err.localizedDescription))
                        }
                    }
                    continuation.resume(returning: .failure(err))
                } catch {
                    let wasRunning = self.cleanupSocket(matchingGeneration: myGen)
                    let wrapped = AppleRFBTouchClientError.ioError(error.localizedDescription)
                    if wasRunning {
                        self.stateHandler(.error(reason: wrapped.localizedDescription))
                    }
                    continuation.resume(returning: .failure(wrapped))
                }
            }
        }
    }

    public func disconnect() {
        disconnectInternal(notify: true)
    }

    private func disconnectInternal(notify: Bool) {
        txLock.withLock {
            generation &+= 1
            isRunning = false
            let fd = socketFD
            socketFD = -1
            cipher = nil
            currentDisplays = []
            if fd >= 0 {
                // Only shutdown() under lock to wake blocking recv/send; ioQueue defer performs close().
                _ = Darwin.shutdown(fd, SHUT_RDWR)
            }
        }
        if notify {
            stateHandler(.disabled)
        }
    }

    /// Returns whether `displayID` is present in the active VNC session layout.
    public func hasDisplay(id displayID: UInt32) -> Bool {
        txLock.withLock {
            guard isRunning, socketFD >= 0, cipher != nil else { return false }
            return currentDisplays.contains { $0.displayID == displayID }
        }
    }

    /// Sends an encrypted `0x26` native multi-touch report for `displayID`.
    @discardableResult
    public func sendTouchReport(displayID: UInt32, contacts: [UniversalHIDTouchContact]) -> Bool {
        let message = UniversalHIDTouchReport.encodeTouchesMessage(displayID: displayID, contacts: contacts)
        return sendEncryptedMessage(message)
    }

    @discardableResult
    private func sendEncryptedMessage(_ plaintext: Data) -> Bool {
        txLock.lock()
        defer { txLock.unlock() }
        guard isRunning, socketFD >= 0, let cipher else { return false }
        let fd = socketFD
        do {
            let wire = try cipher.encrypt(plaintext)
            try Self.writeAll(fd: fd, data: wire, stage: "Send encrypted message")
            return true
        } catch {
            // encrypt() advanced txIV/txSequence; on write failure the cipher stream is desynced, so shutdown immediately.
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            socketFD = -1
            self.cipher = nil
            currentDisplays = []
            return false
        }
    }

    // MARK: - Handshake

    private struct EstablishedSession {
        let fd: Int32
        let cipher: AppleRFBRecordCipher
        let reader: RecordStreamReader
        let layout: AppleRFBDisplayLayout
    }

    private func performHandshake(username: String, password: String, generation myGen: UInt64) throws -> EstablishedSession {
        let stillBeforeConnect = txLock.withLock { isRunning && generation == myGen }
        guard stillBeforeConnect else {
            throw AppleRFBTouchClientError.connectionClosed(stage: "Connection cancelled")
        }

        let fd = try Self.connectTCP(host: host, port: port, timeoutSec: 3)
        var shouldClose = true
        defer {
            if shouldClose {
                txLock.withLock {
                    if self.socketFD == fd {
                        self.socketFD = -1
                        self.cipher = nil
                        self.currentDisplays = []
                    }
                }
                Darwin.close(fd)
            }
        }

        let registered = txLock.withLock { () -> Bool in
            guard isRunning, generation == myGen else { return false }
            socketFD = fd
            return true
        }
        guard registered else {
            throw AppleRFBTouchClientError.connectionClosed(stage: "Connection cancelled")
        }

        // 1. RFB Version
        let versionData = try Self.readExact(fd: fd, count: 12, stage: "1/12 Read RFB version")
        let versionString = String(data: versionData, encoding: .ascii) ?? ""
        guard versionString.hasPrefix("RFB 003.889") else {
            throw AppleRFBTouchClientError.unsupported("Local VNC version '\(versionString.trimmingCharacters(in: .whitespacesAndNewlines))' does not support Apple RFB 003.889")
        }
        try Self.writeAll(fd: fd, data: Data(AppleRFBProtocol.rfbVersionString.utf8), stage: "1/12 Send RFB version")

        // 2. Security Types
        let secCountByte = try Self.readExact(fd: fd, count: 1, stage: "2/12 Read security type count")[0]
        guard secCountByte > 0 else {
            throw AppleRFBTouchClientError.unsupported("Local Screen Sharing rejected connection (no security types)")
        }
        let secTypes = Array(try Self.readExact(fd: fd, count: Int(secCountByte), stage: "2/12 Read security types"))

        // 3–6. Authenticate (prefer Security Type 30 Apple DH, fallback to Type 36 SRP-6a)
        let wrapKey: Data
        if secTypes.contains(AppleRFBProtocol.securityTypeDH) {
            try Self.writeAll(fd: fd, data: Data([AppleRFBProtocol.securityTypeDH]), stage: "3/12 Select DH (type 30)")
            let dhHdr = Array(try Self.readExact(fd: fd, count: 4, stage: "4/12 Read DH header"))
            let generator = AppleRFBProtocol.readBE16(dhHdr, at: 0)
            let keyLength = Int(AppleRFBProtocol.readBE16(dhHdr, at: 2))
            guard keyLength >= 16, keyLength <= 1024 else {
                throw AppleRFBTouchClientError.authenticationFailed("Unexpected DH key length (\(keyLength))")
            }
            let prime = try Self.readExact(fd: fd, count: keyLength, stage: "4/12 Read DH prime")
            let serverPub = try Self.readExact(fd: fd, count: keyLength, stage: "4/12 Read DH server key")

            let challenge = AppleRFBDH.ServerChallenge(
                generator: generator,
                keyLength: keyLength,
                prime: prime,
                serverPublicKey: serverPub
            )
            let dhResponse = try AppleRFBDH.computeClientResponse(
                username: username,
                password: password,
                challenge: challenge
            )
            try Self.writeAll(fd: fd, data: dhResponse.wirePayload, stage: "5/12 Send DH credentials")

            let securityResult = try Self.readBE32(fd: fd, stage: "6/12 Read DH auth result")
            guard securityResult == 0 else {
                throw AppleRFBTouchClientError.authenticationFailed("Invalid username/password, or account lacks Screen Sharing access")
            }
            wrapKey = dhResponse.wrapKey
        } else if secTypes.contains(AppleRFBProtocol.securityTypeSRP) {
            let msg1 = AppleRFBSRP.buildCombinedTypeAndMessage1(username: username)
            try Self.writeAll(fd: fd, data: msg1, stage: "3/12 Send SRP Message 1")

            let msg2Len = Int(try Self.readBE32(fd: fd, stage: "4/12 Read SRP Message 2 length"))
            guard msg2Len > 0, msg2Len < 65_536 else {
                throw AppleRFBTouchClientError.authenticationFailed("Unexpected SRP Message 2 length (\(msg2Len))")
            }
            let msg2Payload = try Self.readExact(fd: fd, count: msg2Len, stage: "4/12 Read SRP Message 2")
            let challenge = try AppleRFBSRP.parseMessage2(msg2Payload)

            let proof = try AppleRFBSRP.computeClientProof(password: password, challenge: challenge)
            let msg3 = AppleRFBSRP.buildMessage3(proof: proof)
            try Self.writeAll(fd: fd, data: msg3, stage: "5/12 Send SRP Message 3")

            let wordOrLen = try Self.readBE32(fd: fd, stage: "6/12 Read SRP Message 4")
            if wordOrLen == 1 {
                throw AppleRFBTouchClientError.authenticationFailed("Invalid username/password, or account lacks Screen Sharing access")
            }
            guard wordOrLen >= 64, wordOrLen < 65_536 else {
                throw AppleRFBTouchClientError.authenticationFailed("SRP authentication rejected (status \(wordOrLen))")
            }
            let msg4Payload = try Self.readExact(fd: fd, count: Int(wordOrLen), stage: "6/12 Read SRP Message 4 payload")
            let serverVerify = try AppleRFBSRP.parseMessage4(msg4Payload)
            guard serverVerify.m2 == proof.expectedM2 else {
                throw AppleRFBTouchClientError.authenticationFailed("SRP server proof (M2) verification failed")
            }
            let securityResult = try Self.readBE32(fd: fd, stage: "6/12 Read SRP auth result")
            guard securityResult == 0 else {
                throw AppleRFBTouchClientError.authenticationFailed("Account authentication failed (check Screen Sharing allow-list)")
            }
            wrapKey = proof.wrapKey
        } else {
            let typesDesc = secTypes.map(String.init).joined(separator: ", ")
            throw AppleRFBTouchClientError.unsupported("Screen Sharing does not offer DH (30) or SRP (36) auth (available: \(typesDesc))")
        }

        // 7. ClientInit (0x81) & Extended ServerInit
        try Self.writeAll(fd: fd, data: AppleRFBProtocol.clientInitMessage(), stage: "7/12 Send ClientInit")
        let initHeader = Array(try Self.readExact(fd: fd, count: 24, stage: "7/12 Read ServerInit header"))
        let fbWidth = AppleRFBProtocol.readBE16(initHeader, at: 0)
        let fbHeight = AppleRFBProtocol.readBE16(initHeader, at: 2)
        let nameLen = Int(AppleRFBProtocol.readBE32(initHeader, at: 20))
        guard nameLen >= 0, nameLen < 65_536 else {
            throw AppleRFBTouchClientError.ioError("Unexpected ServerInit length (\(nameLen))")
        }
        let namePayload = try Self.readExact(fd: fd, count: nameLen, stage: "7/12 Read ServerInit capabilities")
        let serverInit = try AppleRFBProtocol.parseServerInit(width: fbWidth, height: fbHeight, namePayload: namePayload)

        let bitmapHex = serverInit.acceptedMessagesBitmap.map { String(format: "%02x", $0) }.joined()
        let flagsHex = String(format: "0x%08x", serverInit.serverFlags)
        guard serverInit.supportsTouches else {
            throw AppleRFBTouchClientError.unsupported("macOS VNC 0x26 native touch is not supported on this system (flags=\(flagsHex), bitmap=\(bitmapHex))")
        }
        guard serverInit.mayControl else {
            throw AppleRFBTouchClientError.unsupported("Account has observe-only access and cannot inject touch input (flags=\(flagsHex))")
        }
        guard serverInit.supportsEncryption else {
            throw AppleRFBTouchClientError.unsupported("Screen Sharing record encryption (0x12) is not enabled (bitmap=\(bitmapHex))")
        }

        // 8. Cleartext Prelude + SetEncryption 1 & 2
        var prelude = Data()
        prelude.append(AppleRFBProtocol.viewerInfoMessage())
        prelude.append(AppleRFBProtocol.setModeControlMessage())
        prelude.append(AppleRFBProtocol.setEncryptionStartMessage())
        prelude.append(AppleRFBProtocol.setEncryptionEnableInboundMessage())
        try Self.writeAll(fd: fd, data: prelude, stage: "8/12 Send encryption prelude")

        // 9. Wait for cleartext 0x44f Rekey rect
        let rekeyPayload = try Self.waitForClearRekey(fd: fd)
        let recordCipher = try AppleRFBRecordCipher.fromRekeyPayload(rekeyPayload, wrapKey: wrapKey)
        let reader = RecordStreamReader(fd: fd, cipher: recordCipher)

        // 10. Encrypted SetPixelFormat + SetEncodings
        var setupMsgs = Data()
        setupMsgs.append(AppleRFBProtocol.setPixelFormatBGRA32Message())
        setupMsgs.append(AppleRFBProtocol.setEncodingsTouchOnlyMessage())
        try Self.writeAll(fd: fd, data: try recordCipher.encrypt(setupMsgs), stage: "10/12 Send pixel format & encodings")

        // 11. Wait for initial 0x451 AppleDisplayLayout
        let layout = try Self.waitForInitialLayout(reader: reader)
        guard layout.isPhysicalConsoleActive else {
            throw AppleRFBTouchClientError.ioError("Session is locked, virtual, or off-console; yielding to avoid blocking display wake")
        }

        // 12. Disarm framebuffer updates (zero-frame keepalive)
        let disarm = AppleRFBProtocol.autoFrameBufferUpdateMessage(
            intervalMicros: 0xFFFF_FFFF,
            width: max(layout.framebufferWidthPixels, 1),
            height: max(layout.framebufferHeightPixels, 1)
        )
        try Self.writeAll(fd: fd, data: try recordCipher.encrypt(disarm), stage: "12/12 Disarm video updates")

        // Clear handshake read timeout (zero-frame mode is silent when idle), tighten send timeout, enable TCP keepalive
        var noTimeout = timeval(tv_sec: 0, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &noTimeout, socklen_t(MemoryLayout<timeval>.size))
        var touchSendTimeout = timeval(tv_sec: 0, tv_usec: 250_000)
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &touchSendTimeout, socklen_t(MemoryLayout<timeval>.size))
        var keepAlive: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &keepAlive, socklen_t(MemoryLayout<Int32>.size))

        shouldClose = false
        return EstablishedSession(fd: fd, cipher: recordCipher, reader: reader, layout: layout)
    }

    private func runReceiveLoop(fd: Int32, reader: RecordStreamReader, generation myGen: UInt64) {
        while true {
            let active = txLock.withLock { isRunning && generation == myGen && socketFD == fd }
            if !active { return }

            do {
                if let updatedLayout = try Self.readOneServerMessage(reader: reader) {
                    guard updatedLayout.isPhysicalConsoleActive else {
                        _ = cleanupSocket(matchingGeneration: myGen)
                        stateHandler(.error(reason: "Desktop locked or external VNC virtual session active; disconnected to prevent black screen"))
                        return
                    }
                    txLock.withLock {
                        if self.isRunning && self.generation == myGen {
                            self.currentDisplays = updatedLayout.displays
                        }
                    }
                    let disarm = AppleRFBProtocol.autoFrameBufferUpdateMessage(
                        intervalMicros: 0xFFFF_FFFF,
                        width: max(updatedLayout.framebufferWidthPixels, 1),
                        height: max(updatedLayout.framebufferHeightPixels, 1)
                    )
                    _ = sendEncryptedMessage(disarm)
                    stateHandler(.ready(displays: updatedLayout.displays))
                }
            } catch {
                let wasRunning = cleanupSocket(matchingGeneration: myGen)
                if wasRunning {
                    stateHandler(.error(reason: "Native touch connection lost: \(error.localizedDescription)"))
                }
                return
            }
        }
    }

    @discardableResult
    private func cleanupSocket(matchingGeneration myGen: UInt64) -> Bool {
        txLock.withLock {
            guard generation == myGen else { return false }
            let wasRunning = isRunning
            isRunning = false
            let fd = socketFD
            socketFD = -1
            cipher = nil
            currentDisplays = []
            if fd >= 0 {
                _ = Darwin.shutdown(fd, SHUT_RDWR)
            }
            return wasRunning
        }
    }

    // MARK: - Server Message Parsing

    private static func waitForClearRekey(fd: Int32) throws -> Data {
        let stage = "9/12 Wait for 0x44f rekey"
        for _ in 0..<32 {
            let msgType = try readExact(fd: fd, count: 1, stage: stage)[0]
            switch msgType {
            case 0x00:
                let hdr = Array(try readExact(fd: fd, count: 3, stage: stage))
                let rectCount = Int(AppleRFBProtocol.readBE16(hdr, at: 1))
                for _ in 0..<rectCount {
                    let rectHdr = Array(try readExact(fd: fd, count: 12, stage: stage))
                    let encoding = Int32(bitPattern: AppleRFBProtocol.readBE32(rectHdr, at: 8))
                    if encoding == AppleRFBProtocol.encodingRekey {
                        return try readExact(fd: fd, count: 36, stage: stage)
                    } else {
                        throw AppleRFBTouchClientError.ioError("Unexpected encoding \(encoding) while waiting for 0x44f rekey")
                    }
                }
            case 0x14:
                _ = try readExact(fd: fd, count: 7, stage: stage)
            case 0x02:
                break
            case 0x03:
                let hdr = Array(try readExact(fd: fd, count: 7, stage: stage))
                let len = Int(AppleRFBProtocol.readBE32(hdr, at: 3))
                if len > 0 { try skipExact(fd: fd, count: len, stage: stage) }
            default:
                throw AppleRFBTouchClientError.ioError("Unexpected cleartext message type 0x\(String(format: "%02x", msgType))")
            }
        }
        throw AppleRFBTouchClientError.ioError("Timed out waiting for 0x44f rekey")
    }

    private static func waitForInitialLayout(reader: RecordStreamReader) throws -> AppleRFBDisplayLayout {
        for _ in 0..<64 {
            if let layout = try readOneServerMessage(reader: reader) {
                return layout
            }
        }
        throw AppleRFBTouchClientError.ioError("Did not receive initial 0x451 display layout")
    }

    private static func readOneServerMessage(reader: RecordStreamReader) throws -> AppleRFBDisplayLayout? {
        let msgType = try reader.readExact(1)[0]
        switch msgType {
        case 0x00:
            let hdr = Array(try reader.readExact(3))
            let rectCount = Int(AppleRFBProtocol.readBE16(hdr, at: 1))
            var parsedLayout: AppleRFBDisplayLayout?
            for _ in 0..<rectCount {
                let rectHdr = Array(try reader.readExact(12))
                let w = Int(AppleRFBProtocol.readBE16(rectHdr, at: 4))
                let h = Int(AppleRFBProtocol.readBE16(rectHdr, at: 6))
                let encoding = Int32(bitPattern: AppleRFBProtocol.readBE32(rectHdr, at: 8))

                switch encoding {
                case AppleRFBProtocol.encodingDisplayLayout:
                    let lenBytes = Array(try reader.readExact(2))
                    let payloadLen = Int(AppleRFBProtocol.readBE16(lenBytes, at: 0))
                    let payload = try reader.readExact(payloadLen)
                    parsedLayout = try AppleRFBProtocol.parseDisplayLayout(payload: payload)

                case AppleRFBProtocol.encodingDisplayInfo:
                    let infoHdr = Array(try reader.readExact(10))
                    let count = Int(AppleRFBProtocol.readBE16(infoHdr, at: 8))
                    if count > 0 {
                        try reader.skipExact(count * 0x1c)
                    }

                case AppleRFBProtocol.encodingVendorKeysyms,
                     AppleRFBProtocol.encodingKeyboardSource,
                     AppleRFBProtocol.encodingDeviceInfo:
                    let lenBytes = Array(try reader.readExact(2))
                    let payloadLen = Int(AppleRFBProtocol.readBE16(lenBytes, at: 0))
                    if payloadLen > 0 {
                        try reader.skipExact(payloadLen)
                    }

                case AppleRFBProtocol.encodingCursorPos:
                    break

                case AppleRFBProtocol.encodingCursorImage:
                    let cHdr = Array(try reader.readExact(8))
                    let compLen = Int(AppleRFBProtocol.readBE32(cHdr, at: 4))
                    if compLen > 0 {
                        try reader.skipExact(compLen)
                    }

                case AppleRFBProtocol.encodingZRLE, 0x06, 0x3e8, 0x3e9, 0x3ea:
                    let lenBytes = Array(try reader.readExact(4))
                    let compLen = Int(AppleRFBProtocol.readBE32(lenBytes, at: 0))
                    if compLen > 0 {
                        try reader.skipExact(compLen)
                    }

                case 0x00:
                    let rawLen = w * h * 4
                    if rawLen > 0 {
                        try reader.skipExact(rawLen)
                    }

                default:
                    throw AppleRFBTouchClientError.ioError("Unhandled framebuffer encoding \(encoding)")
                }
            }
            return parsedLayout

        case 0x01:
            let hdr = Array(try reader.readExact(5))
            let count = Int(AppleRFBProtocol.readBE16(hdr, at: 3))
            if count > 0 { try reader.skipExact(count * 6) }
            return nil

        case 0x02:
            return nil

        case 0x03:
            let hdr = Array(try reader.readExact(7))
            let len = Int(AppleRFBProtocol.readBE32(hdr, at: 3))
            if len > 0 { try reader.skipExact(len) }
            return nil

        case 0x14:
            let body = Array(try reader.readExact(7))
            let cmd = AppleRFBProtocol.readBE16(body, at: 5)
            if cmd == 1 {
                throw AppleRFBTouchClientError.connectionClosed(stage: "Server sent MiscStatus=1 disconnect")
            }
            return nil

        case 0x1f, 0x20:
            let hdr = Array(try reader.readExact(15))
            let compLen = Int(AppleRFBProtocol.readBE32(hdr, at: 11))
            if compLen > 0 { try reader.skipExact(compLen) }
            return nil

        case 0x23:
            let hdr = Array(try reader.readExact(17))
            let size = Int(AppleRFBProtocol.readBE16(hdr, at: 1))
            if size > 14 { try reader.skipExact(size - 14) }
            return nil

        default:
            throw AppleRFBTouchClientError.ioError("Unknown encrypted server message 0x\(String(format: "%02x", msgType))")
        }
    }

    // MARK: - Record Stream Reader & POSIX Socket Helpers

    private final class RecordStreamReader {
        private let fd: Int32
        private let cipher: AppleRFBRecordCipher
        private var buffer = Data()
        private var readOffset = 0

        init(fd: Int32, cipher: AppleRFBRecordCipher) {
            self.fd = fd
            self.cipher = cipher
        }

        func readExact(_ count: Int) throws -> Data {
            if count == 0 { return Data() }
            while (buffer.count - readOffset) < count {
                if readOffset > 0 && readOffset >= 4096 {
                    buffer.removeSubrange(0..<readOffset)
                    readOffset = 0
                }
                let lenBytes = Array(try AppleRFBTouchClient.readExact(fd: fd, count: 2, stage: "Read encrypted record length"))
                let ctLen = Int(AppleRFBProtocol.readBE16(lenBytes, at: 0))
                let ciphertext = try AppleRFBTouchClient.readExact(fd: fd, count: ctLen, stage: "Read encrypted record body")
                let plain = try cipher.decryptRecord(ciphertext: ciphertext)
                buffer.append(plain)
            }
            let slice = Data(buffer[readOffset..<(readOffset + count)])
            readOffset += count
            if readOffset == buffer.count {
                buffer.removeAll(keepingCapacity: true)
                readOffset = 0
            }
            return slice
        }

        func skipExact(_ count: Int) throws {
            guard count >= 0, count <= AppleRFBTouchClient.maxSkippablePayloadBytes else {
                throw AppleRFBTouchClientError.ioError("Invalid skip length (\(count) bytes)")
            }
            var remaining = count
            while remaining > 0 {
                let available = buffer.count - readOffset
                if available > 0 {
                    let take = min(available, remaining)
                    readOffset += take
                    remaining -= take
                    if readOffset == buffer.count {
                        buffer.removeAll(keepingCapacity: true)
                        readOffset = 0
                    }
                    continue
                }
                let lenBytes = Array(try AppleRFBTouchClient.readExact(fd: fd, count: 2, stage: "Read encrypted record length"))
                let ctLen = Int(AppleRFBProtocol.readBE16(lenBytes, at: 0))
                let ciphertext = try AppleRFBTouchClient.readExact(fd: fd, count: ctLen, stage: "Read encrypted record body")
                let plain = try cipher.decryptRecord(ciphertext: ciphertext)
                buffer.append(plain)
            }
        }
    }

    private static func connectTCP(host: String, port: UInt16, timeoutSec: Int) throws -> Int32 {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw AppleRFBTouchClientError.ioError("Failed to create TCP socket (errno=\(errno))")
        }

        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else {
            Darwin.close(fd)
            throw AppleRFBTouchClientError.ioError("Invalid host address: \(host)")
        }

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        let connectRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if connectRes < 0 {
            let err = errno
            if err != EINPROGRESS {
                Darwin.close(fd)
                if err == ECONNREFUSED {
                    throw AppleRFBTouchClientError.serviceUnavailable("Screen Sharing is disabled (127.0.0.1:\(port) refused). Enable Screen Sharing in System Settings → General → Sharing.")
                }
                throw AppleRFBTouchClientError.ioError("Failed to connect to local Screen Sharing (errno=\(err))")
            }

            let deadline = ProcessInfo.processInfo.systemUptime + Double(timeoutSec)
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            var pollRes: Int32 = 0
            while true {
                let remainingMs = Int32(max(1.0, ((deadline - ProcessInfo.processInfo.systemUptime) * 1000.0).rounded(.up)))
                pollRes = Darwin.poll(&pfd, 1, remainingMs)
                if pollRes < 0 && errno == EINTR {
                    if ProcessInfo.processInfo.systemUptime >= deadline {
                        pollRes = 0
                        break
                    }
                    continue
                }
                break
            }
            guard pollRes > 0 else {
                Darwin.close(fd)
                throw AppleRFBTouchClientError.serviceUnavailable("Timed out connecting to local Screen Sharing (check Sharing settings)")
            }
            var soErr: Int32 = 0
            var soLen = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &soLen)
            if soErr != 0 {
                Darwin.close(fd)
                if soErr == ECONNREFUSED {
                    throw AppleRFBTouchClientError.serviceUnavailable("Screen Sharing is disabled (127.0.0.1:\(port) refused). Enable Screen Sharing in System Settings → General → Sharing.")
                }
                throw AppleRFBTouchClientError.ioError("Failed to connect to local Screen Sharing (errno=\(soErr))")
            }
        }

        _ = fcntl(fd, F_SETFL, flags)
        var rcvTimeout = timeval(tv_sec: 15, tv_usec: 0)
        var sndTimeout = timeval(tv_sec: 5, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcvTimeout, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sndTimeout, socklen_t(MemoryLayout<timeval>.size))
        return fd
    }

    private static func skipExact(fd: Int32, count: Int, stage: String) throws {
        guard count >= 0, count <= maxSkippablePayloadBytes else {
            throw AppleRFBTouchClientError.ioError("\(stage) invalid skip length (\(count) bytes)")
        }
        var remaining = count
        var scratch = [UInt8](repeating: 0, count: min(count, 8192))
        while remaining > 0 {
            let chunk = min(remaining, scratch.count)
            let n = scratch.withUnsafeMutableBytes { raw in
                Darwin.recv(fd, raw.baseAddress!, chunk, 0)
            }
            if n > 0 {
                remaining -= n
            } else if n == 0 {
                throw AppleRFBTouchClientError.connectionClosed(stage: stage)
            } else {
                let err = errno
                if err == EINTR { continue }
                throw AppleRFBTouchClientError.ioError("\(stage) failed (errno=\(err))")
            }
        }
    }

    private static func readExact(fd: Int32, count: Int, stage: String) throws -> Data {
        if count == 0 { return Data() }
        var buffer = [UInt8](repeating: 0, count: count)
        var received = 0
        while received < count {
            let n = buffer.withUnsafeMutableBytes { raw in
                Darwin.recv(fd, raw.baseAddress! + received, count - received, 0)
            }
            if n > 0 {
                received += n
            } else if n == 0 {
                throw AppleRFBTouchClientError.connectionClosed(stage: stage)
            } else {
                let err = errno
                if err == EINTR { continue }
                throw AppleRFBTouchClientError.ioError("\(stage) failed (errno=\(err))")
            }
        }
        return Data(buffer)
    }

    private static func readBE32(fd: Int32, stage: String) throws -> UInt32 {
        let bytes = Array(try readExact(fd: fd, count: 4, stage: stage))
        return AppleRFBProtocol.readBE32(bytes, at: 0)
    }

    private static func writeAll(fd: Int32, data: Data, stage: String) throws {
        let bytes = Array(data)
        var sent = 0
        while sent < bytes.count {
            let n = bytes.withUnsafeBytes { raw in
                Darwin.send(fd, raw.baseAddress! + sent, bytes.count - sent, 0)
            }
            if n > 0 {
                sent += n
            } else {
                let err = errno
                if err == EINTR { continue }
                throw AppleRFBTouchClientError.ioError("\(stage) failed (errno=\(err))")
            }
        }
    }
}
