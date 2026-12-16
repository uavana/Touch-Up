import CommonCrypto
import CryptoKit
import Darwin
import Foundation
import Testing
import TouchUpCore
@testable import TouchUpNativeTouch

@Suite("Apple RFB 003.889 Native Touch Protocol, Crypto & Core Integration Tests")
struct AppleRFBNativeTouchTests {

    @Test("BigUInt big-endian encoding, arithmetic, and Montgomery modPow")
    func bigUIntArithmeticAndModPow() {
        let a = BigUInt(123_456_789)
        let b = BigUInt(987_654_321)
        #expect((a + b) == BigUInt(1_111_111_110))
        #expect((b - a) == BigUInt(864_197_532))
        #expect((a * BigUInt(2)) == BigUInt(246_913_578))

        let base = BigUInt(5)
        let exp = BigUInt(117)
        let mod = BigUInt(1_000_000_007)
        let actual = base.modPow(exp, modulus: mod)

        var expected: UInt64 = 1
        for _ in 0..<117 {
            expected = (expected * 5) % 1_000_000_007
        }
        #expect(actual == BigUInt(expected))

        var modulusBytes = [UInt8](repeating: 0xAB, count: 512)
        modulusBytes[0] = 0xFF
        modulusBytes[511] |= 0x01
        let bigMod = BigUInt(bigEndianData: Data(modulusBytes))
        let g = BigUInt(5)
        let e1 = BigUInt(bigEndianData: Data((0..<32).map { UInt8(($0 * 13 + 7) & 0xFF) }))
        let e2 = BigUInt(bigEndianData: Data((0..<32).map { UInt8(($0 * 29 + 3) & 0xFF) }))
        let lhs = (g.modPow(e1, modulus: bigMod) * g.modPow(e2, modulus: bigMod)) % bigMod
        let rhs = g.modPow(e1 + e2, modulus: bigMod)
        #expect(lhs == rhs)

        let paddedG = g.toBigEndianData(paddedTo: 512)
        #expect(paddedG.count == 512)
        #expect(paddedG.last == 5)
        #expect(paddedG.first == 0)
    }

    @Test("UniversalHID 58-byte Report 9 and 78-byte little-endian 0x26 message encoding")
    func universalHIDReportAndTouchesMessage() {
        let contacts = [
            UniversalHIDTouchContact(contactID: 0, inRange: true, touching: true, x: 0x1234, y: 0x5678),
            UniversalHIDTouchContact(contactID: 2, inRange: false, touching: false, x: 0xABCD, y: 0x00FF)
        ]

        let report = UniversalHIDTouchReport.encodeReport9(contacts: contacts)
        #expect(report.count == 58)
        #expect(report[0] == 9)
        #expect(report[1] == 2)
        #expect(report[2] == 5)

        #expect(report[3] == 0xC0)
        #expect(report[4] == 0x34)
        #expect(report[5] == 0x12)
        #expect(report[6] == 0x78)
        #expect(report[7] == 0x56)

        #expect(report[8] == 0x02)
        #expect(report[9] == 0xCD)
        #expect(report[10] == 0xAB)
        #expect(report[11] == 0xFF)
        #expect(report[12] == 0x00)

        #expect(report[28..<58].allSatisfy { $0 == 0 })

        let displayID: UInt32 = 0x0403_0201
        let msg = UniversalHIDTouchReport.encodeTouchesMessage(displayID: displayID, contacts: contacts)
        #expect(msg.count == 78)
        #expect(msg[0] == 0x26)
        #expect(msg[1] == 0x00)
        #expect(msg[2] == 74 && msg[3] == 0)
        #expect(msg[4] == 1 && msg[5] == 0)
        #expect(msg[6..<14].allSatisfy { $0 == 0 })
        #expect(msg[14] == 0x01 && msg[15] == 0x02 && msg[16] == 0x03 && msg[17] == 0x04)
        #expect(msg[18] == 58 && msg[19] == 0)
        #expect(Data(msg[20..<78]) == report)
    }

    @Test("NativeTouchFrameTracker emits single liftoff frame and stays silent when idle")
    func frameTrackerLiftoffSemantics() {
        var tracker = NativeTouchFrameTracker()
        #expect(tracker.buildContacts(activeSamples: []) == nil)

        let frame1 = tracker.buildContacts(activeSamples: [
            .init(slot: 0, x: 1000, y: 2000)
        ])
        #expect(frame1?.count == 1)
        #expect(frame1?[0].touching == true)
        #expect(frame1?[0].inRange == true)

        let frame2 = tracker.buildContacts(activeSamples: [
            .init(slot: 0, x: 1100, y: 2100),
            .init(slot: 1, x: 3000, y: 4000)
        ])
        #expect(frame2?.count == 2)

        let frame3 = tracker.buildContacts(activeSamples: [
            .init(slot: 1, x: 3100, y: 4100)
        ])
        #expect(frame3?.count == 2)
        #expect(frame3?[0].contactID == 1 && frame3?[0].touching == true)
        #expect(frame3?[1].contactID == 0 && frame3?[1].touching == false && frame3?[1].inRange == false)

        let frame4 = tracker.buildContacts(activeSamples: [])
        #expect(frame4?.count == 1)
        #expect(frame4?[0].contactID == 1 && frame4?[0].touching == false)

        #expect(tracker.buildContacts(activeSamples: []) == nil)
    }

    @Test("NativeTouchFrameTracker stably remaps >5 hardware slots without same-frame ID reuse")
    func frameTrackerHighSlotRemappingAndReleaseAll() {
        var tracker = NativeTouchFrameTracker()

        let f1 = tracker.buildContacts(activeSamples: [
            .init(slot: 7, x: 1000, y: 2000),
            .init(slot: 12, x: 3000, y: 4000)
        ])
        #expect(f1?.count == 2)
        let id7 = f1?[0].contactID
        let id12 = f1?[1].contactID
        #expect(id7 != nil && id7! < 5)
        #expect(id12 != nil && id12! < 5)
        #expect(id7 != id12)

        let f2 = tracker.buildContacts(activeSamples: [
            .init(slot: 12, x: 3100, y: 4100),
            .init(slot: 9, x: 5000, y: 6000)
        ])
        #expect(f2?.count == 3)
        let activeContacts = f2!.filter { $0.touching }
        let liftedContacts = f2!.filter { !$0.touching }
        #expect(activeContacts.count == 2)
        #expect(liftedContacts.count == 1)
        #expect(liftedContacts[0].contactID == id7)
        #expect(activeContacts.allSatisfy { $0.contactID != id7 })

        let release = tracker.releaseAll()
        #expect(release?.count == 2)
        #expect(release?.allSatisfy { !$0.touching && !$0.inRange } == true)
        #expect(tracker.releaseAll() == nil)
    }

    @Test("SRP-6a end-to-end client/server session key and Message 1 encoding")
    func srp6aEndToEndProofMatchesServer() throws {
        var nBytes = [UInt8](repeating: 0, count: 64)
        nBytes[0] = 0x80
        nBytes[63] = 0xFB
        let nData = Data(nBytes)
        let gData = Data([5])
        let salt = Data((0..<32).map { UInt8($0 + 1) })
        let iterations: UInt64 = 1000
        let password = "local-test-password"

        let nInt = BigUInt(bigEndianData: nData)
        let gInt = BigUInt(bigEndianData: gData)
        let gPadded = gInt.toBigEndianData(paddedTo: nData.count)
        let kInt = BigUInt(bigEndianData: AppleRFBSRP.sha512(nData + gPadded)) % nInt

        let stretched = try AppleRFBSRP.pbkdf2SHA512(password: password, salt: salt, iterations: iterations, derivedKeyLength: 128)
        let xHash = AppleRFBSRP.sha512(salt + AppleRFBSRP.sha512(Data([0x3A]) + stretched))
        let xInt = BigUInt(bigEndianData: xHash)
        let vInt = gInt.modPow(xInt, modulus: nInt)

        let bPriv = BigUInt(bigEndianData: Data((0..<32).map { UInt8(($0 * 7 + 11) & 0xFF) }))
        let bPubInt = ((kInt * vInt) + gInt.modPow(bPriv, modulus: nInt)) % nInt
        let bPubData = bPubInt.toBigEndianData(paddedTo: nData.count)

        let challenge = AppleRFBSRP.ServerChallenge(
            modulusN: nData,
            generatorG: gData,
            salt: salt,
            serverPublicB: bPubData,
            iterations: iterations,
            serverOptions: AppleRFBSRP.clientOptions
        )

        let aPriv = Data((0..<32).map { UInt8(($0 * 5 + 19) & 0xFF) })
        let clientProof = try AppleRFBSRP.computeClientProof(
            password: password,
            challenge: challenge,
            privateExponentA: aPriv
        )

        let aPubInt = BigUInt(bigEndianData: clientProof.clientPublicA)
        let aPadded = aPubInt.toBigEndianData(paddedTo: nData.count)
        let uInt = BigUInt(bigEndianData: AppleRFBSRP.sha512(aPadded + bPubData))
        let vu = vInt.modPow(uInt, modulus: nInt)
        let sServer = ((aPubInt * vu) % nInt).modPow(bPriv, modulus: nInt)
        let kServer = AppleRFBSRP.sha512(sServer.toBigEndianData(paddedTo: nData.count))

        #expect(clientProof.sessionKeyK == kServer)
        #expect(clientProof.wrapKey.count == 16)

        let msg1 = AppleRFBSRP.buildCombinedTypeAndMessage1(username: "testuser")
        #expect(msg1[0] == 36)
        let bodyLen = Int(AppleRFBProtocol.readBE32(Array(msg1), at: 1))
        #expect(bodyLen == msg1.count - 5)
    }

    @Test("AES-128-CBC record layer chaining IV, 0x44f rekey, and tamper detection")
    func recordLayerRekeyAndChaining() throws {
        let wrapKey = Data((0..<16).map { UInt8($0 + 0x10) })
        let sessionKey = Data((0..<16).map { UInt8($0 + 0x40) })
        let sessionIV = Data((0..<16).map { UInt8($0 + 0x80) })

        let wrappedKey = try AppleRFBRecordCipher.aes128ECB(operation: CCOperation(kCCEncrypt), key: wrapKey, input: sessionKey)
        let wrappedIV = try AppleRFBRecordCipher.aes128ECB(operation: CCOperation(kCCEncrypt), key: wrapKey, input: sessionIV)

        var rekeyPayload = Data([0, 0, 0, 1])
        rekeyPayload.append(wrappedKey)
        rekeyPayload.append(wrappedIV)

        let txCipher = try AppleRFBRecordCipher.fromRekeyPayload(rekeyPayload, wrapKey: wrapKey)
        let rxCipher = try AppleRFBRecordCipher.fromRekeyPayload(rekeyPayload, wrapKey: wrapKey)

        for idx in 0..<3 {
            let msg = UniversalHIDTouchReport.encodeTouchesMessage(
                displayID: UInt32(idx + 1),
                contacts: [UniversalHIDTouchContact(contactID: 0, inRange: true, touching: true, x: UInt16(idx * 1000), y: 2000)]
            )
            let wire = try txCipher.encrypt(msg)
            let ctLen = Int(AppleRFBProtocol.readBE16(Array(wire), at: 0))
            #expect(ctLen == wire.count - 2)
            #expect(ctLen % 16 == 0)

            let decrypted = try rxCipher.decryptRecord(ciphertext: Data(wire[2...]))
            #expect(decrypted == msg)
        }

        var tamperedWire = try txCipher.encrypt(Data([0x26, 0x00, 0x01, 0x02]))
        tamperedWire[tamperedWire.count - 1] ^= 0xFF
        #expect(throws: AppleRFBCryptoError.recordIntegrityMismatch) {
            _ = try rxCipher.decryptRecord(ciphertext: Data(tamperedWire[2...]))
        }
    }

    @Test("ServerInit 0x26 capability bitmap and 0x451 display layout parsing")
    func serverInitAndDisplayLayoutParsing() throws {
        var namePayload = Data([0x00, 0x00])
        AppleRFBProtocol.appendBE(UInt32(0x0000_0052), to: &namePayload)
        var bitmap = [UInt8](repeating: 0, count: 16)
        bitmap[2] = 0x20
        bitmap[4] = 0xEE
        namePayload.append(contentsOf: bitmap)
        namePayload.append(Data("MacBookPro".utf8))

        let serverInit = try AppleRFBProtocol.parseServerInit(width: 2048, height: 1152, namePayload: namePayload)
        #expect(serverInit.mayControl == true)
        #expect(serverInit.supportsEncryption == true)
        #expect(serverInit.supportsTouches == true)
        #expect(serverInit.serverName == "MacBookPro")

        var legacyPayload = namePayload
        legacyPayload[6 + 4] = 0xEC
        let legacyInit = try AppleRFBProtocol.parseServerInit(width: 2048, height: 1152, namePayload: legacyPayload)
        #expect(legacyInit.supportsTouches == false)

        var layoutData = Data()
        AppleRFBProtocol.appendBE(UInt16(5), to: &layoutData)
        AppleRFBProtocol.appendBE(UInt16(3848), to: &layoutData)
        AppleRFBProtocol.appendBE(UInt16(1169), to: &layoutData)
        AppleRFBProtocol.appendBE(UInt16(3848), to: &layoutData)
        AppleRFBProtocol.appendBE(UInt16(1169), to: &layoutData)
        AppleRFBProtocol.appendBE(UInt32(0xFFFF_FFFF), to: &layoutData)
        AppleRFBProtocol.appendBE(UInt32(0x0000_0004), to: &layoutData)
        AppleRFBProtocol.appendBE(UInt16(2), to: &layoutData)

        func appendDisplay(id: UInt32, density: Double, w: UInt16, h: UInt16, flags: UInt32) {
            var bytes = [UInt8](repeating: 0, count: 0x38)
            let densBits = density.bitPattern
            AppleRFBProtocol.writeBE(UInt32(densBits >> 32), into: &bytes, at: 0x00)
            AppleRFBProtocol.writeBE(UInt32(densBits & 0xFFFF_FFFF), into: &bytes, at: 0x04)
            let scaleBits = Double(1.0).bitPattern
            AppleRFBProtocol.writeBE(UInt32(scaleBits >> 32), into: &bytes, at: 0x08)
            AppleRFBProtocol.writeBE(UInt32(scaleBits & 0xFFFF_FFFF), into: &bytes, at: 0x0C)
            AppleRFBProtocol.writeBE(id, into: &bytes, at: 0x10)
            AppleRFBProtocol.writeBE(UInt16(0), into: &bytes, at: 0x14)
            AppleRFBProtocol.writeBE(UInt16(0), into: &bytes, at: 0x16)
            AppleRFBProtocol.writeBE(h, into: &bytes, at: 0x18)
            AppleRFBProtocol.writeBE(w, into: &bytes, at: 0x1A)
            AppleRFBProtocol.writeBE(flags, into: &bytes, at: 0x24)
            layoutData.append(contentsOf: bytes)
        }
        appendDisplay(id: 1, density: 2.0, w: 1800, h: 1169, flags: 0x01)
        appendDisplay(id: 7, density: 1.0, w: 2048, h: 1152, flags: 0x00)

        let layout = try AppleRFBProtocol.parseDisplayLayout(payload: layoutData)
        #expect(layout.isOnConsole == true)
        #expect(layout.displays.count == 2)
        #expect(layout.displays[0].displayID == 1 && layout.displays[0].isMain == true)
        #expect(layout.displays[1].displayID == 7 && layout.displays[1].logicalWidth == 2048)
    }

    @Test("AppleRFBDH Type 30 key exchange, 128-byte credentials block, and wrapKey")
    func diffieHellmanType30ClientResponse() throws {
        var primeBytes = [UInt8](repeating: 0xAA, count: 16)
        primeBytes[0] = 0xE7
        primeBytes[15] |= 0x01
        let prime = Data(primeBytes)
        let primeInt = BigUInt(bigEndianData: prime)
        let genInt = BigUInt(5)

        let serverPriv = BigUInt(bigEndianData: Data((0..<16).map { UInt8(($0 * 11 + 3) & 0xFF) }))
        let serverPub = genInt.modPow(serverPriv, modulus: primeInt).toBigEndianData(paddedTo: 16)

        let challenge = AppleRFBDH.ServerChallenge(
            generator: 5,
            keyLength: 16,
            prime: prime,
            serverPublicKey: serverPub
        )
        let clientPriv = Data((0..<16).map { UInt8(($0 * 7 + 5) & 0xFF) })
        let response = try AppleRFBDH.computeClientResponse(
            username: "testuser",
            password: "secret-password",
            challenge: challenge,
            privateExponentA: clientPriv
        )

        #expect(response.wirePayload.count == 144)
        let encryptedCredentials = Data(response.wirePayload.prefix(128))
        let clientPublicKey = Data(response.wirePayload.dropFirst(128))
        #expect(encryptedCredentials.count == 128)
        #expect(clientPublicKey.count == 16)

        let clientPubInt = BigUInt(bigEndianData: clientPublicKey)
        let sharedServer = clientPubInt.modPow(serverPriv, modulus: primeInt).toBigEndianData(paddedTo: 16)
        let expectedKey = Data(Insecure.MD5.hash(data: sharedServer))
        #expect(response.wrapKey == expectedKey)

        let decrypted = try AppleRFBRecordCipher.aes128ECB(
            operation: CCOperation(kCCDecrypt),
            key: expectedKey,
            input: encryptedCredentials
        )
        let userField = decrypted.prefix(64).prefix(while: { $0 != 0 })
        let passField = decrypted.dropFirst(64).prefix(64).prefix(while: { $0 != 0 })
        #expect(String(data: Data(userField), encoding: .utf8) == "testuser")
        #expect(String(data: Data(passField), encoding: .utf8) == "secret-password")
    }

    @Test("AppleRFBDisplayLayout.isPhysicalConsoleActive flags matrix")
    func displayLayoutPhysicalConsoleFlags() throws {
        func parseWithFlags(_ layoutFlags: UInt32, displayFlags: UInt32 = 0x01) throws -> AppleRFBDisplayLayout {
            var data = Data()
            AppleRFBProtocol.appendBE(UInt16(5), to: &data)
            AppleRFBProtocol.appendBE(UInt16(1920), to: &data)
            AppleRFBProtocol.appendBE(UInt16(1080), to: &data)
            AppleRFBProtocol.appendBE(UInt16(1920), to: &data)
            AppleRFBProtocol.appendBE(UInt16(1080), to: &data)
            AppleRFBProtocol.appendBE(UInt32(0xFFFF_FFFF), to: &data)
            AppleRFBProtocol.appendBE(layoutFlags, to: &data)
            AppleRFBProtocol.appendBE(UInt16(1), to: &data)
            var disp = [UInt8](repeating: 0, count: 0x38)
            AppleRFBProtocol.writeBE(displayFlags, into: &disp, at: 0x24)
            data.append(contentsOf: disp)
            return try AppleRFBProtocol.parseDisplayLayout(payload: data)
        }

        #expect(try parseWithFlags(0x0000_0004).isPhysicalConsoleActive == true)
        #expect(try parseWithFlags(0x0000_0000).isPhysicalConsoleActive == false)
        #expect(try parseWithFlags(0x0000_0005).isPhysicalConsoleActive == false)
        #expect(try parseWithFlags(0x0000_000C).isPhysicalConsoleActive == false)
        #expect(try parseWithFlags(0x0000_0014).isPhysicalConsoleActive == false)
        #expect(try parseWithFlags(0x0000_0004, displayFlags: 0x05).isPhysicalConsoleActive == false)
    }

    @Test("AppleRFBCrypto rejects invalid key lengths, unaligned inputs, and bad rekey payloads")
    func cryptoParameterValidation() throws {
        let valid16 = Data(repeating: 0x11, count: 16)
        let shortKey = Data(repeating: 0x22, count: 8)
        let unaligned = Data(repeating: 0x33, count: 15)

        #expect(throws: AppleRFBCryptoError.self) {
            _ = try AppleRFBRecordCipher.aes128ECB(operation: CCOperation(kCCEncrypt), key: shortKey, input: valid16)
        }
        #expect(throws: AppleRFBCryptoError.self) {
            _ = try AppleRFBRecordCipher.aes128ECB(operation: CCOperation(kCCEncrypt), key: valid16, input: unaligned)
        }
        #expect(throws: AppleRFBCryptoError.self) {
            _ = try AppleRFBRecordCipher.fromRekeyPayload(Data(repeating: 0, count: 36), wrapKey: shortKey)
        }
        let validCipher = try AppleRFBRecordCipher.fromRekeyPayload(Data(repeating: 0, count: 36), wrapKey: valid16)
        #expect(throws: AppleRFBCryptoError.self) {
            _ = try validCipher.decryptRecord(ciphertext: unaligned)
        }
    }

    @Test("AppleRFBTouchClientError.isRetryable distinguishes permanent vs transient errors")
    func touchClientErrorRetryableClassification() {
        #expect(AppleRFBTouchClientError.unsupported("no 0x26").isRetryable == false)
        #expect(AppleRFBTouchClientError.authenticationFailed("bad pass").isRetryable == false)
        #expect(AppleRFBTouchClientError.serviceUnavailable("refused").isRetryable == true)
        #expect(AppleRFBTouchClientError.connectionClosed(stage: "eof").isRetryable == true)
        #expect(AppleRFBTouchClientError.ioError("reset").isRetryable == true)
    }

    @Test("AppleRFBTouchClient end-to-end loopback handshake, 0x26 touch send, and lock-screen disconnect")
    func endToEndLoopbackHandshakeTouchAndLockDisconnect() async throws {
        let listenFD = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        #expect(listenFD >= 0)
        var reuse: Int32 = 1
        _ = setsockopt(listenFD, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(listenFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        #expect(bindRes == 0)
        #expect(Darwin.listen(listenFD, 1) == 0)

        var boundAddr = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(listenFD, $0, &boundLen)
            }
        }
        let port = UInt16(bigEndian: boundAddr.sin_port)

        final class ServerCapture: @unchecked Sendable {
            let lock = NSLock()
            var receivedTouchMessage: Data?
            let allowLockPushSem = DispatchSemaphore(value: 0)
        }
        let capture = ServerCapture()

        func waitUntil(timeoutSeconds: Double = 3.0, condition: @Sendable () -> Bool) async -> Bool {
            let deadline = Date().addingTimeInterval(timeoutSeconds)
            while Date() < deadline {
                if condition() { return true }
                try? await Task.sleep(nanoseconds: 10_000_000)
            }
            return condition()
        }

        let serverQueue = DispatchQueue(label: "test.touchup.rfb.mock.server")
        serverQueue.async {
            defer { Darwin.close(listenFD) }
            let connFD = Darwin.accept(listenFD, nil, nil)
            guard connFD >= 0 else { return }
            defer { Darwin.close(connFD) }

            func writeAll(_ data: Data) -> Bool {
                data.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress else { return true }
                    var sent = 0
                    while sent < data.count {
                        let n = Darwin.send(connFD, base.advanced(by: sent), data.count - sent, 0)
                        if n <= 0 { return false }
                        sent += n
                    }
                    return true
                }
            }
            func readExact(_ count: Int) -> Data? {
                var buf = Data(count: count)
                let ok = buf.withUnsafeMutableBytes { raw -> Bool in
                    guard let base = raw.baseAddress else { return false }
                    var got = 0
                    while got < count {
                        let n = Darwin.recv(connFD, base.advanced(by: got), count - got, 0)
                        if n <= 0 { return false }
                        got += n
                    }
                    return true
                }
                return ok ? buf : nil
            }
            func buildLayoutRect(flags: UInt32) -> Data {
                var layoutPayload = Data()
                AppleRFBProtocol.appendBE(UInt16(5), to: &layoutPayload)
                AppleRFBProtocol.appendBE(UInt16(2048), to: &layoutPayload)
                AppleRFBProtocol.appendBE(UInt16(1152), to: &layoutPayload)
                AppleRFBProtocol.appendBE(UInt16(2048), to: &layoutPayload)
                AppleRFBProtocol.appendBE(UInt16(1152), to: &layoutPayload)
                AppleRFBProtocol.appendBE(UInt32(0xFFFF_FFFF), to: &layoutPayload)
                AppleRFBProtocol.appendBE(flags, to: &layoutPayload)
                AppleRFBProtocol.appendBE(UInt16(1), to: &layoutPayload)
                var disp = [UInt8](repeating: 0, count: 0x38)
                AppleRFBProtocol.writeBE(UInt32(42), into: &disp, at: 0x10)
                AppleRFBProtocol.writeBE(UInt16(1152), into: &disp, at: 0x18)
                AppleRFBProtocol.writeBE(UInt16(2048), into: &disp, at: 0x1A)
                AppleRFBProtocol.writeBE(UInt32(0x01), into: &disp, at: 0x24)
                layoutPayload.append(contentsOf: disp)

                var fbu = Data([0, 0])
                AppleRFBProtocol.appendBE(UInt16(1), to: &fbu)
                AppleRFBProtocol.appendBE(UInt16(0), to: &fbu)
                AppleRFBProtocol.appendBE(UInt16(0), to: &fbu)
                AppleRFBProtocol.appendBE(UInt16(0), to: &fbu)
                AppleRFBProtocol.appendBE(UInt16(0), to: &fbu)
                AppleRFBProtocol.appendBE(UInt32(0x0000_0451), to: &fbu)
                AppleRFBProtocol.appendBE(UInt16(layoutPayload.count), to: &fbu)
                fbu.append(layoutPayload)
                return fbu
            }

            guard writeAll(Data("RFB 003.889\n".utf8)), readExact(12) != nil else { return }
            guard writeAll(Data([1, AppleRFBProtocol.securityTypeDH])), readExact(1) == Data([30]) else { return }

            var primeBytes = [UInt8](repeating: 0x99, count: 16)
            primeBytes[0] = 0xE1
            primeBytes[15] |= 0x01
            let prime = Data(primeBytes)
            let primeInt = BigUInt(bigEndianData: prime)
            let serverPriv = BigUInt(bigEndianData: Data((0..<16).map { UInt8(($0 * 13 + 7) & 0xFF) }))
            let serverPub = BigUInt(5).modPow(serverPriv, modulus: primeInt).toBigEndianData(paddedTo: 16)
            var dhChallenge = Data()
            AppleRFBProtocol.appendBE(UInt16(5), to: &dhChallenge)
            AppleRFBProtocol.appendBE(UInt16(16), to: &dhChallenge)
            dhChallenge.append(prime)
            dhChallenge.append(serverPub)
            guard writeAll(dhChallenge), let dhResp = readExact(144) else { return }

            let clientPub = Data(dhResp[128..<144])
            let sharedSecret = BigUInt(bigEndianData: clientPub).modPow(serverPriv, modulus: primeInt).toBigEndianData(paddedTo: 16)
            let wrapKey = Data(Insecure.MD5.hash(data: sharedSecret))

            guard writeAll(Data([0, 0, 0, 0])) else { return }
            guard readExact(1) != nil else { return }

            var namePayload = Data([0x00, 0x00])
            AppleRFBProtocol.appendBE(UInt32(0x0000_0052), to: &namePayload)
            var bitmap = [UInt8](repeating: 0, count: 16)
            bitmap[2] = 0x20
            bitmap[4] = 0xEE
            namePayload.append(contentsOf: bitmap)
            namePayload.append(Data("MockMac".utf8))
            var serverInit = Data()
            AppleRFBProtocol.appendBE(UInt16(2048), to: &serverInit)
            AppleRFBProtocol.appendBE(UInt16(1152), to: &serverInit)
            serverInit.append(Data(repeating: 0, count: 16))
            AppleRFBProtocol.appendBE(UInt32(namePayload.count), to: &serverInit)
            serverInit.append(namePayload)
            guard writeAll(serverInit) else { return }

            let expectedPreludeLen =
                AppleRFBProtocol.viewerInfoMessage().count +
                AppleRFBProtocol.setModeControlMessage().count +
                AppleRFBProtocol.setEncryptionStartMessage().count +
                AppleRFBProtocol.setEncryptionEnableInboundMessage().count
            guard readExact(expectedPreludeLen) != nil else { return }

            let sessionKey = Data((0..<16).map { UInt8($0 + 0x20) })
            let sessionIV = Data((0..<16).map { UInt8($0 + 0x60) })
            guard let wrappedKey = try? AppleRFBRecordCipher.aes128ECB(operation: CCOperation(kCCEncrypt), key: wrapKey, input: sessionKey),
                  let wrappedIV = try? AppleRFBRecordCipher.aes128ECB(operation: CCOperation(kCCEncrypt), key: wrapKey, input: sessionIV) else { return }
            var rekeyPayload = Data([0, 0, 0, 1])
            rekeyPayload.append(wrappedKey)
            rekeyPayload.append(wrappedIV)
            guard let serverCipher = try? AppleRFBRecordCipher.fromRekeyPayload(rekeyPayload, wrapKey: wrapKey) else { return }

            var rekeyFBU = Data([0, 0])
            AppleRFBProtocol.appendBE(UInt16(1), to: &rekeyFBU)
            AppleRFBProtocol.appendBE(UInt16(0), to: &rekeyFBU)
            AppleRFBProtocol.appendBE(UInt16(0), to: &rekeyFBU)
            AppleRFBProtocol.appendBE(UInt16(0), to: &rekeyFBU)
            AppleRFBProtocol.appendBE(UInt16(0), to: &rekeyFBU)
            AppleRFBProtocol.appendBE(UInt32(0x0000_044F), to: &rekeyFBU)
            rekeyFBU.append(rekeyPayload)
            guard writeAll(rekeyFBU) else { return }

            func readEncryptedRecord() -> Data? {
                guard let lenData = readExact(2) else { return nil }
                let ctLen = Int(AppleRFBProtocol.readBE16(Array(lenData), at: 0))
                guard let ct = readExact(ctLen) else { return nil }
                return try? serverCipher.decryptRecord(ciphertext: ct)
            }

            guard readEncryptedRecord() != nil else { return }
            guard let encLayout = try? serverCipher.encrypt(buildLayoutRect(flags: 0x0000_0004)),
                  writeAll(encLayout) else { return }
            guard readEncryptedRecord() != nil else { return }
            if let touchMsg = readEncryptedRecord() {
                capture.lock.withLock { capture.receivedTouchMessage = touchMsg }
            }
            _ = capture.allowLockPushSem.wait(timeout: .now() + 3)
            if let encLocked = try? serverCipher.encrypt(buildLayoutRect(flags: 0x0000_000C)) {
                _ = writeAll(encLocked)
            }
            _ = readExact(1)
        }

        final class StateBox: @unchecked Sendable {
            let lock = NSLock()
            var states: [NativeTouchConnectionState] = []
            var sawError = false
        }
        let stateBox = StateBox()

        let client = AppleRFBTouchClient(host: "127.0.0.1", port: port) { state in
            stateBox.lock.withLock {
                stateBox.states.append(state)
                if case .error = state {
                    stateBox.sawError = true
                }
            }
        }

        let result = await client.connect(username: "testuser", password: "pw")
        switch result {
        case .success(let displays):
            #expect(displays.count == 1)
            #expect(displays[0].displayID == 42)
            #expect(client.hasDisplay(id: 42) == true)
        case .failure(let error):
            Issue.record("Expected loopback handshake to succeed, got error: \(error)")
            return
        }

        let contact = UniversalHIDTouchContact(contactID: 0, inRange: true, touching: true, x: 12345, y: 54321)
        #expect(client.sendTouchReport(displayID: 42, contacts: [contact]) == true)
        let gotTouch = await waitUntil { capture.lock.withLock { capture.receivedTouchMessage != nil } }
        #expect(gotTouch == true)

        let expectedTouchMsg = UniversalHIDTouchReport.encodeTouchesMessage(displayID: 42, contacts: [contact])
        let actualTouchMsg = capture.lock.withLock { capture.receivedTouchMessage }
        #expect(actualTouchMsg == expectedTouchMsg)

        capture.allowLockPushSem.signal()
        let gotError = await waitUntil { stateBox.lock.withLock { stateBox.sawError } }
        #expect(gotError == true)
        #expect(client.hasDisplay(id: 42) == false)

        client.disconnect()
    }

    @Test("TouchUpCore TUCTouchInputManager delegate consumption and origin/invalid touch filtering")
    func touchUpCoreDelegateConsumptionAndOriginFiltering() {
        final class MockDelegate: NSObject, TUCTouchDelegate {
            var consumeReport = true
            var consumedLocationIDs: [UInt32] = []
            var lastActiveTouches: [TUCTouch] = []
            var touchesChangedCount = 0

            func touchesDidChange() {
                touchesChangedCount += 1
            }

            func touchscreenDidConnect(withLocationID locationID: UInt32) {}
            func touchscreenDidDisconnect(withLocationID locationID: UInt32) {}

            func touchscreen(forLocationID locationID: UInt32) -> TUCScreen? {
                TUCScreen.allScreens().first
            }

            func action(for gesture: TUCCursorGesture) -> TUCCursorAction {
                .none
            }

            func digitizerRotation(forLocationID locationID: UInt32) -> CGFloat {
                0
            }

            func touchInputManager(
                _ manager: TUCTouchInputManager,
                shouldConsumeReportForLocationID locationID: UInt32,
                activeTouches: [TUCTouch]
            ) -> Bool {
                consumedLocationIDs.append(locationID)
                lastActiveTouches = activeTouches
                return consumeReport
            }
        }

        let manager = TUCTouchInputManager()
        manager.postMouseEvents = false
        manager.ignoreOriginTouches = true
        let delegate = MockDelegate()
        manager.delegate = delegate

        let locationID: UInt32 = 0x1420_0000
        let rawManager = Unmanaged.passUnretained(manager).toOpaque()
        // Origin (0,0) and negative/NaN coordinates should be ignored cleanly.
        TouchInputManagerUpdateTouchPosition(rawManager, locationID, 1, 0.0, 0.0, true, true)
        TouchInputManagerUpdateTouchPosition(rawManager, locationID, 2, -0.5, 0.5, true, true)
        TouchInputManagerUpdateTouchPosition(rawManager, locationID, 3, .nan, 0.5, true, true)
        TouchInputManagerDidProcessReport(rawManager, locationID)
        #expect(delegate.consumedLocationIDs == [locationID])
        #expect(delegate.lastActiveTouches.isEmpty)

        // Valid touch at (0.25, 0.75) should reach delegate activeTouches.
        TouchInputManagerUpdateTouchPosition(rawManager, locationID, 7, 0.25, 0.75, true, true)
        TouchInputManagerDidProcessReport(rawManager, locationID)
        #expect(delegate.consumedLocationIDs.count == 2)
        #expect(delegate.lastActiveTouches.count == 1)
        #expect(delegate.lastActiveTouches[0].contactID == 7)
        #expect(abs(delegate.lastActiveTouches[0].location.x - 0.25) < 0.01)
        #expect(abs(delegate.lastActiveTouches[0].location.y - 0.75) < 0.01)

        // cancelCurrentGestures should be safe to invoke at any time.
        manager.cancelCurrentGestures()
    }
}
