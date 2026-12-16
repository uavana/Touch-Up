import CommonCrypto
import CryptoKit
import Foundation
import Security

public enum AppleRFBCryptoError: Error, LocalizedError, Equatable, Sendable {
    case invalidSRPMessage(String)
    case invalidServerProof
    case keyDerivationFailed(Int32)
    case aesOperationFailed(Int32)
    case invalidRecordLength(Int)
    case recordIntegrityMismatch

    public var errorDescription: String? {
        switch self {
        case .invalidSRPMessage(let msg): return "Invalid SRP message: \(msg)"
        case .invalidServerProof: return "SRP server proof (M2) verification failed"
        case .keyDerivationFailed(let status): return "PBKDF2 key derivation failed (\(status))"
        case .aesOperationFailed(let status): return "AES operation failed (\(status))"
        case .invalidRecordLength(let len): return "Invalid encrypted record length (\(len))"
        case .recordIntegrityMismatch: return "Encrypted record integrity check (SHA-1) failed"
        }
    }
}

/// Apple Screen Sharing SRP-6a (Security Type 36, Cyrus SASL + SHA-512 + PBKDF2-HMAC-SHA512).
public enum AppleRFBSRP {
    public static let clientOptions = "mda=SHA-512,replay_detection,kdf=SALTED-SHA512-PBKDF2"

    public struct ServerChallenge: Equatable, Sendable {
        public let modulusN: Data
        public let generatorG: Data
        public let salt: Data
        public let serverPublicB: Data
        public let iterations: UInt64
        public let serverOptions: String
    }

    public struct ClientProof: Equatable, Sendable {
        public let clientPublicA: Data
        public let m1: Data
        public let expectedM2: Data
        public let sessionKeyK: Data
        /// 16-byte AES-128-ECB key (`SHA256(K)[0..<16]`) used to unwrap `0x44f` rekey payloads.
        public let wrapKey: Data
    }

    public struct ServerVerify: Equatable, Sendable {
        public let m2: Data
        public let serverIV: Data
        public let sessionID: String
        public let ttl: UInt32
    }

    /// Builds Security Type 36 + Message 1 as a single write payload to avoid `screensharingd` framing quirks.
    /// Format: `[36] + u32_be(len) + { utf8(U) utf8(I) utf8("") os("") }` where `U == I == username`.
    public static func buildCombinedTypeAndMessage1(username: String) -> Data {
        var saslBody = Data()
        appendUTF8(username, to: &saslBody)
        appendUTF8(username, to: &saslBody)
        appendUTF8("", to: &saslBody)
        appendOctetString(Data(), to: &saslBody)

        var frame = Data(capacity: 1 + 4 + saslBody.count)
        frame.append(AppleRFBProtocol.securityTypeSRP)
        AppleRFBProtocol.appendBE(UInt32(saslBody.count), to: &frame)
        frame.append(saslBody)
        return frame
    }

    /// Parses Server Message 2 payload (excluding leading `u32` length):
    /// `{ u8(0) mpi(N) mpi(g) os(salt) mpi(B) u64(iterations) utf8(L) }`
    public static func parseMessage2(_ payload: Data) throws -> ServerChallenge {
        var reader = SASLReader(data: payload)
        let marker = try reader.readU8()
        guard marker == 0 else {
            throw AppleRFBCryptoError.invalidSRPMessage("Message 2 leading byte must be 0, got \(marker)")
        }
        let n = try reader.readMPI()
        let g = try reader.readMPI()
        let salt = try reader.readOctetString()
        let b = try reader.readMPI()
        let iterations = try reader.readU64()
        let options = try reader.readUTF8()
        guard !n.isEmpty, !g.isEmpty, !b.isEmpty else {
            throw AppleRFBCryptoError.invalidSRPMessage("Empty SRP parameters in Message 2")
        }
        return ServerChallenge(
            modulusN: n,
            generatorG: g,
            salt: salt,
            serverPublicB: b,
            iterations: iterations,
            serverOptions: options
        )
    }

    /// Computes Apple SRP-6a SHA-512 client proof (supports deterministic `privateExponentA` for tests).
    public static func computeClientProof(
        password: String,
        challenge: ServerChallenge,
        privateExponentA: Data? = nil
    ) throws -> ClientProof {
        let nInt = BigUInt(bigEndianData: challenge.modulusN)
        let gInt = BigUInt(bigEndianData: challenge.generatorG)
        let bInt = BigUInt(bigEndianData: challenge.serverPublicB)

        guard !nInt.isZero, !gInt.isZero, !(bInt % nInt).isZero else {
            throw AppleRFBCryptoError.invalidSRPMessage("Invalid SRP group parameters")
        }

        let nLen = challenge.modulusN.count
        let nPadded = nInt.toBigEndianData(paddedTo: nLen)
        let gPadded = gInt.toBigEndianData(paddedTo: nLen)
        let bPadded = bInt.toBigEndianData(paddedTo: nLen)

        let aData: Data
        if let injected = privateExponentA {
            aData = injected
        } else {
            var randomBytes = [UInt8](repeating: 0, count: 32)
            let status = SecRandomCopyBytes(kSecRandomDefault, randomBytes.count, &randomBytes)
            guard status == errSecSuccess else {
                throw AppleRFBCryptoError.invalidSRPMessage("Failed to generate secure random bytes (\(status))")
            }
            aData = Data(randomBytes)
        }
        let aInt = BigUInt(bigEndianData: aData)

        // A = g^a mod N
        let aPubInt = gInt.modPow(aInt, modulus: nInt)
        guard !aPubInt.isZero else {
            throw AppleRFBCryptoError.invalidSRPMessage("Client public key A is zero")
        }
        let aPadded = aPubInt.toBigEndianData(paddedTo: nLen)

        // k = SHA512(N || PAD(g))
        let kHash = sha512(nPadded + gPadded)
        let kInt = BigUInt(bigEndianData: kHash) % nInt

        // u = SHA512(PAD(A) || PAD(B))
        let uHash = sha512(aPadded + bPadded)
        let uInt = BigUInt(bigEndianData: uHash)
        guard !uInt.isZero else {
            throw AppleRFBCryptoError.invalidSRPMessage("SRP scrambling parameter u is zero")
        }

        // x = SHA512(salt || SHA512(":" || PBKDF2-HMAC-SHA512(password, salt, iterations, 128)))
        let stretched = try pbkdf2SHA512(
            password: password,
            salt: challenge.salt,
            iterations: challenge.iterations,
            derivedKeyLength: 128
        )
        var colonPlusStretched = Data([0x3A])
        colonPlusStretched.append(stretched)
        let innerHash = sha512(colonPlusStretched)
        let xHash = sha512(challenge.salt + innerHash)
        let xInt = BigUInt(bigEndianData: xHash)

        // S = (B - k * g^x mod N)^(a + u * x) mod N
        let gx = gInt.modPow(xInt, modulus: nInt)
        let kgx = (kInt * gx) % nInt
        let bModN = bInt % nInt
        let base: BigUInt
        if bModN >= kgx {
            base = bModN - kgx
        } else {
            base = (bModN + nInt) - kgx
        }
        let exp = aInt + (uInt * xInt)
        let sInt = base.modPow(exp, modulus: nInt)
        let sPadded = sInt.toBigEndianData(paddedTo: nLen)

        // K = SHA512(PAD(S))
        let keyK = sha512(sPadded)

        // M1 = SHA512((SHA512(N) ^ SHA512(PAD(g))) || SHA512("") || salt || PAD(A) || PAD(B) || K)
        let hN = sha512(nPadded)
        let hG = sha512(gPadded)
        let xorHG = Data(zip(hN, hG).map(^))
        let hEmpty = sha512(Data())

        var m1Input = Data()
        m1Input.append(xorHG)
        m1Input.append(hEmpty)
        m1Input.append(challenge.salt)
        m1Input.append(aPadded)
        m1Input.append(bPadded)
        m1Input.append(keyK)
        let m1 = sha512(m1Input)

        // M2 = SHA512(PAD(A) || M1 || K)
        var m2Input = Data()
        m2Input.append(aPadded)
        m2Input.append(m1)
        m2Input.append(keyK)
        let expectedM2 = sha512(m2Input)

        // wrapKey = SHA256(K)[0..<16]
        let wrapKey = Data(SHA256.hash(data: keyK)).prefix(16)

        return ClientProof(
            clientPublicA: aPubInt.toBigEndianData(),
            m1: m1,
            expectedM2: expectedM2,
            sessionKeyK: keyK,
            wrapKey: Data(wrapKey)
        )
    }

    /// Builds Client Message 3 (including leading `u32` length, no type byte):
    /// `u32_be(len) + { mpi(A) os(M1) utf8(o) os(cIV) }` (empty `cIV` when confidentiality layer is unused).
    public static func buildMessage3(
        proof: ClientProof,
        clientIV: Data = Data()
    ) -> Data {
        var body = Data()
        appendMPI(proof.clientPublicA, to: &body)
        appendOctetString(proof.m1, to: &body)
        appendUTF8(clientOptions, to: &body)
        appendOctetString(clientIV, to: &body)

        var frame = Data(capacity: 4 + body.count)
        AppleRFBProtocol.appendBE(UInt32(body.count), to: &frame)
        frame.append(body)
        return frame
    }

    /// Parses Server Message 4 payload (excluding leading `u32` length):
    /// `{ os(M2) os(sIV) utf8(sid) u32(ttl) }`
    public static func parseMessage4(_ payload: Data) throws -> ServerVerify {
        var reader = SASLReader(data: payload)
        let m2 = try reader.readOctetString()
        let sIV = try reader.readOctetString()
        let sid = try reader.readUTF8()
        let ttl = try reader.readU32()
        return ServerVerify(m2: m2, serverIV: sIV, sessionID: sid, ttl: ttl)
    }

    // MARK: - Crypto Primitives

    public static func sha512(_ data: Data) -> Data {
        Data(SHA512.hash(data: data))
    }

    public static func pbkdf2SHA512(
        password: String,
        salt: Data,
        iterations: UInt64,
        derivedKeyLength: Int
    ) throws -> Data {
        let rounds = UInt32(min(max(iterations, 1), UInt64(UInt32.max)))
        let passwordBytes = Array(password.utf8)
        let saltBytes = Array(salt)
        var derived = [UInt8](repeating: 0, count: derivedKeyLength)

        let status = derived.withUnsafeMutableBytes { derivedPtr in
            saltBytes.withUnsafeBytes { saltPtr in
                passwordBytes.withUnsafeBytes { pwdPtr in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        pwdPtr.baseAddress?.assumingMemoryBound(to: Int8.self),
                        passwordBytes.count,
                        saltPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        saltBytes.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512),
                        rounds,
                        derivedPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        derivedKeyLength
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw AppleRFBCryptoError.keyDerivationFailed(status)
        }
        return Data(derived)
    }

    // MARK: - SASL Encoding Helpers

    private static func appendUTF8(_ string: String, to data: inout Data) {
        let bytes = Data(string.utf8.prefix(Int(UInt16.max)))
        AppleRFBProtocol.appendBE(UInt16(bytes.count), to: &data)
        data.append(bytes)
    }

    private static func appendOctetString(_ bytes: Data, to data: inout Data) {
        data.append(UInt8(min(bytes.count, 255)))
        data.append(bytes.prefix(255))
    }

    private static func appendMPI(_ bytes: Data, to data: inout Data) {
        let arr = Array(bytes)
        var start = 0
        while start < arr.count && arr[start] == 0 {
            start += 1
        }
        let trimmed = Data(arr[start...].prefix(Int(UInt16.max)))
        AppleRFBProtocol.appendBE(UInt16(trimmed.count), to: &data)
        data.append(trimmed)
    }

    private struct SASLReader {
        let bytes: [UInt8]
        var offset: Int = 0

        init(data: Data) {
            self.bytes = Array(data)
        }

        mutating func readU8() throws -> UInt8 {
            guard offset + 1 <= bytes.count else {
                throw AppleRFBCryptoError.invalidSRPMessage("u8 out of bounds")
            }
            defer { offset += 1 }
            return bytes[offset]
        }

        mutating func readU16() throws -> UInt16 {
            guard offset + 2 <= bytes.count else {
                throw AppleRFBCryptoError.invalidSRPMessage("u16 out of bounds")
            }
            defer { offset += 2 }
            return AppleRFBProtocol.readBE16(bytes, at: offset)
        }

        mutating func readU32() throws -> UInt32 {
            guard offset + 4 <= bytes.count else {
                throw AppleRFBCryptoError.invalidSRPMessage("u32 out of bounds")
            }
            defer { offset += 4 }
            return AppleRFBProtocol.readBE32(bytes, at: offset)
        }

        mutating func readU64() throws -> UInt64 {
            guard offset + 8 <= bytes.count else {
                throw AppleRFBCryptoError.invalidSRPMessage("u64 out of bounds")
            }
            defer { offset += 8 }
            return AppleRFBProtocol.readBE64(bytes, at: offset)
        }

        mutating func readBytes(_ count: Int) throws -> Data {
            guard count >= 0, offset + count <= bytes.count else {
                throw AppleRFBCryptoError.invalidSRPMessage("\(count) bytes out of bounds")
            }
            defer { offset += count }
            return Data(bytes[offset..<(offset + count)])
        }

        mutating func readMPI() throws -> Data {
            let len = Int(try readU16())
            return try readBytes(len)
        }

        mutating func readOctetString() throws -> Data {
            let len = Int(try readU8())
            return try readBytes(len)
        }

        mutating func readUTF8() throws -> String {
            let len = Int(try readU16())
            let data = try readBytes(len)
            return String(data: data, encoding: .utf8) ?? ""
        }
    }
}

/// Apple Screen Sharing Diffie-Hellman (Security Type 30, DH + MD5 + AES-128-ECB credential block).
public enum AppleRFBDH {
    public struct ServerChallenge: Equatable, Sendable {
        public let generator: UInt16
        public let keyLength: Int
        public let prime: Data
        public let serverPublicKey: Data
    }

    public struct ClientResponse: Equatable, Sendable {
        /// 128-byte AES-128-ECB encrypted credentials + `keyLength`-byte big-endian client public key.
        public let wirePayload: Data
        /// 16-byte AES-128-ECB key (`MD5(sharedSecret)`) used to unwrap `0x44f` rekey payloads.
        public let wrapKey: Data
    }

    public static func computeClientResponse(
        username: String,
        password: String,
        challenge: ServerChallenge,
        privateExponentA: Data? = nil
    ) throws -> ClientResponse {
        let keyLen = challenge.keyLength
        guard keyLen >= 16,
              challenge.prime.count == keyLen,
              challenge.serverPublicKey.count == keyLen,
              challenge.generator >= 2
        else {
            throw AppleRFBCryptoError.invalidSRPMessage("Invalid DH server parameter length or generator")
        }

        let pInt = BigUInt(bigEndianData: challenge.prime)
        let gInt = BigUInt(bigEndianData: Data([
            UInt8((challenge.generator >> 8) & 0xFF),
            UInt8(challenge.generator & 0xFF)
        ]))
        let serverPubInt = BigUInt(bigEndianData: challenge.serverPublicKey)
        guard !pInt.isZero, !(serverPubInt % pInt).isZero else {
            throw AppleRFBCryptoError.invalidSRPMessage("Invalid DH prime or server public key")
        }

        let aData: Data
        if let injected = privateExponentA {
            aData = injected
        } else {
            var randomBytes = [UInt8](repeating: 0, count: 32)
            let status = SecRandomCopyBytes(kSecRandomDefault, randomBytes.count, &randomBytes)
            guard status == errSecSuccess else {
                throw AppleRFBCryptoError.invalidSRPMessage("Failed to generate DH random bytes (\(status))")
            }
            randomBytes[0] |= 0x01
            aData = Data(randomBytes)
        }
        let aInt = BigUInt(bigEndianData: aData)

        let clientPubData = gInt.modPow(aInt, modulus: pInt).toBigEndianData(paddedTo: keyLen)
        let sharedSecret = serverPubInt.modPow(aInt, modulus: pInt).toBigEndianData(paddedTo: keyLen)
        let aesKey = Data(Insecure.MD5.hash(data: sharedSecret))

        var credBlock = [UInt8](repeating: 0, count: 128)
        let userBytes = Array(username.utf8.prefix(63))
        let passBytes = Array(password.utf8.prefix(63))
        for (i, b) in userBytes.enumerated() { credBlock[i] = b }
        for (i, b) in passBytes.enumerated() { credBlock[64 + i] = b }

        let encryptedCreds = try AppleRFBRecordCipher.aes128ECB(
            operation: CCOperation(kCCEncrypt),
            key: aesKey,
            input: Data(credBlock)
        )

        var wire = Data(capacity: encryptedCreds.count + clientPubData.count)
        wire.append(encryptedCreds)
        wire.append(clientPubData)
        return ClientResponse(wirePayload: wire, wrapKey: aesKey)
    }
}

/// Apple Screen Sharing record-layer cipher (chained AES-128-CBC + per-direction sequence + SHA-1 MAC).
public final class AppleRFBRecordCipher: @unchecked Sendable {
    public static let maxRecordBodyLength = 65_498

    public let key: Data
    public let initialIV: Data

    private var txIV: Data
    private var rxIV: Data
    private var txSequence: UInt32 = 0
    private var rxSequence: UInt32 = 0

    public init(key: Data, iv: Data) {
        self.key = key
        self.initialIV = iv
        self.txIV = iv
        self.rxIV = iv
    }

    /// Unwraps a 36-byte `0x44f` Rekey payload: `u32 generation | 16B AES-ECB wrappedKey | 16B AES-ECB wrappedIV`.
    public static func fromRekeyPayload(_ payload: Data, wrapKey: Data) throws -> AppleRFBRecordCipher {
        guard payload.count == 36 else {
            throw AppleRFBCryptoError.invalidRecordLength(payload.count)
        }
        let wrappedKey = Data(payload[4..<20])
        let wrappedIV = Data(payload[20..<36])
        let key = try aes128ECB(operation: CCOperation(kCCDecrypt), key: wrapKey, input: wrappedKey)
        let iv = try aes128ECB(operation: CCOperation(kCCDecrypt), key: wrapKey, input: wrappedIV)
        return AppleRFBRecordCipher(key: key, iv: iv)
    }

    /// Splits and encrypts plaintext into one or more `u16_be(ciphertextLen) || ciphertext` records.
    public func encrypt(_ plaintext: Data) throws -> Data {
        var output = Data()
        var offset = 0
        let total = plaintext.count

        repeat {
            let chunkLen = min(Self.maxRecordBodyLength, total - offset)
            let chunk = plaintext[offset..<(offset + chunkLen)]
            offset += chunkLen

            let prefixLen = 2 + chunkLen
            let remainder = (prefixLen + 20) % 16
            let fillerLen = remainder == 0 ? 0 : (16 - remainder)

            var recordPlain = Data(capacity: prefixLen + fillerLen + 20)
            AppleRFBProtocol.appendBE(UInt16(chunkLen), to: &recordPlain)
            recordPlain.append(chunk)
            if fillerLen > 0 {
                recordPlain.append(contentsOf: [UInt8](repeating: 0, count: fillerLen))
            }

            let mac = Self.computeRecordMAC(sequence: txSequence, plaintextBeforeMAC: recordPlain)
            txSequence &+= 1
            recordPlain.append(mac)

            let ciphertext = try Self.aes128CBC(
                operation: CCOperation(kCCEncrypt),
                key: key,
                iv: txIV,
                input: recordPlain
            )
            txIV = Data(ciphertext.suffix(16))

            AppleRFBProtocol.appendBE(UInt16(ciphertext.count), to: &output)
            output.append(ciphertext)
        } while offset < total

        return output
    }

    /// Decrypts a single ciphertext record (excluding leading `u16` length) and verifies SHA-1 integrity.
    public func decryptRecord(ciphertext: Data) throws -> Data {
        guard ciphertext.count >= 32, ciphertext.count % 16 == 0 else {
            throw AppleRFBCryptoError.invalidRecordLength(ciphertext.count)
        }
        let plain = try Self.aes128CBC(
            operation: CCOperation(kCCDecrypt),
            key: key,
            iv: rxIV,
            input: ciphertext
        )
        rxIV = Data(ciphertext.suffix(16))

        let macStart = plain.count - 20
        let beforeMAC = Data(plain[0..<macStart])
        let receivedMAC = Data(plain[macStart..<plain.count])
        let expectedMAC = Self.computeRecordMAC(sequence: rxSequence, plaintextBeforeMAC: beforeMAC)
        rxSequence &+= 1

        guard receivedMAC == expectedMAC else {
            throw AppleRFBCryptoError.recordIntegrityMismatch
        }

        let bodyLen = Int(AppleRFBProtocol.readBE16(Array(beforeMAC.prefix(2)), at: 0))
        guard 2 + bodyLen <= beforeMAC.count else {
            throw AppleRFBCryptoError.invalidRecordLength(bodyLen)
        }
        return Data(beforeMAC[2..<(2 + bodyLen)])
    }

    private static func computeRecordMAC(sequence: UInt32, plaintextBeforeMAC: Data) -> Data {
        var hashInput = Data(capacity: 4 + plaintextBeforeMAC.count)
        AppleRFBProtocol.appendBE(sequence, to: &hashInput)
        hashInput.append(plaintextBeforeMAC)
        return Data(Insecure.SHA1.hash(data: hashInput))
    }

    public static func aes128ECB(operation: CCOperation, key: Data, input: Data) throws -> Data {
        guard key.count == kCCKeySizeAES128 else {
            throw AppleRFBCryptoError.aesOperationFailed(Int32(kCCParamError))
        }
        guard !input.isEmpty, input.count % kCCBlockSizeAES128 == 0 else {
            throw AppleRFBCryptoError.invalidRecordLength(input.count)
        }
        var out = [UInt8](repeating: 0, count: input.count + kCCBlockSizeAES128)
        var outLength: Int = 0
        let status = out.withUnsafeMutableBytes { outPtr in
            input.withUnsafeBytes { inPtr in
                key.withUnsafeBytes { keyPtr in
                    CCCrypt(
                        operation,
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode),
                        keyPtr.baseAddress,
                        kCCKeySizeAES128,
                        nil,
                        inPtr.baseAddress,
                        input.count,
                        outPtr.baseAddress,
                        outPtr.count,
                        &outLength
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw AppleRFBCryptoError.aesOperationFailed(status)
        }
        return Data(out.prefix(outLength))
    }

    private static func aes128CBC(
        operation: CCOperation,
        key: Data,
        iv: Data,
        input: Data
    ) throws -> Data {
        guard key.count == kCCKeySizeAES128, iv.count == kCCBlockSizeAES128 else {
            throw AppleRFBCryptoError.aesOperationFailed(Int32(kCCParamError))
        }
        guard !input.isEmpty, input.count % kCCBlockSizeAES128 == 0 else {
            throw AppleRFBCryptoError.invalidRecordLength(input.count)
        }
        var out = [UInt8](repeating: 0, count: input.count + kCCBlockSizeAES128)
        var outLength: Int = 0
        let status = out.withUnsafeMutableBytes { outPtr in
            input.withUnsafeBytes { inPtr in
                iv.withUnsafeBytes { ivPtr in
                    key.withUnsafeBytes { keyPtr in
                        CCCrypt(
                            operation,
                            CCAlgorithm(kCCAlgorithmAES),
                            0,
                            keyPtr.baseAddress,
                            kCCKeySizeAES128,
                            ivPtr.baseAddress,
                            inPtr.baseAddress,
                            input.count,
                            outPtr.baseAddress,
                            outPtr.count,
                            &outLength
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess else {
            throw AppleRFBCryptoError.aesOperationFailed(status)
        }
        return Data(out.prefix(outLength))
    }
}
