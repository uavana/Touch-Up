import Foundation

/// Parsed extended `ServerInit` from Apple Screen Sharing (`RFB 003.889`).
public struct AppleRFBServerInit: Equatable, Sendable {
    public let framebufferWidth: UInt16
    public let framebufferHeight: UInt16
    public let serverFlags: UInt32
    public let acceptedMessagesBitmap: Data // 16 bytes
    public let serverName: String

    /// `serverFlags & 0x02`: Account has control permission (not observe-only).
    public var mayControl: Bool { (serverFlags & 0x02) != 0 }

    /// `serverFlags & 0x10`: Extended ServerInit flag.
    public var isExtended: Bool { (serverFlags & 0x10) != 0 }

    /// Checks whether `messageType` is advertised (MSB-first: `byte = t / 8`, `bit = 7 - (t % 8)`).
    public func supportsMessage(_ messageType: UInt8) -> Bool {
        let byteIdx = Int(messageType / 8)
        let bitPos = 7 - Int(messageType % 8)
        guard byteIdx < acceptedMessagesBitmap.count else { return false }
        return (acceptedMessagesBitmap[byteIdx] & (1 << bitPos)) != 0
    }

    /// macOS 27.3+ native touch message (`0x26`) support.
    public var supportsTouches: Bool { supportsMessage(0x26) }

    /// Apple record-layer encryption (`SetEncryption`, `0x12`) support.
    public var supportsEncryption: Bool { supportsMessage(0x12) }
}

/// Single display record (56 bytes) within `AppleDisplayLayout (0x451)`.
public struct AppleRFBDisplayRecord: Equatable, Sendable {
    public let nativeDensity: Double
    public let serverScale: Double
    public let displayID: UInt32
    public let logicalTop: UInt16
    public let logicalLeft: UInt16
    public let logicalBottom: UInt16
    public let logicalRight: UInt16
    public let backingTop: UInt16
    public let backingLeft: UInt16
    public let backingBottom: UInt16
    public let backingRight: UInt16
    public let flags: UInt32

    public var isMain: Bool { (flags & 0x01) != 0 }
    public var isMirrorMember: Bool { (flags & 0x02) != 0 }
    public var isDynamicVirtual: Bool { (flags & 0x04) != 0 }

    public var logicalWidth: Int { max(0, Int(logicalRight) - Int(logicalLeft)) }
    public var logicalHeight: Int { max(0, Int(logicalBottom) - Int(logicalTop)) }
}

/// Parsed `AppleDisplayLayout (0x451)` payload.
public struct AppleRFBDisplayLayout: Equatable, Sendable {
    public let version: UInt16
    public let desktopWidthPoints: UInt16
    public let desktopHeightPoints: UInt16
    public let framebufferWidthPixels: UInt16
    public let framebufferHeightPixels: UInt16
    public let currentScreenID: UInt32
    public let layoutFlags: UInt32
    public let displays: [AppleRFBDisplayRecord]

    /// `layoutFlags & 0x04`: Session is on the physical console (required for `0x26` native touch).
    public var isOnConsole: Bool { (layoutFlags & 0x04) != 0 }
    /// `layoutFlags & 0x01`: Virtual display or off-console session.
    public var isVirtualOrOffConsole: Bool { (layoutFlags & 0x01) != 0 }
    /// `layoutFlags & 0x08`: Screen is locked.
    public var isLoginWindowLocked: Bool { (layoutFlags & 0x08) != 0 }
    /// `layoutFlags & 0x10`: At login window (logged out).
    public var isAtLoginWindow: Bool { (layoutFlags & 0x10) != 0 }

    /// True only when an unlocked physical desktop console session is active without virtual displays.
    public var isPhysicalConsoleActive: Bool {
        isOnConsole
            && !isVirtualOrOffConsole
            && !isLoginWindowLocked
            && !isAtLoginWindow
            && !displays.contains(where: \.isDynamicVirtual)
    }
}

public enum AppleRFBProtocolError: Error, LocalizedError, Equatable, Sendable {
    case invalidProtocolVersion(String)
    case truncatedData(String)
    case invalidLayout(String)

    public var errorDescription: String? {
        switch self {
        case .invalidProtocolVersion(let s): return "Unsupported RFB protocol version: \(s)"
        case .truncatedData(let s): return "Truncated RFB data: \(s)"
        case .invalidLayout(let s): return "Failed to parse display layout: \(s)"
        }
    }
}

/// Apple Screen Sharing (`RFB 003.889`) control message builders and parsers.
public enum AppleRFBProtocol {
    public static let rfbVersionString = "RFB 003.889\n"

    // Security types
    public static let securityTypeDH: UInt8 = 30
    public static let securityTypeRSA: UInt8 = 33
    public static let securityTypeSRP: UInt8 = 36

    // Encodings
    public static let encodingZRLE: Int32 = 0x10
    public static let encodingCursorPos: Int32 = 0x44c
    public static let encodingDisplayInfo: Int32 = 0x44d
    public static let encodingRekey: Int32 = 0x44f
    public static let encodingCursorImage: Int32 = 0x450
    public static let encodingDisplayLayout: Int32 = 0x451
    public static let encodingVendorKeysyms: Int32 = 0x453
    public static let encodingKeyboardSource: Int32 = 0x455
    public static let encodingDeviceInfo: Int32 = 0x456

    // Client-to-server messages
    public static func clientInitMessage() -> Data {
        // 0x81 = shared (0x01) | extended ServerInit (0x80)
        Data([0x81])
    }

    /// `ViewerInfo (0x21)` — 66 bytes declaring capability bitmap (bit 20 = `MiscStatus` heartbeat).
    public static func viewerInfoMessage() -> Data {
        var msg = [UInt8](repeating: 0, count: 66)
        msg[0] = 0x21
        writeBE(UInt16(62), into: &msg, at: 2)
        writeBE(UInt16(1), into: &msg, at: 4)  // application class = 1
        writeBE(UInt32(2), into: &msg, at: 6)  // application id = 2 (Screen Sharing)
        writeBE(UInt32(6), into: &msg, at: 10) // app major = 6
        writeBE(UInt32(1), into: &msg, at: 14) // app minor = 1
        writeBE(UInt32(0), into: &msg, at: 18) // app patch = 0
        writeBE(UInt32(26), into: &msg, at: 22) // OS major
        writeBE(UInt32(6), into: &msg, at: 26)  // OS minor
        writeBE(UInt32(2), into: &msg, at: 30)  // OS patch
        // Capability bitmap: 32 bytes at 34..<66, MSB-first
        // Enable bit 20 (0x14 MiscStatus heartbeat)
        let bit20Byte = 20 / 8
        let bit20Mask: UInt8 = 1 << (7 - (20 % 8))
        msg[34 + bit20Byte] |= bit20Mask
        return Data(msg)
    }

    /// `SetMode (0x0a)`: mode = 1 (control)
    public static func setModeControlMessage() -> Data {
        Data([0x0a, 0x00, 0x00, 0x01])
    }

    /// `SetEncryption (0x12)` command 1: request server session key via `0x44f`.
    public static func setEncryptionStartMessage() -> Data {
        Data([0x12, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01])
    }

    /// `SetEncryption (0x12)` command 2: enable record-layer decryption for subsequent client messages.
    public static func setEncryptionEnableInboundMessage() -> Data {
        Data([0x12, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00])
    }

    /// Standard 32-bit BGRX `SetPixelFormat (0x00)` (20 bytes).
    public static func setPixelFormatBGRA32Message() -> Data {
        var msg = [UInt8](repeating: 0, count: 20)
        msg[0] = 0x00
        msg[4] = 32   // bits-per-pixel
        msg[5] = 24   // depth
        msg[6] = 0    // big-endian-flag = false
        msg[7] = 1    // true-colour-flag = true
        writeBE(UInt16(255), into: &msg, at: 8)  // red-max
        writeBE(UInt16(255), into: &msg, at: 10) // green-max
        writeBE(UInt16(255), into: &msg, at: 12) // blue-max
        msg[14] = 16  // red-shift
        msg[15] = 8   // green-shift
        msg[16] = 0   // blue-shift
        return Data(msg)
    }

    /// `SetEncodings (0x02)`: announces `0x451` + `0x44d` to trigger layout reporting plus skippable encodings.
    public static func setEncodingsTouchOnlyMessage() -> Data {
        let encodings: [Int32] = [
            encodingDisplayLayout,
            encodingDisplayInfo,
            encodingVendorKeysyms,
            encodingKeyboardSource,
            encodingDeviceInfo,
            encodingZRLE
        ]
        var msg = Data(capacity: 4 + encodings.count * 4)
        msg.append(0x02)
        msg.append(0x00)
        appendBE(UInt16(encodings.count), to: &msg)
        for enc in encodings {
            appendBE(UInt32(bitPattern: enc), to: &msg)
        }
        return msg
    }

    /// `AutoFrameBufferUpdate (0x09)`: `intervalMicros = 0xFFFFFFFF` disables video frames (zero-frame keepalive).
    public static func autoFrameBufferUpdateMessage(
        intervalMicros: UInt32 = 0xFFFF_FFFF,
        width: UInt16,
        height: UInt16
    ) -> Data {
        var msg = Data(capacity: 16)
        msg.append(0x09)
        msg.append(0x00)
        appendBE(UInt16(1), to: &msg) // version 1
        appendBE(intervalMicros, to: &msg)
        appendBE(UInt16(0), to: &msg) // x
        appendBE(UInt16(0), to: &msg) // y
        appendBE(width, to: &msg)
        appendBE(height, to: &msg)
        return msg
    }

    // MARK: - Parsers

    /// Parses extended `ServerInit` name payload (`00 00 | u32 flags | u8[16] bitmap | utf8 name`).
    public static func parseServerInit(
        width: UInt16,
        height: UInt16,
        namePayload: Data
    ) throws -> AppleRFBServerInit {
        guard namePayload.count >= 22 else {
            let name = String(data: namePayload, encoding: .utf8) ?? ""
            return AppleRFBServerInit(
                framebufferWidth: width,
                framebufferHeight: height,
                serverFlags: 0,
                acceptedMessagesBitmap: Data(repeating: 0, count: 16),
                serverName: name
            )
        }
        let bytes = Array(namePayload)
        let prefix = readBE16(bytes, at: 0)
        if prefix != 0 {
            let name = String(data: namePayload, encoding: .utf8) ?? ""
            return AppleRFBServerInit(
                framebufferWidth: width,
                framebufferHeight: height,
                serverFlags: 0,
                acceptedMessagesBitmap: Data(repeating: 0, count: 16),
                serverName: name
            )
        }
        let flags = readBE32(bytes, at: 2)
        let bitmap = Data(bytes[6..<22])
        let name = String(data: Data(bytes[22...]), encoding: .utf8) ?? ""
        return AppleRFBServerInit(
            framebufferWidth: width,
            framebufferHeight: height,
            serverFlags: flags,
            acceptedMessagesBitmap: bitmap,
            serverName: name
        )
    }

    /// Parses `AppleDisplayLayout (0x451)` payload (excluding leading `u16` length).
    public static func parseDisplayLayout(payload: Data) throws -> AppleRFBDisplayLayout {
        let bytes = Array(payload)
        guard bytes.count >= 0x14 else {
            throw AppleRFBProtocolError.invalidLayout("Layout header too short (\(bytes.count) bytes)")
        }
        let version = readBE16(bytes, at: 0x00)
        let desktopW = readBE16(bytes, at: 0x02)
        let desktopH = readBE16(bytes, at: 0x04)
        let fbW = readBE16(bytes, at: 0x06)
        let fbH = readBE16(bytes, at: 0x08)
        let currentScreen = readBE32(bytes, at: 0x0a)
        let layoutFlags = readBE32(bytes, at: 0x0e)
        let displayCount = Int(readBE16(bytes, at: 0x12))

        guard displayCount >= 1, displayCount <= 25 else {
            throw AppleRFBProtocolError.invalidLayout("Invalid display count (\(displayCount))")
        }
        let needed = 0x14 + displayCount * 0x38
        guard bytes.count >= needed else {
            throw AppleRFBProtocolError.invalidLayout("Truncated display records (need \(needed) bytes, got \(bytes.count))")
        }

        var displays: [AppleRFBDisplayRecord] = []
        displays.reserveCapacity(displayCount)
        for i in 0..<displayCount {
            let base = 0x14 + i * 0x38
            let density = Double(bitPattern: readBE64(bytes, at: base + 0x00))
            let scale = Double(bitPattern: readBE64(bytes, at: base + 0x08))
            let displayID = readBE32(bytes, at: base + 0x10)
            let logTop = readBE16(bytes, at: base + 0x14)
            let logLeft = readBE16(bytes, at: base + 0x16)
            let logBottom = readBE16(bytes, at: base + 0x18)
            let logRight = readBE16(bytes, at: base + 0x1a)
            let backTop = readBE16(bytes, at: base + 0x1c)
            let backLeft = readBE16(bytes, at: base + 0x1e)
            let backBottom = readBE16(bytes, at: base + 0x20)
            let backRight = readBE16(bytes, at: base + 0x22)
            let flags = readBE32(bytes, at: base + 0x24)

            displays.append(AppleRFBDisplayRecord(
                nativeDensity: density,
                serverScale: scale,
                displayID: displayID,
                logicalTop: logTop,
                logicalLeft: logLeft,
                logicalBottom: logBottom,
                logicalRight: logRight,
                backingTop: backTop,
                backingLeft: backLeft,
                backingBottom: backBottom,
                backingRight: backRight,
                flags: flags
            ))
        }

        return AppleRFBDisplayLayout(
            version: version,
            desktopWidthPoints: desktopW,
            desktopHeightPoints: desktopH,
            framebufferWidthPixels: fbW,
            framebufferHeightPixels: fbH,
            currentScreenID: currentScreen,
            layoutFlags: layoutFlags,
            displays: displays
        )
    }

    // MARK: - Big-Endian Helpers

    public static func readBE16(_ bytes: [UInt8], at offset: Int) -> UInt16 {
        (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    public static func readBE32(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }

    public static func readBE64(_ bytes: [UInt8], at offset: Int) -> UInt64 {
        (UInt64(readBE32(bytes, at: offset)) << 32) | UInt64(readBE32(bytes, at: offset + 4))
    }

    public static func writeBE(_ value: UInt16, into buf: inout [UInt8], at offset: Int) {
        buf[offset] = UInt8((value >> 8) & 0xFF)
        buf[offset + 1] = UInt8(value & 0xFF)
    }

    public static func writeBE(_ value: UInt32, into buf: inout [UInt8], at offset: Int) {
        buf[offset] = UInt8((value >> 24) & 0xFF)
        buf[offset + 1] = UInt8((value >> 16) & 0xFF)
        buf[offset + 2] = UInt8((value >> 8) & 0xFF)
        buf[offset + 3] = UInt8(value & 0xFF)
    }

    public static func appendBE(_ value: UInt16, to data: inout Data) {
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }

    public static func appendBE(_ value: UInt32, to data: inout Data) {
        data.append(UInt8((value >> 24) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }
}
