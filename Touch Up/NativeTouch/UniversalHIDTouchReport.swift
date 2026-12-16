import Foundation

/// Single multi-touch contact slot (5 bytes inside UniversalHID Digitizer Report ID 9).
public struct UniversalHIDTouchContact: Equatable, Sendable {
    public var contactID: UInt8 // 0...4
    public var inRange: Bool
    public var touching: Bool
    public var resting: Bool
    public var x: UInt16 // 0...65535 (normalized display coordinate)
    public var y: UInt16 // 0...65535 (normalized display coordinate)

    public init(
        contactID: UInt8,
        inRange: Bool,
        touching: Bool,
        resting: Bool = false,
        x: UInt16,
        y: UInt16
    ) {
        self.contactID = min(contactID, 31)
        self.inRange = inRange
        self.touching = touching
        self.resting = resting
        self.x = x
        self.y = y
    }

    public static func quantizedCoordinate(_ normalized: Double) -> UInt16 {
        let clamped = min(max(normalized, 0.0), 1.0)
        return UInt16((clamped * 65535.0).rounded())
    }
}

/// Encoder for macOS 27.3 Apple Screen Sharing native touch (`0x26`) and 58-byte UniversalHID Report 9.
public enum UniversalHIDTouchReport {
    public static let reportID: UInt8 = 9
    public static let maxContacts: Int = 5
    public static let reportLength: Int = 58
    /// `0x26` payload length: 16-byte header (version + 8 zeros + displayID + reportLen) + 58-byte report = 74
    public static let touchesPayloadLength: UInt16 = 74
    /// Full `0x26` wire length: 4-byte prefix (`26 00` + u16 len) + 74-byte payload = 78
    public static let touchesMessageLength: Int = 78

    /// Encodes a 58-byte UniversalHID Digitizer Report (Report ID 9).
    public static func encodeReport9(contacts: [UniversalHIDTouchContact]) -> Data {
        var bytes = [UInt8](repeating: 0, count: reportLength)
        let capped = Array(contacts.prefix(maxContacts))

        bytes[0] = reportID
        bytes[1] = UInt8(capped.count)
        bytes[2] = UInt8(maxContacts)

        for (index, contact) in capped.enumerated() {
            let offset = 3 + index * 5
            var flags: UInt8 = contact.contactID & 0x1F
            if contact.resting { flags |= 0x20 }
            if contact.touching { flags |= 0x40 }
            if contact.inRange { flags |= 0x80 }
            bytes[offset] = flags
            bytes[offset + 1] = UInt8(contact.x & 0xFF)
            bytes[offset + 2] = UInt8((contact.x >> 8) & 0xFF)
            bytes[offset + 3] = UInt8(contact.y & 0xFF)
            bytes[offset + 4] = UInt8((contact.y >> 8) & 0xFF)
        }
        return Data(bytes)
    }

    /// Encodes macOS 27.3 `Touches (0x26)` message (little-endian):
    /// `26 00 | u16_le(74) | u16_le(1) | u8[8](0) | u32_le(displayID) | u16_le(58) | u8[58] report`
    public static func encodeTouchesMessage(
        displayID: UInt32,
        contacts: [UniversalHIDTouchContact]
    ) -> Data {
        let report = encodeReport9(contacts: contacts)
        var data = Data()
        data.reserveCapacity(touchesMessageLength)

        data.append(0x26)
        data.append(0x00)
        appendLE(touchesPayloadLength, to: &data)
        appendLE(UInt16(1), to: &data) // version 1
        data.append(contentsOf: [UInt8](repeating: 0, count: 8))
        appendLE(displayID, to: &data)
        appendLE(UInt16(report.count), to: &data)
        data.append(report)
        return data
    }

    private static func appendLE(_ value: UInt16, to data: inout Data) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
    }

    private static func appendLE(_ value: UInt32, to data: inout Data) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 24) & 0xFF))
    }
}

/// Tracks active native touch slots, emitting a single `touching=false, inRange=false` liftoff frame
/// when a finger leaves and stably mapping hardware slots >= 5 into protocol contactIDs `0...4`
/// without reusing a just-lifted contactID within the same frame.
public struct NativeTouchFrameTracker: Sendable {
    public struct Sample: Equatable, Sendable {
        public let slot: Int
        public let x: UInt16
        public let y: UInt16

        public init(slot: Int, x: UInt16, y: UInt16) {
            self.slot = slot
            self.x = x
            self.y = y
        }
    }

    private struct ActiveEntry: Equatable, Sendable {
        let contactID: UInt8
        var sample: Sample
    }

    private var activeBySlot: [Int: ActiveEntry] = [:]

    public init() {}

    public var hasActiveContacts: Bool { !activeBySlot.isEmpty }

    public func isSlotActive(_ slot: Int) -> Bool {
        activeBySlot[slot] != nil
    }

    /// Builds the `0x26` contact list for the current frame; returns `nil` when idle (no active or lifted contacts).
    public mutating func buildContacts(activeSamples: [Sample]) -> [UniversalHIDTouchContact]? {
        var incomingBySlot: [Int: Sample] = [:]
        for sample in activeSamples where sample.slot >= 0 {
            incomingBySlot[sample.slot] = sample
        }

        if activeBySlot.isEmpty && incomingBySlot.isEmpty {
            return nil
        }

        var nextBySlot: [Int: ActiveEntry] = [:]
        var usedContactIDs = Set<UInt8>()
        for (slot, entry) in activeBySlot where incomingBySlot[slot] != nil {
            if let sample = incomingBySlot[slot] {
                nextBySlot[slot] = ActiveEntry(contactID: entry.contactID, sample: sample)
                usedContactIDs.insert(entry.contactID)
            }
        }

        var releasedEntries: [ActiveEntry] = []
        for slot in activeBySlot.keys.sorted() where incomingBySlot[slot] == nil {
            if let entry = activeBySlot[slot] {
                releasedEntries.append(entry)
                usedContactIDs.insert(entry.contactID)
            }
        }

        for slot in incomingBySlot.keys.sorted() where nextBySlot[slot] == nil {
            guard nextBySlot.count < UniversalHIDTouchReport.maxContacts,
                  let sample = incomingBySlot[slot] else { continue }
            let assignedID: UInt8?
            if slot < UniversalHIDTouchReport.maxContacts, !usedContactIDs.contains(UInt8(slot)) {
                assignedID = UInt8(slot)
            } else {
                assignedID = (0..<UInt8(UniversalHIDTouchReport.maxContacts)).first { !usedContactIDs.contains($0) }
            }
            if let id = assignedID {
                usedContactIDs.insert(id)
                nextBySlot[slot] = ActiveEntry(contactID: id, sample: sample)
            }
        }

        var contacts: [UniversalHIDTouchContact] = []
        contacts.reserveCapacity(UniversalHIDTouchReport.maxContacts)

        for slot in nextBySlot.keys.sorted() {
            guard let entry = nextBySlot[slot] else { continue }
            contacts.append(UniversalHIDTouchContact(
                contactID: entry.contactID,
                inRange: true,
                touching: true,
                x: entry.sample.x,
                y: entry.sample.y
            ))
        }

        for entry in releasedEntries where contacts.count < UniversalHIDTouchReport.maxContacts {
            contacts.append(UniversalHIDTouchContact(
                contactID: entry.contactID,
                inRange: false,
                touching: false,
                x: entry.sample.x,
                y: entry.sample.y
            ))
        }

        activeBySlot = nextBySlot
        return contacts.isEmpty ? nil : contacts
    }

    /// Generates liftoff contacts for all currently active fingers and resets tracker state.
    public mutating func releaseAll() -> [UniversalHIDTouchContact]? {
        buildContacts(activeSamples: [])
    }
}
