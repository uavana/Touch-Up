import CryptoKit
import Foundation
import IOKit

/// Stores the local Screen Sharing account password encrypted on disk (AES-256-GCM, 0600 file permissions)
/// instead of macOS Keychain, avoiding repeated Keychain authorization prompts across rebuilds/updates.
public struct NativeTouchKeychainStore: Sendable {
    public let service: String
    private let storageURL: URL?

    public init(service: String = "de.schafe.Touch-Up.nativeTouch", storageURL: URL? = nil) {
        self.service = service
        self.storageURL = storageURL
    }

    public func loadPassword(forAccount account: String) -> String? {
        let trimmed = account.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let entries = readEntries()
        guard let encoded = entries[entryKey(for: trimmed)],
              let combined = Data(base64Encoded: encoded),
              let sealedBox = try? AES.GCM.SealedBox(combined: combined),
              let plaintext = try? AES.GCM.open(sealedBox, using: deriveKey(for: trimmed)) else {
            return nil
        }
        return String(data: plaintext, encoding: .utf8)
    }

    @discardableResult
    public func savePassword(_ password: String, forAccount account: String) -> Bool {
        let trimmed = account.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let data = password.data(using: .utf8),
              let sealedBox = try? AES.GCM.seal(data, using: deriveKey(for: trimmed)),
              let combined = sealedBox.combined else {
            return false
        }

        var entries = readEntries()
        entries[entryKey(for: trimmed)] = combined.base64EncodedString()
        return writeEntries(entries)
    }

    @discardableResult
    public func deletePassword(forAccount account: String) -> Bool {
        let trimmed = account.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }

        var entries = readEntries()
        let key = entryKey(for: trimmed)
        guard entries.removeValue(forKey: key) != nil else {
            return true
        }
        return writeEntries(entries)
    }

    // MARK: - Private Helpers

    private func entryKey(for account: String) -> String {
        "\(service)::\(account)"
    }

    private func resolvedStorageURL() -> URL {
        if let storageURL {
            return storageURL
        }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return base
            .appendingPathComponent("Touch Up", isDirectory: true)
            .appendingPathComponent("native-touch-credentials.json", isDirectory: false)
    }

    private func readEntries() -> [String: String] {
        let url = resolvedStorageURL()
        guard let data = try? Data(contentsOf: url),
              let dict = try? JSONDecoder().decode([String: String].self, from: data) else {
            return [:]
        }
        return dict
    }

    private func writeEntries(_ entries: [String: String]) -> Bool {
        let url = resolvedStorageURL()
        let dir = url.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let data = try JSONEncoder().encode(entries)
            try data.write(to: url, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            return true
        } catch {
            return false
        }
    }

    private func deriveKey(for account: String) -> SymmetricKey {
        let machineID = Self.hardwareUUID() ?? "local-machine"
        let material = "\(machineID)|\(service)|\(account)|touchup-native-v1"
        let digest = SHA256.hash(data: Data(material.utf8))
        return SymmetricKey(data: digest)
    }

    private static func hardwareUUID() -> String? {
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        guard service != 0 else { return nil }
        defer { IOObjectRelease(service) }
        guard let prop = IORegistryEntryCreateCFProperty(
            service,
            "IOPlatformUUID" as CFString,
            kCFAllocatorDefault,
            0
        )?.takeRetainedValue() as? String else {
            return nil
        }
        return prop
    }
}
