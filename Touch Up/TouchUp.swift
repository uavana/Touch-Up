//
//  Model.swift
//  Touch Up
//
//  Created by Sebastian Hueber on 03.02.23.
//

import AppKit
import Combine
import CoreGraphics
import IOKit.hid
import TouchUpCore
#if canImport(TouchUpNativeTouch)
import TouchUpNativeTouch
#endif

class TouchUp: NSObject, ObservableObject {
    
    let touchManager: TUCTouchInputManager
    @Published var touches = [TUCTouch]()
    
    
    var observers = [AnyCancellable]()
    
    @Published var isPublishingMouseEventsEnabled = true
    
    @Published var connectionState: ConnectionState = .disconnected
    
    @Published var holdDuration: TimeInterval = 0.1
    @Published var doubleClickDistance: CGFloat = 3 //mm
    @Published var stationaryThreshold: CGFloat = 0.2 // accepted jitter [mm] to still count as stationary
    @Published var edgeDeadZone: CGFloat = 0 // border along the screen edges [pt] in which the cursor is never posted
    @Published var errorResistance: NSInteger = 0 // num of Reports to wait before cancelling a touch
    @Published var ignoreOriginTouches: Bool = false
    
    @Published var isScrollingWithOneFingerEnabled = false
    @Published var isSecondaryClickEnabled = false
    @Published var isMagnificationEnabled = false
    @Published var isClickWindowToFrontEnabled = false
    @Published var isClickOnLiftEnabled = false
    @Published var isExclusiveAccessEnabled: Bool = false

    @Published var areAdditionalDigitizerRotationSettingsVisible = false


    @Published var connectedScreens = [TUCScreen]()
    @Published var connectedDigitizers = [Digitizer]()

    /// Live config for every currently connected digitizer, keyed by `HIDLocationID`.
    /// Source of truth for the UI and for the delegate resolution.
    @Published var digitizerConfigs: [HIDLocationID: DigitizerConfig] = [:]

    /// All configs ever persisted (also for digitizers that are currently disconnected),
    /// keyed by `HIDLocationID`. Loaded once at launch, re-saved on every `persistMapping`.
    private var persistedConfigs: [HIDLocationID: DigitizerConfig] = [:]

    /// `CGDirectDisplayID` of the screen that connected most recently. Used as the implicit
    /// fallback target when a digitizer has no (matching) stored screen identity.
    var idOfLastAddedScreen: UInt?


    @Published var isAccessibilityAccessGranted = false
    @Published var isInputMonitoringGranted = false

    // MARK: - Native VNC Touch (macOS 27.3+ 0x26)
    @Published var isNativeTouchEnabled: Bool = false
    @Published var nativeTouchUsername: String = ""
    @Published var nativeTouchPassword: String = ""
    @Published var nativeTouchShowPassword: Bool = false
    @Published var nativeTouchState: NativeTouchConnectionState = .disabled
    @Published var isProbingNativeTouch: Bool = false

    private let nativeTouchKeychain = NativeTouchKeychainStore()
    private var nativeTouchClient: AppleRFBTouchClient?
    private var nativeTouchTrackersByDisplay: [UInt32: NativeTouchFrameTracker] = [:]
    private var nativeTouchReconnectWorkItem: DispatchWorkItem?
    private var nativeTouchWatchdogWorkItem: DispatchWorkItem?
    private var lastAutoReconnectAttemptTime: TimeInterval = 0
    private var nativeTouchProbeGeneration: UInt64 = 0
    private var nativeTouchReconnectAttempt: Int = 0
    private var lastNativeTouchErrorRetryable: Bool = true
    private var isReopeningHIDManager: Bool = false
    private var hidPhysicalSizeCache: [HIDLocationID: CGSize] = [:]
    private var workspaceObservers: [NSObjectProtocol] = []
    private var distributedScreenObservers: [NSObjectProtocol] = []
    private var isSessionSuspendedForScreenState = false

    var isNativeTouchActive: Bool {
        isNativeTouchEnabled && nativeTouchState.isReady
    }

    var needsAccessibilityPermission: Bool {
        !isNativeTouchActive && isPublishingMouseEventsEnabled
    }

    var activeNativeTouchDisplayNames: [String] {
        guard isNativeTouchActive else { return [] }
        let vncDisplayIDs = Set(nativeTouchState.readyDisplays.map(\.displayID))
        var seen = Set<UInt32>()
        var names: [String] = []
        for digitizer in connectedDigitizers {
            guard let screen = resolvedMapping(forLocationID: digitizer.locationID).screen else { continue }
            let id = UInt32(screen.id)
            guard id != 0, vncDisplayIDs.contains(id), seen.insert(id).inserted else { continue }
            names.append(screen.name)
        }
        return names
    }


    @objc func screenParametersDidChange() {
        // identify which screen is newly added.
        let oldScreenList = self.connectedScreens
        self.connectedScreens = TUCScreen.allScreens()

        // a new screen appeared — remember it as the implicit fallback target.
        if connectedScreens.count > oldScreenList.count {
            let new = connectedScreens.first { s in
                !(oldScreenList.contains(where: {$0.id == s.id}))
            }
            if let new {
                self.idOfLastAddedScreen = new.id
            }
        }

        // The screen list was rebuilt, so any resolved mapping may have shifted.
        updateConnectionState()
        reconcileNativeTouchWithPhysicalDisplays()
    }

    func start() {
        installSystemSessionObserversIfNeeded()
        if !checkInputMonitoringAccessGranted() {
            _ = IOHIDRequestAccess(kIOHIDRequestTypeListenEvent)
        }
        touchManager.start()
        syncTouchscreenSeizeState()
        if isNativeTouchEnabled {
            connectNativeTouchUsingSavedCredentials()
        }
    }

    func stop() {
        removeSystemSessionObservers()
        nativeTouchReconnectWorkItem?.cancel()
        nativeTouchReconnectWorkItem = nil
        releaseAllNativeTouchContacts()
        nativeTouchClient?.disconnect()
        nativeTouchClient = nil
        nativeTouchState = .disabled
        touchManager.stop()
    }

    
    func checkAccessibilityAccessGranted() {
        let checkOptPrompt = kAXTrustedCheckOptionPrompt.takeUnretainedValue() as NSString
        self.isAccessibilityAccessGranted = AXIsProcessTrustedWithOptions([checkOptPrompt: true] as CFDictionary?)
    }

    @discardableResult
    func checkInputMonitoringAccessGranted() -> Bool {
        let granted = (IOHIDCheckAccess(kIOHIDRequestTypeListenEvent) == kIOHIDAccessTypeGranted)
        let wasGranted = self.isInputMonitoringGranted
        self.isInputMonitoringGranted = granted
        if granted && !wasGranted && self.connectedDigitizers.isEmpty {
            self.isReopeningHIDManager = true
            defer { self.isReopeningHIDManager = false }
            self.touchManager.stop()
            self.touchManager.start()
            self.syncTouchscreenSeizeState()
        }
        return granted
    }

    func grantInputMonitoringAccess() {
        _ = IOHIDRequestAccess(kIOHIDRequestTypeListenEvent)
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent") {
            NSWorkspace.shared.open(url)
        }
    }

    @objc private func applicationDidBecomeActive() {
        checkInputMonitoringAccessGranted()
        self.isAccessibilityAccessGranted = AXIsProcessTrusted()
    }
    
    func grantAccessibilityAccess() {
        self.touchManager.triggerSystemAccessibilityAccessAlert()
        (NSApp.delegate as? AppDelegate)?.settingsWindow.close()
        self.isAccessibilityAccessGranted = true
    }
    
    
    override init() {
        self.touchManager = TUCTouchInputManager()

        super.init()

        self.loadDigitizerConfigs()
        self.screenParametersDidChange()
        
        self.touchManager.delegate = self
        
        NotificationCenter.default.addObserver(self, selector: #selector(TouchUp.screenParametersDidChange), name: NSApplication.didChangeScreenParametersNotification, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(TouchUp.applicationDidBecomeActive), name: NSApplication.didBecomeActiveNotification, object: nil)
        
        initPreferences()
        
        checkAccessibilityAccessGranted()
    }
    
    
    deinit {
        NotificationCenter.default.removeObserver(self)
        removeSystemSessionObservers()
        nativeTouchReconnectWorkItem?.cancel()
        nativeTouchWatchdogWorkItem?.cancel()
        nativeTouchClient?.disconnect()
    }
    
}


// MARK: - Loading, Saving and Syncing Settings with Framework
extension TouchUp {
    
    func initPreferences() {
        let defaults = UserDefaults.standard
        
        defaults.register(defaults: [
            "holdDuration" : 0.1,
            "doubleClickDistance" : 8,
            "stationaryThreshold" : 0.1,
            "edgeDeadZone" : 0,
            "errorResistance" : 4,
            "ignoreOriginTouches" : true,

            "isScrollingWithOneFingerEnabled" : true,
            "isSecondaryClickEnabled" : true,
            "isMagnificationEnabled" : true,
            "isClickWindowToFrontEnabled" : false,
            "isClickOnLiftEnabled" : false,
            "isExclusiveAccessEnabled" : false,
            "areAdditionalDigitizerRotationSettingsVisible" : false,
            "isNativeTouchEnabled" : false,
            "nativeTouchUsername" : ""
        ])
        
        holdDuration = defaults.double(forKey: "holdDuration")
        doubleClickDistance = defaults.double(forKey: "doubleClickDistance")
        stationaryThreshold = defaults.double(forKey: "stationaryThreshold")
        edgeDeadZone = defaults.double(forKey: "edgeDeadZone")
        errorResistance = defaults.integer(forKey: "errorResistance")
        ignoreOriginTouches = defaults.bool(forKey: "ignoreOriginTouches")
        isExclusiveAccessEnabled = defaults.bool(forKey: "isExclusiveAccessEnabled")
        isNativeTouchEnabled = defaults.bool(forKey: "isNativeTouchEnabled")

        let savedUser = (defaults.string(forKey: "nativeTouchUsername") ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        nativeTouchUsername = savedUser.isEmpty ? NSUserName() : savedUser
        if let keychainPass = nativeTouchKeychain.loadPassword(forAccount: nativeTouchUsername), !keychainPass.isEmpty {
            nativeTouchPassword = keychainPass
        } else {
            nativeTouchPassword = defaults.string(forKey: "nativeTouchPasswordFallback") ?? ""
        }


        self.observers = [
            $isPublishingMouseEventsEnabled.assign(to: \.postMouseEvents, on: touchManager),
            $holdDuration.assign(to: \.holdDuration, on: touchManager),
            $doubleClickDistance.assign(to: \.doubleClickTolerance, on: touchManager),
            $stationaryThreshold.assign(to: \.stationaryThreshold, on: touchManager),
            $edgeDeadZone.assign(to: \.edgeDeadZone, on: touchManager),
            $errorResistance.assign(to: \.errorResistance, on: touchManager),
            $ignoreOriginTouches.assign(to: \.ignoreOriginTouches, on: touchManager),
            
            $isExclusiveAccessEnabled.sink { [weak self] _ in
                self?.syncTouchscreenSeizeState()
            }
        ]
        
        
        
        isScrollingWithOneFingerEnabled = defaults.bool(forKey: "isScrollingWithOneFingerEnabled")
        isSecondaryClickEnabled = defaults.bool(forKey: "isSecondaryClickEnabled")
        isMagnificationEnabled = defaults.bool(forKey: "isMagnificationEnabled")
        isClickWindowToFrontEnabled = defaults.bool(forKey: "isClickWindowToFrontEnabled")
        isClickOnLiftEnabled = defaults.bool(forKey: "isClickOnLiftEnabled")
        areAdditionalDigitizerRotationSettingsVisible = defaults.bool(forKey: "areAdditionalDigitizerRotationSettingsVisible")
    }
    
    
    func savePreferences() {
        let defaults = UserDefaults.standard
        
        defaults.set(holdDuration, forKey: "holdDuration")
        defaults.set(doubleClickDistance, forKey: "doubleClickDistance")
        defaults.set(stationaryThreshold, forKey: "stationaryThreshold")
        defaults.set(edgeDeadZone, forKey: "edgeDeadZone")
        defaults.set(errorResistance, forKey: "errorResistance")
        defaults.set(ignoreOriginTouches, forKey: "ignoreOriginTouches")
        defaults.set(isExclusiveAccessEnabled, forKey: "isExclusiveAccessEnabled")

        defaults.set(isScrollingWithOneFingerEnabled, forKey: "isScrollingWithOneFingerEnabled")
        defaults.set(isSecondaryClickEnabled, forKey: "isSecondaryClickEnabled")
        defaults.set(isMagnificationEnabled, forKey: "isMagnificationEnabled")
        defaults.set(isClickWindowToFrontEnabled, forKey: "isClickWindowToFrontEnabled")
        defaults.set(isClickOnLiftEnabled, forKey: "isClickOnLiftEnabled")
        defaults.set(areAdditionalDigitizerRotationSettingsVisible, forKey: "areAdditionalDigitizerRotationSettingsVisible")
        saveNativeTouchPreferences()
    }

    func saveNativeTouchPreferences() {
        let defaults = UserDefaults.standard
        let trimmedUser = nativeTouchUsername.trimmingCharacters(in: .whitespacesAndNewlines)
        defaults.set(isNativeTouchEnabled, forKey: "isNativeTouchEnabled")
        defaults.set(trimmedUser, forKey: "nativeTouchUsername")

        if !trimmedUser.isEmpty && !nativeTouchPassword.isEmpty {
            if nativeTouchKeychain.savePassword(nativeTouchPassword, forAccount: trimmedUser) {
                defaults.removeObject(forKey: "nativeTouchPasswordFallback")
            } else {
                defaults.set(nativeTouchPassword, forKey: "nativeTouchPasswordFallback")
            }
        } else if !trimmedUser.isEmpty {
            nativeTouchKeychain.deletePassword(forAccount: trimmedUser)
            defaults.removeObject(forKey: "nativeTouchPasswordFallback")
        }
    }

    func syncTouchscreenSeizeState() {
        let shouldSeize = isExclusiveAccessEnabled || isNativeTouchActive
        let wasReopening = isReopeningHIDManager
        isReopeningHIDManager = true
        defer { isReopeningHIDManager = wasReopening }
        touchManager.setTouchscreensSeized(shouldSeize)
    }

}

// MARK: - Native VNC Touch Lifecycle (macOS 27.3+ 0x26)
extension TouchUp {

    func openScreenSharingSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.Sharing-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }

    @MainActor
    func verifyAndEnableNativeTouch(username: String, password: String) async {
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        nativeTouchReconnectWorkItem?.cancel()
        nativeTouchReconnectWorkItem = nil
        nativeTouchReconnectAttempt = 0
        lastNativeTouchErrorRetryable = true
        nativeTouchProbeGeneration &+= 1
        let myProbeGen = nativeTouchProbeGeneration
        isProbingNativeTouch = true
        defer {
            if nativeTouchProbeGeneration == myProbeGen {
                isProbingNativeTouch = false
            }
        }

        nativeTouchUsername = trimmedUser
        nativeTouchPassword = password
        saveNativeTouchPreferences()

        let client = ensureNativeTouchClient()
        let result = await client.connect(username: trimmedUser, password: password)
        guard nativeTouchProbeGeneration == myProbeGen else { return }
        switch result {
        case .success:
            touchManager.cancelCurrentGestures()
            nativeTouchReconnectAttempt = 0
            lastNativeTouchErrorRetryable = true
            isNativeTouchEnabled = true
            saveNativeTouchPreferences()
            syncTouchscreenSeizeState()
        case .failure(let err):
            lastNativeTouchErrorRetryable = err.isRetryable
            isNativeTouchEnabled = false
            saveNativeTouchPreferences()
            syncTouchscreenSeizeState()
        }
    }

    func disableNativeTouch() {
        nativeTouchProbeGeneration &+= 1
        isProbingNativeTouch = false
        nativeTouchReconnectAttempt = 0
        lastNativeTouchErrorRetryable = true
        nativeTouchReconnectWorkItem?.cancel()
        nativeTouchReconnectWorkItem = nil
        releaseAllNativeTouchContacts()
        nativeTouchClient?.disconnect()
        nativeTouchState = .disabled
        if isNativeTouchEnabled {
            isNativeTouchEnabled = false
            saveNativeTouchPreferences()
        }
        syncTouchscreenSeizeState()
    }

    private func isDisplayOnlineAndAwake(_ displayID: UInt32, onlineIDs: Set<UInt32>) -> Bool {
        displayID != 0
            && onlineIDs.contains(displayID)
            && CGDisplayIsOnline(displayID) != 0
            && CGDisplayIsAsleep(displayID) == 0
    }

    private var hasOnlineMappedPhysicalTouchDisplay: Bool {
        guard !connectedDigitizers.isEmpty else { return false }
        let onlineIDs = Set(NSScreen.screens.compactMap { screen -> UInt32? in
            (screen.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber)?.uint32Value
        })
        for digitizer in connectedDigitizers {
            guard let screen = resolvedMapping(forLocationID: digitizer.locationID).screen else { continue }
            if isDisplayOnlineAndAwake(UInt32(screen.id), onlineIDs: onlineIDs) {
                return true
            }
        }
        return false
    }

    func reconcileNativeTouchWithPhysicalDisplays() {
        guard isNativeTouchEnabled else { return }
        if !hasOnlineMappedPhysicalTouchDisplay {
            nativeTouchReconnectWorkItem?.cancel()
            nativeTouchReconnectWorkItem = nil
            releaseAllNativeTouchContacts()
            nativeTouchClient?.disconnect()
        } else if !isSessionSuspendedForScreenState,
                  !nativeTouchState.isReady,
                  !isProbingNativeTouch,
                  lastNativeTouchErrorRetryable {
            scheduleNativeTouchReconnect(delay: 2.0)
        }
    }

    private func nextReconnectBackoffDelay() -> TimeInterval {
        let exponent = min(nativeTouchReconnectAttempt, 3)
        let delay = 5.0 * Double(1 << exponent) // 5s -> 10s -> 20s -> 30s (capped)
        return min(delay, 30.0)
    }

    func connectNativeTouchUsingSavedCredentials() {
        let account = nativeTouchUsername.trimmingCharacters(in: .whitespacesAndNewlines)
        let password = nativeTouchPassword
        guard !account.isEmpty, !password.isEmpty else {
            nativeTouchState = .disabled
            return
        }
        guard hasOnlineMappedPhysicalTouchDisplay, !isSessionSuspendedForScreenState else {
            return
        }
        guard !isProbingNativeTouch else { return }

        nativeTouchProbeGeneration &+= 1
        let myProbeGen = nativeTouchProbeGeneration
        isProbingNativeTouch = true
        lastAutoReconnectAttemptTime = ProcessInfo.processInfo.systemUptime

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.nativeTouchProbeGeneration == myProbeGen {
                    self.isProbingNativeTouch = false
                }
            }
            let client = self.ensureNativeTouchClient()
            let result = await client.connect(username: account, password: password)
            guard self.nativeTouchProbeGeneration == myProbeGen else { return }
            switch result {
            case .success:
                self.nativeTouchReconnectAttempt = 0
                self.lastNativeTouchErrorRetryable = true
            case .failure(let err):
                self.lastNativeTouchErrorRetryable = err.isRetryable
                if err.isRetryable,
                   self.isNativeTouchEnabled,
                   !self.isSessionSuspendedForScreenState,
                   self.hasOnlineMappedPhysicalTouchDisplay {
                    let delay = self.nextReconnectBackoffDelay()
                    self.nativeTouchReconnectAttempt += 1
                    self.scheduleNativeTouchReconnect(delay: delay)
                }
            }
        }
    }

    private func ensureNativeTouchClient() -> AppleRFBTouchClient {
        if let existing = nativeTouchClient {
            return existing
        }
        nonisolated(unsafe) weak let weakSelf = self
        let client = AppleRFBTouchClient { newState in
            DispatchQueue.main.async {
                guard let self = weakSelf else { return }
                let wasReady = self.nativeTouchState.isReady
                self.nativeTouchState = newState
                if !wasReady && newState.isReady {
                    self.nativeTouchReconnectAttempt = 0
                    self.lastNativeTouchErrorRetryable = true
                    self.touchManager.cancelCurrentGestures()
                    self.syncTouchscreenSeizeState()
                } else if wasReady && !newState.isReady {
                    self.syncTouchscreenSeizeState()
                }
                if case .error = newState,
                   self.isNativeTouchEnabled,
                   !self.isProbingNativeTouch,
                   self.lastNativeTouchErrorRetryable,
                   self.hasOnlineMappedPhysicalTouchDisplay {
                    let delay = self.nextReconnectBackoffDelay()
                    self.nativeTouchReconnectAttempt += 1
                    self.scheduleNativeTouchReconnect(delay: delay)
                }
            }
        }
        nativeTouchClient = client
        return client
    }

    private func scheduleNativeTouchReconnect(delay: TimeInterval = 5.0) {
        nativeTouchReconnectWorkItem?.cancel()
        guard !isSessionSuspendedForScreenState else { return }
        let item = DispatchWorkItem { [weak self] in
            guard let self,
                  !self.isSessionSuspendedForScreenState,
                  self.isNativeTouchEnabled,
                  !self.nativeTouchState.isReady else { return }
            self.connectNativeTouchUsingSavedCredentials()
        }
        nativeTouchReconnectWorkItem = item
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: item)
    }

    private func installSystemSessionObserversIfNeeded() {
        guard workspaceObservers.isEmpty && distributedScreenObservers.isEmpty else { return }
        let wsCenter = NSWorkspace.shared.notificationCenter
        let suspendNames: [Notification.Name] = [
            NSWorkspace.sessionDidResignActiveNotification,
            NSWorkspace.screensDidSleepNotification,
            NSWorkspace.willSleepNotification
        ]
        for name in suspendNames {
            let obs = wsCenter.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                self?.suspendNativeTouchForSystemEvent()
            }
            workspaceObservers.append(obs)
        }
        let resumeNames: [Notification.Name] = [
            NSWorkspace.sessionDidBecomeActiveNotification,
            NSWorkspace.screensDidWakeNotification,
            NSWorkspace.didWakeNotification
        ]
        for name in resumeNames {
            let obs = wsCenter.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                self?.resumeNativeTouchAfterSystemEvent()
            }
            workspaceObservers.append(obs)
        }

        let dnc = DistributedNotificationCenter.default()
        let lockObs = dnc.addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.suspendNativeTouchForSystemEvent()
        }
        let unlockObs = dnc.addObserver(
            forName: Notification.Name("com.apple.screenIsUnlocked"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.resumeNativeTouchAfterSystemEvent()
        }
        distributedScreenObservers.append(contentsOf: [lockObs, unlockObs])
    }

    private func removeSystemSessionObservers() {
        let wsCenter = NSWorkspace.shared.notificationCenter
        for obs in workspaceObservers {
            wsCenter.removeObserver(obs)
        }
        workspaceObservers.removeAll()

        let dnc = DistributedNotificationCenter.default()
        for obs in distributedScreenObservers {
            dnc.removeObserver(obs)
        }
        distributedScreenObservers.removeAll()
        isSessionSuspendedForScreenState = false
    }

    private func suspendNativeTouchForSystemEvent() {
        isSessionSuspendedForScreenState = true
        nativeTouchReconnectWorkItem?.cancel()
        nativeTouchReconnectWorkItem = nil
        releaseAllNativeTouchContacts()
        nativeTouchClient?.disconnect()
    }

    private func resumeNativeTouchAfterSystemEvent() {
        isSessionSuspendedForScreenState = false
        nativeTouchReconnectAttempt = 0
        guard isNativeTouchEnabled, !nativeTouchState.isReady, lastNativeTouchErrorRetryable else { return }
        scheduleNativeTouchReconnect(delay: 2.5)
    }

    private func releaseAllNativeTouchContacts() {
        nativeTouchWatchdogWorkItem?.cancel()
        nativeTouchWatchdogWorkItem = nil
        for displayID in Array(nativeTouchTrackersByDisplay.keys) {
            if var tracker = nativeTouchTrackersByDisplay[displayID],
               let releaseContacts = tracker.releaseAll() {
                nativeTouchClient?.sendTouchReport(displayID: displayID, contacts: releaseContacts)
                nativeTouchTrackersByDisplay[displayID] = tracker
            }
        }
        nativeTouchTrackersByDisplay.removeAll()
    }

    private func updateNativeTouchWatchdog() {
        nativeTouchWatchdogWorkItem?.cancel()
        nativeTouchWatchdogWorkItem = nil
        let hasAnyActive = nativeTouchTrackersByDisplay.values.contains { $0.hasActiveContacts }
        guard hasAnyActive else { return }
        let item = DispatchWorkItem { [weak self] in
            self?.releaseAllNativeTouchContacts()
        }
        nativeTouchWatchdogWorkItem = item
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5, execute: item)
    }
}


// MARK: - Per-Digitizer Screen Mapping
extension TouchUp {

    private static let digitizerConfigsKey = "digitizerConfigs"

    /// Queries the USB HID digitizer's reported physical dimensions (in millimeters) from its
    /// X/Y descriptor PhysicalMin/PhysicalMax, Unit, and UnitExponent.
    private func hidPhysicalSizeMM(forLocationID locationID: HIDLocationID) -> CGSize? {
        if let cached = hidPhysicalSizeCache[locationID] {
            return cached
        }
        let mgr = IOHIDManagerCreate(kCFAllocatorDefault, IOOptionBits(kIOHIDOptionsTypeNone))
        let match: [String: Any] = [
            kIOHIDDeviceUsagePageKey: kHIDPage_Digitizer,
            kIOHIDDeviceUsageKey: kHIDUsage_Dig_TouchScreen,
            kIOHIDLocationIDKey: NSNumber(value: locationID)
        ]
        IOHIDManagerSetDeviceMatching(mgr, match as CFDictionary)
        guard IOHIDManagerOpen(mgr, IOOptionBits(kIOHIDOptionsTypeNone)) == kIOReturnSuccess else {
            return nil
        }
        defer { IOHIDManagerClose(mgr, IOOptionBits(kIOHIDOptionsTypeNone)) }
        guard let devices = IOHIDManagerCopyDevices(mgr) as? Set<IOHIDDevice> else {
            return nil
        }

        func convertToMM(span: Double, unit: UInt32, rawExponent: UInt32) -> Double? {
            guard span > 0 else { return nil }
            let baseMM: Double
            switch unit & 0xF {
            case 0x1: baseMM = 10.0   // SI Linear: cm -> mm
            case 0x3: baseMM = 25.4   // English Linear: inch -> mm
            default: return nil
            }
            let nibble = Int(rawExponent & 0xF)
            let signedExp = nibble >= 8 ? (nibble - 16) : nibble
            let mm = span * baseMM * pow(10.0, Double(signedExp))
            return (mm > 20 && mm < 5000) ? mm : nil
        }

        for device in devices {
            guard let elements = IOHIDDeviceCopyMatchingElements(device, nil, 0) as? [IOHIDElement] else { continue }
            var widthMM: Double?
            var heightMM: Double?
            for el in elements {
                guard IOHIDElementGetUsagePage(el) == kHIDPage_GenericDesktop else { continue }
                let usage = IOHIDElementGetUsage(el)
                if usage == kHIDUsage_GD_X, widthMM == nil {
                    let span = Double(IOHIDElementGetPhysicalMax(el) - IOHIDElementGetPhysicalMin(el))
                    widthMM = convertToMM(span: span, unit: IOHIDElementGetUnit(el), rawExponent: IOHIDElementGetUnitExponent(el))
                } else if usage == kHIDUsage_GD_Y, heightMM == nil {
                    let span = Double(IOHIDElementGetPhysicalMax(el) - IOHIDElementGetPhysicalMin(el))
                    heightMM = convertToMM(span: span, unit: IOHIDElementGetUnit(el), rawExponent: IOHIDElementGetUnitExponent(el))
                }
                if let w = widthMM, let h = heightMM {
                    let size = CGSize(width: w, height: h)
                    hidPhysicalSizeCache[locationID] = size
                    return size
                }
            }
        }
        return nil
    }

    /// Chooses the best default display for an unmapped touchscreen digitizer:
    /// 1. Prefer external (non-built-in) displays.
    /// 2. If multiple external displays exist, match by HID physical panel dimensions (mm) against EDID `CGDisplayScreenSize`.
    /// 3. Fallback to most recently added external display, then last external display, then any display.
    func defaultScreen(forLocationID locationID: HIDLocationID) -> TUCScreen? {
        let externals = connectedScreens.filter { CGDisplayIsBuiltin(UInt32($0.id)) == 0 }
        if externals.count == 1 {
            return externals[0]
        }
        if externals.count > 1, let hidSize = hidPhysicalSizeMM(forLocationID: locationID) {
            let best = externals.min { a, b in
                func score(_ screen: TUCScreen) -> Double {
                    let s = CGDisplayScreenSize(UInt32(screen.id))
                    guard s.width > 20, s.height > 20 else { return .greatestFiniteMagnitude }
                    let normal = abs(s.width - hidSize.width) / hidSize.width
                        + abs(s.height - hidSize.height) / hidSize.height
                    let rotated = abs(s.width - hidSize.height) / hidSize.height
                        + abs(s.height - hidSize.width) / hidSize.width
                    return min(normal, rotated)
                }
                return score(a) < score(b)
            }
            if let best {
                return best
            }
        }
        if let id = idOfLastAddedScreen,
           let screen = externals.first(where: { $0.id == id }) {
            return screen
        }
        if let external = externals.last {
            return external
        }
        return newestScreen
    }

    /// The screen a freshly connected (or unmatched) digitizer maps to by default:
    /// prefers an external (non-built-in) display since MacBook built-in screens are not touchscreens,
    /// using the most recently added external display first before falling back to any screen.
    var newestScreen: TUCScreen? {
        if let id = idOfLastAddedScreen,
           let screen = connectedScreens.first(where: { $0.id == id && CGDisplayIsBuiltin(UInt32($0.id)) == 0 }) {
            return screen
        }
        if let external = connectedScreens.last(where: { CGDisplayIsBuiltin(UInt32($0.id)) == 0 }) {
            return external
        }
        if let id = idOfLastAddedScreen, let screen = connectedScreens.first(where: { $0.id == id }) {
            return screen
        }
        return connectedScreens.last
    }

    /// Resolves the stored screen identity of a digitizer against the currently connected
    /// screens. Priority: UUID (exact) → display ID (fallback) → most recent screen (implicit).
    func resolvedMapping(forLocationID locationID: HIDLocationID) -> (screen: TUCScreen?, match: ScreenMatch) {
        let config = digitizerConfigs[locationID]

        if let uuid = config?.screenUUID,
           let screen = connectedScreens.first(where: { $0.uuid == uuid }) {
            return (screen, .exact)
        }

        if let id = config?.screenID,
           let screen = connectedScreens.first(where: { $0.id == id }) {
            return (screen, .idFallback)
        }

        if let screen = defaultScreen(forLocationID: locationID) {
            return (screen, .implicit)
        }

        return (nil, .unmapped)
    }

    /// Explicitly assigns a screen to a digitizer (user action) and persists it immediately.
    /// Storing the UUID makes the mapping confirmed, so it survives rearrange/rotate/mirror.
    func assignScreen(_ screen: TUCScreen?, toDigitizer locationID: HIDLocationID) {
        guard var config = digitizerConfigs[locationID] else { return }
        config.screenUUID = screen?.uuid
        config.screenID = screen.map { UInt($0.id) }
        digitizerConfigs[locationID] = config
        persistMapping(forLocationID: locationID)
        reconcileNativeTouchWithPhysicalDisplays()
    }

    /// Sets the additional digitizer rotation (user action) and persists it immediately.
    func setRotation(_ rotation: CGFloat, forDigitizer locationID: HIDLocationID) {
        guard var config = digitizerConfigs[locationID] else { return }
        config.additionalRotation = rotation
        digitizerConfigs[locationID] = config
        persistMapping(forLocationID: locationID)
    }

    /// Freezes the currently resolved screen (id + uuid) and rotation of one digitizer into
    /// persistent storage. Covers both cases: an explicit user edit, and an implicit mapping
    /// that worked fine and should stick (called for all digitizers before the window closes).
    func persistMapping(forLocationID locationID: HIDLocationID) {
        guard var config = digitizerConfigs[locationID] else { return }

        // Promote an as-yet-unconfirmed mapping (no stored UUID) to its currently resolved
        // screen — this is the "implicit mapping was fine, freeze it" case. A config that
        // already carries a UUID is a confirmed preference and is never overwritten here: if
        // its panel is merely absent right now (`.idFallback` / `.unmapped`) the stored UUID
        // must survive and reassert via an exact match once the panel returns.
        if config.screenUUID == nil, let screen = resolvedMapping(forLocationID: locationID).screen {
            config.screenID = UInt(screen.id)
            config.screenUUID = screen.uuid
        }

        digitizerConfigs[locationID] = config
        persistedConfigs[locationID] = config
        saveDigitizerConfigs()
    }

    /// Persists the mapping of every currently connected digitizer. Call before the settings
    /// window closes / on termination so implicit mappings become explicit next launch.
    func persistAllDigitizerMappings() {
        for locationID in digitizerConfigs.keys {
            persistMapping(forLocationID: locationID)
        }
    }

    /// Recomputes `connectionState` from the connected digitizers and their resolvable screens.
    func updateConnectionState() {
        guard !connectedDigitizers.isEmpty else {
            connectionState = .disconnected
            return
        }
        let anyResolved = connectedDigitizers.contains {
            resolvedMapping(forLocationID: $0.locationID).screen != nil
        }
        connectionState = anyResolved ? .connectedPreferred : .uncertain
    }

    func loadDigitizerConfigs() {
        guard let data = UserDefaults.standard.data(forKey: Self.digitizerConfigsKey),
              let decoded = try? JSONDecoder().decode([String: DigitizerConfig].self, from: data)
        else { return }

        // JSON object keys are strings; map them back to numeric location IDs.
        persistedConfigs = Dictionary(uniqueKeysWithValues: decoded.compactMap { key, value in
            HIDLocationID(key).map { ($0, value) }
        })
    }

    private func saveDigitizerConfigs() {
        let encodable = Dictionary(uniqueKeysWithValues: persistedConfigs.map { (String($0.key), $0.value) })
        if let data = try? JSONEncoder().encode(encodable) {
            UserDefaults.standard.set(data, forKey: Self.digitizerConfigsKey)
        }
    }
}



extension TouchUp: TUCTouchDelegate {
    
    func touchesDidChange() {
        self.touches = self.touchManager.touchSet.allObjects as! [TUCTouch]
    }
    
    
    func touchscreen(forLocationID locationID: UInt32) -> TUCScreen? {
        resolvedMapping(forLocationID: locationID).screen
    }

    func digitizerRotation(forLocationID locationID: UInt32) -> CGFloat {
        digitizerConfigs[locationID]?.additionalRotation ?? 0
    }
    
    func action(for gesture: TUCCursorGesture) -> TUCCursorAction {
        switch gesture {
        case .TUCCursorGestureTouchDown:
            return isClickWindowToFrontEnabled ? .moveClickIfNeeded : .move
            
        case .TUCCursorGestureTap:
            return .click
            
        case .TUCCursorGestureLongPress:
            return .click
            
        case .TUCCursorGestureDrag:
            return isClickOnLiftEnabled ? .pointAndClick : (isScrollingWithOneFingerEnabled ? .scroll : .move)
            
        case .TUCCursorGestureHoldAndDrag:
            return .drag
            
        case .TUCCursorGestureTapSecondFinger:
            return isSecondaryClickEnabled ? .secondaryClick : .none
            
        case .TUCCursorGestureTwoFingerDrag:
            return isScrollingWithOneFingerEnabled ? .drag : .scroll
            
        case .TUCCursorGesturePinch:
            return isMagnificationEnabled ? .magnify : .none
            
        default:
            return .none
        }
    }
    
    
    
    func touchscreenDidConnect(withLocationID locationID: UInt32) {
        self.connectedDigitizers.append(Digitizer(locationID: locationID))

        // Restore a previously persisted config for this digitizer, or start a blank one
        // (which resolves implicitly to the most recently added screen).
        if digitizerConfigs[locationID] == nil {
            digitizerConfigs[locationID] = persistedConfigs[locationID] ?? DigitizerConfig()
        }

        updateConnectionState()
        reconcileNativeTouchWithPhysicalDisplays()
    }

    func touchscreenDidDisconnect(withLocationID locationID: UInt32) {
        if let index = self.connectedDigitizers.firstIndex(where: {$0.locationID == locationID}) {
            self.connectedDigitizers.remove(at: index)
        }
        // Drop the live config; the persisted copy in `persistedConfigs` survives for reconnect.
        digitizerConfigs[locationID] = nil

        releaseAllNativeTouchContacts()
        updateConnectionState()
        if !isReopeningHIDManager {
            reconcileNativeTouchWithPhysicalDisplays()
        }
    }

    func touchInputManager(
        _ manager: TUCTouchInputManager,
        shouldConsumeReportForLocationID locationID: UInt32,
        activeTouches: [TUCTouch]
    ) -> Bool {
        guard let screen = resolvedMapping(forLocationID: locationID).screen else {
            return false
        }
        let targetDisplayID = UInt32(screen.id)

        guard isPublishingMouseEventsEnabled else {
            if var tracker = nativeTouchTrackersByDisplay[targetDisplayID], tracker.hasActiveContacts {
                if let releaseContacts = tracker.releaseAll() {
                    nativeTouchClient?.sendTouchReport(displayID: targetDisplayID, contacts: releaseContacts)
                }
                nativeTouchTrackersByDisplay[targetDisplayID] = tracker
                updateNativeTouchWatchdog()
            }
            return false
        }

        // Trigger debounced reconnect on touch if native touch is enabled but disconnected (e.g. after external VNC exits).
        if isNativeTouchEnabled,
           !nativeTouchState.isReady,
           !isProbingNativeTouch,
           lastNativeTouchErrorRetryable,
           hasOnlineMappedPhysicalTouchDisplay {
            let isUnsupported: Bool
            if case .unsupported = nativeTouchState {
                isUnsupported = true
            } else {
                isUnsupported = false
            }
            if !isUnsupported {
                let nowUptime = ProcessInfo.processInfo.systemUptime
                if (nowUptime - lastAutoReconnectAttemptTime) >= 3.0 {
                    isSessionSuspendedForScreenState = false
                    nativeTouchReconnectAttempt = 0
                    connectNativeTouchUsingSavedCredentials()
                }
            }
        }

        let useNativeTouch = isNativeTouchActive && (nativeTouchClient?.hasDisplay(id: targetDisplayID) == true)
        if useNativeTouch {
            // WindowServer already applies CGDisplayRotation(targetDisplayID) to VNC 0x26 UniversalHID
            // touch reports. Undo screen.rotation from touch.location (which TUCTouchInputManager rotated
            // for mouse emulation) so we don't double-rotate, while still honoring any manual additionalRotation.
            let displayRotation = Int((screen.rotation / 90.0).rounded()) * 90
            let normalizedDisplayRotation = ((displayRotation % 360) + 360) % 360
            func unrotateForNativeTouch(_ pt: CGPoint) -> (Double, Double) {
                let x = Double(pt.x)
                let y = Double(pt.y)
                switch normalizedDisplayRotation {
                case 90:
                    return (y, 1.0 - x)
                case 180:
                    return (1.0 - x, 1.0 - y)
                case 270:
                    return (1.0 - y, x)
                default:
                    return (x, y)
                }
            }
            let samples = activeTouches.map { touch in
                let (nx, ny) = unrotateForNativeTouch(touch.location)
                return NativeTouchFrameTracker.Sample(
                    slot: Int(touch.contactID),
                    x: UniversalHIDTouchContact.quantizedCoordinate(nx),
                    y: UniversalHIDTouchContact.quantizedCoordinate(ny)
                )
            }
            var tracker = nativeTouchTrackersByDisplay[targetDisplayID] ?? NativeTouchFrameTracker()
            if let contacts = tracker.buildContacts(activeSamples: samples) {
                nativeTouchClient?.sendTouchReport(displayID: targetDisplayID, contacts: contacts)
            }
            nativeTouchTrackersByDisplay[targetDisplayID] = tracker
            updateNativeTouchWatchdog()
            return true
        }

        if var tracker = nativeTouchTrackersByDisplay[targetDisplayID], tracker.hasActiveContacts {
            if let releaseContacts = tracker.releaseAll() {
                nativeTouchClient?.sendTouchReport(displayID: targetDisplayID, contacts: releaseContacts)
            }
            nativeTouchTrackersByDisplay[targetDisplayID] = tracker
            updateNativeTouchWatchdog()
        }
        return false
    }
    
}


extension TouchUp {
    func uiLabels<T>(for keyPath: KeyPath<TouchUp, T>) -> (title:String, description:String) {
        switch keyPath {
        case \.isPublishingMouseEventsEnabled:
            return("Control Mouse with Touch",
                   "Turns the driver on or off.")
            
        case \.isScrollingWithOneFingerEnabled:
            return("Scroll with one finger",
                   "Scroll by dragging one finger over the touchscreen. If this option is disabled, you will move the cursor instead.")
            
        case \.isSecondaryClickEnabled:
            return("Secondary Click",
                   "While your pointing finger is resting on the screen, tap another finger in proximity to it to generate a secondary click event at the location of the first finger.")
            
        case \.isMagnificationEnabled:
            return("Magnification",
                   "Pinch two fingers to increase or decrease the size of the content. (EXPERIMENTAL)")
            
        case \.isClickWindowToFrontEnabled:
            return("Bring Windows to Front",
                   "When touching a window that is not frontmost, bring it to front first. (EXPERIMENTAL)")
            
        case \.isClickOnLiftEnabled:
            return("Point and click",
                   "Very reduced input set for exhibits: Move cursor by dragging, and click by releasing. Overrides scrolling and dragging functionality.")
            
        case \.holdDuration:
            return("Hold Duration",
                   "How long do you have to hold finger to initiate hold&drag")
            
        case \.doubleClickDistance:
            return("Double Click Zone",
                   "How many mm can two taps be apart from each other to qualify double click")

        case \.stationaryThreshold:
            return("Jitter Tolerance",
                   "Increase, if taps and long presses are not registering reliably; decrease for more responsive dragging.")

        case \.edgeDeadZone:
            return("Edge Dead Zone",
                   "Increase this value, to prevent touches from triggering mouse events at the screen edge.")

        case \.ignoreOriginTouches:
            return("Ignore Origin Touches",
                   "If your touchscreen randomly sends coordinate (0,0) in its datastream, toggle this option to make input more stable.")
            
        case \.errorResistance:
            return("Error Resistance",
                   "If your touchscreen is really unreliable at reporting touches, increase this slider to make inputs more stable at the cost of higher latency in detecting liftoffs.")
            
        case \.isExclusiveAccessEnabled:
            return("Exclusive Access",
                   "This option should mitigate undesired mouse events created on some devices.")
        
        case \.areAdditionalDigitizerRotationSettingsVisible:
            return("Digitizer Rotation",
                   "Adds a rotation control to each touchscreen. Only needed if the digitizer orientation in does not match your screen.")
            
        default:
            return("\(keyPath)", "")
        }
    }
}


enum ConnectionState: Int {
    case uncertain
    case disconnected
    case connectedHotPlug // connected as result from hot plugging within a few seconds
    case connectedPreferred // connected with stored cues matching perfectly
    
    var image: NSImage? {
        let image: NSImage?
        
        switch self {
        case .uncertain:
            image = NSImage(systemSymbolName: "rectangle.dashed", accessibilityDescription: nil)
        case .disconnected:
            image = NSImage(systemSymbolName: "rectangle.badge.xmark", accessibilityDescription: nil)
        default:
            image = NSImage(systemSymbolName: "hand.point.up.left", accessibilityDescription: nil)
        }
        
        image?.isTemplate = true
        
        return image
    }
    
    var isConnected: Bool {
        return self == .connectedPreferred || self == .connectedHotPlug
    }
}


extension TUCScreen: @retroactive Identifiable {}
