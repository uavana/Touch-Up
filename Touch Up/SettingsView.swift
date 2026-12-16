//
//  SettingsView.swift
//  Touch Up
//
//  Created by Sebastian Hueber on 03.02.23.
//

import AppKit
import SwiftUI
import TouchUpCore
#if canImport(TouchUpNativeTouch)
import TouchUpNativeTouch
#endif

struct SettingsView: View {
    
    @ObservedObject var model: TouchUp
    
    var inputMonitoringBanner: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "hand.raised.fill")
                    .foregroundColor(.orange)
                    .font(.title3)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Input Monitoring Permission Required")
                        .font(.headline)
                    Text("Touch Up needs Input Monitoring permission to read USB HID touchscreens (required for both Native Touch and Mouse Emulation). After enabling Touch Up in System Settings, quit and reopen if the touchscreen does not appear.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            HStack {
                Button("Re-check") {
                    model.checkInputMonitoringAccessGranted()
                }
                Spacer()
                Button {
                    model.grantInputMonitoringAccess()
                } label: {
                    Text("Grant Input Monitoring")
                }
                .buttonStyle(BorderedProminentButtonStyle())
            }
        }
    }

    var welcomeBanner: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Welcome to Touch Up 🐑")
                .font(.largeTitle)
            Text("Touch Up converts USB HID data from any Windows certified touchscreen into macOS input.")
                .fixedSize(horizontal: false, vertical: true)
            Text("Supports native multi-touch on macOS 27.3+ (via local Screen Sharing, no Accessibility permission needed) as well as automatic mouse gesture emulation.")
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    var accessibilityBanner: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "figure.walk.circle.fill")
                    .foregroundColor(.accentColor)
                    .font(.title3)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Accessibility Permission (Mouse Emulation Only)")
                        .font(.headline)
                    Text("Injecting mouse events requires Accessibility permission. Not required when using Native Touch (macOS 27.3+) above.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            HStack {
                Spacer()
                Button {
                    model.grantAccessibilityAccess()
                } label: {
                    Text("Grant Accessibility Access")
                }
                .buttonStyle(BorderedProminentButtonStyle())
            }
        }
    }
    
    var top: some View {
        Toggle(model.uiLabels(for: \.isPublishingMouseEventsEnabled).title, isOn: $model.isPublishingMouseEventsEnabled)
    }

    private var nativeTouchStatusIcon: String {
        switch model.nativeTouchState {
        case .ready:
            return "checkmark.circle.fill"
        case .connecting:
            return "arrow.triangle.2.circlepath.circle.fill"
        case .unsupported:
            return "exclamationmark.triangle.fill"
        case .error:
            return "xmark.octagon.fill"
        case .disabled:
            return "hand.tap"
        }
    }

    private var nativeTouchStatusColor: Color {
        switch model.nativeTouchState {
        case .ready:
            return .green
        case .connecting:
            return .blue
        case .unsupported:
            return .orange
        case .error:
            return .red
        case .disabled:
            return .secondary
        }
    }

    private var nativeTouchStatusTitle: String {
        switch model.nativeTouchState {
        case .ready:
            return "Native Touch Active (VNC 0x26)"
        case .connecting:
            return "Connecting to Local Screen Sharing…"
        case .unsupported:
            return "Unsupported — Using Mouse Emulation"
        case .error:
            return "Disconnected — Using Mouse Emulation"
        case .disabled:
            return "Off — Using Mouse Emulation"
        }
    }

    private var nativeTouchStatusSubtitle: String {
        switch model.nativeTouchState {
        case .ready:
            let names = model.activeNativeTouchDisplayNames
            if names.isEmpty {
                return "Connected to local Screen Sharing. Map a touchscreen to an active display to forward native multi-touch."
            }
            return "Forwarding native multi-touch to: \(names.joined(separator: ", ")). Automatically yields on lock, sleep, or external VNC."
        case .connecting:
            return "Authenticating with 127.0.0.1:5900 (zero-frame mode)…"
        case .unsupported(let reason), .error(let reason):
            return reason
        case .disabled:
            return "Requires macOS 27.3+ with Screen Sharing enabled in System Settings → General → Sharing. Falls back to mouse emulation automatically."
        }
    }

    var nativeTouchSettings: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: nativeTouchStatusIcon)
                    .foregroundColor(nativeTouchStatusColor)
                    .font(.title3)
                VStack(alignment: .leading, spacing: 2) {
                    Text(nativeTouchStatusTitle)
                        .font(.headline)
                    Text(nativeTouchStatusSubtitle)
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Text("Username")
                        .frame(width: 72, alignment: .leading)
                    PlainPasswordField(
                        placeholder: "macOS short username",
                        text: $model.nativeTouchUsername,
                        isRevealed: true
                    )
                    .frame(height: 22)
                    Color.clear
                        .frame(width: 22, height: 22)
                }

                HStack(spacing: 8) {
                    Text("Password")
                        .frame(width: 72, alignment: .leading)
                    PlainPasswordField(
                        placeholder: "macOS login password",
                        text: $model.nativeTouchPassword,
                        isRevealed: model.nativeTouchShowPassword
                    )
                    .frame(height: 22)
                    Button {
                        model.nativeTouchShowPassword.toggle()
                    } label: {
                        Image(systemName: model.nativeTouchShowPassword ? "eye.slash" : "eye")
                            .foregroundColor(.secondary)
                    }
                    .buttonStyle(.borderless)
                    .frame(width: 22, height: 22)
                    .help(model.nativeTouchShowPassword ? "Hide password" : "Show password")
                }
            }

            HStack(spacing: 8) {
                Button {
                    let user = model.nativeTouchUsername
                    let pass = model.nativeTouchPassword
                    Task { @MainActor in
                        await model.verifyAndEnableNativeTouch(username: user, password: pass)
                    }
                } label: {
                    if model.isProbingNativeTouch {
                        HStack(spacing: 6) {
                            ProgressView()
                                .controlSize(.small)
                            Text("Verifying…")
                        }
                    } else {
                        Text(model.isNativeTouchActive ? "Re-verify" : "Verify & Enable")
                    }
                }
                .disabled(
                    model.isProbingNativeTouch
                        || model.nativeTouchUsername.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || model.nativeTouchPassword.isEmpty
                )

                if model.isNativeTouchEnabled || model.nativeTouchState.isReady {
                    Button("Disable") {
                        model.disableNativeTouch()
                    }
                }

                Spacer()

                Button("Sharing Settings") {
                    model.openScreenSharingSettings()
                }
            }
        }
    }

    
    var gestureSettings: some View {
        Group {
            
            let mode_ = Binding {
                model.isClickOnLiftEnabled ? 2 : (model.isScrollingWithOneFingerEnabled ? 0 : 1)
            } set: { value in
                model.isScrollingWithOneFingerEnabled = value == 0
                model.isClickOnLiftEnabled = value == 2
            }
            
            Picker(selection: mode_) {
                Text("Scroll").tag(0)
                Text("Move Cursor").tag(1)
                Text("Point and Click").tag(2)
            } label: {
                SettingsExplanationLabel(labels: ("On Finger Drag", "Specify which action should occur when dragging one finger on the touch screen."))
            }

            
            Toggle(isOn: $model.isSecondaryClickEnabled) {
                SettingsExplanationLabel(labels: model.uiLabels(for: \.isSecondaryClickEnabled))
            }
            
            Toggle(isOn: $model.isMagnificationEnabled) {
                SettingsExplanationLabel(labels: model.uiLabels(for: \.isMagnificationEnabled))
            }
            
            Toggle(isOn: $model.isClickWindowToFrontEnabled) {
                SettingsExplanationLabel(labels: model.uiLabels(for: \.isClickWindowToFrontEnabled))
            }
        }
    }
    
    
    var parameterSettings: some View {
        Group {
            Slider(value: $model.holdDuration, in: 0.0...0.16, step: 0.02){
                SettingsExplanationLabel(labels: model.uiLabels(for: \.holdDuration))
            }
            
            Slider(value: $model.doubleClickDistance, in: 0...8, step: 1) {
                SettingsExplanationLabel(labels: model.uiLabels(for: \.doubleClickDistance))
            }
        }
    }
    
    
    var troubleshootingSettings: some View {
        Group {
            let errorResistance_ = Binding {Double(model.errorResistance)} set: {
                model.errorResistance = NSInteger(Int($0)) }
            
            Slider(value: errorResistance_ , in: 0...10, step: 1) {
                SettingsExplanationLabel(labels: model.uiLabels(for: \.errorResistance))
            }
            
            Slider(value: $model.stationaryThreshold, in: 0...2, step: 0.1) {
                SettingsExplanationLabel(labels: model.uiLabels(for: \.stationaryThreshold))
            }
            
            Slider(value: $model.edgeDeadZone, in: 0...30, step: 5) {
                SettingsExplanationLabel(labels: model.uiLabels(for: \.edgeDeadZone))
            }

            Toggle(isOn: $model.ignoreOriginTouches) {
                SettingsExplanationLabel(labels: model.uiLabels(for: \.ignoreOriginTouches))
            }

            Toggle(isOn: $model.isExclusiveAccessEnabled) {
                SettingsExplanationLabel(labels: model.uiLabels(for: \.isExclusiveAccessEnabled))
            }

            Toggle(isOn: $model.areAdditionalDigitizerRotationSettingsVisible) {
                SettingsExplanationLabel(labels: model.uiLabels(for: \.areAdditionalDigitizerRotationSettingsVisible))
            }
        }
    }
    
    
    var footer: some View {
        HStack {
            Spacer()
            VStack {
                if let versionString = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String {
                    Text("Touch Up v\(versionString)")
                        .font(.title2)
                }

                Text("Made with 🐑 in Aachen")
                    .font(.footnote)
                
                Link(destination: URL(string: "https://github.com/shueber/Touch-Up")!, label: {
                    Label("GitHub", systemImage: "link")
                        .foregroundColor(.accentColor)
                })
            }
            .padding(.vertical)
            Spacer()
        }
        .font(.footnote)
        .foregroundColor(.secondary)
        
    }
    
    var container: some View {
        if #available(macOS 13.0, *) {
            return Form {
                if !model.isInputMonitoringGranted || (model.needsAccessibilityPermission && !model.isAccessibilityAccessGranted) {
                    Section {
                        welcomeBanner
                    }
                }

                if !model.isInputMonitoringGranted {
                    Section {
                        inputMonitoringBanner
                    }
                }

                Section {
                    top
                }

                Section("Native Touch (macOS 27.3+)") {
                    nativeTouchSettings
                }

                if model.needsAccessibilityPermission && !model.isAccessibilityAccessGranted {
                    Section {
                        accessibilityBanner
                    }
                }

                Section("Touchscreens") {
                    DigitizerMappingView(model: self.model)
                }

                Section {
                    gestureSettings
                        .disabled(model.isNativeTouchActive)
                        .opacity(model.isNativeTouchActive ? 0.55 : 1.0)
                } header: {
                    Text("Gestures")
                } footer: {
                    if model.isNativeTouchActive {
                        Text("Mouse gesture emulation is paused while Native Touch is active and resumes automatically if Native Touch disconnects.")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                }
                
                Section("Parameters") {
                    parameterSettings
                        .disabled(model.isNativeTouchActive)
                        .opacity(model.isNativeTouchActive ? 0.55 : 1.0)
                }

                Section {
                    troubleshootingSettings
                } header: {
                    Text("Troubleshooting")
                } footer: {
                    footer
                }



            }
            .formStyle(.grouped)

        } else {
            return List {
                LegacySection {
                    top
                }

                LegacySection(title: "Native Touch (macOS 27.3+)") {
                    nativeTouchSettings
                }

                LegacySection(title: "Touchscreens") {
                    DigitizerMappingView(model: self.model)
                }

                LegacySection(title: "Gestures") {
                    gestureSettings
                        .disabled(model.isNativeTouchActive)
                        .opacity(model.isNativeTouchActive ? 0.55 : 1.0)
                }
                
                LegacySection(title: "Parameters") {
                    parameterSettings
                        .disabled(model.isNativeTouchActive)
                        .opacity(model.isNativeTouchActive ? 0.55 : 1.0)
                }
                
                LegacySection(title: "Troubleshooting") {
                    troubleshootingSettings
                }
                
                footer
                
            }
            .toggleStyle(.switch)
            
        }
    }
    
    
    
    var body: some View {
        container
        .frame(minWidth: 400, maxWidth: .infinity, minHeight: 350,  maxHeight: .infinity)
        
    }
}


struct LegacySection<Content: View>: View {
    var title: String? = nil
    var content: () -> Content
    
    var body: some View {
        VStack(alignment: .leading) {
            if let title = title {
                Text(title)
                    .font(.headline)
                    .padding(.horizontal, 12)
            }
            
            ZStack {
                RoundedRectangle(cornerRadius: 8)
                    .foregroundColor(.secondary.opacity(0.1))
                    .shadow(radius: 1)
                    
                    
                
                VStack(alignment: .leading, spacing: 16, content: content)
                    .padding(12)
            }
            
        }
        .padding(.bottom)
    }
}


struct SettingsExplanationLabel: View {
    
    let labels: (title:String, description:String)
    
    var body: some View {
        VStack(alignment:.leading, spacing: 4) {
            Text(labels.title)
            Text(labels.description)
                .foregroundColor(.secondary)
                .font(.caption)
        }
    }
}

/// Plain-text / secure password input with macOS smart quotes and substitutions disabled
/// so passwords containing quotes, dashes, or symbols are never mangled.
private struct PlainPasswordField: NSViewRepresentable {
    let placeholder: String
    @Binding var text: String
    let isRevealed: Bool

    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    func makeNSView(context: Context) -> NSView {
        let container = NSView()
        let secure = NSSecureTextField()
        let plain = NSTextField()

        for field in [secure, plain] {
            field.placeholderString = placeholder
            field.isBezeled = true
            field.bezelStyle = .roundedBezel
            field.drawsBackground = true
            field.delegate = context.coordinator
            field.usesSingleLineMode = true
            field.lineBreakMode = .byTruncatingTail
            field.translatesAutoresizingMaskIntoConstraints = false
            container.addSubview(field)
            NSLayoutConstraint.activate([
                field.leadingAnchor.constraint(equalTo: container.leadingAnchor),
                field.trailingAnchor.constraint(equalTo: container.trailingAnchor),
                field.topAnchor.constraint(equalTo: container.topAnchor),
                field.bottomAnchor.constraint(equalTo: container.bottomAnchor)
            ])
        }

        context.coordinator.secureField = secure
        context.coordinator.plainField = plain
        updateVisibilityAndText(context: context)
        return container
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        context.coordinator.parent = self
        updateVisibilityAndText(context: context)
    }

    private func updateVisibilityAndText(context: Context) {
        guard let secure = context.coordinator.secureField,
              let plain = context.coordinator.plainField else { return }
        if secure.stringValue != text {
            secure.stringValue = text
        }
        if plain.stringValue != text {
            plain.stringValue = text
        }
        secure.isHidden = isRevealed
        plain.isHidden = !isRevealed
        for field in [secure, plain] {
            if let editor = field.currentEditor() as? NSTextView {
                editor.isAutomaticQuoteSubstitutionEnabled = false
                editor.isAutomaticDashSubstitutionEnabled = false
                editor.isAutomaticTextReplacementEnabled = false
                editor.isAutomaticSpellingCorrectionEnabled = false
            }
        }
    }

    final class Coordinator: NSObject, NSTextFieldDelegate {
        var parent: PlainPasswordField
        weak var secureField: NSSecureTextField?
        weak var plainField: NSTextField?

        init(_ parent: PlainPasswordField) {
            self.parent = parent
        }

        func controlTextDidBeginEditing(_ obj: Notification) {
            if let field = obj.object as? NSTextField,
               let editor = field.currentEditor() as? NSTextView {
                editor.isAutomaticQuoteSubstitutionEnabled = false
                editor.isAutomaticDashSubstitutionEnabled = false
                editor.isAutomaticTextReplacementEnabled = false
                editor.isAutomaticSpellingCorrectionEnabled = false
            }
        }

        func controlTextDidChange(_ obj: Notification) {
            guard let field = obj.object as? NSTextField else { return }
            let newValue = field.stringValue
            if parent.text != newValue {
                parent.text = newValue
            }
        }
    }
}



struct SettingsView_Previews: PreviewProvider {
    static var previews: some View {
        SettingsView(model: TouchUp())
    }
}
