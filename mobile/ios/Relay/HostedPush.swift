// SPDX-License-Identifier: GPL-3.0-only
import SwiftUI
import FirebaseCore
import FirebaseMessaging
import UserNotifications

// Only compiled into the hosted distribution. Never submit an FCM token to a QR relay.
@MainActor
final class HostedPush: NSObject, UIApplicationDelegate, ObservableObject,
                        MessagingDelegate, UNUserNotificationCenterDelegate {
    @Published private(set) var enabled = UserDefaults.standard.bool(forKey:"hostedAlerts")
    @Published private(set) var status = ""
    @Published private(set) var wake = 0
    @Published private(set) var revision = 0
    private var apnsReady = false
    private var registering = false
    private var registeredAt = Date.distantPast
    private var token: String?
    private let center = UNUserNotificationCenter.current()

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey:Any]? = nil) -> Bool {
        center.delegate = self
        return true
    }

    static func hosted(_ p: Pin) -> Bool {
        p.grant == "workspace" && p.origin == Transport.cloud
    }

    func change(_ value: Bool) {
        enabled = value
        UserDefaults.standard.set(value,forKey:"hostedAlerts")
        if !value {
            token = nil
            center.removeAllDeliveredNotifications()
        }
        status = value ? "Connecting…" : "Turning off alerts…"
        revision += 1
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken data: Data) {
        registering = false
        guard FirebaseApp.app() != nil else { return }
        Messaging.messaging().apnsToken = data
        apnsReady = true
        token = nil
        revision += 1
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        registering = false
        status = "Could not register with Apple. Retrying while open."
    }

    nonisolated func messaging(_ messaging: Messaging, didReceiveRegistrationToken value: String?) {
        Task { @MainActor in
            guard enabled, apnsReady, value != token else { return }
            token = value
            revision += 1
        }
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter,
        willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        await refresh()
        return []
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse) async {
        await refresh()
    }

    private func refresh() { wake += 1 }

    private func send(_ pin:Pin, _ value:String) async throws {
        let key = "push." + pin.id
        let prefs = UserDefaults.standard
        let last = prefs.double(forKey:key)
        if value.isEmpty && last == 0 { return }
        if !value.isEmpty && prefs.string(forKey:key+".hash") == value.digest &&
            (0..<43200).contains(Date().timeIntervalSince1970-last) { return }
        // Keep the unsubscribe obligation even if the server response gets lost.
        if !value.isEmpty { prefs.set(-1.0,forKey:key) }
        let packet = try Vault.load(pin).packet("push",["fcm":value])
        _ = try await Transport.post(pin,packet)
        prefs.set(value.isEmpty ? 0 : Date().timeIntervalSince1970,forKey:key)
        prefs.set(value.isEmpty ? nil : value.digest,forKey:key+".hash")
    }

    func remove(_ pin:Pin) async throws {
        if Self.hosted(pin) { try await send(pin,"") }
    }

    func sync(_ pins:[Pin]) async {
        let roots = pins.filter(Self.hosted)
        guard !roots.isEmpty else {
            if enabled { change(false) }
            status = ""
            return
        }
        while !Task.isCancelled {
            var retry = false
            do {
                var settings = await center.notificationSettings()
                if enabled && settings.authorizationStatus == .notDetermined {
                    _ = try await center.requestAuthorization(options:[.alert,.sound])
                    settings = await center.notificationSettings()
                }
                try Task.checkCancellation()
                let allowed = settings.authorizationStatus == .authorized
                var value = ""
                if enabled && allowed {
                    if FirebaseApp.app() == nil {
                        FirebaseApp.configure()
                        Messaging.messaging().delegate = self
                    }
                    if !apnsReady {
                        if !registering || Date().timeIntervalSince(registeredAt)>30 {
                            registering = true
                            registeredAt = Date()
                            UIApplication.shared.registerForRemoteNotifications()
                        }
                        try await Task.sleep(for:.seconds(10))
                        continue
                    }
                    if token == nil { token = try await Messaging.messaging().token() }
                    guard let current = token, !current.isEmpty else { throw RelayError.offline }
                    value = current
                }
                for root in roots {
                    try Task.checkCancellation()
                    do { try await send(root,value) } catch { retry = true }
                }
                try Task.checkCancellation()
                if retry { throw RelayError.offline }
                if !enabled { status = "" }
                else if !allowed { status = "Allow notifications in Settings." }
                else if settings.timeSensitiveSetting != .enabled {
                    status = "Alerts enabled. You can enable Time Sensitive Notifications in Settings."
                } else { status = "Time Sensitive notifications enabled." }
            } catch {
                if Task.isCancelled { return }
                retry = true
                status = "Could not update notifications. Retrying while open."
            }
            try? await Task.sleep(for:.seconds(retry ? 15 : 60))
        }
    }
}

struct HostedAlerts: View {
    @ObservedObject var push: HostedPush
    var body: some View {
        VStack(alignment:.leading,spacing:6) {
            Toggle("Request notifications",isOn:Binding(get:{push.enabled},set:push.change))
            Text(push.status.isEmpty ? "Use Firebase for time-sensitive alerts from Jadaptive workspaces. Request details stay private." : push.status)
                .font(.caption).foregroundStyle(.secondary)
            if push.enabled, let url = URL(string:UIApplication.openNotificationSettingsURLString) {
                Link("Notification settings",destination:url).font(.caption)
            }
        }
    }
}
