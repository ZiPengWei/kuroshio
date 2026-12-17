import AppKit
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    var store: GatewayStore?
    private var isDuplicateInstance = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)

        let myPID = ProcessInfo.processInfo.processIdentifier
        let others = NSRunningApplication.runningApplications(withBundleIdentifier: GatewayStore.bundleID)
            .filter { $0.processIdentifier != myPID && !$0.isTerminated }
        if !others.isEmpty {
            isDuplicateInstance = true
            NSApp.terminate(nil)
            return
        }

        store?.start()
    }

    func applicationWillTerminate(_ notification: Notification) {
        guard !isDuplicateInstance else { return }
        store?.terminateAndWait()
    }
}

@main
struct KuroshioGatewayApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var store: GatewayStore

    init() {
        let s = GatewayStore()
        _store = State(initialValue: s)
        appDelegate.store = s
    }

    var body: some Scene {
        MenuBarExtra("\(store.overview?.brandName ?? store.configuredBrandName) 网关", systemImage: store.menuBarSymbol) {
            MenuBarView(store: store)
        }
        .menuBarExtraStyle(.window)
    }
}
