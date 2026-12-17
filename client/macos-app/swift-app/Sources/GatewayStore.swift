import AppKit
import Foundation
import Observation
import os

enum EngineStatus: Equatable, Sendable {
    case starting
    case running
    case degraded
    case restarting
    case stopped
    case error(String)

    var label: String {
        switch self {
        case .starting: return "启动中"
        case .running: return "运行中"
        case .degraded: return "降级"
        case .restarting: return "重启中"
        case .stopped: return "已停止"
        case .error: return "异常"
        }
    }
}

enum GatewayAction: String, Sendable {
    case flush = "flush"
    case syncIsp = "sync-isp"
    case fixZeroTun = "fix-zero-tun"

    func endpointURL(port: Int) -> URL {
        URL(string: "http://127.0.0.1:\(port)/__kuroshio_gateway/action/\(rawValue)")!
    }
}

struct ToastBanner: Equatable, Sendable {
    let text: String
    let isError: Bool
}

@MainActor
@Observable
final class GatewayStore {
    static let bundleID = "io.kuroshio.gateway"
    private static let legacyLabels = [
        "io.kuroshio.smart-proxy",
        "io.kuroshio.ai-accel",
        "io.kuroshio.net-guard",
    ]

    private let logger = Logger(subsystem: GatewayStore.bundleID, category: "gateway")
    private let session: URLSession

    var configuredBrandName: String = "Kuroshio"
    var smartPort: Int = 7898
    var accelPort: Int = 7899
    var status: EngineStatus = .stopped
    var overview: GatewayOverview?
    var busyAction: GatewayAction?
    var toast: ToastBanner?
    var launchAtLogin: Bool = LoginItemManager.isEnabled()
    var lastError: String?

    @ObservationIgnored private var engineProcess: Process?
    @ObservationIgnored private var pollTask: Task<Void, Never>?
    @ObservationIgnored private var restartTask: Task<Void, Never>?
    @ObservationIgnored private var toastTask: Task<Void, Never>?
    @ObservationIgnored private var isPopoverVisible = false
    @ObservationIgnored private var isQuitting = false
    @ObservationIgnored private var isRestarting = false
    @ObservationIgnored private var lastSpawnAt: Date = .distantPast
    @ObservationIgnored private var rapidCrashCount = 0

    init() {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.timeoutIntervalForRequest = 3.0
        cfg.timeoutIntervalForResource = 5.0
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.waitsForConnectivity = false
        self.session = URLSession(configuration: cfg)
        reloadLocalConfig()
    }

    private var overviewURL: URL {
        URL(string: "http://127.0.0.1:\(smartPort)/__kuroshio_gateway/overview")!
    }

    private func reloadLocalConfig() {
        let envPath = ProcessInfo.processInfo.environment["KUROSHIO_CLIENT_CONFIG"]
        let configURL: URL
        if let envPath, !envPath.isEmpty {
            let expanded = (envPath as NSString).expandingTildeInPath
            configURL = URL(fileURLWithPath: expanded)
        } else {
            configURL = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent(".config/kuroshio-client/config.json")
        }
        guard let data = try? Data(contentsOf: configURL),
              let parsed = try? JSONDecoder().decode(ClientConfigSnippet.self, from: data)
        else {
            return
        }
        if let brand = parsed.brandName?.trimmingCharacters(in: .whitespacesAndNewlines), !brand.isEmpty {
            configuredBrandName = brand
        }
        if let sp = parsed.smartProxyPort, (1024...65535).contains(sp) {
            smartPort = sp
        }
        if let ap = parsed.aiAccelPort, (1024...65535).contains(ap) {
            accelPort = ap
        }
    }

    var menuBarSymbol: String {
        if let ov = overview, ov.mihomo.online && ov.mihomo.tunEnable {
            return "exclamationmark.triangle.fill"
        }
        switch status {
        case .running:
            return "bolt.shield.fill"
        case .starting, .restarting:
            return "bolt.shield"
        case .degraded, .error:
            return "exclamationmark.shield.fill"
        case .stopped:
            return "shield.slash"
        }
    }

    func start() {
        guard !isQuitting else { return }
        reloadLocalConfig()
        launchAtLogin = LoginItemManager.isEnabled()
        cleanupLegacyLaunchAgents()
        cleanupStaleGatewayd()
        spawnEngine()
    }

    private func engineBinaryURL() -> URL? {
        guard let execURL = Bundle.main.executableURL else { return nil }
        let candidate = execURL.deletingLastPathComponent().appendingPathComponent("kuroshio-gatewayd")
        if FileManager.default.isExecutableFile(atPath: candidate.path) {
            return candidate
        }
        return nil
    }

    private func cleanupLegacyLaunchAgents() {
        let fm = FileManager.default
        let uid = getuid()
        let launchDir = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents")
        for label in Self.legacyLabels {
            let plist = launchDir.appendingPathComponent("\(label).plist")
            if fm.fileExists(atPath: plist.path) {
                runTool("/bin/launchctl", args: ["bootout", "gui/\(uid)", plist.path])
                try? fm.removeItem(at: plist)
                logger.info("Removed legacy LaunchAgent \(label, privacy: .public)")
            }
        }
    }

    private func cleanupStaleGatewayd() {
        let pidURL = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".local/state/kuroshio-gateway/gatewayd.pid")
        guard let raw = try? String(contentsOf: pidURL, encoding: .utf8),
              let pid = Int32(raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              pid > 1,
              pid != ProcessInfo.processInfo.processIdentifier
        else { return }

        let cmd = captureTool("/bin/ps", args: ["-o", "command=", "-p", "\(pid)"])?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let isGatewayd = cmd.contains("/Contents/MacOS/kuroshio-gatewayd")
            || cmd == "kuroshio-gatewayd"
            || cmd.hasPrefix("kuroshio-gatewayd ")
        guard isGatewayd else {
            try? FileManager.default.removeItem(at: pidURL)
            return
        }

        logger.warning("Stopping stale kuroshio-gatewayd pid=\(pid)")
        kill(pid, SIGTERM)
        let deadline = Date().addingTimeInterval(1.5)
        while Date() < deadline {
            if kill(pid, 0) != 0 && errno == ESRCH {
                break
            }
            Thread.sleep(forTimeInterval: 0.05)
        }
        if kill(pid, 0) == 0 {
            kill(pid, SIGKILL)
        }
    }

    private func spawnEngine() {
        guard !isQuitting else { return }
        guard let binURL = engineBinaryURL() else {
            let msg = "缺少内置引擎 kuroshio-gatewayd"
            status = .error(msg)
            lastError = msg
            return
        }

        status = isRestarting ? .restarting : .starting
        lastError = nil
        lastSpawnAt = Date()

        let proc = Process()
        proc.executableURL = binURL
        proc.arguments = [
            "--parent-pid", "\(ProcessInfo.processInfo.processIdentifier)",
            "--auto-gzip",
        ]
        var env = ProcessInfo.processInfo.environment
        env["HOME"] = FileManager.default.homeDirectoryForCurrentUser.path
        proc.environment = env
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice

        proc.terminationHandler = { [weak self] finished in
            let code = finished.terminationStatus
            let reason = finished.terminationReason
            Task { @MainActor [weak self] in
                self?.handleEngineExit(code: code, reason: reason)
            }
        }

        do {
            try proc.run()
            engineProcess = proc
            logger.info("Launched kuroshio-gatewayd pid=\(proc.processIdentifier)")
            Task { @MainActor [weak self] in
                await self?.waitUntilReady()
            }
        } catch {
            let msg = "启动引擎失败：\(error.localizedDescription)"
            status = .error(msg)
            lastError = msg
            logger.error("Failed to launch engine: \(error.localizedDescription, privacy: .public)")
        }
    }

    private func waitUntilReady() async {
        for _ in 0..<14 {
            guard !isQuitting else { return }
            if await refreshOverview() {
                rapidCrashCount = 0
                return
            }
            try? await Task.sleep(for: .milliseconds(250))
        }
    }

    private func handleEngineExit(code: Int32, reason: Process.TerminationReason) {
        engineProcess = nil
        if isQuitting {
            status = .stopped
            return
        }
        if isRestarting {
            return
        }

        logger.error("kuroshio-gatewayd exited unexpectedly (code=\(code), reason=\(reason.rawValue))")
        if Date().timeIntervalSince(lastSpawnAt) < 10.0 {
            rapidCrashCount += 1
        } else {
            rapidCrashCount = 1
        }
        let delaySec = min(10.0, 1.5 * pow(1.6, Double(max(0, rapidCrashCount - 1))))
        status = .error("引擎已退出 (\(code))，\(String(format: "%.1f", delaySec))s 后重启")
        lastError = "引擎异常退出 (code=\(code))"

        restartTask?.cancel()
        restartTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(Int(delaySec * 1000)))
            guard let self, !self.isQuitting, !self.isRestarting else { return }
            self.spawnEngine()
        }
    }

    func restartEngine() {
        guard !isQuitting else { return }
        reloadLocalConfig()
        isRestarting = true
        status = .restarting
        restartTask?.cancel()

        if let proc = engineProcess {
            engineProcess = nil
            Task { @MainActor [weak self] in
                if proc.isRunning {
                    proc.terminate()
                    let deadline = Date().addingTimeInterval(2.5)
                    while proc.isRunning && Date() < deadline {
                        try? await Task.sleep(for: .milliseconds(30))
                    }
                    if proc.isRunning {
                        kill(proc.processIdentifier, SIGKILL)
                    }
                }
                guard let self else { return }
                self.isRestarting = false
                self.spawnEngine()
                self.showToast("已重启网关引擎")
            }
        } else {
            isRestarting = false
            spawnEngine()
            showToast("已启动网关引擎")
        }
    }

    func terminateAndWait() {
        isQuitting = true
        pollTask?.cancel()
        pollTask = nil
        restartTask?.cancel()
        restartTask = nil
        toastTask?.cancel()
        toastTask = nil

        guard let proc = engineProcess else {
            status = .stopped
            return
        }
        engineProcess = nil
        if proc.isRunning {
            logger.info("Sending SIGTERM to kuroshio-gatewayd pid=\(proc.processIdentifier)")
            proc.terminate()
            let deadline = Date().addingTimeInterval(2.5)
            while proc.isRunning && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.025)
            }
            if proc.isRunning {
                logger.warning("kuroshio-gatewayd did not exit in 2.5s; sending SIGKILL")
                kill(proc.processIdentifier, SIGKILL)
            }
        }
        status = .stopped
    }

    func setPopoverVisible(_ visible: Bool) {
        isPopoverVisible = visible
        launchAtLogin = LoginItemManager.isEnabled()
        pollTask?.cancel()
        pollTask = nil
        guard visible else { return }

        pollTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                guard let self, self.isPopoverVisible else { break }
                _ = await self.refreshOverview()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    @discardableResult
    func refreshOverview() async -> Bool {
        var req = URLRequest(url: overviewURL)
        req.httpMethod = "GET"
        req.timeoutInterval = 2.5
        do {
            let (data, resp) = try await session.data(for: req)
            guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
                return false
            }
            let decoded = try JSONDecoder().decode(GatewayOverview.self, from: data)
            overview = decoded
            lastError = nil
            if !isRestarting && !isQuitting {
                let spState = decoded.smartProxy.upstreamState
                if spState == "healthy" && !(decoded.mihomo.online && decoded.mihomo.tunEnable) {
                    status = .running
                } else {
                    status = .degraded
                }
            }
            return true
        } catch {
            if engineProcess == nil && !isRestarting && !isQuitting {
                status = .stopped
            }
            return false
        }
    }

    func triggerAction(_ action: GatewayAction) {
        guard busyAction == nil else { return }
        busyAction = action
        let targetURL = action.endpointURL(port: smartPort)
        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.busyAction = nil }
            var req = URLRequest(url: targetURL)
            req.httpMethod = "POST"
            req.timeoutInterval = 12.0
            do {
                let (data, resp) = try await self.session.data(for: req)
                guard let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                    self.showToast("操作失败，请检查网关状态", isError: true)
                    return
                }
                if let parsed = try? JSONDecoder().decode(GatewayActionResponse.self, from: data) {
                    self.showToast(parsed.message ?? "操作已完成", isError: !parsed.ok)
                } else {
                    self.showToast("操作已完成")
                }
                _ = await self.refreshOverview()
            } catch {
                self.showToast("请求超时或引擎未就绪", isError: true)
            }
        }
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        do {
            try LoginItemManager.setEnabled(enabled)
            launchAtLogin = LoginItemManager.isEnabled()
            showToast(launchAtLogin ? "已开启登录自动启动" : "已关闭登录自动启动")
        } catch {
            launchAtLogin = LoginItemManager.isEnabled()
            showToast("设置开机启动失败：\(error.localizedDescription)", isError: true)
        }
    }

    func openConsole() {
        guard let raw = overview?.consoleUrl.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty,
              let url = URL(string: raw)
        else {
            showToast("未配置运维管制台地址", isError: true)
            return
        }
        NSWorkspace.shared.open(url)
    }

    func revealLogFile() {
        let logURL = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".local/state/kuroshio-gateway/gateway.log")
        if FileManager.default.fileExists(atPath: logURL.path) {
            NSWorkspace.shared.activateFileViewerSelecting([logURL])
        } else {
            NSWorkspace.shared.open(logURL.deletingLastPathComponent())
        }
    }

    func copyRecentLogs() {
        guard let logs = overview?.recentLogs, !logs.isEmpty else {
            showToast("暂无可复制的日志")
            return
        }
        let text = logs.map { "\($0.ts) [\($0.level)] [\($0.module)] \($0.message)" }.joined(separator: "\n")
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        showToast("已复制最近 \(logs.count) 条脱敏日志")
    }

    func quitApp() {
        NSApp.terminate(nil)
    }

    func showToast(_ text: String, isError: Bool = false) {
        toast = ToastBanner(text: text, isError: isError)
        toastTask?.cancel()
        toastTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(3.5))
            if !Task.isCancelled {
                self?.toast = nil
            }
        }
    }

    private func runTool(_ path: String, args: [String]) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        try? p.run()
        p.waitUntilExit()
    }

    private func captureTool(_ path: String, args: [String]) -> String? {
        let p = Process()
        let pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        p.waitUntilExit()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        return String(data: data, encoding: .utf8)
    }
}
