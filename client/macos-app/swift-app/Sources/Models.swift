import Foundation

struct ActiveClusterInfo: Codable, Sendable {
    let mode: String
    let id: String
    let label: String
    let baseDomain: String
    let profileName: String
    let configuredCount: Int
    let isHub: Bool

    enum CodingKeys: String, CodingKey {
        case mode, id, label
        case baseDomain = "base_domain"
        case profileName = "profile_name"
        case configuredCount = "configured_count"
        case isHub = "is_hub"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decode(String.self, forKey: .mode)
        id = try c.decode(String.self, forKey: .id)
        label = try c.decode(String.self, forKey: .label)
        baseDomain = try c.decode(String.self, forKey: .baseDomain)
        profileName = try c.decode(String.self, forKey: .profileName)
        configuredCount = try c.decode(Int.self, forKey: .configuredCount)
        isHub = try c.decodeIfPresent(Bool.self, forKey: .isHub) ?? false
    }
}

struct GatewayOverview: Codable, Sendable {
    let brandName: String
    let consoleUrl: String
    let activeCluster: ActiveClusterInfo?
    let engine: EngineInfo
    let network: NetworkInfo
    let smartProxy: SmartProxyInfo
    let aiAccel: AiAccelInfo
    let netGuard: NetGuardInfo
    let mihomo: MihomoInfo
    let vpsTraffic: VpsTrafficInfo?
    let aiLearner: AiLearnerInfo
    let update: UpdateInfo?
    let recentLogs: [GatewayLogEntry]

    enum CodingKeys: String, CodingKey {
        case engine, network, mihomo, update
        case brandName = "brand_name"
        case consoleUrl = "console_url"
        case activeCluster = "active_cluster"
        case smartProxy = "smart_proxy"
        case aiAccel = "ai_accel"
        case netGuard = "net_guard"
        case vpsTraffic = "vps_traffic"
        case aiLearner = "ai_learner"
        case recentLogs = "recent_logs"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        brandName = try c.decode(String.self, forKey: .brandName)
        consoleUrl = try c.decode(String.self, forKey: .consoleUrl)
        activeCluster = try c.decodeIfPresent(ActiveClusterInfo.self, forKey: .activeCluster)
        engine = try c.decode(EngineInfo.self, forKey: .engine)
        network = try c.decode(NetworkInfo.self, forKey: .network)
        smartProxy = try c.decode(SmartProxyInfo.self, forKey: .smartProxy)
        aiAccel = try c.decode(AiAccelInfo.self, forKey: .aiAccel)
        netGuard = try c.decode(NetGuardInfo.self, forKey: .netGuard)
        mihomo = try c.decode(MihomoInfo.self, forKey: .mihomo)
        vpsTraffic = try c.decodeIfPresent(VpsTrafficInfo.self, forKey: .vpsTraffic)
        aiLearner = try c.decode(AiLearnerInfo.self, forKey: .aiLearner)
        update = try c.decodeIfPresent(UpdateInfo.self, forKey: .update)
        recentLogs = try c.decode([GatewayLogEntry].self, forKey: .recentLogs)
    }
}

struct EngineInfo: Codable, Sendable {
    let pid: Int
    let uptimeSec: Double
    let rssMb: Double
    let version: String
    let autoGzip: Bool

    enum CodingKeys: String, CodingKey {
        case pid, version
        case uptimeSec = "uptime_sec"
        case rssMb = "rss_mb"
        case autoGzip = "auto_gzip"
    }
}

struct NetworkInfo: Codable, Sendable {
    let iface: String
    let service: String
    let serviceName: String
    let ip: String
    let router: String
    let isp: String
    let relayMode: String

    enum CodingKeys: String, CodingKey {
        case iface, service, ip, router, isp
        case serviceName = "service_name"
        case relayMode = "relay_mode"
    }

    var ispDisplayName: String {
        switch isp.lowercased() {
        case "ct": return "电信"
        case "cmcc": return "移动"
        case "cu": return "联通"
        case "default", "": return "未知运营商"
        default: return isp.uppercased()
        }
    }

    var relayModeDisplayName: String {
        switch relayMode.lowercased() {
        case "normal", "ok", "healthy": return "中转满速"
        case "ai-exclusive": return "AI 专用保底"
        case "throttled": return "中转限速"
        case "down": return "中转避让"
        case "solo": return "单机直连"
        case "hub": return "Hub 融合"
        case "", "unknown": return ""
        default: return "中转 \(relayMode)"
        }
    }
}

struct SmartProxyInfo: Codable, Sendable {
    let mode: String
    let listen: String
    let upstream: String?
    let upstreamState: String
    let cooldownRemainingSec: Double
    let uptimeSec: Double
    let stats: SmartProxyStats
    let directCachedHosts: [String]
    let hedgeAddr: String?
    let hedgeOpen: Bool

    enum CodingKeys: String, CodingKey {
        case mode, listen, upstream, stats
        case upstreamState = "upstream_state"
        case cooldownRemainingSec = "cooldown_remaining_sec"
        case uptimeSec = "uptime_sec"
        case directCachedHosts = "direct_cached_hosts"
        case hedgeAddr = "hedge_addr"
        case hedgeOpen = "hedge_open"
    }

    var portSuffix: String {
        GatewayFormatters.portSuffix(listen, fallback: ":7898")
    }

    var upstreamPortSuffix: String? {
        guard let up = upstream, !up.isEmpty else { return nil }
        let suffix = GatewayFormatters.portSuffix(up, fallback: "")
        return suffix.isEmpty ? nil : suffix
    }

    var hedgePortSuffix: String {
        guard let addr = hedgeAddr else { return ":7895" }
        return GatewayFormatters.portSuffix(addr, fallback: ":7895")
    }

    var stateLabel: String {
        switch upstreamState {
        case "healthy": return "正常"
        case "port_closed": return "直连兜底"
        case "proxy_unhealthy": return "熔断降级"
        case "half_open": return "半开探测"
        default: return upstreamState
        }
    }
}

struct SmartProxyStats: Codable, Sendable {
    let proxied: Int
    let hedgedWins: Int
    let directBypass: Int
    let fallbackDirect: Int
    let failed: Int
    let aiProxied: Int
    let aiActive: Int

    enum CodingKeys: String, CodingKey {
        case proxied, failed
        case hedgedWins = "hedged_wins"
        case directBypass = "direct_bypass"
        case fallbackDirect = "fallback_direct"
        case aiProxied = "ai_proxied"
        case aiActive = "ai_active"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        proxied = try c.decode(Int.self, forKey: .proxied)
        hedgedWins = try c.decode(Int.self, forKey: .hedgedWins)
        directBypass = try c.decode(Int.self, forKey: .directBypass)
        fallbackDirect = try c.decode(Int.self, forKey: .fallbackDirect)
        failed = try c.decode(Int.self, forKey: .failed)
        aiProxied = try c.decodeIfPresent(Int.self, forKey: .aiProxied) ?? 0
        aiActive = try c.decodeIfPresent(Int.self, forKey: .aiActive) ?? 0
    }
}

struct AiAccelInfo: Codable, Sendable {
    let ok: Bool
    let listen: String
    let upstreamProxy: String
    let uptimeSec: Double
    let poolIdleConns: Int
    let noGzipHosts: [String]
    let stats: AiAccelStats

    enum CodingKeys: String, CodingKey {
        case ok, listen, stats
        case upstreamProxy = "upstream_proxy"
        case uptimeSec = "uptime_sec"
        case poolIdleConns = "pool_idle_conns"
        case noGzipHosts = "no_gzip_hosts"
    }

    var portSuffix: String {
        GatewayFormatters.portSuffix(listen, fallback: ":7899")
    }
}

struct AiAccelStats: Codable, Sendable {
    let requests: Int
    let reusedConnections: Int
    let newConnections: Int
    let promptCacheNormalized: Int
    let imgSlimmed: Int
    let imgBytesSaved: Int
    let gzipRequests: Int
    let gzipBytesSaved: Int
    let gzipFallbacks: Int
    let sseStreams: Int
    let ssePings: Int
    let errors: Int

    enum CodingKeys: String, CodingKey {
        case requests, errors
        case reusedConnections = "reused_connections"
        case newConnections = "new_connections"
        case promptCacheNormalized = "prompt_cache_normalized"
        case imgSlimmed = "img_slimmed"
        case imgBytesSaved = "img_bytes_saved"
        case gzipRequests = "gzip_requests"
        case gzipBytesSaved = "gzip_bytes_saved"
        case gzipFallbacks = "gzip_fallbacks"
        case sseStreams = "sse_streams"
        case ssePings = "sse_pings"
    }

    var totalBytesSaved: Int {
        gzipBytesSaved + imgBytesSaved
    }
}

struct NetGuardInfo: Codable, Sendable {
    let envExported: Bool
    let geminiInstalled: Bool
    let geminiZeroTunOk: Bool
    let claudeAccelOk: Bool
    let tunDesired: Bool
    let syncInProgress: Bool
    let lastIsp: String
    let lastRelayMode: String
    let lastSlots: [String]
    let lastSyncAt: String

    enum CodingKeys: String, CodingKey {
        case envExported = "env_exported"
        case geminiInstalled = "gemini_installed"
        case geminiZeroTunOk = "gemini_zero_tun_ok"
        case claudeAccelOk = "claude_accel_ok"
        case tunDesired = "tun_desired"
        case syncInProgress = "sync_in_progress"
        case lastIsp = "last_isp"
        case lastRelayMode = "last_relay_mode"
        case lastSlots = "last_slots"
        case lastSyncAt = "last_sync_at"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        envExported = try c.decode(Bool.self, forKey: .envExported)
        geminiInstalled = try c.decode(Bool.self, forKey: .geminiInstalled)
        geminiZeroTunOk = try c.decode(Bool.self, forKey: .geminiZeroTunOk)
        claudeAccelOk = try c.decode(Bool.self, forKey: .claudeAccelOk)
        tunDesired = try c.decodeIfPresent(Bool.self, forKey: .tunDesired) ?? false
        syncInProgress = try c.decode(Bool.self, forKey: .syncInProgress)
        lastIsp = try c.decode(String.self, forKey: .lastIsp)
        lastRelayMode = try c.decode(String.self, forKey: .lastRelayMode)
        lastSlots = try c.decode([String].self, forKey: .lastSlots)
        lastSyncAt = try c.decode(String.self, forKey: .lastSyncAt)
    }
}

struct MihomoInfo: Codable, Sendable {
    let online: Bool
    let clientName: String
    let tunEnable: Bool
    let mixedPort: Int
    let activeConnections: Int
    let aiActiveConnections: Int
    let tunActiveConnections: Int
    let uploadTotal: UInt64
    let downloadTotal: UInt64
    let uploadRateBps: UInt64
    let downloadRateBps: UInt64
    let groups: [MihomoGroup]

    enum CodingKeys: String, CodingKey {
        case online, groups
        case clientName = "client_name"
        case tunEnable = "tun_enable"
        case mixedPort = "mixed_port"
        case activeConnections = "active_connections"
        case aiActiveConnections = "ai_active_connections"
        case tunActiveConnections = "tun_active_connections"
        case uploadTotal = "upload_total"
        case downloadTotal = "download_total"
        case uploadRateBps = "upload_rate_bps"
        case downloadRateBps = "download_rate_bps"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        online = try c.decode(Bool.self, forKey: .online)
        clientName = try c.decodeIfPresent(String.self, forKey: .clientName) ?? ""
        tunEnable = try c.decode(Bool.self, forKey: .tunEnable)
        mixedPort = try c.decode(Int.self, forKey: .mixedPort)
        activeConnections = try c.decode(Int.self, forKey: .activeConnections)
        aiActiveConnections = try c.decodeIfPresent(Int.self, forKey: .aiActiveConnections) ?? 0
        tunActiveConnections = try c.decodeIfPresent(Int.self, forKey: .tunActiveConnections) ?? 0
        uploadTotal = try c.decodeIfPresent(UInt64.self, forKey: .uploadTotal) ?? 0
        downloadTotal = try c.decodeIfPresent(UInt64.self, forKey: .downloadTotal) ?? 0
        uploadRateBps = try c.decodeIfPresent(UInt64.self, forKey: .uploadRateBps) ?? 0
        downloadRateBps = try c.decodeIfPresent(UInt64.self, forKey: .downloadRateBps) ?? 0
        groups = try c.decode([MihomoGroup].self, forKey: .groups)
    }
}

struct VpsTrafficInfo: Codable, Sendable {
    let clusterId: String
    let clusterLabel: String
    let available: Bool
    let loading: Bool
    let reason: String
    let fetchedAt: String
    let nodes: [VpsTrafficNode]

    enum CodingKeys: String, CodingKey {
        case available, loading, reason, nodes
        case clusterId = "cluster_id"
        case clusterLabel = "cluster_label"
        case fetchedAt = "fetched_at"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        clusterId = try c.decodeIfPresent(String.self, forKey: .clusterId) ?? ""
        clusterLabel = try c.decodeIfPresent(String.self, forKey: .clusterLabel) ?? ""
        available = try c.decodeIfPresent(Bool.self, forKey: .available) ?? false
        loading = try c.decodeIfPresent(Bool.self, forKey: .loading) ?? false
        reason = try c.decodeIfPresent(String.self, forKey: .reason) ?? ""
        fetchedAt = try c.decodeIfPresent(String.self, forKey: .fetchedAt) ?? ""
        nodes = try c.decodeIfPresent([VpsTrafficNode].self, forKey: .nodes) ?? []
    }
}

struct VpsTrafficNode: Codable, Sendable, Identifiable {
    let id: String
    let label: String
    let clusterId: String
    let clusterLabel: String
    let mode: String
    let quotaGb: Double
    let accounting: String
    let usedGb: Double
    let dayUsedGb: Double
    let monthUsedGb: Double
    let rxGb: Double
    let txGb: Double
    let pct: Double
    let nextResetCst: String

    var hasFiniteQuota: Bool {
        mode != "unlimited" && quotaGb > 0
    }

    enum CodingKeys: String, CodingKey {
        case id, label, mode, accounting, pct
        case clusterId = "cluster_id"
        case clusterLabel = "cluster_label"
        case quotaGb = "quota_gb"
        case usedGb = "used_gb"
        case dayUsedGb = "day_used_gb"
        case monthUsedGb = "month_used_gb"
        case rxGb = "rx_gb"
        case txGb = "tx_gb"
        case nextResetCst = "next_reset_cst"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        label = try c.decodeIfPresent(String.self, forKey: .label) ?? id
        clusterId = try c.decodeIfPresent(String.self, forKey: .clusterId) ?? ""
        clusterLabel = try c.decodeIfPresent(String.self, forKey: .clusterLabel) ?? ""
        mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? "unlimited"
        quotaGb = try c.decodeIfPresent(Double.self, forKey: .quotaGb) ?? 0
        accounting = try c.decodeIfPresent(String.self, forKey: .accounting) ?? "both"
        usedGb = try c.decodeIfPresent(Double.self, forKey: .usedGb) ?? 0
        dayUsedGb = try c.decodeIfPresent(Double.self, forKey: .dayUsedGb) ?? 0
        monthUsedGb = try c.decodeIfPresent(Double.self, forKey: .monthUsedGb) ?? 0
        rxGb = try c.decodeIfPresent(Double.self, forKey: .rxGb) ?? 0
        txGb = try c.decodeIfPresent(Double.self, forKey: .txGb) ?? 0
        pct = try c.decodeIfPresent(Double.self, forKey: .pct) ?? 0
        nextResetCst = try c.decodeIfPresent(String.self, forKey: .nextResetCst) ?? ""
    }
}

struct MihomoGroup: Codable, Sendable, Identifiable {
    let name: String
    let now: String
    let leaf: String
    let delayMs: Int?

    var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name, now, leaf
        case delayMs = "delay_ms"
    }

    var shortName: String {
        switch name {
        case "🤖 AI 服务": return "AI 服务"
        case "⚡ 自动最优": return "自动最优"
        case "📺 视频与大流量分流": return "视频大流量"
        case "📈 量化行情高速容灾": return "量化行情"
        default: return name
        }
    }

    var displayNode: String {
        leaf.isEmpty ? (now.isEmpty ? "—" : now) : leaf
    }
}

struct AiLearnerInfo: Codable, Sendable {
    let configured: Bool
    let profileActive: Bool
    let knownCount: Int
    let inFlightCount: Int
    let lastUpdatedAt: String

    enum CodingKeys: String, CodingKey {
        case configured
        case profileActive = "profile_active"
        case knownCount = "known_count"
        case inFlightCount = "in_flight_count"
        case lastUpdatedAt = "last_updated_at"
    }
}

struct GatewayLogEntry: Codable, Sendable, Identifiable {
    let ts: String
    let level: String
    let module: String
    let message: String

    var id: String { "\(ts)-\(module)-\(message.hashValue)" }
}

struct UpdateInfo: Codable, Sendable, Equatable {
    let currentVersion: String
    let latestVersion: String
    let hasUpdate: Bool
    let state: String
    let message: String
    let releaseUrl: String
    let publishedAt: String
    let notesPreview: String
    let assetName: String
    let assetUrl: String
    let sha256Url: String
    let checkedAt: String
    let error: String

    enum CodingKeys: String, CodingKey {
        case state, message, error
        case currentVersion = "current_version"
        case latestVersion = "latest_version"
        case hasUpdate = "has_update"
        case releaseUrl = "release_url"
        case publishedAt = "published_at"
        case notesPreview = "notes_preview"
        case assetName = "asset_name"
        case assetUrl = "asset_url"
        case sha256Url = "sha256_url"
        case checkedAt = "checked_at"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        currentVersion = try c.decodeIfPresent(String.self, forKey: .currentVersion) ?? ""
        latestVersion = try c.decodeIfPresent(String.self, forKey: .latestVersion) ?? ""
        hasUpdate = try c.decodeIfPresent(Bool.self, forKey: .hasUpdate) ?? false
        state = try c.decodeIfPresent(String.self, forKey: .state) ?? "idle"
        message = try c.decodeIfPresent(String.self, forKey: .message) ?? ""
        releaseUrl = try c.decodeIfPresent(String.self, forKey: .releaseUrl) ?? ""
        publishedAt = try c.decodeIfPresent(String.self, forKey: .publishedAt) ?? ""
        notesPreview = try c.decodeIfPresent(String.self, forKey: .notesPreview) ?? ""
        assetName = try c.decodeIfPresent(String.self, forKey: .assetName) ?? ""
        assetUrl = try c.decodeIfPresent(String.self, forKey: .assetUrl) ?? ""
        sha256Url = try c.decodeIfPresent(String.self, forKey: .sha256Url) ?? ""
        checkedAt = try c.decodeIfPresent(String.self, forKey: .checkedAt) ?? ""
        error = try c.decodeIfPresent(String.self, forKey: .error) ?? ""
    }

    var isInProgress: Bool {
        ["downloading", "verifying", "installing", "restarting"].contains(state)
    }

    var isChecking: Bool {
        state == "checking"
    }

    var shouldShowBanner: Bool {
        ["available", "downloading", "verifying", "installing", "restarting", "failed"].contains(state)
    }

    var hasSafeReleaseUrl: Bool {
        guard let url = URL(string: releaseUrl.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = url.scheme?.lowercased(),
              scheme == "https"
        else { return false }
        return url.host != nil
    }
}

struct GatewayActionResponse: Codable, Sendable {
    let ok: Bool
    let message: String?
    let started: Bool?
}

struct ClientConfigSnippet: Decodable {
    let brandName: String?
    let smartProxyPort: Int?
    let aiAccelPort: Int?

    enum CodingKeys: String, CodingKey {
        case brandName = "brand_name"
        case smartProxyPort = "smart_proxy_port"
        case aiAccelPort = "ai_accel_port"
    }
}

enum GatewayFormatters {
    static func portSuffix(_ addr: String, fallback: String) -> String {
        if let idx = addr.lastIndex(of: ":") {
            let suffix = String(addr[idx...])
            if suffix.count > 1 && suffix.dropFirst().allSatisfy(\.isNumber) {
                return suffix
            }
        }
        return fallback
    }

    static func uptime(_ seconds: Double) -> String {
        let total = max(0, Int(seconds))
        let days = total / 86400
        let hours = (total % 86400) / 3600
        let mins = (total % 3600) / 60
        let secs = total % 60
        if days > 0 {
            return "\(days)d \(hours)h"
        } else if hours > 0 {
            return "\(hours)h \(mins)m"
        } else if mins > 0 {
            return "\(mins)m \(secs)s"
        } else {
            return "\(secs)s"
        }
    }

    static func bytes(_ count: Int) -> String {
        if count <= 0 { return "0 B" }
        let units = ["B", "KB", "MB", "GB"]
        var value = Double(count)
        var idx = 0
        while value >= 1024.0 && idx < units.count - 1 {
            value /= 1024.0
            idx += 1
        }
        if idx == 0 {
            return "\(Int(value)) B"
        }
        return String(format: value >= 100 ? "%.0f %@" : "%.1f %@", value, units[idx])
    }

    static func bytes(_ count: UInt64) -> String {
        if count == 0 { return "0 B" }
        let units = ["B", "KB", "MB", "GB", "TB"]
        var value = Double(count)
        var idx = 0
        while value >= 1024.0 && idx < units.count - 1 {
            value /= 1024.0
            idx += 1
        }
        if idx == 0 {
            return "\(count) B"
        }
        return String(format: value >= 100 ? "%.0f %@" : "%.1f %@", value, units[idx])
    }

    static func rate(_ bytesPerSec: UInt64) -> String {
        "\(bytes(bytesPerSec))/s"
    }

    static func gb(_ value: Double) -> String {
        let v = max(0, value)
        if v < 0.1 {
            let mb = v * 1024.0
            if mb <= 0 { return "0 MB" }
            return mb >= 10 ? String(format: "%.0f MB", mb) : String(format: "%.1f MB", mb)
        }
        if v >= 1000 {
            return String(format: "%.2f TB", v / 1024.0)
        }
        if v >= 100 {
            return String(format: "%.0f GB", v)
        }
        if v >= 10 {
            return String(format: "%.1f GB", v)
        }
        return String(format: "%.2f GB", v)
    }
}
