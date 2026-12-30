import AppKit
import SwiftUI

struct MenuBarView: View {
    @Bindable var store: GatewayStore
    @State private var showLogs = false

    private var displayBrand: String {
        store.overview?.brandName ?? store.configuredBrandName
    }

    var body: some View {
        VStack(spacing: 10) {
            headerSection
            if let toast = store.toast {
                toastBanner(toast)
            }
            if let ov = store.overview, let upd = ov.update, upd.shouldShowBanner {
                updateBanner(upd)
            }
            if let ov = store.overview {
                enginesRow(ov)
                trafficCard(ov)
                mihomoCard(ov)
                actionsGrid(ov)
                logsSection(ov)
            } else {
                loadingCard
            }
            Divider()
                .opacity(0.6)
            footerSection
        }
        .padding(14)
        .frame(width: 368)
        .onAppear {
            store.setPopoverVisible(true)
        }
        .onDisappear {
            store.setPopoverVisible(false)
        }
    }

    private var statusColor: Color {
        if let ov = store.overview, ov.mihomo.online && ov.mihomo.tunEnable != ov.netGuard.tunDesired {
            return .orange
        }
        switch store.status {
        case .running: return .green
        case .starting, .restarting: return .blue
        case .degraded: return .orange
        case .stopped, .error: return .red
        }
    }

    private var headerSection: some View {
        HStack(alignment: .top, spacing: 10) {
            ZStack(alignment: .bottomTrailing) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable()
                    .interpolation(.high)
                    .frame(width: 34, height: 34)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                Circle()
                    .fill(statusColor)
                    .frame(width: 8, height: 8)
                    .overlay(Circle().stroke(Color(nsColor: .windowBackgroundColor), lineWidth: 1.5))
                    .offset(x: 1, y: 1)
            }

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text("\(displayBrand) 网关")
                        .font(.system(size: 14, weight: .semibold))
                        .lineLimit(1)
                    statusPill(text: store.status.label, color: statusColor)
                    Spacer(minLength: 0)
                    if let ov = store.overview {
                        networkCapsule(ov.network)
                    }
                }

                if let ov = store.overview {
                    HStack(spacing: 6) {
                        Text("v\(ov.engine.version) · PID \(ov.engine.pid) · \(String(format: "%.1f", ov.engine.rssMb)) MB · \(GatewayFormatters.uptime(ov.engine.uptimeSec))")
                            .font(.system(size: 10.5))
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                            .lineLimit(1)
                            .minimumScaleFactor(0.85)
                        Spacer(minLength: 4)
                        checkUpdateButton(ov.update)
                    }
                    if let ac = ov.activeCluster {
                        activeClusterRow(ac)
                    }
                } else {
                    Text(store.lastError ?? "正在连接本地 Rust 网关引擎...")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    @ViewBuilder
    private func activeClusterRow(_ ac: ActiveClusterInfo) -> some View {
        switch ac.mode {
        case "matched":
            let title = ac.label.isEmpty ? ac.baseDomain : ac.label
            let displayTitle = (!ac.baseDomain.isEmpty && title.caseInsensitiveCompare(ac.baseDomain) != .orderedSame)
                ? "\(title) (\(ac.baseDomain))"
                : title
            HStack(spacing: 5) {
                Circle()
                    .fill(Color.blue)
                    .frame(width: 5.5, height: 5.5)
                Text(displayTitle)
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundStyle(.primary.opacity(0.82))
                    .lineLimit(1)
                    .truncationMode(.middle)
                if ac.isHub {
                    Text("Hub 融合")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundStyle(.blue)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Color.blue.opacity(0.14), in: Capsule())
                        .fixedSize()
                } else if ac.configuredCount > 1 {
                    Text("自动跟随 · \(ac.configuredCount) 集群")
                        .font(.system(size: 9, weight: .medium))
                        .foregroundStyle(.blue)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Color.blue.opacity(0.11), in: Capsule())
                        .fixedSize()
                }
            }
        case "external":
            let name = ac.profileName.isEmpty ? (ac.label.isEmpty ? "未知订阅" : ac.label) : ac.profileName
            HStack(spacing: 5) {
                Circle()
                    .fill(Color.orange)
                    .frame(width: 5.5, height: 5.5)
                Text("外部订阅（\(name)）· 已自动暂停优选同步与 AI 上报")
                    .font(.system(size: 10, weight: .medium))
                    .foregroundStyle(.orange)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
        case "fallback":
            let fallbackText = !ac.label.isEmpty ? ac.label : ac.baseDomain
            if !fallbackText.isEmpty {
                HStack(spacing: 5) {
                    Circle()
                        .fill(Color.secondary)
                        .frame(width: 5.5, height: 5.5)
                    Text("兜底集群：\(fallbackText)")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
        default:
            EmptyView()
        }
    }

    @ViewBuilder
    private func networkCapsule(_ net: NetworkInfo) -> some View {
        let nic = net.serviceName.isEmpty ? (net.iface.isEmpty ? "离线" : net.iface) : net.serviceName
        let parts = [nic, net.ispDisplayName, net.relayModeDisplayName].filter { !$0.isEmpty }
        Text(parts.joined(separator: " · "))
            .font(.system(size: 10, weight: .medium))
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .truncationMode(.tail)
            .padding(.horizontal, 7)
            .padding(.vertical, 2.5)
            .background(Color.primary.opacity(0.06), in: Capsule())
    }

    private func statusPill(text: String, color: Color) -> some View {
        HStack(spacing: 4) {
            Circle()
                .fill(color)
                .frame(width: 6, height: 6)
            Text(text)
                .font(.system(size: 10, weight: .medium))
                .foregroundStyle(color)
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(color.opacity(0.12), in: Capsule())
    }

    private func enginesRow(_ ov: GatewayOverview) -> some View {
        HStack(spacing: 8) {
            let sp = ov.smartProxy
            let spColor: Color = sp.upstreamState == "healthy" ? .green : .orange
            cardContainer {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 4) {
                        Text("智能代理")
                            .font(.system(size: 11.5, weight: .semibold))
                        Text(sp.portSuffix)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(.secondary)
                        Spacer(minLength: 0)
                        Circle()
                            .fill(spColor)
                            .frame(width: 6.5, height: 6.5)
                    }

                    HStack(spacing: 5) {
                        Text(sp.stateLabel)
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(spColor)
                        if sp.upstreamState == "healthy", let upPort = sp.upstreamPortSuffix {
                            Text("→\(upPort)")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                        if sp.hedgeAddr != nil {
                            Text(sp.hedgeOpen ? "\(sp.hedgePortSuffix) 开" : "\(sp.hedgePortSuffix) 关")
                                .font(.system(size: 9.5, weight: .medium, design: .monospaced))
                                .foregroundStyle(sp.hedgeOpen ? .blue : .secondary)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1.5)
                                .background((sp.hedgeOpen ? Color.blue : Color.secondary).opacity(0.12), in: Capsule())
                        }
                    }

                    Text("代理 \(sp.stats.proxied) · 对冲 \(sp.stats.hedgedWins) · 直连 \(sp.stats.directBypass + sp.stats.fallbackDirect)")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                        .lineLimit(1)
                }
            }
            .help("监听 \(sp.listen) → 上游 \(sp.upstream ?? "未探测")")

            let ac = ov.aiAccel
            let acColor: Color = ac.ok ? .green : .red
            cardContainer {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 4) {
                        Text("AI 加速")
                            .font(.system(size: 11.5, weight: .semibold))
                        Text(ac.portSuffix)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(.secondary)
                        Spacer(minLength: 0)
                        Circle()
                            .fill(acColor)
                            .frame(width: 6.5, height: 6.5)
                    }

                    let liveAi = max(ov.mihomo.aiActiveConnections, ov.smartProxy.stats.aiActive)
                    let aiTunnels = ov.smartProxy.stats.aiProxied

                    HStack(spacing: 5) {
                        Text("活跃 \(liveAi) 连接")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(liveAi > 0 ? .green : .primary)
                            .monospacedDigit()
                        if ac.stats.totalBytesSaved > 0 {
                            Text("省 \(GatewayFormatters.bytes(ac.stats.totalBytesSaved))")
                                .font(.system(size: 9.5, weight: .medium))
                                .foregroundStyle(.secondary)
                                .monospacedDigit()
                                .lineLimit(1)
                        } else {
                            Text("热池 \(ac.poolIdleConns)")
                                .font(.system(size: 9.5, weight: .medium))
                                .foregroundStyle(ac.poolIdleConns > 0 ? .teal : .secondary)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1.5)
                                .background((ac.poolIdleConns > 0 ? Color.teal : Color.secondary).opacity(0.12), in: Capsule())
                        }
                    }

                    Text(ac.stats.requests > 0
                         ? "隧道 \(aiTunnels) · 复用 \(ac.stats.reusedConnections)/\(ac.stats.requests) · 心跳 \(ac.stats.ssePings)"
                         : "AI 隧道 \(aiTunnels) · \(ac.portSuffix.dropFirst()) 复用 0/0")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                        .lineLimit(1)
                }
            }
        }
    }

    private func trafficCard(_ ov: GatewayOverview) -> some View {
        let mh = ov.mihomo
        let totalBytes: UInt64 = mh.uploadTotal > UInt64.max - mh.downloadTotal
            ? UInt64.max
            : (mh.uploadTotal + mh.downloadTotal)
        let showVpsSection: Bool = {
            guard let vt = ov.vpsTraffic else { return false }
            return vt.reason != "external" && vt.reason != "unconfigured"
        }()

        return cardContainer {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Text("流量统计")
                        .font(.system(size: 11.5, weight: .semibold))
                    Spacer(minLength: 0)
                    if mh.online {
                        HStack(spacing: 8) {
                            Text("↑ \(GatewayFormatters.rate(mh.uploadRateBps))")
                                .font(.system(size: 10.5, weight: .medium))
                                .foregroundStyle(.teal)
                                .monospacedDigit()
                            Text("↓ \(GatewayFormatters.rate(mh.downloadRateBps))")
                                .font(.system(size: 10.5, weight: .medium))
                                .foregroundStyle(.green)
                                .monospacedDigit()
                        }
                        .lineLimit(1)
                    }
                }

                if mh.online {
                    HStack(spacing: 6) {
                        Text("本机累计 ↑ \(GatewayFormatters.bytes(mh.uploadTotal)) · ↓ \(GatewayFormatters.bytes(mh.downloadTotal))")
                            .lineLimit(1)
                            .minimumScaleFactor(0.85)
                        Spacer(minLength: 4)
                        Text("共 \(GatewayFormatters.bytes(totalBytes))")
                            .lineLimit(1)
                    }
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
                } else {
                    Text("代理客户端未运行，暂无本机流量")
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                }

                if showVpsSection, let vt = ov.vpsTraffic {
                    Divider()
                        .opacity(0.45)

                    if vt.available && !vt.nodes.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(vt.nodes) { node in
                                vpsTrafficNodeRow(node)
                            }
                        }
                    } else if vt.loading && vt.nodes.isEmpty {
                        Text("VPS 流量账本同步中...")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    } else if vt.reason == "unsupported" {
                        Text("VPS 节点账本：当前集群服务端暂不支持（升级管制台后可见）")
                            .font(.system(size: 9.5))
                            .foregroundStyle(.tertiary)
                    } else {
                        Text("VPS 节点账本暂不可用")
                            .font(.system(size: 9.5))
                            .foregroundStyle(.tertiary)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func vpsTrafficNodeRow(_ node: VpsTrafficNode) -> some View {
        let clampedRatio = min(max(node.pct / 100.0, 0.0), 1.0)
        let barColor: Color = node.pct < 70.0 ? .blue : (node.pct < 90.0 ? .orange : .red)
        let tooltip = node.nextResetCst.isEmpty
            ? "本月 \(GatewayFormatters.gb(node.monthUsedGb))"
            : "本月 \(GatewayFormatters.gb(node.monthUsedGb)) · 重置 \(node.nextResetCst)"

        if node.hasFiniteQuota {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 5) {
                    Text(node.label)
                        .font(.system(size: 10.5, weight: .medium))
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Text("今日 \(GatewayFormatters.gb(node.dayUsedGb))")
                        .font(.system(size: 9.5))
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    Text("\(GatewayFormatters.gb(node.usedGb)) / \(GatewayFormatters.gb(node.quotaGb)) (\(String(format: "%.1f", node.pct))%)")
                        .font(.system(size: 9.5))
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                }

                GeometryReader { geo in
                    ZStack(alignment: .leading) {
                        Capsule()
                            .fill(Color.primary.opacity(0.08))
                        Capsule()
                            .fill(barColor)
                            .frame(width: max(clampedRatio > 0 ? 3 : 0, geo.size.width * clampedRatio))
                    }
                }
                .frame(height: 4)
            }
            .help(tooltip)
        } else {
            HStack(spacing: 5) {
                Text(node.label)
                    .font(.system(size: 10.5, weight: .medium))
                    .lineLimit(1)
                    .truncationMode(.tail)
                Text("不限流量")
                    .font(.system(size: 9, weight: .medium))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1)
                    .background(Color.primary.opacity(0.07), in: Capsule())
                    .fixedSize()
                Spacer(minLength: 4)
                Text("今日 \(GatewayFormatters.gb(node.dayUsedGb)) · 本月 \(GatewayFormatters.gb(node.monthUsedGb))")
                    .font(.system(size: 9.5))
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
            }
            .help(tooltip)
        }
    }

    private func mihomoCard(_ ov: GatewayOverview) -> some View {
        let mh = ov.mihomo
        let ng = ov.netGuard
        let lrn = ov.aiLearner

        return cardContainer {
            VStack(alignment: .leading, spacing: 7) {
                HStack(spacing: 6) {
                    Text(mh.online && !mh.clientName.isEmpty ? "\(mh.clientName) 策略组" : "Mihomo 策略组")
                        .font(.system(size: 11.5, weight: .semibold))
                    if mh.online {
                        let portPrefix = mh.mixedPort > 0 ? ":\(mh.mixedPort) · " : ""
                        Text(mh.tunEnable ? "\(portPrefix)\(mh.activeConnections) 连接 · TUN \(mh.tunActiveConnections)" : "\(portPrefix)\(mh.activeConnections) 连接")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                    Spacer(minLength: 0)
                    let tunMismatch = mh.online && mh.tunEnable != ng.tunDesired
                    miniBadge(
                        mh.online ? (mh.tunEnable ? "混合 TUN" : "免 TUN") : "离线",
                        color: mh.online ? (tunMismatch ? .orange : (mh.tunEnable ? .teal : .green)) : .secondary
                    )
                    if ng.geminiInstalled && !ng.geminiZeroTunOk {
                        miniBadge("Gemini 待修", color: .orange)
                    }
                }

                if mh.online && !mh.groups.isEmpty {
                    VStack(spacing: 4.5) {
                        ForEach(mh.groups) { grp in
                            HStack(spacing: 6) {
                                Text(grp.shortName)
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                                    .frame(width: 62, alignment: .leading)
                                Text(grp.displayNode)
                                    .font(.system(size: 11))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Spacer(minLength: 4)
                                delayLabel(grp.delayMs)
                            }
                        }
                    }
                } else {
                    Text(mh.online ? "当前未加载 \(ov.brandName) 策略组" : "代理客户端未运行，\(ov.smartProxy.portSuffix) 将自动直连兜底")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 2)
                }

                Divider()
                    .opacity(0.45)

                HStack(spacing: 6) {
                    Image(systemName: "sparkles")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                    if lrn.configured {
                        Text("AI 路由学习：已收录 \(lrn.knownCount) · \(lrn.profileActive ? "活跃" : "待机")")
                            .font(.system(size: 10.5))
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    } else {
                        Text("AI 路由学习：未配置令牌（待机）")
                            .font(.system(size: 10.5))
                            .foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 0)
                    if ng.claudeAccelOk {
                        miniBadge("Claude \(ov.aiAccel.portSuffix)", color: .teal)
                    }
                    Button {
                        store.triggerAction(.fixZeroTun)
                    } label: {
                        HStack(spacing: 3) {
                            if store.busyAction == .fixZeroTun {
                                ProgressView()
                                    .controlSize(.mini)
                            } else {
                                Image(systemName: "wrench.and.screwdriver")
                                    .font(.system(size: 9))
                            }
                            Text("代理对齐")
                                .font(.system(size: 9.5, weight: .medium))
                        }
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.primary.opacity(0.06), in: Capsule())
                    }
                    .buttonStyle(.plain)
                    .disabled(store.busyAction != nil && store.busyAction != .fixZeroTun)
                }
            }
        }
    }

    @ViewBuilder
    private func delayLabel(_ ms: Int?) -> some View {
        if let ms {
            let color: Color = ms < 150 ? .green : (ms < 400 ? .orange : .red)
            Text("\(ms) ms")
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(color)
                .monospacedDigit()
                .frame(minWidth: 44, alignment: .trailing)
        } else {
            Text("—")
                .font(.system(size: 10.5))
                .foregroundStyle(.tertiary)
                .frame(minWidth: 44, alignment: .trailing)
        }
    }

    private func miniBadge(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 9.5, weight: .medium))
            .foregroundStyle(color)
            .padding(.horizontal, 5.5)
            .padding(.vertical, 1.5)
            .background(color.opacity(0.12), in: Capsule())
    }

    private func actionsGrid(_ ov: GatewayOverview) -> some View {
        let hasConsole = !ov.consoleUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        return LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
            actionButton(
                title: "切网刷新",
                symbol: "arrow.triangle.2.circlepath",
                loading: store.busyAction == .flush,
                disabled: store.busyAction != nil && store.busyAction != .flush
            ) {
                store.triggerAction(.flush)
            }
            actionButton(
                title: ov.netGuard.syncInProgress ? "同步中..." : "同步优选",
                symbol: "icloud.and.arrow.down",
                loading: store.busyAction == .syncIsp || ov.netGuard.syncInProgress,
                disabled: store.busyAction != nil && store.busyAction != .syncIsp
            ) {
                store.triggerAction(.syncIsp)
            }
            actionButton(
                title: ov.mihomo.tunEnable ? "关闭混合 TUN" : "开启混合 TUN",
                symbol: "network.badge.shield.half.filled",
                loading: store.busyAction == .toggleTun,
                disabled: store.busyAction != nil && store.busyAction != .toggleTun
            ) {
                store.triggerAction(.toggleTun)
            }
            actionButton(
                title: ov.activeCluster?.isHub == true ? "Hub 总控台" : "运维管制台",
                symbol: "safari",
                loading: false,
                disabled: !hasConsole
            ) {
                store.openConsole()
            }
        }
    }

    private func actionButton(title: String, symbol: String, loading: Bool, disabled: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 6) {
                if loading {
                    ProgressView()
                        .controlSize(.mini)
                } else {
                    Image(systemName: symbol)
                        .font(.system(size: 11.5, weight: .medium))
                }
                Text(title)
                    .font(.system(size: 11.5, weight: .medium))
                    .lineLimit(1)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .frame(maxWidth: .infinity)
            .background(Color.primary.opacity(0.055), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.75)
            )
            .opacity(disabled ? 0.45 : 1.0)
        }
        .buttonStyle(.plain)
        .disabled(disabled)
    }

    private func logsSection(_ ov: GatewayOverview) -> some View {
        cardContainer {
            DisclosureGroup(isExpanded: $showLogs) {
                VStack(alignment: .leading, spacing: 6) {
                    if ov.recentLogs.isEmpty {
                        Text("暂无日志")
                            .font(.system(size: 10.5))
                            .foregroundStyle(.secondary)
                            .padding(.top, 4)
                    } else {
                        ScrollViewReader { proxy in
                            ScrollView {
                                LazyVStack(alignment: .leading, spacing: 2.5) {
                                    ForEach(Array(ov.recentLogs.enumerated()), id: \.offset) { idx, entry in
                                        HStack(alignment: .top, spacing: 4) {
                                            Text(entry.ts)
                                                .foregroundStyle(.tertiary)
                                            Text("[\(entry.module)]")
                                                .foregroundStyle(logColor(entry.level))
                                            Text(entry.message)
                                                .foregroundStyle(.primary)
                                                .textSelection(.enabled)
                                        }
                                        .font(.system(size: 10, design: .monospaced))
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .id(idx)
                                    }
                                }
                                .padding(.vertical, 4)
                            }
                            .frame(maxHeight: 150)
                            .onAppear {
                                if !ov.recentLogs.isEmpty {
                                    proxy.scrollTo(ov.recentLogs.count - 1, anchor: .bottom)
                                }
                            }
                            .onChange(of: ov.recentLogs.count) { _, newCount in
                                if newCount > 0 {
                                    proxy.scrollTo(newCount - 1, anchor: .bottom)
                                }
                            }
                        }
                    }

                    HStack(spacing: 8) {
                        Button("复制日志") { store.copyRecentLogs() }
                            .buttonStyle(.link)
                            .font(.system(size: 10.5))
                        Button("在访达中显示") { store.revealLogFile() }
                            .buttonStyle(.link)
                            .font(.system(size: 10.5))
                        Spacer()
                    }
                }
                .padding(.top, 4)
            } label: {
                HStack {
                    Text("最近日志（已脱敏）")
                        .font(.system(size: 11.5, weight: .semibold))
                    Spacer()
                    Text("\(ov.recentLogs.count) 条")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
            }
        }
    }

    private func logColor(_ level: String) -> Color {
        switch level {
        case "ERROR": return .red
        case "WARN": return .orange
        default: return .secondary
        }
    }

    private func checkUpdateButton(_ upd: UpdateInfo?) -> some View {
        let isChecking = store.busyAction == .checkUpdate || (upd?.isChecking ?? false)
        let isInstalling = upd?.isInProgress ?? false
        return Button {
            store.triggerAction(.checkUpdate)
        } label: {
            HStack(spacing: 3) {
                if isChecking {
                    ProgressView()
                        .controlSize(.mini)
                } else {
                    Image(systemName: "arrow.triangle.2.circlepath")
                        .font(.system(size: 8.5, weight: .medium))
                }
                Text(isChecking ? "检查中" : "检查更新")
                    .font(.system(size: 9.5, weight: .medium))
            }
            .foregroundStyle(isChecking ? .blue : .secondary)
            .padding(.horizontal, 6)
            .padding(.vertical, 1.5)
            .background(Color.primary.opacity(0.06), in: Capsule())
            .fixedSize()
        }
        .buttonStyle(.plain)
        .disabled(isChecking || isInstalling || (store.busyAction != nil && store.busyAction != .checkUpdate))
    }

    @ViewBuilder
    private func updateBanner(_ upd: UpdateInfo) -> some View {
        switch upd.state {
        case "available":
            HStack(spacing: 8) {
                Image(systemName: "arrow.down.circle.fill")
                    .font(.system(size: 14))
                    .foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text("发现新版本 \(upd.latestVersion)")
                        .font(.system(size: 11.5, weight: .semibold))
                        .lineLimit(1)
                    if !upd.notesPreview.isEmpty {
                        Text(upd.notesPreview.replacingOccurrences(of: "\n", with: " "))
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    } else if !upd.assetName.isEmpty {
                        Text(upd.assetName)
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                Spacer(minLength: 4)
                if upd.hasSafeReleaseUrl {
                    Button("说明") {
                        store.openReleasePage()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .font(.system(size: 10))
                }
                Button("一键更新") {
                    store.triggerAction(.installUpdate)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.mini)
                .font(.system(size: 10, weight: .medium))
                .disabled(store.busyAction != nil)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(Color.blue.opacity(0.10), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(Color.blue.opacity(0.22), lineWidth: 0.75)
            )
        case "downloading", "verifying", "installing", "restarting":
            let title: String = {
                switch upd.state {
                case "downloading": return "正在下载更新"
                case "verifying": return "正在校验完整性与签名"
                case "installing": return "正在安装更新"
                case "restarting": return "即将重启新版"
                default: return "正在更新"
                }
            }()
            HStack(spacing: 8) {
                ProgressView()
                    .controlSize(.small)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(.blue)
                    if !upd.message.isEmpty {
                        Text(upd.message)
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(Color.blue.opacity(0.09), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        case "failed":
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 13))
                    .foregroundStyle(.orange)
                    .padding(.top, 1)
                VStack(alignment: .leading, spacing: 2) {
                    Text("更新失败")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(.orange)
                    Text(upd.error.isEmpty ? upd.message : upd.error)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .lineLimit(3)
                }
                Spacer(minLength: 4)
                Button("重试") {
                    store.triggerAction(upd.hasUpdate ? .installUpdate : .checkUpdate)
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .font(.system(size: 10))
                .disabled(store.busyAction != nil)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(Color.orange.opacity(0.24), lineWidth: 0.75)
            )
        default:
            EmptyView()
        }
    }

    private func toastBanner(_ toast: ToastBanner) -> some View {
        let color: Color = toast.isError ? .red : .green
        return HStack(spacing: 6) {
            Image(systemName: toast.isError ? "exclamationmark.circle.fill" : "checkmark.circle.fill")
                .font(.system(size: 12))
                .foregroundStyle(color)
            Text(toast.text)
                .font(.system(size: 11))
                .lineLimit(2)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(color.opacity(0.11), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private var loadingCard: some View {
        cardContainer {
            HStack(spacing: 10) {
                if case .error = store.status {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                } else {
                    ProgressView()
                        .controlSize(.small)
                }
                Text(store.lastError ?? "正在初始化 :\(store.smartPort) / :\(store.accelPort) 网关引擎...")
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
                Spacer()
            }
            .padding(.vertical, 8)
        }
    }

    private var footerSection: some View {
        HStack(spacing: 10) {
            Toggle("开机自启", isOn: Binding(
                get: { store.launchAtLogin },
                set: { store.setLaunchAtLogin($0) }
            ))
            .toggleStyle(.switch)
            .controlSize(.mini)
            .font(.system(size: 11.5))

            Spacer(minLength: 4)

            Button("重启引擎") {
                store.restartEngine()
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .font(.system(size: 11))

            Button("退出网关") {
                store.quitApp()
            }
            .buttonStyle(.borderedProminent)
            .tint(.secondary)
            .controlSize(.small)
            .font(.system(size: 11))
            .keyboardShortcut("q", modifiers: .command)
            .help("退出 App 并同时停止 :\(store.smartPort) / :\(store.accelPort) 本地网关")
        }
    }

    private func cardContainer<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        content()
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.75)
            )
    }
}
