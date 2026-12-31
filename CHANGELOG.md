# Changelog / 更新日志

All notable changes to **Kuroshio (黑潮)** are documented in this file in both **简体中文** and **English**.
Each version section is automatically published as the GitHub Release Notes by `.github/workflows/ci-release.yml`.

---

## [v1.4.0] - 2026-12-31

### 简体中文

#### ✨ 核心更新
- **Cloudflare Hub 统一总控台（`hub-cf`）**：
  - **多集群统一纳管**：基于 Workers + D1 + Durable Objects（出站 WebSocket 代理通道）统一纳管多地域 VPS 集群，服务端敏感凭据与客户端最小配置通过 AES-256-GCM 密文仓隔离托管。
  - **严格区域隔离融合订阅**：支持日本 / 香港 / 美国专区互不自动容灾漂移（日本专区视频零中转，香港专区不断 AI），兼容 `relay_state.active_relay` 与 `active_relay_id` 活跃中转字段解析。
  - **全集群聚合账本与远程校准**：实时汇总跨重启周期 VPS 流量与配额，支持远程 `calibrate_used_gb` RPC 配额校准。
  - **液态毛玻璃重绘与快速切换零闪烁**：完成单内联 `<script>` 液态毛玻璃控制台重构，路由改用 `history.pushState`/`replaceState` 消除双倍请求，全量接入 `AbortController` + 单调序号守卫与 SWR 内存缓存（`detailCache`/`histCache`/`settingsCache`），快速切换菜单与集群零旧数据闪烁、零竞态串台。
- **Electron 跨平台液态毛玻璃一体桌面客户端（`client/desktop`）**：
  - **一体化内置内核与四端口网关**：内置 Mihomo sidecar 与 Rust `kuroshio-daemon`，支持 `off` / `system_proxy` / `mixed_tun` / `global_tun` 四态接管模式（与 `Rule`/`Global`/`Direct` 正交）、三态订阅自动识别与外部订阅隔离、原生托盘级联菜单与 Clash Verge / Clash Party 一键无损迁移。
  - **全集群分组账本与去重接入**：总览页默认展示全部集群账本并按当前专区置顶高亮（支持「全部 / 当前专区」切换与 5 分钟后台刷新），检测融合订阅误连单集群时显式提醒并支持按 URL 去重一键接入 Hub。
  - **节点测速准确度升级**：`generate_204` 测速默认启用 `expected=204` 校验，策略组卡片递归追踪并展示当前生效叶子节点的真实延迟，单节点首测 `≥260ms` 自动二次热测去尖刺，支持「系统设置」自定义测速目标 URL（Google 204 / Cloudflare 204 / Google HTTP）与节点页 10s 自动同步。
  - **选区重启记忆与首帧同步修复**：`profile_pipeline.rs` 强制注入 `profile.store-selected: true`（默认补齐 `store-fake-ip: true`），重启后完整保留已选专区与联动组；前端自动补拉未就绪的 `/proxies` 并监听内核 PID 变化与窗口聚焦，消除首帧无选中态与状态误报。
- **网关对冲、跨海链路与防断线部署加固**：
  - `:7898` 本地网关改为原始字节流式解析（完整透传 `leftover` 防 `tls: bad record MAC`）并启用 `1.35s` 真 TLS `ClientHello` 并发对冲，`kuroshio-daemon` 增加订阅到期自动刷新。
  - 纯 IPv4 桥接中转移除 `h2mux` 改用独立 `xtls-rprx-vision`；落地与中转统一配置 `net.ipv4.tcp_mtu_probing = 0`、`net.ipv4.tcp_reordering = 40` 防 MSS 塌缩，并在落地部署自动清理反盖 `99-kuroshio-*.conf` 的遗留 sysctl 文件（完整保留 `99-idc-*`）。
  - `deploy.py` 加固防断线机制：解压同命令内原子恢复 `/etc/sing-box/config.json` `root:sing-box 0640`、二进制远端 SHA-256 一致跳过上传、重启前可读性检查与重启后 `is-active --quiet` 门禁，支持 `KUROSHIO_SSH_BIND_ADDR` 绑定物理网卡直连运维。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Desktop-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Electron 一体桌面客户端拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Desktop-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Electron 一体桌面客户端免镜像压缩包（含 `Kuroshio.app`） |
| `Kuroshio-Desktop-Windows-x64-setup.exe` | Windows 10/11 x64 | **Electron 一体桌面客户端 NSIS 安装包** |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.9 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.9 MB`） |
| `kuroshio-server-bundle.tar.gz` | Linux 全架构 | 服务端脚本、渲染器与控制台前端升级包（供在线自更新使用） |
| `*.sha256` | 全平台 | 上述全部安装包、二进制与升级包的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio.app"
> open -a "Kuroshio"
> ```

---

### English

#### ✨ Highlights
- **Cloudflare Hub Unified Control Plane (`hub-cf`)**:
  - **Multi-Cluster Fleet Management**: Manages multi-region VPS clusters via Workers + D1 + Durable Objects (outbound WebSocket agent channel), keeping credentials and minimal client profiles encrypted at rest with AES-256-GCM.
  - **Strict Region-Isolated Merged Subscriptions**: Isolates JP / HK / US zones without unintended cross-region failover (zero relay for JP media, uninterrupted AI on HK), supporting both `relay_state.active_relay` and `active_relay_id`.
  - **Aggregated Traffic Ledger & Calibration**: Aggregates cross-reboot traffic/quotas across clusters with remote `calibrate_used_gb` RPC calibration.
  - **Liquid Glass Redesign & Zero-Flicker Switching**: Rebuilt the single-script console in Liquid Glass style, replaced `location.hash` writes with `history.pushState`/`replaceState` to eliminate duplicate requests, and added `AbortController` + monotonic request guards with SWR caches (`detailCache`/`histCache`/`settingsCache`) so fast tab/cluster switches never flash stale data.
- **Electron Cross-Platform Liquid Glass Desktop Client (`client/desktop`)**:
  - **All-in-One Built-in Mihomo & 4-Port Gateway**: Bundles Mihomo sidecar and Rust `kuroshio-daemon` with orthogonal 4-state takeover (`off` / `system_proxy` / `mixed_tun` / `global_tun`), 3-state subscription detection & external isolation, cascaded native tray menus, and lossless migration from Clash Verge / Clash Party.
  - **Multi-Cluster Grouped Ledger & Deduplicated Hub Import**: Displays all clusters by default with the active zone pinned and badged (plus `All` / `Active Zone` toggle and 5-minute background refresh), warns when a Hub profile still points to a single-cluster console, and deduplicates Hub imports by URL.
  - **Accurate Delay Probing**: Adds `expected=204` verification for `generate_204` endpoints, recursively resolves proxy group cards to their active leaf node latency, retries cold spikes `>=260ms` to smooth QUIC/handshake jitter, adds customizable delay URL presets in Settings, and refreshes `/proxies` every 10s while on the Proxies page.
  - **Zone Persistence & Initial Sync Fix**: Enforces `profile.store-selected: true` (defaulting `store-fake-ip: true`) in `profile_pipeline.rs` so selected zones survive restarts, automatically retries empty `/proxies` on boot, and re-syncs on Mihomo PID change or window focus.
- **Gateway Hedging, Cross-Sea Link & Disconnect-Safe Deploy Hardening**:
  - Refactored `:7898` CONNECT parsing to preserve raw `leftover` bytes (preventing `tls: bad record MAC`) with `1.35s` real TLS `ClientHello` parallel hedged racing, plus periodic subscription auto-refresh in `kuroshio-daemon`.
  - Switched `ipv4_nat_bridge` relays from `h2mux` to standalone `xtls-rprx-vision`, set `net.ipv4.tcp_mtu_probing = 0` and `net.ipv4.tcp_reordering = 40` symmetrically to prevent MSS collapse, and automatically removed legacy sysctl override files during landing deploy (preserving `99-idc-*`).
  - Hardened `deploy.py` with atomic `root:sing-box 0640` config permission restoration inside `_push_tar_bundle`, SHA-256 skip for unchanged binaries, pre-restart readability and post-restart `is-active --quiet` checks, and `KUROSHIO_SSH_BIND_ADDR` physical-NIC binding support.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Desktop-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Electron all-in-one desktop client drag-and-drop installer (recommended)** |
| `Kuroshio-Desktop-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio.app` desktop bundle |
| `Kuroshio-Desktop-Windows-x64-setup.exe` | Windows 10/11 x64 | **Electron all-in-one desktop client NSIS installer** |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.9 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.9 MB`) |
| `kuroshio-server-bundle.tar.gz` | Linux (all arches) | Server scripts, renderer & Console frontend bundle for online self-update |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.3.13] - 2026-12-29

### 简体中文

#### ✨ 核心更新
- **四节点全栈安全加固、中转最小权限隔离与协议混淆优化**：
  - **协议混淆增强**：在落地 `vless-reality-in` 与 `ipv4_nat_bridge` 中转 `landing-reality-out` 对称开启 `multiplex.padding: true`（保留 `h2mux` 桥接链路不中断）。
  - **`nftables` 防爆破与 ICMP 限速**：落地与中转模板均新增 `ssh_rl_v4`/`ssh_rl_v6` 动态超时集合（SSH 新连接 `> 10/min burst 15` 丢弃），并仅对 ICMP/ICMPv6 `echo-request` 限速 `20/s burst 40`（不影响 NDP 与 PMTUD）。
  - **Nginx 登录接口限速**：新增 `map $trusted_sub_client_ip $kuroshio_login_rl_key`（直连回退 `$remote_addr`）与 `limit_req_zone ... rate=10r/m`，并在 `landing_fqdn` 与 `edge_fqdn` 两个 server 块为 `location = /console/api/auth/login` 启用 `burst=10 nodelay` 与 HTTP `429`。
  - **中转 Fail2ban 规则统一**：渲染并下发中转 `etc/fail2ban/jail.d/99-kuroshio-sshd.conf`（匹配 `_SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session`），部署时自动 `restart fail2ban` 生效。
  - **服务最小权限化与进程隔离**：
    - 中转 `kuroshio-singbox.service` 以 `sing-box:sing-box` 运行，部署时自动收敛 `/etc/sing-box` 及 `cert/*privkey*` 属主权限（目录 `0750`，配置与私钥 `0640`）；
    - 中转 `kuroshio-relay-probe.service` 以专用静态系统用户 `kuroshio-probe:kuroshio-probe` 运行（与 `sing-box` 严格隔离，规避最小系统无 `nss-systemd` 时 `DynamicUser=yes` 被 D-Bus 拒连问题），保留 `LoadCredential`、`ProtectSystem=strict`、`ProtectHome=yes`、`PrivateDevices=yes`、`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`；
    - 落地 `kuroshio-console.service` 收窄 `ReadWritePaths`（移除 `/root/.acme.sh` 与宽泛 `/run`，改为 `-/run/kuroshio-probe`），追加 `ProtectHome=read-only`、`ProtectKernelTunables=yes`、`ProtectKernelModules=yes`、`ProtectControlGroups=yes`、`RestrictSUIDSGID=yes` 与 `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK`。
- **测试覆盖**：补充 `multiplex.padding`、`nftables` 限速集合、Nginx `kuroshio_login`、中转 `99-kuroshio-sshd.conf`、`sing-box`/`kuroshio-probe` 独立系统用户隔离、控制台最小权限收窄及 `v1.3.13` 双语发版说明提取单测。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.9 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.9 MB`） |
| `kuroshio-server-bundle.tar.gz` | Linux 全架构 | 服务端脚本、渲染器与控制台前端升级包（供在线自更新使用） |
| `*.sha256` | 全平台 | 上述全部安装包、二进制与升级包的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **Full-Stack Security Hardening, Least-Privilege Service Isolation & Protocol Obfuscation**:
  - **Obfuscation Hardening**: Symmetrically enabled `multiplex.padding: true` on both landing `vless-reality-in` and `ipv4_nat_bridge` relay `landing-reality-out` (keeping the `h2mux` bridge intact).
  - **`nftables` Rate Limiting**: Added `ssh_rl_v4`/`ssh_rl_v6` dynamic timeout sets on landing and relay templates (dropping new SSH connections over `10/min burst 15`) and rate-limited ICMP/ICMPv6 `echo-request` only (`20/s burst 40`, preserving NDP and PMTUD).
  - **Nginx Login Rate Limiting**: Added `map $trusted_sub_client_ip $kuroshio_login_rl_key` (falling back to `$remote_addr` on direct access) with `limit_req_zone ... rate=10r/m`, and added exact `location = /console/api/auth/login` blocks (`burst=10 nodelay`, HTTP `429`) on both `landing_fqdn` and `edge_fqdn`.
  - **Unified Relay Fail2ban Jail**: Rendered and deployed `etc/fail2ban/jail.d/99-kuroshio-sshd.conf` on relays (matching `_SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session`) with `systemctl restart fail2ban` on deploy.
  - **Least-Privilege Service Isolation**:
    - Relay `kuroshio-singbox.service` now runs as `sing-box:sing-box` with `/etc/sing-box` and `cert/*privkey*` normalized to `root:sing-box` (`0750` dirs, `0640` config/privkeys);
    - Relay `kuroshio-relay-probe.service` now runs as dedicated static system user `kuroshio-probe:kuroshio-probe` (strictly isolated from `sing-box`, compatible with minimal systems lacking `nss-systemd` where `DynamicUser=yes` is rejected by D-Bus), retaining `LoadCredential`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateDevices=yes`, and `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`;
    - Landing `kuroshio-console.service` narrows `ReadWritePaths` (dropping `/root/.acme.sh` and broad `/run` in favor of `-/run/kuroshio-probe`) and adds `ProtectHome=read-only`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictSUIDSGID=yes`, and `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK`.
- **Tests**: Added unit tests for `multiplex.padding`, `nftables` rate-limit sets, Nginx `kuroshio_login`, relay `99-kuroshio-sshd.conf`, `sing-box`/`kuroshio-probe` user isolation, narrowed console sandbox, and `v1.3.13` bilingual release notes extraction.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.9 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.9 MB`) |
| `kuroshio-server-bundle.tar.gz` | Linux (all arches) | Server scripts, renderer & Console frontend bundle for online self-update |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.3.12] - 2026-12-29

### 简体中文

#### ✨ 核心更新
- **网关全面支持 Clash Party（原 Mihomo Party）与双客户端无感兼容**：
  - `gateway-rs/src/mihomo.rs` 新增 `MihomoClientKind` / `MihomoClientPaths` 统一抽象；`find_mihomo_socket_with_kind()` 同时扫描 Clash Verge Rev 与 Clash Party（`/tmp`、`$TMPDIR` 下 `mihomo-party*.sock`/`clash-party*.sock` 及 `/run/clash-party/*.sock`，**严格排除含 `helper` 的特权助手 socket**），按 `mtime` 降序并用真实 `UnixStream::connect` 探活跳过死 socket。
  - 新增 `resolve_clash_party_runtime_yaml()`（兼容 `diffWorkDir: false` → `work/config.yaml` 与 `diffWorkDir: true` → `work/<current>/config.yaml`）、`active_client_paths()`、`ordered_runtime_yaml_candidates()`、`ordered_ruleset_dirs()`，并升级 `read_clash_configured_ports()` 覆盖 Clash Party 的 `runtime_yaml` / `mihomo.yaml` / `work/config.yaml`。
  - `gateway-rs/src/net_guard.rs` 升级 `parse_clash_verge_active_profile()` 同时支持 Clash Verge `uid:` 与 Clash Party `id:`（保持缩进感知跳过嵌套 `selected:`/`override:`）；所有配置/索引/运行时路径切至 `active_client_paths()` 并支持双端热切换监听；`smart_proxy.rs` 与 `ai_learner.rs` 改用统一候选路径与规则集目录。
  - `kuroshio_lib/renderer.py` 与 `net_guard.rs` 的 TUN 防回环规则补齐 `mihomo-alpha`、`mihomo-smart` 内核进程豁免。
  - `query_overview()` 新增 `client_name` 字段，SwiftUI 菜单栏（`Models.swift` / `MenuBarView.swift`）以 `decodeIfPresent` 向后兼容，策略组标题动态显示 `Clash Party 策略组` / `Clash Verge 策略组` / `Mihomo 策略组`，离线提示中性化为「代理客户端未运行」。
  - Python 客户端（`client/smart_proxy.py`、`client/ai_learner.py`、`client/net_guard.py`）同步支持 macOS 与 Linux 上的 Clash Party / Clash Verge socket 探活（跳过 `*helper*.sock` 与死 socket）及 Clash Party `work/config.yaml` / `work/*/config.yaml` / `mihomo.yaml` 端口解析。
- **测试覆盖**：新增 `mihomo.rs` socket 过滤与 `diffWorkDir` 运行时路径解析/死 socket 跳过、`net_guard.rs` Clash Party `profile.yaml` 本地匹配、`mihomo-alpha`/`mihomo-smart` TUN 防回环断言、Python 三脚本 Clash Party socket 与配置解析，以及 `v1.3.12` 双语发版说明提取单测。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.9 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.9 MB`） |
| `kuroshio-server-bundle.tar.gz` | Linux 全架构 | 服务端脚本、渲染器与控制台前端升级包（供在线自更新使用） |
| `*.sha256` | 全平台 | 上述全部安装包、二进制与升级包的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **Full Clash Party (formerly Mihomo Party) Support & Dual-Client Compatibility**:
  - Added unified `MihomoClientKind` / `MihomoClientPaths` abstraction in `gateway-rs/src/mihomo.rs`; `find_mihomo_socket_with_kind()` scans both Clash Verge Rev and Clash Party (`mihomo-party*.sock`/`clash-party*.sock` in `/tmp`/`$TMPDIR` and `/run/clash-party/*.sock`, strictly excluding `*helper*.sock`), sorts by `mtime` descending, and probes liveness via `UnixStream::connect` to skip stale sockets.
  - Added `resolve_clash_party_runtime_yaml()` (supporting both `diffWorkDir: false` → `work/config.yaml` and `diffWorkDir: true` → `work/<current>/config.yaml`), `active_client_paths()`, `ordered_runtime_yaml_candidates()`, and `ordered_ruleset_dirs()`, and extended `read_clash_configured_ports()` to read Clash Party `runtime_yaml` / `mihomo.yaml` / `work/config.yaml`.
  - Updated `gateway-rs/src/net_guard.rs` so `parse_clash_verge_active_profile()` supports both Clash Verge `uid:` and Clash Party `id:` (indent-aware, skipping nested `selected:`/`override:` entries), switched all profile/runtime paths to `active_client_paths()` with hot-switch watching, and updated `smart_proxy.rs` and `ai_learner.rs` to use ordered runtime/ruleset lookups.
  - Added `mihomo-alpha` and `mihomo-smart` TUN anti-loop exemptions in both `kuroshio_lib/renderer.py` and `net_guard.rs`.
  - Added `client_name` to `query_overview()` with backward-compatible `decodeIfPresent` decoding in SwiftUI (`Models.swift` / `MenuBarView.swift`), dynamically showing `Clash Party 策略组` / `Clash Verge 策略组` / `Mihomo 策略组` and neutral offline text.
  - Updated Python clients (`client/smart_proxy.py`, `client/ai_learner.py`, `client/net_guard.py`) with cross-platform (macOS & Linux) Clash Party / Clash Verge socket discovery (skipping `*helper*.sock` and dead sockets) and Clash Party `work/config.yaml` / `work/*/config.yaml` / `mihomo.yaml` port parsing.
- **Tests**: Added unit tests for `mihomo.rs` socket filtering, `diffWorkDir` path resolution, and dead-socket skipping, `net_guard.rs` Clash Party `profile.yaml` matching, `mihomo-alpha`/`mihomo-smart` anti-loop rules, Python Clash Party socket/config discovery, and `v1.3.12` bilingual release notes extraction.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.9 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.9 MB`) |
| `kuroshio-server-bundle.tar.gz` | Linux (all arches) | Server scripts, renderer & Console frontend bundle for online self-update |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.3.11] - 2026-12-29

### 简体中文

#### ✨ 核心更新
- **任意非 `7897` 本地代理端口全链路自动探测与热跟随**：
  - `gateway-rs/src/mihomo.rs` 新增实时 Mihomo `/configs`（`mixed-port` 优先、回退 `port`）与顶层 YAML（`clash-verge.yaml` / `verge.yaml` / `~/.config/mihomo/config.yaml` 的 `mixed-port`/`verge_mixed_port`/`port`）解析，严格排除 `socks-port` 与缩进字段，同步优化 `/overview` 中 `mixed_port` 提取。
  - `gateway-rs/src/smart_proxy.rs` 升级 `refresh_discovery` 多级探测优先级（`--upstream` → 健康缓存 → 实时 `scutil` 且 TCP 可连 → 实时 Mihomo `/configs` 且 TCP 可连 → `remembered_upstream` → 本地 YAML 端口 ∪ `upstream_ports` → 全离线兜底），严格过滤自身与 `:7895` 逃生口；运行中端口变更自动记录日志并从 `PortClosed` 恢复 `Healthy`，`record_port_closed` 立即失效缓存。
  - `gateway-rs/src/net_guard.rs` 与 `main.rs` 动态合并受管上游端口集合（保持 `all_managed` 保护不劫持无关抓包工具），在引导系统代理前记忆原激活端口，`merge_and_reload_subscription` 顶层保留 `port`/`socks-port`/`redir-port`/`tproxy-port`，退出时经 `resolve_shutdown_fallback_port` 回切至真实可连端口（无活跃上游时才关闭系统代理并 `unsetenv`）。
  - `gateway-rs/src/ai_learner.rs` 改为每轮动态调用 `resolve_learner_proxy_url`，同集群运行中代理端口变更时原地更新 `proxy_url`（不清空 `known_domains`）。
  - macOS 原生菜单栏 `Models.swift` / `MenuBarView.swift` 在「智能代理」卡片旁展示 `→:<上游端口>` 并附带监听/上游 tooltip，在「Mihomo 策略组」标题行展示 `:<端口> · N 连接`。
  - Python 客户端 `client/smart_proxy.py`、`client/ai_learner.py` 同步支持多级动态端口自动探测与 `--proxy-port` 参数；`kuroshio_lib/schema.py` 校验并去重 `client.upstream_ports`，`renderer.py` 使用 `upstream_ports[0]` 渲染 `clash-template.yaml` 默认 `mixed-port`（默认仍为 `7897`）。
- **本机一键全量构建发版与 CI 降噪**：
  - `.github/workflows/ci-release.yml` 移除 `tags: ["v*"]` 与日常 push/PR 的慢速云端 macOS 打包触发，保留快速 `verify`（`ubuntu-latest`）自动运行，云端发版/macOS 构建仅保留手动 `workflow_dispatch` 应急入口。
  - 新增 `scripts/release_local.sh`，封装版本一致性与 `CHANGELOG.md` 校验、全量测试门禁、三路并行构建 10 份发布资产（macOS `.dmg`/`.zip`、Linux `x86_64`/`aarch64` 静态 musl、Python `tarfile` `GNU_FORMAT` 确定性 `kuroshio-server-bundle.tar.gz` 及全部 basename-only `.sha256`）并直传发布 GitHub Release。
- **测试覆盖**：新增 `mihomo.rs` 配置解析、`smart_proxy.rs` 动态发现与恢复、`upstream_ports` schema/渲染、Python 客户端非 `7897` 自动探测、CI 触发契约、`release_local.sh` 语法/帮助及 `v1.3.11` 双语发版说明提取单测。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.9 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.9 MB`） |
| `kuroshio-server-bundle.tar.gz` | Linux 全架构 | 服务端脚本、渲染器与控制台前端升级包（供在线自更新使用） |
| `*.sha256` | 全平台 | 上述全部安装包、二进制与升级包的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **End-to-End Auto-Detection for Non-`7897` Local Proxy Ports**:
  - `gateway-rs/src/mihomo.rs` adds live Mihomo `/configs` (`mixed-port` fallback to `port`) and top-level YAML (`clash-verge.yaml`, `verge.yaml`, `~/.config/mihomo/config.yaml`) parsing, strictly ignoring `socks-port` and indented fields, and improves `mixed_port` in `/overview`.
  - `gateway-rs/src/smart_proxy.rs` upgrades `refresh_discovery` to probe `--upstream` → healthy cache → live reachable `scutil` → live reachable Mihomo `/configs` → `remembered_upstream` → YAML ports ∪ `upstream_ports` → offline fallback, skipping self and `:7895` hedge ports; upstream port changes log and recover from `PortClosed` to `Healthy`, while `record_port_closed` invalidates the discovery cache immediately.
  - `gateway-rs/src/net_guard.rs` and `main.rs` dynamically merge managed upstream ports (keeping `all_managed` guard intact so unrelated debugging proxies are untouched), remember the active port before steering System Proxy, preserve top-level `port`/`socks-port`/`redir-port`/`tproxy-port` during subscription reload, and restore only a live verified port on shutdown via `resolve_shutdown_fallback_port`.
  - `gateway-rs/src/ai_learner.rs` dynamically refreshes `proxy_url` via `resolve_learner_proxy_url` on every loop without wiping `known_domains` when the port changes.
  - SwiftUI menu bar (`Models.swift` / `MenuBarView.swift`) now displays `→:<upstream_port>` with listen/upstream tooltip on the Smart Proxy card and `:<port> · N connections` on the Mihomo card header.
  - Python clients (`client/smart_proxy.py`, `client/ai_learner.py`) add matching multi-level auto-detection and `--proxy-port`; `kuroshio_lib/schema.py` validates/deduplicates `client.upstream_ports`, and `renderer.py` renders `upstream_ports[0]` as the default `mixed-port` in `clash-template.yaml` (still defaulting to `7897`).
- **Local One-Command Release & CI De-noising**:
  - `.github/workflows/ci-release.yml` removes `tags: ["v*"]` and automatic push/PR macOS builds, keeping the fast `verify` job (`ubuntu-latest`) active and relegating cloud macOS/release builds to manual `workflow_dispatch`.
  - Added `scripts/release_local.sh` to run version/changelog checks, full test gates, 3-way parallel local asset builds (macOS `.dmg`/`.zip`, Linux `x86_64`/`aarch64` static musl, deterministic `GNU_FORMAT` `kuroshio-server-bundle.tar.gz`, and basename-only `.sha256` files), and direct GitHub Release publishing.
- **Tests**: Added unit tests for `mihomo.rs` port parsing, `smart_proxy.rs` dynamic discovery/recovery, `upstream_ports` schema/renderer handling, Python client non-`7897` auto-detection, CI trigger policy, `release_local.sh` syntax/help, and `v1.3.11` bilingual release notes extraction.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.9 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.9 MB`) |
| `kuroshio-server-bundle.tar.gz` | Linux (all arches) | Server scripts, renderer & Console frontend bundle for online self-update |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.3.10] - 2026-12-29

### 简体中文

#### ✨ 核心更新
- **客户端 TUN 物理网卡直连与三网优选防回环修复**：
  - `gateway-rs/src/net_guard.rs` 为 `curl_direct_http` 增加物理网卡绑定（通过 stdin `-K -` 写入 `interface = "<iface>"`，严格过滤 `utun*`/`lo*`/`bridge*` 及非法字符，绑定异常时自动回退），确保直连探测与订阅拉取彻底绕开 TUN；同步修正首次 `isp_hint == "default"` 时先拉取订阅识别真实运营商再上报 CF 遥测，根除 `default` 桶污染。
  - `kuroshio_lib/renderer.py` 将 `edge.<base_domain>` 从 `sniffer.skip-domain` 移除（保留 `fake-ip-filter` 与 `nameserver-policy`），使 TUN 下普通进程也能嗅探 SNI 并命中 `DIRECT` 规则，不再绕落地机回环。
- **AI 策略组净化、预热器升级与防误学过滤**：
  - 从 `🛡️ AI 中转直出容灾` 移除 `CF优选1 (WS)`，消除 Cloudflare 100s `524` 断流风险；`🧭 落地直连极速容灾` 修正为纯叶子 `fallback`（`CF优选1..4 → Reality → Hysteria2`），避免晚高峰高丢包下自动首选直连 Brutal Hy2 UDP。
  - `server/landing/ai-egress-warmer.py` 强制保留全部 `CORE_AI_HOSTS`，跳过 `route == "direct"` 域，按 `updated_at` 倒序保留最多 `64` 个活跃 AI 域（并发 `8`），并新增非核心死域连续 `3` 次失败退避 `3600s` 机制。
  - `gateway-rs/src/ai_learner.rs` 补充国内非 AI 娱乐/音乐域名过滤（`.163.com`、`.126.net`、`.netease.com`、`.xiaohongshu.com` 等），并将 `extra_no_proxy` 自动纳入跳过列表，防止直连业务域被误学入库。
- **服务端全栈性能与安全加固**：
  - `sing-box` `local-unbound` `ipv4_only` 清单扩充 19 个主流 AI 与开发域（`cursor.sh`/`cursor.com`/`github.com`/`oaistatic.com`/`perplexity.ai`/`deepseek.com` 等），双端同步静默 `REJECT` `.invalid`、`xpui.app.spotify.com`、`pl.scdn.co`。
  - `etc/unbound/unbound.conf.d/99-kuroshio.conf` 调优 DoT 长连接复用与缓存参数（`num-queries-per-thread: 4096`、`outgoing-range: 8192`、`outgoing-num-tcp: 128`、`incoming-num-tcp: 128`、`tcp-idle-timeout: 120000`、`max-reuse-tcp-queries: 200`、`aggressive-nsec: yes`、`infra-keep-probing: yes`），剔除高延迟 `8.8.8.8@853`。
  - 修复落地机 `nftables` `chain mss_clamp` 缺少显式 `meta nfproto ipv4` / `meta nfproto ipv6` 导致的 IPv4 `:443` 误钳制为 `1340` 问题，并补齐全局出站 `1420/1400` 兜底；合并完整 `99-kuroshio-turbo.conf` 与 `99-kuroshio-hardening.conf`。
  - 新增 `etc/fail2ban/jail.d/99-kuroshio-sshd.conf` 显式监听 `_SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session`，修复 Debian 12/13 下 Fail2ban 对 SSH 失明；为中转机 `kuroshio-singbox.service` 增加 `LogFilterPatterns` 探测噪音过滤，`deploy.py` 同步按远端 `systemd >= 253` 自动兼容剥离。
- **测试覆盖**：新增 `edge_fqdn` `skip-domain`、AI 策略组去 CF WS、`fallback` 顺位、`mss_clamp` 协议族、Unbound DoT、Fail2ban `ssh.service`、预热器活跃度排序与死域退避、`curl_direct_http` 物理网卡校验及 `ai_learner` 防误学单测，并更新 `v1.3.10` 双语发版说明提取校验。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.9 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.9 MB`） |
| `kuroshio-server-bundle.tar.gz` | Linux 全架构 | 服务端脚本、渲染器与控制台前端升级包（供在线自更新使用） |
| `*.sha256` | 全平台 | 上述全部安装包、二进制与升级包的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **Client TUN Bypass & 3-ISP Preferred IP Anti-Loopback Fix**:
  - Added physical NIC binding to `curl_direct_http` in `gateway-rs/src/net_guard.rs` (`interface = "<iface>"` via stdin `-K -`, rejecting `utun*`/`lo*`/`bridge*` and invalid characters with safe fallback) so direct probes and subscription fetches bypass TUN completely; fixed initial `isp_hint == "default"` ordering to fetch the real ISP header before reporting CF telemetry.
  - Removed `edge.<base_domain>` from `sniffer.skip-domain` in `kuroshio_lib/renderer.py` (while keeping `fake-ip-filter` and `nameserver-policy`) so TUN traffic can sniff SNI and hit the `DIRECT` rule instead of looping through the landing node.
- **AI Group Hygiene, Warmer Recency & False-Positive Filtering**:
  - Removed `CF优选1 (WS)` from `🛡️ AI 中转直出容灾` to avoid Cloudflare 100s `524` timeouts; converted `🧭 落地直连极速容灾` to a leaf-only `fallback` (`CF优选1..4 → Reality → Hysteria2`) to prevent aggressive direct Brutal Hy2 UDP under peak loss.
  - Upgraded `server/landing/ai-egress-warmer.py` to always preserve `CORE_AI_HOSTS`, skip `route == "direct"` entries, retain up to `64` most recently updated AI domains (`max_workers=8`), and back off non-core dead hosts for `3600s` after `3` consecutive failures.
  - Extended `SKIP_SUFFIXES` in `gateway-rs/src/ai_learner.rs` with domestic entertainment/music domains and included `extra_no_proxy` hosts to prevent direct domains from being misclassified as AI gateways.
- **Server-Side Performance & Security Hardening**:
  - Expanded `sing-box` `local-unbound` `ipv4_only` rules with 19 AI/developer domains (`cursor.sh`/`cursor.com`/`github.com`/`oaistatic.com`/`perplexity.ai`/`deepseek.com`, etc.) and added silent `REJECT` rules for `.invalid`, `xpui.app.spotify.com`, and `pl.scdn.co` on both server and client.
  - Tuned Unbound DoT connection reuse and caching (`num-queries-per-thread: 4096`, `outgoing-range: 8192`, `outgoing-num-tcp: 128`, `incoming-num-tcp: 128`, `tcp-idle-timeout: 120000`, `max-reuse-tcp-queries: 200`, `aggressive-nsec: yes`, `infra-keep-probing: yes`) and dropped the slower `8.8.8.8@853` upstream.
  - Fixed landing `nftables` `chain mss_clamp` to use explicit `meta nfproto ipv4` / `meta nfproto ipv6` (preventing IPv4 `:443` from being clamped to `1340`) with `1420/1400` global fallbacks, and consolidated `99-kuroshio-turbo.conf` / `99-kuroshio-hardening.conf`.
  - Added `etc/fail2ban/jail.d/99-kuroshio-sshd.conf` matching `_SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session` for Debian 12/13, and added `LogFilterPatterns` to relay `kuroshio-singbox.service` with automatic `systemd >= 253` stripping in `deploy.py`.
- **Tests**: Added unit test coverage for `edge_fqdn` `skip-domain`, CF-free AI relay fallback, `mss_clamp` address families, Unbound DoT tuning, Fail2ban `ssh.service`, warmer recency/backoff, `curl_direct_http` interface sanitization, `ai_learner` skip rules, and `v1.3.10` bilingual release notes extraction.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.9 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.9 MB`) |
| `kuroshio-server-bundle.tar.gz` | Linux (all arches) | Server scripts, renderer & Console frontend bundle for online self-update |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.3.9] - 2026-12-28

### 简体中文

#### ✨ 核心更新
- **Web 后台个人配置中心**：
  - 新增 `console-rs/src/settings.rs`、`GET/POST /console/api/settings`、`POST /console/api/settings/reset` 与前端「个人配置」页签，集中管理个人直连白名单、强制代理、落地/中转锁定、大流量分流、内网后缀、WARP 策略（含 Google Scholar 与 GFE 粘性锁）、国内三网探测锚点、品牌展示与 Cloudflare 三网优选种子。
  - 个人覆盖层仅保存偏好配置（零密钥存储），保存后即时重渲染订阅并通过沙箱外 `kuroshio-settings-sync.{path,service}` 按需触发 `sing-box` 配置校验与热重载。
- **单机模式（0 中转）监控面板与三网回程定时探测**：
  - `server/landing/relay-watchdog.py` 与 `relay-watchdog.timer` 新增单机纯三网回程探针模式（写入 `relay_mode: "solo"`、`dns_sync: "solo"` 与 `mode=solo cn_isp(...)` 结构化日志），不触发中转哨兵、nftables、CF DNS 或告警逻辑，并兼容 7 天日志回填。
  - 历史趋势图在单机模式下自动隐藏「省流探针带宽」并默认切换至「落地吞吐」；手动点击「探测回程」后立即调用 `persist_tick()` 将采样点写入 `telemetry-history.json`。
  - 右侧主卡片重构为「单机直连与回程链路」，展示单机协议栈与出站安全双卡、三网回程延迟及 6 格本机核心协议/引擎端口矩阵（含解析 `/proc/net/udp{,6}` 校验 Hysteria2 `UDP :443` 监听状态）；同步适配「订阅与节点」中转筛选隐藏与「日志」来源文案。
- **防送中滞回防抖与运维细节加固**：
  - `server/landing/anti-cn-guard.py` 加固防送中滞回防抖与热重载；新增 `etc/tmpfiles.d/kuroshio.conf` 并在 `relay-watchdog.service` 配置 `RuntimeDirectory=kuroshio-probe`（`RuntimeDirectoryPreserve=yes`）防止重启后 `/run/kuroshio-probe` 丢失引发 `226/NAMESPACE`。
  - 修复移动端（`@media (max-width: 720px)`）`.toast` 提示条避让底部 5 栏导航栏。
- **测试覆盖**：补充个人配置覆盖层与鉴权、单机三网回程看门狗、UDP `/proc/net` 监听解析、单机 6 格端口、旧 `console-config.json` 兼容及 `v1.3.9` 双语发版说明提取单测。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.9 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.9 MB`） |
| `kuroshio-server-bundle.tar.gz` | Linux 全架构 | 服务端脚本、渲染器与控制台前端升级包（供在线自更新使用） |
| `*.sha256` | 全平台 | 上述全部安装包、二进制与升级包的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **Personal Settings Center in Web Console**:
  - Added `console-rs/src/settings.rs`, `GET/POST /console/api/settings`, `POST /console/api/settings/reset`, and the Personal Settings UI tab to manage direct bypass domains, forced proxy rules, landing/relay locked domains, bulk media offload domains, extra LAN suffixes, WARP preferences (including Google Scholar & GFE sticky lock), China 3-ISP probe targets, branding, and Cloudflare preferred seed IPs.
  - The override file stores zero secrets; saving triggers immediate subscription re-rendering and out-of-sandbox `sing-box` validation/reload via `kuroshio-settings-sync.{path,service}`.
- **Solo-Mode (0-Relay) Monitoring Dashboard & 3-ISP Return Probes**:
  - Updated `server/landing/relay-watchdog.py` and rendered `relay-watchdog.{service,timer}` for solo nodes to run ICMP China 3-ISP return probes (writing `relay_mode: "solo"`, `dns_sync: "solo"`, and `mode=solo cn_isp(...)` structured logs without touching relay sentinels, nftables, CF DNS, or alerts).
  - The history chart automatically hides relay bandwidth and defaults to landing throughput in solo mode; manual probe triggers persist the new point immediately into `telemetry-history.json`.
  - Redesigned the right-hand card for solo nodes with dual protocol/security cards, China 3-ISP return latency chips, and a 6-slot local engine port matrix (including real `/proc/net/udp{,6}` listening checks for Hysteria2 `UDP :443`); aligned subscription filters and log labels for solo topology.
- **Anti-CN Hysteresis Hardening & Operational Fixes**:
  - Strengthened hysteresis/debounce and reload handling in `server/landing/anti-cn-guard.py`; added `etc/tmpfiles.d/kuroshio.conf` and `RuntimeDirectory=kuroshio-probe` (`RuntimeDirectoryPreserve=yes`) to prevent `226/NAMESPACE` after reboots.
  - Adjusted mobile `.toast` positioning to clear the bottom 5-tab navigation bar.
- **Tests**: Added coverage for personal settings validation/auth, solo watchdog probes, `/proc/net/udp` parsing, solo 6-slot port probing, legacy `console-config.json` defaults, and `v1.3.9` bilingual release notes extraction.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.9 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.9 MB`) |
| `kuroshio-server-bundle.tar.gz` | Linux (all arches) | Server scripts, renderer & Console frontend bundle for online self-update |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.3.8] - 2026-12-25

### 简体中文

#### ✨ 核心更新
- **单机模式 AI 首选 Hysteria2 正交逃生与 QUIC 大流控窗口**：
  - `kuroshio_lib/schema.py` 新增 `[routing].solo_ai_primary`（默认 `"reality"`，合法值 `"reality"` / `"hysteria2"`），保持既有配置与非 GIA 单机 100% 向后兼容；同步更新 `cluster.example.toml` 注释说明。
  - `kuroshio_lib/renderer.py` 在纯单机模式（`relays = []`）且 `solo_ai_primary = "hysteria2"` 时，将 `🛡️ AI 零丢包自动容灾` 首选置顶为 `Hysteria2 UDP`（`Reality TCP` 次级兜底，仍 0% CF WS），并自动将 `:7895` `🛡️ AI 异构逃生专组` 正交翻转为 `Reality TCP` 首选（`Hysteria2 UDP` 次级兜底）；`🤖 AI 服务` 手动选择列表同时保留 `Reality` 与 `Hysteria2`，`⚡ 实时远程直出` 维持 `Reality TCP` 首选防止 TURN `error 437` 断流。
  - 为全部渲染出的 `type: hysteria2` 节点补齐 Mihomo 原生 QUIC 大流控接收窗口（`initial-stream-receive-window: 8388608`、`max-stream-receive-window: 16777216`、`initial-connection-receive-window: 20971520`、`max-connection-receive-window: 33554432`）。
- **双端一键在线自更新**：
  - 服务端新增 `server/landing/kuroshio-self-update.py`（维持 `kuroshio-console.service` `ProtectSystem=strict` + `NoNewPrivileges=yes` 沙箱，通过 `kuroshio-self-update.path` / `.service` 触发提权升级与失败自动回滚）、`console-rs/src/update.rs`（`/console/api/update/*`）及 CI 打包的 `kuroshio-server-bundle.tar.gz`（含严格 URL 白名单、路径穿越防护与报错脱敏）。
  - macOS 客户端新增 `gateway-rs/src/updater.rs` 与菜单栏「检查更新 / 一键更新」入口（SHA-256 与 `codesign --verify --deep --strict` 强校验、脱离进程组原子替换与自动回滚），`deploy.py` 同步增强 `update` 与 `backup` 子命令。
- **安全加固与面板双层流量展示**：
  - 修复 `GET /console/api/auth/status` 在未登录态泄露用户名/订阅信息的风险（新增 `build_public_meta` 并统一附带 `Cache-Control: no-store`）；`console-rs` 新增 Bearer 鉴权只读 `/console/api/traffic-ledger/summary`。
  - macOS 菜单栏新增本机实时速率/累计与 VPS 节点账本双层流量卡片，精简 Gemini 徽章为仅异常显示「Gemini 待修」。
- **AI 链路、DNS 预热与部署加固**：
  - `learned-bulk` 启动加载与渲染统一传入真实 `base_domains` 并过滤集群/AI/CF 域名，剔除后立即自愈回写防止双重 CF。
  - `ai_learner` 放行同主域独立 AI 子域、支持 `:7899/https/<host>` 本地加速网关种子与完整元数据上报；`smart_proxy` 增加脱敏限频失败摘要日志。
  - `anti-cn-guard` 补齐 `aicode.googleapis.com` 共 7 域 GFE 粘性锁与非空表回填；`ai-egress-warmer` 预热与 `Unbound` `cache-min-ttl=180` 闭环；`update-isp-geo` 支持双栈三网 CIDR 跨运营商去重（`nginx -t` 零警告）。
  - `sing-box` 精准 `LogFilterPatterns` 降噪，`deploy.py` 流式 tar 显式写入真实 `mtime` 并使用 `--no-same-owner`，`/etc/sing-box/config.json` 保持 `root:sing-box 0640`；新增项目级 `AGENTS.md`。
- **测试覆盖**：补充 `test_solo_ai_primary_hysteria2_and_hy2_quic_windows`、`TestSelfUpdater`、双栈去重、AI 预热及 `v1.3.8` 双语发版说明提取校验。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.7 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.5 MB`） |
| `kuroshio-server-bundle.tar.gz` | Linux 全架构 | 服务端脚本、渲染器与控制台前端升级包（供在线自更新使用） |
| `*.sha256` | 全平台 | 上述全部安装包、二进制与升级包的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **Solo-Mode Hysteria2 AI Primary with Orthogonal TCP Escape & QUIC Receive Windows**:
  - Added `[routing].solo_ai_primary` (`"reality"` default / `"hysteria2"`) in `kuroshio_lib/schema.py` (100% backward-compatible with existing configs and non-GIA solo nodes) and documented it in `cluster.example.toml`.
  - In `kuroshio_lib/renderer.py`, when `relays = []` and `solo_ai_primary = "hysteria2"`, `🛡️ AI 零丢包自动容灾` prefers `Hysteria2 UDP` first (with `Reality TCP` backup and 0% CF WS) while `🛡️ AI 异构逃生专组` (`:7895`) flips orthogonally to `Reality TCP` first; `🤖 AI 服务` exposes both `Reality` and `Hysteria2` for manual selection, and `⚡ 实时远程直出` keeps `Reality TCP` first to prevent TURN `error 437` drops.
  - Added Mihomo native QUIC receive-window tuning (`8M / 16M / 20M / 32M`) to every rendered `type: hysteria2` node.
- **One-Click Self-Updates on Both Server & macOS Client**:
  - Added `server/landing/kuroshio-self-update.py` (triggered via `kuroshio-self-update.path`/`.service` while keeping `kuroshio-console.service` sandboxed under `ProtectSystem=strict` + `NoNewPrivileges=yes`, with automatic rollback), `console-rs/src/update.rs` (`/console/api/update/*`), and CI-packaged `kuroshio-server-bundle.tar.gz` with strict URL allowlisting, path-traversal blocking, and secret redaction.
  - Added `gateway-rs/src/updater.rs` and menu bar check/install update controls (SHA-256 + `codesign --verify --deep --strict`, detached atomic swap and rollback), plus enhanced `deploy.py update` and `backup` commands.
- **Security Hardening & Dual-Layer Traffic Overview**:
  - Fixed unauthenticated metadata exposure on `GET /console/api/auth/status` (`build_public_meta` + `Cache-Control: no-store`) and added Bearer-authenticated read-only `/console/api/traffic-ledger/summary`.
  - Added dual-layer local live/cumulative throughput and VPS node ledger cards in the macOS menu bar app; simplified the Gemini badge to appear only when attention is needed.
- **AI Routing, DNS Pre-Warming & Deployment Hardening**:
  - `learned-bulk` now passes real `base_domains` during load/render and self-heals by removing cluster/AI/CF domains to prevent double-CF loops.
  - `ai_learner` allows independent AI subdomains under the same root domain, supports `:7899/https/<host>` local accelerator seeds, and reports complete metadata; `smart_proxy` adds redacted rate-limited failure summaries.
  - `anti-cn-guard` backfills all 7 default Google GFE sticky hosts (including `aicode.googleapis.com`); `ai-egress-warmer` aligns with `Unbound` `cache-min-ttl=180`; `update-isp-geo` deduplicates overlapping dual-stack ISP CIDRs (`nginx -t` zero warnings).
  - Tightened `sing-box` `LogFilterPatterns`, preserved real `mtime` with `--no-same-owner` in `deploy.py` tar streaming, kept `/etc/sing-box/config.json` at `root:sing-box 0640`, and added repository `AGENTS.md`.
- **Tests**: Added `test_solo_ai_primary_hysteria2_and_hy2_quic_windows`, `TestSelfUpdater`, dual-stack dedup, AI warmer, and `v1.3.8` bilingual release notes tests.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.7 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.5 MB`) |
| `kuroshio-server-bundle.tar.gz` | Linux (all arches) | Server scripts, renderer & Console frontend bundle for online self-update |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.3.7] - 2026-12-25

### 简体中文

#### ✨ 核心更新
- **精确集群 FQDN 匹配（不覆盖根域其他子域名）**：
  - `kuroshio_lib/renderer.py` 移除根域通配规则 `DOMAIN-SUFFIX,{base_domain},DIRECT` 与 `+.{base_domain}`，改为按实际启用节点动态生成精确集群 FQDN 列表（`edge`、`landing`、含 IPv6 时的 `ipv6`、含中转时的 `relay_floating` / `relay_floating_v6` 及各中转节点 `fqdn`/`v6_fqdn`），分别写入 `rules`（`DOMAIN,<fqdn>,DIRECT`）、`sniffer.skip-domain`、`dns.fake-ip-filter` 和 `dns.nameserver-policy`，避免误放行根域下的其他业务子域名；同步移除 `public_bypass_plus` 对 `base_plus` 的过滤。
  - `gateway-rs/src/net_guard.rs`（`matches_local_profile_content`）兼容精确匹配 `domain,{landing_host},direct` 与 `domain,{edge_host},direct`，同时保留旧 `domain-suffix` 规则向后兼容。
- **订阅规则全面查漏补缺**：
  - **本地/组播与 IPv6 保留地址直连**：在 `1.1.1.1/32` 之前补齐 `169.254.0.0/16`、`224.0.0.0/4`、`::1/128`、`fc00::/7`、`fe80::/10`、`ff00::/8` 的 `DIRECT,no-resolve` 规则，并在 `tun.route-exclude-address` 补齐 `224.0.0.0/4` 与 `ff00::/8`。
  - **动态学习 AI 域名阻断 QUIC**：在 `RULE-SET,learned-ai-landing` 前补齐 `learned-ai-{landing,relay,cf}` 的 `UDP:443 REJECT` 规则。
  - **STUN/TURN 实时远程直出补全**：在 `proxy` 的 `UDP:443 REJECT` 之前补齐 `stun1~4.l.google.com` 与 `AND,((RULE-SET,proxy),(DST-PORT,{3478,5349,19302-19309}))` → `⚡ 实时远程直出`。
  - **AI 域名库与 QUIC 阻断解耦去重**：扩展 `ai_service_suffixes` 至 41 个常用 AI 服务域名（覆盖 OpenAI/Sora、Anthropic/Claude、Google AI/Gemini/Antigravity、Cursor、Windsurf/Codeium、xAI/Grok、Perplexity、OpenRouter、Groq、Mistral、Cohere、Together、Fireworks、Cerebras、Poe、Replicate、Hugging Face 等），独立于 `media_apps_via_landing` 输出 `UDP:443 REJECT` 并通过 `seen_quic_doms` 消除跨段落重复规则；保持 `youtubei.googleapis.com`、`youtube.googleapis.com` 与 `bulk_rule` 位于 AI 规则之前。
  - **大流量与流媒体 CDN 分流补全**：`bulk_rule` 新增 `pkg-containers.githubusercontent.com`、`static.rust-lang.org`；`media_apps_via_landing` 新增 `ytimg.com`、`nflxvideo.net`、`nflximg.net`、`nflxso.net`、`cdninstagram.com`、`tiktokv.com`、`tiktokcdn.com`、`muscdn.com`、`discord.gg`、`discord.media`、`discordapp.net`、`twitch.tv`、`ttvnw.net`、`disneyplus.com`、`dssott.com`、`bamgrid.com`、`vimeo.com`、`vimeocdn.com`（其中 `nflxvideo.net`、`tiktokv.com`、`tiktokcdn.com`、`cdninstagram.com`、`ttvnw.net`、`ytimg.com` 同步加入 `UDP:443 REJECT`）。
  - **DNS 分流与 `fake-ip-filter` 补全**：`nameserver-policy` 新增 `rule-set:learned-ai-direct`、精确 `cluster_fqdns`、`captive.apple.com`、`connectivitycheck.gstatic.com`、`+.msftconnecttest.com`、`+.msftncsi.com` 走国内 DoH；`fake-ip-filter` 新增 `+.home.arpa`、`+.internal`、`+.ts.net`、`time.*.apple.com`、`time.*.gov`、`time.*.edu.cn`、`+.ntp.org.cn`、`pool.ntp.org`、`localhost.sec.qq.com`、`localhost.work.weixin.qq.com` 与 `stun1~4.l.google.com`。
- **测试与安全扫描同步**：
  - `tests/test_kuroshio.py` 更新精确集群 FQDN 校验，补充上述 7 项规则顺序与 `rules:` 零重复断言，并纳入 `v1.3.7` 双语发版说明检查。
  - `scripts/check_secrets.py` 在 `ALLOWED_NETS` 中加入 RFC 5771 IPv4 组播段 `224.0.0.0/4`，消除新规则误报。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.7 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.5 MB`） |
| `*.sha256` | 全平台 | 上述全部安装包与二进制的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **Exact Cluster FQDNs (No Root-Domain Wildcard Bypass)**:
  - Replaced `DOMAIN-SUFFIX,{base_domain},DIRECT` and `+.{base_domain}` in `kuroshio_lib/renderer.py` with dynamically generated exact `cluster_fqdns` (`edge`, `landing`, `ipv6` when enabled, `relay_floating`/`relay_floating_v6` when relays exist, plus each relay's `fqdn`/`v6_fqdn`) across `rules` (`DOMAIN,<fqdn>,DIRECT`), `sniffer.skip-domain`, `dns.fake-ip-filter`, and `dns.nameserver-policy`, preventing unrelated subdomains under the root domain from being forced direct. Removed the legacy `base_plus` filter from `public_bypass_plus`.
  - Updated `matches_local_profile_content` in `gateway-rs/src/net_guard.rs` to match exact `domain,{landing_host},direct` and `domain,{edge_host},direct` rules while retaining `domain-suffix` compatibility for older profiles.
- **Comprehensive Subscription Rule Audit Fixes**:
  - **Local/Multicast & IPv6 Reserved Direct Rules**: Added `DIRECT,no-resolve` rules for `169.254.0.0/16`, `224.0.0.0/4`, `::1/128`, `fc00::/7`, `fe80::/10`, and `ff00::/8` before `1.1.1.1/32`, plus `224.0.0.0/4` and `ff00::/8` in `tun.route-exclude-address`.
  - **Learned AI Rule-Set QUIC Block**: Added `UDP:443 REJECT` rules for `learned-ai-{landing,relay,cf}` ahead of `RULE-SET,learned-ai-landing`.
  - **Complete STUN/TURN Realtime Routing**: Added `stun1~4.l.google.com` and `AND,((RULE-SET,proxy),(DST-PORT,{3478,5349,19302-19309}))` → `⚡ 实时远程直出` ahead of the `proxy` `UDP:443 REJECT` rule.
  - **Expanded AI Domain List & Deduplicated QUIC Blocking**: Expanded `ai_service_suffixes` to 41 AI domains (OpenAI/Sora, Anthropic/Claude, Google AI/Gemini/Antigravity, Cursor, Windsurf/Codeium, xAI/Grok, Perplexity, OpenRouter, Groq, Mistral, Cohere, Together, Fireworks, Cerebras, Poe, Replicate, Hugging Face, etc.), emitted `UDP:443 REJECT` independently of `media_apps_via_landing` with cross-section deduplication (`seen_quic_doms`), and kept `youtubei.googleapis.com`, `youtube.googleapis.com`, and `bulk_rule` ahead of AI rules.
  - **Bulk & Streaming CDN Offload**: Added `pkg-containers.githubusercontent.com` and `static.rust-lang.org` to `bulk_rule`, plus `ytimg.com`, `nflxvideo.net`, `nflximg.net`, `nflxso.net`, `cdninstagram.com`, `tiktokv.com`, `tiktokcdn.com`, `muscdn.com`, `discord.gg`, `discord.media`, `discordapp.net`, `twitch.tv`, `ttvnw.net`, `disneyplus.com`, `dssott.com`, `bamgrid.com`, `vimeo.com`, and `vimeocdn.com` to `media_apps_via_landing` (with `UDP:443 REJECT` for `nflxvideo.net`, `tiktokv.com`, `tiktokcdn.com`, `cdninstagram.com`, `ttvnw.net`, and `ytimg.com`).
  - **DNS Policy & `fake-ip-filter` Additions**: Added `rule-set:learned-ai-direct`, exact `cluster_fqdns`, `captive.apple.com`, `connectivitycheck.gstatic.com`, `+.msftconnecttest.com`, and `+.msftncsi.com` to domestic DoH `nameserver-policy`; added `+.home.arpa`, `+.internal`, `+.ts.net`, `time.*.apple.com`, `time.*.gov`, `time.*.edu.cn`, `+.ntp.org.cn`, `pool.ntp.org`, `localhost.sec.qq.com`, `localhost.work.weixin.qq.com`, and `stun1~4.l.google.com` to `fake-ip-filter`.
- **Tests & Secret Scanner**:
  - Updated `tests/test_kuroshio.py` to assert exact cluster FQDNs, rule ordering, zero duplicate rules, and `v1.3.7` bilingual release notes extraction.
  - Added RFC 5771 IPv4 multicast CIDR `224.0.0.0/4` to `ALLOWED_NETS` in `scripts/check_secrets.py`.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.7 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.5 MB`) |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.3.6] - 2026-12-25

### 简体中文

#### ✨ 核心更新
- **订阅为唯一规则源（Subscription-First Gateway）**：
  - `gateway-rs/src/smart_proxy.rs` 移除硬编码国内/业务直连名单（`STATIC_BYPASS_SUFFIXES`、`NEVER_BYPASS_AS_DOMESTIC`）、硬编码 AI 域名表（`NEVER_DIRECT_SUFFIXES`）以及 `extra_no_proxy` / 集群基础域名 / 系统 `ExceptionsList` 绕过拦截，仅保留 `localhost`、私网 IP、单标签内网名与 `.local/.lan/.internal/.home.arpa` 防自环护栏，所有公网流量 100% 交给上游 Mihomo 按当前激活订阅分流。
  - 新增动态订阅规则快照（`SubscriptionRuleSnapshot`），从 Mihomo API（`GET /configs`、`GET /rules`、`GET /providers/rules`）及运行时配置中的小型域名规则集按原始顺序编译加载，并实时探测 `7895` 异构逃生端口是否开启——在切到 `direct` 模式或无 `7895` 的外部订阅时自动关闭对冲，在订阅切换、热重载和网络自愈时自动刷新。
  - 修复 Mihomo 处于 `healthy` 健康状态时单站请求偶发失败越权写入 `host_direct_cache` 静默切直连绕过订阅的问题；仅在 `PortClosed` / `ProxyUnhealthy` 上游真故障时启用熔断直连保底。
  - `gateway-rs/src/net_guard.rs` 与 `client/install_client.py` 瘦身 `BASE_NO_PROXY` / 提示 `NO_PROXY`（仅留本机与私网防自环项）；`steer_system_proxy()` 主动清理历史写入 macOS 系统代理绕过列表的集群基础域名与 `extra_no_proxy`；`probe_mihomo_groups()` 与 `mihomo.rs` 动态发现当前激活订阅的策略组（外部订阅自动展示最多 4 个顶层非隐藏策略组与实时延迟）。
- **多集群自动跟随与外部订阅零侵入兼容**：
  - `client/install_client.py` 支持多集群配置幂等合并（迁移旧单集群顶层配置并保留用户偏好）。
  - `gateway-rs`（`main.rs`、`net_guard.rs`、`ai_learner.rs`）与 SwiftUI 菜单栏（`Models.swift`、`MenuBarView.swift`、`GatewayStore.swift`）自动识别 Clash Verge 当前激活集群并隔离 ISP 优选状态与 AI 自动学习，菜单栏实时显示“自动跟随 · N 集群”或外部订阅提示；切到外部订阅时自动暂停 Kuroshio 专属优选同步与上报。
- **跨平台实时远程稳定性升级**：
  - `kuroshio_lib/renderer.py` 将 `⚡ 实时远程直出` 第 1 顺位切换为 `Reality 极稳直出 (TCP:10443, xudp)`（`Hysteria2` 作为第 2 顺位备用），并为落地机（`vless-reality-in` / `hy2-in`）与中转机（`relay-reality-in` / `relay-hy2-in` 及桥接 inbound）统一补齐 `"udp_timeout": "5m"` 与 `"tcp_keep_alive": "15s"`，消除 Google TURN 每 2 分钟 `error 437` 断流与晚高峰建连抖动。
- **测试覆盖**：补充订阅驱动绕过边界、动态规则快照顺序/规则集/`direct` 模式、`build_no_proxy` 瘦身及外部订阅策略组自动发现等 Rust 单元测试与 `v1.3.6` 双语发版说明校验。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.7 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.5 MB`） |
| `*.sha256` | 全平台 | 上述全部安装包与二进制的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **Subscription-First Gateway (Single Source of Truth)**:
  - Removed hardcoded domestic/business and AI host lists (`STATIC_BYPASS_SUFFIXES`, `NEVER_BYPASS_AS_DOMESTIC`, `NEVER_DIRECT_SUFFIXES`) plus `extra_no_proxy`, cluster base-domain, and macOS `ExceptionsList` bypass matching from `gateway-rs/src/smart_proxy.rs`. Only loopback, private IPs, single-label intranet hostnames, and `.local/.lan/.internal/.home.arpa` bypass Mihomo; all public domains strictly follow the active subscription.
  - Added dynamic `SubscriptionRuleSnapshot` loading ordered rules from Mihomo (`GET /configs`, `GET /rules`, `GET /providers/rules`) and small domain rule-set files, checking live availability of the hedged listener (`7895`), automatically disabling hedging in `direct` mode or on external subscriptions, and refreshing on profile switch, hot-reload, and network healing.
  - Stopped caching per-host `DIRECT` bypasses on isolated upstream failures while Mihomo is `healthy`; direct fallback now engages strictly when upstream is `PortClosed` / `ProxyUnhealthy`.
  - Trimmed `BASE_NO_PROXY` and `install_client.py` `NO_PROXY` hints to anti-loop local entries only, proactively cleaned legacy cluster/custom bypass domains from macOS System Proxy settings in `steer_system_proxy()`, and made `probe_mihomo_groups()` plus `mihomo.rs` dynamically discover proxy groups for both Kuroshio and third-party external subscriptions.
- **Multi-Cluster Auto-Follow & Zero-Intrusion External Profile Support**:
  - `client/install_client.py` now idempotently merges multi-cluster client configs while migrating legacy single-cluster entries and preserving user preferences.
  - `gateway-rs` and the SwiftUI menu bar app automatically detect the active Clash Verge cluster, isolate ISP state and AI learning per cluster, display multi-cluster/external-profile status badges, and automatically pause Kuroshio ISP sync and telemetry on external subscriptions.
- **Cross-Platform Realtime Remote Stability**:
  - Reordered `⚡ 实时远程直出` in `kuroshio_lib/renderer.py` to prefer `Reality TCP (xudp)` first (with `Hysteria2` as second fallback) and added `"udp_timeout": "5m"` plus `"tcp_keep_alive": "15s"` across landing and relay `sing-box` inbounds to eliminate 2-minute TURN `error 437` disconnects and peak-hour handshake spikes.
- **Tests**: Added Rust unit tests covering subscription-only bypass boundaries, ordered rule snapshots/rule-sets/`direct` mode, minimal `build_no_proxy`, dynamic external-profile group discovery, and `v1.3.6` bilingual release notes.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.7 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.5 MB`) |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.3.5] - 2026-12-24

### 简体中文

#### ✨ 核心更新
- **跨平台低延迟 WebRTC / STUN / TURN 实时远程直出与切网快速容灾（`renderer.py`）**：
  - 新增隐藏纯叶节点自动容灾策略组 `⚡ 实时远程直出`（`type: fallback`、`interval: 20`、`timeout: 1500`、`max-failed-times: 1`、`lazy: false`），按「中转 Hysteria2 UDP 直出 → 中转 Reality TCP 直出 → 落地中转 GIA TCP:443 → 落地直连 Hysteria2 → 落地直连 Reality」分层回退，兼顾 5G / Wi-Fi 切网重连速度与封 UDP / 非 443 端口 Wi-Fi 穿透；
  - 在 `AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,proxy)),REJECT` 之前配置 `turns.goog`、`stun.l.google.com` 及桌面端 `language_server` STUN/TURN 规则，并在 `GEOIP,CN,DIRECT` 之后追加跨平台无进程名规则（`DST-PORT` `3478` / `5349` / `19302-19309` 与排除 `UDP:443` 的 `74.125.0.0/16`、`142.250.0.0/15` UDP 规则），实现 macOS / Windows 与 iOS / Android 移动端同订阅无缝走低延迟中转直出，且不误伤国内音视频与 Google QUIC 拦截，不影响 AI 接口日本原生出口。
- **Rust 网关 `net_guard` 订阅防误重载与实时远程长连保护（`gateway-rs/src/net_guard.rs`）**：
  - 持久化原始未合并订阅摘要 `last_sub_digest` 到 `isp-state.json` 并区分 `missing_local_injections`，彻底修复每隔 15 分钟因对比原始订阅与本地注入后配置而误判 `content_changed=true` 触发 Mihomo 强制热重载、导致实时远程与长连断流的问题；
  - 将 `⚡ 实时远程直出` 加入探测与长连保护组，并将 `turns.goog`、`stun.l.google.com` 加入长连保护后缀；新增 Rust 单元测试覆盖摘要稳定判定。
- **防泄密扫描与测试（`scripts/check_secrets.py`、`tests/test_kuroshio.py`）**：
  - 在 `ALLOWED_SINGLE_IPS` 精确放行 Google 公共 WebRTC/TURN 网段基址 `74.125.0.0` 与 `142.250.0.0`；补齐策略组顺序、跨平台规则顺序与 `v1.3.5` 双语发版说明提取单测。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.7 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.5 MB`） |
| `*.sha256` | 全平台 | 上述全部安装包与二进制的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **Cross-Platform Low-Latency WebRTC / STUN / TURN Realtime Routing & Fast Failover (`renderer.py`)**:
  - Added hidden leaf-only fallback group `⚡ 实时远程直出` (`type: fallback`, `interval: 20`, `timeout: 1500`, `max-failed-times: 1`, `lazy: false`) ordered as relay Hysteria2 UDP → relay Reality TCP → landing via relay GIA TCP:443 → direct landing Hysteria2 → direct landing Reality, optimizing 5G/Wi-Fi handoff recovery and restrictive-Wi-Fi traversal.
  - Placed `turns.goog`, `stun.l.google.com`, and desktop `language_server` STUN/TURN rules before `AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,proxy)),REJECT`, and added process-agnostic cross-platform rules after `GEOIP,CN,DIRECT` (`DST-PORT` `3478` / `5349` / `19302-19309` plus non-443 UDP `74.125.0.0/16` and `142.250.0.0/15`) so mobile (iOS/Android) and desktop clients share the same low-latency relay path without affecting domestic apps, QUIC `UDP:443` blocking, or AI landing egress.
- **Rust Gateway `net_guard` False-Reload Fix & Realtime Stream Protection (`gateway-rs/src/net_guard.rs`)**:
  - Persisted raw unmerged subscription digest `last_sub_digest` in `isp-state.json` and tracked `missing_local_injections` separately, eliminating periodic 15-minute false `content_changed=true` Mihomo forced reloads that disrupted realtime/long-lived sessions.
  - Added `⚡ 实时远程直出` to probe/protected stream groups and `turns.goog` / `stun.l.google.com` to protected host suffixes, with a new Rust unit test covering digest stability.
- **Secret Hygiene & Tests (`scripts/check_secrets.py`, `tests/test_kuroshio.py`)**:
  - Allowlisted exact Google public WebRTC/TURN CIDR base addresses `74.125.0.0` and `142.250.0.0` in `ALLOWED_SINGLE_IPS`, and added assertions for realtime group ordering, cross-platform rule ordering, and `v1.3.5` bilingual release note extraction.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.7 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.5 MB`) |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.3.4] - 2026-12-24

### 简体中文

#### ✨ 核心更新
- **混合智能 TUN 公网直连域名 DNS/嗅探自愈净化**：
  - `renderer.py` 在生成 Clash 模板时将 `routing.direct_bypass_domains` 拆分为公网直连域名与单标签内网后缀，仅将基础域名与内网后缀保留在 `sniffer.skip-domain` / `dns.fake-ip-filter` 中，并为公网直连域名在 `dns.nameserver-policy` 自动下发国内加密 DoH（`dns.alidns.com` / `doh.pub`），解决 TUN 模式下公网直连域名解析与嗅探异常。
  - `gateway-rs/src/net_guard.rs` 新增 `sanitize_tun_direct_bypass_domains`，在启用 TUN 与订阅热重载合并时自动清理运行时 YAML 中历史残留的公网直连域名跳过项，并在配置发生净化改写时自动通过 `PUT /configs?force=true` 热重载（失败回退 `PATCH /configs`）。
- **中转看门狗跨海丢包与低带宽分层熔断**：
  - `schema.py` 与 `renderer.py` 新增并透传 `relays[].loss_enter_pct`（默认 `15.0`）与 `relays[].loss_exit_pct`（默认 `5.0`）至 `cluster-runtime.json`。
  - `server/landing/relay-watchdog.py` 将跨海 ICMP 丢包采样由 8 包升级为 10 包（10% 精度步进）并收紧二次复核阈值为 `15% / 5%`；在 `_relay_kind_blocked` 中仅针对日常网页通道（`relay`）新增「丢包 `≥ 10%` 且实测带宽 `< max(throttle_enter_mbps * 1.6, 5.0)`」联合熔断，严格隔离保护 `ai` 与 `hedge` 通道不受波及。
- **测试覆盖**：补充 Python 与 Rust 单元测试，覆盖 TUN 公网直连域名净化与看门狗跨海丢包分层熔断逻辑。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.7 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.5 MB`） |
| `*.sha256` | 全平台 | 上述全部安装包与二进制的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **Hybrid Smart-TUN Public Direct-Bypass DNS/Sniffer Self-Healing**:
  - `renderer.py` now splits `routing.direct_bypass_domains` into public domains vs single-label intranet suffixes, keeping only `base_domain` and intranet suffixes in `sniffer.skip-domain` / `dns.fake-ip-filter`, while routing public direct-bypass domains to domestic encrypted DoH (`dns.alidns.com` / `doh.pub`) via `dns.nameserver-policy` to eliminate TUN resolution and sniffing anomalies.
  - Added `sanitize_tun_direct_bypass_domains` in `gateway-rs/src/net_guard.rs` to purge legacy public direct-bypass entries from runtime YAML skip/fake-ip lists during TUN enablement and subscription reloads, triggering `PUT /configs?force=true` when sanitized (falling back to `PATCH /configs`).
- **Tiered Cross-Sea Packet-Loss & Low-Bandwidth Relay Watchdog Circuit Breaker**:
  - Added and forwarded `relays[].loss_enter_pct` (default `15.0`) and `relays[].loss_exit_pct` (default `5.0`) in `schema.py` and `renderer.py` into `cluster-runtime.json`.
  - Upgraded ICMP probes in `server/landing/relay-watchdog.py` from 8 to 10 packets (10% resolution) with tighter `15% / 5%` dual-check hysteresis, and added a combined `loss >= 10% && bw < max(throttle_enter_mbps * 1.6, 5.0)` circuit breaker in `_relay_kind_blocked` strictly for `relay` (general browsing) while keeping `ai` and `hedge` lanes isolated.
- **Tests**: Added Python and Rust unit tests covering TUN direct-bypass sanitization and tiered watchdog circuit-breaking.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.7 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.5 MB`) |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.3.3] - 2026-12-24

### 简体中文

#### ✨ 核心更新
- **混合智能 TUN 自动分流（Hybrid Smart-TUN）与零自环防护**：
  - `schema.py` 与 `renderer.py` 新增可选 `client.tun_enable`（默认 `false` 兼容旧部署），渲染生产级 `tun:` 配置（`stack: mixed`、`auto-route: true`、`strict-route: false`、`endpoint-independent-nat: true`、`dns-hijack: [any:53, tcp://any:53]`），并在 `route-exclude-address` 中内置 7 条私网/链路本地 CIDR 与动态收集的全部落地/中转节点 IPv4 `/32`、IPv6 `/128`。
  - 在 `rules:` 顶部新增 `kuroshio-gatewayd`、`verge-mihomo`、`mihomo` 三条 `AND,((IN-TYPE,TUN),(PROCESS-NAME,...)),DIRECT` 防自环规则及全部节点 `IP-CIDR` / `IP-CIDR6` 直连规则，彻底杜绝 Hysteria2 UDP 跳跃端口自环。
  - 新增 WebRTC/TURN 零 CF 专属路由（`turns.goog`、`stun.l.google.com` -> `🤖 AI 服务`）；`apple_direct_suffixes` 补充 `push.apple.com`；`TLS` 嗅探开启 `override-destination: true`（`skip-domain` 补充 `+.{base_domain}`）；`fake-ip-filter` 补充 `+.turns.goog`、`stun.l.google.com`、`stun.*.*.*`、`turn.*.*`、`dns.alidns.com`、`doh.pub`、`dns.google`、`cloudflare-dns.com`。
- **Rust 本地网关引擎（`kuroshio-gatewayd`）混合 TUN 与物理网卡直连升级**：
  - 新增持久化 TUN 偏好（`tun-mode.json`）及 `POST /__kuroshio_gateway/action/toggle-tun`、`tun-on`、`tun-off` 接口；订阅热重载与动态切换自动合并保留模板节点 IP 与 `proxies:` 中的实时 CF 优选 IP 排除列表；60 秒看门狗与切网自愈自动对齐 TUN 状态并忽略 `utun*` 虚拟网卡。
  - 新增 macOS `IP_BOUND_IF` / `IPV6_BOUND_IF` 物理网卡直连绑定（`connect_direct_tcp`），让国内直连与 CF 种子探测直接走物理网卡、免经 `utun` 二次转发；大流量自动学习白名单补充 `turns.goog` 与 `googleapis.com`；`mihomo.rs` 新增实时 `tun_active_connections` 统计。
- **macOS 原生菜单栏 App（`Kuroshio Gateway.app`）升级**：
  - 菜单栏图标升级为白底圆角徽章 + 深海黑潮蓝海浪（`.original` 原色渲染，深浅色菜单栏均清晰锐利）；
  - 新增「开启混合 TUN / 关闭混合 TUN」一键切换与「代理对齐」入口，策略组标题旁实时展示 TUN 连接数，且仅在实际状态与偏好不一致时告警。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.7 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.5 MB`） |
| `*.sha256` | 全平台 | 上述全部安装包与二进制的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **Hybrid Smart-TUN Auto-Routing & Zero Self-Loop Protection**:
  - Added optional `client.tun_enable` (defaults to `false`) in `schema.py` and `renderer.py` rendering a production `tun:` block (`stack: mixed`, `auto-route: true`, `strict-route: false`, `endpoint-independent-nat: true`, `dns-hijack: [any:53, tcp://any:53]`) with `route-exclude-address` combining 7 private/link-local CIDRs and dynamically collected landing/relay IPv4 `/32` and IPv6 `/128` entries.
  - Added top-level `AND,((IN-TYPE,TUN),(PROCESS-NAME,...)),DIRECT` anti-loop rules for `kuroshio-gatewayd`, `verge-mihomo`, and `mihomo` plus direct `IP-CIDR`/`IP-CIDR6` rules for all cluster node IPs to eliminate Hysteria2 UDP port-hopping loops.
  - Added zero-CF routing for WebRTC/TURN (`turns.goog`, `stun.l.google.com` -> `🤖 AI 服务`), added `push.apple.com` to `apple_direct_suffixes`, enabled `override-destination: true` for `TLS` sniffing (skipping `+.{base_domain}`), and extended `fake-ip-filter` with `+.turns.goog`, `stun.l.google.com`, `stun.*.*.*`, `turn.*.*`, `dns.alidns.com`, `doh.pub`, `dns.google`, and `cloudflare-dns.com`.
- **Rust Local Gateway (`kuroshio-gatewayd`) Hybrid TUN & Physical Interface Binding**:
  - Added persisted TUN preference (`tun-mode.json`) and `POST /__kuroshio_gateway/action/toggle-tun`, `tun-on`, and `tun-off` endpoints; subscription reloads and dynamic toggles preserve node CIDRs and live `proxies:` CF preferred IPs; the 60s watchdog and network-switch healer keep TUN aligned while ignoring `utun*` interfaces.
  - Added macOS `IP_BOUND_IF` / `IPV6_BOUND_IF` binding (`connect_direct_tcp`) so direct outbound connections and CF seed probes bypass `utun` entirely; added `turns.goog` and `googleapis.com` to `BULK_SKIP_HOST_SUFFIXES`; added live `tun_active_connections` reporting in `mihomo.rs`.
- **Native macOS Menu Bar App (`Kuroshio Gateway.app`)**:
  - Upgraded the menu bar icon to a white rounded badge with deep Kuroshio navy waves (`.original` rendering, crisp on both light and dark menu bars).
  - Added one-click Hybrid TUN toggle, a compact proxy-alignment trigger, live TUN connection counts beside the policy group header, and mismatch-only warning badges.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.7 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.5 MB`) |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.3.2] - 2026-12-23

### 简体中文

#### ✨ 核心更新
- **Google Play 规则模式下载阻塞修复**：
  - 在订阅模板 `renderer.py` 新增 11 个 Google Play / CN 相关代理后缀（`googleapis.cn`、`google.cn`、`gstatic.cn`、`googlecnapps.cn`、`googledownloads.cn`、`gvt1-cn.com`、`gvt2-cn.com`、`xn--ngstr-lra8j.com`、`gvt1.com`、`gvt2.com`、`ggpht.com`）的 `UDP:443 REJECT` 与 `🚀 节点选择` 规则（置于 `apple` 与 `direct` 之前），避免 `services.googleapis.cn` 等域名被 `RULE-SET,direct` 误判直连国内 IP 导致商店下载卡住。
  - 在 `dns.nameserver-policy` 为上述 Google Play / CN 域名配置海外 DoH（`https://1.1.1.1/dns-query` 等），并在 `RULE-SET,direct` 与 `RULE-SET,cncidr` 之间补充 `RULE-SET,proxy,🚀 节点选择` 兜底。
  - 在 macOS 本地网关 `gateway-rs/src/smart_proxy.rs` 新增 `NEVER_BYPASS_AS_DOMESTIC`，防止 `*.googleapis.cn` 等域名在智能代理层被误判为国内直连。
- **GitHub Release 下载防劫持与大流量学习白名单加固**：
  - 在 `renderer.py` 将 `release-assets.githubusercontent.com`、`objects.githubusercontent.com`、`codeload.github.com` 规则前置到 `RULE-SET,learned-ai-direct,DIRECT` 之后、`RULE-SET,learned-ai-cf` 之前，彻底避免被 `kuroshio-gatewayd` 动态注入的 `RULE-SET,learned-bulk` 抢先劫持至慢速 Cloudflare WS 节点。
  - 在 `gateway-rs/src/net_guard.rs` 的 `BULK_SKIP_HOST_SUFFIXES` 补充 `githubusercontent.com`、`mzstatic.com`、`cdn-apple.com`、`aaplimg.com`、`xn--ngstr-lra8j.com`、`gvt1.com`、`gvt2.com`，并在 `load_learned_bulk()` 加载历史记录时自动过滤白名单域名。
- **测试覆盖**：补充 Python 与 Rust 单元测试，覆盖 Google Play 与 GitHub 下载规则优先级、`NEVER_BYPASS_AS_DOMESTIC` 豁免及大流量学习白名单。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.7 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.5 MB`） |
| `*.sha256` | 全平台 | 上述全部安装包与二进制的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **Fix Google Play Download Stalls in Rule Mode**:
  - Added `UDP:443 REJECT` and `🚀 节点选择` rules in `renderer.py` for 11 Google Play / `.cn` suffixes (`googleapis.cn`, `google.cn`, `gstatic.cn`, `googlecnapps.cn`, `googledownloads.cn`, `gvt1-cn.com`, `gvt2-cn.com`, `xn--ngstr-lra8j.com`, `gvt1.com`, `gvt2.com`, `ggpht.com`) ahead of `apple` and `direct`, preventing `services.googleapis.cn` from matching `RULE-SET,direct` and resolving to domestic IPs that stall downloads.
  - Added overseas DoH overrides in `dns.nameserver-policy` for those domains, and added `RULE-SET,proxy,🚀 节点选择` between `RULE-SET,direct` and `RULE-SET,cncidr`.
  - Added `NEVER_BYPASS_AS_DOMESTIC` in `gateway-rs/src/smart_proxy.rs` so `*.googleapis.cn` and related hosts are never bypassed as domestic traffic by the local smart proxy.
- **Prevent `learned-bulk` Hijack of GitHub Release Downloads & Harden Bulk Learner**:
  - Moved `release-assets.githubusercontent.com`, `objects.githubusercontent.com`, and `codeload.github.com` in `renderer.py` immediately after `RULE-SET,learned-ai-direct,DIRECT` and ahead of `RULE-SET,learned-ai-cf` so they always precede the dynamically injected `RULE-SET,learned-bulk` rule and bypass slow Cloudflare WS nodes.
  - Extended `BULK_SKIP_HOST_SUFFIXES` in `gateway-rs/src/net_guard.rs` with `githubusercontent.com`, `mzstatic.com`, `cdn-apple.com`, `aaplimg.com`, `xn--ngstr-lra8j.com`, `gvt1.com`, and `gvt2.com`, and filtered skipped entries inside `load_learned_bulk()`.
- **Tests**: Added Python and Rust unit tests covering Google Play & GitHub rule ordering, domestic bypass exemptions, and bulk-learner skip suffixes.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.7 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.5 MB`) |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.3.1] - 2026-12-22

### 简体中文

#### ✨ 核心更新
- **App Store 与 Apple 国内 CDN 直连加速 & 国内 DoH 分流修复**：
  - 订阅模板 `rule-providers` 新增 Loyalsoldier `apple` 规则集（`./ruleset/apple.yaml`，每 24 小时自动更新），弥补 `direct.txt` 不含苹果官方域名导致下载流量误落入 `MATCH` 走中转代理的缺陷。
  - 在 `RULE-SET,direct,DIRECT` 之前新增 13 条核心商店与系统/开发者下载 CDN 后缀直连规则（`itunes.apple.com`、`apps.apple.com`、`mzstatic.com`、`phobos.apple.com`、`updates.cdn-apple.com`、`updates-http.cdn-apple.com`、`swcdn.apple.com`、`appldnld.apple.com`、`oscdn.apple.com`、`cds.apple.com`、`cdsassets.apple.com`、`download.developer.apple.com`、`adcdownload.apple.com`）与 `RULE-SET,apple,DIRECT`，避免 App Store 与 Xcode 等大体积更新消耗专线流量并直接跑满国内 CDN；同时刻意不强行直连 `icloud.com`、`tv.apple.com`、`news.apple.com`、`apple-relay.*` 等可能涉及海外服务或 Private Relay 的域名。
  - 在 Clash/Mihomo `dns` 配置块中新增 `nameserver-policy`，将 `"rule-set:apple"`、`"rule-set:direct"` 与上述 13 个 Apple 下载后缀统一指向国内 DoH（`https://dns.alidns.com/dns-query`、`https://doh.pub/dns-query`），彻底解决此前海外 DoH 将苹果下载域名解析至境外 CDN IP 从而绕过 `GEOIP,CN` 的问题。
  - 补充 `tests/test_kuroshio.py` 对 `apple` 规则集、直连后缀顺序与 `nameserver-policy` 的单元测试断言。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.7 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.5 MB`） |
| `*.sha256` | 全平台 | 上述全部安装包与二进制的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **Direct Routing & China DoH Policy for App Store & Apple Download CDNs**:
  - Added the Loyalsoldier `apple` rule-provider (`./ruleset/apple.yaml`, updated every 24h) to the Clash/Mihomo subscription template to close the gap where `direct.txt` omits official Apple domains and caused downloads to fall through to `MATCH` over relays.
  - Added 13 direct `DOMAIN-SUFFIX` rules for App Store and OS/developer update CDNs (`itunes.apple.com`, `apps.apple.com`, `mzstatic.com`, `phobos.apple.com`, `updates.cdn-apple.com`, `updates-http.cdn-apple.com`, `swcdn.apple.com`, `appldnld.apple.com`, `oscdn.apple.com`, `cds.apple.com`, `cdsassets.apple.com`, `download.developer.apple.com`, `adcdownload.apple.com`) plus `RULE-SET,apple,DIRECT` ahead of `RULE-SET,direct,DIRECT` so large App Store and Xcode downloads use local domestic CDNs directly without consuming relay quota; intentionally leaves `icloud.com`, `tv.apple.com`, `news.apple.com`, and `apple-relay.*` untouched.
  - Added `dns.nameserver-policy` routing `"rule-set:apple"`, `"rule-set:direct"`, and all 13 Apple download suffixes through domestic DoH (`https://dns.alidns.com/dns-query`, `https://doh.pub/dns-query`), preventing foreign DoH from returning overseas CDN IPs that bypass `GEOIP,CN`.
  - Added unit test assertions in `tests/test_kuroshio.py` covering the `apple` rule-provider, direct rule ordering, and `nameserver-policy`.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.7 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.5 MB`) |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.3.0] - 2026-12-21

### 简体中文

#### ✨ 核心更新
- **路由与下载提速、AI 容灾 100% 零 CF & CF 优选防污染**：
  - 将 GitHub 下载域名（`release-assets.githubusercontent.com`、`objects.githubusercontent.com`、`codeload.github.com`）切回 `🚀 节点选择` 走中转专线高速下载；将 `downloads.claude.ai`、`dl.google.com`、`vscode.download.prss.microsoft.com`、`download.visualstudio.microsoft.com`、`drive.google.com`、`photos.google.com`、`dropbox.com`、`dropboxusercontent.com`、`mega.nz` 等大文件/网盘域名补充至 `📺 视频与大流量分流`。
  - `📺 视频与大流量分流` 默认首选调整为 `📺 视频大流量自动选快`（并新增 `🚀 节点选择` 备选），`🧭 落地直连极速容灾` 由 `fallback` 升级为 `url-test`（`interval: 60`、`timeout: 1800`、`tolerance: 40`、`max-failed-times: 1`），避免高丢包直连节点死锁。
  - `🛡️ AI 零丢包自动容灾` 与 `🛡️ AI 异构逃生专组` 彻底移除 Cloudflare WS 节点，消除长思考推理触发 Cloudflare `100s` `524` 超时断流隐患。
  - `update-cf-sub.py` 新增 `MAX_VALID_CLIENT_RTT_MS = 450ms` 过滤劣化遥测样本（`UNVERIFIED_SEED_PENALTY_MS` 收敛至 `350ms`），并严格隔离 `ct` / `cmcc` / `cu` 三网评分，防止单网劣化样本污染全局优选池。
  - 订阅模板开启 `sniffer`（动态跳过内网直连域）、动态扩充 `dns.fake-ip-filter`、顶部补齐 DoH 与 RFC1918 内网 CIDR 直连防死锁规则，并在前段补齐 25+ 高频海外/AI/视频/云盘域名 `UDP:443` QUIC-in-QUIC 屏蔽（不涉及 `telegramcidr`）。
- **`h2mux` 桥接中转、跨海高丢包熔断与表级防火墙加固**：
  - `ipv4_nat_bridge` 中转升级为 `sing-box` 持久 `h2mux` 复用桥接，新增跨海高丢包熔断机制、完整中转 systemd 单元、回环探针及 ISP Geo 自动部署。
  - 落地与全部中转机 `nftables.conf` 移除 `flush ruleset`，升级为表级刷新 + `table inet raw`（`lo notrack`）保护 Fail2ban `f2b-table`；补齐双向对称 TCP MSS 钳制（IPv4 `<= 1360` / IPv6 `<= 1340`）及双栈中转 `forward` 最小权限（`policy drop` + 仅放行 `ct status dnat meta l4proto udp th dport 443`）。
  - 自动渲染并部署 `ssh.service.d/oom.conf`（`OOMScoreAdjust=-1000`）与 `nftables.service.d/override.conf`。
- **纯 Rust 运维管制台（`kuroshio-console`）重大升级**：
  - 恢复完整遥测波形图、中转探针卡片 `24h` 迷你趋势线、五生态防送中矩阵、实时节点 URI 一键复制与四列对齐网格布局。
  - 升级复用连接稳态带宽探针，修复 `sub_dir` 已包含 `sub_token` 时的 `nodes.txt` 路径解析问题。
- **macOS 原生菜单栏 App（`Kuroshio Gateway.app`）升级**：
  - 菜单栏托盘升级为 `18pt` 简洁单色黑潮海浪模板图标，弹窗实时展示活跃 AI 隧道连接，支持 macOS 系统代理自动接管；加固 `7895` 对冲监听端口注入检测（同时匹配端口防重复注入）。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.7 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.5 MB`） |
| `*.sha256` | 全平台 | 上述全部安装包与二进制的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **GitHub Download Acceleration, 100% Zero-CF AI Failover & CF Telemetry Hygiene**:
  - Routed GitHub download domains (`release-assets.githubusercontent.com`, `objects.githubusercontent.com`, `codeload.github.com`) back to `🚀 节点选择` for full relay-line throughput, while offloading bulk/cloud-drive domains (`downloads.claude.ai`, `dl.google.com`, `vscode.download.prss.microsoft.com`, `download.visualstudio.microsoft.com`, `drive.google.com`, `photos.google.com`, `dropbox.com`, `dropboxusercontent.com`, `mega.nz`) to `📺 视频与大流量分流`.
  - Defaulted `📺 视频与大流量分流` to `📺 视频大流量自动选快` (with `🚀 节点选择` added as a manual option) and upgraded `🧭 落地直连极速容灾` from `fallback` to `url-test` (`interval: 60`, `timeout: 1800`, `tolerance: 40`, `max-failed-times: 1`) to avoid pinning traffic to high-loss direct paths.
  - Removed Cloudflare WS nodes from both `🛡️ AI 零丢包自动容灾` and `🛡️ AI 异构逃生专组` to eliminate Cloudflare's 100s `524` timeout risk during long reasoning requests.
  - Added `MAX_VALID_CLIENT_RTT_MS = 450ms` outlier filtering in `update-cf-sub.py` (with `UNVERIFIED_SEED_PENALTY_MS` lowered to `350ms`) and strictly isolated `ct` / `cmcc` / `cu` client telemetry buckets.
  - Enabled `sniffer` (dynamically skipping direct bypass domains), expanded `dns.fake-ip-filter` dynamically from config, added top-level DoH and RFC1918 LAN direct rules, and pre-positioned 25+ `UDP:443` QUIC-in-QUIC rejection rules (excluding `telegramcidr`).
- **`h2mux` Relay Bridge, Cross-Sea Loss Circuit Breaker & Table-Scoped `nftables` Hardening**:
  - Upgraded `ipv4_nat_bridge` relays to a persistent `sing-box` `h2mux` bridge with cross-sea high-loss circuit breaking, complete relay systemd units, loopback probe hairpin fixes, and automatic ISP Geo snippet provisioning.
  - Replaced `flush ruleset` with table-scoped flushes plus `table inet raw` (`lo notrack`) across landing and relay `nftables.conf` to preserve Fail2ban's `f2b-table`; added symmetric TCP MSS clamping (`<= 1360` IPv4 / `<= 1340` IPv6) and least-privilege `forward` rules (`policy drop` + `ct status dnat meta l4proto udp th dport 443 accept`) on dual-stack relays.
  - Automatically renders and deploys `ssh.service.d/oom.conf` (`OOMScoreAdjust=-1000`) and `nftables.service.d/override.conf`.
- **Pure-Rust Ops Console (`kuroshio-console`) Upgrades**:
  - Restored full telemetry waveforms, relay probe cards with 24h sparklines, the 5-ecosystem geo matrix, live single-node URI copying, and aligned 4-column ledger layouts.
  - Improved reused-connection steady bandwidth probing and fixed `nodes.txt` path resolution when `sub_dir` already includes `sub_token`.
- **Native macOS Menu Bar App (`Kuroshio Gateway.app`) Upgrades**:
  - Crisp 18pt monochrome wave template menu bar icon, live active AI tunnel connection list, automatic macOS system proxy takeover, and port-aware duplicate-guard for the `7895` hedged escape listener.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary (~`1.7 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary (~`1.5 MB`) |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.2.0] - 2026-12-17

### 简体中文

#### ✨ 核心更新
- **全库去地域硬编码 & 全链路自动地域识别**：
  - 移除默认配置、示例、子域名、AI 学习路由与管制台中的 `jp` / `hk` / `东京` / `香港` / `TOKYO / NRT` 硬编码；默认子域改为 `node.<domain>`、`relay.<domain>`，中转节点改为 `relay1..N`，AI 路由改为 `landing_first` / `relay_direct` / `cf_opt` / `direct`（服务端兼容旧别名 `jp_gia` / `hk_gia`）。
  - 新增零依赖模块 `kuroshio_lib/geo.py` 与 CLI 子命令 `./deploy.py detect -c cluster.toml [--write]`；`./deploy.py apply`（非 `--dry-run`）会在渲染前通过 SSH 自动探测每台 VPS 的出口国家/地区码（ISO-3166-1）、Unicode 国旗 Emoji 与最近 Cloudflare 机房 IATA `colo`，自动填充全部 `AUTO` / `auto` 字段。
  - **运行期自发现**：`anti-cn-guard`、`kuroshio-relay-probe`、`relay-watchdog`、`update-cf-sub` 与 `kuroshio-console` 均支持运行期自动识别并动态更新管制台顶部地域徽标、目标 `colo` 与订阅节点国旗（即使完全离线渲染部署，全球任意地区 VPS 如美/新/德/日/港/韩/欧均开箱即用）。
- **App 图标升级为黑潮海浪 Logo**：
  - `Kuroshio Gateway.app` 的 `AppIcon.icns` 与菜单栏弹窗顶部徽标改为基于仓库 `assets/logo.png` 高精度插值渲染（保留透明圆角），顶部系统托盘继续使用简洁单色 SF Symbol。
- **路由严格优先级修复 & 避免 Cloudflare 抖动卡顿**：
  - `⚡ 自动最优` 与 `🛡️ AI 零丢包自动容灾` 改为严格 `fallback` 顺序（**中转专线 → 落地原生直连 Hy2/Reality → CF 优选最后灾备**），防止 CF 免费节点空载 ping 较低时劫持日常网页与 AI 流量。
  - `🧭 落地直连极速容灾` 调整为 `Hysteria2 → Reality → CF 优选`，并成为 `📺 视频与大流量分流` 默认首项。
  - `relay3`（30M 不限流量保底节点）默认 `ai_exclusive = false`，避免在主力中转限速后将低延迟普通网页浏览踢出专线（仍保留显式设为 `true` 的能力）。
- **双层大流量自动分流 & `≥ 20 MB` 无损学习**：
  - 扩充 15 条云对象存储/主流模型与包镜像 `DOMAIN-SUFFIX`（`s3.amazonaws.com`、`storage.googleapis.com`、`blob.core.windows.net`、`download.pytorch.org`、`registry.npmjs.org`、`repo.anaconda.com` 等）及 10 条下载器 `PROCESS-NAME`（`aria2c`、`Motrix`、`Downie`、`yt-dlp` 等）规则，第 0 字节直达 `📺 视频与大流量分流`。
  - `kuroshio-gatewayd` 新增本地规则集端点 `GET /__kuroshio_gateway/rules/learned-bulk.yaml` 与每 5 秒无损巡检：当陌生非 AI/非核心交互网页域名在中转专线上下载 **≥ 20 MB** 时，**不掐断当前连接**，自动写入 `learned-bulk` 并毫秒级热重载至 Mihomo，让后续并发分块与断点续传自动切入大流量出口。
- **修复 macOS Release 流水线并新增 `.dmg` 安装包**：
  - CI macOS runner 由已下线的 `macos-14` 升级为 `macos-latest`，重构为单次原子 `publish-release` 任务，避免出现半成品 Release 或重复的 `Full Changelog`。
  - 新增 `Kuroshio-Gateway-macOS-arm64.dmg`（拖拽安装镜像）与 `Kuroshio-Gateway-macOS-arm64.zip` 自动构建及双语 Release 说明自动提取。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **原生菜单栏网关 App 拖拽安装包（推荐）**，打开后拖入 `Applications` |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 免镜像压缩包（含 `Kuroshio Gateway.app`） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.4 MB`） |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 落地机纯 Rust 超轻量运维管制台二进制（约 `1.2 MB`） |
| `*.sha256` | 全平台 | 上述全部安装包与二进制的 SHA-256 校验文件 |

> **macOS 首次打开提示**：由于开源 Release 使用 ad-hoc 代码签名（未经过 Apple 付费公证），若首次双击提示“已损坏”或“无法验证开发者”，请在终端执行一次：
> ```bash
> xattr -cr "/Applications/Kuroshio Gateway.app"
> open -a "Kuroshio Gateway"
> ```

---

### English

#### ✨ Highlights
- **Region-Agnostic Naming & End-to-End Auto Geo-Detection**:
  - Removed hardcoded `jp` / `hk` / `TOKYO / NRT` assumptions across defaults, examples, subdomains, AI routes, and the Ops Console. Defaults now use `node.<domain>`, `relay.<domain>`, `relay1..N`, and canonical AI routes `landing_first` / `relay_direct` / `cf_opt` / `direct` (legacy `jp_gia` / `hk_gia` remain accepted as backwards-compatible aliases).
  - Added zero-dependency `kuroshio_lib/geo.py` and `./deploy.py detect -c cluster.toml [--write]`. Running `./deploy.py apply` (without `--dry-run`) automatically probes each VPS over SSH to detect ISO-3166-1 country code, Unicode flag emoji, and nearest Cloudflare IATA `colo`, populating all `AUTO` / `auto` fields before rendering.
  - **Runtime Self-Discovery**: `anti-cn-guard`, `kuroshio-relay-probe`, `relay-watchdog`, `update-cf-sub`, and `kuroshio-console` automatically resolve region badges, `target_colo`, and subscription node flags at runtime — works out of the box on VPSs anywhere in the world (US, SG, DE, JP, HK, KR, EU, etc.).
- **Kuroshio Wave Logo for macOS App**:
  - `Kuroshio Gateway.app` now renders `AppIcon.icns` and its popover header icon directly from `assets/logo.png` with high-interpolation scaling (preserving transparent rounded corners).
- **Strict Fallback Priority (Preventing Cloudflare WS Hijack/Lag)**:
  - `⚡ 自动最优` and `🛡️ AI 零丢包自动容灾` now use strict `fallback` ordering (**Relay → Direct Landing Hy2/Reality → CF Preferred last resort**) so low empty-ping Cloudflare WS cannot hijack browsing or AI traffic.
  - `🧭 落地直连极速容灾` prioritizes `Hysteria2 → Reality → CF Preferred` and is now the default entry of `📺 视频与大流量分流`.
  - `relay3` (unlimited 30M backup preset) now defaults to `ai_exclusive = false` so normal low-latency web browsing stays on the relay when higher-tier relays throttle (explicit `ai_exclusive = true` remains supported).
- **Two-Layer Bulk Download Offload & Non-Destructive `>= 20 MB` Auto-Learner**:
  - Added 15 object-storage/mirror `DOMAIN-SUFFIX` rules (`s3.amazonaws.com`, `storage.googleapis.com`, `blob.core.windows.net`, `download.pytorch.org`, `registry.npmjs.org`, `repo.anaconda.com`, etc.) and 10 downloader `PROCESS-NAME` rules (`aria2c`, `Motrix`, `Downie`, `yt-dlp`, etc.).
  - `kuroshio-gatewayd` exposes `GET /__kuroshio_gateway/rules/learned-bulk.yaml` and polls Mihomo every 5s: when an unlisted non-AI, non-core-interactive host downloads **>= 20 MB** through a relay, it is added to `learned-bulk` and hot-reloaded into Mihomo **without closing the active TCP connection**, steering parallel chunks and subsequent downloads to `📺 视频与大流量分流`.
- **Fixed macOS Release Pipeline & Added `.dmg` Installer**:
  - Migrated GitHub Actions macOS jobs from retired `macos-14` to `macos-latest` and unified uploads into a single atomic `publish-release` job with bilingual release notes from `CHANGELOG.md`.
  - Ships both `Kuroshio-Gateway-macOS-arm64.dmg` (drag-to-Applications disk image) and `Kuroshio-Gateway-macOS-arm64.zip` with `.sha256` checksums.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | **Native menu bar gateway drag-and-drop installer (recommended)** |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust lightweight Ops Console binary (~`1.4 MB`) |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust lightweight Ops Console binary (~`1.2 MB`) |
| `*.sha256` | All | SHA-256 checksums for every asset above |

> **First launch on macOS**: Because open-source builds are ad-hoc signed (not notarized), run `xattr -cr "/Applications/Kuroshio Gateway.app"` once if Gatekeeper warns about an unverified developer.

---

## [v1.1.0] - 2026-12-17

### 简体中文

#### ✨ 核心更新
- **新增原生 macOS 菜单栏网关 App（`Kuroshio Gateway.app`）**：
  - 内嵌单进程纯 Rust 引擎 `kuroshio-gatewayd`（整合 `:7898` 智能对冲代理、`:7899` AI 热连接池加速网关、`net_guard` 切网自愈与 `ai_learner` 旁路路由学习），100% 读取 `~/.config/kuroshio-client/config.json` 零硬编码。
  - 原生 SwiftUI 菜单栏界面支持切网刷新、ISP 优选同步、一键免 TUN 修复、脱敏日志查看与动态管制台入口；退出即停引擎并恢复 GUI 代理环境变量，登录自启项采用 `KeepAlive=false`。
- **升级跨平台客户端 AI 加速套件 & `Gemini.app` 免 TUN**：
  - 对齐默认端口：`smart_proxy_port = 7898`、`ai_accel_port = 7899`、`hedged_escape_port = 7895` 与 `route_aliases`。
  - 新增零依赖 `client/ai_accel.py`：ALPN `http/1.1` TLS 复用热池、Prompt Cache `tools` 键排序规范化、macOS `sips` 多模态图片自动瘦身、`>= 32 KB` 请求体 gzip（遇 `400/415/422` 自动回退）与 15s SSE `: kuroshio-keepalive` 防断流心跳。
  - `client/smart_proxy.py` 升级完整 TLS `ClientHello` 缓冲与 `NEVER_DIRECT` 保护；`client/net_guard.py` 支持 macOS `Gemini.app` 免 TUN 配置（`EnableProxyResolver=true, DirectConnection=false`）；`client/install_client.py` 支持 `--mode {auto,app,launchd}` 与 Linux `systemd --user` 三单元守护。
- **服务端动态 Brutal 速率配平与 AI 模型权重 CDN 分流**：
  - 支持保底中转 `ai_exclusive` 独立探针拦截（`/probe/{relay,ai,hedge}-204`）与按当前活跃中转自动重写 `clash*.yaml` / `nodes*.txt` 的 Hysteria2 Brutal `up`/`down` 速率。
  - 前置大体积二进制与 AI 模型权重 CDN 分流（`cdn.hf.co`、`xethub.hf.co`、`r2.cloudflarestorage.com`、`ghcr.io`、`docker.io`、`objects.githubusercontent.com`、`files.pythonhosted.org`、`static.crates.io` 等）及 6 条 `UDP:443 REJECT` 规则。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 拖拽安装包（已补传） |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 压缩包（已补传） |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 纯 Rust 运维管制台二进制 |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 纯 Rust 运维管制台二进制 |
| `*.sha256` | 全平台 | 对应 SHA-256 校验文件 |

> **说明**：初始触发 `v1.1.0` 时因 GitHub Actions `macos-14` runner 下线导致 macOS 安装包未自动附带，现已补传 `.dmg` / `.zip`（建议新用户直接升级至 **`v1.2.0`** 以获取自动地域识别与黑潮 Logo 正式 CI 构建包）。

---

### English

#### ✨ Highlights
- **Native macOS Menu Bar App (`Kuroshio Gateway.app`)**:
  - Bundles the single-process pure-Rust `kuroshio-gatewayd` (`:7898` smart hedged proxy, `:7899` warm TLS AI acceleration gateway, `net_guard` network switch healer, and `ai_learner` out-of-band prober), 100% driven by `~/.config/kuroshio-client/config.json`.
  - SwiftUI menu bar popover provides one-click flush, ISP sync, zero-TUN repair, redacted logs, and dynamic Ops Console shortcut; quitting cleanly stops the engine and restores GUI proxy env (`KeepAlive=false` login item).
- **Upgraded Cross-Platform Client Suite & `Gemini.app` Zero-TUN**:
  - Aligned default ports: `smart_proxy_port = 7898`, `ai_accel_port = 7899`, `hedged_escape_port = 7895`, plus `route_aliases`.
  - Added zero-dependency `client/ai_accel.py` (ALPN `http/1.1` warm TLS pool, prompt-cache `tools` key sorting, macOS `sips` image slimming, `>= 32 KB` gzip with `400/415/422` fallback, and 15s SSE `: kuroshio-keepalive` heartbeats).
  - Upgraded `client/smart_proxy.py` (full TLS `ClientHello` buffering & `NEVER_DIRECT`), `client/net_guard.py` (`Gemini.app` zero-TUN prefs auto-heal), and `client/install_client.py` (`--mode {auto,app,launchd}` and 3 Linux `systemd --user` units).
- **Dynamic Hysteria2 Brutal Rate Rewriting & AI Model-Weight CDN Offload**:
  - Added `ai_exclusive` split-probe support (`/probe/{relay,ai,hedge}-204`) and dynamic active-relay Brutal `up`/`down` rewriting across `clash*.yaml` and `nodes*.txt`.
  - Pre-positioned bulk binary & AI model-weight CDN offload rules (`cdn.hf.co`, `xethub.hf.co`, `r2.cloudflarestorage.com`, `ghcr.io`, `docker.io`, `objects.githubusercontent.com`, `files.pythonhosted.org`, `static.crates.io`, etc.) plus 6 `UDP:443 REJECT` rules.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | Native menu bar gateway `.dmg` installer (backfilled) |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle (backfilled) |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary |
| `*.sha256` | All | SHA-256 checksums |

> **Note**: The original `v1.1.0` macOS CI job failed because GitHub Actions retired the `macos-14` runner. The `.dmg`/`.zip` packages have been backfilled here; upgrading to **`v1.2.0`** is recommended for automatic geo-detection and `macos-latest` CI builds.

---

## [v1.0.0] - 2026-12-16

### 简体中文

#### ✨ 首个开源版本
- **单文件声明式集群编排（`deploy.py`）**：一份 `cluster.toml` 驱动 `1 落地 + 0..N 阶梯中转`（同时支持双栈 DNAT 与纯 IPv4 VPC/NAT 桥接），纯 Python 3.9+ 标准库实现（内置 RFC 7748 X25519 Reality 公私钥离线派生与 TOML 解析器）。
- **纯 Rust 超轻量运维管制台（`kuroshio-console`）**：静态 musl 链接约 `1.4 MB`，运行内存 `< 2 MB`，零外部数据库，内置浅色和纸/深色墨韵双主题单页前端、动态 `1+N` 流量账本、`24h @ 2m` + `7d @ 30m P95` 两级时序遥测图，以及 6 渠道告警通知（内置 SSRF 防护）。
- **Cloudflare 三网分流优选 & 五生态防送中卫士**：4 槽优选（S1–S3 + 跨 `/16` 灾备 S4）+ mTLS 回源、2-of-2 确认防送中检测与 WARP 双出口隔离。
- **零明文流式强加密灾备**：SSH 管道直喂 `openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha256`，本地全程零明文落盘。

#### 📦 安装包与预编译资产说明
> 注：原生 macOS 菜单栏网关 App 安装包（`.dmg` / `.zip`）自 **`v1.1.0`** 起提供；`v1.0.0` 仅包含 Linux 落地机管制台静态二进制。

| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 纯 Rust 运维管制台二进制 |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 纯 Rust 运维管制台二进制 |
| `*.sha256` | Linux | 对应 SHA-256 校验文件 |

---

### English

#### ✨ Initial Open-Source Release
- **Single-File Declarative Cluster Orchestrator (`deploy.py`)**: One `cluster.toml` drives `1 Landing + 0..N Tiered Relays` (supporting both dual-stack DNAT and IPv4 VPC/NAT bridge), built strictly on Python 3.9+ stdlib with offline RFC 7748 X25519 Reality key generation and a TOML fallback parser.
- **Ultra-Light Pure-Rust Ops Console (`kuroshio-console`)**: ~`1.4 MB` static musl binary, `< 2 MB` RSS, zero external database, featuring Light Washi / Dark Ink dual themes, dynamic `1+N` traffic ledger, `24h @ 2m` + `7d @ 30m P95` telemetry charts, and a 6-provider notifier with SSRF protection.
- **Cloudflare 3-ISP Preferred Edge & 5-Ecosystem Anti-CN Guard**: 4-slot preferred IP selection (S1–S3 + cross-`/16` backup S4) with mTLS Authenticated Origin Pulls, 2-of-2 geo-poisoning confirmation, and WARP outbound isolation.
- **Zero-Plaintext Streaming Encrypted Backup**: Streams directly over SSH into `openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha256` with zero plaintext written to local disk.

#### 📦 Prebuilt Packages & Assets
> Note: The native macOS menu bar gateway App installer (`.dmg` / `.zip`) was introduced in **`v1.1.0`**; `v1.0.0` ships Linux static Ops Console binaries only.

| Asset | Platform | Description |
|---|---|---|
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary |
| `*.sha256` | Linux | SHA-256 checksums |
