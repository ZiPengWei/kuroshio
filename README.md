<div align="center">
  <img src="assets/logo.png" width="96" height="96" alt="Kuroshio Logo" />
  <h1>Kuroshio (黑潮)</h1>
  <p><strong>声明式全栈代理集群编排系统与纯 Rust 超轻量运维管制台</strong></p>
  <p>一份 <code>cluster.toml</code> 驱动 1 落地 + 0～N 阶梯中转 · 专为 AI Coding Agent 与高稳定跨境链路打造</p>
  <p>
    <a href="https://github.com/ZiPengWei/kuroshio/actions/workflows/ci-release.yml"><img src="https://github.com/ZiPengWei/kuroshio/actions/workflows/ci-release.yml/badge.svg" alt="CI &amp; Release" /></a>
    <a href="https://github.com/ZiPengWei/kuroshio/releases"><img src="https://img.shields.io/github/v/release/ZiPengWei/kuroshio?include_prereleases&amp;label=Release" alt="Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License" /></a>
    <img src="https://img.shields.io/badge/Console-Pure%20Rust%20(~1.4MB)-orange.svg" alt="Pure Rust Console" />
    <img src="https://img.shields.io/badge/CLI-Python%203.9%2B%20Zero--Dep-3776ab.svg" alt="Zero-Dep Python CLI" />
  </p>
  <p><strong>简体中文</strong> | <a href="README_EN.md">English</a></p>
  <p>
    <a href="#核心特性">核心特性</a> |
    <a href="#系统架构">系统架构</a> |
    <a href="#快速部署指南">快速部署</a> |
    <a href="#clustertoml-完整配置项速查">配置速查</a> |
    <a href="#纯-rust-运维管制台">运维管制台</a> |
    <a href="#客户端-ai-加速套件可选">客户端加速</a> |
    <a href="#零明文流式强加密灾备">加密灾备</a>
  </p>
  <p><img src="assets/banner.png" width="100%" alt="Kuroshio Architecture Hero Banner" /></p>
</div>

---

> **Kuroshio（黑潮）** 是一套零硬编码、声明式、生产级的全栈代理集群自动化编排与可观测性方案。你只需维护一份本地 `cluster.toml`，即可一键部署海外原生落地机、任意数量（`0..N`）的阶梯中转节点、Cloudflare 三网分流优选、防送中卫士、约 `1.4 MB` 静态编译的纯 Rust 运维管制台，以及面向 AI Coding Agent 的客户端零丢包对冲加速套件。

---

## 核心特性

- **单文件声明式编排，全链路自动地域识别**：一份 `cluster.toml` 统一描述域名、任意海外地区落地节点（美/新/德/日/港/韩/欧等）、`0..N` 台阶梯中转、Cloudflare DNS/mTLS、路由策略、多渠道通知与客户端配置；零硬编码地域名称，`AUTO` / `auto` 字段会在 `./deploy.py detect`、`apply` 与服务端运行期自动识别国家/地区、国旗 Emoji 与最近 Cloudflare 机房 `colo`。
- **双拓扑无缝伸缩（单机 / 阶梯中转池）**：
  - **纯单机落地模式（`0` 中转）**：仅 1 台海外 VPS 即可跑通 `VLESS + Reality (Vision)`、`Hysteria2` 端口跳跃、Cloudflare 三网优选边缘出口、5 生态防送中检测与纯 Rust 管制台。
  - **阶梯中转池模式（`1 落地 + N 中转`）**：同时支持双栈 DNAT 中转（`dual_stack_dnat`）与纯 IPv4 VPC/NAT 桥接中转（`ipv4_nat_bridge`）混编；内建 `4×384KB` 稳态尾部带宽探针与热滞回（`confirm_enter` / `confirm_exit`）、可选 **`ai_exclusive`** 专用模式（默认 `false`，30M 不限流量保底中转亦可正常承载低延迟网页浏览；显式设为 `true` 时仅屏蔽 `/probe/relay-204`）以及按当前活跃中转**动态重写 Hysteria2 Brutal 速率**。`⚡ 自动最优` 与 `🛡️ AI 零丢包自动容灾` 采用严格 `fallback` 优先级（**中转专线 → 落地原生直连 Hy2/Reality → CF优选最后灾备**），防止 CF 免费节点空载 ping 较低时劫持日常网页与 AI 流量。
- **超轻量纯 Rust 静态管制台（`kuroshio-console`）**：
  - 静态 musl 链接仅约 **`1.4 MB`**，运行内存 **`< 2 MB`**，零外部数据库，纯原生前端单页 + 内联 SVG（浅色和纸 / 深色墨韵双主题）。
  - **动态 `1+N` 流量账本**：支持按月重置、每日定时刷新、不限流量三种周期及双向/单向计费，并支持网页端实时手动校准已用流量。
  - **两级时序遥测库（`24h @ 2m` + `7d @ 30m P95`）**：持续采集各中转实测带宽、中国电信/联通/移动三网回程 RTT 与丢包率、落地机实时吞吐，支持重启后从巡检日志自动回填历史曲线。
  - **6 渠道告警推送（内建 SSRF 拦截）**：原生支持企业微信、Telegram Bot、Bark、钉钉、飞书/Lark 与自定义公网 HTTPS Webhook，网页端配置密钥自动脱敏与一键测试。
- **专为 AI / Coding Agent 优化的传输与客户端套件**：
  - 服务端启用本地 Unbound `serve-expired` 0ms 乐观 DoT 缓存、TCP BBR + FQ + 薄流优化、AI API TLS 1.3 会话预热，以及前置大体积二进制、**AI 模型权重 CDN、云对象存储与下载器进程分流**（`cdn.hf.co` / `xethub.hf.co` / `r2.cloudflarestorage.com` / `s3.amazonaws.com` / `storage.googleapis.com` / `download.pytorch.org` / `aria2c` / `yt-dlp` 等）+ `UDP:443 REJECT` 规则；`📺 视频与大流量分流` 默认指向 **`🧭 落地直连极速容灾`（Hy2 → Reality → CF优选）**，避免大下载挤占中转配额或受 CF 抖动影响。
  - 可选客户端零依赖套件与 **原生 macOS 菜单栏网关 App（`Kuroshio Gateway.app`）**：内置单进程纯 Rust `kuroshio-gatewayd`（`:7898` 智能对冲代理 + `:7899` AI 热连接池加速网关 + `net_guard` 切网自愈 + `ai_learner` 旁路测速学习），并支持 `Gemini.app` 免 TUN 自动修复。
- **零外部依赖 CLI**：`deploy.py` 仅使用 Python 3.9+ 标准库，内置纯 Python RFC 7748 X25519 Reality 公私钥派生与 TOML 回退解析器，开箱即可运行。

---

## 系统架构

```mermaid
flowchart LR
    Client["客户端<br/>Clash/Mihomo + 可选 Smart Proxy 对冲拨号"]
    subgraph Edge["入口与智能分流层"]
        RelayPool["0..N 阶梯中转池<br/>Realm 零拷贝 TCP + UDP DNAT / Hy2 Bridge<br/>Loopback Probe :9449"]
        CFEdge["Cloudflare 三网分流优选<br/>4 槽 (S1-S3 + 跨 /16 灾备 S4)<br/>Authenticated Origin Pulls mTLS"]
    end
    subgraph Landing["海外原生落地节点"]
        SB["sing-box<br/>Reality :443 / Hy2 端口跳跃 / WS :10086"]
        Nginx["Nginx 回环网关 (:9443)<br/>伪装站 · 三网订阅 · 管制台反代"]
        Unbound["Unbound 0ms DoT 乐观缓存 (:5353)"]
        Console["kuroshio-console (纯 Rust, ~1.4MB)<br/>1+N 账本 · 24h/7d 时序图 · 多渠道告警"]
        Daemons["守护矩阵: relay-watchdog · update-cf-sub<br/>anti-cn-guard · ai-egress-warmer"]
    end

    Client -->|"AI / 低延迟核心流量"| RelayPool
    Client -->|"视频 / 大流量 / 容灾"| CFEdge
    Client -->|"直连回退"| SB
    RelayPool -->|"TCP / UDP 转发"| SB
    CFEdge -->|"mTLS WS"| Nginx
    Nginx --> SB
    Nginx --> Console
    SB --> Unbound
    Daemons --> Console
    Daemons -->|"浮动 DNS / 限速探针"| RelayPool
```

---

## 仓库目录结构

```text
kuroshio/
├── deploy.py                    # 零依赖集群编排 CLI (init/detect/validate/render/apply/doctor/backup)
├── CHANGELOG.md                 # 中英双语版本更新日志（CI 自动发布为 GitHub Release Notes）
├── cluster.example.toml         # 完整带注释配置模板
├── examples/
│   ├── single-node.toml         # 纯单机落地示例 (0 中转)
│   └── multi-relay-pool.toml    # 1 落地 + 3 阶梯中转池示例
├── kuroshio_lib/
│   ├── crypto.py                # 纯 Python RFC 7748 X25519 Reality 密钥与令牌生成
│   ├── geo.py                   # 零依赖 VPS 出口国家/地区、国旗与 Cloudflare colo 自动识别
│   ├── schema.py                # 12 段落声明式配置校验与默认值规范化
│   ├── toml_compat.py           # Python 3.9+ TOML 兼容解析与带注释生成器
│   └── renderer.py              # 落地 / 0..N 中转 / 管制台 / Clash / 客户端配置渲染器
├── server/
│   ├── landing/                 # 落地守护矩阵 (watchdog/cf-sub/anti-cn/notify/geo/warmer)
│   └── relay/                   # 中转回环探针与网卡流量计数器 (:9449)
├── console-rs/                  # 配置驱动纯 Rust 管制台 + 纯原生单页前端 index.html
├── client/                      # 客户端 AI 加速套件 (smart_proxy/ai_accel/net_guard/ai_learner/img_slim)
│   └── macos-app/               # 原生 macOS 菜单栏 App (纯 Rust kuroshio-gatewayd + SwiftUI)
├── scripts/
│   ├── build_musl.sh            # 跨平台静态 musl 一键编译脚本 (x86_64 / aarch64)
│   └── check_secrets.py         # 通用密钥/私钥/非 RFC5737 硬编码 IP 卫生扫描器
└── tests/                       # 自动化单元测试套件
```

---

## 快速部署指南

### 方式一：发给 AI Coding Agent 一句话引导部署（推荐）

如果你正在使用 **Antigravity**、Claude Code、Codex 或 Cursor 等 AI Agent，可直接将下方提示词发给 Agent，让它根据你的 VPS 数量交互式生成 `cluster.toml` 并完成校验、干跑渲染与部署：

> 请克隆 `https://github.com/ZiPengWei/kuroshio`，先阅读 `README.md` 与 `examples/`，向我询问域名、落地 VPS 信息、是否配置中转节点以及 Cloudflare 凭据，然后运行 `./deploy.py init` 生成本地 `cluster.toml`，执行 `validate`、`render` 和 `apply --dry-run` 让我确认后再正式部署并运行 `doctor` 体检。

### 方式二：三步命令行快速上手

#### 第 1 步：克隆仓库并离线初始化 `cluster.toml`

```bash
git clone https://github.com/ZiPengWei/kuroshio.git
cd kuroshio

# 纯单机落地模式（仅 1 台海外 VPS）
./deploy.py init --domain example.com --relays 0

# 或：1 落地 + 3 阶梯中转池模式
./deploy.py init --domain example.com --relays 3
```

`init` 会生成权限为 `0600` 的 `cluster.toml`，自动离线派生 VLESS/WARP 双 UUID、两组 X25519 Reality 密钥对、Hysteria2 密码及内部探针/API Token。也可直接参考 [examples/single-node.toml](./examples/single-node.toml) 与 [examples/multi-relay-pool.toml](./examples/multi-relay-pool.toml)。

#### 第 2 步：填写 VPS 信息、准备静态管制台并校验渲染

编辑 `cluster.toml` 填入你的 VPS IP、SSH 密钥路径、域名及 Cloudflare API Token（可选），然后校验并干跑渲染：

```bash
./deploy.py detect -c cluster.toml --write   # 可选：自动探测各 VPS 地区、国旗与 CF colo 并写回配置
./deploy.py validate -c cluster.toml
./deploy.py render -c cluster.toml
```

获取纯 Rust 静态管制台二进制（二选一）：

```bash
# 选项 A（推荐）：从 GitHub Releases 直接下载预编译静态二进制（按落地机架构选择 x86_64 或 aarch64）
curl -fL "https://github.com/ZiPengWei/kuroshio/releases/latest/download/kuroshio-console-linux-x86_64" \
  -o kuroshio-console-linux-x86_64 && chmod +x kuroshio-console-linux-x86_64

# 选项 B：本机使用 Rust 一键静态交叉编译（支持 macOS / Linux，免安装 Docker）
./scripts/build_musl.sh x86_64-unknown-linux-musl
# 若落地机为 ARM64：./scripts/build_musl.sh aarch64-unknown-linux-musl
```

#### 第 3 步：预演并幂等部署到全集群

```bash
# 1. 干跑预演 DNS 与节点同步计划
./deploy.py apply -c cluster.toml --dry-run

# 2. 正式幂等部署（DNS + Landing + 0..N Relays）
./deploy.py apply -c cluster.toml

# 3. 全集群单屏健康体检
./deploy.py doctor -c cluster.toml
```

---

## `cluster.toml` 完整配置项速查

| 配置段落 | 是否必填 | 关键配置项与用途说明 |
|---|---|---|
| `[project]` | 必填 | `brand_name`（品牌名）、`brand_emblem`（单字角标）、`sub_profile_name`（订阅文件名）、`region_badge`、`utc_offset_hours` |
| `[domains]` | 必填 | `base_domain`（主域名）及 `landing_sub`、`edge_sub`、`ipv6_sub`、`relay_floating_sub` 等子域前缀 |
| `[landing]` | 必填 | 落地 VPS 的 `ssh_host`/`ssh_port`/`ssh_key`、`public_ipv4`/`public_ipv6`、`hy2_port_hop_range`、`quota_mode`/`quota_gb`、`enable_unbound_dot` |
| `[[relays]]` | 可选（0～N 段） | 每台中转节点的 `id`、`priority`（越小越优先）、`network_mode`（`dual_stack_dnat` / `ipv4_nat_bridge`）、`hy2_up_mbps`/`hy2_down_mbps`（动态配平 Brutal 速率）、`ai_exclusive`（保底中转仅承载 AI 流量）、`throttle_enter_mbps`/`throttle_exit_mbps`、`quota_mode`（`monthly`/`daily`/`unlimited`）与配额重置时间 |
| `[cloudflare]` | 可选 | `auth_mode`（`token` 推荐或 `global_key`）、`zone_id`、`enable_authenticated_origin_pulls`（mTLS 回源）、`target_colo`、三网优选种子列表 |
| `[anti_cn]` | 可选 | `enabled`、`bad_regions`（默认 `["CN","HK","MO"]`）、`enable_warp_outbound`（WARP 隔离出口）、`enable_google_gfe_sticky` |
| `[telemetry]` | 可选 | `cn_isp_targets`（电信/联通/移动回程 RTT 探测目标，支持自定义 IP/域名） |
| `[notify]` | 可选 | `provider`（`none`/`wecom`/`telegram`/`bark`/`dingtalk`/`feishu`/`webhook`）及对应凭据（部署后亦可直接在网页管制台热修改） |
| `[routing]` | 可选 | `direct_bypass_domains`（直连白名单）、`landing_locked_domains`、`relay_locked_domains`、`media_apps_via_landing`（视频/IM 免耗中转分流） |
| `[console]` | 可选 | `base_path`（默认 `/console`）、`loopback_port`（默认 `19443`）、`https_port`（内层 Nginx 回环端口 `9443`） |
| `[client]` | 可选 | `smart_proxy_port`（默认 `7898`）、`ai_accel_port`（默认 `7899`）、`hedged_escape_port`（默认 `7895`）、`hedge_delay_sec`（默认 `1.35`）、`route_aliases`（如 `anthropic`/`openai`）、`upstream_ports`（候补与模板默认 `mixed-port`；客户端会自动探测 Clash Verge Rev / Clash Party 与系统代理的任意非 `7897` 端口）、`extra_no_proxy` |
| `[secrets]` | 自动生成 | 由 `./deploy.py init` 离线派生（UUID、X25519 Reality 公私钥、Hy2 密码、Token），**严禁提交至 Git** |

---

## 纯 Rust 运维管制台

部署完成后，通过浏览器访问 `https://<edge_fqdn>/console/`（Cloudflare 加速入口）或 `https://<landing_fqdn>/console/`（直连入口）：

1. **首次安全初始化**：未配置密码时自动引导设置管理员密码，采用 **PBKDF2-HMAC-SHA256（600,000 次迭代）** 持久化，内建双轨登录限流、Strict `SameSite` Cookie、Origin 白名单校验与 CSRF Token 防护。
2. **单机 / 多中转自适应总览**：`relays_configured == 0` 时自动呈现单机直连与 Cloudflare 四槽优选视图；接入 `1..N` 台中转后自动展开阶梯中转池状态卡与电信/联通/移动回程 RTT 看板。
3. **动态 `1+N` 流量账本**：每个节点独立展示当前账期用量、进度条与本月累计，点击卡片「校准」可随时切换按月/每日/不限模式或输入运营后台真实已用 GB 校准偏移。
4. **两级时序趋势图**：一键切换 `24h`（2 分钟原始点）与 `7d`（30 分钟 P95 聚合），支持「中转带宽」「三网回程 RTT」「落地实时吞吐」三视角动态绘制。
5. **多渠道通知与脱敏日志**：支持在线切换企微/Telegram/Bark/钉钉/飞书/Webhook 并发送实弹测试推送；日志面板自动脱敏 URL Key 与 Bearer Token。

---

## 客户端 AI 加速套件（可选）

使用渲染生成的 `dist/rendered/client/client-config.json` 一键安装（macOS 默认 `--mode auto`，检测到 Rust 与 Xcode CLI 时自动编译安装原生菜单栏 **`Kuroshio Gateway.app`**，否则回退 Python `LaunchAgents`；Linux 自动注册 3 个 `systemd --user` 单元）：

```bash
python3 client/install_client.py install -c dist/rendered/client/client-config.json
# macOS 可显式指定：--mode app 或 --mode launchd
python3 client/install_client.py status
# 如需卸载：python3 client/install_client.py uninstall
```

也可以直接打包跨平台 Electron 一体桌面客户端（或从 [GitHub Releases](https://github.com/ZiPengWei/kuroshio/releases) 直接下载 `Kuroshio-Desktop-macOS-arm64.dmg` / `Kuroshio-Desktop-macOS-arm64.zip` 或 Windows `Kuroshio-Desktop-Windows-x64-setup.exe`；旧版 `client/macos-app/` 仅保留作源码参考，不再随 Release 发版）：

```bash
bash client/desktop/scripts/build-desktop.sh --all   # 产出 macOS .dmg/.zip、Windows .exe 及 .sha256 至 dist/desktop/
```

套件核心能力：
- **`client/macos-app/`（`Kuroshio Gateway.app`）**：原生 SwiftUI 菜单栏常驻 App（采用仓库 `assets/logo.png` 黑潮徽标，退出即停引擎并回退 GUI 代理环境变量，登录自启项 `KeepAlive=false`），内嵌单进程纯 Rust `kuroshio-gatewayd`，全量读取 `~/.config/kuroshio-client/config.json`（零硬编码），内置切网刷新、ISP 优选同步、一键免 TUN 修复、脱敏日志、动态管制台入口，以及 **`≥ 20 MB` 无损大流量域名自动学习**（每 5 秒巡检 Mihomo 连接，发现陌生非 AI/非核心网页域名在中转专线上下载 ≥ 20 MB 时，不掐断当前连接，自动写入本地 `learned-bulk` 规则集并通过 `127.0.0.1:<port>/__kuroshio_gateway/rules/learned-bulk.yaml` 毫秒级热重载，让后续并发分块与续传自动切入 `📺 视频与大流量分流`）。
- **`client/smart_proxy.py`（`:7898`）**：本地混合代理，代理关闭自动优雅回退直连（AI 核心域名受 `NEVER_DIRECT` 保护）；对 HTTPS CONNECT 隧道缓冲完整 TLS `ClientHello`，主路径超过 `1.35s` 未返回 `ServerHello` 即向 `:7895` 异构逃生端口并发对冲拨号。
- **`client/ai_accel.py`（`:7899`）**：本地 AI 热连接池加速网关（ALPN `http/1.1` TLS 复用），支持 `route_aliases`（`/anthropic`、`/openai`）与 `/https/<host>/...`、Prompt Cache `tools` 键排序规范化、macOS `sips` 多模态图片自动瘦身、`>=32KB` 请求体 gzip（遇 `400/415/422` 自动回退）与 15s SSE `: kuroshio-keepalive` 防断流心跳。
- **`client/net_guard.py`**：监听切网事件，通过 Mihomo Unix Socket / REST API 清理僵死连接，自动配置 macOS GUI 会话代理与 **`Gemini.app` 免 TUN 代理参数**（`EnableProxyResolver=true, DirectConnection=false`），并向管制台上报真实客户端侧 CF 优选延迟遥测。
- **`client/ai_learner.py` & `client/ai_img_slim.py`**：旁路测速并注册第三方 AI API 域名（如 `python3 client/ai_learner.py api.example.org`），以及独立的多模态截图等比瘦身工具。

---

## 零明文流式强加密灾备

所有节点配置均通过 SSH 管道直接流式喂入 `openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha256`，**本地磁盘全程零明文落盘**：

```bash
# 备份全部节点至 backups/（权限 0600）
./deploy.py backup -c cluster.toml

# 校验密文归档内的文件清单
./deploy.py backup -c cluster.toml --list backups/landing-backup-latest.tar.gz.enc

# 解密恢复至隔离目录（权限 0700）
./deploy.py backup -c cluster.toml \
  --in-file backups/landing-backup-latest.tar.gz.enc \
  --decrypt-to ./restore-tmp
```

---

## 安全模型与开发验证

- `.gitignore` 已默认拦截 `cluster.toml`、`dist/`、`backups/`、`*.enc`、`*.key`、`*.pem` 及本地生成的订阅文件，防止误提交隐私凭据。
- 中转回环探针通过 systemd `LoadCredential` 传递共享 Token，采用常量时间比对，未授权请求统一返回 `404` 零指纹。
- 贡献代码或提交 PR 前，请运行仓库内置全套校验：

```bash
python3 scripts/check_secrets.py
python3 -m unittest discover -s tests -v
cd console-rs && cargo test
```

## License

本项目基于 [MIT License](./LICENSE) 开源。
